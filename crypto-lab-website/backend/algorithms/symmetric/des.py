"""DES Cipher implementation using PyCryptodome + real FIPS 46-3 block trace."""

import base64
from typing import Dict, Any, List, Optional
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from algorithms.symmetric.des_trace import trace_des_block
from utils.crypto_metrics import bit_diff
from utils.encoding import decode_ciphertext, decode_strict_utf8, parse_iv


def _parse_des_key(key_raw: Any) -> bytes:
    if not isinstance(key_raw, str):
        raise ValueError("DES key must be a string (8 characters or 16 hex digits).")
    key_str = key_raw.strip()
    if not key_str:
        raise ValueError("DES key cannot be empty (requires 8 characters or 16 hex digits).")
    if len(key_str) == 16 and all(c in "0123456789abcdefABCDEF" for c in key_str):
        return bytes.fromhex(key_str)
    key_bytes = key_str.encode("utf-8")
    if len(key_bytes) != 8:
        raise ValueError(
            f"DES requires an exact 8-byte (64-bit) key or 16 hex chars. Current length: {len(key_bytes)} bytes."
        )
    return key_bytes


def _parse_des_params(text: str, params: Dict[str, Any]) -> Dict[str, Any]:
    if text is None or text == "":
        raise ValueError("Input text cannot be empty.")
    cipher_mode = str(params.get("cipher_mode", "ECB")).upper()
    if cipher_mode not in ("ECB", "CBC"):
        raise ValueError("DES cipher mode must be ECB or CBC.")
    key_bytes = _parse_des_key(params.get("key", "133457799BBCDFF1"))
    iv_bytes = parse_iv(params.get("iv", "0123456789ABCDEF"), 8, "DES CBC IV") if cipher_mode == "CBC" else None
    return {
        "key_bytes": key_bytes,
        "iv_bytes": iv_bytes,
        "cipher_mode": cipher_mode,
        "output_format": str(params.get("output_format", "hex")).lower(),
        "input_format": str(params.get("input_format", "auto")).lower(),
    }


def _new_des(key_bytes: bytes, cipher_mode: str, iv_bytes: Optional[bytes]):
    return DES.new(key_bytes, DES.MODE_ECB) if cipher_mode == "ECB" else DES.new(key_bytes, DES.MODE_CBC, iv=iv_bytes)


def _build_block_steps(in_bytes: bytes, out_bytes: bytes) -> List[Dict[str, Any]]:
    return [
        {
            "block_index": idx + 1,
            "input_block_hex": in_bytes[i : i + 8].hex().upper(),
            "output_block_hex": out_bytes[i : i + 8].hex().upper(),
            "bits": 64,
        }
        for idx, i in enumerate(range(0, len(in_bytes), 8))
    ]


def _compute_key_sensitivity(
    key_bytes: bytes, cipher_mode: str, iv_bytes: Optional[bytes], data_bytes: bytes, baseline_bytes: bytes, mode: str
) -> Dict[str, Any]:
    flipped_key = bytes([key_bytes[0] ^ 0x80]) + key_bytes[1:]
    alt_cipher = _new_des(flipped_key, cipher_mode, iv_bytes)
    alt_bytes = alt_cipher.encrypt(data_bytes) if mode == "encrypt" else alt_cipher.decrypt(data_bytes)
    diff = bit_diff(baseline_bytes, alt_bytes)
    return {
        "available": True,
        "bit_flipped": "byte 0, MSB (non-parity bit 1)",
        "bits_changed": diff["bits_changed"],
        "total_bits": diff["total_bits"],
        "percent": diff["bit_diff_percent"],
    }


def _encrypt_des(text: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
    raw_bytes = text.encode("utf-8")
    padded = pad(raw_bytes, DES.block_size)
    ct_bytes = _new_des(cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"]).encrypt(padded)
    hex_out = ct_bytes.hex().upper()
    b64_out = base64.b64encode(ct_bytes).decode("ascii")
    trace_data = trace_des_block(padded[:8], cfg["key_bytes"], "encrypt", cfg["iv_bytes"])
    return {
        "result": b64_out if cfg["output_format"] == "base64" else hex_out,
        "hex": hex_out,
        "base64": b64_out,
        "output_bytes": ct_bytes,
        "key_sensitivity": _compute_key_sensitivity(
            cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"], padded, ct_bytes, "encrypt"
        ),
        "steps": _build_block_steps(padded, ct_bytes),
        "extra": {
            "cipher_mode": cfg["cipher_mode"],
            "key_hex": cfg["key_bytes"].hex().upper(),
            "iv_hex": cfg["iv_bytes"].hex().upper() if cfg["iv_bytes"] else None,
            "block_size_bits": 64,
            "padding_bytes": len(padded) - len(raw_bytes),
            "total_blocks": len(ct_bytes) // 8,
            "feistel_rounds": trace_data["rounds"],
            "feistel_trace": trace_data["trace"],
        },
    }


def _decrypt_des(text: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
    ct_bytes = decode_ciphertext(text, cfg["input_format"])
    if len(ct_bytes) == 0 or len(ct_bytes) % DES.block_size != 0:
        raise ValueError("DES ciphertext length must be a non-zero multiple of 8 bytes (64 bits).")
    padded_plain = _new_des(cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"]).decrypt(ct_bytes)
    try:
        plain_bytes = unpad(padded_plain, DES.block_size)
    except ValueError as exc:
        raise ValueError("Decryption failed: invalid PKCS7 padding (wrong key, mode, or IV).") from exc
    result = decode_strict_utf8(plain_bytes)
    trace_data = trace_des_block(ct_bytes[:8], cfg["key_bytes"], "decrypt", cfg["iv_bytes"])
    return {
        "result": result,
        "hex": ct_bytes.hex().upper(),
        "base64": base64.b64encode(ct_bytes).decode("ascii"),
        "output_bytes": plain_bytes,
        "key_sensitivity": _compute_key_sensitivity(
            cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"], ct_bytes, padded_plain, "decrypt"
        ),
        "steps": _build_block_steps(ct_bytes, padded_plain),
        "extra": {
            "cipher_mode": cfg["cipher_mode"],
            "key_hex": cfg["key_bytes"].hex().upper(),
            "iv_hex": cfg["iv_bytes"].hex().upper() if cfg["iv_bytes"] else None,
            "block_size_bits": 64,
            "total_blocks": len(ct_bytes) // 8,
            "feistel_rounds": trace_data["rounds"],
            "feistel_trace": trace_data["trace"],
        },
    }


def process_des(text: str, mode: str = "encrypt", params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Encrypt or decrypt using standard DES (ECB or CBC with PKCS7 padding)."""
    cfg = _parse_des_params(text, params or {})
    return _encrypt_des(text, cfg) if mode == "encrypt" else _decrypt_des(text, cfg)
