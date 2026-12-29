"""AES Cipher implementation (AES-128 / 192 / 256) with Hex & Base64 outputs."""

import base64
from typing import Dict, Any, List, Optional
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from utils.crypto_metrics import bit_diff
from utils.encoding import decode_ciphertext, decode_strict_utf8, parse_iv

ROUNDS_MAP = {128: 10, 192: 12, 256: 14}


def _parse_aes_key(key_raw: Any, key_size_bits: int = 128) -> bytes:
    if not isinstance(key_raw, str):
        raise ValueError("AES key must be a string.")
    key_str = key_raw.strip()
    if not key_str:
        raise ValueError("AES key cannot be empty.")
    expected_bytes = key_size_bits // 8
    if len(key_str) == expected_bytes * 2 and all(c in "0123456789abcdefABCDEF" for c in key_str):
        return bytes.fromhex(key_str)
    key_bytes = key_str.encode("utf-8")
    if len(key_bytes) == expected_bytes:
        return key_bytes
    raise ValueError(
        f"AES-{key_size_bits} requires an exact {expected_bytes}-byte key "
        f"(or {expected_bytes * 2} hex chars). Current length: {len(key_bytes)} bytes."
    )


def _parse_aes_params(text: str, params: Dict[str, Any]) -> Dict[str, Any]:
    if text is None or text == "":
        raise ValueError("Input text cannot be empty.")
    try:
        key_size_bits = int(params.get("key_size", 128))
    except (TypeError, ValueError):
        raise ValueError("Key size must be 128, 192, or 256.")
    if key_size_bits not in ROUNDS_MAP:
        raise ValueError("AES key size must be 128, 192, or 256 bits.")
    cipher_mode = str(params.get("cipher_mode", "CBC")).upper()
    if cipher_mode not in ("ECB", "CBC"):
        raise ValueError("AES cipher mode must be ECB or CBC.")
    key_bytes = _parse_aes_key(params.get("key", "MySecretAESKey16"), key_size_bits)
    iv_bytes = (
        parse_iv(params.get("iv", "000102030405060708090A0B0C0D0E0F"), 16, "AES CBC IV")
        if cipher_mode == "CBC"
        else None
    )
    return {
        "key_size_bits": key_size_bits,
        "key_bytes": key_bytes,
        "iv_bytes": iv_bytes,
        "cipher_mode": cipher_mode,
        "output_format": str(params.get("output_format", "base64")).lower(),
        "input_format": str(params.get("input_format", "auto")).lower(),
    }


def _new_aes(key_bytes: bytes, cipher_mode: str, iv_bytes: Optional[bytes]):
    return AES.new(key_bytes, AES.MODE_ECB) if cipher_mode == "ECB" else AES.new(key_bytes, AES.MODE_CBC, iv=iv_bytes)


def _bytes_to_state_matrix(block16: bytes) -> List[List[str]]:
    return [[f"{block16[r + 4 * c]:02X}" for c in range(4)] for r in range(4)]


def _build_aes_steps(in_bytes: bytes, out_bytes: bytes) -> List[Dict[str, Any]]:
    return [
        {
            "block_index": idx + 1,
            "input_block_hex": in_bytes[i : i + 16].hex().upper(),
            "output_block_hex": out_bytes[i : i + 16].hex().upper(),
            "state_in": _bytes_to_state_matrix(in_bytes[i : i + 16]),
            "state_out": _bytes_to_state_matrix(out_bytes[i : i + 16]),
        }
        for idx, i in enumerate(range(0, len(in_bytes), 16))
    ]


def _compute_key_sensitivity(
    key_bytes: bytes, cipher_mode: str, iv_bytes: Optional[bytes], data_bytes: bytes, baseline_bytes: bytes, mode: str
) -> Dict[str, Any]:
    flipped_key = bytes([key_bytes[0] ^ 0x80]) + key_bytes[1:]
    alt_cipher = _new_aes(flipped_key, cipher_mode, iv_bytes)
    alt_bytes = alt_cipher.encrypt(data_bytes) if mode == "encrypt" else alt_cipher.decrypt(data_bytes)
    diff = bit_diff(baseline_bytes, alt_bytes)
    return {
        "available": True,
        "bit_flipped": "byte 0, MSB",
        "bits_changed": diff["bits_changed"],
        "total_bits": diff["total_bits"],
        "percent": diff["bit_diff_percent"],
    }


def _encrypt_aes(text: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
    raw_bytes = text.encode("utf-8")
    padded = pad(raw_bytes, AES.block_size)
    ct_bytes = _new_aes(cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"]).encrypt(padded)
    hex_out = ct_bytes.hex().upper()
    b64_out = base64.b64encode(ct_bytes).decode("ascii")
    return {
        "result": hex_out if cfg["output_format"] == "hex" else b64_out,
        "hex": hex_out,
        "base64": b64_out,
        "output_bytes": ct_bytes,
        "key_sensitivity": _compute_key_sensitivity(
            cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"], padded, ct_bytes, "encrypt"
        ),
        "steps": _build_aes_steps(padded, ct_bytes),
        "extra": {
            "variant": f"AES-{cfg['key_size_bits']}",
            "rounds": ROUNDS_MAP[cfg["key_size_bits"]],
            "cipher_mode": cfg["cipher_mode"],
            "key_hex": cfg["key_bytes"].hex().upper(),
            "iv_hex": cfg["iv_bytes"].hex().upper() if cfg["iv_bytes"] else None,
            "block_size_bits": 128,
            "padding_bytes": len(padded) - len(raw_bytes),
            "total_blocks": len(ct_bytes) // 16,
        },
    }


def _decrypt_aes(text: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
    ct_bytes = decode_ciphertext(text, cfg["input_format"])
    if len(ct_bytes) == 0 or len(ct_bytes) % AES.block_size != 0:
        raise ValueError("AES ciphertext length must be a non-zero multiple of 16 bytes (128 bits).")
    padded_plain = _new_aes(cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"]).decrypt(ct_bytes)
    try:
        plain_bytes = unpad(padded_plain, AES.block_size)
    except ValueError as exc:
        raise ValueError("Decryption failed: invalid PKCS7 padding (check key, mode, or IV).") from exc
    return {
        "result": decode_strict_utf8(plain_bytes),
        "hex": ct_bytes.hex().upper(),
        "base64": base64.b64encode(ct_bytes).decode("ascii"),
        "output_bytes": plain_bytes,
        "key_sensitivity": _compute_key_sensitivity(
            cfg["key_bytes"], cfg["cipher_mode"], cfg["iv_bytes"], ct_bytes, padded_plain, "decrypt"
        ),
        "steps": _build_aes_steps(ct_bytes, padded_plain),
        "extra": {
            "variant": f"AES-{cfg['key_size_bits']}",
            "rounds": ROUNDS_MAP[cfg["key_size_bits"]],
            "cipher_mode": cfg["cipher_mode"],
            "key_hex": cfg["key_bytes"].hex().upper(),
            "iv_hex": cfg["iv_bytes"].hex().upper() if cfg["iv_bytes"] else None,
            "block_size_bits": 128,
            "total_blocks": len(ct_bytes) // 16,
        },
    }


def process_aes(text: str, mode: str = "encrypt", params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Encrypt or decrypt using standard AES (128/192/256, ECB/CBC)."""
    cfg = _parse_aes_params(text, params or {})
    return _encrypt_aes(text, cfg) if mode == "encrypt" else _decrypt_aes(text, cfg)
