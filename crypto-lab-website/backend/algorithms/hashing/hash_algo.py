"""Cryptographic Hashing implementation (SHA-256 and MD5) with Merkle-Damgard block info."""

import base64
import hashlib
from typing import Dict, Any, List, Tuple

SUPPORTED_HASHES = {
    "SHA-256": {"fn": hashlib.sha256, "digest_bits": 256, "block_bits": 512},
    "MD5": {"fn": hashlib.md5, "digest_bits": 128, "block_bits": 512},
}


def _validate_hash_request(text: str, mode: str, params: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    if text is None or text == "":
        raise ValueError("Input text cannot be empty.")
    if mode == "decrypt":
        raise ValueError("Cryptographic hash functions are one-way and cannot be decrypted.")
    variant = str(params.get("variant", "SHA-256")).upper().replace("SHA256", "SHA-256")
    if variant not in SUPPORTED_HASHES:
        raise ValueError(f"Unsupported hash algorithm '{variant}'. Choose SHA-256 or MD5.")
    return variant, SUPPORTED_HASHES[variant]


def _padding_stats(raw_bytes: bytes) -> Dict[str, int]:
    msg_bit_len = len(raw_bytes) * 8
    num_blocks = (msg_bit_len + 1 + 64 + 511) // 512
    padded_bits = num_blocks * 512
    return {
        "msg_bit_len": msg_bit_len,
        "num_blocks": num_blocks,
        "padded_bits": padded_bits,
        "zero_pad_bits": padded_bits - msg_bit_len - 1 - 64,
    }


def _build_steps(
    raw_bytes: bytes, pad_info: Dict[str, int], variant: str, digest_bits: int, digest_len: int, hex_digest: str
) -> List[Dict[str, Any]]:
    return [
        {
            "stage": "input_encoding",
            "label": "UTF-8 Byte Encoding",
            "value": f"{len(raw_bytes)} bytes ({pad_info['msg_bit_len']} bits)",
            "preview": raw_bytes[:24].hex().upper(),
        },
        {
            "stage": "merkle_damgard_padding",
            "label": "512-bit Block Padding (1 + 0s + 64-bit length)",
            "value": f"{pad_info['num_blocks']} block(s) × 512 bits = {pad_info['padded_bits']} bits (0-padding: {pad_info['zero_pad_bits']} bits)",
            "preview": f"Original: {pad_info['msg_bit_len']} bits -> Padded: {pad_info['padded_bits']} bits",
        },
        {
            "stage": "compression",
            "label": f"{variant} Compression Function",
            "value": f"Produces fixed {digest_bits}-bit ({digest_len}-byte) digest",
            "preview": hex_digest,
        },
    ]


def process_hash(text: str, mode: str = "hash", params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Compute SHA-256 or MD5 digest and inspect block padding & binary output."""
    params = params or {}
    variant, spec = _validate_hash_request(text, mode, params)
    raw_bytes = text.encode("utf-8")
    digest_obj = spec["fn"](raw_bytes)
    digest_bytes = digest_obj.digest()
    hex_digest = digest_obj.hexdigest()
    b64_digest = base64.b64encode(digest_bytes).decode("ascii")
    pad_info = _padding_stats(raw_bytes)

    compare_hash = str(params.get("compare_hash", "")).strip()
    verified = (compare_hash.lower() == hex_digest.lower() or compare_hash == b64_digest) if compare_hash else None
    output_format = str(params.get("output_format", "hex")).lower()

    return {
        "result": b64_digest if output_format == "base64" else hex_digest,
        "hex": hex_digest,
        "base64": b64_digest,
        "output_bytes": digest_bytes,
        "steps": _build_steps(raw_bytes, pad_info, variant, spec["digest_bits"], len(digest_bytes), hex_digest),
        "extra": {
            "variant": variant,
            "digest_bits": spec["digest_bits"],
            "digest_bytes": len(digest_bytes),
            "input_bits": pad_info["msg_bit_len"],
            "padded_bits": pad_info["padded_bits"],
            "blocks_count": pad_info["num_blocks"],
            "binary_preview": " ".join(f"{b:08b}" for b in digest_bytes[:8]) + " ...",
            "verified": verified,
        },
    }
