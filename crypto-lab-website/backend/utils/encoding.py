"""Shared ciphertext decoding, IV parsing, and strict UTF-8 helpers for DES and AES."""

import base64
import binascii


def parse_iv(iv_raw: str, expected_bytes: int, label: str = "IV") -> bytes:
    """Parse an IV from hex (2x length) or UTF-8 string of exact byte length."""
    if not isinstance(iv_raw, str):
        raise ValueError(f"{label} must be a string ({expected_bytes} bytes or {expected_bytes * 2} hex chars).")
    iv_str = iv_raw.strip()
    if not iv_str:
        return b"\x00" * expected_bytes
    if len(iv_str) == expected_bytes * 2 and all(c in "0123456789abcdefABCDEF" for c in iv_str):
        return bytes.fromhex(iv_str)
    iv_bytes = iv_str.encode("utf-8")
    if len(iv_bytes) != expected_bytes:
        raise ValueError(
            f"{label} must be exactly {expected_bytes} bytes or {expected_bytes * 2} hex chars. "
            f"Current length: {len(iv_bytes)} bytes."
        )
    return iv_bytes


def decode_ciphertext(text: str, input_format: str = "auto") -> bytes:
    """Decode ciphertext from Hex or Base64 (with auto-detection fallback)."""
    cleaned = text.strip()
    if input_format == "hex":
        try:
            return bytes.fromhex(cleaned.replace(" ", ""))
        except ValueError as exc:
            raise ValueError("Invalid Hex ciphertext.") from exc
    if input_format == "base64":
        try:
            return base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Invalid Base64 ciphertext.") from exc

    compact = cleaned.replace(" ", "")
    if len(compact) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in compact):
        return bytes.fromhex(compact)
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Could not decode ciphertext as Hex or Base64.") from exc


def decode_strict_utf8(plain_bytes: bytes, hint: str = "Check the key, mode, or IV.") -> str:
    """Decode decrypted bytes strictly as UTF-8 or raise ValueError with hex preview."""
    try:
        return plain_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        preview = plain_bytes[:32].hex().upper()
        raise ValueError(f"Decrypted bytes are not valid UTF-8 text (hex: {preview}). {hint}") from exc
