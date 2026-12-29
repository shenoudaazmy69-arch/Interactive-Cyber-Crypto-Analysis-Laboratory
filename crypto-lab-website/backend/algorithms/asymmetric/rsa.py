"""Textbook RSA implementation split into validation, keygen, encrypt/decrypt, and step building."""

import re
from typing import Dict, Any, List, Optional
from utils.encoding import decode_strict_utf8
from utils.math_helpers import gcd, is_prime, generate_prime, mod_inverse

MAX_RSA_TEXT_LENGTH = 512
MAX_STEPS = 40


def _select_exponent(phi_n: int, e: Optional[int]) -> int:
    if e is not None and str(e).strip() != "":
        e_val = int(e)
        if e_val <= 1 or e_val >= phi_n:
            raise ValueError(f"Public exponent e must satisfy 1 < e < phi(n) = {phi_n}.")
        if gcd(e_val, phi_n) != 1:
            raise ValueError(f"e = {e_val} is not coprime with phi(n) = {phi_n}.")
        return e_val
    if 65537 < phi_n and gcd(65537, phi_n) == 1:
        return 65537
    e_val = 3
    while e_val < phi_n and gcd(e_val, phi_n) != 1:
        e_val += 2
    return e_val


def generate_rsa_parameters(bits: int = 16, p: int = None, q: int = None, e: int = None) -> Dict[str, Any]:
    """Generate or validate RSA key parameters: p, q, n, phi(n), e, d."""
    if p is not None and q is not None:
        p_val, q_val = int(p), int(q)
        if not is_prime(p_val):
            raise ValueError(f"p = {p_val} is not a prime number.")
        if not is_prime(q_val):
            raise ValueError(f"q = {q_val} is not a prime number.")
        if p_val == q_val:
            raise ValueError("Primes p and q must be distinct.")
    else:
        bit_len = max(8, min(int(bits), 32))
        p_val = generate_prime(bit_len)
        q_val = generate_prime(bit_len, exclude=p_val)

    n = p_val * q_val
    if n <= 255:
        raise ValueError(f"Modulus n = p * q = {n} must be > 255 to encrypt UTF-8 byte values.")
    phi_n = (p_val - 1) * (q_val - 1)
    e_val = _select_exponent(phi_n, e)
    d_val = mod_inverse(e_val, phi_n)
    return {
        "p": p_val, "q": q_val, "n": n, "phi_n": phi_n, "e": e_val, "d": d_val,
        "public_key": {"e": e_val, "n": n},
        "private_key": {"d": d_val, "n": n},
    }


def _parse_int_param(params: Dict[str, Any], name: str, default: int) -> int:
    try:
        return int(params.get(name, default))
    except (TypeError, ValueError):
        raise ValueError(f"RSA parameter '{name}' must be a valid integer.")


def _validate_rsa_input(text: str, params: Dict[str, Any]) -> int:
    if text is None or text == "":
        raise ValueError("Input text cannot be empty.")
    if len(text) > MAX_RSA_TEXT_LENGTH:
        raise ValueError(f"RSA input text exceeds maximum allowed length of {MAX_RSA_TEXT_LENGTH} characters.")
    n = _parse_int_param(params, "n", 3233)
    if n <= 255:
        raise ValueError("Modulus n must be greater than 255 to represent all byte values (0-255).")
    return n


def _encrypt_rsa(text: str, n: int, e: int) -> Dict[str, Any]:
    raw_bytes = text.encode("utf-8")
    cipher_blocks: List[int] = []
    steps: List[Dict[str, Any]] = []
    for idx, b in enumerate(raw_bytes):
        c = pow(b, e, n)
        cipher_blocks.append(c)
        if len(steps) < MAX_STEPS:
            ch_repr = chr(b) if 32 <= b <= 126 else f"0x{b:02X}"
            steps.append({"index": idx + 1, "char": ch_repr, "m": b, "c": c, "formula": f"{b}^{e} mod {n} = {c}"})
    result = " ".join(str(c) for c in cipher_blocks)
    out_bytes = result.encode("utf-8")
    return {
        "result": result,
        "hex": out_bytes.hex(),
        "output_bytes": out_bytes,
        "steps": steps,
        "extra": {
            "n": n, "e": e, "block_count": len(cipher_blocks),
            "cipher_blocks": cipher_blocks, "steps_truncated": len(raw_bytes) > MAX_STEPS,
        },
    }


def _decrypt_rsa(text: str, n: int, d: int) -> Dict[str, Any]:
    tokens = [t for t in re.split(r"[\s,;]+", text.strip()) if t]
    if not tokens or not all(re.fullmatch(r"\d+", t) for t in tokens):
        raise ValueError("RSA decryption expects space-separated non-negative integer blocks.")
    decrypted_bytes = bytearray()
    steps: List[Dict[str, Any]] = []
    for idx, tok in enumerate(tokens):
        c = int(tok)
        if c >= n:
            raise ValueError(f"Cipher block {c} must be strictly less than modulus n = {n}.")
        m = pow(c, d, n)
        if m > 255:
            raise ValueError(f"Decrypted value {m} exceeds byte range (0-255). Verify private key (d={d}, n={n}).")
        decrypted_bytes.append(m)
        if len(steps) < MAX_STEPS:
            ch_repr = chr(m) if 32 <= m <= 126 else f"0x{m:02X}"
            steps.append({"index": idx + 1, "c": c, "m": m, "char": ch_repr, "formula": f"{c}^{d} mod {n} = {m}"})
    plain_bytes = bytes(decrypted_bytes)
    result = decode_strict_utf8(plain_bytes, hint="Verify the private key (d, n).")
    return {
        "result": result,
        "hex": plain_bytes.hex(),
        "output_bytes": plain_bytes,
        "steps": steps,
        "extra": {"n": n, "d": d, "block_count": len(tokens), "steps_truncated": len(tokens) > MAX_STEPS},
    }


def process_rsa(text: str, mode: str = "encrypt", params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Encrypt or decrypt UTF-8 text byte-by-byte using textbook RSA."""
    params = params or {}
    n = _validate_rsa_input(text, params)
    if mode == "encrypt":
        return _encrypt_rsa(text, n, _parse_int_param(params, "e", 17))
    return _decrypt_rsa(text, n, _parse_int_param(params, "d", 2753))
