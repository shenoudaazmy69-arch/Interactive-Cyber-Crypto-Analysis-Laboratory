"""Cryptographic metrics: Avalanche (baseline only), byte correlation, and key sensitivity."""

import base64
import binascii
import math
from collections import Counter
from typing import Optional, Dict, Any

MIN_CORRELATION_BYTES = 64


def _to_bytes(text: str) -> bytes:
    """Convert text string to UTF-8 bytes."""
    return (text or "").encode("utf-8", errors="replace")


def _smart_decode_output(text: str, algo_id: str = "") -> bytes:
    """Decode Hex or Base64 output to raw bytes when applicable (DES, AES, Hashing)."""
    cleaned = (text or "").strip()
    if not cleaned:
        return b""
    algo = (algo_id or "").lower()
    if algo in ("des", "aes", "hash"):
        compact = cleaned.replace(" ", "")
        if len(compact) >= 16 and len(compact) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in compact):
            try:
                return bytes.fromhex(compact)
            except ValueError:
                pass
        if len(compact) >= 8 and len(compact) % 4 == 0:
            try:
                return base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError):
                pass
    return _to_bytes(cleaned)


def _shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _pearson_correlation(x_bytes: bytes, y_bytes: bytes) -> float:
    """Compute Pearson correlation coefficient between two byte sequences."""
    n = min(len(x_bytes), len(y_bytes))
    if n < 2:
        return 0.0
    xs = [float(b) for b in x_bytes[:n]]
    ys = [float(b) for b in y_bytes[:n]]
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    den_x = math.sqrt(sum((x - mean_x) ** 2 for x in xs))
    den_y = math.sqrt(sum((y - mean_y) ** 2 for y in ys))
    if den_x == 0.0 or den_y == 0.0:
        return 0.0
    return max(-1.0, min(1.0, num / (den_x * den_y)))


def _index_of_coincidence(text: str) -> float:
    """Compute Index of Coincidence over ASCII letters or raw bytes."""
    letters = [c.upper() for c in text if c.isalpha() and ord(c) < 128]
    n = len(letters)
    if n < 2:
        data = _to_bytes(text)
        bn = len(data)
        if bn < 2:
            return 0.0
        counts = Counter(data)
        return sum(c * (c - 1) for c in counts.values()) / (bn * (bn - 1))
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def bit_diff(a: bytes, b: bytes) -> Dict[str, Any]:
    """Compute bit-level Hamming distance across two byte sequences."""
    max_len = max(len(a), len(b))
    if max_len == 0:
        return {"bits_changed": 0, "total_bits": 0, "bit_diff_percent": 0.0}
    a_padded = a.ljust(max_len, b"\x00")
    b_padded = b.ljust(max_len, b"\x00")
    bits_changed = sum((ba ^ bb).bit_count() for ba, bb in zip(a_padded, b_padded))
    total_bits = max_len * 8
    percent = (bits_changed / total_bits) * 100.0 if total_bits else 0.0
    return {
        "bits_changed": bits_changed,
        "total_bits": total_bits,
        "bit_diff_percent": round(percent, 2),
    }


def _char_diff_percent(a: str, b: str) -> float:
    """Compute positional character change percentage between two strings."""
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 0.0
    a_pad = a.ljust(max_len, "\0")
    b_pad = b.ljust(max_len, "\0")
    changed = sum(1 for ca, cb in zip(a_pad, b_pad) if ca != cb)
    return round((changed / max_len) * 100.0, 2)


def _avalanche_verdict(bit_pct: float) -> tuple[str, str]:
    """Classify baseline-to-output bit diffusion percentage."""
    if bit_pct == 0:
        return "low", "identical"
    if bit_pct < 20.0:
        return "low", "low_diffusion"
    if bit_pct < 40.0:
        return "medium", "moderate_diffusion"
    return "high", ("ideal_avalanche" if 40.0 <= bit_pct <= 60.0 else "strong_transformation")


def _build_correlation_section(
    in_bytes: bytes,
    out_bytes: bytes,
    plaintext: str,
    output_text: str,
) -> Dict[str, Any]:
    """Build the plaintext-output byte correlation section with 64-byte guard."""
    sample_bytes = min(len(in_bytes), len(out_bytes))
    entropy_bits = _shannon_entropy(out_bytes)
    entropy_percent = round((entropy_bits / 8.0) * 100.0, 2) if out_bytes else 0.0
    ioc = round(_index_of_coincidence(output_text), 4)

    base = {
        "entropy_bits": round(entropy_bits, 3),
        "entropy_percent": entropy_percent,
        "index_of_coincidence": ioc,
        "input_length": len(plaintext),
        "output_length": len(output_text),
        "sample_bytes": sample_bytes,
        "min_sample_bytes": MIN_CORRELATION_BYTES,
    }

    if sample_bytes < MIN_CORRELATION_BYTES:
        return {
            **base,
            "pearson_r": None,
            "correlation_percent": None,
            "independence_percent": None,
            "verdict_available": False,
            "status": "sample_too_short",
            "reason": f"Sample too short ({sample_bytes} bytes; need at least {MIN_CORRELATION_BYTES} bytes).",
        }

    pearson_r = _pearson_correlation(in_bytes, out_bytes)
    correlation_percent = round(abs(pearson_r) * 100.0, 2)
    independence_percent = round(100.0 - correlation_percent, 2)
    if correlation_percent <= 20.0:
        relation_status = "low_correlation"
    elif correlation_percent <= 50.0:
        relation_status = "moderate_correlation"
    else:
        relation_status = "high_correlation"

    return {
        **base,
        "pearson_r": round(pearson_r, 4),
        "correlation_percent": correlation_percent,
        "independence_percent": independence_percent,
        "verdict_available": True,
        "status": relation_status,
        "reason": None,
    }


def calculate_crypto_metrics(
    plaintext: str,
    output_text: str,
    baseline_output: Optional[str] = None,
    output_bytes: Optional[bytes] = None,
    algorithm: str = "",
    key_sensitivity: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Calculate baseline-to-output Avalanche Effect, plaintext-output byte correlation,
    entropy, and optional DES/AES key sensitivity.
    """
    in_bytes = _to_bytes(plaintext)
    out_bytes = output_bytes if output_bytes is not None else _smart_decode_output(output_text, algorithm)

    if baseline_output is not None and baseline_output != "":
        compared_against = "baseline"
        base_bytes = _smart_decode_output(baseline_output, algorithm)
        bit_stats = bit_diff(base_bytes, out_bytes)
        char_percent = _char_diff_percent(baseline_output, output_text)
        avalanche_level, avalanche_status = _avalanche_verdict(bit_stats["bit_diff_percent"])
        verdict_available = True
    else:
        compared_against = "plaintext"
        bit_stats = bit_diff(in_bytes, out_bytes)
        char_percent = _char_diff_percent(plaintext, output_text)
        avalanche_level = "neutral"
        avalanche_status = "no_baseline"
        verdict_available = False

    return {
        "change_rate": {
            "compared_against": compared_against,
            "verdict_available": verdict_available,
            "bit_diff_percent": bit_stats["bit_diff_percent"],
            "char_diff_percent": char_percent,
            "bits_changed": bit_stats["bits_changed"],
            "total_bits": bit_stats["total_bits"],
            "level": avalanche_level,
            "status": avalanche_status,
        },
        "relationship": _build_correlation_section(in_bytes, out_bytes, plaintext, output_text),
        "key_sensitivity": key_sensitivity or {"available": False},
    }
