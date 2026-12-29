"""Caesar Cipher implementation split into validation, key parsing, op, and step building."""

from typing import Dict, Any, List, Tuple

MAX_STEPS = 60


def _validate_input(text: str) -> str:
    if text is None or text == "":
        raise ValueError("Input text cannot be empty.")
    return text


def _parse_shift(params: Dict[str, Any]) -> int:
    try:
        return int(params.get("shift", 3))
    except (TypeError, ValueError):
        raise ValueError("Shift key must be an integer.")


def _shift_char(ch: str, applied_shift: int) -> Tuple[str, int | None, int | None, bool]:
    if "A" <= ch <= "Z" or "a" <= ch <= "z":
        base = ord("A") if ch.isupper() else ord("a")
        original_pos = ord(ch) - base
        new_pos = (original_pos + applied_shift) % 26
        return chr(base + new_pos), original_pos, new_pos, True
    return ch, None, None, False


def _build_step(idx: int, ch: str, new_ch: str, orig: int | None, new_pos: int | None, is_alpha: bool, eff_shift: int, mode: str) -> Dict[str, Any]:
    if not is_alpha:
        return {
            "index": idx,
            "input_char": ch,
            "output_char": ch,
            "original_pos": None,
            "new_pos": None,
            "shift": eff_shift,
            "formula": "Non-alphabetic (unchanged)",
            "is_alpha": False,
        }
    op_sign = "+" if mode == "encrypt" else "-"
    return {
        "index": idx,
        "input_char": ch,
        "output_char": new_ch,
        "original_pos": orig,
        "new_pos": new_pos,
        "shift": eff_shift,
        "formula": f"({orig} {op_sign} {eff_shift}) mod 26 = {new_pos}",
        "is_alpha": True,
    }


def _run_caesar_op(text: str, mode: str, effective_shift: int) -> Tuple[str, List[Dict[str, Any]]]:
    direction = 1 if mode == "encrypt" else -1
    applied_shift = (effective_shift * direction) % 26
    output_chars: List[str] = []
    steps: List[Dict[str, Any]] = []
    for idx, ch in enumerate(text):
        new_ch, orig, new_pos, is_alpha = _shift_char(ch, applied_shift)
        output_chars.append(new_ch)
        if len(steps) < MAX_STEPS:
            steps.append(_build_step(idx, ch, new_ch, orig, new_pos, is_alpha, effective_shift, mode))
    return "".join(output_chars), steps


def process_caesar(text: str, mode: str = "encrypt", params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Encrypt or decrypt text using the Caesar Cipher."""
    params = params or {}
    validated_text = _validate_input(text)
    raw_shift = _parse_shift(params)
    effective_shift = raw_shift % 26
    applied_shift = (effective_shift * (1 if mode == "encrypt" else -1)) % 26
    result, steps = _run_caesar_op(validated_text, mode, effective_shift)
    out_bytes = result.encode("utf-8")
    return {
        "result": result,
        "hex": out_bytes.hex(),
        "output_bytes": out_bytes,
        "steps": steps,
        "extra": {
            "raw_shift": raw_shift,
            "effective_shift": effective_shift,
            "applied_shift": applied_shift,
            "total_chars": len(validated_text),
            "steps_truncated": len(validated_text) > MAX_STEPS,
        },
    }
