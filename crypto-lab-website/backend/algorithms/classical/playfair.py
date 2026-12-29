"""Playfair Cipher implementation with public build_matrix helper."""

import re
from typing import Dict, Any, List, Tuple


def _validate_input(text: str) -> str:
    if not text or not text.strip():
        raise ValueError("Input text cannot be empty.")
    return text


def _parse_key(params: Dict[str, Any]) -> str:
    key = str(params.get("key", "MONARCHY")).strip()
    if not key:
        raise ValueError("Keyword cannot be empty.")
    return key


def build_matrix(key: str) -> Tuple[List[List[str]], Dict[str, Tuple[int, int]]]:
    """Build the 5x5 Playfair matrix merging I and J."""
    cleaned_key = re.sub(r"[^A-Za-z]", "", key or "MONARCHY").upper().replace("J", "I") or "MONARCHY"
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    seen = set()
    sequence: List[str] = []
    for ch in cleaned_key + alphabet:
        if ch not in seen:
            seen.add(ch)
            sequence.append(ch)
    matrix = [sequence[r * 5 : (r + 1) * 5] for r in range(5)]
    positions = {matrix[r][c]: (r, c) for r in range(5) for c in range(5)}
    return matrix, positions


def _prepare_digraphs(text: str, mode: str) -> List[Tuple[str, str]]:
    """Clean text and split into Playfair digraph pairs."""
    cleaned = re.sub(r"[^A-Za-z]", "", text).upper().replace("J", "I")
    if not cleaned:
        raise ValueError("Playfair Cipher requires at least one English alphabet letter (A-Z).")
    if mode == "decrypt":
        if len(cleaned) % 2 != 0:
            cleaned += "X"
        return [(cleaned[i], cleaned[i + 1]) for i in range(0, len(cleaned), 2)]

    pairs: List[Tuple[str, str]] = []
    i = 0
    while i < len(cleaned):
        a = cleaned[i]
        b = cleaned[i + 1] if i + 1 < len(cleaned) else None
        if b is not None and a != b:
            pairs.append((a, b))
            i += 2
        else:
            pairs.append((a, "Q" if a == "X" else "X"))
            i += 1
    return pairs


def _transform_pair(
    matrix: List[List[str]],
    pos: Dict[str, Tuple[int, int]],
    a: str,
    b: str,
    shift: int,
) -> Tuple[str, str, List[List[int]], List[List[int]]]:
    ra, ca = pos[a]
    rb, cb = pos[b]
    if ra == rb:
        rule, na, nb = "same_row", matrix[ra][(ca + shift) % 5], matrix[rb][(cb + shift) % 5]
    elif ca == cb:
        rule, na, nb = "same_col", matrix[(ra + shift) % 5][ca], matrix[(rb + shift) % 5][cb]
    else:
        rule, na, nb = "rectangle", matrix[ra][cb], matrix[rb][ca]
    return f"{na}{nb}", rule, [[ra, ca], [rb, cb]], [list(pos[na]), list(pos[nb])]


def process_playfair(text: str, mode: str = "encrypt", params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Encrypt or decrypt using the Playfair 5x5 digraph substitution cipher."""
    params = params or {}
    validated_text = _validate_input(text)
    key = _parse_key(params)
    matrix, pos = build_matrix(key)
    pairs = _prepare_digraphs(validated_text, mode)
    shift = 1 if mode == "encrypt" else -1

    result_pairs: List[str] = []
    steps: List[Dict[str, Any]] = []
    for idx, (a, b) in enumerate(pairs):
        out_pair, rule, coords_in, coords_out = _transform_pair(matrix, pos, a, b, shift)
        result_pairs.append(out_pair)
        steps.append({
            "pair_index": idx + 1,
            "input_pair": f"{a}{b}",
            "output_pair": out_pair,
            "rule": rule,
            "coords_in": coords_in,
            "coords_out": coords_out,
        })

    result = "".join(result_pairs)
    out_bytes = result.encode("utf-8")
    return {
        "result": result,
        "hex": out_bytes.hex(),
        "output_bytes": out_bytes,
        "steps": steps,
        "extra": {
            "matrix": matrix,
            "cleaned_key": re.sub(r"[^A-Za-z]", "", key).upper().replace("J", "I") or "MONARCHY",
            "pairs_input": [f"{a}{b}" for a, b in pairs],
            "pairs_output": result_pairs,
            "spaced_result": " ".join(result_pairs),
        },
    }
