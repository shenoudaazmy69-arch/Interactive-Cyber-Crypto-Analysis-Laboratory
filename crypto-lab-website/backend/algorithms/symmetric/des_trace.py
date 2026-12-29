"""Real FIPS 46-3 DES bit-level trace: IP, PC-1, shifts, PC-2, E, S-boxes, P, FP."""

from typing import Dict, Any, List, Tuple

IP_TABLE = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

FP_TABLE = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
)

PC1_TABLE = (
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
)

PC2_TABLE = (
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

SHIFT_SCHEDULE = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)

E_TABLE = (
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

P_TABLE = (
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
)

S_BOXES = (
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)


def _permute(value: int, table: Tuple[int, ...], in_bits: int) -> int:
    """Apply a 1-indexed DES bit permutation table."""
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _rotl28(value: int, shifts: int) -> int:
    """Left-rotate a 28-bit integer."""
    return ((value << shifts) | (value >> (28 - shifts))) & 0x0FFFFFFF


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two equal-length byte sequences."""
    return bytes(x ^ y for x, y in zip(a, b))


def generate_subkeys(key8: bytes) -> Tuple[int, List[int]]:
    """Compute PC-1 56-bit key and the 16 48-bit round subkeys."""
    key_int = int.from_bytes(key8, "big")
    permuted = _permute(key_int, PC1_TABLE, 64)
    c = (permuted >> 28) & 0x0FFFFFFF
    d = permuted & 0x0FFFFFFF
    subkeys: List[int] = []
    for shift in SHIFT_SCHEDULE:
        c = _rotl28(c, shift)
        d = _rotl28(d, shift)
        subkeys.append(_permute((c << 28) | d, PC2_TABLE, 56))
    return permuted, subkeys


def _sbox_substitute(value48: int) -> int:
    """Pass a 48-bit value through all 8 DES S-boxes to produce 32 bits."""
    out = 0
    for i in range(8):
        chunk = (value48 >> (42 - i * 6)) & 0x3F
        row = ((chunk >> 5) << 1) | (chunk & 1)
        col = (chunk >> 1) & 0x0F
        out = (out << 4) | S_BOXES[i][row][col]
    return out


def _feistel_step(right: int, subkey: int) -> Dict[str, int]:
    """Run one DES Feistel function f(R, K): expansion E, XOR K, S-boxes, P."""
    expanded = _permute(right, E_TABLE, 32)
    sbox_in = expanded ^ subkey
    sbox_out = _sbox_substitute(sbox_in)
    p_out = _permute(sbox_out, P_TABLE, 32)
    return {
        "expanded": expanded,
        "sbox_in": sbox_in,
        "sbox_out": sbox_out,
        "f_out": p_out,
    }


def trace_des_block(
    block8: bytes,
    key8: bytes,
    mode: str,
    iv8: bytes = None,
) -> Dict[str, Any]:
    """Trace one 64-bit block through real DES (ECB or CBC first-block XOR)."""
    is_cbc = iv8 is not None
    raw_input_hex = block8.hex().upper()
    cbc_xor_before_hex = None
    working_block = block8

    if is_cbc and mode == "encrypt":
        working_block = _xor_bytes(block8, iv8)
        cbc_xor_before_hex = working_block.hex().upper()

    pc1_val, enc_subkeys = generate_subkeys(key8)
    subkeys = enc_subkeys if mode == "encrypt" else list(reversed(enc_subkeys))

    ip_val = _permute(int.from_bytes(working_block, "big"), IP_TABLE, 64)
    left = (ip_val >> 32) & 0xFFFFFFFF
    right = ip_val & 0xFFFFFFFF

    rounds: List[Dict[str, Any]] = []
    for step_num, subkey in enumerate(subkeys, start=1):
        round_num = step_num if mode == "encrypt" else 17 - step_num
        f_data = _feistel_step(right, subkey)
        new_left = right
        new_right = left ^ f_data["f_out"]
        rounds.append({
            "round": round_num,
            "step": step_num,
            "subkey_hex": f"{subkey:012X}",
            "expanded_hex": f"{f_data['expanded']:012X}",
            "sbox_in_hex": f"{f_data['sbox_in']:012X}",
            "sbox_out_hex": f"{f_data['sbox_out']:08X}",
            "f_out_hex": f"{f_data['f_out']:08X}",
            "left_hex": f"{new_left:08X}",
            "right_hex": f"{new_right:08X}",
        })
        left, right = new_left, new_right

    preoutput = (right << 32) | left
    fp_val = _permute(preoutput, FP_TABLE, 64)
    post_rounds_bytes = fp_val.to_bytes(8, "big")
    cbc_xor_after_hex = None
    final_bytes = post_rounds_bytes

    if is_cbc and mode == "decrypt":
        final_bytes = _xor_bytes(post_rounds_bytes, iv8)
        cbc_xor_after_hex = final_bytes.hex().upper()

    return {
        "rounds": rounds,
        "trace": {
            "raw_input_hex": raw_input_hex,
            "iv_hex": iv8.hex().upper() if is_cbc else None,
            "cbc_xor_before_hex": cbc_xor_before_hex,
            "pc1_hex": f"{pc1_val:014X}",
            "ip_hex": f"{ip_val:016X}",
            "preoutput_hex": f"{preoutput:016X}",
            "fp_hex": post_rounds_bytes.hex().upper(),
            "cbc_xor_after_hex": cbc_xor_after_hex,
            "final_block_hex": final_bytes.hex().upper(),
        },
    }
