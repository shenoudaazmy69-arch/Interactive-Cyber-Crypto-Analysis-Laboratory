"""Binary payload framing: magic | version | flags | salt | nonce | length | body | tag."""

import os
import re
import struct
from dataclasses import dataclass
from typing import Optional
from .crypto import NONCE_LEN, SALT_LEN, TAG_LEN, decrypt_body, encrypt_body
from .errors import NoHiddenDataError, StegoAuthError

MAGIC = b"CLST"
VERSION = 1
FLAG_ENCRYPTED = 0x01
HEADER_FMT = f">4sBB{SALT_LEN}s{NONCE_LEN}sI"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
OVERHEAD_BYTES = HEADER_SIZE + TAG_LEN
TYPE_TEXT = 0
TYPE_FILE = 1


@dataclass
class SecretItem:
    secret_type: str  # "text" or "file"
    name: str
    mime_type: str
    data: bytes
    encrypted: bool = False


def sanitize_filename(raw_name: str, fallback: str = "extracted.bin") -> str:
    """Strip directory traversal, control chars, and unsafe characters from filenames."""
    base = (raw_name or "").replace("\\", "/").split("/")[-1]
    base = re.sub(r"[\x00-\x1f\x7f<>:\"|?*]", "", base).strip().lstrip(".")
    if not base:
        return fallback
    if len(base) > 120:
        stem, dot, ext = base.rpartition(".")
        if dot and len(ext) <= 12:
            base = f"{stem[:119 - len(ext)]}.{ext}"
        else:
            base = base[:120]
    return base


def _pack_body(item: SecretItem) -> bytes:
    type_byte = TYPE_TEXT if item.secret_type == "text" else TYPE_FILE
    safe_name = sanitize_filename(item.name, "message.txt" if type_byte == TYPE_TEXT else "secret.bin")
    name_bytes = safe_name.encode("utf-8")[:65535]
    mime_bytes = (item.mime_type or "application/octet-stream").encode("ascii", errors="ignore")[:255]
    return (
        struct.pack(">BH", type_byte, len(name_bytes))
        + name_bytes
        + struct.pack(">B", len(mime_bytes))
        + mime_bytes
        + struct.pack(">I", len(item.data))
        + item.data
    )


def _unpack_body(body: bytes, encrypted: bool) -> SecretItem:
    try:
        if len(body) < 3:
            raise ValueError("Truncated body header.")
        type_byte, name_len = struct.unpack_from(">BH", body, 0)
        offset = 3
        name_bytes = body[offset : offset + name_len]
        offset += name_len
        mime_len = body[offset]
        offset += 1
        mime_bytes = body[offset : offset + mime_len]
        offset += mime_len
        data_len = struct.unpack_from(">I", body, offset)[0]
        offset += 4
        if offset + data_len != len(body):
            raise ValueError("Body length mismatch.")
        data = body[offset : offset + data_len]
        fallback = "message.txt" if type_byte == TYPE_TEXT else "extracted.bin"
        return SecretItem(
            secret_type="text" if type_byte == TYPE_TEXT else "file",
            name=sanitize_filename(name_bytes.decode("utf-8"), fallback),
            mime_type=mime_bytes.decode("ascii", errors="ignore") or "application/octet-stream",
            data=data,
            encrypted=encrypted,
        )
    except Exception as exc:
        raise StegoAuthError("Wrong password or corrupted/tampered hidden data.") from exc


def pack_payload(item: SecretItem, password: Optional[str] = None) -> bytes:
    """Serialize (and optionally AES-256-GCM encrypt) a SecretItem into a payload frame."""
    body_plain = _pack_body(item)
    if password:
        flags = FLAG_ENCRYPTED
        salt, nonce, body_out, tag = encrypt_body(body_plain, password)
    else:
        flags = 0
        salt = b"\x00" * SALT_LEN
        nonce = b"\x00" * NONCE_LEN
        body_out = body_plain
        tag = b"\x00" * TAG_LEN
    header = struct.pack(HEADER_FMT, MAGIC, VERSION, flags, salt, nonce, len(body_out))
    return header + body_out + tag


def unpack_payload(raw_payload: bytes, password: Optional[str] = None) -> SecretItem:
    """Parse (and decrypt if flagged) a binary payload frame into a SecretItem."""
    if len(raw_payload) < OVERHEAD_BYTES:
        raise NoHiddenDataError("No hidden Crypto Lab payload found in this file.")
    magic, version, flags, salt, nonce, body_len = struct.unpack_from(HEADER_FMT, raw_payload, 0)
    if magic != MAGIC or version != VERSION:
        raise NoHiddenDataError("No hidden Crypto Lab payload found in this file.")
    expected_total = HEADER_SIZE + body_len + TAG_LEN
    if len(raw_payload) != expected_total:
        raise StegoAuthError("Wrong password or corrupted/tampered hidden data.")
    body = raw_payload[HEADER_SIZE : HEADER_SIZE + body_len]
    tag = raw_payload[HEADER_SIZE + body_len : expected_total]
    encrypted = bool(flags & FLAG_ENCRYPTED)
    if encrypted:
        if not password:
            raise StegoAuthError("This file contains password-protected data. Please enter the password.")
        body = decrypt_body(body, password, salt, nonce, tag)
    return _unpack_body(body, encrypted=encrypted)


def estimate_payload_size(data_len: int, name: str, mime_type: str) -> int:
    """Return exact packed payload size in bytes for capacity checks."""
    safe_name_len = len(sanitize_filename(name).encode("utf-8")[:65535])
    mime_len = len((mime_type or "application/octet-stream").encode("ascii", errors="ignore")[:255])
    return OVERHEAD_BYTES + 3 + safe_name_len + 1 + mime_len + 4 + data_len
