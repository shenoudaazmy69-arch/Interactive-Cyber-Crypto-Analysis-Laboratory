"""Orchestration service for Information Hiding (in-memory only, 20 MB limit)."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from . import select_carrier
from .carriers.base import EmbedResult
from .errors import CapacityError, StegoError
from .payload import (
    OVERHEAD_BYTES,
    SecretItem,
    estimate_payload_size,
    pack_payload,
    sanitize_filename,
    unpack_payload,
)

MAX_FILE_BYTES = 20 * 1024 * 1024


@dataclass
class HideOutput:
    embed_result: EmbedResult
    output_filename: str
    payload_bytes: int
    capacity_bytes: int
    encrypted: bool
    steps: List[Dict[str, Any]]
    warnings: List[str]


def _check_size_limit(data: bytes, label: str) -> None:
    if not data:
        raise StegoError(f"{label} cannot be empty.")
    if len(data) > MAX_FILE_BYTES:
        raise StegoError(f"{label} exceeds the 20 MB limit.")


def _output_filename(cover_name: str, ext: str, carrier_name: str) -> str:
    safe_cover = sanitize_filename(cover_name, "cover")
    stem, dot, orig_ext = safe_cover.rpartition(".")
    base = stem if dot and orig_ext else safe_cover
    if carrier_name == "append":
        return f"{base}_stego{dot + orig_ext if dot and orig_ext else ''}"
    return f"{base}_stego{ext}"


def check_capacity(cover_bytes: bytes, cover_name: str = "") -> Dict[str, Any]:
    """Inspect a cover file by magic bytes and report its carrier and byte capacity."""
    _check_size_limit(cover_bytes, "Cover file")
    carrier = select_carrier(cover_bytes)
    raw_cap = carrier.capacity(cover_bytes)
    usable_cap = max(0, raw_cap - OVERHEAD_BYTES)
    warnings: List[str] = []
    converted_to = None
    if carrier.name == "image_lsb" and cover_bytes.startswith(b"\xff\xd8\xff"):
        converted_to = "png"
        warnings.append("JPEG cover will be converted to lossless PNG so hidden LSB data is preserved.")
    elif carrier.name == "append":
        warnings.append("Append method is easy to detect (extra bytes after EOF) and is lost if the file is re-saved.")
    return {
        "carrier": carrier.name,
        "cover_name": sanitize_filename(cover_name, "cover"),
        "cover_bytes": len(cover_bytes),
        "capacity_bytes": raw_cap,
        "usable_secret_bytes": usable_cap,
        "overhead_bytes": OVERHEAD_BYTES,
        "converted_to": converted_to,
        "warnings": warnings,
    }


def hide_secret(
    cover_bytes: bytes,
    cover_name: str,
    secret_item: SecretItem,
    password: Optional[str] = None,
) -> HideOutput:
    """Pack, optionally encrypt, verify capacity, and embed a secret into a cover file."""
    _check_size_limit(cover_bytes, "Cover file")
    _check_size_limit(secret_item.data, "Secret")
    carrier = select_carrier(cover_bytes)
    cap = carrier.capacity(cover_bytes)

    estimated = estimate_payload_size(len(secret_item.data), secret_item.name, secret_item.mime_type)
    if estimated > cap:
        raise CapacityError(
            f"Secret payload ({estimated} bytes including metadata/header) exceeds "
            f"{carrier.name} capacity ({cap} bytes). Use a larger cover or smaller secret."
        )

    password_clean = (password or "").strip() or None
    payload = pack_payload(secret_item, password=password_clean)
    embed_result = carrier.embed(cover_bytes, payload)

    warnings = list(embed_result.warnings)
    if not password_clean:
        warnings.append("No password provided: content is hidden, NOT encrypted or protected.")

    steps = [
        {"stage": "pack", "label": "Pack metadata & secret", "detail": f"{len(secret_item.data)} B data → frame with CLST header"},
        {
            "stage": "encrypt",
            "label": "AES-256-GCM + scrypt" if password_clean else "Unencrypted (no password)",
            "detail": f"Final payload: {len(payload)} B (cap: {cap} B)",
        },
        {
            "stage": "embed",
            "label": f"Embed via {carrier.name}",
            "detail": f"Output: {len(embed_result.data)} B ({embed_result.extension or 'original ext'})",
        },
    ]

    return HideOutput(
        embed_result=embed_result,
        output_filename=_output_filename(cover_name, embed_result.extension, carrier.name),
        payload_bytes=len(payload),
        capacity_bytes=cap,
        encrypted=bool(password_clean),
        steps=steps,
        warnings=warnings,
    )


def extract_secret(stego_bytes: bytes, password: Optional[str] = None) -> tuple[SecretItem, str]:
    """Detect carrier by signature, extract raw payload, and unpack/decrypt it."""
    _check_size_limit(stego_bytes, "Stego file")
    carrier = select_carrier(stego_bytes)
    raw_payload = carrier.extract(stego_bytes)
    password_clean = (password or "").strip() or None
    item = unpack_payload(raw_payload, password=password_clean)
    return item, carrier.name
