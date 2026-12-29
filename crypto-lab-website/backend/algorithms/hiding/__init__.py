"""Carrier registry and dispatcher for Information Hiding (steganography)."""

from typing import Dict, List
from .carriers import AppendCarrier, Carrier, ImageLsbCarrier, PdfCarrier, WavLsbCarrier
from .errors import UnsupportedCoverError

CARRIER_HANDLERS: Dict[str, Carrier] = {
    "image_lsb": ImageLsbCarrier(),
    "wav_lsb": WavLsbCarrier(),
    "pdf": PdfCarrier(),
    "append": AppendCarrier(),
}

CARRIER_ORDER: List[str] = ["image_lsb", "wav_lsb", "pdf", "append"]


def select_carrier(cover_bytes: bytes) -> Carrier:
    """Detect the matching carrier strictly by file signature (magic bytes)."""
    if not cover_bytes:
        raise UnsupportedCoverError("Cover file is empty.")
    for name in CARRIER_ORDER:
        carrier = CARRIER_HANDLERS[name]
        if carrier.supports(cover_bytes):
            return carrier
    raise UnsupportedCoverError("Unsupported cover file.")
