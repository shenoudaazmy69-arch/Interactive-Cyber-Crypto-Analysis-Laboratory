"""Fallback append carrier for arbitrary file types (with explicit detectability warning)."""

import struct
from ..errors import CapacityError, NoHiddenDataError
from .base import Carrier, EmbedResult

MARKER = b"CLAP"
TRAILER_SIZE = 8  # 4-byte uint32 length + 4-byte marker
MAX_TOTAL_BYTES = 20 * 1024 * 1024


class AppendCarrier(Carrier):
    """Appends the payload and a length trailer to the end of any file."""

    name = "append"

    def supports(self, cover_bytes: bytes) -> bool:
        return len(cover_bytes) > 0

    def capacity(self, cover_bytes: bytes) -> int:
        return max(0, MAX_TOTAL_BYTES - len(cover_bytes) - TRAILER_SIZE)

    def embed(self, cover_bytes: bytes, payload: bytes) -> EmbedResult:
        cap = self.capacity(cover_bytes)
        if len(payload) > cap:
            raise CapacityError(
                f"Secret ({len(payload)} bytes) exceeds the 20 MB limit ({cap} bytes available)."
            )
        trailer = struct.pack(">I", len(payload)) + MARKER
        return EmbedResult(
            data=cover_bytes + payload + trailer,
            mime_type="application/octet-stream",
            extension="",
            carrier=self.name,
            warnings=[
                "Append method is easy to detect (extra bytes after EOF) and is lost if the file is re-saved."
            ],
        )

    def extract(self, stego_bytes: bytes) -> bytes:
        if len(stego_bytes) < TRAILER_SIZE or stego_bytes[-4:] != MARKER:
            raise NoHiddenDataError("No hidden Crypto Lab payload found in this file.")
        payload_len = struct.unpack(">I", stego_bytes[-TRAILER_SIZE:-4])[0]
        start = len(stego_bytes) - TRAILER_SIZE - payload_len
        if payload_len == 0 or start < 0:
            raise NoHiddenDataError("No hidden Crypto Lab payload found in this file.")
        return stego_bytes[start : start + payload_len]
