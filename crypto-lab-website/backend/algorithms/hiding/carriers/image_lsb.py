"""Image LSB carrier (PNG, BMP, and JPEG converted to lossless PNG output)."""

import io
import struct
from typing import Any, Dict, List, Optional, Tuple
from PIL import Image
from ..errors import CapacityError, NoHiddenDataError, UnsupportedCoverError
from .base import Carrier, EmbedResult

LENGTH_PREFIX_BYTES = 4


def _detect_image_format(cover_bytes: bytes) -> Optional[str]:
    if cover_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if cover_bytes.startswith(b"BM"):
        return "bmp"
    if cover_bytes.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    return None


def _open_rgb_image(cover_bytes: bytes) -> Tuple[Image.Image, str]:
    fmt = _detect_image_format(cover_bytes)
    if fmt is None:
        raise UnsupportedCoverError("Unsupported image format. Provide PNG, BMP, or JPEG.")
    try:
        img = Image.open(io.BytesIO(cover_bytes))
        return img.convert("RGB"), fmt
    except Exception as exc:
        raise UnsupportedCoverError("Could not read image cover file.") from exc


def _bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def _bits_to_bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        out.append(val)
    return bytes(out)


class ImageLsbCarrier(Carrier):
    """Embeds data inside the least significant bit of RGB channels."""

    name = "image_lsb"

    def supports(self, cover_bytes: bytes) -> bool:
        return _detect_image_format(cover_bytes) is not None

    def capacity(self, cover_bytes: bytes) -> int:
        img, _ = _open_rgb_image(cover_bytes)
        total_bits = img.width * img.height * 3
        return max(0, (total_bits // 8) - LENGTH_PREFIX_BYTES)

    def embed(self, cover_bytes: bytes, payload: bytes) -> EmbedResult:
        img, fmt = _open_rgb_image(cover_bytes)
        max_cap = max(0, ((img.width * img.height * 3) // 8) - LENGTH_PREFIX_BYTES)
        if len(payload) > max_cap:
            raise CapacityError(
                f"Secret ({len(payload)} bytes) exceeds image capacity ({max_cap} bytes). "
                "Use a larger image or a smaller secret file."
            )

        raw = struct.pack(">I", len(payload)) + payload
        bits = _bytes_to_bits(raw)
        channels = bytearray(img.tobytes())
        sample_bits: List[Dict[str, Any]] = []

        for idx, bit in enumerate(bits):
            before = channels[idx]
            after = (before & 0xFE) | bit
            channels[idx] = after
            if len(sample_bits) < 12:
                sample_bits.append({
                    "index": idx,
                    "channel": ("R", "G", "B")[idx % 3],
                    "before": before,
                    "after": after,
                    "before_bin": f"{before:08b}",
                    "after_bin": f"{after:08b}",
                    "bit": bit,
                })

        stego_img = Image.frombytes("RGB", img.size, bytes(channels))
        out_fmt = "BMP" if fmt == "bmp" else "PNG"
        out_buf = io.BytesIO()
        stego_img.save(out_buf, format=out_fmt)

        warnings: List[str] = []
        converted_from = None
        if fmt == "jpeg":
            converted_from = "jpeg"
            warnings.append("JPEG cover was converted to lossless PNG so hidden LSB data is preserved.")

        return EmbedResult(
            data=out_buf.getvalue(),
            mime_type="image/bmp" if out_fmt == "BMP" else "image/png",
            extension=".bmp" if out_fmt == "BMP" else ".png",
            carrier=self.name,
            converted_from=converted_from,
            warnings=warnings,
            sample_bits=sample_bits,
        )

    def extract(self, stego_bytes: bytes) -> bytes:
        img, _ = _open_rgb_image(stego_bytes)
        channels = img.tobytes()
        header_bits = [channels[i] & 1 for i in range(LENGTH_PREFIX_BYTES * 8)]
        payload_len = struct.unpack(">I", _bits_to_bytes(header_bits))[0]
        max_cap = max(0, (len(channels) // 8) - LENGTH_PREFIX_BYTES)
        if payload_len == 0 or payload_len > max_cap:
            raise NoHiddenDataError("No hidden Crypto Lab payload found in this image.")
        start = LENGTH_PREFIX_BYTES * 8
        end = start + payload_len * 8
        data_bits = [channels[i] & 1 for i in range(start, end)]
        return _bits_to_bytes(data_bits)
