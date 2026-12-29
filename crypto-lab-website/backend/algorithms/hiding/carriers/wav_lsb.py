"""WAV PCM LSB steganography carrier."""

import io
import struct
import wave
from typing import Any, Dict, List, Tuple
from ..errors import CapacityError, NoHiddenDataError, UnsupportedCoverError
from .base import Carrier, EmbedResult

LENGTH_PREFIX_BYTES = 4


def _is_wav_signature(cover_bytes: bytes) -> bool:
    return len(cover_bytes) >= 12 and cover_bytes[:4] == b"RIFF" and cover_bytes[8:12] == b"WAVE"


def _read_wav(cover_bytes: bytes) -> Tuple[wave._wave_params, bytearray]:
    if not _is_wav_signature(cover_bytes):
        raise UnsupportedCoverError("Cover file is not a valid WAV audio file.")
    try:
        with wave.open(io.BytesIO(cover_bytes), "rb") as wf:
            params = wf.getparams()
            if params.comptype != "NONE":
                raise UnsupportedCoverError("Only uncompressed PCM WAV files are supported.")
            if params.sampwidth not in (1, 2, 3, 4):
                raise UnsupportedCoverError(f"Unsupported WAV sample width: {params.sampwidth} bytes.")
            frames = bytearray(wf.readframes(params.nframes))
            return params, frames
    except UnsupportedCoverError:
        raise
    except Exception as exc:
        raise UnsupportedCoverError("Could not parse WAV PCM stream.") from exc


def _bytes_to_bits(data: bytes) -> List[int]:
    return [(b >> s) & 1 for b in data for s in range(7, -1, -1)]


def _bits_to_bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        out.append(val)
    return bytes(out)


class WavLsbCarrier(Carrier):
    """Embeds data inside the least significant byte's LSB of each PCM sample."""

    name = "wav_lsb"

    def supports(self, cover_bytes: bytes) -> bool:
        return _is_wav_signature(cover_bytes)

    def capacity(self, cover_bytes: bytes) -> int:
        params, frames = _read_wav(cover_bytes)
        total_samples = len(frames) // params.sampwidth
        return max(0, (total_samples // 8) - LENGTH_PREFIX_BYTES)

    def embed(self, cover_bytes: bytes, payload: bytes) -> EmbedResult:
        params, frames = _read_wav(cover_bytes)
        step = params.sampwidth
        total_samples = len(frames) // step
        max_cap = max(0, (total_samples // 8) - LENGTH_PREFIX_BYTES)
        if len(payload) > max_cap:
            raise CapacityError(
                f"Secret ({len(payload)} bytes) exceeds WAV PCM capacity ({max_cap} bytes). "
                "Use a longer/higher-sample-rate WAV file or a smaller secret."
            )

        bits = _bytes_to_bits(struct.pack(">I", len(payload)) + payload)
        sample_bits: List[Dict[str, Any]] = []
        for idx, bit in enumerate(bits):
            byte_pos = idx * step  # LSB byte in little-endian PCM
            before = frames[byte_pos]
            after = (before & 0xFE) | bit
            frames[byte_pos] = after
            if len(sample_bits) < 12:
                sample_bits.append({
                    "index": idx,
                    "channel": f"S{idx}",
                    "before": before,
                    "after": after,
                    "before_bin": f"{before:08b}",
                    "after_bin": f"{after:08b}",
                    "bit": bit,
                })

        out_buf = io.BytesIO()
        with wave.open(out_buf, "wb") as wf:
            wf.setparams(params)
            wf.writeframes(bytes(frames))

        return EmbedResult(
            data=out_buf.getvalue(),
            mime_type="audio/wav",
            extension=".wav",
            carrier=self.name,
            sample_bits=sample_bits,
        )

    def extract(self, stego_bytes: bytes) -> bytes:
        params, frames = _read_wav(stego_bytes)
        step = params.sampwidth
        total_samples = len(frames) // step
        if total_samples < LENGTH_PREFIX_BYTES * 8:
            raise NoHiddenDataError("No hidden Crypto Lab payload found in this WAV file.")
        header_bits = [frames[i * step] & 1 for i in range(LENGTH_PREFIX_BYTES * 8)]
        payload_len = struct.unpack(">I", _bits_to_bytes(header_bits))[0]
        max_cap = max(0, (total_samples // 8) - LENGTH_PREFIX_BYTES)
        if payload_len == 0 or payload_len > max_cap:
            raise NoHiddenDataError("No hidden Crypto Lab payload found in this WAV file.")
        start = LENGTH_PREFIX_BYTES * 8
        data_bits = [frames[(start + i) * step] & 1 for i in range(payload_len * 8)]
        return _bits_to_bytes(data_bits)
