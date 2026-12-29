"""Abstract Carrier interface for all steganography carriers."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class EmbedResult:
    data: bytes
    mime_type: str
    extension: str
    carrier: str
    converted_from: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
    sample_bits: List[Dict[str, Any]] = field(default_factory=list)


class Carrier(ABC):
    """Unified contract implemented identically by every hiding carrier."""

    name: str = "base"

    @abstractmethod
    def supports(self, cover_bytes: bytes) -> bool:
        """Return True if this carrier recognizes the cover file by its magic bytes."""

    @abstractmethod
    def capacity(self, cover_bytes: bytes) -> int:
        """Return maximum payload size in bytes that can be embedded in cover_bytes."""

    @abstractmethod
    def embed(self, cover_bytes: bytes, payload: bytes) -> EmbedResult:
        """Embed payload bytes into cover_bytes and return an EmbedResult."""

    @abstractmethod
    def extract(self, stego_bytes: bytes) -> bytes:
        """Extract and return raw embedded payload bytes from stego_bytes."""
