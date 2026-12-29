"""PDF embedded-stream carrier using pypdf (keeps the PDF valid and readable)."""

import io
from pypdf import PdfReader, PdfWriter
from ..errors import CapacityError, NoHiddenDataError, UnsupportedCoverError
from .base import Carrier, EmbedResult

ATTACHMENT_NAME = ".cryptolab_stream.bin"
MAX_TOTAL_BYTES = 20 * 1024 * 1024


def _is_pdf_signature(cover_bytes: bytes) -> bool:
    return b"%PDF-" in cover_bytes[:1024]


class PdfCarrier(Carrier):
    """Stores the hidden payload as an embedded file stream inside the PDF."""

    name = "pdf"

    def supports(self, cover_bytes: bytes) -> bool:
        return _is_pdf_signature(cover_bytes)

    def capacity(self, cover_bytes: bytes) -> int:
        if not _is_pdf_signature(cover_bytes):
            raise UnsupportedCoverError("Cover file is not a valid PDF document.")
        return max(0, MAX_TOTAL_BYTES - len(cover_bytes) - 4096)

    def embed(self, cover_bytes: bytes, payload: bytes) -> EmbedResult:
        cap = self.capacity(cover_bytes)
        if len(payload) > cap:
            raise CapacityError(
                f"Secret ({len(payload)} bytes) exceeds PDF upload limit ({cap} bytes available)."
            )
        try:
            reader = PdfReader(io.BytesIO(cover_bytes))
            writer = PdfWriter()
            writer.clone_document_from_reader(reader)
            writer.add_attachment(ATTACHMENT_NAME, payload)
            out_buf = io.BytesIO()
            writer.write(out_buf)
        except Exception as exc:
            raise UnsupportedCoverError("Could not process PDF cover file.") from exc

        return EmbedResult(
            data=out_buf.getvalue(),
            mime_type="application/pdf",
            extension=".pdf",
            carrier=self.name,
            warnings=["Hidden payload is stored as an embedded PDF stream; some PDF editors may strip attachments on re-save."],
        )

    def extract(self, stego_bytes: bytes) -> bytes:
        if not _is_pdf_signature(stego_bytes):
            raise UnsupportedCoverError("File is not a valid PDF document.")
        try:
            reader = PdfReader(io.BytesIO(stego_bytes))
            attachments = reader.attachments
            if ATTACHMENT_NAME not in attachments:
                raise NoHiddenDataError("No hidden Crypto Lab payload found in this PDF.")
            items = attachments[ATTACHMENT_NAME]
            return items[0] if isinstance(items, list) else bytes(items)
        except NoHiddenDataError:
            raise
        except Exception as exc:
            raise NoHiddenDataError("No hidden Crypto Lab payload found in this PDF.") from exc
