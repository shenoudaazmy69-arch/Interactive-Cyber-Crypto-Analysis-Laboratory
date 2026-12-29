"""HTTP routes for Information Hiding: /api/stego/capacity, /embed, /extract."""

import base64
import io
import json
from flask import Blueprint, current_app, jsonify, request, send_file
from werkzeug.exceptions import HTTPException

from algorithms.hiding.errors import StegoError
from algorithms.hiding.payload import SecretItem, sanitize_filename
from algorithms.hiding.service import check_capacity, extract_secret, hide_secret

hiding_bp = Blueprint("hiding", __name__)


def _read_upload(field: str) -> tuple[bytes, str]:
    file_obj = request.files.get(field)
    if file_obj is None:
        raise StegoError(f"Missing required file field '{field}'.")
    return file_obj.read(), file_obj.filename or field


def _build_secret_from_request() -> SecretItem:
    secret_file = request.files.get("secret_file")
    if secret_file is not None and (secret_file.filename or ""):
        data = secret_file.read()
        return SecretItem(
            secret_type="file",
            name=sanitize_filename(secret_file.filename, "secret.bin"),
            mime_type=secret_file.mimetype or "application/octet-stream",
            data=data,
        )
    secret_text = request.form.get("secret_text")
    if secret_text is None or secret_text == "":
        raise StegoError("Provide either 'secret_text' or 'secret_file'.")
    return SecretItem(
        secret_type="text",
        name="message.txt",
        mime_type="text/plain; charset=utf-8",
        data=secret_text.encode("utf-8"),
    )


def _safe_header_json(obj: dict) -> str:
    """Encode metadata safely for HTTP response headers (ASCII only)."""
    return base64.b64encode(json.dumps(obj, ensure_ascii=True).encode("ascii")).decode("ascii")


@hiding_bp.post("/api/stego/capacity")
def stego_capacity():
    try:
        cover_bytes, cover_name = _read_upload("cover")
        info = check_capacity(cover_bytes, cover_name)
        return jsonify({"success": True, **info})
    except HTTPException:
        raise
    except StegoError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception:
        current_app.logger.exception("Stego capacity error")
        return jsonify({"success": False, "error": "Failed to inspect cover file."}), 500


@hiding_bp.post("/api/stego/embed")
def stego_embed():
    try:
        cover_bytes, cover_name = _read_upload("cover")
        secret_item = _build_secret_from_request()
        password = request.form.get("password", "")
        out = hide_secret(cover_bytes, cover_name, secret_item, password=password)

        meta = {
            "carrier": out.embed_result.carrier,
            "filename": out.output_filename,
            "payload_bytes": out.payload_bytes,
            "capacity_bytes": out.capacity_bytes,
            "encrypted": out.encrypted,
            "converted_from": out.embed_result.converted_from,
            "warnings": out.warnings,
            "steps": out.steps,
            "sample_bits": out.embed_result.sample_bits,
        }
        response = send_file(
            io.BytesIO(out.embed_result.data),
            mimetype=out.embed_result.mime_type,
            as_attachment=True,
            download_name=out.output_filename,
        )
        response.headers["X-Stego-Meta"] = _safe_header_json(meta)
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response
    except HTTPException:
        raise
    except StegoError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception:
        current_app.logger.exception("Stego embed error")
        return jsonify({"success": False, "error": "Failed to embed secret."}), 500


@hiding_bp.post("/api/stego/extract")
def stego_extract():
    try:
        stego_bytes, _ = _read_upload("stego")
        password = request.form.get("password", "")
        item, carrier_name = extract_secret(stego_bytes, password=password)
        download_mode = request.form.get("download", "0") == "1"

        if download_mode or item.secret_type == "file":
            meta = {
                "carrier": carrier_name,
                "secret_type": item.secret_type,
                "name": item.name,
                "mime_type": item.mime_type,
                "size": len(item.data),
                "encrypted": item.encrypted,
            }
            response = send_file(
                io.BytesIO(item.data),
                mimetype="application/octet-stream",
                as_attachment=True,
                download_name=item.name,
            )
            response.headers["X-Stego-Meta"] = _safe_header_json(meta)
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response

        return jsonify({
            "success": True,
            "carrier": carrier_name,
            "secret_type": item.secret_type,
            "name": item.name,
            "mime_type": item.mime_type,
            "size": len(item.data),
            "encrypted": item.encrypted,
            "text": item.data.decode("utf-8"),
        })
    except HTTPException:
        raise
    except StegoError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except UnicodeDecodeError:
        return jsonify({"success": False, "error": "Extracted payload is binary data; request download mode."}), 400
    except Exception:
        current_app.logger.exception("Stego extract error")
        return jsonify({"success": False, "error": "Failed to extract secret."}), 500
