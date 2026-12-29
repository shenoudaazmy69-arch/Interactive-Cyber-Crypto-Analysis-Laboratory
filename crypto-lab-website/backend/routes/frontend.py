"""Static frontend file serving blueprint."""

from pathlib import Path
from flask import Blueprint, jsonify, send_from_directory

FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"

frontend_bp = Blueprint("frontend", __name__)


@frontend_bp.get("/")
def serve_index():
    return send_from_directory(str(FRONTEND_DIR), "index.html")


@frontend_bp.get("/<path:filename>")
def serve_frontend_files(filename: str):
    if filename.startswith("api/"):
        return jsonify({"success": False, "error": "API endpoint not found."}), 404
    file_path = (FRONTEND_DIR / filename).resolve()
    try:
        file_path.relative_to(FRONTEND_DIR.resolve())
    except ValueError:
        return jsonify({"success": False, "error": "Resource not found."}), 404
    if file_path.is_file():
        return send_from_directory(str(FRONTEND_DIR), filename)
    return jsonify({"success": False, "error": "Resource not found."}), 404
