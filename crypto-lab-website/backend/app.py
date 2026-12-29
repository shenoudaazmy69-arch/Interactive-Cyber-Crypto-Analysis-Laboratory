"""Flask application entry point for Crypto Lab API & static frontend serving."""

import os
import sys
from pathlib import Path
from flask import Flask, jsonify
from flask_cors import CORS

BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BACKEND_DIR.parent / "frontend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from routes import register_blueprints

ALLOWED_ORIGINS = [
    "http://127.0.0.1:5000",
    "http://localhost:5000",
]
MAX_CONTENT_LENGTH_BYTES = 20 * 1024 * 1024


def create_app() -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH_BYTES
    CORS(
        app,
        resources={r"/api/*": {"origins": ALLOWED_ORIGINS}},
        expose_headers=["X-Stego-Meta", "Content-Disposition"],
    )

    @app.errorhandler(413)
    def handle_payload_too_large(_exc):
        return jsonify({
            "success": False,
            "error": "Request exceeds the maximum allowed size (20 MB).",
        }), 413

    @app.errorhandler(500)
    def handle_internal_error(_exc):
        app.logger.exception("Unhandled server error")
        return jsonify({"success": False, "error": "Internal server error."}), 500

    register_blueprints(app)
    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=port, debug=debug)
