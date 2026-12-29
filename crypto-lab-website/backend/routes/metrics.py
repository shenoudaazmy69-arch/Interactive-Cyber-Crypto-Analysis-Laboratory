"""Standalone cryptographic metrics endpoint (/api/metrics)."""

from flask import Blueprint, jsonify, request
from werkzeug.exceptions import HTTPException

from utils.crypto_metrics import calculate_crypto_metrics
from utils.validation import validate_metrics_payload

metrics_bp = Blueprint("metrics", __name__)


@metrics_bp.post("/api/metrics")
def compute_metrics_only():
    try:
        validated = validate_metrics_payload(request.get_json(silent=True))
        metrics = calculate_crypto_metrics(
            plaintext=validated["plaintext"],
            output_text=validated["output_text"],
            baseline_output=validated["baseline_output"],
            algorithm=validated["algorithm"],
        )
        return jsonify({"success": True, "metrics": metrics})
    except HTTPException:
        raise
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
