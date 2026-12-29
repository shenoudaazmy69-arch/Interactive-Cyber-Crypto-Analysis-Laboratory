"""Cryptographic execution route (/api/process)."""

import time
from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import HTTPException

from algorithms import run_algorithm
from utils.crypto_metrics import calculate_crypto_metrics
from utils.validation import validate_process_payload

crypto_bp = Blueprint("crypto", __name__)


@crypto_bp.post("/api/process")
def process_crypto():
    try:
        validated = validate_process_payload(request.get_json(silent=True))
        algo_id = validated["algorithm"]
        mode = validated["mode"]
        text = validated["text"]
        params = validated["params"]
        baseline_output = validated["baseline_output"]

        start_time = time.perf_counter()
        output_data = run_algorithm(algo_id=algo_id, text=text, mode=mode, params=params)
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 3)

        output_bytes = output_data.pop("output_bytes", None)
        key_sensitivity = output_data.pop("key_sensitivity", None)
        result_text = output_data.get("result", "")

        metrics = calculate_crypto_metrics(
            plaintext=text,
            output_text=result_text,
            baseline_output=baseline_output,
            output_bytes=output_bytes,
            algorithm=algo_id,
            key_sensitivity=key_sensitivity,
        )

        return jsonify({
            "success": True,
            "algorithm": algo_id,
            "mode": mode,
            "result": result_text,
            "decrypt_time_ms": elapsed_ms if mode == "decrypt" else None,
            "hex": output_data.get("hex"),
            "base64": output_data.get("base64"),
            "steps": output_data.get("steps", []),
            "extra": output_data.get("extra", {}),
            "metrics": metrics,
        })
    except HTTPException:
        raise
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception:
        current_app.logger.exception("Processing failed")
        return jsonify({"success": False, "error": "Processing failed."}), 500
