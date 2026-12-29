"""Algorithm metadata, RSA key generation, Hill validation, and Playfair matrix routes."""

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import HTTPException

from algorithms.asymmetric.rsa import generate_rsa_parameters
from algorithms.classical.hill import parse_key_matrix
from algorithms.classical.playfair import build_matrix
from algorithms_meta import get_all_algorithms, get_algorithm_by_id
from utils.math_helpers import matrix_mod_inverse
from utils.validation import require_int, require_json_object, require_str

algorithms_bp = Blueprint("algorithms", __name__)


@algorithms_bp.get("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "algorithms_count": len(get_all_algorithms()),
    })


@algorithms_bp.get("/api/algorithms")
def list_algorithms():
    return jsonify({
        "success": True,
        "algorithms": get_all_algorithms(),
    })


@algorithms_bp.get("/api/algorithms/<algo_id>")
def get_algorithm(algo_id: str):
    meta = get_algorithm_by_id(algo_id)
    if not meta:
        return jsonify({"success": False, "error": f"Algorithm '{algo_id}' not found."}), 404
    return jsonify({"success": True, "algorithm": meta})


@algorithms_bp.post("/api/rsa/generate")
def rsa_generate():
    try:
        payload = require_json_object(request.get_json(silent=True))
        bits = require_int(payload.get("bits", 16), "bits")
        p = payload.get("p")
        q = payload.get("q")
        e = payload.get("e")
        p_int = require_int(p, "p") if p not in (None, "") else None
        q_int = require_int(q, "q") if q not in (None, "") else None
        e_int = require_int(e, "e") if e not in (None, "") else None
        if (p_int is None) != (q_int is None):
            raise ValueError("Provide both primes p and q, or leave both blank for automatic generation.")
        keys = generate_rsa_parameters(bits=bits, p=p_int, q=q_int, e=e_int)
        return jsonify({"success": True, **keys})
    except HTTPException:
        raise
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception:
        current_app.logger.exception("Key generation error")
        return jsonify({"success": False, "error": "Key generation failed."}), 500


@algorithms_bp.post("/api/hill/validate")
def hill_validate():
    try:
        payload = require_json_object(request.get_json(silent=True))
        size = require_int(payload.get("size", 2), "size")
        matrix = parse_key_matrix(payload.get("key", ""), size)
        inv_info = matrix_mod_inverse(matrix, 26)
        return jsonify({"success": True, "valid": True, "matrix": matrix, **inv_info})
    except HTTPException:
        raise
    except ValueError as exc:
        return jsonify({"success": True, "valid": False, "error": str(exc)}), 200


@algorithms_bp.post("/api/playfair/matrix")
def playfair_matrix_preview():
    try:
        payload = require_json_object(request.get_json(silent=True))
        key = require_str(payload.get("key", "MONARCHY"), "key", allow_empty=True)
        matrix, _ = build_matrix(key)
        return jsonify({"success": True, "matrix": matrix})
    except HTTPException:
        raise
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
