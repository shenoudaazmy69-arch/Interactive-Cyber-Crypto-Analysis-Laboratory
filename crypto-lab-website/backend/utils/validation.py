"""Centralized request and input type validation helpers."""

from typing import Any, Dict, Optional

MAX_TEXT_LENGTH = 10000
MAX_RSA_TEXT_LENGTH = 512


def require_json_object(payload: Any) -> Dict[str, Any]:
    """Ensure the parsed JSON request body is a dictionary."""
    if payload is None:
        return {}
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    return payload


def require_str(value: Any, field_name: str, allow_empty: bool = False) -> str:
    """Ensure a value is a string (rejecting ints, lists, dicts, bools)."""
    if not isinstance(value, str):
        raise ValueError(f"Field '{field_name}' must be a string.")
    if not allow_empty and value == "":
        raise ValueError(f"Field '{field_name}' cannot be empty.")
    return value


def optional_str(value: Any, field_name: str) -> Optional[str]:
    """Allow None or a string value."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Field '{field_name}' must be a string or null.")
    return value


def require_dict(value: Any, field_name: str) -> Dict[str, Any]:
    """Ensure a parameter field is a JSON object (dict) or None."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"Field '{field_name}' must be an object.")
    return value


def require_int(value: Any, field_name: str) -> int:
    """Parse an integer while rejecting booleans, lists, and dicts."""
    if isinstance(value, bool) or isinstance(value, (list, dict)):
        raise ValueError(f"Field '{field_name}' must be an integer.")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Field '{field_name}' must be an integer.") from exc


def enforce_text_limit(algo_id: str, text: str) -> None:
    """Enforce maximum input length, with a stricter limit for byte-by-byte RSA."""
    limit = MAX_RSA_TEXT_LENGTH if algo_id == "rsa" else MAX_TEXT_LENGTH
    if len(text) > limit:
        raise ValueError(
            f"Input text exceeds maximum allowed length of {limit} characters for '{algo_id}'."
        )


def validate_process_payload(payload: Any) -> Dict[str, Any]:
    """Validate and normalize the payload for POST /api/process."""
    data = require_json_object(payload)
    algo_id = require_str(data.get("algorithm", ""), "algorithm").strip().lower()
    mode = require_str(data.get("mode", "encrypt"), "mode").strip().lower()
    if mode not in ("encrypt", "decrypt", "hash"):
        raise ValueError("Invalid mode. Use 'encrypt', 'decrypt', or 'hash'.")
    text = require_str(data.get("text", ""), "text", allow_empty=False)
    params = require_dict(data.get("params"), "params")
    baseline_output = optional_str(data.get("baseline_output"), "baseline_output")
    enforce_text_limit(algo_id, text)
    return {
        "algorithm": algo_id,
        "mode": mode,
        "text": text,
        "params": params,
        "baseline_output": baseline_output,
    }


def validate_metrics_payload(payload: Any) -> Dict[str, Any]:
    """Validate and normalize the payload for POST /api/metrics."""
    data = require_json_object(payload)
    plaintext = require_str(data.get("plaintext", ""), "plaintext", allow_empty=True)
    output_text = require_str(data.get("output_text", ""), "output_text", allow_empty=True)
    baseline_output = optional_str(data.get("baseline_output"), "baseline_output")
    algorithm = require_str(data.get("algorithm", ""), "algorithm", allow_empty=True).strip().lower()
    return {
        "plaintext": plaintext,
        "output_text": output_text,
        "baseline_output": baseline_output,
        "algorithm": algorithm,
    }
