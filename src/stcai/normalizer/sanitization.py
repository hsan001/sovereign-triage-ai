"""Forensic byte hashing and PostgreSQL-safe TEXT/JSONB sanitization helpers."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def compute_sha256_hex(raw_bytes: bytes) -> str:
    """Return lowercase 64-char SHA-256 hex digest over unmodified raw bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def verify_sha256_hex(raw_bytes: bytes, expected_sha256: str) -> bool:
    """Constant-time verification of raw_bytes against expected lowercase SHA-256 hex."""
    if len(expected_sha256) != 64:
        return False
    actual = compute_sha256_hex(raw_bytes)
    return hmac.compare_digest(actual, expected_sha256.lower())


def sanitize_str_for_pg(value: str, max_chars: int | None = None) -> str:
    """Replace NUL bytes and lone UTF-16 surrogates with deterministic ASCII escapes."""
    cleaned = value.replace("\x00", r"\x00")
    cleaned = _SURROGATE_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", cleaned)
    if max_chars is not None and len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    return cleaned


def sanitize_text_for_pg(raw_bytes: bytes, max_chars: int | None = None) -> str:
    """Decode raw bytes losslessly for auditability and escape Postgres-rejected characters."""
    decoded = raw_bytes.decode("utf-8", errors="backslashreplace")
    return sanitize_str_for_pg(decoded, max_chars=max_chars)


def sanitize_json_value(value: Any) -> Any:
    """Recursively sanitize dict keys and string values so PostgreSQL JSONB never raises 22P05."""
    if isinstance(value, str):
        return sanitize_str_for_pg(value)
    if isinstance(value, dict):
        return {sanitize_str_for_pg(str(k)): sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_json_value(item) for item in value]
    return value


def build_raw_json_envelope(
    source_type: str,
    raw_bytes: bytes,
    raw_sha256: str,
    parsed_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a PostgreSQL-safe JSONB envelope while raw_bytes BYTEA retains verbatim bytes."""
    envelope: dict[str, Any] = {
        "source_type": sanitize_str_for_pg(source_type),
        "raw_sha256": raw_sha256,
        "byte_length": len(raw_bytes),
        "contains_null_byte": b"\x00" in raw_bytes,
        "raw_text_escaped": sanitize_text_for_pg(raw_bytes),
    }
    if parsed_fields is not None:
        envelope["fields"] = sanitize_json_value(parsed_fields)
    return envelope
