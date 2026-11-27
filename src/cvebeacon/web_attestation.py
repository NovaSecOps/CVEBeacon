"""Shared validation for web-asset authorisation attestations."""

from __future__ import annotations

from datetime import datetime


def _bounded_text(value: object, field: str, *, maximum: int = 256) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    text = value.strip()
    if not text:
        raise ValueError(f"{field} is required")
    if len(text) > maximum or any(
            ord(character) < 32 or 0xD800 <= ord(character) <= 0xDFFF
            for character in text):
        raise ValueError(f"{field} must be bounded text without control characters")
    return text


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO 8601 UTC timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None or result.utcoffset().total_seconds() != 0:
            raise ValueError()
        return result
    except (ValueError, TypeError, AttributeError):
        raise ValueError(f"{field} must be an ISO 8601 UTC timestamp") from None


def validate_attestation(entry: dict, index: int, now: datetime) -> tuple[str, datetime, datetime | None]:
    """Return the attestation of one saved asset, or raise ``ValueError``.

    The rules match the web detector exactly. They are pure: nothing here reads
    storage, resolves a name or opens a connection.
    """
    field = f"asset {index}"
    authorized_by = _bounded_text(entry.get("authorized_by"), f"{field} authorized_by")
    authorized_at = _timestamp(entry.get("authorized_at"), f"{field} authorized_at")
    if authorized_at > now:
        raise ValueError(f"{field} authorized_at is in the future")
    expires_at = None
    if "expires_at" in entry:
        expires_at = _timestamp(entry["expires_at"], f"{field} expires_at")
        if expires_at <= authorized_at:
            raise ValueError(f"{field} expires_at must be after authorized_at")
        if expires_at <= now:
            raise ValueError(f"{field} authorisation has expired")
    return authorized_by, authorized_at, expires_at
