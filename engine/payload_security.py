"""Reject credential-like field names before durable monitoring payload storage."""

from __future__ import annotations

import re
from typing import Any

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "credential",
    "authorization",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "authtoken",
    "privatekey",
    "cookie",
    "bearer",
)


def reject_sensitive_persisted_fields(value: Any) -> None:
    """Reject common credential-like keys in nested JSON objects and arrays.

    This is a field-name guard, not secret scanning. Callers must not place
    secret material in arbitrary string values.
    """
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                normalized = re.sub(r"[^a-z0-9]", "", key.casefold())
                if normalized.endswith("token") or any(
                    fragment in normalized for fragment in _SENSITIVE_KEY_FRAGMENTS
                ):
                    raise ValueError(
                        "payload contains a credential-like field; "
                        "credentialed monitoring is unsupported"
                    )
            reject_sensitive_persisted_fields(child)
    elif isinstance(value, list):
        for child in value:
            reject_sensitive_persisted_fields(child)
