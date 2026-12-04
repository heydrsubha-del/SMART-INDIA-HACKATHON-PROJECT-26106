"""Integrity-protected OAuth state for Streamlit provider callbacks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time


def _key() -> bytes:
    configured = os.environ.get("SIH26106_OAUTH_STATE_SECRET", "").strip()
    if configured:
        if len(configured.encode("utf-8")) < 32:
            raise RuntimeError("SIH26106_OAUTH_STATE_SECRET must contain at least 32 bytes.")
        return configured.encode("utf-8")
    # Stable for the lifetime of this app process, allowing a callback to
    # survive Streamlit's browser-session renewal without persisting state.
    global _PROCESS_KEY
    try:
        return _PROCESS_KEY
    except NameError:
        _PROCESS_KEY = secrets.token_bytes(32)
        return _PROCESS_KEY


def pack(provider: str, **values: str) -> str:
    payload = json.dumps(
        {"provider": provider, "issued_at": int(time.time()), "values": values},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    signature = hmac.new(_key(), encoded.encode("ascii"), hashlib.sha256).digest()
    mac = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"{encoded}.{mac}"


def unpack(state: str | None, provider: str) -> dict[str, str] | None:
    if not isinstance(state, str) or len(state) > 2048:
        return None
    try:
        encoded, supplied_mac = state.rsplit(".", 1)
        expected = base64.urlsafe_b64encode(
            hmac.new(_key(), encoded.encode("ascii"), hashlib.sha256).digest()
        ).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(supplied_mac, expected):
            return None
        payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        data = json.loads(payload.decode("utf-8"))
        age = int(time.time()) - int(data["issued_at"])
        if age < 0 or age > 600:
            return None
        if data.get("provider") != provider or not isinstance(data.get("values"), dict):
            return None
        return data["values"]
    except (KeyError, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return None
