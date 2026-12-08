"""Server-side OAuth transactions: opaque state identifiers, expiry, provider binding, single use.

The browser only ever receives an unpredictable identifier. The PKCE verifier and any other transaction
values stay in this process and are never placed in a URL. Only a SHA-256 digest of the identifier is
kept as the lookup key.

Properties
  * unpredictable: ``secrets.token_urlsafe(32)`` (256 bits)
  * expiring: default 600 seconds; expired entries are purged on every call
  * provider-bound: a transaction can only be consumed by the provider that created it
  * single use: ``consume`` removes the entry before validating it, so a replayed or mismatched
    callback cannot succeed a second time
  * bounded: at most MAX_TRANSACTIONS live entries. When the store is full of unexpired entries the OLDEST
    is evicted to admit a new one, so a flood of abandoned sign-in pages can invalidate a login that is still
    in progress (the user sees "start sign-in again"). New logins are favoured over refusing service; callers
    should therefore reuse a pending transaction per browser session instead of creating one per page render
    (yandex_oauth does).
  * no leftovers: the verifier is removed from the store the moment it is consumed

Limitations (see SECURITY.md)
  * The store is process-local memory. A restart, or a callback handled by a different worker process,
    finds no transaction and the sign-in fails closed ("start sign-in again").
  * This module does NOT bind a transaction to the initiating browser. Streamlit starts a new session
    when the provider redirects back, so ``st.session_state`` cannot carry the binding; a cookie-based
    binding is proposed in REVIEW.md. Until then login-CSRF is mitigated only by unpredictable,
    short-lived, single-use state.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time

TTL_SECONDS = 600
MAX_TRANSACTIONS = 256
MAX_STATE_LENGTH = 128
_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{1,%d}$" % MAX_STATE_LENGTH)     # token_urlsafe alphabet only

_LOCK = threading.Lock()
_STORE: dict[str, dict] = {}


def _key(state_id: str) -> str:
    return hashlib.sha256(state_id.encode("ascii")).hexdigest()


def _purge(now: float, make_room: bool = False) -> None:
    for k in [k for k, v in _STORE.items() if v["expires"] <= now]:
        _STORE.pop(k, None)
    while make_room and len(_STORE) >= MAX_TRANSACTIONS:
        oldest = min(_STORE, key=lambda k: _STORE[k]["created"])
        _STORE.pop(oldest, None)


def create(provider: str, ttl: int = TTL_SECONDS, **values: str) -> str:
    """Register a transaction and return its opaque identifier."""
    state_id = secrets.token_urlsafe(32)
    now = time.time()
    with _LOCK:
        _purge(now, make_room=True)
        _STORE[_key(state_id)] = {
            "provider": provider, "created": now, "expires": now + max(1, int(ttl)), "values": dict(values),
        }
    return state_id


def consume(state_id: str | None, provider: str) -> dict | None:
    """Return the stored values once, or None if unknown, expired, replayed or for another provider."""
    if not isinstance(state_id, str) or not _STATE_RE.fullmatch(state_id):
        return None
    key = _key(state_id)
    now = time.time()
    with _LOCK:
        _purge(now)
        entry = _STORE.pop(key, None)       # removed first: any attempt, valid or not, uses the transaction up
    if entry is None or entry["expires"] <= now or entry["provider"] != provider:
        return None
    return entry["values"]


def is_live(state_id: str | None, provider: str) -> bool:
    """True if the transaction exists, has not expired and belongs to ``provider``. Does not consume it."""
    if not isinstance(state_id, str) or not _STATE_RE.fullmatch(state_id):
        return False
    now = time.time()
    with _LOCK:
        _purge(now)
        entry = _STORE.get(_key(state_id))
    return bool(entry and entry["provider"] == provider)


def purge_expired() -> int:
    """Drop expired entries now and return how many live entries remain."""
    with _LOCK:
        _purge(time.time())
        return len(_STORE)
