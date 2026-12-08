"""Safe OAuth error handling: provider responses and callback parameters are untrusted.

Nothing from a token-endpoint body, ``error_description`` or callback URL is ever echoed. Only a provider
``error`` code that appears in the strict allowlist below can be shown, and every message is fixed text
or built from an allowlisted code plus a clamped integer status.
"""
from __future__ import annotations

import json

# RFC 6749 section 5.2 / 4.1.2.1 error codes plus the OpenID Connect interaction codes.
ALLOWED_ERROR_CODES = frozenset({
    "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type",
    "invalid_scope", "access_denied", "unsupported_response_type", "server_error", "temporarily_unavailable",
    "interaction_required", "login_required", "consent_required",
})
MAX_BODY_BYTES = 65536          # largest provider response that is read at all
GENERIC_FAILURE = "something went wrong. Please try again."
CANCELLED = "the sign-in was cancelled."


class OAuthFlowError(RuntimeError):
    """An OAuth failure whose message is fixed, bounded text that is safe to show to a user."""


def provider_error_code(value) -> str | None:
    """The code itself if (and only if) it is on the allowlist."""
    return value if isinstance(value, str) and value in ALLOWED_ERROR_CODES else None


def code_from_body(body) -> str | None:
    """Allowlisted ``error`` code from a JSON error body (bytes or str); every other field is ignored."""
    try:
        if isinstance(body, bytes):
            body = body[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
        data = json.loads(body[:MAX_BODY_BYTES])
        return provider_error_code(data.get("error")) if isinstance(data, dict) else None
    except Exception:
        return None


def http_error(provider: str, status, body=None) -> OAuthFlowError:
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0
    status = status if 100 <= status <= 599 else 0
    code = code_from_body(body) if body is not None else None
    return OAuthFlowError("%s token endpoint returned HTTP %s%s." % (provider, status or "error", " (%s)" % code if code else ""))


def unreachable(provider: str) -> OAuthFlowError:
    return OAuthFlowError("%s token endpoint could not be reached or returned an unreadable response." % provider)


def callback_error_message(value) -> str:
    """Fixed user text for a provider ``?error=`` callback parameter (attacker-controllable, never echoed)."""
    return CANCELLED if value == "access_denied" else GENERIC_FAILURE


def safe_exception_text(exc: BaseException) -> str:
    """Text of ``exc`` only when it is one of this project's own fixed messages; otherwise a generic line."""
    text = str(exc)
    if isinstance(exc, OAuthFlowError) and len(text) <= 160:
        return text
    if isinstance(exc, ValueError) and text.endswith("Start sign-in again.") and len(text) <= 160:
        return text
    return GENERIC_FAILURE


def read_json_object(resp) -> dict:
    """Read a bounded JSON object from a response; anything else is an unreadable response."""
    raw = resp.read(MAX_BODY_BYTES + 1)
    if len(raw) > MAX_BODY_BYTES:
        raise ValueError("response too large")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("unexpected response shape")
    return data
