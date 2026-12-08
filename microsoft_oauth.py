"""Microsoft (Outlook / Microsoft 365) OAuth2 for IMAP sign-in.

Same call interface as before, plus two small additions:

    oauth_available() -> bool
    client_secret_issue() -> str | None
    redirect_uri() -> str
    get_authorization_url(email_hint=None) -> (url, state)
    exchange_code_for_token(code, state=None) -> (access_token, email_or_None)
    get_cached_access_token() -> str | None      # refreshes automatically
    clear_saved_token() -> None
    last_error() -> str | None                   # NEW: why the last refresh failed

Config (checked in this order):
  1. Env var / Streamlit secret SIH26106_MS_CLIENT_CONFIG holding JSON text:
       {"client_id": "...", "client_secret": "...", "tenant": "common"}
  2. client_secret_microsoft.json next to this file (local dev).

Azure app registration: delegated permissions offline_access, openid, email,
https://outlook.office.com/IMAP.AccessAsUser.All. NOTE: client secrets in Azure
expire (max 24 months) -- when one does, sign-in AND token refresh both start
failing, so last_error() will say invalid_client.

OAuth tokens are kept only in the current Streamlit browser session and are
never written to a reusable local token file.
"""
import json
import base64
import hashlib
import os
import secrets
import time
import urllib.request
import urllib.parse
import urllib.error
from safe_http import open_https
import oauth_errors
from oauth_state import pack as _pack_oauth_state, unpack as _unpack_oauth_state

_CLIENT_SECRET_PATH = "client_secret_microsoft.json"
_CLIENT_CONFIG_ENV = "SIH26106_MS_CLIENT_CONFIG"

_AUTHORITY = "https://login.microsoftonline.com/{tenant}"
_SCOPES = (
    "offline_access openid email "
    "https://outlook.office.com/IMAP.AccessAsUser.All"
)

STATE_PREFIX = "msoauth:"
_SESSION_TOKEN_KEY = "_microsoft_oauth_credentials"
_SESSION_ERROR_KEY = "_microsoft_oauth_last_error"      # per-visitor Streamlit session state; never module-level
_MAX_ERROR_CHARS = 200


def _set_error(message):
    """Record a fixed, bounded status line for THIS visitor's session only (None clears it). Never holds
    credentials or provider response text; silently does nothing without a Streamlit session."""
    try:
        import streamlit as st
        if message:
            st.session_state[_SESSION_ERROR_KEY] = str(message)[:_MAX_ERROR_CHARS]
        else:
            st.session_state.pop(_SESSION_ERROR_KEY, None)
    except Exception:
        pass


def last_error():
    """Human-readable reason the most recent token refresh/exchange failed in the current session."""
    try:
        import streamlit as st
        value = st.session_state.get(_SESSION_ERROR_KEY)
        return value if isinstance(value, str) and value else None
    except Exception:
        return None


def _load_client_secret():
    raw = os.environ.get(_CLIENT_CONFIG_ENV, "").strip()
    if raw:
        try:
            data = json.loads(raw) or {}
        except Exception:
            return None
    else:
        try:
            with open(_CLIENT_SECRET_PATH, "r", encoding="utf-8") as f:
                data = json.load(f) or {}
        except Exception:
            return None
    if not data.get("client_id"):
        return None
    data.setdefault("tenant", "common")
    return data


def client_secret_issue():
    data = _load_client_secret()
    if data is None:
        return (
            f"No Microsoft client config found. Set `{_CLIENT_CONFIG_ENV}` (Streamlit "
            f"secret / env var with JSON `{{\"client_id\": ..., \"client_secret\": ...}}`) "
            f"or add `{_CLIENT_SECRET_PATH}` locally."
        )
    if not data.get("client_secret"):
        return "Microsoft client config is missing `client_secret`."
    return None


def oauth_available():
    return client_secret_issue() is None


def redirect_uri():
    return str(
        os.environ.get("SIH26106_MS_REDIRECT_URI")
        or os.environ.get("SIH26106_REDIRECT_URI")
        or os.environ.get("SIH26106_GOOGLE_REDIRECT_URI")
        or "http://localhost:8501"
    ).strip()


def _authority():
    data = _load_client_secret() or {}
    return _AUTHORITY.format(tenant=data.get("tenant", "common"))


def get_authorization_url(email_hint=None):
    data = _load_client_secret()
    if not data:
        raise RuntimeError(client_secret_issue() or "Microsoft OAuth is not configured.")
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    state = STATE_PREFIX + _pack_oauth_state(
        "microsoft", code_verifier=verifier, email_hint=email_hint or ""
    )
    params = {
        "client_id": data["client_id"],
        "response_type": "code",
        "redirect_uri": redirect_uri(),
        "response_mode": "query",
        "scope": _SCOPES,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    if email_hint:
        params["login_hint"] = email_hint
    url = f"{_authority()}/oauth2/v2.0/authorize?{urllib.parse.urlencode(params)}"
    return url, state


def _post_form(url, fields):
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with open_https(req, allowed_hosts={"login.microsoftonline.com"}, timeout=15) as resp:
            return oauth_errors.read_json_object(resp)
    except urllib.error.HTTPError as e:
        # Only the status and an allowlisted RFC 6749 error code are surfaced. error_description (AADSTS text,
        # trace and correlation ids) and the response body are untrusted and are never echoed.
        try:
            err_body = e.read(oauth_errors.MAX_BODY_BYTES)
        except Exception:
            err_body = None
        raise oauth_errors.http_error("Microsoft", getattr(e, "code", None), err_body) from None
    except Exception:
        raise oauth_errors.unreachable("Microsoft") from None


def fetch_email(access_token):
    try:
        req = urllib.request.Request(
            "https://graph.microsoft.com/v1.0/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        with open_https(req, allowed_hosts={"graph.microsoft.com"}, timeout=8) as resp:
            profile = json.loads(resp.read().decode("utf-8"))
        return profile.get("mail") or profile.get("userPrincipalName") or None
    except Exception:
        return None


def exchange_code_for_token(code, state=None):
    data = _load_client_secret()
    if not data:
        raise RuntimeError(client_secret_issue() or "Microsoft OAuth is not configured.")
    if not isinstance(state, str) or not state.startswith(STATE_PREFIX):
        raise ValueError("Microsoft OAuth state is missing. Start sign-in again.")
    transaction = _unpack_oauth_state(state[len(STATE_PREFIX):], "microsoft")
    verifier = transaction.get("code_verifier", "") if transaction else ""
    if not (43 <= len(verifier) <= 128):
        raise ValueError("Microsoft OAuth state is invalid or expired. Start sign-in again.")
    token_resp = _post_form(
        f"{_authority()}/oauth2/v2.0/token",
        {
            "client_id": data["client_id"],
            "client_secret": data["client_secret"],
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri(),
            "scope": _SCOPES,
            "code_verifier": verifier,
        },
    )
    access_token = token_resp.get("access_token")
    if not access_token:
        raise oauth_errors.OAuthFlowError("Microsoft token exchange did not return an access token.")
    if not token_resp.get("refresh_token"):
        _set_error("No refresh token was issued (is offline_access granted?). Sign-in will expire in ~1 hour.")
    else:
        _set_error(None)
    _save_token_cache(token_resp)
    email = fetch_email(access_token)
    return access_token, email


def _save_token_cache(token_resp):
    try:
        cache = {
            "access_token": token_resp.get("access_token"),
            "refresh_token": token_resp.get("refresh_token"),
            "expires_at": time.time() + float(token_resp.get("expires_in", 3600)) - 120,
        }
        import streamlit as st
        st.session_state[_SESSION_TOKEN_KEY] = cache
    except Exception:
        pass


def _refresh(cache):
    data = _load_client_secret()
    if not data:
        _set_error(client_secret_issue())
        return None
    if not cache.get("refresh_token"):
        _set_error("No refresh token saved - please sign in with Outlook again.")
        return None
    try:
        token_resp = _post_form(
            f"{_authority()}/oauth2/v2.0/token",
            {
                "client_id": data["client_id"],
                "client_secret": data["client_secret"],
                "grant_type": "refresh_token",
                "refresh_token": cache["refresh_token"],
                "scope": _SCOPES,
            },
        )
        if not token_resp.get("access_token"):
            _set_error("Refresh returned no access token.")
            return None
        token_resp.setdefault("refresh_token", cache.get("refresh_token"))
        _save_token_cache(token_resp)
        _set_error(None)
        return token_resp.get("access_token")
    except Exception as exc:
        _set_error(oauth_errors.safe_exception_text(exc))
        return None


def get_cached_access_token():
    try:
        import streamlit as st
        cache = st.session_state.get(_SESSION_TOKEN_KEY) or {}
    except Exception:
        return None
    if not cache.get("access_token"):
        return None
    if time.time() < cache.get("expires_at", 0):
        return cache["access_token"]
    return _refresh(cache)


def clear_saved_token():
    try:
        import streamlit as st
        st.session_state.pop(_SESSION_TOKEN_KEY, None)
    except Exception:
        pass
    _set_error(None)                                    # sign-out also clears this session's status line
