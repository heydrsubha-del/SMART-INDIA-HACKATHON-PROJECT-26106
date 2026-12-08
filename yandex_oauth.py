"""Yandex Mail OAuth2 for IMAP sign-in.

Same call interface as google_oauth.py / microsoft_oauth.py / the retired
yahoo_oauth.py, so app.py can wire up a "Sign in with Yandex" button
identically:

    oauth_available() -> bool
    client_secret_issue() -> str | None
    redirect_uri() -> str
    get_authorization_url(email_hint=None) -> (url, state)
    exchange_code_for_token(code, state=None) -> (access_token, email_or_None)
    get_cached_access_token() -> str | None
    clear_saved_token() -> None

Security model (Phase 9): `state` is an opaque identifier whose transaction (PKCE verifier, email hint)
lives server-side in oauth_transactions.py: unpredictable, 10-minute expiry, bound to this provider and
consumed exactly once; a callback whose state is missing, unknown, expired, replayed or issued for another
provider is rejected before any token request. Tokens are kept in the visitor's own Streamlit session state
only; nothing is written to disk or shared between visitors. Browser binding is not implemented (see
oauth_transactions.py and SECURITY.md).

Setup (one-time, per environment):
  1. Register an app at https://oauth.yandex.com/client/new (Yandex ID ->
     "My Apps" -> "Create app"). Redirect URI: this app's URL (see
     redirect_uri()). Under "Mail API" permissions, grant:
       - "Read access to user mail via IMAP/SMTP protocols" (imap:ro)
       - "Access to user email address" (login:email) and login:info, if
         you also want the account email returned at sign-in.
  2. Put {"client_id": "...", "client_secret": "..."} in
     client_secret_yandex.json next to this file.

Unlike Yahoo, Yandex's self-serve app console still grants IMAP mail
access to ordinary third-party apps as of this writing -- there's no
deprecated-API dead end here the way there was with mail-r on Yahoo.

Yandex's token endpoint authenticates the client via form fields
(client_id/client_secret in the POST body), not HTTP Basic Auth like
Yahoo's does -- handled below.
"""
import base64
import hashlib
import json
import os
import secrets
import time
import urllib.request
import urllib.parse
import urllib.error
from safe_http import open_https
import oauth_transactions
import oauth_errors
import stat

_CLIENT_SECRET_PATH = "client_secret_yandex.json"
_LEGACY_TOKEN_CACHE_NAME = ".yandex_oauth_token_cache.json"     # shared on-disk cache written by older versions; removed, never read
_SESSION_AUTH_KEY = "_yandex_oauth_pending"                     # per-visitor: reusable pending transaction (state + PKCE challenge only)
_REUSE_SECONDS = 300
_SESSION_TOKEN_KEY = "_yandex_oauth_token_cache"                # per-visitor Streamlit session state

# On a host where you can't/shouldn't commit a client_secret_yandex.json
# file (e.g. Streamlit Community Cloud), put
# {"client_id": "...", "client_secret": "..."} as JSON text in this
# environment variable / Streamlit secret instead. Mirrors
# google_oauth.py's SIH26106_GOOGLE_CLIENT_CONFIG. Checked first; the local
# file below is still supported as a fallback for local dev.
_CLIENT_CONFIG_ENV = "SIH26106_YANDEX_CLIENT_CONFIG"

_AUTH_ENDPOINT = "https://oauth.yandex.com/authorize"
_TOKEN_ENDPOINT = "https://oauth.yandex.com/token"
_USERINFO_ENDPOINT = "https://login.yandex.ru/info?format=json"
_SCOPES = "login:email login:info mail:imap_ro"

# Same idea as microsoft_oauth.STATE_PREFIX / the retired
# yahoo_oauth.STATE_PREFIX: lets a shared callback handler tell Yandex's
# redirect apart from Google's/Microsoft's on the same URL.
STATE_PREFIX = "yaoauth:"


def _load_client_secret():
    raw = os.environ.get(_CLIENT_CONFIG_ENV, "").strip()
    if raw:
        try:
            data = json.loads(raw) or {}
        except Exception:
            return None
        if not data.get("client_id") or not data.get("client_secret"):
            return None
        return data
    try:
        with open(_CLIENT_SECRET_PATH, "r", encoding="utf-8") as f:
            data = json.load(f) or {}
    except Exception:
        return None
    if not data.get("client_id") or not data.get("client_secret"):
        return None
    return data


def client_secret_issue():
    data = _load_client_secret()
    if data is None:
        return (
            f"No Yandex client config found. Set `{_CLIENT_CONFIG_ENV}` (a Streamlit "
            f"secret / env var holding `{{\"client_id\": ..., \"client_secret\": ...}}` "
            f"as JSON text) or add a `{_CLIENT_SECRET_PATH}` file locally. Register an "
            "app at oauth.yandex.com/client/new to get these values, with the "
            "\"Mail API\" IMAP/SMTP read permission granted."
        )
    if "PASTE_YOUR_YANDEX" in str(data.get("client_id", "")) or "PASTE_YOUR_YANDEX" in str(data.get("client_secret", "")):
        return (
            "Yandex client config still contains the placeholder values from the "
            "template. Register an app at oauth.yandex.com/client/new and put its "
            f"real client_id/client_secret in `{_CLIENT_CONFIG_ENV}`."
        )
    return None


def oauth_available():
    return client_secret_issue() is None


def redirect_uri():
    return (
        os.environ.get("SIH26106_YANDEX_REDIRECT_URI")
        or os.environ.get("SIH26106_REDIRECT_URI")
        or os.environ.get("SIH26106_GOOGLE_REDIRECT_URI")
        or "http://localhost:8501"
    ).rstrip("/")


def _pending_get(st):
    try:
        cached = st.session_state.get(_SESSION_AUTH_KEY)
        if (isinstance(cached, dict) and time.time() - float(cached.get("at", 0)) < _REUSE_SECONDS
                and isinstance(cached.get("state"), str) and cached["state"].startswith(STATE_PREFIX)
                and oauth_transactions.is_live(cached["state"][len(STATE_PREFIX):], "yandex")):
            return cached["state"], cached["challenge"]
    except Exception:
        pass
    return None


def get_authorization_url(email_hint=None):
    data = _load_client_secret()
    if not data:
        raise RuntimeError(client_secret_issue() or "Yandex OAuth is not configured.")
    purge_legacy_token_cache()
    try:
        import streamlit as st
    except Exception:
        st = None
    # The sign-in link is rebuilt on every Streamlit rerun (including each keystroke in the email box).
    # Reuse this visitor's still-live transaction instead of filling the bounded store with abandoned ones.
    pending = _pending_get(st) if st is not None else None
    if pending:
        state, challenge = pending
    else:
        verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode("ascii")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        state = STATE_PREFIX + oauth_transactions.create("yandex", code_verifier=verifier)
        if st is not None:
            try:
                st.session_state[_SESSION_AUTH_KEY] = {"state": state, "challenge": challenge, "at": time.time()}
            except Exception:
                pass
    params = {
        "client_id": data["client_id"],
        "redirect_uri": redirect_uri(),
        "response_type": "code",
        "scope": _SCOPES,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "force_confirm": "yes",
    }
    if email_hint:
        params["login_hint"] = email_hint
    url = f"{_AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}"
    return url, state


def _post_form(url, fields):
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with open_https(req, allowed_hosts={"oauth.yandex.com"}, timeout=15) as resp:
            return oauth_errors.read_json_object(resp)
    except urllib.error.HTTPError as e:
        # Only the status and an allowlisted RFC 6749 error code are surfaced. The response body,
        # error_description and request details are untrusted and are never echoed or logged.
        try:
            err_body = e.read(oauth_errors.MAX_BODY_BYTES)
        except Exception:
            err_body = None
        raise oauth_errors.http_error("Yandex", getattr(e, "code", None), err_body) from None
    except Exception:
        # URLError / TLS / timeout / malformed JSON: exception text can carry request details, so none is kept.
        raise oauth_errors.unreachable("Yandex") from None


def fetch_email(access_token):
    try:
        req = urllib.request.Request(
            _USERINFO_ENDPOINT,
            headers={"Authorization": f"OAuth {access_token}"},
        )
        with open_https(req, allowed_hosts={"login.yandex.ru"}, timeout=8) as resp:
            profile = json.loads(resp.read().decode("utf-8"))
        return profile.get("default_email") or profile.get("login") or None
    except Exception:
        return None


def exchange_code_for_token(code, state=None):
    data = _load_client_secret()
    if not data:
        raise RuntimeError(client_secret_issue() or "Yandex OAuth is not configured.")
    # Validate the callback BEFORE contacting Yandex. The prefix only routes the callback; it proves nothing.
    if not isinstance(state, str) or not state.startswith(STATE_PREFIX):
        raise ValueError("Yandex OAuth state is missing. Start sign-in again.")
    transaction = oauth_transactions.consume(state[len(STATE_PREFIX):], "yandex")
    verifier = transaction.get("code_verifier", "") if transaction else ""
    if not (43 <= len(verifier) <= 128):
        raise ValueError("Yandex OAuth state is invalid, expired or already used. Start sign-in again.")
    if not isinstance(code, str) or not code or len(code) > 2048:
        raise ValueError("Yandex OAuth returned no valid authorization code. Start sign-in again.")
    token_resp = _post_form(
        _TOKEN_ENDPOINT,
        {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": data["client_id"],
            "client_secret": data["client_secret"],
            "redirect_uri": redirect_uri(),
            "code_verifier": verifier,
        },
    )
    access_token = token_resp.get("access_token")
    if not access_token:
        raise RuntimeError("Yandex token exchange did not return an access token.")
    _remove_legacy_token_cache()
    _save_token_cache(token_resp)
    email = fetch_email(access_token)
    return access_token, email


def _legacy_cache_paths():
    here = os.path.dirname(os.path.abspath(__file__))
    seen, out = set(), []
    for base in (os.getcwd(), here):          # the old code wrote relative to the working directory
        path = os.path.join(base, _LEGACY_TOKEN_CACHE_NAME)
        if path not in seen:
            seen.add(path)
            out.append(path)
    return out


def purge_legacy_token_cache():
    """Delete the shared token file older versions wrote. It is never read.

    Only the fixed file name in the working or module directory is touched. It is inspected with lstat (a
    symlink is unlinked itself and never followed; a directory or other special file is left alone) and its
    contents are never opened. Returns one status, by precedence:
      "removed"  - at least one legacy file or symlink was deleted (even if another location was skipped or failed)
      "failed"   - nothing was removed and at least one deletion or lstat failed
      "skipped"  - nothing was removed or failed, and at least one path was safely left alone (not a file)
      "absent"   - neither location exists
    """
    removed = failed = skipped = False
    for path in _legacy_cache_paths():
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            continue
        except OSError:
            failed = True
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            skipped = True
            continue
        try:
            os.unlink(path)
            removed = True
        except OSError:
            failed = True
    if failed:      # reported even when another copy was removed: a credential file may still be on disk
        print("yandex_oauth: legacy token file could not be removed; delete .yandex_oauth_token_cache.json manually", flush=True)
    if removed:
        return "removed"
    if failed:
        return "failed"
    return "skipped" if skipped else "absent"


def _remove_legacy_token_cache():
    purge_legacy_token_cache()


def _save_token_cache(token_resp):
    try:
        import streamlit as st
        st.session_state[_SESSION_TOKEN_KEY] = {
            "access_token": token_resp.get("access_token"),
            "refresh_token": token_resp.get("refresh_token"),
            "expires_at": time.time() + float(token_resp.get("expires_in", 3600)) - 60,
        }
    except Exception:
        pass


def _refresh(cache):
    data = _load_client_secret()
    if not data or not cache.get("refresh_token"):
        return None
    try:
        token_resp = _post_form(
            _TOKEN_ENDPOINT,
            {
                "grant_type": "refresh_token",
                "refresh_token": cache["refresh_token"],
                "client_id": data["client_id"],
                "client_secret": data["client_secret"],
            },
        )
        if not token_resp.get("access_token"):
            return None
        token_resp.setdefault("refresh_token", cache.get("refresh_token"))
        _save_token_cache(token_resp)
        return token_resp.get("access_token")
    except Exception:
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
    _remove_legacy_token_cache()
    try:
        import streamlit as st
        st.session_state.pop(_SESSION_TOKEN_KEY, None)
    except Exception:
        pass


if __name__ == "__main__":      # one-time operator cleanup: python yandex_oauth.py
    print("legacy token file:", purge_legacy_token_cache())
