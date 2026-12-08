# Security Policy

## Supported versions

Only the latest commit on the `main` branch receives security fixes.

| Version | Supported |
| ------- | --------- |
| `main` (latest) | Yes |
| Older commits / forks | No |

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report privately through GitHub:
<https://github.com/heydrsubha-del/SMART-INDIA-HACKATHON-PROJECT-26106/security/advisories/new>

Please include:

- Affected file(s) or module(s) and the commit or version
- Steps to reproduce, and a minimal sample if possible
- Impact (what an attacker could read, change or bypass)
- Any suggested fix

Use synthetic or redacted emails in reports. Never attach real credentials, OAuth client secrets, API keys, Supabase keys, or real user email content.

## Response targets

| Stage | Target |
| ----- | ------ |
| Acknowledgement | 3 business days |
| Initial assessment | 7 days |
| Fix or mitigation for confirmed issues | 30 days (critical issues prioritised) |

You will be kept informed of progress. Credit is given in the advisory unless you prefer to stay anonymous.

## Scope

In scope:

- Email parsing and analysis (header analysis, IOC extraction, scoring, verdict logic)
- Authentication/trust handling (e.g. forged `Authentication-Results`)
- HTML/markdown/report injection (XSS) in the Streamlit UI and exports
- Google/Microsoft OAuth and Supabase contribution flows
- Secret or personal-data exposure, including in logs and reports
- Unintended outbound network access from analysis code

Out of scope:

- Findings that require a compromised host or already-leaked credentials
- Denial of service through unrealistically large inputs on a local single-user run
- Vulnerabilities in third-party services or dependencies with no impact on this project (report those upstream)
- Social engineering of maintainers

## Safe harbour

Good-faith research that follows this policy, avoids privacy violations and service disruption, and does not touch other people's data will not be pursued legally. Test only against your own instance, never against production data or other users' Supabase rows.

## Handling secrets

If you find a committed secret, report it privately as above. Do not use it. The owner will rotate it.

## Security controls and known limitations (Phase 9 review, static only)

Not independently verified; see `REVIEW.md` (Phase 9) for what was and was not reviewed.

- Uploads: `.eml`/`.txt`/`.csv`, 25 MB per file (`.streamlit/config.toml`); archive and attachment parsing is size- and count-bounded and operates on in-memory bytes.
- OAuth, Google and Microsoft: `state` is HMAC-signed (key from `SIH26106_OAUTH_STATE_SECRET`, at least 32 bytes, otherwise a process-local random key) and expires after 10 minutes; PKCE and an ID-token nonce are used; tokens live in Streamlit session state (a text search of print/logging/`st.*` calls found no token output; this is not a full log audit). **Limitation:** `state` is signed, not encrypted, and carries the PKCE verifier, so it can appear in URL logs and browser history. A server-side transaction store is proposed in `REVIEW.md`.
- OAuth, Yandex: `state` is an opaque identifier; the PKCE verifier stays server-side (`oauth_transactions.py`); transactions expire after 10 minutes, are provider-bound and single-use; the callback is validated before any token request; tokens are kept in the visitor's session state only (the old shared token file is deleted, never read). The store is process-local, so a restart or a different worker rejects the callback and the user must sign in again.
- OAuth errors (Yandex, Microsoft): only the HTTP status and an allowlisted RFC 6749 `error` code are shown; provider `error_description`, response bodies and `?error=` URL values are never echoed; server logs record exception class names only. Google already used fixed messages.
- Microsoft OAuth status line (`last_error()`): kept in the current visitor's session state only (fixed, bounded text, no credentials or provider text); cleared on sign-out. Static change, not verified.
- Legacy Yandex token file: never read; removed (without opening it, without following symlinks) when Yandex sign-in starts, completes or is cleared. It is **not** guaranteed to be gone on a host where Yandex is not used again: run `python yandex_oauth.py` once per host and revoke tokens that older versions stored.
- OAuth transaction store (Yandex): process-local; a restart or a callback on another worker fails closed; when 256 live transactions exist the oldest is evicted. Multi-worker Yandex login is not supported.
- Design for closing the gap (PROPOSAL, not implemented): `docs/OAUTH_BROWSER_BINDING_DESIGN.md` - a same-origin gateway sets an `HttpOnly` binding cookie (never deleted by any callback or redemption outcome; it and the ticket cookie expire by `Max-Age`, and consumed records cannot be replayed, so leftover cookies are inert), stores only its hash with the transaction and hands the app a one-time ticket, preferably in a short-lived `HttpOnly` cookie rather than the URL. Store operations are atomic fetch-and-delete, single use, with only the digest comparison constant-time (overall constant-time behaviour is not claimed). Persisted stores need encryption at rest before production use, and several workers additionally need WebSocket session affinity. Hosted multi-user deployments are not browser-bound until it exists. Local development has no gateway.
- OAuth, all providers (OPEN): transactions are **not** bound to the initiating browser (a new Streamlit session starts on the provider redirect), so login-CSRF is reduced but not eliminated. A cookie-based binding is proposed in `REVIEW.md`.
- Shared intelligence: community contributions are opt-in, enter quarantine as `pending`, and reach the shared tables only through reviewer approval in database functions (see `REVIEW.md` for what was and was not examined). Raw email content, mailbox data, tokens and session state are not part of that pipeline as read from the contribution migration; this has not been verified end to end.
- Secrets: `client_secret*.json`, `.env*`, token caches and `supabase/.temp` are git-ignored. Never commit or paste them in reports.
- `MANIFEST.sha256` (see README) detects drift; it is not a signature.
