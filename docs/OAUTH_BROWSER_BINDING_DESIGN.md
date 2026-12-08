# OAuth browser binding and shared transaction store - design proposal (revision 4)

**Status: PROPOSAL. Nothing here is implemented, tested or verified.** Browser binding is OPEN, login-CSRF protection is NOT complete, and multi-worker OAuth is NOT supported. Revision 4 supersedes revisions 1 to 3. It corrects the cookie lifecycle, cookie profiles, store contract, ticket transport, multi-worker requirements and at-rest gate of revision 1.

## 1. Why this cannot be done inside Streamlit alone (static findings)

- The provider redirect starts a new Streamlit session (`navigateAppFrame` / `sih_local` in `app.py`), so `st.session_state` cannot bind a callback to its initiating browser.
- The app never reads or sets cookies (`st.context` is unused). Streamlit can read cookies sent with the initial request via `st.context.cookies` (read-only) but has no supported way to set or clear a response cookie, and it cannot clear an `HttpOnly` cookie at all.
- A cookie written by the relay JavaScript cannot be `HttpOnly`; that weak workaround is intentionally not proposed.
- The repository ships no gateway, proxy or container configuration, and no code trusts `X-Forwarded-*`. Redirect URIs come from environment variables (`SIH26106_*_REDIRECT_URI`), not the request `Host`; this boundary is correct and must be kept.
- `enableXsrfProtection` in `.streamlit/config.toml` protects Streamlit's own endpoints, not the OAuth callback.

Conclusion: secure browser binding needs a small same-origin gateway in front of Streamlit.

## 2. Cookies

Two gateway-set cookies are used. Only the gateway sets them (in HTTP responses). The design never deletes a cookie; they expire by `Max-Age`.

| Attribute | Hosted HTTPS | Local HTTP (development) |
| --- | --- | --- |
| Binding cookie name | `__Host-sih_oauth_bind` | `sih_oauth_bind` |
| Ticket cookie name | `__Host-sih_oauth_ticket` | `sih_oauth_ticket` |
| Value | at least 128 random bits (`secrets.token_urlsafe`) | same |
| `HttpOnly` | yes | yes |
| `Secure` | yes | **no** (omitted; the `__Host-` prefix requires it, so the plain name is used) |
| `SameSite` | `Lax` | `Lax` |
| `Path` | `/` | `/` |
| `Domain` | none (host-only) | none (host-only) |
| `Max-Age` | binding 600 s; ticket 60 s | binding 600 s; ticket 60 s |

`Secure` is chosen from the configured public URL scheme, never from a request header.

**Top-level GET requirement.** `SameSite=Lax` cookies are sent on top-level GET navigations, which is how the provider returns the browser, so the callback must be a top-level GET. A cross-site iframe callback or a POST callback (`response_mode=form_post`) would not carry the cookie and is **not supported** unless separately designed and verified.

## 3. Sequence (one coherent lifecycle)

1. **Start.** `GET /oauth/start/<provider>`: the gateway creates the transaction id (256 bits) and binding value; calls `create(kind="transaction", ...)` to store `{provider, sha256(binding), pkce_verifier, nonce, expires}` (never the raw cookie value); sets the binding cookie; 302 to the provider with `state=<transaction id>` and the PKCE challenge. No verifier or binding value appears in a URL.
2. **Callback.** Provider redirects to `/oauth/callback/<provider>?code&state` (top-level GET). The gateway calls `consume(transaction_id, provider, sha256(binding cookie))` (section 4).
   - **Failure:** fixed generic page, fail closed; the transaction was already consumed atomically. **No cookie is deleted.** Neither the binding cookie nor any other cookie is cleared on any callback failure (unknown, malformed or replayed state, expired, wrong provider, missing cookie, hash mismatch). A deletion response cannot be made conditional on the browser's current cookie value: the browser deletes by name, domain and path, and a delayed deletion response could remove a newer attempt's cookie. Cookies therefore expire by their configured `Max-Age`.
   - **Success:** the gateway calls `create(kind="ticket", ...)` to store a one-time ticket `{provider, code, verifier, nonce, sha256(binding)}` (256-bit id, 60 s TTL) and responds `302 /` with the ticket **cookie** set. The binding cookie is **retained**; it is still needed to redeem the ticket. Nothing secret is in the redirect URL.
3. **Redeem.** The Streamlit session's initial request carries both cookies. The app reads them with `st.context.cookies`, calls `redeem_ticket(ticket_id, sha256(binding))` (atomically consumes the ticket, section 4), runs the existing token exchange with the redeemed verifier, and keeps tokens in `st.session_state` exactly as today. **Cookies are left unchanged**, on success and on failure.
4. **Expiry, not cleanup.** There is no `/oauth/clear` route, no redemption tombstone and no cookie-deletion response anywhere in the design. The ticket cookie expires after 60 s and the binding cookie after 600 s. Once the transaction and the ticket are consumed they cannot be replayed successfully: presenting a consumed id returns `None` (replay), so the residual cookies are inert. (A page reload within those windows presents the already-consumed ticket, gets `None`, and simply shows the signed-out state; tokens live in the earlier session's `st.session_state`.) Rejected alternatives: gateway-conditional deletion (the delayed-response and request-correlation races above); a single-flow lock (a closed tab never releases it); redeeming inside the gateway (it would need its own channel to hand tokens to Streamlit, which is the ticket problem again). A different cleanup mechanism would have to use per-flow cookie names and resolve both request correlation and delayed-response ordering; none is proposed.

The existing popup relay needs a small change in gateway mode: with no query string to forward, it only signals the original tab to reload `/`; the cookies are browser-wide, so the original tab's new session redeems the ticket.

**Ticket transport and logs.** Primary design: the ticket travels in a short-lived `HttpOnly` cookie, so it never appears in the address bar, browser history, `Referer` header or proxy and application logs. Fallback (not preferred): a `?sih_login=<ticket>` query parameter. If used: the ticket is single-use, expires in 60 s and is cookie-bound, so a leaked URL alone cannot be redeemed; proxy and application access logs must drop that query parameter; the gateway sends `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, which prevents referrer leakage but does **not** remove the entry from browser history; the final URL is removed from the address bar and history only by a `history.replaceState` call in page script, or by `st.query_params.clear()`, whose effect on browser history has not been verified here. Redirect responses themselves are not separate history entries; the landing URL is.

**Gateway hardening:** `/oauth/start` rate-limited per client address to bound the store; no forwarded header trusted except from a configured proxy address; callback query strings (`code`, `state`) never logged.

## 4. Transaction-store contract

Two record kinds share one store and one set of rules. Transactions and tickets live in separate keyspaces, so a ticket id can never locate a transaction record or the reverse.

```
create(kind, provider, binding_hash, values, ttl) -> id      # kind = "transaction" (at /oauth/start) or "ticket" (after a successful callback)
consume(transaction_id, provider, binding_hash)   -> values | None
redeem_ticket(ticket_id, binding_hash)            -> values | None
purge_expired() -> int
```

`create` is the single creation operation for both kinds. `consume` and `redeem_ticket` each atomically fetch **and delete** the record in one step, then evaluate it. The record is gone whatever the outcome, and a failed attempt never restores it. With concurrent callers presenting the same id, the atomic delete lets exactly one of them obtain the record, so there is exactly one winner, and only that caller can succeed. The values are returned only when every check passes; otherwise the caller gets `None` and, internally, a log category (never values). A ticket inherits its provider binding from the validated transaction it was created from, so `redeem_ticket` takes no provider argument.

**`consume()` (transaction) outcomes.** Any callback outcome other than success shows the generic failure page. **No outcome deletes or modifies a cookie.**

| Situation | Result | Record afterwards |
| --- | --- | --- |
| Unknown or malformed id | `None` | n/a |
| Replay (already consumed) | `None` | gone |
| Expired | `None` | gone |
| Wrong provider | `None` | burned |
| Missing binding cookie | `None` | burned |
| Hash mismatch | `None` | burned |
| All checks pass | values | consumed (the gateway then sets the ticket cookie, section 3) |

**`redeem_ticket()` (ticket) outcomes.** The ticket is consumed atomically before anything is returned. **No outcome deletes or modifies a cookie.**

| Situation | Result | Record afterwards |
| --- | --- | --- |
| Unknown or malformed id | `None` | n/a |
| Replay (already redeemed) | `None` | gone |
| Expired | `None` | gone |
| Missing binding cookie | `None` | burned |
| Hash mismatch | `None` | burned |
| All checks pass | values | consumed |

**Timing.** `hmac.compare_digest` protects only the comparison of the two SHA-256 digests: it does not reveal where they differ. It does **not** make the overall outcome constant-time. Unknown ids, expired records, wrong providers, missing cookies and hash mismatches take different code paths (store hit or miss, early exit) and this proposal does not equalise them; overall constant-time behaviour is **not established or claimed**. What the design relies on instead is that every failure returns the same generic page, that state ids carry 256 bits so existence cannot be enumerated, and that a failed attempt always burns the record. Uniform processing of the failure categories could be added by an implementer but is not required here and must not be assumed by verification.

Accepted consequence (transactions): anyone who already holds a valid `state` can burn that transaction with a bad request, forcing the victim to sign in again; that holder is already the login-CSRF attacker case, so this is a denial of one sign-in, not an authentication bypass. Because no callback or redemption outcome deletes a cookie, a stale or hostile callback cannot destroy a newer attempt's cookies.

| Backend | Scope | Status |
| --- | --- | --- |
| Gateway-owned in-memory store with an authenticated internal API (loopback or unix socket) | one gateway process | no secrets at rest; Streamlit reaches the store only through the API; not usable with several gateway instances |
| SQLite file | several processes on one host; survives restart within TTL | **not production-ready** until the gate in section 7 is met |
| Redis or PostgreSQL | several hosts | **not production-ready** until the gate in section 7 is met |

Because the gateway and Streamlit are separate processes, the current process-local `oauth_transactions.py` cannot serve gateway mode; a gateway deployment needs one of the rows above.

## 5. Simultaneous sign-ins

The fixed cookie name means each `/oauth/start` replaces the binding value. **Supported: one OAuth attempt per browser at a time.** If a second attempt starts (another tab or provider) before the first completes, the first callback fails closed (hash mismatch, transaction burned) and its user restarts sign-in. Example: attempt A starts (cookie value `bA`, record hash `hA`); attempt B starts and replaces the cookie (`bB`, `hB`). A's delayed callback arrives: `consume` finds A's record, burns it, sees `sha256(bB) != hA`, returns `None`; the gateway cannot attribute `bB` to A, so it **preserves** it and shows the generic failure page. B's callback then matches `hB` and succeeds. A stale callback therefore fails without touching the newer attempt's cookies. Residual limitation: each `/oauth/start` response replaces the fixed-name cookie, so if A's start response reaches the browser after B's, the cookie holds `bA` while B's record holds `hB` and B's callback fails closed; the user restarts sign-in. This is a denial of one attempt, not an authentication bypass, and follows from the one-attempt-per-browser rule. A per-browser stable binding value (set only when absent, rotated after a successful redemption, capped lifetime) would allow concurrent attempts; it is **not** chosen by default and would need its own review.

## 6. Multi-worker deployments: two separate requirements

1. **Transaction store sharing** (section 4) lets any worker or the gateway validate a callback or ticket. It does not make Streamlit sessions multi-worker safe.
2. **Session affinity for Streamlit.** `st.session_state` lives in memory in the worker that holds the page's WebSocket. Behind a load balancer every request and WebSocket of one browser session must reach the same worker (sticky sessions, e.g. cookie- or address-hash affinity). The new page load after the callback may land on any worker: it redeems the ticket from the shared store and creates its session there, and affinity must then keep its WebSocket on that worker. Without affinity a reconnect lands on a worker that has no session state, the tokens are lost, and the user must sign in again. The google/microsoft signed state needs a shared `SIH26106_OAUTH_STATE_SECRET` across workers regardless.

## 7. Gate before any persisted store is production-ready

Persisting authorization codes and PKCE verifiers (60 to 600 s) is a secret-at-rest exposure. **Encryption at rest is a mandatory deployment gate**, together with:
- key management: key from the environment or a secret manager, never in the repository, with a rotation procedure;
- an authenticated cipher from a vetted library (a new dependency decision that needs approval);
- file permissions: database `0600`, directory `0700`, owned by the service account;
- SQLite temporary and sidecar files (`-wal`, `-shm`, `-journal`): same permissions, kept on an encrypted volume or tmpfs, covered by cleanup;
- bounded rows, prompt purge of expired entries, and exclusion of the files from backups and from the repository (`.gitignore`, manifest generator uses tracked files only).
Until every item is met, only the gateway-owned in-memory option is acceptable for hosted use.

## 8. Google and Microsoft migration plan

Signed-state formats are pinned by existing tests and stay the default. Gateway mode is opt-in (`SIH26106_OAUTH_GATEWAY=1`): the exchange functions gain a variant that accepts an already-validated `code`, `verifier` and `nonce`; the signed-state path remains for local development. `SIH26106_OAUTH_REQUIRE_BINDING=1` would refuse sign-in when the gateway is not active. Both flags are proposals and do not exist.

## 9. Local development versus hosted production

- Local: no gateway; current behaviour; login-CSRF residual risk accepted for a single operator and documented.
- Hosted multi-user: gateway, HTTPS, an approved store (section 4 and 7) and, for several workers, session affinity (section 6) are all required.

## 10. Verification required before this can be called implemented

Browser matrix (Chrome, Firefox, Safari; localhost HTTP and hosted HTTPS; popup relay and same-tab fallback); both cookies visible to `st.context.cookies` during app initialization from the initial request; replayed, forged, expired, wrong-provider, missing-cookie, mismatched-cookie and cross-browser callbacks fail; concurrent redemption has exactly one winner; a second simultaneous sign-in behaves as section 5 states; no secret in URLs, logs or referrers; no callback or redemption outcome deletes or modifies a cookie, and the cookies expire by `Max-Age`; all three providers pass through the gateway; affinity test with several workers.
