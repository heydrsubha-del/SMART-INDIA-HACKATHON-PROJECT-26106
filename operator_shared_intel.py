"""operator_shared_intel.py -- Phase 7: OPTIONAL cross-user behavioural intelligence (client side). OFF by default.

Contract (covered by test_operator_shared_intel.py):
  * Disabled unless SIH26106_OPERATOR_SHARED_INTEL is truthy. Local detection never imports a network library from here and
    never depends on this module: it keeps working with Supabase unreachable.
  * Nothing is sent without ALL of: flag on, recorded consent, an explicit per-call `explicit=True` (a button press), a signed-in
    non-anonymous session, and a configured project. No automatic or background calls exist anywhere in this module.
  * A submission is rebuilt from allow-listed categorical tags only: no raw email, scan id, evidence ids, HMAC tokens, domains, IPs,
    URLs, addresses or exact timestamps (only an ISO week). No contributor identifier is sent; the server derives its own
    private reference (see supabase/proposals/20261202_operator_shared_intel.sql).
  * Submissions land in QUARANTINE. Only rows a reviewer approved are ever fetched, and the client re-validates and drops anything
    that is not an approved, schema-valid record. Unreviewed data never enters matching.
  * Shared matches are capped at "probable common operator" (one reviewed fingerprint cannot corroborate itself) and never carry
    local scan ids, tokens or evidence ids.
  * Consent withdrawal stops local participation immediately and asks the server to delete this user's contributions.
Integration status (accurate, Option A): this module is NOT called by analyzer.py and nothing matches against shared data during a
scan. The only UI use is the optional consent / submit / withdraw panel in operator_detection_ui.py. fetch_approved() and match_shared()
exist for a future, separately reviewed integration; until then Phase 7 provides local behavioural detection plus optional
contribution submission, not cross-user matching.
Server-side controls (proposal SQL): consent is re-verified (with its version) by the server on every submission, contributions are
disabled by default and switched by an admin-only setting independent of this flag.
WITHDRAWAL IS INDEPENDENT OF THE CONTRIBUTION FLAG: enabled() gates only contributing (consent grant, submit, fetch). withdraw_consent()
and retry_pending_withdrawal() work with the flag OFF (they need only a configured project and the user's own signed-in session), are
idempotent, and never contribute anything. Consent periods carry a SERVER-issued generation: each fresh grant after a withdrawal starts
a new generation, every contribution is stamped with its generation, and a withdrawal (and any retry of an old marker) removes only
generations <= the one it names, so a stale marker can never touch contributions made under renewed consent.
Confirmation rules (final pass): a transport-level success is NOT a confirmation. Every withdraw reply must be structurally valid and consistent
with the generation requested (_withdraw_info); otherwise the call counts as failed ("invalid_response"), every durable record is kept and the
UI keeps offering retry. Durable state that cannot be read (SQLite open/read error) is UNREADABLE, never "nothing pending": nothing is sent,
cleared or reported complete. One generation rule everywhere: positive non-bool int <= 2**31 - 1 (store.valid_generation).
Production migrations 20261201204522_operator_shared_intel_phase7 and 20261201210812_enable_private_operator_rls are applied. Current switches: contributions_enabled=true, approved_read_enabled=false. Client submissions still require SIH26106_OPERATOR_SHARED_INTEL, signed-in user consent, and an explicit submit action. Cross-user fetch and matching are not integrated.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
from collections.abc import MutableMapping

import operator_detection as D
import operator_detection_store as store
import operator_profiles as P

FLAG_ENV = "SIH26106_OPERATOR_SHARED_INTEL"
SCHEMA_VERSION = 1
MAX_SHARED_ROWS, MIN_FAMILIES, TIMEOUT = 500, 2, 8
_WEEK_RE = re.compile(r"^\d{4}-W(0[1-9]|[1-4]\d|5[0-3])$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_RPC = {"submit": "submit_operator_fingerprint", "fetch": "get_approved_operator_fingerprints",
        "withdraw": "withdraw_operator_contributions", "consent": "set_operator_consent"}
_KNOWN_ERRORS = {"rate_limited", "blocked", "invalid_payload", "auth_required", "queue_full", "duplicate", "consent_required",
                 "contributions_disabled"}


def enabled():
    return os.environ.get(FLAG_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def _fail(code):
    return {"ok": False, "error": code}


def _week(ts):
    try:
        d = datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None
    y, w, _ = d.isocalendar()
    return "%04d-W%02d" % (y, w)


def build_submission(profile):
    """Sanitised payload from a validated local profile, or None when too little supported evidence exists."""
    p = P.validate_profile(profile)
    if p is None:
        return None
    fams = {}
    for f in P.FAMILIES:
        v = p["families"][f]
        if v["status"] == "present" and v["tags"]:
            fams[f] = {"tags": list(v["tags"]), "origin": v["origin"]}
    wk = _week(p["observed_at"])
    payload = {"schema_version": SCHEMA_VERSION, "observed_week": wk, "families": fams}
    ok, _ = validate_submission(payload)
    return payload if ok else None


def validate_submission(payload):
    """Strict allow-list check (mirrors the server). -> (True, clean) or (False, reason). Never raises."""
    try:
        if not isinstance(payload, dict) or set(payload) != {"schema_version", "observed_week", "families"}:
            return False, "unexpected_keys"
        if payload["schema_version"] != SCHEMA_VERSION or not (isinstance(payload["observed_week"], str) and _WEEK_RE.match(payload["observed_week"])):
            return False, "bad_header"
        src = payload["families"]
        if not isinstance(src, dict) or not set(src) <= set(P.FAMILIES):
            return False, "bad_families"
        clean = {}
        for f, v in src.items():
            if not isinstance(v, dict) or set(v) != {"tags", "origin"} or v["origin"] not in P.PROVENANCE_WEIGHT:
                return False, "bad_family_entry"
            tags = v["tags"]
            if not isinstance(tags, list) or not tags or len(tags) > P.MAX_TAGS or len(set(tags)) != len(tags) \
                    or not all(P.valid_tag(f, t) for t in tags):
                return False, "bad_tags"
            clean[f] = {"tags": sorted(tags), "origin": v["origin"]}
        specific = [f for f, v in clean.items() if any(not P.is_generic(f, t) for t in v["tags"]) and f != "temporal"]
        if len(clean) < MIN_FAMILIES or len(specific) < MIN_FAMILIES:
            return False, "too_little_specific_evidence"      # generic-only fingerprints are poisoning fodder and useless for matching
        return True, {"schema_version": SCHEMA_VERSION, "observed_week": payload["observed_week"], "families": clean}
    except Exception:
        return False, "invalid"


def canonical_string(clean):
    """Canonical duplicate key: families in name order, tags sorted (byte order), origin and week EXCLUDED so relabelling or
    re-dating the same behaviour cannot dodge duplicate detection. The SQL proposal builds the identical string server-side."""
    return "".join("%s=%s;" % (f, ",".join(sorted(clean["families"][f]["tags"]))) for f in sorted(clean["families"]))


def fingerprint_hash(clean):
    return hashlib.sha256(canonical_string(clean).encode("utf-8")).hexdigest()


def sql_vocabulary():
    """The exact allow-lists the SQL proposal must mirror (for diffing Python against SQL in review)."""
    import campaign_intel as ci
    import attack_dna
    return {"ttp_auth": sorted(ci._AUTH_TAGS), "ttp_url": sorted(ci._URL_TAGS), "ttp_domain": sorted(ci._ALIGN_TAGS),
            "countries": sorted(attack_dna._ISO_3166_1_ALPHA2), "generic_ttp_url": sorted(attack_dna._GENERIC_SINGLE_TAGS["url_tactics"]),
            "generic_ttp_domain": sorted(attack_dna._GENERIC_SINGLE_TAGS["domain_alignment"]),
            "vocab": {f: rx.pattern for f, rx in P._VOCAB.items()}, "generic_prefixes": {k: list(v) for k, v in P._GENERIC_PREFIXES.items()},
            "max_tags": P.MAX_TAGS, "min_families": MIN_FAMILIES, "consent_version": store.CONSENT_VERSION}


def _base_and_key():
    import shared_intel_client as sic
    url, key = os.environ.get(sic.URL_ENV, "").strip(), os.environ.get(sic.KEY_ENV, "").strip()
    base = sic._base_url(url) if url else None
    return (base, key) if base and key and not sic._key_problem(key) else (None, None)


def default_transport(session_store):
    """Returns transport(action, payload) -> (ok, data_or_code). Uses the visitor's EXISTING contribution session only: it never
    starts a sign-in, never follows redirects and never retries. Called only from explicit user actions."""
    def run(action, payload):
        import requests
        import contribution_client as cc
        base, key = _base_and_key()
        if not base:
            return False, "not_configured"
        sess = session_store.get(cc.SESSION_KEY) if isinstance(session_store, MutableMapping) else None
        if not cc._valid_session(sess):
            return False, "auth_required"
        try:
            r = requests.post("%s/rest/v1/rpc/%s" % (base, _RPC[action]), json=payload, timeout=TIMEOUT, allow_redirects=False,
                              headers={"apikey": key, "Authorization": "Bearer " + sess["access_token"], "Content-Type": "application/json"})
        except Exception:
            return False, "unavailable"
        if r.status_code in (401, 403):
            return False, "auth_required"
        if r.status_code >= 300:
            code = ""
            try:
                code = str((r.json() or {}).get("message") or "")
            except Exception:
                pass
            return False, code if code in _KNOWN_ERRORS else "server_error"
        try:
            return True, r.json()
        except Exception:
            return False, "unavailable"
    return run


def submit(profile, explicit=False, transport=None, session_store=None):
    """Submit one sanitised fingerprint to QUARANTINE. Never raises; never auto-called."""
    if not enabled():
        return _fail("disabled")
    if explicit is not True:
        return _fail("explicit_action_required")
    if not store.get_consent()["granted"]:
        return _fail("consent_required")
    payload = build_submission(profile)
    if payload is None:
        return _fail("too_little_evidence")
    try:
        # Consent is NEVER granted or refreshed here: the server checks its own consent record (period + version) inside submit and
        # answers consent_required if the user has not granted it through grant_consent().
        ok, data = (transport or default_transport(session_store))("submit", {"p_payload": payload})
    except Exception:
        return _fail("unavailable")
    if not ok:
        return _fail(data if isinstance(data, str) else "unavailable")
    return {"ok": True, "status": "quarantined", "error": ""}          # pending reviewer approval; not used for matching


def _clean_row(row):
    if not isinstance(row, dict):
        return None
    if "status" in row and row["status"] != "approved":                  # defence in depth: the server already filters
        return None
    rid = row.get("record_id")
    if not (isinstance(rid, str) and _UUID_RE.match(rid)):
        return None
    ok, clean = validate_submission({"schema_version": SCHEMA_VERSION, "observed_week": row.get("observed_week"), "families": row.get("families")})
    return dict(clean, record_id=rid) if ok else None


def fetch_approved(transport=None, session_store=None):
    """Reviewer-approved records only, schema re-validated, bounded. [] on any problem (local detection is unaffected)."""
    if not enabled() or not store.get_consent()["granted"]:
        return []
    try:
        ok, data = (transport or default_transport(session_store))("fetch", {})
    except Exception:
        return []
    rows = data if ok and isinstance(data, list) else []
    out = [r for r in (_clean_row(x) for x in rows[:MAX_SHARED_ROWS]) if r]
    return out


def match_shared(profile, rows, now=None):
    """PURE. Compare a local profile with approved shared records using the same engine; capped at 'probable'."""
    p = P.validate_profile(profile)
    if p is None:
        return []
    out = []
    for row in rows or []:
        c = _clean_row(row)
        if not c:
            continue
        fams = {f: {"tags": [], "evidence": [], "origin": "", "status": "missing"} for f in P.FAMILIES}
        for f, v in c["families"].items():
            fams[f] = {"tags": v["tags"], "evidence": [], "origin": "historical", "status": "present"}   # reviewed, but second-hand
        wk = c["observed_week"]
        try:
            obs = datetime.datetime.fromisocalendar(int(wk[:4]), int(wk[6:]), 1).strftime("%Y-%m-%d 00:00:00")
        except ValueError:
            continue
        other = {"scan_id": c["record_id"], "observed_at": obs, "families": fams, "tokens": {}}
        rel = D.compare_profiles(p, other, now or p["observed_at"])
        if D._rank(rel["classification"]) > 2:
            rel["classification"] = "probable_common_operator"
            rel["capped_by"] = rel["capped_by"] + ["shared records cannot corroborate themselves"]
        if D._rank(rel["classification"]) >= 1:
            out.append(dict(rel, source="shared_reviewed", rotation={}))
    out.sort(key=lambda r: (-D._rank(r["classification"]), -r["score"], r["other_scan_id"]))
    return out[:D.MAX_CANDIDATES]


def _gen_ok(g):
    return store.valid_generation(g)                 # one rule everywhere: positive non-bool int <= 2**31 - 1


def _int_ok(v):
    """Non-negative non-bool int within the SQL int range (deleted / withdrawn_up_to / current_generation may legitimately be 0)."""
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 2 ** 31 - 1


def _gen_from(data):
    g = data.get("generation") if isinstance(data, dict) else None
    return g if _gen_ok(g) else 0


def _valid_grant(data):
    """Strict contract for a consent GRANT response: a dict with granted is True, applied is True and a positive non-bool integer
    generation. Anything else (missing/false/contradictory fields, bool or non-positive generation, non-dict) is invalid -> fail closed."""
    return (isinstance(data, dict) and data.get("granted") is True and data.get("applied") is True and _gen_ok(data.get("generation")))


def grant_consent(transport=None, session_store=None):
    """Contribution-side action (requires the flag): ask the server to open a consent period, validate the reply STRICTLY, and only then
    record local consent WITH the server-issued generation. A grant after a local withdrawal (or while one is pending) always starts a
    NEW period (p_new_period), so an old pending withdrawal can never reach the renewed period.
    Failure handling (nothing is ever recorded locally on an invalid reply, and no generation is ever invented):
      * transport failure / exception        -> {"ok": False, "error": <code>}  (server state: request may or may not have arrived; a later
                                                successful grant returns the authoritative generation)
      * ok reply that fails validation       -> {"ok": False, "error": "invalid_response", "remote_consent": "unknown"}
      * valid reply but local save fails      -> compensation (_compensate_grant) with remote_consent in
                                                revoked | newer_consent_active | pending_withdrawal | active | unknown
    -> {"ok": True, "generation", "error": ""} on success."""
    if not enabled():
        return _fail("disabled")
    try:
        tr = transport or default_transport(session_store)
        renewing = (not store.get_consent()["granted"]) or store.withdrawal_pending() or store.get_local_cleanup_pending() is not None
        ok, data = tr("consent", {"p_version": store.CONSENT_VERSION, "p_granted": True, "p_new_period": bool(renewing)})
    except Exception:
        return _fail("unavailable")
    if not ok:
        return _fail(data if isinstance(data, str) else "unavailable")
    if not _valid_grant(data):
        return dict(_fail("invalid_response"), remote_consent="unknown")
    gen = data["generation"]
    if store.set_consent(True, generation=gen):
        return {"ok": True, "generation": gen, "error": ""}
    return dict(_fail("not_persisted"), generation=gen, remote_consent=_compensate_grant(tr, gen))


def _compensate_grant(tr, gen):
    """Undo (or durably queue the undoing of) a server consent period that could not be recorded locally. The revoke is GENERATION-AWARE
    (p_expected_generation): the server applies it only if that exact period is still current, and says so in `applied`.
      revoked               applied is True, granted is False, generation == gen -> that period is now revoked
      newer_consent_active  applied is False and the server reports a NEWER generation -> nothing was revoked, nothing queued
                            (a newer period belongs to a deliberate renewal and is never touched)
      pending_withdrawal    the revoke failed or its reply was unusable/contradictory -> a durable withdrawal marker for `gen` is queued
      active                ... and no marker could be stored: remote consent may still be active"""
    verdict = None
    try:
        ok, data = tr("consent", {"p_version": store.CONSENT_VERSION, "p_granted": False, "p_expected_generation": gen})
        if ok and isinstance(data, dict) and isinstance(data.get("applied"), bool) and _gen_ok(data.get("generation")):
            if data["applied"] is True and data.get("granted") is False and data["generation"] == gen:
                verdict = "revoked"
            elif data["applied"] is False and data["generation"] > gen and data.get("granted") is True:
                verdict = "newer_consent_active"
    except Exception:
        pass
    if verdict:
        return verdict
    if store.set_withdrawal_pending(True, gen):
        return "pending_withdrawal"
    return "active"


def _reason(data):
    return data if isinstance(data, str) and data in ("not_configured", "auth_required", "unavailable", "server_error", "rate_limited", "blocked") else "unavailable"


_INVALID = {"valid": False, "verified": False}


def _withdraw_info(requested, data):
    """Validate and interpret the reply of ONE withdraw call (the proposal's withdraw_operator_contributions result). The reply must be a
    dict with EXACTLY-typed fields: deleted, withdrawn_up_to, current_generation (non-negative non-bool ints <= 2**31 - 1) and
    active_consent_preserved, consent_revoked (bools), and must be consistent with the request:
      * withdrawn_up_to == min(requested, current_generation) for a known generation, or current_generation - 1 (preserved) /
        current_generation (nothing active) for a NULL request;
      * the two flags are never both true; revoked needs current_generation <= requested (known) and is impossible for NULL;
        preserved needs current_generation > requested (known) or a positive current_generation (NULL).
    Anything else ({} included, extra-missing/wrong-typed/contradictory fields, non-dict) -> {"valid": False, "verified": False}: the
    caller must treat the call as NOT confirmed and keep every durable record. Valid -> {"valid": True, "verified": True, ...}."""
    if not isinstance(data, dict):
        return dict(_INVALID)
    if requested is not None and not _gen_ok(requested):
        return dict(_INVALID)
    for k in ("deleted", "withdrawn_up_to", "current_generation"):
        if not _int_ok(data.get(k)):
            return dict(_INVALID)
    pres, rev = data.get("active_consent_preserved"), data.get("consent_revoked")
    if not (isinstance(pres, bool) and isinstance(rev, bool)) or (pres and rev):
        return dict(_INVALID)
    upto, cur = data["withdrawn_up_to"], data["current_generation"]
    if requested is not None:
        if upto != min(requested, cur):
            return dict(_INVALID)
        if (pres and not cur > requested) or (rev and not (cur >= 1 and cur <= requested)):
            return dict(_INVALID)
        return {"valid": True, "verified": True, "preserved_generation": None, "preserved_unidentified": False}
    if rev:
        return dict(_INVALID)                                   # an unknown-generation request can never revoke consent
    if pres:
        if cur < 1 or upto != cur - 1:
            return dict(_INVALID)
        return {"valid": True, "verified": True, "preserved_generation": cur, "preserved_unidentified": False}
    if upto != cur:
        return dict(_INVALID)
    return {"valid": True, "verified": True, "preserved_generation": None, "preserved_unidentified": False}


def _send_marker(transport, session_store, generation, unknown):
    """Idempotent server withdrawal for what a marker covers. -> (ok, reason, info). A known `generation` > 0 withdraws that period and older
    (the server revokes consent only if that period is still the active one). An UNKNOWN part is sent as NULL, which the server confines to
    periods OLDER than any active consent: an unknown-generation request NEVER revokes an active period, and this client never sends an
    unconditional revoke. Success requires every call to return a STRUCTURALLY VALID reply that confirms the requested operation (_withdraw_info); a malformed,
    incomplete or contradictory reply is a failure ("invalid_response") even though the transport succeeded. info comes from the last call."""
    try:
        tr = transport or default_transport(session_store)
        unknown = bool(unknown) or generation <= 0          # a marker with no known generation is, by definition, an unknown one
        calls = ([{"p_generation": generation}] if generation > 0 else []) + ([{"p_generation": None}] if unknown else [])
        info = {}
        for payload in calls:
            ok, data = tr("withdraw", payload)
            if not ok:
                return False, _reason(data), {}
            info = _withdraw_info(payload["p_generation"], data)
            if not info.get("valid"):                       # transport success alone is NOT confirmation: malformed/ambiguous -> not confirmed
                return False, "invalid_response", {"verified": False}
        return True, "", info
    except Exception:
        return False, "unavailable", {}


def _reconcile_local():
    """Apply the durable local-cleanup record. -> (done, newer_local_generation_preserved|None). Never touches a newer local consent."""
    cl = store.get_local_cleanup_pending()
    if cl is None:
        return True, None
    if store.is_unreadable(cl):                              # cannot read the record: fail closed, change nothing
        return False, None
    status, lg = store.remove_local_consent_upto(cl)
    if status == "failed":
        return False, None
    store.clear_local_cleanup_pending(cl)                    # conditional: a higher record queued meanwhile stays
    return store.get_local_cleanup_pending() is None, (lg if status == "preserved_newer" else None)


def _unreadable_result():
    """Fail-closed result when the durable withdrawal state cannot be read: nothing was sent, nothing was cleared, retry stays offered."""
    return {"local": False, "server": "failed", "pending": True, "local_pending": True, "preserved_generation": None,
            "unresolved": "storage_unreadable", "local_preserved_generation": None, "complete": False,
            "error": "storage_unreadable", "queued": True}


def _run_withdrawal(transport, session_store):
    """Core of withdraw_consent()/retry_pending_withdrawal(). Resolves BOTH halves and reports each:
        local  : the durable local-cleanup record is resolved (this device holds no consent that belongs to this withdrawal)
        server : ok | failed | none (nothing queued for the server)
    The marker is cleared only when the server confirmed AND local cleanup is confirmed; local cleanup is attempted before the server call
    and once more after remote confirmation. Result keys: local, server, pending (marker or local record still stored), local_pending,
    complete, preserved_generation (server kept an ACTIVE period), unresolved, local_preserved_generation (a newer LOCAL consent was kept),
    and on failure error + queued."""
    marker = store.get_withdrawal_marker()
    if store.is_unreadable(marker) or store.is_unreadable(store.get_local_cleanup_pending()):
        # An SQLite open/read error is NOT 'nothing pending': fail closed, send nothing, clear nothing, keep offering retry.
        return _unreadable_result()
    local_done, local_kept = _reconcile_local()
    marker = store.get_withdrawal_marker()
    if store.is_unreadable(marker):
        return _unreadable_result()
    server, reason, info = "none", "", {}
    if marker is not None:
        g, u = marker
        ok, reason, info = _send_marker(transport, session_store, g, u)
        server = "ok" if ok else "failed"
        if ok and not local_done:
            local_done, kept2 = _reconcile_local()           # second local attempt AFTER remote confirmation
            local_kept = kept2 if kept2 is not None else local_kept
        if ok and local_done:
            store.clear_withdrawal_pending(g, u)
    cleanup_pending = store.get_local_cleanup_pending() is not None
    preserved = info.get("preserved_generation")
    unresolved = None
    if info.get("verified") is False:
        unresolved = "active_consent_unverified"
    elif preserved or info.get("preserved_unidentified"):
        unresolved = "active_consent_preserved"
    pending = store.withdrawal_pending() or cleanup_pending
    r = {"local": not cleanup_pending, "server": server, "pending": pending, "local_pending": cleanup_pending,
         "preserved_generation": preserved, "unresolved": unresolved, "local_preserved_generation": local_kept,
         "complete": server in ("ok", "none") and not pending and unresolved is None}
    if server == "failed":
        r["error"], r["queued"] = reason, True
    return r


def withdraw_consent(transport=None, session_store=None):
    """User-requested withdrawal. Works whether or not contributions are enabled. BOTH halves are queued durably in ONE transaction first
    (server marker + local-cleanup record, store.queue_withdrawal) and only then executed, so a failure of either half is recoverable.
    If they cannot be stored (ephemeral session, database failure) nothing is queued: the server is asked once and local consent is removed
    only after the server confirms; on failure local consent is left as it was ("queued": False).
    NEVER reports complete while either side is unresolved; an unknown-generation withdrawal that finds an ACTIVE newer period reports
    preserved_generation/unresolved and leaves that period active (it is never blindly revoked)."""
    consent = store.get_consent()
    gen = consent.get("generation") or 0
    ephemeral = store.is_ephemeral()
    if store.queue_withdrawal(gen):
        return _run_withdrawal(transport, session_store)
    ok, reason, info = _send_marker(transport, session_store, gen, gen == 0)
    base = {"preserved_generation": None, "unresolved": None, "local_preserved_generation": None, "ephemeral": ephemeral}
    if not ok:
        return dict(base, local=False, server="failed", pending=store.withdrawal_pending(), local_pending=False, complete=False,
                    error=reason, queued=False)
    status, lg = store.remove_local_consent_upto(gen)
    local_ok = status != "failed"
    preserved = info.get("preserved_generation")
    unresolved = ("active_consent_unverified" if info.get("verified") is False
                  else "active_consent_preserved" if (preserved or info.get("preserved_unidentified")) else None)
    r = dict(base, local=local_ok, server="ok", pending=store.withdrawal_pending(), local_pending=not local_ok, preserved_generation=preserved,
             unresolved=unresolved, local_preserved_generation=(lg if status == "preserved_newer" else None))
    r["complete"] = local_ok and not r["pending"] and unresolved is None
    if not local_ok:
        r["error"], r["queued"] = "local_cleanup_failed", False
    return r


def retry_pending_withdrawal(transport=None, session_store=None):
    """Retry/reconcile an unconfirmed withdrawal (server and/or local half). Independent of the contribution flag and of current consent;
    idempotent; driven only by the durable records; never sends a revoke; never touches a newer local consent or a newer server period;
    clears the marker only when the server confirmed AND local cleanup is confirmed. {"server": "none", "pending": False, ...} if nothing queued."""
    if store.get_withdrawal_marker() is None and store.get_local_cleanup_pending() is None:
        return {"server": "none", "pending": False, "local": True, "local_pending": False, "complete": True, "unresolved": None,
                "preserved_generation": None, "local_preserved_generation": None}
    return _run_withdrawal(transport, session_store)
