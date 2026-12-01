"""operator_detection_ui.py -- Phase 7: Streamlit panel for Common Operator Detection.

Display-only over result["operator_detection"] (computed once by analyzer.py). It never runs detection, never touches a score or
verdict and never calls the network on its own: shared-intelligence actions run only from explicit button presses, and only
when SIH26106_OPERATOR_SHARED_INTEL is on. Every section is fail-soft; a failure shows one line instead of breaking the page.
Uses only: markdown, caption, info, warning, dataframe, expander, columns, selectbox, text_input, button, toggle.
"""
from __future__ import annotations

import re

import operator_detection as D
import operator_detection_store as store
import operator_shared_intel as shared

FAMILY_LABEL = {"ttp": "Attack DNA / TTPs", "linguistic": "Linguistic", "bec": "BEC / workflow", "infrastructure": "Infrastructure behaviour",
                "targeting": "Targeting", "temporal": "Temporal"}
REVIEW_LABEL = {"unreviewed": "Unreviewed", "needs_info": "Needs more information", "related": "Analyst: likely related", "unrelated": "Analyst: unrelated"}
STATUS_TEXT = {
    "no_identity": ("info", "Common operator detection needs a valid scan id; none was available for this message."),
    "insufficient_profile": ("info", "Too little supported behavioural evidence in this message to build a profile; nothing was compared."),
    "storage_unavailable": ("warning", "Your retained history could not be read, so no comparison was made. This is not a finding of no similarity."),
    "no_history": ("info", "No earlier retained scans to compare with yet. Behavioural similarity needs at least one prior observation."),
    "no_candidates": ("info", "No earlier scan shared enough specific behaviour. Similarity below the thresholds is not reported."),
    "key_unavailable": ("warning", "Behavioural history continuity is unavailable: the local key that links earlier observations is missing or damaged. "
                       "Nothing was compared or saved. Resetting the behavioural history (below) deletes only your operator profiles and reviews."),
    "error": ("warning", "Common operator detection could not run for this message."),
}


def _t(v, n=120):
    """Plain, markdown-safe text (values here are validated vocab/ids, but nothing is trusted at render time)."""
    return re.sub(r"[`*_<>\[\]|\\]", " ", str(v if v is not None else "-"))[:n]


def _table(st, rows, table=None):
    try:
        import pandas as pd
        df = pd.DataFrame(rows)
        (table(df) if callable(table) else st.dataframe(df, hide_index=True))
    except Exception:
        for r in rows[:20]:
            st.markdown("- " + "; ".join("%s: %s" % (_t(k), _t(v)) for k, v in r.items()))


def candidate_rows(det):
    rows = []
    for c in (det.get("candidates") or [])[:D.MAX_CANDIDATES]:
        if not isinstance(c, dict):
            continue
        rows.append({
            "Candidate": _t(c.get("source_label")) + " \u00b7 " + _t(str(c.get("other_scan_id", ""))[:11] + "\u2026"),
            "Classification": D.CLASS_LABEL.get(c.get("classification"), "Insufficient evidence"),
            "Similarity": "%.2f" % float(c.get("score") or 0), "Evidence confidence": "%.2f" % float(c.get("confidence") or 0),
            "Matching families": ", ".join(FAMILY_LABEL.get(f, f) for f in (c.get("qualifying_families") or [])) or "-",
            "Evidence (this scan)": ", ".join(sorted({e for x in (c.get("families") or []) if x.get("qualifying") for e in x.get("evidence_current", [])})[:8]) or "-",
            "Review": REVIEW_LABEL.get(c.get("analyst_status"), "Unreviewed"),
            "Repeats collapsed": int(c.get("repeat_observations") or 0),
        })
    return rows


def render(st, result, key="opd", table=None, draw_graph=None, session_store=None):
    """Render the panel. `table(df)` / `draw_graph(networkx_graph)` are optional app-supplied renderers."""
    try:
        det = result.get("operator_detection") if isinstance(result, dict) else None
        if not isinstance(det, dict):
            st.caption("Common operator detection is not available for this result.")
            return
        st.caption("Behavioural similarity to your own earlier scans, even when domains, IPs and hosting changed. "
                   "It is not attribution and never identifies a person or group. " + D.LIMITATIONS[1])
        lvl = STATUS_TEXT.get(det.get("status"))
        if lvl:
            (st.warning if lvl[0] == "warning" else st.info)(lvl[1])
        if det.get("status") == "key_unavailable":
            _reset(st, key)
        if det.get("persistence") == "ephemeral":
            st.caption("This session has no persistent storage, so nothing about this scan was saved and no history can build up.")
        elif det.get("persistence") == "not_saved" and det.get("status") not in ("no_identity", "insufficient_profile", "key_unavailable"):
            st.caption("This scan's behavioural profile could not be saved.")
        summ = det.get("profile_summary") if isinstance(det.get("profile_summary"), dict) else {}
        if summ:
            st.caption("Feature families: " + " \u00b7 ".join("%s %s" % (FAMILY_LABEL.get(f, f), _t(v.get("status"))) for f, v in summ.items() if isinstance(v, dict))
                       + ". Missing or unsupported families never count as matches.")
        rows = candidate_rows(det)
        if rows:
            _table(st, rows, table)
            st.caption("Sources found: %d independent group(s). Repeated observations from one source are collapsed and never count as corroboration." % int(det.get("corroborating_sources") or 0))
            for i, c in enumerate((det.get("candidates") or [])[:D.MAX_CANDIDATES]):
                if isinstance(c, dict):
                    _candidate_detail(st, c, str(result.get("scan_id", "")), "%s_%d" % (key, i))
        _timeline(st, det, table)
        _rotation(st, det)
        _graph(st, result, det, key, draw_graph)
        _shared(st, result, key, session_store)
        st.caption(" ".join(_t(x, 240) for x in (det.get("limitations") or [])[:3]))
    except Exception:
        try:
            st.caption("The common operator panel could not be displayed for this message.")
        except Exception:
            pass


def _candidate_detail(st, c, scan_id, key):
    with st.expander("%s \u2014 %s" % (_t(c.get("source_label")), D.CLASS_LABEL.get(c.get("classification"), "Insufficient evidence")), expanded=False):
        st.markdown(_t(c.get("explanation"), 400))
        fam_rows = [{"Family": FAMILY_LABEL.get(x["family"], x["family"]), "Weight": "%d%%" % round(x["weight"] * 100), "Similarity": "%.2f" % x["similarity"],
                     "Specific overlap": "yes" if x["qualifying"] else "no", "Shared tags": ", ".join(_t(t, 40) for t in x["shared_tags"]) or "-",
                     "Evidence (this scan)": ", ".join(x["evidence_current"][:6]) or "-", "Provenance": _t(x["origin_current"])}
                    for x in (c.get("families") or []) if isinstance(x, dict)]
        if fam_rows:
            _table(st, fam_rows)
        miss = [m for m in (c.get("missing_families") or []) if isinstance(m, dict)]
        if miss:
            st.caption("Not compared: " + "; ".join("%s (%s)" % (FAMILY_LABEL.get(m.get("family"), m.get("family")), _t(m.get("reason"))) for m in miss))
        parts = c.get("confidence_parts") or {}
        st.caption("Evidence confidence = coverage %.2f \u00d7 provenance %.2f \u00d7 freshness %.2f. %s" % (
            parts.get("coverage", 0), parts.get("provenance", 0), parts.get("freshness", 0), " ".join(_t(x, 160) for x in (c.get("capped_by") or []))))
        other = str(c.get("other_scan_id", ""))
        cur = c.get("analyst_status", "unreviewed")
        opts = list(store.REVIEW_STATUSES)
        pick = st.selectbox("Analyst review", opts, index=opts.index(cur) if cur in opts else 0, format_func=lambda s: REVIEW_LABEL.get(s, s), key=key + "_rv")
        if st.button("Save review", key=key + "_save") and pick != cur:
            st.caption("Review saved." if store.set_review(scan_id, other, pick) else "Review could not be saved.")


def _reset(st, key):
    """Explicit, confirmed reset only; never automatic."""
    sure = st.toggle("I understand this deletes my behavioural profiles and reviews", value=False, key=key + "_reset_ok")
    if sure and st.button("Reset behavioural history", key=key + "_reset"):
        st.caption("Behavioural history reset. Rescan to start a new history." if store.reset_identity_history() else "Reset could not be completed.")


def _timeline(st, det, table):
    tl = [r for r in (det.get("timeline") or []) if isinstance(r, dict)]
    if len(tl) > 1:
        st.markdown("**Campaign relationship timeline**")
        _table(st, [{"Observed (storage time)": _t(r.get("observed_at")), "Observation": _t(r.get("source")),
                     "Scan": _t(str(r.get("scan_id", ""))[:11] + "\u2026"),
                     "Relation to this scan": D.CLASS_LABEL.get(r.get("classification"), "This scan" if r.get("role") == "current" else "-")} for r in tl], table)
        cad = det.get("cadence") if isinstance(det.get("cadence"), dict) else {}
        st.caption("Cadence: %s. Times are when scans were retained, not send dates or confirmed attack events." % _t(cad.get("status", "insufficient")))


def _rotation(st, det):
    rp = [r for r in (det.get("rotation_patterns") or []) if isinstance(r, dict)]
    if rp:
        st.markdown("**Infrastructure rotation patterns**")
        _table(st, [{"Earlier scan": _t(str(r.get("other_scan_id", ""))[:11] + "\u2026"), "Changed": ", ".join(k.replace("_", " ") for k in r.get("rotated", [])) or "-",
                     "Reused": ", ".join(k.replace("_", " ") for k in r.get("reused", [])) or "-"} for r in rp])
        st.caption("Behaviour matched while these infrastructure elements changed (compared only as keyed tokens; raw values are not kept). "
                   "Rotation is context, not proof.")


def _graph(st, result, det, key, draw_graph):
    if not det.get("graph_edges") or not callable(draw_graph):
        return
    with st.expander("Behavioural associations in the entity graph", expanded=False):
        try:
            draw_graph(D.combined_graph(result.get("entity_graph"), det))
            st.caption("Dashed/labelled \u2018behavioural similarity\u2019 edges are inferred from specific, evidence-cited behaviour. They are separate from "
                       "observed relationships and never state ownership or attribution.")
        except Exception:
            st.caption("The graph could not be drawn here; the table above is the complete record.")


_WITHDRAW_ERRORS = {
    "not_configured": "No shared-intelligence project is configured for this deployment, so the server could not be contacted.",
    "auth_required": "You are not signed in to the contribution service (or your session expired), so the server refused the request.",
    "unavailable": "The server could not be reached.",
    "server_error": "The server reported an error.",
    "rate_limited": "The server asked you to try again later.",
    "blocked": "The server refused the request.",
    "invalid_response": "The server's reply could not be verified as a confirmation.",
    "storage_unreadable": "This device's stored withdrawal state could not be read, so nothing was changed.",
}


def _why(code):
    return _WITHDRAW_ERRORS.get(code, _WITHDRAW_ERRORS["unavailable"])


def _withdrawal_controls(st, key, session_store):
    """Always available, independent of the contribution flag: pending-withdrawal status + retry, and explicit withdrawal while a local
    consent exists. These only ever WITHDRAW; they can never grant consent or contribute. Nothing is reported as done until the server
    has confirmed it: a failure is shown as pending with its reason."""
    pending = store.withdrawal_pending() or store.get_local_cleanup_pending() is not None
    consent = store.get_consent()["granted"]
    if not (pending or consent):
        return
    with st.expander("Withdraw shared contributions", expanded=bool(pending)):
        if pending:
            st.warning("PENDING: the server has not yet confirmed the removal of your earlier contributions. It covers only contributions "
                       "made before the withdrawal; consent you give again later is not affected. You can retry at any time, even with "
                       "sharing turned off.")
            if st.button("Retry withdrawal", key=key + "_retry"):
                st.caption(_withdraw_message(shared.retry_pending_withdrawal(session_store=session_store)))
        if consent and st.button("Withdraw consent and delete my contributions", key=key + "_withdraw"):
            r = shared.withdraw_consent(session_store=session_store)
            st.caption(_withdraw_message(r))


def _withdraw_message(r):
    """One honest message for a withdraw_consent()/retry_pending_withdrawal() result. 'Complete' is only ever said when BOTH the server and
    this device are confirmed and nothing newer/unverified is left unresolved."""
    server, why = r.get("server"), _why(r.get("error"))
    if r.get("error") == "storage_unreadable":
        return ("NOT complete: the stored withdrawal state on this device could not be read, so nothing was sent or cleared. Your pending "
                "withdrawal records are untouched. Retry later.")
    if server == "failed" and r.get("queued") is False:
        return ("NOT withdrawn: the server did not confirm (%s) and no retry could be stored in this session, so your consent was left as it "
                "was. Try again later." % why)
    if server == "failed" and r.get("error") == "invalid_response":
        return ("NOT complete: the server's reply could not be verified as a confirmation, so nothing was marked as withdrawn. The "
                "withdrawal stays queued; you can retry it here.")
    if r.get("error") == "local_cleanup_failed":
        return ("The server confirmed the withdrawal, but this device could not remove your local consent and could not queue that step, so "
                "it still shows as active here. Try again.")
    note = (" A newer consent you gave on this device afterwards was left untouched."
            if r.get("local_preserved_generation") else "")
    if r.get("unresolved") == "active_consent_preserved":
        gen = r.get("preserved_generation")
        return ("NOT complete: older contributions were removed, but a newer consent period%s is still ACTIVE on your account. It was left "
                "active on purpose because this device could not prove it belongs to this withdrawal. Withdraw it from the device where you "
                "renewed it, or give consent here again and withdraw that.%s" % (" (generation %s)" % gen if gen else "", note))
    if r.get("unresolved") == "active_consent_unverified":
        return ("NOT complete: the server did not say whether a newer consent period is still active. Treat your current server-side "
                "consent as unresolved and check it from the device that renewed it.%s" % note)
    if server in ("ok", "none") and r.get("local_pending"):
        return ("Server confirmed%s, but the removal of your consent on THIS device is still pending. Retry to finish it." %
                ("" if server == "ok" else " (nothing queued)"))
    if server == "failed" and r.get("local_pending"):
        return ("Neither side is confirmed: the server (%s) and the removal of your local consent are both queued. Retry to finish." % why)
    if server == "failed":
        return "Consent removed on this device. Server deletion is NOT confirmed (%s); it is queued and you can retry it here.%s" % (why, note)
    if r.get("complete"):
        return ("Withdrawal complete: the server confirmed the removal of your earlier contributions and this device no longer holds the consent."
                if server == "ok" else "Nothing is pending.") + note
    return "Withdrawal is not complete: another withdrawal is still pending.%s" % note


def _grant_message(r):
    if r.get("ok"):
        return "Consent recorded."
    remote = r.get("remote_consent")
    if r.get("error") == "invalid_response":
        return ("Consent was NOT recorded on this device: the server's reply could not be verified. The server may nevertheless have opened a "
                "consent period that this device cannot see. Give consent again to obtain a verified period; you can withdraw it afterwards.")
    if r.get("error") == "not_persisted":
        base = "Consent could NOT be saved on this device. "
        if remote == "revoked":
            return base + "The server consent opened for this attempt was cancelled, so nothing from this attempt is active."
        if remote == "newer_consent_active":
            return base + "A newer consent period is active on your account (given elsewhere). It was left untouched; this device holds no consent."
        if remote == "pending_withdrawal":
            return base + "The server consent could not be cancelled yet; a withdrawal is queued and will be applied when you retry in the withdrawal section."
        return base + "The server may still hold a consent record from this attempt that this device cannot track; withdraw from a session that can store data, or contact the operator."
    return "Consent could not be recorded: %s" % (_why(r.get("error")) if r.get("error") in _WITHDRAW_ERRORS else _t(r.get("error")))


def _shared(st, result, key, session_store):
    _withdrawal_controls(st, key, session_store)
    if not shared.enabled():
        st.caption("Shared intelligence is off. Local detection works fully offline and sends nothing. Turning it off does not stop you "
                   "from withdrawing earlier contributions.")
        return
    with st.expander("Shared intelligence (optional, consent required)", expanded=False):
        st.caption("This panel only records consent and submits fingerprints for review. Phase 7 does not match scans against shared data.")
        st.caption("Only sanitised behavioural tags are ever submitted \u2014 never email content, addresses, domains, IPs, URLs, scan ids or evidence ids. "
                   "Submissions are quarantined until a reviewer approves them; unreviewed data is never used for matching.")
        consent = store.get_consent()["granted"]
        want = st.toggle("I consent to share sanitised behavioural fingerprints", value=consent, key=key + "_consent")
        if want and not consent:
            r = shared.grant_consent(session_store=session_store)
            st.caption(_grant_message(r))
        if consent and not want:
            r = shared.withdraw_consent(session_store=session_store)
            st.caption(_withdraw_message(r))
        if consent and want and st.button("Submit this fingerprint for review", key=key + "_submit"):
            res = shared.submit(store.load_profile(result.get("scan_id")), explicit=True, session_store=session_store)
            st.caption("Submitted to quarantine; pending reviewer approval." if res.get("ok") else "Not submitted: %s." % _t(res.get("error")))
