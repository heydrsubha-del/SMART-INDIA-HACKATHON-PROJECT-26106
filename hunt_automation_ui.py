"""Phase 8.9 UI for Threat Hunting Automation. Display and session state only: queries are validated and run by thql.py through
hunt_automation.py (no SQL built from query text, no eval, no response actions). Scheduled runs happen only while the page is
open AND the analyst switched automatic runs on; analyst acknowledgement is the only thing a notification does."""
import time

import pandas as pd

import hunt_automation as ha
import thql

_RUN_LABEL = {"success": "Success", "timed_out": "Timed out (incomplete)", "incomplete": "Incomplete", "failed": "Failed",
              "abandoned": "Interrupted / abandoned", "skipped": "Skipped (no data)"}
_FINDING_LABEL = {"baseline": "Baseline", "new": "NEW", "possibly_new": "Possibly new (earlier run incomplete)", "changed": "Changed",
                  "unchanged": "Unchanged", "uncertain": "Not comparable (no stable record id)",
                  "gone": "No longer matched (confirmed: complete runs, same emails)",
                  "unverified": "No longer matched - NOT confirmed (incomplete run or data not provably identical)",
                  "unverified_absent": "No longer matched - NOT confirmed"}


def _run_text(r):
    """Zero matches is a successful complete run, shown as such; it is never confused with a failure."""
    if r.get("status") == "success" and r.get("matched") == 0:
        return "Success (no matches)"
    return _RUN_LABEL.get(r.get("status"), str(r.get("status")))
_FREQ_KEYS = list(ha.FREQUENCIES)


def _freq_label(k):
    return ha.FREQUENCIES.get(k, ("?", None))[0]


def _flash(st, key, level, text):
    st.session_state[key + "_flash"] = (level, text)
    st.rerun()


def _state(h):
    if h["running"]:
        return "Running"
    if h["due"]:
        return "Due"
    if h["enabled"] and ha._seconds(h["frequency"]):
        return "Not yet due"
    return "-"


def render(st, key, get_store_conn, cases, get_conns, campaign_map, table):
    """get_store_conn: callable -> a dedicated sqlite connection for the hunt tables (closed here). cases / get_conns / campaign_map are
    the same inputs the THQL panel uses. A storage failure only affects this panel."""
    conn = None
    try:
        conn = get_store_conn()
        if not ha.ensure_schema(conn):
            st.warning("Hunt storage could not be initialised; saved hunts are unavailable right now.")
            return
        _render(st, key, conn, cases, get_conns, campaign_map, table)
    except Exception as e:
        if type(e).__name__ in ("RerunException", "StopException"):      # Streamlit control flow must propagate
            raise
        st.caption("The threat hunting automation panel could not be displayed for this message.")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _render(st, key, conn, cases, get_conns, campaign_map, table):
    flash = st.session_state.pop(key + "_flash", None)
    if isinstance(flash, tuple) and len(flash) == 2:
        getattr(st, flash[0] if flash[0] in ("success", "warning", "error", "info") else "info")(flash[1])
    st.caption("Save THQL queries as hunts, run them on demand or on an opt-in schedule, and review what changed since the last run. "
               "Findings are leads, not conclusions; nothing here changes a score or takes an incident-response action.")

    auto = st.checkbox("Run due scheduled hunts automatically while this page is open", key=key + "_auto", value=False,
                       help="Off by default. There is no background service: due hunts run only when this page is open and active, at most %d per check, "
                            "and never two at once for the same hunt." % ha.MAX_AUTO_RUNS_PER_PASS)
    if auto and time.time() - float(st.session_state.get(key + "_chk", 0) or 0) >= ha.MIN_CHECK_GAP_SECONDS:
        st.session_state[key + "_chk"] = time.time()
        r = ha.run_due(conn, cases, get_conns, campaign_map)
        if r["ran"]:
            st.session_state[key + "_lastauto"] = "Last automatic check ran %d hunt(s): %s." % (
                len(r["ran"]), ", ".join(_RUN_LABEL.get(s, s) for _h, s in r["ran"]))
        if r["waiting_for_data"]:
            st.caption("%d due email hunt(s) are waiting for analysed emails in this session." % r["waiting_for_data"])
    if st.session_state.get(key + "_lastauto"):
        st.caption(st.session_state[key + "_lastauto"])

    hunts = ha.list_hunts(conn)
    notes = ha.list_notifications(conn, True, 50)
    s = ha.summary(hunts, notes)
    cols = st.columns(5)
    for c, (lab, val) in zip(cols, (("Saved hunts", s["total"]), ("Enabled", s["enabled"]), ("Due now", s["due"]),
                                    ("Last run failed", s["failed_last"]), ("Unread notifications", s["unread"]))):
        c.metric(lab, val)

    with st.expander("Analyst notifications (%d unread)" % len(notes), expanded=bool(notes)):
        if not notes:
            st.caption("No unread notifications.")
        for n in notes[:20]:
            msg = ha._md(n["message"], 400)
            (st.error if n["kind"] in ("failed", "abandoned") else st.warning if n["kind"] in ("incomplete", "attention") else st.info)(msg)
            if st.button("Acknowledge", key="%s_ack_%s" % (key, n["note_id"])):
                ha.acknowledge(conn, n["note_id"])
                st.rerun()
        if len(notes) > 1 and st.button("Acknowledge all", key=key + "_ackall"):
            ha.acknowledge(conn)
            st.rerun()

    if hunts:
        table(pd.DataFrame([{"Hunt": h["name"], "State": "Enabled" if h["enabled"] else "Disabled", "Schedule": _freq_label(h["frequency"]),
                             "Due": _state(h), "Last run": h["last_run_at"] or "-", "Last status": "Running" if h["running"] else _RUN_LABEL.get(h["last_status"], "-"),
                             "Next due": h["next_due_at"] or "-", "Runs": h["run_count"]} for h in hunts]))
    else:
        st.caption("No saved hunts yet. Create one below; a hunt is disabled and manual until you choose otherwise.")

    with st.expander("Create a hunt", expanded=not hunts):
        _form(st, key + "_new", conn, None)

    if not hunts:
        return
    ids = [h["hunt_id"] for h in hunts]
    by_id = {h["hunt_id"]: h for h in hunts}
    hid = st.selectbox("Manage hunt", ids, key=key + "_sel", format_func=lambda i: by_id[i]["name"] if i in by_id else str(i))
    h = by_id.get(hid)
    if not h:
        return
    st.caption("Description: %s" % (h["description"] or "-"))
    st.code(h["query"], language=None)
    if not h["frequency_valid"]:
        st.warning("The stored schedule is not recognised, so this hunt is treated as manual. Edit it to choose a schedule.")
    a, b, c = st.columns(3)
    if h["running"]:
        st.info("A run of this hunt is in progress (or its claim has not yet expired); another run cannot start until it finishes.")
    if a.button("Run now", key=key + "_run", type="primary", disabled=h["running"]):
        with st.spinner("Running hunt..."):
            r = ha.execute_hunt(conn, hid, cases, get_conns, campaign_map, trigger="manual")
        if r["status"] in ("busy", "no_data", "not_found", "failed"):
            _flash(st, key, "error" if r["status"] == "failed" else "warning", r.get("error") or "The hunt did not run.")
        else:
            c1 = r["counts"]
            _flash(st, key, "warning" if r["status"] != "success" else "success",
                   "Hunt finished: %s. %s" % (_RUN_LABEL.get(r["status"], r["status"]),
                                              "Baseline established." if r.get("baseline") else "%d new, %d changed, %d unconfirmed." % (c1["new"], c1["changed"], ha.uncertain_total(c1))))
    if b.button("Disable" if h["enabled"] else "Enable", key=key + "_tog"):
        ha.set_enabled(conn, hid, not h["enabled"])
        st.rerun()
    if c.button("Duplicate", key=key + "_dup"):
        r = ha.duplicate_hunt(conn, hid)
        _flash(st, key, "success" if r["ok"] else "error", "Copy created (disabled, manual)." if r["ok"] else r["error"])
    d1, d2 = st.columns([2, 1])
    confirm = d1.checkbox("I understand this permanently deletes the hunt, its history and its findings", key=key + "_delok_" + hid)
    if d2.button("Delete hunt", key=key + "_del", disabled=not confirm):
        r = ha.delete_hunt(conn, hid, confirm=True)
        _flash(st, key, "success" if r["ok"] else "error", "Hunt deleted." if r["ok"] else r["error"])
    with st.expander("Edit this hunt", expanded=False):
        _form(st, key + "_edit_" + hid, conn, h)

    runs = ha.list_runs(conn, hid)
    st.markdown("**Execution history** (newest first, last %d kept)" % ha.MAX_RUNS_PER_HUNT)
    if not runs:
        st.caption("This hunt has not run yet.")
        return
    table(pd.DataFrame([{"Started": r["started_at"], "Trigger": r["trigger"], "Status": _run_text(r),
                         "Examined": "-" if r["examined"] is None else r["examined"], "Matches": "-" if r["matched"] is None else r["matched"],
                         "New": r["new_count"], "Changed": r["changed_count"], "Gone": r["gone_count"], "Unconfirmed": r["uncertain_count"],
                         "Complete": "No" if (r["timed_out"] or r["incomplete"]) else ("-" if r["status"] in ("failed", "abandoned", "skipped") else "Yes"),
                         "Note": ("Baseline" if r["is_baseline"] else (r["error"] or ""))} for r in runs]))
    rid = st.selectbox("Execution", [r["run_id"] for r in runs], key=key + "_run_sel_" + hid,
                       format_func=lambda i: next((("%s \u00b7 %s" % (r["started_at"], _run_text(r))) for r in runs if r["run_id"] == i), i))
    run = next((r for r in runs if r["run_id"] == rid), None)
    if not run:
        return
    if run["status"] == "failed":
        st.error("This run failed: %s" % ha._md(run["error"] or "execution error", ha.MAX_ERROR_CHARS))
    elif run["status"] == "abandoned":
        st.error("This run was interrupted or abandoned before finishing: %s. It produced no findings and nothing is implied about the data." % ha._md(run["error"] or "", ha.MAX_ERROR_CHARS))
    elif run["status"] == "skipped":
        st.info("This run was skipped: %s" % ha._md(run["error"] or "", ha.MAX_ERROR_CHARS))
    elif run["timed_out"] or run["incomplete"]:
        st.warning("This run was incomplete (timed out, capped, truncated or undecided records); absence is not implied.")
    findings = ha.get_findings(conn, rid)
    if not findings and run["status"] in ha._COMPARABLE:
        st.caption("No finding rows are stored for this run (none matched, or they were pruned; only the newest %d comparable runs keep findings)." % ha.FINDING_RUNS_KEPT)
    if findings:
        findings.sort(key=lambda f: (f["status"] != "new", f["status"] != "possibly_new", f["status"] != "changed", f["status"], f["record_id"] or ""))
        table(pd.DataFrame([{"Finding": f["label"] or "-", "Record": f["record_id"], "Comparison": _FINDING_LABEL.get(f["status"], f["status"])} for f in findings[:100]]))
        for f in findings[:15]:
            if f["evidence"]:
                with st.expander("%s \u00b7 %s" % (f["label"] or f["record_id"], _FINDING_LABEL.get(f["status"], f["status"])), expanded=False):
                    for e in f["evidence"]:
                        st.caption("%s %s \u2192 %s \u00b7 source: %s" % (e["field"], e["condition"], e["matched_value"], e["source"]))
    x, y = st.columns(2)
    x.download_button("Export summary + findings (Markdown)", ha.to_markdown(h, run, findings), file_name="hunt_%s_%s.md" % (hid[:8], rid[:8]),
                      mime="text/markdown", key=key + "_dlmd_" + rid)
    y.download_button("Export summary + findings (JSON)", ha.to_json(h, run, findings), file_name="hunt_%s_%s.json" % (hid[:8], rid[:8]),
                      mime="application/json", key=key + "_dljs_" + rid)


def _form(st, fkey, conn, h):
    """Create (h is None) or edit form. Submitting validates the query with THQL's parser; nothing is executed."""
    with st.form(fkey):
        name = st.text_input("Hunt name", value=h["name"] if h else "", max_chars=ha.MAX_NAME)
        desc = st.text_input("Description", value=h["description"] if h else "", max_chars=ha.MAX_DESCRIPTION)
        query = st.text_area("THQL query", value=h["query"] if h else "", height=90, max_chars=thql.MAX_QUERY_CHARS,
                             placeholder='sender.domain = "example.com" AND attachment.present = true')
        freq = st.selectbox("Schedule", _FREQ_KEYS, index=_FREQ_KEYS.index(h["frequency"]) if h else 0, format_func=_freq_label)
        enabled = st.checkbox("Enabled (scheduled hunts only run when automatic runs are on)", value=bool(h and h["enabled"]))
        if st.form_submit_button("Save changes" if h else "Create hunt"):
            r = (ha.edit_hunt(conn, h["hunt_id"], name, query, desc, freq, enabled) if h else ha.create_hunt(conn, name, query, desc, freq, enabled))
            if r["ok"]:
                _flash(st, fkey.split("_new")[0].split("_edit_")[0], "success", "Hunt saved.")
            else:
                st.error(r["error"])
