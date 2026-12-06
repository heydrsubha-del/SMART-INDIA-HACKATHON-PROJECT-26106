"""Phase 8.7 UI: display-only panel over campaign_timeline.build_timeline() output. No correlation, database or network call here."""
import pandas as pd

_SEV = {"critical": "\U0001F534", "high": "\U0001F7E0", "medium": "\U0001F7E1", "low": "\U0001F535", "info": "\u26AA"}


def _rows(events):
    return [{"Time (UTC)": e.get("timestamp") or "n/a", "Time basis": e.get("timestamp_type", ""), "Type": e.get("event_type", ""),
             "Severity": (_SEV.get(e.get("severity"), "") + " " + str(e.get("severity") or "not rated")).strip(),
             "Event": e.get("title", ""), "Source": e.get("source_module", ""), "Evidence": ", ".join(e.get("evidence_ids") or []) or "none",
             "Basis": "inferred" if e.get("inferred_data") else "observed"} for e in events[:300]]


def provenance_notes(camp):
    """[(level, text)] disclosing truncated or conflicting retained-observation provenance of one campaign (pure; no Streamlit)."""
    evs = [e for k in ("events", "uncertain_time_events", "undated_events") for e in camp.get(k, []) if e.get("event_type") == "related_retained_observation"]
    out = []
    tr = [e for e in evs if e.get("origin_records_truncated")]
    if tr:
        out.append(("warning", "Provenance truncated for %d retained observation(s): %d originating message(s) and %d relationship record(s) are counted but not listed."
                    % (len(tr), sum(e.get("omitted_origin_count", 0) for e in tr), sum(e.get("omitted_record_count", 0) for e in tr))))
    cf = [e for e in evs if e.get("conflicts")]
    if cf:
        out.append(("caption", "%d retained observation(s) have conflicting relationship records from the same message; none is treated as authoritative." % len(cf)))
    return out


def render(st, tl, key, table):
    """tl: build_timeline() result. table(df) draws a dataframe (injected so theming follows the dashboard)."""
    camps = tl.get("campaigns") if isinstance(tl, dict) else None
    if isinstance(tl, dict):
        if tl.get("omitted_messages"):
            st.warning("%d valid unique message(s) exceeded the %d-message limit and were not correlated (lowest scan ids are kept)." % (tl["omitted_messages"], tl.get("limit", 0)))
        if tl.get("intake_truncated"):
            st.warning("More than %d records were supplied; the records beyond that point were not read." % tl.get("intake_limit", 0))
        if tl.get("events_truncated"):
            st.warning("The event limit was reached; some events are not listed.")
    if not camps:
        st.caption("No campaign could be supported by the evidence in this session (a campaign needs a direct thread link or two independent signal classes).")
        if isinstance(tl, dict) and tl.get("unassigned_scans"):
            st.caption("%d analysed message(s) are not linked to any campaign." % len(tl["unassigned_scans"]))
        return
    ids = [c["campaign_id"] for c in camps]
    cid = st.selectbox("Campaign", ids, key=key + "_sel", format_func=lambda i: "%s (%d messages)" % (i, len(next(c for c in camps if c["campaign_id"] == i)["members"])))
    c = next((x for x in camps if x["campaign_id"] == cid), camps[0])
    s = c["summary"]
    a, b, d, e = st.columns(4)
    a.metric("Messages", s["messages"]); b.metric("Indicators", s["distinct_indicators"]); d.metric("Entities", s["related_entities"]); e.metric("Forensic findings", s["forensic_findings"])
    st.caption("First seen: %s \u00b7 Last seen: %s \u00b7 Basis: %s" % (s["first_seen"] or "unknown", s["last_seen"] or "unknown", s["first_last_basis"]))
    st.caption(s["statement"])
    for _lvl, _txt in provenance_notes(c):
        (st.warning if _lvl == "warning" else st.caption)(_txt)
    view = st.radio("Timeline view", ["Timeline", "Why grouped", "Uncertain / undated", "Limitations"], horizontal=True, key=key + "_view", label_visibility="collapsed")
    if view == "Timeline":
        table(pd.DataFrame(_rows(c["events"]))) if c["events"] else st.caption("No events with a reliable timestamp.")
        for ev in c["events"][:40]:
            if ev.get("correlation_reasons"):
                with st.expander("%s \u00b7 %s" % (ev["title"], ev["event_id"]), expanded=False):
                    st.write(ev["description"])
                    st.caption("Evidence: " + (", ".join(ev["evidence_ids"]) or "none") + " \u00b7 Origin: " + str(ev["provenance"].get("origin")))
                    for r in ev["correlation_reasons"]:
                        st.caption("Why included: " + r)
    elif view == "Why grouped":
        for l in c["correlations"]:
            st.markdown("**%s** \u2014 %s \u2194 %s" % (l["category"].replace("_", " "), l["scans"][0][:11], l["scans"][1][:11]))
            for cls, det in l["classes"].items():
                st.caption("%s: %s" % (cls, "; ".join(det["reasons"])))
        if c["unresolved_associations"]:
            st.markdown("**Possible / unresolved associations (not merged)**")
            for l in c["unresolved_associations"][:30]:
                st.caption("%s \u2194 %s: %s" % (l["scans"][0][:11], l["scans"][1][:11], "; ".join(r for d in l["classes"].values() for r in d["reasons"])))
    elif view == "Uncertain / undated":
        st.caption("Timestamp missing, invalid, without timezone or implausible. Not placed on the timeline.")
        table(pd.DataFrame(_rows(c["uncertain_time_events"] + c["undated_events"]))) if (c["uncertain_time_events"] or c["undated_events"]) else st.caption("None.")
    else:
        for t in list(tl.get("rules") or []) + list(c["limitations"]):
            st.caption("\u2022 " + str(t))
