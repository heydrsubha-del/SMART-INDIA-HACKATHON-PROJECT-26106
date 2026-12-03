"""Phase 8 UI: display-only conversation investigation panel over thread_reconstruction.reconstruct() output.
No reconstruction, database or network call happens here. Same table/graph helpers as the rest of the dashboard are
injected by app.py (so theming follows the dashboard). Widget keys are all derived from `key`."""
import pandas as pd

import thread_reconstruction as tr

VIEWS = ["Overview", "Thread explorer", "Manipulation analysis", "Evidence", "Thread graph"]
_CAT = {"confirmed_structural": "Confirmed structural", "suspicious": "Suspicious pattern",
        "normal_client_behaviour": "Normal client behaviour", "insufficient_evidence": "Insufficient evidence"}


def _tree_lines(thr, conv):
    kids = {}
    for e in thr["edges"]:
        if e.get("conversation") == conv["id"]:
            pre = "" if e["target"] else ("ambiguous:" if e["type"] == "ambiguous_parent" else "missing:")
            kids.setdefault(e["target"] or pre + str(e["target_id"]), []).append(e)
    order = {k: i for i, k in enumerate(conv["sequence"])}
    out, seen = [], set()
    tag = {"in_reply_to": "resolved", "references_tail": "resolved via References", "conflicting_relationship": "CONFLICT (loop)"}

    def walk(k, depth, how):
        if k in seen or len(out) > 300 or depth > 60:
            return
        seen.add(k)
        m = conv["messages"].get(k, {})
        if k.startswith("missing:"):
            label = "[parent not in uploaded data] " + k[8:]
        elif k.startswith("ambiguous:"):
            label = "[AMBIGUOUS parent id - claimed by several different messages] " + k[10:]
        else:
            label = "%s  %s  %s" % (k, m.get("from_addr") or "-", m.get("date_raw") or "no date")
        out.append("%s%s%s" % ("    " * depth + ("\u2514\u2500 " if depth else ""), label, ("  <%s>" % how) if how else ""))
        for e in sorted(kids.get(k, []), key=lambda x: (order.get(x["source"], 9999), x["source"])):
            walk(e["source"], depth + 1, tag.get(e["type"], e["type"].replace("_", " ")))

    has_parent = {e["source"] for e in thr["edges"]}
    tops = [k for k in conv["sequence"] if k not in has_parent]
    tops += ["ambiguous:" + i for i in conv.get("ambiguous_parents", [])] + ["missing:" + i for i in conv["missing_parents"]]
    for t in tops:
        walk(t, 0, "root" if not t.split(":")[0] in ("missing", "ambiguous") else "")
    for k in conv["sequence"]:
        if k not in seen:
            walk(k, 0, "")
    hidden = len(conv["sequence"]) - len([k for k in seen if k in order])
    if hidden > 0:
        out.append("... %d more message(s) of this conversation are not shown in the tree (display limit); see the table below." % hidden)
    return out


def render(st, thr, key, table, draw_graph=None):
    """thr: reconstruct() result. table(df) draws a dataframe; draw_graph(G) draws a NetworkX graph."""
    if not isinstance(thr, dict) or not thr.get("emails"):
        st.caption("No analysed emails in this session yet. Thread reconstruction needs at least two messages.")
        return
    if thr.get("truncated"):
        st.warning("Processing limit reached: %d of %d supplied emails were reconstructed (limit %d). The rest were not analysed." % (
            thr.get("processed", 0), thr.get("input_count", 0), thr.get("limit", tr.MAX_EMAILS)))
    convs = thr.get("conversations") or []
    c = thr.get("counts") or {}
    view = st.radio("Conversation view", VIEWS, horizontal=True, key=key + "_view", label_visibility="collapsed")
    if view == "Overview":
        a, b, d, e = st.columns(4)
        a.metric("Emails", thr["emails"]); b.metric("Conversations", len(convs)); d.metric("Root messages", c.get("roots", 0)); e.metric("Replies", c.get("replies", 0))
        a, b, d = st.columns(3)
        a.metric("Orphaned messages", c.get("orphans", 0)); b.metric("Structural inconsistencies", c.get("confirmed_structural", 0)); d.metric("Suspicious patterns", c.get("suspicious", 0))
        table(pd.DataFrame([{"Conversation": x["id"], "Subject": x["subject"][:70] or "(none)", "Messages": x["size"], "Duplicates": x["duplicates"],
                             "Root": x["root"] or "not uploaded", "Orphans": len(x["orphans"]), "Ambiguous parents": len(x.get("ambiguous_parents", [])), "Branches": x["branches"],
                             "Participants": len(x["participants"])} for x in convs[:100]]))
        if len(convs) > 100:
            st.caption("Showing the first 100 of %d conversations." % len(convs))
        if thr.get("findings_truncated"):
            st.warning("Finding list truncated at %d entries; %d further finding(s) were not recorded." % (tr.MAX_FINDINGS, thr.get("findings_dropped", 0)))
        if thr.get("missing_listing_truncated"):
            st.warning("Missing-parent listing limited to %d ids; relationships to further missing parents are still recorded as edges." % tr.MAX_MISSING_NODES)
        if c.get("headers_shortened"):
            kept = c.get("headers_shortened_findings", 0)
            st.warning("%d In-Reply-To/References header(s) were examined only in part (first and last identifiers)%s." % (
                c["headers_shortened"], "" if kept >= c["headers_shortened"] else
                "; a separate finding is listed for %d of them, the others could not be retained because the findings limit was reached" % kept))
        st.caption(" ".join(thr.get("limitations", [])[:2]))
        return
    labels = {x["id"]: "%s \u00b7 %s \u00b7 %d msg" % (x["id"], (x["subject"] or "(no subject)")[:40], x["size"]) for x in convs}
    if view in ("Thread explorer", "Thread graph") and not convs:
        st.caption("No conversations to display.")
        return
    if view in ("Thread explorer", "Thread graph"):
        sel = st.selectbox("Conversation", list(labels), format_func=labels.get, key=key + "_conv")
        conv = next(x for x in convs if x["id"] == sel)
    if view == "Thread explorer":
        st.code("\n".join(_tree_lines(thr, conv)) or "(empty)", language=None)
        par = {e["source"]: e for e in thr["edges"]}
        table(pd.DataFrame([{"#": i, "Message": k, "From": conv["messages"][k].get("from_addr") or "-",
                             "Subject": (conv["messages"][k].get("subject") or "")[:60], "Date (as sent)": conv["messages"][k].get("date_raw") or "missing",
                             "Date state": conv["messages"][k].get("dt_flag"), "Parent": (par[k]["target"] or "unavailable") if k in par else "root",
                             "Relationship": par[k]["type"].replace("_", " ") if k in par else "-"}
                            for i, k in enumerate(conv["sequence"][:200], 1)]))
        if len(conv["sequence"]) > 200:
            st.caption("Showing the first 200 of %d messages." % len(conv["sequence"]))
        st.caption("Ordered by the Date header (UTC), never by upload or database order. Participants: " +
                   (", ".join(p["address"] for p in conv["participants"][:15]) or "n/a") +
                   (" (+%d more not listed)" % (len(conv["participants"]) - 15) if len(conv["participants"]) > 15 else ""))
    elif view == "Manipulation analysis":
        fs = thr.get("findings") or []
        pick = st.multiselect("Show", [_CAT[k] for k in tr.CATS], default=[_CAT["confirmed_structural"], _CAT["suspicious"]], key=key + "_cat")
        shown = [f for f in fs if _CAT[f["category"]] in pick][:300]
        if not shown:
            st.info("No findings in the selected categories. This is not proof that the conversations are genuine.")
        else:
            table(pd.DataFrame([{"Finding": f["id"], "Type": f["code"].replace("_", " "), "Category": _CAT[f["category"]], "Severity": f["severity"],
                                 "Conversation": f.get("conversation") or "-", "Messages": ", ".join(f["messages"]), "Header": f["header"],
                                 "Confidence": "%.2f" % f["confidence"], "Evidence": ", ".join(f["evidence"]), "Why": f["explanation"]} for f in shown]))
        matching = len([f for f in fs if _CAT[f["category"]] in pick])
        if matching > len(shown):
            st.caption("Showing the first %d of %d matching findings." % (len(shown), matching))
        st.caption("Suspicious means worth review, not malicious. Findings never alter any scan score or verdict.")
    elif view == "Evidence":
        table(pd.DataFrame([{"Evidence": x["id"], "Message": x["message"], "Scan": x["name"], "Header": x["header"], "Register ids": ", ".join(x.get("register_ids") or []) or "-", "Header value": x["value"],
                            "Complete": "yes" if x.get("value_is_complete", True) else "excerpt (original %d chars)" % x.get("original_length", 0)}
                            for x in (thr.get("evidence") or [])[:500]]))
        if len(thr.get("evidence") or []) > 500:
            st.caption("Showing the first 500 of %d evidence items." % len(thr["evidence"]))
        edges = thr.get("edges") or []
        if edges:
            st.caption("Relationships (observed from headers)")
            if len(edges) > 500:
                st.caption("Showing the first 500 of %d relationships." % len(edges))
            table(pd.DataFrame([{"Type": e["type"].replace("_", " "), "Child": e["source"], "Parent": e["target"] or "unavailable: %s" % e["target_id"],
                                 "Header": e["header"], "Evidence": ", ".join(e["evidence"]), "Confidence": "%.2f" % e["confidence"],
                                 "Provenance": e["provenance"], "Observed": e["observed_at"]} for e in edges[:500]]))
    elif view == "Thread graph":
        if draw_graph is None:
            st.caption("Graph drawing is unavailable here; see the Thread explorer.")
        else:
            try:
                draw_graph(tr.to_digraph(thr, conv["id"]))
                st.caption("'!' marks messages with a confirmed or suspicious finding. Edge labels carry the supporting header and confidence.")
            except Exception:
                st.caption("The thread graph could not be drawn; the Evidence view is the complete record.")
