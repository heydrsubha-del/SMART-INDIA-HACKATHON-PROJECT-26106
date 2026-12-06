"""Phase 8.8 UI for THQL. Display and session state only: parsing and execution live in thql.py (no SQL, no eval, read-only)."""
import hashlib

import pandas as pd

import thql


def campaign_map_from_timeline(tl):
    """{scan_id: campaign_id} from a campaign_timeline.build_timeline() result (pure; tolerant of missing/odd data)."""
    out = {}
    for c in (tl.get("campaigns") if isinstance(tl, dict) and isinstance(tl.get("campaigns"), list) else [])[:500]:
        if isinstance(c, dict) and isinstance(c.get("members"), list):
            for s in c["members"][:500]:
                if isinstance(s, str):
                    out[s] = c.get("campaign_id")
    return out


def _sig(cases):
    return hashlib.sha256("|".join(sorted(str(c.get("scan_id") or c.get("_evidence_hash") or "") for c in cases if isinstance(c, dict))[:600]).encode()).hexdigest()[:16]


def _rows(res):
    out = []
    for r in res["results"]:
        ev = r["evidence"]
        out.append({"Record": r["record_id"], "Item": r["label"], "Matched condition(s)": "; ".join(
                    "%s %s" % (e["field"] or "", e["condition"]) for e in ev[:3]) or "-",
                    "Matched value": ", ".join(str(e["matched_value"])[:40] for e in ev[:3] if e["matched_value"] is not None) or "-",
                    "Campaign": r.get("campaign_id") or "-", "Timestamp": r.get("timestamp") or "-",
                    "Score": "-" if r.get("score") is None else r["score"], "Level": r.get("level") or "-"})
    return out


def render(st, key, cases, get_conns, campaign_map, table):
    """cases: analysed-email dicts; get_conns: callable -> list of sqlite connections (called only for memory queries)."""
    qk, rk, tk = key + "_q", key + "_res", key + "_tpl"
    st.session_state.setdefault(qk, "")
    names = [n for n, _ in thql.EXAMPLES]

    def _load():
        st.session_state[qk] = dict(thql.EXAMPLES).get(st.session_state.get(tk), "")

    def _clear():
        st.session_state[qk] = ""
        st.session_state.pop(rk, None)

    st.caption("Search the evidence already in this session (and threat memory) with readable expressions. Results are matching evidence, "
               "not conclusions, and never change a score or verdict.")
    a, b = st.columns([3, 1])
    a.selectbox("Query template", names, key=tk)
    b.button("Load template", key=key + "_load", on_click=_load)
    text = st.text_area("THQL query", key=qk, height=90, max_chars=thql.MAX_QUERY_CHARS, placeholder='sender.domain = "example.com" AND attachment.present = true')
    c1, c2 = st.columns(2)
    run = c1.button("Run Query", key=key + "_run", type="primary")
    c2.button("Clear Query", key=key + "_clear", on_click=_clear)
    parsed_ok, ds = False, None
    if text.strip():
        try:
            _ast, ds, norm = thql.parse(text)
            parsed_ok = True
            st.caption("Valid \u00b7 dataset: %s \u00b7 normalised: `%s`" % (ds, norm))
        except thql.THQLError as e:
            st.warning("Query not valid: %s" % e)
        except Exception:
            st.warning("Query could not be checked.")
    with st.expander("Syntax guide, operators and fields", expanded=False):
        st.markdown(
            "**Operators:** `=` `!=` `<` `<=` `>` `>=` (numbers), `CONTAINS`, `NOT CONTAINS`, `IN (...)`, `NOT IN (...)`, `EXISTS`, `NOT EXISTS`; "
            "combine with `AND`, `OR`, `NOT` and parentheses. Text is quoted and compared case-insensitively; booleans are `true` / `false`.\n\n"
            "**Precedence:** parentheses, then `NOT`, then `AND` / `OR`. `AND` and `OR` cannot be mixed at one level without parentheses.\n\n"
            "**Missing data:** a value is missing when absent or empty/whitespace-only; a condition on a missing field is false (use `NOT EXISTS` to find gaps), and `NOT ( ... )` negates a whole sub-expression, so it also matches records where the field is missing. "
            "Empty text values are rejected. A query uses either email fields or `intel.*` fields, not both.\n\n"
            "**Limits:** %d characters, %d conditions, nesting %d, %d results, %.0f s." % (thql.MAX_QUERY_CHARS, thql.MAX_CONDITIONS, thql.MAX_DEPTH, thql.MAX_RESULTS, thql.MAX_EXEC_SECONDS))
        table(pd.DataFrame([{"Field": f, "Type": v[0], "Dataset": v[1], "Meaning": v[3]} for f, v in sorted(thql.FIELDS.items())]))
    if run:
        if not text.strip():
            st.warning("Enter a query first.")
        elif parsed_ok:
            with st.spinner("Running query..."):
                conns = []
                try:
                    try:
                        conns = list(get_conns()) if ds == "memory" else []
                    except Exception:
                        conns = []
                    res = thql.run(text, cases=cases, conns=conns, campaign_map=campaign_map)
                except Exception:
                    res = {"ok": False, "error": "The query could not be run."}
                finally:
                    for _c in conns:                      # connections are opened per run and always closed here
                        try:
                            _c.close()
                        except Exception:
                            pass
            st.session_state[rk] = dict(res, _sig=_sig(cases))
    res = st.session_state.get(rk)
    if not isinstance(res, dict):
        return
    if not res.get("ok"):
        st.error(res.get("error") or "The query could not be run.")
        return
    if res.get("_sig") != _sig(cases):
        st.caption("These results are from an earlier run; the analysed emails have changed. Run the query again to refresh.")
    st.caption("Results for: `%s`" % res.get("normalized"))
    st.markdown("**%d match(es)** \u00b7 examined %d record(s) \u00b7 dataset: %s" % (res["matched"], res["examined"], res["dataset"]))
    for n in res.get("notices") or []:
        st.warning(n)
    if res.get("records_with_capped_values") or res.get("records_with_extraction_errors") or res.get("records_with_truncated_values"):
        st.warning("Field data was incomplete: %d record(s) had too many values, %d had a text value longer than %d characters (only the start was compared) and %d had a field "
                   "that could not be read. %d record(s) could not be decided and are NOT listed; absence is never inferred from incomplete data."
                   % (res.get("records_with_capped_values", 0), res.get("records_with_truncated_values", 0), thql.MAX_STRING_VALUE,
                      res.get("records_with_extraction_errors", 0), res.get("records_undecided", 0)))
    if res["truncated"]:
        st.warning("Only the first %d of %d matches are listed." % (len(res["results"]), res["matched"]))
    if res.get("memory_load_timed_out"):
        st.warning("Threat-memory loading timed out (%.0f second limit): %s row(s) were loaded and %d of them were evaluated. Unloaded and unevaluated rows were NOT searched, so these results are incomplete."
                   % (res["limits"]["seconds"], res.get("memory_rows_loaded"), res["examined"]))
    elif res.get("evaluation_timed_out"):
        st.warning("Evaluation timed out (%.0f second limit): %d record(s) were evaluated and the rest were NOT searched, so these results are incomplete."
                   % (res["limits"]["seconds"], res["examined"]))
    else:
        st.caption("Loading and evaluation completed within the time limit.")
    if res["records_capped"]:
        st.warning("The search was capped (%d analysed emails, or the newest %d threat-memory rows per database); older or additional records were not searched."
                   % (thql.MAX_RECORDS, thql.MAX_MEMORY_ROWS))
    if not res["results"]:
        st.caption("No records matched. An empty result means no stored evidence satisfied the query, not that the activity did not happen.")
        return
    table(pd.DataFrame(_rows(res)))
    for r in res["results"][:25]:
        with st.expander("%s \u00b7 %s" % (r["label"] or r["record_id"], r["record_id"]), expanded=False):
            if r.get("timestamp"):
                st.caption("Timestamp: %s (%s)" % (r["timestamp"], r.get("timestamp_note") or ""))
            if r.get("campaign_id"):
                st.caption("Campaign: %s" % r["campaign_id"])
            if r.get("related_entities"):
                st.caption("Related entities: " + ", ".join(r["related_entities"]))
            for e in r["evidence"]:
                st.caption("%s %s \u2192 %s \u00b7 source: %s" % (e["field"] or "", e["condition"], str(e["matched_value"])[:80], e["source"]))
    st.download_button("Download results (Markdown, query + evidence references)", thql.to_markdown(res), file_name="thql_results.md",
                       mime="text/markdown", key=key + "_dl")
