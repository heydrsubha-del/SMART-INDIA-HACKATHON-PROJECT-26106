"""hunt_automation.py -- Phase 8.9: Threat Hunting Automation & Scheduled Retro-Hunt.

Saved THQL hunts, an opt-in due-hunt scheduler, bounded execution, deterministic change detection, execution history, analyst
notifications and export.  It is a thin layer ON TOP of thql.py: every query is parsed and run by thql.parse()/thql.run() with all of
THQL's own limits (length, conditions, results, records, seconds, read-only memory access).  Nothing here parses queries, builds SQL
from query text, scores email, blocks anything or takes any response action; a finding is a lead, never a verdict.

Scheduling model.  Streamlit has no resident scheduler, so none is simulated: no threads, no timers, no loops.  A hunt is *due* when
it is enabled, has a frequency other than manual and its stored `next_due_at` has passed.  Due hunts run only when the application is
active AND the analyst switched automatic runs on (hunt_automation_ui).  Overlap is prevented in the database, not in session state:
a run must first win an atomic `UPDATE ... WHERE lock_token IS NULL (or stale)` claim, so Streamlit reruns and other sessions
sharing the same database cannot execute the same hunt twice.  A crashed run's claim expires after STALE_LOCK_SECONDS.

Persistence.  Four additive tables (CREATE TABLE IF NOT EXISTS, created lazily by ensure_schema() in the caller's own threat-memory
database -- per visitor in multi-user mode).  No existing table is altered.  All SQL is fixed text with bound parameters.

Change detection.  A finding's identity is sha256(dataset|record_id); its attribute digest covers matched evidence (field,
condition, value), score, level and campaign id -- never timestamps, labels, ordering or source text.  Comparison is only made against
the most recent comparable run (same normalised query and dataset).  Absence is asserted ("gone") only when BOTH runs were complete and,
for email hunts, analysed the same set of emails; otherwise it is reported as "unverified_absent".  The first run of a hunt is a
baseline: its matches are not reported as new.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import thql

# ---- centralised limits ----------------------------------------------------------------------------------------------
MAX_HUNTS = 50
MAX_NAME = 80
MAX_DESCRIPTION = 300
MAX_RUNS_PER_HUNT = 50              # execution summaries kept per hunt; older ones are deleted
FINDING_RUNS_KEPT = 3               # finding rows are kept only for the newest comparable runs of a hunt
MAX_FINDINGS_PER_RUN = thql.MAX_RESULTS
MAX_NOTIFICATIONS = 200
MAX_AUTO_RUNS_PER_PASS = 2          # scheduled hunts executed per check
MIN_CHECK_GAP_SECONDS = 30          # a session checks for due hunts at most this often
STALE_LOCK_SECONDS = 300            # a claim older than this is treated as a crashed run
MAX_ERROR_CHARS = 200
MAX_EVIDENCE_STORED = 3

FREQUENCIES = {                     # key -> (label, seconds or None for manual)
    "manual": ("Manual only", None),
    "hourly": ("Every hour", 3600),
    "every_6h": ("Every 6 hours", 6 * 3600),
    "every_12h": ("Every 12 hours", 12 * 3600),
    "daily": ("Daily", 24 * 3600),
    "weekly": ("Weekly", 7 * 24 * 3600),
}
RUN_STATUSES = ("success", "timed_out", "incomplete", "failed")
_COMPARABLE = ("success", "timed_out", "incomplete")          # runs that produced a usable finding set
_PRESENT = ("baseline", "new", "possibly_new", "changed", "unchanged", "uncertain")

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS ha_hunts (
        hunt_id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT, query TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 0, frequency TEXT NOT NULL DEFAULT 'manual',
        created_at TEXT, updated_at TEXT, last_run_at TEXT, next_due_at TEXT, last_status TEXT,
        run_count INTEGER NOT NULL DEFAULT 0, lock_token TEXT, lock_since TEXT)""",
    """CREATE TABLE IF NOT EXISTS ha_runs (
        run_id TEXT PRIMARY KEY, hunt_id TEXT NOT NULL, trigger TEXT, started_at TEXT, completed_at TEXT, status TEXT,
        dataset TEXT, normalized TEXT, input_sig TEXT, examined INTEGER, matched INTEGER, new_count INTEGER, changed_count INTEGER,
        gone_count INTEGER, uncertain_count INTEGER, timed_out INTEGER, incomplete INTEGER, baseline_run_id TEXT, is_baseline INTEGER,
        error TEXT)""",
    """CREATE TABLE IF NOT EXISTS ha_findings (
        run_id TEXT NOT NULL, hunt_id TEXT NOT NULL, fingerprint TEXT, record_id TEXT, label TEXT, attr_digest TEXT,
        status TEXT, evidence_json TEXT)""",
    """CREATE TABLE IF NOT EXISTS ha_notifications (
        note_id INTEGER PRIMARY KEY AUTOINCREMENT, hunt_id TEXT, run_id TEXT, kind TEXT, message TEXT, created_at TEXT,
        acknowledged INTEGER NOT NULL DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS ha_runs_hunt ON ha_runs (hunt_id, started_at)",
    "CREATE INDEX IF NOT EXISTS ha_findings_run ON ha_findings (run_id)",
    "CREATE INDEX IF NOT EXISTS ha_findings_hunt ON ha_findings (hunt_id)",
    "CREATE INDEX IF NOT EXISTS ha_notes_hunt ON ha_notifications (hunt_id)",
)


# ---- helpers ---------------------------------------------------------------------------------------------------------
def _dt(now=None):
    if isinstance(now, datetime):
        return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    if isinstance(now, (int, float)):
        return datetime.fromtimestamp(now, timezone.utc)
    return datetime.now(timezone.utc)


def _ts(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rows(cur):
    cols = [c[0] for c in cur.description or []]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _short(x, n):
    return " ".join(str(x if x is not None else "").split())[:n]


def _seconds(freq):
    ent = FREQUENCIES.get(freq)
    return ent[1] if ent else None


def ensure_schema(conn):
    """Idempotent, additive. Returns True on success; never raises."""
    try:
        for stmt in _SCHEMA:
            conn.execute(stmt)
        conn.commit()
        return True
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return False


def _clean(name, description, query, frequency):
    """-> (fields, error). The query is validated by THQL's own parser; nothing is executed."""
    name = _short(name, MAX_NAME + 1)
    if not name:
        return None, "A hunt needs a name."
    if len(name) > MAX_NAME:
        return None, "The name is limited to %d characters." % MAX_NAME
    description = _short(description, MAX_DESCRIPTION + 1)
    if len(description) > MAX_DESCRIPTION:
        return None, "The description is limited to %d characters." % MAX_DESCRIPTION
    if frequency not in FREQUENCIES:
        return None, "Unknown frequency."
    if not isinstance(query, str) or not query.strip():
        return None, "A hunt needs a THQL query."
    query = query.strip()
    try:
        _ast, ds, norm = thql.parse(query)
    except thql.THQLError as e:
        return None, "Query not valid: %s" % e
    except Exception:
        return None, "The query could not be checked."
    return {"name": name, "description": description, "query": query, "frequency": frequency, "dataset": ds, "normalized": norm}, None


def _due_on_enable(frequency, enabled, now):
    return _ts(now) if enabled and _seconds(frequency) else None


def _hunt(row):
    """Normalise a stored row. A corrupted value degrades to a safe default instead of raising."""
    try:
        freq = row.get("frequency") if row.get("frequency") in FREQUENCIES else "manual"
        return {"hunt_id": str(row["hunt_id"]), "name": _short(row.get("name") or "(unnamed)", MAX_NAME),
                "description": _short(row.get("description"), MAX_DESCRIPTION), "query": str(row.get("query") or ""),
                "enabled": bool(row.get("enabled")), "frequency": freq, "frequency_valid": row.get("frequency") in FREQUENCIES,
                "created_at": row.get("created_at"), "updated_at": row.get("updated_at"), "last_run_at": row.get("last_run_at"),
                "next_due_at": row.get("next_due_at"), "last_status": row.get("last_status"), "run_count": int(row.get("run_count") or 0),
                "lock_token": row.get("lock_token"), "lock_since": row.get("lock_since")}
    except Exception:
        return None


# ---- saved hunt management -------------------------------------------------------------------------------------------
def get_hunt(conn, hunt_id):
    try:
        cur = conn.execute("SELECT * FROM ha_hunts WHERE hunt_id = ?", (str(hunt_id),))
        rows = _rows(cur)
        cur.close()
        return _hunt(rows[0]) if rows else None
    except Exception:
        return None


def list_hunts(conn, now=None):
    """All saved hunts with computed `due` / `running` flags. Unreadable rows are skipped; a database error returns []."""
    d = _dt(now)
    stale = _ts(d - timedelta(seconds=STALE_LOCK_SECONDS))
    out = []
    try:
        cur = conn.execute("SELECT * FROM ha_hunts ORDER BY created_at, hunt_id LIMIT ?", (MAX_HUNTS * 2,))
        rows = _rows(cur)
        cur.close()
    except Exception:
        return out
    for r in rows:
        h = _hunt(r)
        if not h:
            continue
        h["running"] = bool(h["lock_token"] and h["lock_since"] and h["lock_since"] >= stale)
        h["due"] = bool(h["enabled"] and _seconds(h["frequency"]) and h["next_due_at"] and h["next_due_at"] <= _ts(d) and not h["running"])
        out.append(h)
    return out


def create_hunt(conn, name, query, description="", frequency="manual", enabled=False, now=None):
    d = _dt(now)
    f, err = _clean(name, description, query, frequency)
    if err:
        return {"ok": False, "error": err}
    try:
        n = conn.execute("SELECT COUNT(*) FROM ha_hunts").fetchone()[0]
        if n >= MAX_HUNTS:
            return {"ok": False, "error": "The limit of %d saved hunts has been reached; delete one first." % MAX_HUNTS}
        hid = uuid.uuid4().hex[:16]
        conn.execute("INSERT INTO ha_hunts (hunt_id, name, description, query, enabled, frequency, created_at, updated_at, next_due_at, run_count) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                     (hid, f["name"], f["description"], f["query"], 1 if enabled else 0, f["frequency"], _ts(d), _ts(d),
                      _due_on_enable(f["frequency"], enabled, d)))
        conn.commit()
        return {"ok": True, "hunt_id": hid}
    except Exception:
        _rollback(conn)
        return {"ok": False, "error": "The hunt could not be saved."}


def edit_hunt(conn, hunt_id, name, query, description="", frequency="manual", enabled=False, now=None):
    d = _dt(now)
    old = get_hunt(conn, hunt_id)
    if not old:
        return {"ok": False, "error": "Hunt not found."}
    f, err = _clean(name, description, query, frequency)
    if err:
        return {"ok": False, "error": err}
    if enabled and f["frequency"] == old["frequency"] and old["enabled"] and old["next_due_at"]:
        due = old["next_due_at"]                                  # schedule unchanged: do not reset the clock
    else:
        due = _due_on_enable(f["frequency"], enabled, d)
    try:
        conn.execute("UPDATE ha_hunts SET name = ?, description = ?, query = ?, frequency = ?, enabled = ?, next_due_at = ?, updated_at = ? WHERE hunt_id = ?",
                     (f["name"], f["description"], f["query"], f["frequency"], 1 if enabled else 0, due, _ts(d), old["hunt_id"]))
        conn.commit()
        return {"ok": True, "hunt_id": old["hunt_id"]}
    except Exception:
        _rollback(conn)
        return {"ok": False, "error": "The hunt could not be saved."}


def duplicate_hunt(conn, hunt_id, now=None):
    """The copy is created disabled and manual: a duplicate never starts running by itself."""
    old = get_hunt(conn, hunt_id)
    if not old:
        return {"ok": False, "error": "Hunt not found."}
    return create_hunt(conn, "Copy of " + old["name"][:MAX_NAME - 8], old["query"], old["description"], "manual", False, now)


def set_enabled(conn, hunt_id, enabled, now=None):
    d = _dt(now)
    h = get_hunt(conn, hunt_id)
    if not h:
        return {"ok": False, "error": "Hunt not found."}
    try:
        conn.execute("UPDATE ha_hunts SET enabled = ?, next_due_at = ?, updated_at = ? WHERE hunt_id = ?",
                     (1 if enabled else 0, _due_on_enable(h["frequency"], enabled, d), _ts(d), h["hunt_id"]))
        conn.commit()
        return {"ok": True}
    except Exception:
        _rollback(conn)
        return {"ok": False, "error": "The hunt could not be updated."}


def delete_hunt(conn, hunt_id, confirm=False, now=None):
    """Removes the hunt with its history, findings and notifications. Requires explicit confirmation; refused while a run holds the claim."""
    if confirm is not True:
        return {"ok": False, "error": "Deletion needs confirmation."}
    d = _dt(now)
    stale = _ts(d - timedelta(seconds=STALE_LOCK_SECONDS))
    h = get_hunt(conn, hunt_id)
    if not h:
        return {"ok": False, "error": "Hunt not found."}
    if h["lock_token"] and h["lock_since"] and h["lock_since"] >= stale:
        return {"ok": False, "error": "The hunt is running; try again when it has finished."}
    try:
        for sql in ("DELETE FROM ha_findings WHERE hunt_id = ?", "DELETE FROM ha_runs WHERE hunt_id = ?",
                    "DELETE FROM ha_notifications WHERE hunt_id = ?", "DELETE FROM ha_hunts WHERE hunt_id = ?"):
            conn.execute(sql, (h["hunt_id"],))
        conn.commit()
        return {"ok": True}
    except Exception:
        _rollback(conn)
        return {"ok": False, "error": "The hunt could not be deleted."}


def _rollback(conn):
    try:
        conn.rollback()
    except Exception:
        pass


# ---- change detection (pure) -----------------------------------------------------------------------------------------
def fingerprint(dataset, record_id):
    rid = str(record_id or "").strip()
    return hashlib.sha256(("%s|%s" % (dataset, rid)).encode("utf-8")).hexdigest()[:32] if rid else None


def attr_digest(result):
    """Digest of the reliably comparable attributes only (no timestamps, labels, ordering or source text)."""
    ev = sorted([str(e.get("field") or ""), str(e.get("condition") or ""), str(e.get("matched_value"))[:80]]
                for e in (result.get("evidence") or []) if isinstance(e, dict))
    payload = json.dumps([ev, result.get("score"), result.get("level"), result.get("campaign_id")], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def findings_from_result(res):
    """THQL result -> compact finding dicts. Records without a usable id, or whose id repeats, cannot be compared: fingerprint None."""
    ds, seen, out = res.get("dataset"), set(), []
    for r in (res.get("results") or [])[:MAX_FINDINGS_PER_RUN]:
        if not isinstance(r, dict):
            continue
        fp = fingerprint(ds, r.get("record_id"))
        if fp is not None and fp in seen:
            fp = None
        if fp is not None:
            seen.add(fp)
        ev = [{"field": _short(e.get("field"), 60), "condition": _short(e.get("condition"), 120),
               "matched_value": _short(e.get("matched_value"), 80), "source": _short(e.get("source"), 80)}
              for e in (r.get("evidence") or [])[:MAX_EVIDENCE_STORED] if isinstance(e, dict)]
        out.append({"fingerprint": fp, "record_id": _short(r.get("record_id"), 80), "label": _short(r.get("label"), 120),
                    "attr_digest": attr_digest(r), "evidence": ev})
    return out


def compare_runs(prev, cur, prev_complete, cur_complete, same_input):
    """prev: None (no comparable earlier run) or {fingerprint: {"attr_digest","record_id","label"}} of the earlier run's PRESENT findings.
    cur: findings_from_result() list (a "status" key is added). -> (cur, gone, counts).
    Deterministic: depends only on the two finding sets, never on order or timestamps."""
    gone, counts = [], {"new": 0, "changed": 0, "unchanged": 0, "gone": 0, "uncertain": 0, "baseline": 0}
    if prev is None:
        for f in cur:
            f["status"] = "baseline" if f["fingerprint"] else "uncertain"
            counts["baseline" if f["fingerprint"] else "uncertain"] += 1
        return cur, gone, counts
    now_fps = set()
    for f in cur:
        fp = f["fingerprint"]
        if fp is None:
            f["status"] = "uncertain"
            counts["uncertain"] += 1
            continue
        now_fps.add(fp)
        old = prev.get(fp)
        if old is None:
            f["status"] = "new" if prev_complete else "possibly_new"   # an incomplete earlier run may simply have missed it
            counts["new" if prev_complete else "uncertain"] += 1
        elif old["attr_digest"] == f["attr_digest"]:
            f["status"] = "unchanged"
            counts["unchanged"] += 1
        else:
            f["status"] = "changed"
            counts["changed"] += 1
    reliable = bool(prev_complete and cur_complete and same_input)
    for fp in sorted(set(prev) - now_fps)[:MAX_FINDINGS_PER_RUN]:
        o = prev[fp]
        st = "gone" if reliable else "unverified_absent"
        gone.append({"fingerprint": fp, "record_id": o.get("record_id"), "label": o.get("label"), "attr_digest": o.get("attr_digest"),
                     "evidence": [], "status": st})
        counts["gone" if reliable else "uncertain"] += 1
    return cur, gone, counts


def input_signature(dataset, cases):
    """Identity of the data an email hunt saw. Memory hunts have no stable input set (empty signature)."""
    if dataset != "emails":
        return ""
    ids = sorted(str(c.get("scan_id") or c.get("_evidence_hash") or "") for c in _valid_cases(cases))
    return hashlib.sha256("|".join(ids).encode("utf-8")).hexdigest()[:32]


def _valid_cases(cases):
    return [c for c in (cases if isinstance(cases, (list, tuple)) else [])[:thql.MAX_RECORDS + 1] if isinstance(c, dict) and "error" not in c]


def classify(res):
    """-> (status, incomplete). Incomplete = THQL itself reported that part of the data was not (fully) searched."""
    if not isinstance(res, dict) or not res.get("ok"):
        return "failed", False
    ms = res.get("memory_sources") or {}
    incomplete = bool(res.get("records_capped") or res.get("truncated") or res.get("records_undecided") or res.get("records_with_capped_values")
                      or res.get("records_with_extraction_errors") or res.get("records_with_truncated_values") or ms.get("failed"))
    if res.get("timed_out"):
        return "timed_out", True
    return ("incomplete" if incomplete else "success"), incomplete


# ---- execution -------------------------------------------------------------------------------------------------------
def _claim(conn, hunt_id, token, d, require_due):
    sql = "UPDATE ha_hunts SET lock_token = ?, lock_since = ? WHERE hunt_id = ? AND (lock_token IS NULL OR lock_since IS NULL OR lock_since < ?)"
    params = [token, _ts(d), hunt_id, _ts(d - timedelta(seconds=STALE_LOCK_SECONDS))]
    if require_due:
        sql += " AND enabled = 1 AND frequency != 'manual' AND next_due_at IS NOT NULL AND next_due_at <= ?"
        params.append(_ts(d))
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.rowcount == 1
    except Exception:
        _rollback(conn)
        return False


def _release(conn, hunt_id, token):
    try:
        conn.execute("UPDATE ha_hunts SET lock_token = NULL, lock_since = NULL WHERE hunt_id = ? AND lock_token = ?", (hunt_id, token))
        conn.commit()
    except Exception:
        _rollback(conn)


def _baseline(conn, hunt_id, dataset, normalized):
    """Newest comparable earlier run of the SAME query and dataset -> (run row, {fingerprint: info}) or (None, None)."""
    cur = conn.execute("SELECT run_id, status, input_sig FROM ha_runs WHERE hunt_id = ? AND dataset = ? AND normalized = ? "
                       "AND status IN ('success','timed_out','incomplete') ORDER BY started_at DESC, rowid DESC LIMIT 1", (hunt_id, dataset, normalized))
    rows = _rows(cur)
    cur.close()
    if not rows:
        return None, None
    cur = conn.execute("SELECT fingerprint, record_id, label, attr_digest FROM ha_findings WHERE run_id = ? AND fingerprint IS NOT NULL "
                       "AND status IN (?,?,?,?,?,?) LIMIT ?", (rows[0]["run_id"],) + _PRESENT + (MAX_FINDINGS_PER_RUN,))
    prev = {r["fingerprint"]: r for r in _rows(cur)}
    cur.close()
    return rows[0], prev


def _notifications(h, run_id, status, counts, error, baseline_run):
    nm, out = _short(h["name"], MAX_NAME), []
    ref = "run %s" % run_id[:8]
    if status == "failed":
        out.append(("failed", "Hunt '%s' failed (%s): %s" % (nm, ref, _short(error, MAX_ERROR_CHARS) or "execution error")))
    elif status == "timed_out":
        out.append(("incomplete", "Hunt '%s' timed out (%s): part of the data was not searched, so the results are incomplete." % (nm, ref)))
    elif status == "incomplete":
        out.append(("incomplete", "Hunt '%s' ran on incomplete data (%s): records were capped, truncated or undecided; absence is not implied." % (nm, ref)))
    if status != "failed":
        if baseline_run is None:
            out.append(("baseline", "Hunt '%s' established its baseline (%s): %d match(es) recorded; none are reported as new." % (nm, ref, counts["baseline"])))
        if counts["new"]:
            out.append(("new", "Hunt '%s' found %d new finding(s) (%s). Review the evidence; a match is a lead, not a conclusion." % (nm, counts["new"], ref)))
        if counts["changed"]:
            out.append(("changed", "Hunt '%s': %d finding(s) changed matched evidence, score or level since the previous run (%s)." % (nm, counts["changed"], ref)))
        if counts["uncertain"]:
            out.append(("attention", "Hunt '%s': %d finding(s) could not be reliably compared with the previous run (%s)." % (nm, counts["uncertain"], ref)))
    return out


def execute_hunt(conn, hunt_id, cases=None, get_conns=None, campaign_map=None, trigger="manual", now=None, require_due=False):
    """Run one saved hunt. `cases` = this session's analysed emails (email hunts); `get_conns` = callable returning DEDICATED sqlite
    connections, called only for memory hunts and always closed here. -> {"ok", "status", "run_id", "error", "counts"}.
    Statuses: success / timed_out / incomplete / failed / busy (another run holds the claim) / no_data / not_found."""
    d = _dt(now)
    h = get_hunt(conn, hunt_id)
    if not h:
        return {"ok": False, "status": "not_found", "error": "Hunt not found."}
    ds = norm = None
    parse_error = None
    try:
        _ast, ds, norm = thql.parse(h["query"])
    except thql.THQLError as e:
        parse_error = "Saved query is no longer valid: %s" % e
    except Exception:
        parse_error = "The saved query could not be checked."
    if parse_error is None and ds == "emails" and not _valid_cases(cases):
        return {"ok": False, "status": "no_data", "error": "No analysed emails are available in this session; an email hunt needs them."}
    token = uuid.uuid4().hex
    if not _claim(conn, h["hunt_id"], token, d, require_due):
        return {"ok": False, "status": "busy", "error": "This hunt is already running or is not due."}
    try:
        res, conns = None, []
        if parse_error is None:
            try:
                try:
                    conns = list(get_conns()) if ds == "memory" and callable(get_conns) else []
                except Exception:
                    conns = []
                res = thql.run(h["query"], cases=cases, conns=conns, campaign_map=campaign_map)
            except Exception:
                res = {"ok": False, "error": "The hunt could not be run."}
            finally:
                for c in conns:                              # connections exist only for memory hunts and never outlive this call
                    try:
                        c.close()
                    except Exception:
                        pass
        else:
            res = {"ok": False, "error": parse_error}
        status, incomplete = classify(res)
        error = None if status != "failed" else _short(res.get("error") or "Execution failed.", MAX_ERROR_CHARS)
        run_id, completed = uuid.uuid4().hex, (_dt(now) if now is not None else datetime.now(timezone.utc))
        findings, gone, counts, base_run = [], [], {"new": 0, "changed": 0, "unchanged": 0, "gone": 0, "uncertain": 0, "baseline": 0}, None
        sig = input_signature(ds, cases) if status != "failed" else ""
        try:
            if status != "failed":
                base_run, prev = _baseline(conn, h["hunt_id"], ds, norm)
                findings = findings_from_result(res)
                findings, gone, counts = compare_runs(prev, findings, bool(base_run and base_run["status"] == "success"), status == "success",
                                                      bool(base_run and (base_run.get("input_sig") or "") == sig))
            _record(conn, h, run_id, trigger, d, completed, status, incomplete, ds, norm, sig, res, findings, gone, counts, base_run, error, token)
        except Exception:
            _rollback(conn)
            return {"ok": False, "status": "failed", "run_id": None, "error": "The result could not be recorded."}
        return {"ok": status != "failed", "status": status, "run_id": run_id, "error": error, "counts": counts, "baseline": base_run is None and status != "failed"}
    finally:
        _release(conn, h["hunt_id"], token)


def _record(conn, h, run_id, trigger, started, completed, status, incomplete, ds, norm, sig, res, findings, gone, counts, base_run, error, token):
    """One transaction: run summary, finding rows, notifications, hunt bookkeeping and pruning."""
    secs = _seconds(h["frequency"])
    nxt = _ts(completed + timedelta(seconds=secs)) if h["enabled"] and secs else None
    ok = status != "failed"
    conn.execute("INSERT INTO ha_runs (run_id, hunt_id, trigger, started_at, completed_at, status, dataset, normalized, input_sig, examined, matched, "
                 "new_count, changed_count, gone_count, uncertain_count, timed_out, incomplete, baseline_run_id, is_baseline, error) "
                 "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (run_id, h["hunt_id"], "scheduled" if trigger == "scheduled" else "manual", _ts(started), _ts(completed), status, ds, norm, sig,
                  int(res.get("examined") or 0) if ok else None, int(res.get("matched") or 0) if ok else None,
                  counts["new"], counts["changed"], counts["gone"], counts["uncertain"], 1 if status == "timed_out" else 0, 1 if incomplete else 0,
                  base_run["run_id"] if base_run else None, 1 if (ok and base_run is None) else 0, error))
    conn.executemany("INSERT INTO ha_findings (run_id, hunt_id, fingerprint, record_id, label, attr_digest, status, evidence_json) VALUES (?,?,?,?,?,?,?,?)",
                     [(run_id, h["hunt_id"], f["fingerprint"], f["record_id"], f["label"], f["attr_digest"], f["status"],
                       json.dumps(f["evidence"], sort_keys=True)) for f in findings + gone])
    conn.executemany("INSERT INTO ha_notifications (hunt_id, run_id, kind, message, created_at) VALUES (?,?,?,?,?)",
                     [(h["hunt_id"], run_id, k, m, _ts(completed)) for k, m in _notifications(h, run_id, status, counts, error, base_run)])
    conn.execute("UPDATE ha_hunts SET last_run_at = ?, last_status = ?, run_count = run_count + 1, next_due_at = ? WHERE hunt_id = ? AND lock_token = ?",
                 (_ts(completed), status, nxt, h["hunt_id"], token))
    conn.execute("DELETE FROM ha_runs WHERE hunt_id = ? AND run_id NOT IN (SELECT run_id FROM ha_runs WHERE hunt_id = ? ORDER BY started_at DESC, rowid DESC LIMIT ?)",
                 (h["hunt_id"], h["hunt_id"], MAX_RUNS_PER_HUNT))
    conn.execute("DELETE FROM ha_findings WHERE hunt_id = ? AND run_id NOT IN (SELECT run_id FROM ha_runs WHERE hunt_id = ? "
                 "AND status IN ('success','timed_out','incomplete') ORDER BY started_at DESC, rowid DESC LIMIT ?)", (h["hunt_id"], h["hunt_id"], FINDING_RUNS_KEPT))
    conn.execute("DELETE FROM ha_notifications WHERE note_id NOT IN (SELECT note_id FROM ha_notifications ORDER BY note_id DESC LIMIT ?)", (MAX_NOTIFICATIONS,))
    conn.commit()


def run_due(conn, cases=None, get_conns=None, campaign_map=None, now=None, limit=MAX_AUTO_RUNS_PER_PASS):
    """Run scheduled hunts that are due, at most `limit` per call, oldest due first. Call only when the analyst enabled automatic runs.
    -> {"due": n, "ran": [(hunt_id, status)], "waiting_for_data": n, "busy": n}."""
    d = _dt(now)
    due = [h for h in list_hunts(conn, d) if h["due"]]
    due.sort(key=lambda h: (h["next_due_at"] or "", h["hunt_id"]))
    out = {"due": len(due), "ran": [], "waiting_for_data": 0, "busy": 0}
    for h in due:
        if len(out["ran"]) >= max(0, min(int(limit), MAX_AUTO_RUNS_PER_PASS)):
            break
        r = execute_hunt(conn, h["hunt_id"], cases, get_conns, campaign_map, trigger="scheduled", now=d if now is not None else None, require_due=True)
        if r["status"] == "no_data":
            out["waiting_for_data"] += 1
        elif r["status"] == "busy":
            out["busy"] += 1
        elif r["status"] != "not_found":
            out["ran"].append((h["hunt_id"], r["status"]))
    return out


# ---- history, findings, notifications --------------------------------------------------------------------------------
def list_runs(conn, hunt_id, limit=MAX_RUNS_PER_HUNT):
    try:
        cur = conn.execute("SELECT * FROM ha_runs WHERE hunt_id = ? ORDER BY started_at DESC, rowid DESC LIMIT ?", (str(hunt_id), int(limit)))
        rows = _rows(cur)
        cur.close()
        return rows
    except Exception:
        return []


def get_findings(conn, run_id):
    try:
        cur = conn.execute("SELECT fingerprint, record_id, label, attr_digest, status, evidence_json FROM ha_findings WHERE run_id = ? "
                           "ORDER BY status, record_id LIMIT ?", (str(run_id), MAX_FINDINGS_PER_RUN * 2))
        rows = _rows(cur)
        cur.close()
    except Exception:
        return []
    for r in rows:
        try:
            r["evidence"] = json.loads(r.pop("evidence_json") or "[]")
        except Exception:
            r["evidence"] = []
    return rows


def list_notifications(conn, unacknowledged_only=True, limit=50):
    try:
        sql = ("SELECT n.note_id, n.hunt_id, n.run_id, n.kind, n.message, n.created_at, n.acknowledged, h.name AS hunt_name "
               "FROM ha_notifications n LEFT JOIN ha_hunts h ON h.hunt_id = n.hunt_id %s ORDER BY n.note_id DESC LIMIT ?")
        cur = conn.execute(sql % ("WHERE n.acknowledged = 0" if unacknowledged_only else ""), (int(limit),))
        rows = _rows(cur)
        cur.close()
        return rows
    except Exception:
        return []


def acknowledge(conn, note_id=None):
    """Acknowledge one notification, or all when note_id is None. Only marks them read; no other action is taken."""
    try:
        if note_id is None:
            conn.execute("UPDATE ha_notifications SET acknowledged = 1")
        else:
            conn.execute("UPDATE ha_notifications SET acknowledged = 1 WHERE note_id = ?", (int(note_id),))
        conn.commit()
        return True
    except Exception:
        _rollback(conn)
        return False


def summary(hunts, notifications):
    return {"total": len(hunts), "enabled": sum(1 for h in hunts if h["enabled"]), "due": sum(1 for h in hunts if h.get("due")),
            "running": sum(1 for h in hunts if h.get("running")), "failed_last": sum(1 for h in hunts if h["last_status"] == "failed"),
            "unread": len(notifications)}


# ---- export ----------------------------------------------------------------------------------------------------------
def to_json(hunt, run, findings):
    return json.dumps({"phase": "8.9", "note": "Matching evidence only; a finding is a lead, not a conclusion.",
                       "hunt": {k: hunt.get(k) for k in ("hunt_id", "name", "description", "query", "enabled", "frequency", "created_at", "last_run_at", "next_due_at")},
                       "run": run, "findings": findings}, indent=2, sort_keys=True, default=str)


def to_markdown(hunt, run, findings):
    md = thql._md
    L = ["### Hunt execution summary (Phase 8.9)", "", "Hunt: %s (%s)" % (md(hunt.get("name")), md(hunt.get("hunt_id"))),
         "Description: %s" % (md(hunt.get("description")) or "-"), "Query: %s" % md(hunt.get("query"), thql.MAX_QUERY_CHARS),
         "Schedule: %s \u00b7 %s" % (FREQUENCIES.get(hunt.get("frequency"), ("?",))[0], "enabled" if hunt.get("enabled") else "disabled"), ""]
    if not run:
        return "\n".join(L + ["No execution recorded."]) + "\n"
    L += ["Execution: %s \u00b7 %s \u00b7 started %s \u00b7 completed %s" % (md(run.get("run_id")), md(run.get("status")), md(run.get("started_at")), md(run.get("completed_at"))),
          "Dataset: %s \u00b7 examined %s \u00b7 matched %s \u00b7 new %s \u00b7 changed %s \u00b7 gone %s \u00b7 uncertain %s" % (
              md(run.get("dataset")), run.get("examined"), run.get("matched"), run.get("new_count"), run.get("changed_count"), run.get("gone_count"), run.get("uncertain_count"))]
    if run.get("is_baseline"):
        L.append("This run established the baseline; its matches are not reported as new.")
    if run.get("timed_out") or run.get("incomplete"):
        L.append("INCOMPLETE: part of the data was not searched; absence is not implied.")
    if run.get("error"):
        L.append("Error: %s" % md(run["error"], MAX_ERROR_CHARS))
    L += ["", "_Matching evidence only. A finding is not proof of malicious intent, common ownership or attribution._", ""]
    for f in findings:
        L.append("- [%s] **%s** (%s)" % (md(f.get("status")), md(f.get("label")), md(f.get("record_id"))))
        for e in f.get("evidence") or []:
            L.append("  - %s %s \u2192 %s _(source: %s)_" % (md(e.get("field")), md(e.get("condition")), md(e.get("matched_value"), 80), md(e.get("source"))))
    return "\n".join(L) + "\n"
