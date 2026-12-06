"""hunt_automation.py -- Phase 8.9: Threat Hunting Automation & Scheduled Retro-Hunt.

Saved THQL hunts, an opt-in due-hunt scheduler, bounded execution, deterministic change detection, execution history, analyst
notifications and export.  It is a thin layer ON TOP of thql.py: every query is parsed and run by thql.parse()/thql.run() with all of
THQL's own limits.  Nothing here parses queries, builds SQL from query text, scores email, blocks anything or takes any response action;
a finding is a lead, never a verdict.

Scheduling.  Streamlit has no resident scheduler, so none is simulated: no threads, timers or loops.  A hunt is *due* when it is enabled,
has a frequency other than manual and its stored `next_due_at` has passed.  Due hunts run only while the application is active AND the
analyst switched automatic runs on (hunt_automation_ui).  Overlap is prevented in the database: a run must win an atomic compare-and-swap
claim (`UPDATE ... WHERE lock_token IS <the token I just read>`), so Streamlit reruns and other sessions sharing the database cannot execute
the same hunt twice.  A claim older than STALE_LOCK_SECONDS (or dated in the future, i.e. clock skew) is stale; the session that takes it
over records the unfinished run as `abandoned`.  A script interruption during a run (BaseException) is recorded as `abandoned` too.

Run states (ha_runs.status): success (complete; zero matches is still success), timed_out, incomplete, failed, abandoned (interrupted or its
claim expired; nothing about the data is implied) and skipped (not executed: no analysed emails for an email hunt).  "Running" is not stored:
it is derived from a fresh claim on the hunt.  Only success / timed_out / incomplete produce a finding set that later runs may compare against.

Change detection.  A finding's identity is sha256(dataset|record_id); its attribute digest covers matched evidence (field, condition, value),
score and level -- never timestamps, labels, ordering, source text or campaign id (campaign ids exist only when a timeline happens to be
cached, so a missing one must not look like a change).  A run is compared only with the newest earlier run that has the same dataset,
normalised query and *compatibility key* (emails: "emails"; memory: "memory:<connections queried>", because THQL numbers memory rows per
connection).  "gone" (a confirmed disappearance) is asserted only when BOTH runs were complete AND both were proven to cover identical input.
Only email hunts can prove that (same set of analysed email ids).  Threat memory has no safe, consistent dataset signature, so a memory
hunt NEVER confirms disappearance: it reports `unverified`.  The first run of a hunt (or of a changed query) is a baseline.

Persistence.  Four additive tables (CREATE TABLE IF NOT EXISTS, lazily created in the caller's threat-memory database; one nullable column,
ha_runs.compat_key, is added to tables created by the first Phase 8.9 revision).  No existing Algorithmistic table is touched.  All SQL is
fixed text with bound parameters.
"""
from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

import thql

# ---- centralised limits ----------------------------------------------------------------------------------------------
MAX_HUNTS = 50
MAX_NAME = 80
MAX_DESCRIPTION = 300
MAX_RUNS_PER_HUNT = 200             # run summaries are small; only the oldest beyond this are deleted
FINDING_RUNS_KEPT = 3               # complete finding sets (incl. unchanged/baseline rows) kept for the newest comparable runs
MAX_ALERT_FINDINGS_PER_HUNT = 1000  # new / possibly_new / changed / gone rows are kept beyond FINDING_RUNS_KEPT, up to this many per hunt
MAX_FINDINGS_PER_RUN = thql.MAX_RESULTS
MAX_ACK_NOTIFICATIONS = 200         # acknowledged notifications kept
MAX_UNACK_NOTIFICATIONS = 1000      # hard bound on unread ones (oldest dropped only beyond this)
MAX_AUTO_RUNS_PER_PASS = 2
MIN_CHECK_GAP_SECONDS = 30
STALE_LOCK_SECONDS = 300
RETRY_SECONDS = 3600                # a failed or interrupted scheduled hunt is retried after min(interval, this)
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
RUN_STATUSES = ("success", "timed_out", "incomplete", "failed", "abandoned", "skipped")
FINDING_STATUSES = ("baseline", "new", "possibly_new", "changed", "unchanged", "uncertain", "gone", "unverified")
NOTE_KINDS = ("failed", "incomplete", "abandoned", "baseline", "new", "changed", "gone", "attention")
_COMPARABLE = ("success", "timed_out", "incomplete")          # runs that produced a usable finding set
_PRESENT = ("baseline", "new", "possibly_new", "changed", "unchanged", "uncertain")
_ALERT = ("new", "possibly_new", "changed", "gone")


def _in(vals):
    return "(" + ",".join("'%s'" % v for v in vals) + ")"          # fixed module constants only, never user input


_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS ha_hunts (
        hunt_id TEXT PRIMARY KEY, name TEXT NOT NULL CHECK (length(name) > 0), description TEXT, query TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        frequency TEXT NOT NULL DEFAULT 'manual' CHECK (frequency IN %s),
        created_at TEXT, updated_at TEXT, last_run_at TEXT, next_due_at TEXT, last_status TEXT,
        run_count INTEGER NOT NULL DEFAULT 0 CHECK (run_count >= 0), lock_token TEXT, lock_since TEXT)""" % _in(FREQUENCIES),
    """CREATE TABLE IF NOT EXISTS ha_runs (
        run_id TEXT PRIMARY KEY, hunt_id TEXT NOT NULL, trigger TEXT CHECK (trigger IN ('manual','scheduled','recovery')),
        started_at TEXT, completed_at TEXT, status TEXT NOT NULL CHECK (status IN %s),
        dataset TEXT, normalized TEXT, input_sig TEXT, examined INTEGER, matched INTEGER, new_count INTEGER, changed_count INTEGER,
        gone_count INTEGER, uncertain_count INTEGER, timed_out INTEGER, incomplete INTEGER, baseline_run_id TEXT, is_baseline INTEGER,
        error TEXT, compat_key TEXT)""" % _in(RUN_STATUSES),
    """CREATE TABLE IF NOT EXISTS ha_findings (
        run_id TEXT NOT NULL, hunt_id TEXT NOT NULL, fingerprint TEXT, record_id TEXT, label TEXT, attr_digest TEXT,
        status TEXT NOT NULL CHECK (status IN %s), evidence_json TEXT)""" % _in(FINDING_STATUSES),
    """CREATE TABLE IF NOT EXISTS ha_notifications (
        note_id INTEGER PRIMARY KEY AUTOINCREMENT, hunt_id TEXT, run_id TEXT, kind TEXT NOT NULL CHECK (kind IN %s), message TEXT,
        created_at TEXT, acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)))""" % _in(NOTE_KINDS),
    "CREATE INDEX IF NOT EXISTS ha_runs_hunt ON ha_runs (hunt_id, started_at)",
    "CREATE INDEX IF NOT EXISTS ha_findings_run ON ha_findings (run_id)",
    "CREATE INDEX IF NOT EXISTS ha_findings_hunt ON ha_findings (hunt_id, status)",
    "CREATE INDEX IF NOT EXISTS ha_notes_hunt ON ha_notifications (hunt_id, kind, acknowledged)",
)
# Uniqueness guards. Created separately: if an earlier revision left duplicates the index is skipped (the code never writes duplicates).
_UNIQUE = (
    "CREATE UNIQUE INDEX IF NOT EXISTS ha_findings_uq ON ha_findings (run_id, fingerprint) WHERE fingerprint IS NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS ha_notes_uq ON ha_notifications (run_id, kind) WHERE run_id IS NOT NULL",
)
_SCHEMA_DONE = set()
_SCHEMA_LOCK = threading.Lock()       # protects the init cache only; no threads are started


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


def _int(x, default=0):
    try:
        return int(x)
    except Exception:
        return default


def _md(x, n=160):
    """Make untrusted text inert in Markdown: one line, no markup characters."""
    t = _short(x, n)
    for ch in "\\`*_[]<>#|~!":
        t = t.replace(ch, "\\" + ch)
    return t


def _seconds(freq):
    ent = FREQUENCIES.get(freq)
    return ent[1] if ent else None


def _rollback(conn):
    try:
        conn.rollback()
    except Exception:
        pass


def _stale(since, d):
    """A claim is stale when its time is missing/unreadable, older than STALE_LOCK_SECONDS, or in the future (clock moved back)."""
    if not since or not isinstance(since, str):
        return True
    return since < _ts(d - timedelta(seconds=STALE_LOCK_SECONDS)) or since > _ts(d + timedelta(seconds=STALE_LOCK_SECONDS))


def ensure_schema(conn):
    """Idempotent and additive; initialises once per database file per process. Returns True on success; never raises."""
    key = None
    try:
        key = conn.execute("PRAGMA database_list").fetchall()[0][2] or None
    except Exception:
        key = None
    if key and key in _SCHEMA_DONE:
        return True
    try:
        for stmt in _SCHEMA:
            conn.execute(stmt)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(ha_runs)").fetchall()}
        if "compat_key" not in cols:                              # first-revision tables: additive, nullable, non-destructive
            conn.execute("ALTER TABLE ha_runs ADD COLUMN compat_key TEXT")
        conn.commit()
    except Exception:
        _rollback(conn)
        return False
    for stmt in _UNIQUE:
        try:
            conn.execute(stmt)
            conn.commit()
        except Exception:
            _rollback(conn)
    if key:
        with _SCHEMA_LOCK:
            _SCHEMA_DONE.add(key)
    return True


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
    """Normalise a stored row. A corrupted value degrades to a safe default instead of raising or hiding the hunt."""
    try:
        freq = row.get("frequency") if row.get("frequency") in FREQUENCIES else "manual"
        return {"hunt_id": str(row["hunt_id"]), "name": _short(row.get("name") or "(unnamed)", MAX_NAME),
                "description": _short(row.get("description"), MAX_DESCRIPTION), "query": str(row.get("query") or ""),
                "enabled": bool(_int(row.get("enabled"))), "frequency": freq, "frequency_valid": row.get("frequency") in FREQUENCIES,
                "created_at": row.get("created_at"), "updated_at": row.get("updated_at"), "last_run_at": row.get("last_run_at"),
                "next_due_at": row.get("next_due_at"), "last_status": row.get("last_status"), "run_count": max(0, _int(row.get("run_count"))),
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
    """All saved hunts with computed `running` (fresh claim) and `due` flags. A database error returns []."""
    d = _dt(now)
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
        h["running"] = bool(h["lock_token"] and not _stale(h["lock_since"], d))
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
    """Removes the hunt with its history, findings and notifications in one transaction. Needs explicit confirmation; refused while a run holds a fresh claim."""
    if confirm is not True:
        return {"ok": False, "error": "Deletion needs confirmation."}
    d = _dt(now)
    h = get_hunt(conn, hunt_id)
    if not h:
        return {"ok": False, "error": "Hunt not found."}
    if h["lock_token"] and not _stale(h["lock_since"], d):
        return {"ok": False, "error": "The hunt is running; try again when it has finished."}
    try:
        cur = conn.execute("DELETE FROM ha_hunts WHERE hunt_id = ? AND lock_token IS ?", (h["hunt_id"], h["lock_token"]))   # CAS: fails if a run claimed it meanwhile
        if cur.rowcount != 1:
            conn.rollback()
            return {"ok": False, "error": "The hunt changed or started running; try again."}
        for sql in ("DELETE FROM ha_findings WHERE hunt_id = ?", "DELETE FROM ha_runs WHERE hunt_id = ?", "DELETE FROM ha_notifications WHERE hunt_id = ?"):
            conn.execute(sql, (h["hunt_id"],))
        conn.commit()
        return {"ok": True}
    except Exception:
        _rollback(conn)
        return {"ok": False, "error": "The hunt could not be deleted."}


# ---- change detection (pure) -----------------------------------------------------------------------------------------
def _zero_counts():
    return {"new": 0, "changed": 0, "unchanged": 0, "gone": 0, "baseline": 0, "possibly_new": 0, "unverified": 0, "not_comparable": 0}


def uncertain_total(counts):
    return counts["possibly_new"] + counts["unverified"] + counts["not_comparable"]


def fingerprint(dataset, record_id):
    rid = str(record_id or "").strip()
    return hashlib.sha256(("%s|%s" % (dataset, rid)).encode("utf-8")).hexdigest()[:32] if rid and dataset else None


def attr_digest(result):
    """Digest of the reliably comparable attributes only: matched evidence (field, condition, value), score, level. Never timestamps,
    labels, ordering, source text or campaign id (the latter exists only when a timeline is cached)."""
    ev = sorted([str(e.get("field") or ""), str(e.get("condition") or ""), str(e.get("matched_value"))[:80]]
                for e in (result.get("evidence") or []) if isinstance(e, dict))
    payload = json.dumps([ev, result.get("score"), result.get("level")], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def findings_from_result(res):
    """THQL result -> compact finding dicts. A record without a usable id, or whose id repeats within the run, cannot be compared: fingerprint None."""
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
    """prev: None (no comparable earlier run) or {fingerprint: {"attr_digest","record_id","label","evidence"}} of the earlier run's PRESENT
    findings. cur: findings_from_result() list (a "status" key is added). -> (cur, gone, counts). Deterministic: depends only on the two
    finding sets and the three flags, never on order or timestamps.
    A disappearance is `gone` only if prev_complete AND cur_complete AND same_input (both runs proven to cover identical input); otherwise `unverified`."""
    gone, counts = [], _zero_counts()
    if prev is None:
        for f in cur:
            f["status"], key = ("baseline", "baseline") if f["fingerprint"] else ("uncertain", "not_comparable")
            counts[key] += 1
        return cur, gone, counts
    now_fps = set()
    for f in cur:
        fp = f["fingerprint"]
        if fp is None:
            f["status"] = "uncertain"
            counts["not_comparable"] += 1
            continue
        now_fps.add(fp)
        old = prev.get(fp)
        if old is None:
            f["status"], key = ("new", "new") if prev_complete else ("possibly_new", "possibly_new")   # an incomplete earlier run may have missed it
        elif old.get("attr_digest") == f["attr_digest"]:
            f["status"], key = "unchanged", "unchanged"
        else:
            f["status"], key = "changed", "changed"
        counts[key] += 1
    confirmed = bool(prev_complete and cur_complete and same_input)
    for fp in sorted(set(prev) - now_fps)[:MAX_FINDINGS_PER_RUN]:
        o = prev[fp]
        st = "gone" if confirmed else "unverified"
        gone.append({"fingerprint": fp, "record_id": o.get("record_id"), "label": o.get("label"), "attr_digest": o.get("attr_digest"),
                     "evidence": o.get("evidence") or [], "status": st})          # evidence = last seen, kept for provenance
        counts[st] += 1
    return cur, gone, counts


def input_signature(dataset, cases):
    """Identity of the data an EMAIL hunt saw (hash of the analysed email ids). Threat memory has no safe, consistent dataset signature
    here (rows come from live, changing databases), so memory returns None: None never matches anything, including another None.
    An email signature is also unavailable if any searched record lacks a stable id; hashing blank ids could otherwise make distinct
    datasets appear identical and incorrectly confirm a `gone` finding."""
    if dataset != "emails":
        return None
    ids = [str(c.get("scan_id") or c.get("_evidence_hash") or "").strip() for c in _valid_cases(cases)]
    if any(not record_id for record_id in ids) or len(ids) != len(set(ids)):
        return None
    return hashlib.sha256(json.dumps(sorted(ids), ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()[:32]


def _valid_cases(cases):
    return [c for c in (cases if isinstance(cases, (list, tuple)) else [])[:thql.MAX_RECORDS + 1] if isinstance(c, dict) and "error" not in c]


def classify(res):
    """-> (status, incomplete). `success` means THQL reported nothing was capped, truncated, undecided, unreadable or timed out; zero matches
    is still success. A memory search that read NO database is failed (nothing was searched), not an empty success."""
    if not isinstance(res, dict) or not res.get("ok"):
        return "failed", False
    ms = res.get("memory_sources") or {}
    if res.get("dataset") == "memory":
        q, f = _int(ms.get("queried")), _int(ms.get("failed"))
        if q == 0 or f >= q:
            return "failed", False
    if res.get("timed_out"):
        return "timed_out", True
    incomplete = bool(res.get("records_capped") or res.get("truncated") or res.get("records_undecided") or res.get("records_with_capped_values")
                      or res.get("records_with_extraction_errors") or res.get("records_with_truncated_values") or ms.get("failed"))
    return ("incomplete" if incomplete else "success"), incomplete


# ---- claim (atomic, compare-and-swap) --------------------------------------------------------------------------------
def _claim(conn, hunt_id, token, d, require_due):
    """-> (won, abandoned) where abandoned = (previous_token, previous_since) if a STALE claim was taken over, else None."""
    try:
        cur = conn.execute("SELECT lock_token, lock_since FROM ha_hunts WHERE hunt_id = ?", (hunt_id,))
        row = cur.fetchone()
        cur.close()
        if row is None:
            return False, None
        prior, since = row
        if prior is not None and not _stale(since, d):
            return False, None
        sql = "UPDATE ha_hunts SET lock_token = ?, lock_since = ? WHERE hunt_id = ? AND lock_token IS ?"       # CAS on the token just read
        params = [token, _ts(d), hunt_id, prior]
        if require_due:
            sql += " AND enabled = 1 AND frequency != 'manual' AND next_due_at IS NOT NULL AND next_due_at <= ?"
            params.append(_ts(d))
        cur = conn.execute(sql, params)
        won = cur.rowcount == 1
        conn.commit()
        return won, ((prior, since) if won and prior is not None else None)
    except Exception:
        _rollback(conn)
        return False, None


def _release(conn, hunt_id, token):
    try:
        conn.execute("UPDATE ha_hunts SET lock_token = NULL, lock_since = NULL WHERE hunt_id = ? AND lock_token = ?", (hunt_id, token))
        conn.commit()
    except Exception:
        _rollback(conn)


def _baseline(conn, hunt_id, dataset, normalized, compat):
    """Newest comparable earlier run with the SAME dataset, normalised query and compatibility key -> (run row, {fingerprint: info}) or (None, None).
    Runs recorded before compat_key existed (NULL) are never used: they cannot be shown to be compatible."""
    cur = conn.execute("SELECT run_id, status, input_sig FROM ha_runs WHERE hunt_id = ? AND dataset = ? AND normalized = ? AND compat_key = ? "
                       "AND status IN ('success','timed_out','incomplete') ORDER BY started_at DESC, rowid DESC LIMIT 1", (hunt_id, dataset, normalized, compat))
    rows = _rows(cur)
    cur.close()
    if not rows:
        return None, None
    cur = conn.execute("SELECT fingerprint, record_id, label, attr_digest, evidence_json FROM ha_findings WHERE run_id = ? AND fingerprint IS NOT NULL "
                       "AND status IN (?,?,?,?,?,?) LIMIT ?", (rows[0]["run_id"],) + _PRESENT + (MAX_FINDINGS_PER_RUN,))
    prev = {}
    for r in _rows(cur):
        try:
            r["evidence"] = json.loads(r.pop("evidence_json") or "[]")
        except Exception:
            r["evidence"] = []
        prev[r["fingerprint"]] = r
    cur.close()
    return rows[0], prev


# ---- notifications ---------------------------------------------------------------------------------------------------
def _notifications(h, run_id, status, counts, error, baseline_run):
    nm, ref, out = _short(h["name"], MAX_NAME), "run %s" % run_id[:8], []
    if status == "failed":
        out.append(("failed", "Hunt '%s' failed (%s): %s. No findings were recorded; nothing is implied about the data." % (nm, ref, _short(error, MAX_ERROR_CHARS) or "execution error")))
        return out
    if status == "timed_out":
        out.append(("incomplete", "Hunt '%s' timed out (%s): part of the data was not searched, so the results are incomplete and absence is not implied." % (nm, ref)))
    elif status == "incomplete":
        out.append(("incomplete", "Hunt '%s' ran on incomplete data (%s): records were capped, truncated, unreadable or undecided; absence is not implied." % (nm, ref)))
    if baseline_run is None:
        out.append(("baseline", "Hunt '%s' established a baseline (%s): %d match(es) recorded as the reference set and none reported as new. A changed query or data source starts a new baseline." % (nm, ref, counts["baseline"])))
    if counts["new"]:
        out.append(("new", "Hunt '%s' matched %d record(s) that the previous complete run did not (%s). Review the evidence; a match is a lead, not a confirmed threat." % (nm, counts["new"], ref)))
    if counts["changed"]:
        out.append(("changed", "Hunt '%s': %d record(s) now match with different evidence, score or level than in the previous run (%s)." % (nm, counts["changed"], ref)))
    if counts["gone"]:
        out.append(("gone", "Hunt '%s': %d record(s) no longer match (%s). Confirmed: both runs were complete and covered the same analysed emails." % (nm, counts["gone"], ref)))
    if uncertain_total(counts):
        out.append(("attention", "Hunt '%s' (%s) has comparisons that are NOT confirmed: %d possibly new (the earlier run was incomplete), %d no longer matched but unverified "
                                 "(incomplete runs or data that cannot be shown identical, e.g. threat memory) and %d not comparable (no stable record id)."
                    % (nm, ref, counts["possibly_new"], counts["unverified"], counts["not_comparable"])))
    return out


def _write_notifications(conn, h, run_id, notes, when):
    for kind, msg in notes:
        if kind in ("failed", "incomplete", "abandoned"):         # one live alert per hunt and kind: a repeat refreshes it instead of piling up
            cur = conn.execute("UPDATE ha_notifications SET run_id = ?, message = ?, created_at = ? WHERE note_id = "
                               "(SELECT MAX(note_id) FROM ha_notifications WHERE hunt_id = ? AND kind = ? AND acknowledged = 0)",
                               (run_id, msg, when, h["hunt_id"], kind))
            if cur.rowcount > 0:
                continue
        conn.execute("INSERT OR IGNORE INTO ha_notifications (hunt_id, run_id, kind, message, created_at) VALUES (?,?,?,?,?)", (h["hunt_id"], run_id, kind, msg, when))


# ---- recording -------------------------------------------------------------------------------------------------------
def _prune(conn, hunt_id):
    """Hunt-scoped (the caller holds the hunt's claim) and bounded. Alert evidence (new / possibly_new / changed / gone) outlives the
    complete finding sets, up to MAX_ALERT_FINDINGS_PER_HUNT; unread notifications are never dropped before the hard bound."""
    conn.execute("DELETE FROM ha_runs WHERE hunt_id = ? AND run_id NOT IN (SELECT run_id FROM ha_runs WHERE hunt_id = ? ORDER BY started_at DESC, rowid DESC LIMIT ?)",
                 (hunt_id, hunt_id, MAX_RUNS_PER_HUNT))
    conn.execute("DELETE FROM ha_findings WHERE hunt_id = ? AND status NOT IN %s AND run_id NOT IN (SELECT run_id FROM ha_runs WHERE hunt_id = ? "
                 "AND status IN ('success','timed_out','incomplete') ORDER BY started_at DESC, rowid DESC LIMIT ?)" % _in(_ALERT), (hunt_id, hunt_id, FINDING_RUNS_KEPT))
    conn.execute("DELETE FROM ha_findings WHERE hunt_id = ? AND status IN %s AND rowid NOT IN (SELECT rowid FROM ha_findings WHERE hunt_id = ? AND status IN %s "
                 "ORDER BY rowid DESC LIMIT ?)" % (_in(_ALERT), _in(_ALERT)), (hunt_id, hunt_id, MAX_ALERT_FINDINGS_PER_HUNT))
    conn.execute("DELETE FROM ha_findings WHERE hunt_id = ? AND run_id NOT IN (SELECT run_id FROM ha_runs WHERE hunt_id = ?)", (hunt_id, hunt_id))
    conn.execute("DELETE FROM ha_notifications WHERE acknowledged = 1 AND note_id NOT IN (SELECT note_id FROM ha_notifications WHERE acknowledged = 1 ORDER BY note_id DESC LIMIT ?)",
                 (MAX_ACK_NOTIFICATIONS,))
    conn.execute("DELETE FROM ha_notifications WHERE acknowledged = 0 AND note_id NOT IN (SELECT note_id FROM ha_notifications WHERE acknowledged = 0 ORDER BY note_id DESC LIMIT ?)",
                 (MAX_UNACK_NOTIFICATIONS,))


def _record(conn, h, run_id, trigger, started, completed, status, incomplete, ds, norm, sig, compat, res, findings, gone, counts, base_run, error, token):
    """ONE transaction: run summary, finding rows, notifications, hunt bookkeeping and pruning. The caller rolls back on any exception."""
    cur = conn.execute("SELECT enabled, frequency FROM ha_hunts WHERE hunt_id = ?", (h["hunt_id"],))      # an edit made while running wins
    row = cur.fetchone()
    cur.close()
    enabled, freq = (bool(_int(row[0])), row[1]) if row else (h["enabled"], h["frequency"])
    secs = _seconds(freq)
    ok = status != "failed"
    delay = secs if (secs and ok) else (min(secs, RETRY_SECONDS) if secs else None)
    nxt = _ts(completed + timedelta(seconds=delay)) if enabled and delay else None
    conn.execute("INSERT INTO ha_runs (run_id, hunt_id, trigger, started_at, completed_at, status, dataset, normalized, input_sig, examined, matched, "
                 "new_count, changed_count, gone_count, uncertain_count, timed_out, incomplete, baseline_run_id, is_baseline, error, compat_key) "
                 "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (run_id, h["hunt_id"], "scheduled" if trigger == "scheduled" else "manual", _ts(started), _ts(completed), status, ds, norm, sig,
                  _int(res.get("examined")) if ok else None, _int(res.get("matched")) if ok else None,
                  counts["new"], counts["changed"], counts["gone"], uncertain_total(counts), 1 if status == "timed_out" else 0, 1 if incomplete else 0,
                  base_run["run_id"] if base_run else None, 1 if (ok and base_run is None) else 0, error, compat))
    conn.executemany("INSERT INTO ha_findings (run_id, hunt_id, fingerprint, record_id, label, attr_digest, status, evidence_json) VALUES (?,?,?,?,?,?,?,?)",
                     [(run_id, h["hunt_id"], f["fingerprint"], f["record_id"], f["label"], f["attr_digest"], f["status"],
                       json.dumps(f["evidence"], sort_keys=True)) for f in findings + gone])
    _write_notifications(conn, h, run_id, _notifications(h, run_id, status, counts, error, base_run), _ts(completed))
    conn.execute("UPDATE ha_hunts SET last_run_at = ?, last_status = ?, run_count = run_count + 1, next_due_at = ? WHERE hunt_id = ? AND lock_token = ?",
                 (_ts(completed), status, nxt, h["hunt_id"], token))
    _prune(conn, h["hunt_id"])
    conn.commit()


def _record_note_run(conn, h, status, started_ts, when, reason, trigger, notify, advance, token=None):
    """Best-effort single-transaction record of a run that did not execute to a result (abandoned / skipped). Never raises."""
    try:
        run_id = uuid.uuid4().hex
        conn.execute("INSERT INTO ha_runs (run_id, hunt_id, trigger, started_at, completed_at, status, error) VALUES (?,?,?,?,?,?,?)",
                     (run_id, h["hunt_id"], trigger, started_ts or _ts(when), _ts(when), status, _short(reason, MAX_ERROR_CHARS)))
        if notify:
            _write_notifications(conn, h, run_id, [("abandoned", "Hunt '%s' (run %s): %s" % (_short(h["name"], MAX_NAME), run_id[:8], _short(reason, MAX_ERROR_CHARS)))], _ts(when))
        secs = _seconds(h["frequency"])
        nxt = _ts(when + timedelta(seconds=min(secs, RETRY_SECONDS))) if advance and h["enabled"] and secs else None
        conn.execute("UPDATE ha_hunts SET last_status = ?, last_run_at = ?" + (", next_due_at = ?" if nxt else "") + " WHERE hunt_id = ?",
                     (status, _ts(when)) + ((nxt,) if nxt else ()) + (h["hunt_id"],))
        conn.execute("DELETE FROM ha_runs WHERE hunt_id = ? AND run_id NOT IN (SELECT run_id FROM ha_runs WHERE hunt_id = ? ORDER BY started_at DESC, rowid DESC LIMIT ?)",
                     (h["hunt_id"], h["hunt_id"], MAX_RUNS_PER_HUNT))
        conn.commit()
    except Exception:
        _rollback(conn)


def _record_skipped(conn, h, when, reason):
    """Recorded once: if the newest run is already `skipped`, nothing is written (repeated checks must not flood the history)."""
    try:
        cur = conn.execute("SELECT status FROM ha_runs WHERE hunt_id = ? ORDER BY started_at DESC, rowid DESC LIMIT 1", (h["hunt_id"],))
        row = cur.fetchone()
        cur.close()
        if row and row[0] == "skipped":
            return
    except Exception:
        return
    _record_note_run(conn, h, "skipped", None, when, reason, "manual", False, False)


# ---- execution -------------------------------------------------------------------------------------------------------
def execute_hunt(conn, hunt_id, cases=None, get_conns=None, campaign_map=None, trigger="manual", now=None, require_due=False):
    """Run one saved hunt. `cases` = this session's analysed emails (email hunts); `get_conns` = callable returning DEDICATED sqlite
    connections, called only for memory hunts and always closed here. -> {"ok", "status", "run_id", "error", "counts", "baseline"}.
    Statuses: success / timed_out / incomplete / failed (recorded); busy (another run holds the claim, or not due); no_data (recorded once as
    `skipped`); not_found. A script interruption mid-run is recorded as `abandoned` and re-raised."""
    d = _dt(now)
    h = get_hunt(conn, hunt_id)
    if not h:
        return {"ok": False, "status": "not_found", "error": "Hunt not found."}
    ds = norm = parse_error = None
    try:
        _ast, ds, norm = thql.parse(h["query"])
    except thql.THQLError as e:
        parse_error = "Saved query is no longer valid: %s" % e
    except Exception:
        parse_error = "The saved query could not be checked."
    if parse_error is None and ds == "emails" and not _valid_cases(cases):
        msg = "No analysed emails were available in this session, so the email hunt was not executed."
        _record_skipped(conn, h, d, msg)
        return {"ok": False, "status": "no_data", "error": msg}
    token = uuid.uuid4().hex
    won, abandoned = _claim(conn, h["hunt_id"], token, d, require_due)
    if not won:
        return {"ok": False, "status": "busy", "error": "This hunt is already running or is not due."}
    if abandoned:                                                  # we took over a claim that never finished
        _record_note_run(conn, h, "abandoned", abandoned[1], d, "an earlier run did not finish (its claim expired); its results were not recorded and nothing is implied about the data",
                         "recovery", True, False)
    state = {"recorded": False}
    try:
        try:
            return _run_claimed(conn, h, ds, norm, parse_error, cases, get_conns, campaign_map, trigger, d, now, token, state)
        except Exception:
            _rollback(conn)
            if not state["recorded"]:
                try:
                    _record(conn, h, uuid.uuid4().hex, trigger, d, _dt(None), "failed", False, ds, norm, None, None, {"ok": False}, [], [], _zero_counts(), None,
                            "Execution failed unexpectedly; no findings were recorded.", token)
                    state["recorded"] = True
                except Exception:
                    _rollback(conn)
            return {"ok": False, "status": "failed", "run_id": None, "error": "Execution failed unexpectedly.", "counts": _zero_counts()}
    except BaseException:                                          # e.g. Streamlit stopping the script mid-run
        if not state["recorded"]:
            _rollback(conn)
            _record_note_run(conn, h, "abandoned", _ts(d), _dt(None), "the run was interrupted before it finished; its results were not recorded",
                             "scheduled" if trigger == "scheduled" else "manual", True, True)
        raise
    finally:
        _release(conn, h["hunt_id"], token)


def _run_claimed(conn, h, ds, norm, parse_error, cases, get_conns, campaign_map, trigger, d, now, token, state):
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
            for c in conns:                                        # connections exist only for memory hunts and never outlive this call
                try:
                    c.close()
                except Exception:
                    pass
    else:
        res = {"ok": False, "error": parse_error}
    status, incomplete = classify(res)
    error = None
    if status == "failed":
        error = _short(res.get("error") or ("No threat-memory database could be read; nothing was searched." if res.get("ok") else "Execution failed."), MAX_ERROR_CHARS)
    run_id, completed = uuid.uuid4().hex, (_dt(now) if now is not None else datetime.now(timezone.utc))
    findings, gone, counts, base_run = [], [], _zero_counts(), None
    sig = compat = None
    if status != "failed":
        sig = input_signature(ds, cases)
        compat = "emails" if ds == "emails" else "memory:%d" % _int((res.get("memory_sources") or {}).get("queried"))
        base_run, prev = _baseline(conn, h["hunt_id"], ds, norm, compat)
        findings = findings_from_result(res)
        same = bool(sig and base_run and base_run.get("input_sig") and base_run["input_sig"] == sig)      # None/empty never proves identical input
        findings, gone, counts = compare_runs(prev, findings, bool(base_run and base_run["status"] == "success"), status == "success", same)
    try:
        _record(conn, h, run_id, trigger, d, completed, status, incomplete, ds, norm, sig, compat, res, findings, gone, counts, base_run, error, token)
        state["recorded"] = True
    except Exception:
        _rollback(conn)
        return {"ok": False, "status": "failed", "run_id": None, "error": "The result could not be recorded.", "counts": _zero_counts()}
    return {"ok": status != "failed", "status": status, "run_id": run_id, "error": error, "counts": counts, "baseline": base_run is None and status != "failed"}


def run_due(conn, cases=None, get_conns=None, campaign_map=None, now=None, limit=MAX_AUTO_RUNS_PER_PASS):
    """Run scheduled hunts that are due, at most `limit` per call, oldest due first. Call only when the analyst enabled automatic runs.
    -> {"due": n, "ran": [(hunt_id, status)], "waiting_for_data": n, "busy": n}."""
    d = _dt(now)
    due = [h for h in list_hunts(conn, d) if h["due"]]
    due.sort(key=lambda h: (h["next_due_at"] or "", h["hunt_id"]))
    out = {"due": len(due), "ran": [], "waiting_for_data": 0, "busy": 0}
    cap = max(0, min(_int(limit, MAX_AUTO_RUNS_PER_PASS), MAX_AUTO_RUNS_PER_PASS))
    for h in due:
        if len(out["ran"]) >= cap:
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
        cur = conn.execute("SELECT * FROM ha_runs WHERE hunt_id = ? ORDER BY started_at DESC, rowid DESC LIMIT ?", (str(hunt_id), _int(limit, MAX_RUNS_PER_HUNT)))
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
            ev = json.loads(r.pop("evidence_json") or "[]")
            r["evidence"] = [e for e in ev if isinstance(e, dict)] if isinstance(ev, list) else []
        except Exception:
            r["evidence"] = []
    return rows


def list_notifications(conn, unacknowledged_only=True, limit=50):
    try:
        sql = ("SELECT n.note_id, n.hunt_id, n.run_id, n.kind, n.message, n.created_at, n.acknowledged, h.name AS hunt_name "
               "FROM ha_notifications n LEFT JOIN ha_hunts h ON h.hunt_id = n.hunt_id %s ORDER BY n.note_id DESC LIMIT ?")
        cur = conn.execute(sql % ("WHERE n.acknowledged = 0" if unacknowledged_only else ""), (_int(limit, 50),))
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
            conn.execute("UPDATE ha_notifications SET acknowledged = 1 WHERE note_id = ?", (_int(note_id, -1),))
        conn.commit()
        return True
    except Exception:
        _rollback(conn)
        return False


def summary(hunts, notifications):
    return {"total": len(hunts), "enabled": sum(1 for h in hunts if h["enabled"]), "due": sum(1 for h in hunts if h.get("due")),
            "running": sum(1 for h in hunts if h.get("running")), "failed_last": sum(1 for h in hunts if h["last_status"] in ("failed", "abandoned")),
            "unread": len(notifications)}


# ---- export ----------------------------------------------------------------------------------------------------------
def to_json(hunt, run, findings):
    return json.dumps({"phase": "8.9", "note": "Matching evidence only; a finding is a lead, not a conclusion.",
                       "hunt": {k: hunt.get(k) for k in ("hunt_id", "name", "description", "query", "enabled", "frequency", "created_at", "last_run_at", "next_due_at")},
                       "run": run, "findings": findings}, indent=2, sort_keys=True, default=str)


def to_markdown(hunt, run, findings):
    md = _md
    L = ["### Hunt execution summary (Phase 8.9)", "", "Hunt: %s (%s)" % (md(hunt.get("name")), md(hunt.get("hunt_id"))),
         "Description: %s" % (md(hunt.get("description")) or "-"), "Query: %s" % md(hunt.get("query"), thql.MAX_QUERY_CHARS),
         "Schedule: %s \u00b7 %s" % (FREQUENCIES.get(hunt.get("frequency"), ("?",))[0], "enabled" if hunt.get("enabled") else "disabled"), ""]
    if not run:
        return "\n".join(L + ["No execution recorded."]) + "\n"
    L += ["Execution: %s \u00b7 %s \u00b7 started %s \u00b7 completed %s" % (md(run.get("run_id")), md(run.get("status")), md(run.get("started_at")), md(run.get("completed_at"))),
          "Dataset: %s \u00b7 examined %s \u00b7 matched %s \u00b7 new %s \u00b7 changed %s \u00b7 gone %s \u00b7 unconfirmed %s" % (
              md(run.get("dataset")), run.get("examined"), run.get("matched"), run.get("new_count"), run.get("changed_count"), run.get("gone_count"), run.get("uncertain_count"))]
    if run.get("is_baseline"):
        L.append("This run established the baseline; its matches are not reported as new.")
    if run.get("timed_out") or run.get("incomplete"):
        L.append("INCOMPLETE: part of the data was not searched; absence is not implied.")
    if run.get("status") in ("abandoned", "skipped", "failed"):
        L.append("No findings were produced by this run (%s)." % md(run.get("status")))
    if run.get("error"):
        L.append("Note: %s" % md(run["error"], MAX_ERROR_CHARS))
    L += ["", "_Matching evidence only. A finding is not proof of malicious intent, common ownership or attribution. "
              "'unverified' means the record no longer matched but disappearance could not be confirmed._", ""]
    for f in findings:
        L.append("- [%s] **%s** (%s)" % (md(f.get("status")), md(f.get("label")), md(f.get("record_id"))))
        for e in f.get("evidence") or []:
            L.append("  - %s %s \u2192 %s _(source: %s%s)_" % (md(e.get("field")), md(e.get("condition")), md(e.get("matched_value"), 80), md(e.get("source")),
                                                             "; last seen" if f.get("status") in ("gone", "unverified") else ""))
    return "\n".join(L) + "\n"
