"""operator_detection_store.py -- Phase 7: private, bounded, per-user SQLite storage for behavioural profiles.

Always opens tracker.get_connection(shared=False): in multi-user mode that is the visitor's OWN session database (or a
throw-away :memory: database when no session is identifiable), so profiles, the HMAC key, analyst reviews and the
shared-intel consent flag can never be read by another visitor. Nothing here touches the shared/public-feed database,
Supabase or the network. Every function fails soft (False / None / [] / "unavailable"), never raises.

Hardening (Phase 7 final):
  * Ephemeral storage (multi-user mode with no identifiable session -> throw-away :memory: database) is detected; every write then
    returns False and nothing is reported as persisted.
  * The per-user HMAC key is NEVER silently regenerated while stored profiles depend on it. A missing/corrupt key with dependent
    profiles is reported by get_key_status() ("missing_with_profiles" / "corrupt") and historical continuity is unavailable until the
    user explicitly calls reset_identity_history().
  * observed_at is stored once per scan id: re-saving a scan keeps the first timestamp in BOTH the SQL column and the JSON profile,
    and reads always use the SQL column, so ordering/retention and profile content can never disagree.
  * Multi-user deployments MUST set SIH26106_MULTIUSER=1 (tracker.py); without it every visitor shares one database file.

Bounds: MAX_PROFILES rows (oldest pruned in the same transaction as the save), RETENTION_DAYS, MAX_HISTORY rows per
read, MAX_REVIEWS review rows, notes <= MAX_NOTE chars, profile JSON <= MAX_PROFILE_BYTES.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import secrets

import operator_profiles as P
import tracker

MAX_PROFILES, MAX_HISTORY, MAX_REVIEWS, MAX_NOTE, MAX_PROFILE_BYTES = 2000, 200, 2000, 200, 16384
RETENTION_DAYS = 365
REVIEW_STATUSES = ("unreviewed", "needs_info", "related", "unrelated")
CONSENT_VERSION = 1
_SCAN_RE = re.compile(r"^SC-[0-9a-f]{32}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
KEY_STATES = ("ok", "ephemeral", "missing_with_profiles", "corrupt", "unavailable")


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _ensure(conn):
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS operator_profiles (
        scan_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL, profile_json TEXT NOT NULL,
        observed_at TEXT NOT NULL, created_at TEXT NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_operator_profiles_observed ON operator_profiles(observed_at)")
    c.execute("""CREATE TABLE IF NOT EXISTS operator_reviews (
        scan_id TEXT NOT NULL, other_scan_id TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL, PRIMARY KEY (scan_id, other_scan_id))""")
    c.execute("CREATE TABLE IF NOT EXISTS operator_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    conn.commit()


def _open():
    conn = tracker.get_connection(shared=False)          # never shared=True: private to this visitor
    try:
        _ensure(conn)
    except Exception:
        try:
            conn.close()
        finally:
            raise
    return conn


def _close(conn):
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def is_ephemeral():
    """True when nothing can persist (no identifiable visitor in multi-user mode): history will always be empty."""
    try:
        return tracker._db_path(False) == ":memory:"
    except Exception:
        return True


def isolation_mode():
    """'per_session' (SIH26106_MULTIUSER=1: each visitor has a private database) or 'single_user' (one shared local database)."""
    return "per_session" if getattr(tracker, "MULTIUSER", False) else "single_user"


def get_key_status():
    """-> (key_bytes, state). The key is created only when no stored profile depends on one; otherwise it is never replaced.
    state: ok | ephemeral | missing_with_profiles | corrupt | unavailable (key is b'' for every state but ok)."""
    conn = None
    try:
        if is_ephemeral():
            return b"", "ephemeral"
        conn = _open()
        row = conn.execute("SELECT v FROM operator_meta WHERE k='hmac_key'").fetchone()
        if row:
            if re.fullmatch(r"[0-9a-f]{64}", row[0] or ""):
                return bytes.fromhex(row[0]), "ok"
            return b"", "corrupt"
        dependent = conn.execute("""SELECT 1 FROM operator_profiles WHERE profile_json LIKE '%"tokens":{"%' LIMIT 1""").fetchone()
        if dependent:
            return b"", "missing_with_profiles"
        k = secrets.token_bytes(32)
        conn.execute("INSERT INTO operator_meta (k, v) VALUES ('hmac_key', ?)", (k.hex(),))
        conn.commit()
        return k, "ok"
    except Exception:
        return b"", "unavailable"
    finally:
        _close(conn)


def get_key():
    """Back-compat wrapper: the key bytes, or b'' whenever get_key_status() is not 'ok'."""
    return get_key_status()[0]


def reset_identity_history():
    """EXPLICIT user-requested reset after key loss/corruption: deletes this visitor's operator profiles, reviews and key, then
    a fresh key is created on next use. Consent and a pending-withdrawal marker are kept. False when ephemeral or on error."""
    if is_ephemeral():
        return False
    conn = None
    try:
        conn = _open()
        conn.execute("DELETE FROM operator_profiles")
        conn.execute("DELETE FROM operator_reviews")
        conn.execute("DELETE FROM operator_meta WHERE k='hmac_key'")
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)


def save_profile(profile):
    """Upsert keyed by scan_id (identical bytes -> one row) and prune in ONE transaction. True only if the data really persisted;
    False when ephemeral/invalid/oversized/failed. The first observed_at of a scan id is kept in SQL AND JSON. Never raises."""
    clean = P.validate_profile(profile)
    if clean is None or is_ephemeral():
        return False
    conn = None
    try:
        conn = _open()
        row = conn.execute("SELECT observed_at FROM operator_profiles WHERE scan_id=?", (clean["scan_id"],)).fetchone()
        if row and isinstance(row[0], str) and _TS_RE.match(row[0]):
            clean = dict(clean, observed_at=row[0])               # duplicate scan id: never a second, conflicting timestamp
        blob = json.dumps(clean, sort_keys=True, separators=(",", ":"))
        if len(blob.encode("utf-8")) > MAX_PROFILE_BYTES:
            return False
        now = _utc_now()
        conn.execute("""INSERT INTO operator_profiles (scan_id, schema_version, profile_json, observed_at, created_at)
                        VALUES (?,?,?,?,?) ON CONFLICT(scan_id) DO UPDATE SET schema_version=excluded.schema_version,
                        profile_json=excluded.profile_json, observed_at=excluded.observed_at""",
                     (clean["scan_id"], P.SCHEMA_VERSION, blob, clean["observed_at"], now))
        cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("DELETE FROM operator_profiles WHERE observed_at < ?", (cutoff,))
        total = conn.execute("SELECT COUNT(*) FROM operator_profiles").fetchone()[0]
        if total > MAX_PROFILES:
            conn.execute("""DELETE FROM operator_profiles WHERE scan_id IN (SELECT scan_id FROM operator_profiles
                            ORDER BY observed_at ASC, scan_id ASC LIMIT ?)""", (total - MAX_PROFILES,))
        conn.commit()
        return True
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return False
    finally:
        _close(conn)


def _row_profile(blob, observed_at):
    """Validated profile whose observed_at is the SQL column (the ordering/retention source of truth)."""
    try:
        p = P.validate_profile(json.loads(blob))
    except Exception:
        return None
    if p is None:
        return None
    if isinstance(observed_at, str) and _TS_RE.match(observed_at):
        p["observed_at"] = observed_at
    return p


def load_history(exclude_scan_id="", limit=MAX_HISTORY):
    """Bounded read of this visitor's validated profiles, newest first. None = the read itself failed; [] = empty history."""
    try:
        limit = max(1, min(int(limit), MAX_HISTORY))
    except (TypeError, ValueError):
        limit = MAX_HISTORY
    conn = None
    try:
        conn = _open()
        rows = conn.execute("""SELECT profile_json, observed_at FROM operator_profiles WHERE scan_id != ?
                               ORDER BY observed_at DESC, scan_id ASC LIMIT ?""", (exclude_scan_id or "", limit)).fetchall()
    except Exception:
        return None
    finally:
        _close(conn)
    out = []
    for blob, obs in rows:
        p = _row_profile(blob, obs)
        if p is not None:                      # malformed / wrong-version rows are skipped, never compared, never repaired
            out.append(p)
    return out


def load_profile(scan_id):
    """This visitor's own stored profile for one scan id (validated), or None."""
    if not (isinstance(scan_id, str) and _SCAN_RE.match(scan_id)):
        return None
    conn = None
    try:
        conn = _open()
        row = conn.execute("SELECT profile_json, observed_at FROM operator_profiles WHERE scan_id=?", (scan_id,)).fetchone()
        return _row_profile(row[0], row[1]) if row else None
    except Exception:
        return None
    finally:
        _close(conn)


def count_profiles():
    conn = None
    try:
        conn = _open()
        return conn.execute("SELECT COUNT(*) FROM operator_profiles").fetchone()[0]
    except Exception:
        return None
    finally:
        _close(conn)


# --- analyst review status (local, advisory; never changes a classification or score) ---------------------------------
def set_review(scan_id, other_scan_id, status, note=""):
    if not (isinstance(scan_id, str) and _SCAN_RE.match(scan_id) and isinstance(other_scan_id, str)
            and _SCAN_RE.match(other_scan_id) and status in REVIEW_STATUSES):
        return False
    note = re.sub(r"[\x00-\x1f\x7f]", " ", str(note or ""))[:MAX_NOTE]
    if is_ephemeral():
        return False
    conn = None
    try:
        conn = _open()
        if status == "unreviewed":
            conn.execute("DELETE FROM operator_reviews WHERE scan_id=? AND other_scan_id=?", (scan_id, other_scan_id))
        else:
            conn.execute("""INSERT INTO operator_reviews (scan_id, other_scan_id, status, note, updated_at) VALUES (?,?,?,?,?)
                            ON CONFLICT(scan_id, other_scan_id) DO UPDATE SET status=excluded.status, note=excluded.note,
                            updated_at=excluded.updated_at""", (scan_id, other_scan_id, status, note, _utc_now()))
            n = conn.execute("SELECT COUNT(*) FROM operator_reviews").fetchone()[0]
            if n > MAX_REVIEWS:
                conn.execute("""DELETE FROM operator_reviews WHERE rowid IN (SELECT rowid FROM operator_reviews
                                ORDER BY updated_at ASC LIMIT ?)""", (n - MAX_REVIEWS,))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)


def get_reviews(scan_id):
    """{other_scan_id: {"status", "note", "updated_at"}} for one scan; {} when none or unavailable."""
    if not (isinstance(scan_id, str) and _SCAN_RE.match(scan_id)):
        return {}
    conn = None
    try:
        conn = _open()
        rows = conn.execute("SELECT other_scan_id, status, note, updated_at FROM operator_reviews WHERE scan_id=? LIMIT 50",
                            (scan_id,)).fetchall()
        return {o: {"status": s, "note": n, "updated_at": u} for o, s, n, u in rows if s in REVIEW_STATUSES}
    except Exception:
        return {}
    finally:
        _close(conn)


# --- shared-intelligence consent (local record; the server enforces its own checks) -----------------------------------
def get_consent():
    """{"granted": bool, "granted_at": str|None, "version": int, "generation": int}. generation is the SERVER-issued consent period
    this local consent belongs to (0 = unknown). Withdrawn / absent / unreadable all mean granted=False."""
    conn = None
    try:
        conn = _open()
        rows = dict(conn.execute("SELECT k, v FROM operator_meta WHERE k IN ('consent_at','consent_version','consent_generation')").fetchall())
        ok = bool(rows.get("consent_at")) and rows.get("consent_version") == str(CONSENT_VERSION)
        gen = _to_gen(rows.get("consent_generation")) if ok else 0
        return {"granted": ok, "granted_at": rows.get("consent_at") if ok else None, "version": CONSENT_VERSION, "generation": gen}
    except Exception:
        return {"granted": False, "granted_at": None, "version": CONSENT_VERSION, "generation": 0}
    finally:
        _close(conn)


def _to_gen(v):
    """Non-negative int from a plain digit string (consent generation), else 0."""
    t = str(v if v is not None else "")
    if not re.fullmatch(r"\d{1,10}", t):
        return 0
    n = int(t)
    return n if n <= 2 ** 31 - 1 else 0


def set_consent(granted, generation=None):
    """Record/clear local consent. `generation` (server-issued consent period) is stored with a grant when known. A grant whose
    generation is given but invalid (not a positive non-bool int <= 2**31 - 1) is REJECTED before anything is written."""
    if is_ephemeral():
        return False                                      # a consent that would vanish is never reported as recorded
    if granted is True and generation is not None and not valid_generation(generation):
        return False
    conn = None
    try:
        conn = _open()
        if granted is True:
            conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('consent_at', ?)", (_utc_now(),))
            conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('consent_version', ?)", (str(CONSENT_VERSION),))
            if valid_generation(generation):
                conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('consent_generation', ?)", (str(generation),))
            else:
                conn.execute("DELETE FROM operator_meta WHERE k='consent_generation'")
        else:
            conn.execute("DELETE FROM operator_meta WHERE k IN ('consent_at','consent_version','consent_generation')")
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)


def set_consent_generation(generation):
    """Refresh the stored server generation of an EXISTING local consent (no-op without consent)."""
    if is_ephemeral() or not valid_generation(generation):
        return False
    conn = None
    try:
        conn = _open()
        if not conn.execute("SELECT 1 FROM operator_meta WHERE k='consent_at'").fetchone():
            return False
        conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('consent_generation', ?)", (str(generation),))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)


# --- Pending-withdrawal marker ---------------------------------------------------------------------------------------
# One row: k='withdrawal_pending', v='gen:<G>|unk:<U>|<ts>' with EXACTLY this grammar (same rules in Python and in SQLite):
#   G  = 1..10 ASCII digits, value <= 2147483647          U = '0' or '1'          ts = 'YYYY-MM-DD HH:MM:SS' that is a real date/time
# Anything else (legacy timestamp-only values, 'gen:3junk|unk:0|x', empty/non-numeric generation, bad flag, malformed or impossible
# timestamp, trailing text, non-ASCII digits) is INVALID and reads as G=0, unk=1 (an unknown-generation withdrawal), never as a
# known generation. Meaning: G = highest known unconfirmed generation (0 = none known); unk = an unknown-generation withdrawal is queued.
# Every change is ONE SQL statement evaluated under SQLite's write lock: raising merges (max G, OR unk) inside the UPSERT, clearing is
# a conditional DELETE. There is no read-then-write window.
_MAX_GEN = 2 ** 31 - 1


def valid_generation(g):
    """THE generation rule used everywhere (store, SQL marker, shared-intel client): a positive, non-bool int <= 2**31 - 1 (the SQL
    `int` / local-store upper bound). Floats, numeric strings, bools, zero, negatives and larger ints are all invalid."""
    return isinstance(g, int) and not isinstance(g, bool) and 0 < g <= _MAX_GEN


class _Unreadable:
    """Tri-state marker for getters: a record that could NOT be read (SQLite open/read error). It is neither None (= nothing pending) nor
    a value: callers must fail closed (report unresolved, change/clear nothing)."""
    __slots__ = ()

    def __repr__(self):
        return "UNREADABLE"

    def __bool__(self):
        return True


UNREADABLE = _Unreadable()


def is_unreadable(x):
    return x is UNREADABLE


_TS_GLOB = "'[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]'"
_MARKER_RE = re.compile(r"gen:([0-9]{1,10})\|unk:([01])\|([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})")


def _gsql(c):
    """SQL expression: the generation text of marker column/expr c (valid only when the whole marker is valid)."""
    return "substr(%s, 5, instr(%s, '|') - 5)" % (c, c)


def _valid_sql(c):
    g = _gsql(c)
    return ("(%(c)s GLOB 'gen:*|unk:[01]|*' AND length(%(g)s) BETWEEN 1 AND 10 AND %(g)s NOT GLOB '*[^0-9]*'"
            " AND CAST(%(g)s AS INTEGER) <= %(m)d"
            " AND substr(%(c)s, 5 + length(%(g)s)) GLOB ('|unk:[01]|' || %(t)s)"
            " AND datetime(substr(%(c)s, -19)) = substr(%(c)s, -19))" % {"c": c, "g": g, "m": _MAX_GEN, "t": _TS_GLOB})


def _g(c):
    return "(CASE WHEN %s THEN CAST(%s AS INTEGER) ELSE 0 END)" % (_valid_sql(c), _gsql(c))


def _u(c):
    return "(CASE WHEN %s THEN (instr(%s, '|unk:1|') > 0) ELSE 1 END)" % (_valid_sql(c), c)


def parse_marker(v):
    """Strict Python parse of a stored marker value -> (generation, unknown). Mirrors _valid_sql exactly."""
    t = str(v if v is not None else "")
    m = _MARKER_RE.fullmatch(t)
    if m and int(m.group(1)) <= _MAX_GEN:
        try:
            datetime.datetime.strptime(m.group(3), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return 0, True
        return int(m.group(1)), m.group(2) == "1"
    return 0, True


def _marker_value(generation, unknown):
    return "gen:%d|unk:%d|%s" % (generation, 1 if unknown else 0, _utc_now())


def get_withdrawal_marker():
    """Tri-state. None = no pending record; (generation, unknown) = a record exists (the highest known unconfirmed generation, 0 if none,
    and whether an unknown-generation withdrawal is also queued); UNREADABLE = the record could not be read (SQLite open/read error).
    An unreadable store is NEVER the same as 'nothing pending'."""
    conn = None
    try:
        conn = _open()
        row = conn.execute("SELECT v FROM operator_meta WHERE k='withdrawal_pending'").fetchone()
    except Exception:
        return UNREADABLE
    finally:
        _close(conn)
    return None if row is None else parse_marker(row[0])


def get_withdrawal_pending():
    """Back-compat view of the marker: None when nothing is pending, else its generation (0 = only an unknown generation); UNREADABLE when
    the record could not be read."""
    m = get_withdrawal_marker()
    return m if (m is None or m is UNREADABLE) else m[0]


def withdrawal_pending():
    """True when a withdrawal is pending OR the marker cannot be read (fail closed: unreadable is never reported as 'nothing pending')."""
    return get_withdrawal_marker() is not None


def _marker_upsert():
    return ("INSERT INTO operator_meta (k, v) VALUES ('withdrawal_pending', ?) ON CONFLICT(k) DO UPDATE SET v = "
            "'gen:' || max(%s, %s) || '|unk:' || (%s OR %s) || '|' || ? "
            % (_g("excluded.v"), _g("operator_meta.v"), _u("excluded.v"), _u("operator_meta.v")))


def _clean_gen(generation):
    return generation if valid_generation(generation) else 0


def set_withdrawal_pending(pending, generation=0):
    """pending=True: queue a withdrawal of consent generation(s) <= `generation` (0/invalid = UNKNOWN generation). Atomic merge with
    any existing marker: the higher generation wins and an unknown flag, once set, stays until cleared. pending=False clears
    unconditionally (internal/administrative; flows use clear_withdrawal_pending). False if not persisted."""
    if is_ephemeral():
        return False
    gen = _clean_gen(generation)
    conn = None
    try:
        conn = _open()
        if pending:
            conn.execute(_marker_upsert(), (_marker_value(gen, gen == 0), _utc_now()))
        else:
            conn.execute("DELETE FROM operator_meta WHERE k='withdrawal_pending'")
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)


# --- Local-consent cleanup record -----------------------------------------------------------------------------------------
# row k='local_cleanup_pending', v='<G>' (digits): "local consent of generation <= G (0 = unknown generation) must still be removed from
# this device". Written in the SAME transaction as the withdrawal marker (queue_withdrawal) so a withdrawal is either fully queued
# (server part + local part) or not queued at all. Removal is conditional: a local consent of a HIGHER generation (a renewal) is never
# touched by an older cleanup record. A garbage value reads as 0 (still pending, never silently dropped).
def queue_withdrawal(generation):
    """Atomically queue BOTH halves of a withdrawal: the server marker (generation, or unknown when 0) and the local-cleanup record.
    True only if both are durably stored (one transaction); False otherwise, in which case nothing at all was queued."""
    if is_ephemeral():
        return False
    gen = _clean_gen(generation)
    conn = None
    try:
        conn = _open()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(_marker_upsert(), (_marker_value(gen, gen == 0), _utc_now()))
        conn.execute("INSERT INTO operator_meta (k, v) VALUES ('local_cleanup_pending', ?) ON CONFLICT(k) DO UPDATE SET "
                     "v = CAST(max(CAST(operator_meta.v AS INTEGER), CAST(excluded.v AS INTEGER)) AS TEXT)", (str(gen),))
        conn.commit()
        return True
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return False
    finally:
        _close(conn)


def get_local_cleanup_pending():
    """Tri-state. None = no local cleanup queued; int = the highest generation (0 = unknown) of local consent still to be removed;
    UNREADABLE = the record could not be read (never interpreted as 'nothing queued')."""
    conn = None
    try:
        conn = _open()
        row = conn.execute("SELECT v FROM operator_meta WHERE k='local_cleanup_pending'").fetchone()
    except Exception:
        return UNREADABLE
    finally:
        _close(conn)
    return None if row is None else _to_gen(row[0])


def clear_local_cleanup_pending(upto):
    """Conditional single-statement clear: only a record that covers no more than `upto` is removed (a higher one queued meanwhile stays)."""
    conn = None
    try:
        conn = _open()
        conn.execute("DELETE FROM operator_meta WHERE k='local_cleanup_pending' AND CAST(v AS INTEGER) <= ?", (_clean_gen(upto),))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)


def remove_local_consent_upto(generation):
    """Remove THIS device's local consent only if its generation is <= `generation` (a local consent with unknown generation counts as 0).
    One write transaction (no read-then-write window). -> (status, local_generation) with status:
      'removed'          consent existed and was removed
      'none'             there was no local consent (nothing to do; also the ephemeral case: nothing can persist)
      'preserved_newer'  a NEWER local consent period exists and was deliberately left untouched (local_generation = that period)
      'failed'           the database operation failed (consent state unchanged)"""
    if is_ephemeral():
        return "none", 0
    gen = _clean_gen(generation)                          # invalid/out-of-range -> 0: only an unknown-generation local consent is removed
    conn = None
    try:
        conn = _open()
        conn.execute("BEGIN IMMEDIATE")
        rows = dict(conn.execute("SELECT k, v FROM operator_meta WHERE k IN ('consent_at','consent_version','consent_generation')").fetchall())
        if "consent_at" not in rows:
            conn.commit()
            return "none", 0
        local_gen = _to_gen(rows.get("consent_generation"))
        if local_gen > gen:
            conn.commit()
            return "preserved_newer", local_gen
        conn.execute("DELETE FROM operator_meta WHERE k IN ('consent_at','consent_version','consent_generation')")
        conn.commit()
        return "removed", local_gen
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return "failed", 0
    finally:
        _close(conn)


def clear_withdrawal_pending(sent_generation, sent_unknown=False):
    """Clear the marker ONLY if it covers no more than what the server just confirmed: stored generation <= sent_generation and
    (no unknown flag, or the confirmed request also covered the unknown part). One conditional DELETE: a newer/higher marker queued
    at any moment, including between the server call and this call, is never removed. True if cleared or nothing was pending;
    False if a marker that was not covered remains (or the database failed)."""
    sent = _clean_gen(sent_generation)
    conn = None
    try:
        conn = _open()
        cur = conn.execute("DELETE FROM operator_meta WHERE k='withdrawal_pending' AND %s <= ? AND (%s = 0 OR ? = 1)" % (_g("v"), _u("v")),
                           (sent, 1 if sent_unknown else 0))
        conn.commit()
        if cur.rowcount > 0:
            return True
        return conn.execute("SELECT 1 FROM operator_meta WHERE k='withdrawal_pending'").fetchone() is None
    except Exception:
        return False
    finally:
        _close(conn)


def delete_all():
    """Erase this visitor's profiles, reviews, consent and key. A pending-withdrawal marker is KEPT so the server-side deletion
    can still be retried."""
    if is_ephemeral():
        return False
    conn = None
    try:
        conn = _open()
        conn.execute("DELETE FROM operator_profiles")
        conn.execute("DELETE FROM operator_reviews")
        conn.execute("DELETE FROM operator_meta WHERE k NOT IN ('withdrawal_pending', 'local_cleanup_pending')")
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        _close(conn)
