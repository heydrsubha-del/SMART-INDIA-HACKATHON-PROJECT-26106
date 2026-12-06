"""Focused Phase 8.8 Threat Hunting Query Language regression tests.

These tests exercise THQL's public parser/executor and its SQLite/UI boundaries.
They require the repository's existing pytest setup; no live network or Supabase access.
"""
from __future__ import annotations

import contextlib
import copy
import sqlite3
import time

import pytest

import thql


@pytest.fixture
def email_case():
    return {
        "name": "invoice.eml",
        "scan_id": "SC-THQL-001",
        "score": 82,
        "level": "suspicious",
        "parsed": {
            "subject": "Invoice payment overdue",
            "from_addr": "Finance Team <billing@example.test>",
            "to": "Alice <alice@example.test>, Bob <bob@example.net>",
            "date": "Mon, 01 Dec 2026 10:00:00 +0000",
            "attachments": [{"filename": "invoice.html", "risky": True}],
        },
        "iocs": {"domains": [], "urls": [], "ips": []},
        "geo": {},
    }


def _add_field(monkeypatch, name, extractor, typ="str", dataset="emails"):
    monkeypatch.setitem(thql.FIELDS, name, (typ, dataset, extractor, "synthetic test field"))


def _memory_db(rows=()):
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE threat_intel (id INTEGER PRIMARY KEY, indicator TEXT, indicator_type TEXT, "
        "reputation REAL, category TEXT, first_seen TEXT, last_seen TEXT, observations INTEGER, source TEXT)"
    )
    conn.executemany(
        "INSERT INTO threat_intel VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        list(rows),
    )
    conn.commit()
    return conn


def test_parse_normalizes_keywords_and_selects_email_dataset():
    ast, dataset, normalized = thql.parse('SUBJECT contains "invoice" and threat.score >= 70')
    assert ast[0] == "and"
    assert dataset == "emails"
    assert "CONTAINS" in normalized
    assert "AND" in normalized


def test_parse_accepts_parenthesized_and_or():
    _ast, dataset, _normal = thql.parse('(subject = "invoice" OR subject = "payment") AND attachment.present = true')
    assert dataset == "emails"


def test_parse_rejects_ambiguous_and_or_at_same_level():
    with pytest.raises(thql.THQLError, match="Ambiguous"):
        thql.parse('subject = "invoice" AND subject = "payment" OR subject = "notice"')


@pytest.mark.parametrize(
    "query",
    [
        "subject =",
        "subject LIKE \"invoice\"",
        "unknown.field EXISTS",
        "subject = \"invoice\" AND intel.indicator = \"bad.test\"",
        'subject CONTAINS ""',
        'subject = "   "',
        'attachment.present > true',
        'threat.score = "high"',
        'subject NOT = "invoice"',
        'subject = "unterminated',
        'subject = "line\nbreak"',
        "subject = NaN",
    ],
)
def test_parse_rejects_invalid_or_unsafe_queries(query):
    with pytest.raises(thql.THQLError):
        thql.parse(query)


def test_parser_enforces_query_length_limit():
    with pytest.raises(thql.THQLError, match="too long"):
        thql.tokenize(" " * (thql.MAX_QUERY_CHARS + 1))


def test_parser_enforces_token_limit():
    query = 'subject = "x" ' * 67
    assert len(query) <= thql.MAX_QUERY_CHARS
    with pytest.raises(thql.THQLError, match="too complex"):
        thql.tokenize(query)


def test_parser_enforces_nesting_limit():
    query = "(" * (thql.MAX_DEPTH + 1) + 'subject EXISTS' + ")" * (thql.MAX_DEPTH + 1)
    with pytest.raises(thql.THQLError, match="nested too deeply"):
        thql.parse(query)


def test_parser_enforces_condition_limit():
    query = " AND ".join(['subject = "x"'] * (thql.MAX_CONDITIONS + 1))
    with pytest.raises(thql.THQLError, match="Too many conditions"):
        thql.parse(query)


def test_parser_enforces_in_list_limit():
    values = ",".join('"x%d"' % i for i in range(thql.MAX_IN_ITEMS + 1))
    with pytest.raises(thql.THQLError, match="IN list is too long"):
        thql.parse("subject IN (" + values + ")")


def test_run_matches_subject_and_preserves_evidence(email_case):
    res = thql.run('subject CONTAINS "INVOICE"', cases=[email_case])
    assert res["ok"] is True
    assert res["dataset"] == "emails"
    assert res["examined"] == res["matched"] == 1
    assert res["results"][0]["record_id"] == "SC-THQL-001"
    assert res["results"][0]["evidence"][0]["field"] == "subject"
    assert res["results"][0]["evidence"][0]["source"] == "parsed.subject"


def test_run_uses_and_or_not_and_parentheses(email_case):
    yes = thql.run('(subject CONTAINS "invoice" OR subject CONTAINS "receipt") AND NOT attachment.present = false', cases=[email_case])
    no = thql.run('subject CONTAINS "invoice" AND attachment.present = false', cases=[email_case])
    assert yes["matched"] == 1
    assert no["matched"] == 0


def test_missing_values_require_not_exists_for_field_absence():
    case = {"name": "empty.eml", "scan_id": "SC-EMPTY", "parsed": {"subject": ""}}
    assert thql.run('subject != "invoice"', cases=[case])["matched"] == 0
    assert thql.run("subject NOT EXISTS", cases=[case])["matched"] == 1
    # Whole-expression NOT intentionally negates a false missing-field condition.
    assert thql.run('NOT (subject = "invoice")', cases=[case])["matched"] == 1


def test_multi_valued_recipient_any_match_and_negative_semantics(email_case):
    assert thql.run('recipient.address = "alice@example.test"', cases=[email_case])["matched"] == 1
    assert thql.run('recipient.address NOT IN ("alice@example.test")', cases=[email_case])["matched"] == 0
    assert thql.run('recipient.address NOT IN ("nobody@example.test")', cases=[email_case])["matched"] == 1


def test_numeric_and_boolean_comparisons(email_case):
    assert thql.run("threat.score >= 80", cases=[email_case])["matched"] == 1
    assert thql.run("attachment.risky = true", cases=[email_case])["matched"] == 1
    assert thql.run("attachment.count < 1", cases=[email_case])["matched"] == 0


def test_email_input_records_are_not_mutated(email_case, monkeypatch):
    original = copy.deepcopy(email_case)
    # Force a domain field read, which normally caches artifacts on a working copy.
    import retro_hunt
    monkeypatch.setattr(retro_hunt, "_case_artifacts", lambda _case: ([('example.test', 'From')], []))
    res = thql.run('sender.domain = "example.test"', cases=[email_case], campaign_map={"SC-THQL-001": "campaign-1"})
    assert res["matched"] == 1
    assert email_case == original
    assert "_thql_art" not in email_case
    assert "_thql_campaign" not in email_case
    assert res["results"][0]["campaign_id"] == "campaign-1"


def test_extractor_failure_is_unknown_not_absence(email_case, monkeypatch):
    import retro_hunt
    def fail(_case):
        raise RuntimeError("test-only extractor failure")
    monkeypatch.setattr(retro_hunt, "_case_artifacts", fail)
    res = thql.run("sender.domain NOT EXISTS", cases=[email_case])
    assert res["ok"] is True
    assert res["matched"] == 0
    assert res["records_undecided"] == 1
    assert res["records_with_extraction_errors"] == 1


def test_capped_field_is_unknown_under_not_but_known_match_still_matches(monkeypatch, email_case):
    _add_field(monkeypatch, "probe.values", lambda _r: (("v%d" % i, "probe") for i in range(thql.MAX_VALUES_PER_FIELD + 1)))
    uncertain = thql.run('NOT (probe.values = "not-present")', cases=[email_case])
    known = thql.run('probe.values = "v0"', cases=[email_case])
    assert uncertain["matched"] == 0
    assert uncertain["records_undecided"] == 1
    assert uncertain["records_with_capped_values"] == 1
    assert known["matched"] == 1
    assert known["records_with_capped_values"] == 1


def test_truncated_field_is_unknown_under_negative_condition(monkeypatch, email_case):
    long_value = "a" * (thql.MAX_STRING_VALUE + 20) + "needle"
    _add_field(monkeypatch, "probe.long", lambda _r: [(long_value, "probe.long")])
    res = thql.run('NOT (probe.long CONTAINS "needle")', cases=[email_case])
    assert res["matched"] == 0
    assert res["records_undecided"] == 1
    assert res["records_with_truncated_values"] == 1


def test_three_valued_or_can_be_decided_by_true_branch(monkeypatch, email_case):
    _add_field(monkeypatch, "probe.failed", lambda _r: (_ for _ in ()).throw(RuntimeError("failed")))
    res = thql.run('probe.failed EXISTS OR subject CONTAINS "invoice"', cases=[email_case])
    assert res["matched"] == 1
    assert res["records_undecided"] == 0
    assert res["records_with_extraction_errors"] == 1


def test_three_valued_and_false_branch_decides_false(monkeypatch, email_case):
    _add_field(monkeypatch, "probe.failed", lambda _r: (_ for _ in ()).throw(RuntimeError("failed")))
    res = thql.run('probe.failed EXISTS AND subject CONTAINS "not-present"', cases=[email_case])
    assert res["matched"] == 0
    assert res["records_undecided"] == 0
    assert res["records_with_extraction_errors"] == 1


def test_result_cap_is_reported(email_case):
    cases = [dict(email_case, scan_id="SC-%04d" % i) for i in range(thql.MAX_RESULTS + 5)]
    res = thql.run('subject CONTAINS "invoice"', cases=cases)
    assert res["matched"] == thql.MAX_RESULTS + 5
    assert len(res["results"]) == thql.MAX_RESULTS
    assert res["truncated"] is True


def test_memory_dataset_is_read_only_and_uses_fixed_query():
    conn = _memory_db([
        (1, "bad.example", "domain", 80.0, "phishing", "2026-12-01", "2026-12-06", 4, "test"),
    ])
    try:
        res = thql.run('intel.indicator = "bad.example"', conns=[conn])
        assert res["ok"] is True
        assert res["dataset"] == "memory"
        assert res["matched"] == 1
        assert res["memory_rows_loaded"] == 1
        with pytest.raises(sqlite3.OperationalError, match="readonly|query only"):
            conn.execute("INSERT INTO threat_intel (indicator, indicator_type) VALUES ('evil.test', 'domain')")
    finally:
        conn.close()


def test_memory_sql_payload_is_treated_as_query_value_not_sql():
    conn = _memory_db([(1, "safe.example", "domain", 10.0, "test", None, None, 1, "test")])
    try:
        payload = "x'; DROP TABLE threat_intel; --"
        res = thql.run('intel.indicator = "' + payload + '"', conns=[conn])
        assert res["ok"] is True
        assert res["matched"] == 0
        assert conn.execute("SELECT COUNT(*) FROM threat_intel").fetchone()[0] == 1
    finally:
        conn.close()


def test_evaluation_timeout_is_reported_and_counts_only_evaluated_records(monkeypatch, email_case):
    import time as _time
    _add_field(monkeypatch, "probe.slow", lambda _r: (_time.sleep(0.07) or [("done", "slow")]))
    cases = [dict(email_case, scan_id="SC-SLOW-%d" % i) for i in range(2)]
    res = thql.run('probe.slow = "done"', cases=cases, max_seconds=0.05)
    assert res["ok"] is True
    assert res["evaluation_timed_out"] is True
    assert res["timed_out"] is True
    assert res["examined"] == 1
    assert res["matched"] == 1


class _SlowCursor:
    def __init__(self, rows, delay):
        self.rows = list(rows)
        self.delay = delay
        self.closed = False

    def execute(self, sql, params):
        assert "FROM threat_intel ORDER BY id DESC LIMIT ?" in sql
        assert params == (thql.MAX_MEMORY_ROWS,)
        return self

    def fetchmany(self, size):
        time.sleep(self.delay)
        batch, self.rows = self.rows[:size], self.rows[size:]
        return batch

    def close(self):
        self.closed = True


class _SlowConnection:
    def __init__(self, rows, delay):
        self.cursor_obj = _SlowCursor(rows, delay)
        self.handler = None
        self.query_only = False

    def execute(self, sql):
        if sql == "PRAGMA query_only = ON":
            self.query_only = True
            return self
        raise AssertionError("unexpected SQL: %s" % sql)

    def set_progress_handler(self, callback, _steps):
        self.handler = callback

    def cursor(self):
        return self.cursor_obj


def test_run_reports_memory_load_timeout_separately_from_evaluation_timeout(monkeypatch):
    monkeypatch.setattr(thql, "MAX_MEMORY_ROWS", 2)
    monkeypatch.setattr(thql, "MEMORY_FETCH_BATCH", 2)
    rows = [
        (1, "one.example", "domain", 1.0, "test", None, None, 1, "test"),
        (2, "two.example", "domain", 2.0, "test", None, None, 1, "test"),
    ]
    conn = _SlowConnection(rows, delay=0.07)
    res = thql.run('intel.indicator EXISTS', conns=[conn], max_seconds=0.05)
    assert res["ok"] is True
    assert res["memory_load_timed_out"] is True
    assert res["evaluation_timed_out"] is True
    assert res["timed_out"] is True
    assert res["memory_rows_loaded"] == 2
    assert res["examined"] == 0
    assert res["matched"] == 0
    assert res["memory_sources"]["timed_out"] is True
    assert conn.cursor_obj.closed is True
    assert conn.handler is None


def test_email_record_scan_cap_is_reported(email_case):
    cases = [dict(email_case, scan_id="SC-CAP-%04d" % i) for i in range(thql.MAX_RECORDS + 1)]
    res = thql.run('subject CONTAINS "invoice"', cases=cases)
    assert res["ok"] is True
    assert res["records_capped"] is True
    assert res["examined"] == thql.MAX_RECORDS
    assert res["matched"] == thql.MAX_RECORDS


def test_memory_loading_deadline_is_checked_after_final_fetch_batch(monkeypatch):
    # Force one fetch batch to reach the row cap while crossing the deadline.
    # A post-fetch deadline check is needed; checking only before fetch misses this case.
    monkeypatch.setattr(thql, "MAX_MEMORY_ROWS", 2)
    monkeypatch.setattr(thql, "MEMORY_FETCH_BATCH", 2)
    rows = [
        (1, "one.example", "domain", 1.0, "test", None, None, 1, "test"),
        (2, "two.example", "domain", 2.0, "test", None, None, 1, "test"),
    ]
    conn = _SlowConnection(rows, delay=0.07)
    deadline = time.monotonic() + 0.05
    loaded, queried, failed, capped, timed_out = thql.load_memory([conn], deadline)
    assert queried == 1
    assert failed == 0
    assert len(loaded) == 2
    assert capped is True
    assert timed_out is True, "timeout crossed during the final fetch batch but was not recorded"
    assert conn.cursor_obj.closed is True
    assert conn.handler is None


def test_markdown_export_escapes_untrusted_query_and_evidence():
    result = thql.run('subject = "invoice"', cases=[{
        "name": "<img src=x>|invoice",
        "scan_id": "SC-1",
        "parsed": {"subject": "invoice"},
    }])
    md = thql.to_markdown(result)
    assert "\\<img" in md
    assert "src=x\\>" in md
    assert "\\|" in md


def test_failed_query_returns_safe_error_without_raising():
    res = thql.run("this is not a query")
    assert res["ok"] is False
    assert isinstance(res["error"], str)
    assert "Traceback" not in res["error"]


class _Column:
    def __init__(self, owner):
        self.owner = owner

    def selectbox(self, label, options, key=None):
        self.owner.keys.append(key)
        return options[0] if options else None

    def button(self, label, key=None, **kwargs):
        self.owner.keys.append(key)
        return self.owner.run_query and key.endswith("_run")


class _FakeStreamlit:
    def __init__(self, query="", run_query=False):
        self.session_state = {}
        self.query = query
        self.run_query = run_query
        self.keys = []
        self.messages = []

    def caption(self, message):
        self.messages.append(("caption", str(message)))

    def columns(self, _spec):
        return (_Column(self), _Column(self))

    def text_area(self, label, key=None, **kwargs):
        self.keys.append(key)
        return self.query

    def expander(self, *_a, **_kw):
        return contextlib.nullcontext()

    def markdown(self, message):
        self.messages.append(("markdown", str(message)))

    def warning(self, message):
        self.messages.append(("warning", str(message)))

    def error(self, message):
        self.messages.append(("error", str(message)))

    def spinner(self, _message):
        return contextlib.nullcontext()

    def download_button(self, label, data, **kwargs):
        self.keys.append(kwargs.get("key"))
        return False


def test_ui_widget_keys_are_unique_and_memory_connection_is_closed():
    import pandas as pd
    import thql_ui

    conn = _memory_db([(1, "bad.example", "domain", 80.0, "phishing", None, None, 2, "test")])
    st = _FakeStreamlit(query='intel.indicator = "bad.example"', run_query=True)
    rendered_tables = []

    def table(df):
        rendered_tables.append(df)

    thql_ui.render(st, "thql_panel", [], lambda: [conn], {}, table)
    assert len(st.keys) == len(set(st.keys))
    assert st.session_state["thql_panel_res"]["matched"] == 1
    assert rendered_tables and isinstance(rendered_tables[0], pd.DataFrame)
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        conn.execute("SELECT 1")
