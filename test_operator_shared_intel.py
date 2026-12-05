"""Phase 7 tests: optional shared intelligence (operator_shared_intel.py) and the unapplied Supabase proposal."""
import contextlib
import copy
import json
import os
import re
import sqlite3
import threading
import unittest
from unittest import mock

import operator_detection as D
import operator_detection_store as store
import operator_profiles as P
import operator_shared_intel as SH
import operator_test_support as S

FLAG = SH.FLAG_ENV
UUID1 = "123e4567-e89b-42d3-a456-426614174000"


def _read(path):
    return S.read_repo_file(path)             # repository root, independent of the working directory


def withdraw_reply(requested, **over):
    """A STRUCTURALLY VALID, consistent reply of withdraw_operator_contributions for `requested` (None = unknown generation) when no
    consent period is active on the server (nothing preserved, nothing revoked)."""
    cur = 0 if requested is None else requested
    d = {"deleted": 0, "withdrawn_up_to": cur, "current_generation": cur, "active_consent_preserved": False, "consent_revoked": False}
    d.update(over)
    return d


class Recorder:
    """Fake transport. Without explicit `data` a withdraw call gets a valid reply for what was requested (transport success alone is no
    longer confirmation); every other action keeps the generic quarantined reply."""

    def __init__(self, ok=True, data=None):
        self._default = data is None
        self.calls, self.ok, self.data = [], ok, data if data is not None else {"status": "quarantined"}

    def __call__(self, action, payload):
        self.calls.append((action, copy.deepcopy(payload)))
        if self._default and self.ok and action == "withdraw":
            return True, withdraw_reply(payload.get("p_generation"))
        return self.ok, self.data


class Raw(Recorder):
    """Transport that reports success and returns EXACTLY `data` (including None) for every call: a malformed-but-successful reply."""

    def __init__(self, data):
        super().__init__(True, data)
        self._default, self.data = False, data


def prof(n=1, **kw):
    p = S.profile(n, dict(S.STRONG_TAGS), tokens={"sender_domain": ["0123456789abcdef"]}, **kw)
    return p


def approved_row(rid=UUID1, week="2026-W47", families=None):
    fams = families or {f: {"tags": v["tags"], "origin": "direct_machine"} for f, v in S.STRONG_TAGS.items()}
    return {"record_id": rid, "observed_week": week, "families": fams}


class Base(S.IsolatedDB):
    def setUp(self):
        super().setUp()
        self._env = mock.patch.dict(os.environ, {FLAG: "1"})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        super().tearDown()


class OffByDefault(S.IsolatedDB):
    def test_disabled_without_flag(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(FLAG, None)
            self.assertFalse(SH.enabled())
            store.set_consent(True)
            t = Recorder()
            self.assertEqual(SH.submit(prof(), explicit=True, transport=t), {"ok": False, "error": "disabled"})
            self.assertEqual(SH.fetch_approved(transport=t), [])
            self.assertEqual(SH.grant_consent(transport=t), {"ok": False, "error": "disabled"})
            self.assertEqual(t.calls, [])                          # no contribution-side call was even attempted
            self.assertEqual(SH.withdraw_consent(transport=t)["server"], "ok")      # withdrawal is NOT gated by the contribution flag
            self.assertEqual([c[0] for c in t.calls], ["withdraw"])         # an unknown-generation withdrawal NEVER sends a revoke
            self.assertFalse([c for c in t.calls if c[0] in ("submit", "fetch")])
            self.assertTrue(all(c[1].get("p_granted") is not True for c in t.calls if c[0] == "consent"))

    def test_production_flags_off_and_proposal_not_applied(self):
        for v in ("", "0", "false", "no", "off", "junk"):
            with mock.patch.dict(os.environ, {FLAG: v}):
                self.assertFalse(SH.enabled(), v)
        sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")
        self.assertIn("REVISED DRAFT", sql.splitlines()[0])

    def test_migration_history_filename_and_rollback_are_current(self):
        path = "supabase/migrations/20261201204522_operator_shared_intel_phase7.sql"
        self.assertTrue(os.path.isfile(S.repo_path(path)))
        sql = _read(path)
        self.assertIn("schema_version' <> '1'", sql)
        self.assertIn("Applied to production project", sql)
        self.assertTrue(os.path.isfile(S.repo_path("supabase/rollback/20261201204522_operator_shared_intel_phase7_down.sql")))

    def test_ci_workflow_does_not_enable_the_flag(self):
        self.assertNotIn(FLAG, S.require_repo_file(self, ".github/workflows/security.yml"))

    def test_local_detection_never_imports_shared_module(self):
        for f in ("operator_detection.py", "operator_detection_store.py", "operator_profiles.py"):
            self.assertNotIn("operator_shared_intel", _read(f), f)
        self.assertNotIn("operator_shared_intel", S.require_repo_file(self, "analyzer.py"))


class Consent(Base):
    def test_consent_required(self):
        t = Recorder()
        self.assertEqual(SH.submit(prof(), explicit=True, transport=t)["error"], "consent_required")
        self.assertEqual(t.calls, [])

    def test_explicit_action_required_even_with_consent(self):
        store.set_consent(True)
        t = Recorder()
        for e in (False, None, "yes", 1):
            self.assertEqual(SH.submit(prof(), explicit=e, transport=t)["error"], "explicit_action_required")
        self.assertEqual(t.calls, [])

    def test_submit_after_consent_goes_to_quarantine_only(self):
        store.set_consent(True)
        t = Recorder()
        r = SH.submit(prof(), explicit=True, transport=t)
        self.assertEqual((r["ok"], r["status"]), (True, "quarantined"))
        self.assertEqual([c[0] for c in t.calls], ["submit"])      # submit never grants/refreshes consent; the server checks its own record

    def test_withdrawal_stops_participation_and_requests_server_deletion(self):
        store.set_consent(True)
        t = Recorder()
        self.assertLessEqual({"local": True, "server": "ok", "pending": False}.items(), (SH.withdraw_consent(transport=t)).items())
        self.assertFalse(store.get_consent()["granted"])
        self.assertEqual(SH.submit(prof(), explicit=True, transport=t)["error"], "consent_required")
        self.assertEqual(SH.fetch_approved(transport=t), [])
        self.assertEqual(t.calls, [("withdraw", {"p_generation": None})])     # unknown generation: NULL withdraw only, no unconditional revoke

    def test_withdrawal_is_local_even_if_server_fails(self):
        store.set_consent(True)
        boom = mock.Mock(side_effect=OSError("down"))
        self.assertLessEqual({"local": True, "server": "failed", "pending": True, "error": "unavailable", "queued": True}.items(), (SH.withdraw_consent(transport=boom)).items())
        self.assertFalse(store.get_consent()["granted"])

    def test_old_consent_version_is_not_consent(self):
        store.set_consent(True)
        with mock.patch.object(store, "CONSENT_VERSION", 2):
            self.assertFalse(store.get_consent()["granted"])


class Sanitisation(Base):
    def test_payload_contains_only_allowlisted_tags_and_no_identifiers(self):
        p = prof()
        pl = SH.build_submission(p)
        self.assertEqual(set(pl), {"schema_version", "observed_week", "families"})
        blob = json.dumps(pl)
        for leak in (p["scan_id"], p["observed_at"], p["observed_at"][:10], "0123456789abcdef", '"S1"', '"S2"', "tokens", "evidence", "scan_id"):
            self.assertNotIn(leak, blob, leak)
        self.assertRegex(pl["observed_week"], r"^\d{4}-W\d{2}$")
        for f, v in pl["families"].items():
            self.assertEqual(set(v), {"tags", "origin"})
            self.assertTrue(all(P.valid_tag(f, t) for t in v["tags"]))

    def test_no_contributor_identifier_in_any_call(self):
        store.set_consent(True)
        t = Recorder()
        SH.submit(prof(), explicit=True, transport=t)
        sub = [c for c in t.calls if c[0] == "submit"][0]
        self.assertEqual(set(sub[1]), {"p_payload"})
        self.assertNotRegex(json.dumps(t.calls), r"(?i)user|uid|email|session|token|contributor")

    def test_too_little_evidence_not_submitted(self):
        store.set_consent(True)
        t = Recorder()
        one = S.profile(1, {"bec": S.fam(["cue:wire", "cue:secrecy"], ["S9"])})
        self.assertEqual(SH.submit(one, explicit=True, transport=t)["error"], "too_little_evidence")
        self.assertEqual(t.calls, [])

    def test_unsupported_families_never_leave_the_machine(self):
        p = prof()
        p["families"]["bec"] = S.fam(["cue:wire", "cue:secrecy"], [], "", "unsupported")
        self.assertNotIn("bec", SH.build_submission(p)["families"])

    def valid(self):
        return SH.build_submission(prof())

    def test_validation_rejects_malicious_payloads(self):
        base = self.valid()
        bad = []
        for k, v in (("status", "approved"), ("contributor", "me"), ("scan_id", S.sid(1)), ("raw_email", "From: a@b.c")):
            bad.append(dict(base, **{k: v}))
        for mut in (lambda d: d["families"].update(bogus={"tags": ["cue:wire"], "origin": "direct_machine"}),
                    lambda d: d["families"]["bec"].update(tags=["ceo@evil.com"]),
                    lambda d: d["families"]["bec"].update(tags=["cue:wire"] * 2),
                    lambda d: d["families"]["bec"].update(tags=["cue:wire"] + ["x"] * 20),
                    lambda d: d["families"]["bec"].update(origin="admin"),
                    lambda d: d["families"]["bec"].update(extra=1),
                    lambda d: d.update(observed_week="2026-11-29"),
                    lambda d: d.update(schema_version=2),
                    lambda d: d.update(families=[]),
                    lambda d: d["families"]["linguistic"].update(tags=["<script>alert(1)</script>"]),
                    lambda d: d["families"]["infrastructure"].update(tags=["country:ZZ"]) if "infrastructure" in d["families"] else d["families"].update(infrastructure={"tags": ["country:ZZ"], "origin": "inference"})):
            d = copy.deepcopy(base)
            mut(d)
            bad.append(d)
        bad += [None, "x", [], {}]
        for d in bad:
            self.assertFalse(SH.validate_submission(d)[0], d)

    def test_generic_only_and_single_family_payloads_rejected(self):
        g = {"schema_version": 1, "observed_week": "2026-W47", "families": {
            "infrastructure": {"tags": ["infra:hosting", "country:US"], "origin": "inference"},
            "temporal": {"tags": ["hour:12-16", "dow:weekday"], "origin": "untrusted_claim"},
            "linguistic": {"tags": ["script:latin", "len:short"], "origin": "direct_machine"}}}
        self.assertEqual(SH.validate_submission(g), (False, "too_little_specific_evidence"))
        one = {"schema_version": 1, "observed_week": "2026-W47", "families": {"bec": {"tags": ["cue:wire"], "origin": "direct_machine"}}}
        self.assertFalse(SH.validate_submission(one)[0])


class PoisoningAndQuarantine(Base):
    def test_identical_submissions_hash_identically_so_server_dedupes(self):
        a, b = SH.validate_submission(SH.build_submission(prof(1)))[1], SH.validate_submission(SH.build_submission(prof(2, observed=S.ts(9))))[1]
        self.assertEqual(SH.fingerprint_hash(a), SH.fingerprint_hash(b))

    def test_flood_of_generic_submissions_is_rejected_client_side(self):
        store.set_consent(True)
        t = Recorder()
        junk = S.profile(5, {"infrastructure": S.fam(["infra:hosting", "country:US"], ["S1"]), "temporal": S.fam(["hour:12-16"], ["S2"])})
        for _ in range(50):
            self.assertFalse(SH.submit(junk, explicit=True, transport=t)["ok"])
        self.assertEqual(t.calls, [])

    def test_client_cannot_self_approve(self):
        base = SH.build_submission(prof())
        self.assertFalse(SH.validate_submission(dict(base, status="approved"))[0])
        store.set_consent(True)
        t = Recorder()
        SH.submit(prof(), explicit=True, transport=t)
        self.assertNotIn("status", [c for c in t.calls if c[0] == "submit"][0][1]["p_payload"])

    def test_unreviewed_rows_never_enter_fetch_or_matching(self):
        store.set_consent(True)
        rows = [dict(approved_row(), status="pending"), dict(approved_row("123e4567-e89b-42d3-a456-426614174001"), status="rejected"),
                dict(approved_row("123e4567-e89b-42d3-a456-426614174002"), status="approved")]
        got = SH.fetch_approved(transport=Recorder(data=rows))
        self.assertEqual([r["record_id"] for r in got], ["123e4567-e89b-42d3-a456-426614174002"])
        self.assertEqual(SH.match_shared(prof(), [dict(rows[0])]), [dict(r) for r in SH.match_shared(prof(), [rows[0]])])   # pending row: see below
        self.assertEqual(SH.match_shared(prof(), [rows[0]]), [])

    def test_fetch_validates_and_bounds_rows(self):
        store.set_consent(True)
        evil = [approved_row("not-a-uuid"), dict(approved_row(), families={"bec": {"tags": ["ceo@evil.com"], "origin": "direct_machine"}}),
                "junk", None, 5, dict(approved_row(), observed_week="bad")]
        self.assertEqual(SH.fetch_approved(transport=Recorder(data=evil)), [])
        many = [approved_row("123e4567-e89b-42d3-a456-%012x" % i) for i in range(SH.MAX_SHARED_ROWS + 50)]
        self.assertEqual(len(SH.fetch_approved(transport=Recorder(data=many))), SH.MAX_SHARED_ROWS)
        self.assertEqual(SH.fetch_approved(transport=Recorder(data={"not": "a list"})), [])

    def test_fetch_extra_fields_are_dropped(self):
        store.set_consent(True)
        got = SH.fetch_approved(transport=Recorder(data=[dict(approved_row(), contributor="u1", email="a@b.c")]))
        self.assertEqual(set(got[0]), {"schema_version", "observed_week", "families", "record_id"})

    def test_shared_match_is_capped_second_hand_and_carries_no_local_identifiers(self):
        m = SH.match_shared(prof(), [approved_row()], now=S.ts(0))
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0]["classification"], "probable_common_operator")
        self.assertEqual(m[0]["source"], "shared_reviewed")
        self.assertEqual(m[0]["other_scan_id"], UUID1)
        self.assertTrue(any("corroborate" in x for x in m[0]["capped_by"]))
        self.assertTrue(all(f["origin_other"] == "historical" for f in m[0]["families"]))
        self.assertNotIn("SC-", json.dumps(m[0]["families"]))

    def test_shared_match_requires_specific_overlap(self):
        row = approved_row(families={"infrastructure": {"tags": ["infra:hosting", "country:US"], "origin": "inference"},
                                     "bec": {"tags": ["cue:urgency"], "origin": "direct_machine"}})
        self.assertEqual(SH.match_shared(prof(), [row]), [])


class SupabaseUnavailable(Base):
    def test_every_failure_mode_degrades_cleanly(self):
        store.set_consent(True)
        for t in (Recorder(ok=False, data="unavailable"), Recorder(ok=False, data=None), mock.Mock(side_effect=OSError("down")),
                  mock.Mock(side_effect=ValueError("bad"))):
            r = SH.submit(prof(), explicit=True, transport=t)
            self.assertFalse(r["ok"])
            self.assertEqual(SH.fetch_approved(transport=t), [])

    def test_local_detection_works_when_shared_layer_is_broken(self):
        with mock.patch.object(SH, "default_transport", side_effect=RuntimeError("supabase down")):
            S.scan(day="01")
            self.assertEqual(S.scan()["operator_detection"]["status"], "ok")

    def test_unauthorized_or_unconfigured_never_reaches_network(self):
        store.set_consent(True)
        with mock.patch("requests.post", side_effect=AssertionError("network used")):
            self.assertEqual(SH.submit(prof(), explicit=True, session_store={})["error"], "not_configured")
            with mock.patch.dict(os.environ, {"SIH26106_SUPABASE_URL": "https://abcdefghij.supabase.co", "SIH26106_SUPABASE_ANON_KEY": "sb_publishable_" + "a" * 30}):
                self.assertEqual(SH.submit(prof(), explicit=True, session_store={})["error"], "auth_required")        # no session
                self.assertEqual(SH.submit(prof(), explicit=True, session_store={"_contrib_session": {"access_token": "x", "refresh_token": "y"}})["error"], "auth_required")
                self.assertEqual(SH.submit(prof(), explicit=True, session_store=None)["error"], "auth_required")

    def test_server_error_codes_are_mapped_not_leaked(self):
        store.set_consent(True)
        for data, want in (("rate_limited", "rate_limited"), ("blocked", "blocked"), ("SELECT * FROM secrets", "server_error")):
            t = mock.Mock(side_effect=lambda a, p, d=data: (False, d if d in SH._KNOWN_ERRORS else "server_error"))
            self.assertEqual(SH.submit(prof(), explicit=True, transport=t)["error"], want)


class ProposalSql(unittest.TestCase):
    """Static review of the UNAPPLIED proposal (no PostgreSQL available here, so these are text checks, not execution)."""

    def setUp(self):
        self.sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")

    def test_quarantine_table_is_closed_to_api_roles(self):
        self.assertIn("alter table public.operator_fingerprints enable row level security", self.sql)
        self.assertNotRegex(self.sql, r"create policy")
        self.assertRegex(self.sql, r"revoke all on public\.operator_fingerprints from public, anon, authenticated")
        self.assertNotRegex(self.sql, r"grant\s+(select|insert|update|delete)[^;]*operator_fingerprints")

    def test_every_security_definer_function_pins_search_path(self):
        defs = re.findall(r"create or replace function[^$]*?security definer[^$]*?\$\$", self.sql, re.S)
        self.assertGreaterEqual(len(defs), 5)
        for d in defs:
            self.assertIn("set search_path = ''", d)

    def test_reviewer_only_approval_and_approved_only_read(self):
        self.assertIn("if auth.uid() is null or not private.is_admin() then raise exception 'blocked'", self.sql)
        self.assertIn("where status = 'approved'", self.sql)
        self.assertRegex(self.sql, r"status text not null default 'pending'")
        self.assertIn("is_anonymous()", self.sql)

    def test_server_side_validation_limits_and_rate_limits_exist(self):
        for frag in ("operator_valid_tag", "invalid_payload", "rate_limited", "queue_full", "jsonb_array_length(v_e -> 'tags') not between 1 and 12",
                     "expires_at", "withdraw_operator_contributions", "contributor_ref"):
            self.assertIn(frag, self.sql, frag)

    def test_no_contributor_reference_is_exposed(self):
        ret = self.sql.split("get_approved_operator_fingerprints()")[1].split("language")[0]
        self.assertNotIn("contributor", ret)
        self.assertRegex(self.sql, r"revoke all on function[^;]*private\.operator_ref\(\)[^;]*from public, anon, authenticated")

    def test_rollback_exists(self):
        self.assertIn("drop table", _read("supabase/proposals/20261201204522_operator_shared_intel_phase7_rollback_draft.sql"))


class WithdrawalRetry(Base):
    def test_failed_server_withdrawal_stays_retryable_after_consent_is_gone(self):
        store.set_consent(True)
        r = SH.withdraw_consent(transport=mock.Mock(side_effect=OSError("down")))
        self.assertEqual((r["local"], r["server"], r["pending"]), (True, "failed", True))
        self.assertFalse(store.get_consent()["granted"])
        self.assertTrue(store.withdrawal_pending())
        again = SH.retry_pending_withdrawal(transport=Recorder())                  # works without consent
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (again).items())
        self.assertFalse(store.withdrawal_pending())

    def test_retry_without_pending_does_nothing(self):
        t = Recorder()
        self.assertLessEqual({"server": "none", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=t)).items())
        self.assertEqual(t.calls, [])

    def test_retry_failure_keeps_pending(self):
        store.set_withdrawal_pending(True)
        r = SH.retry_pending_withdrawal(transport=Recorder(ok=False, data="unavailable"))
        self.assertLessEqual({"server": "failed", "pending": True, "error": "unavailable", "queued": True, "complete": False}.items(), r.items())
        self.assertTrue(store.withdrawal_pending())

    def test_retry_works_when_contributions_are_disabled(self):
        store.set_withdrawal_pending(True, 2)
        t = Recorder()
        with mock.patch.dict(os.environ, {FLAG: "0"}):
            self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=t)).items())
        self.assertEqual(t.calls, [("withdraw", {"p_generation": 2})])

    def test_server_consent_refusal_is_reported_and_consent_is_never_regranted_by_submit(self):
        store.set_consent(True)
        t = Recorder(ok=False, data="consent_required")
        self.assertEqual(SH.submit(prof(), explicit=True, transport=t)["error"], "consent_required")
        self.assertEqual([c[0] for c in t.calls], ["submit"])
        self.assertNotIn("consent", [c[0] for c in t.calls])

    def test_integration_status_is_documented_option_a(self):
        for f in ("analyzer.py", "operator_detection.py"):
            self.assertNotIn("operator_shared_intel", _read(f), f)
        self.assertIn("Option A", _read("operator_shared_intel.py"))


class PythonSqlParity(unittest.TestCase):
    def setUp(self):
        self.sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")
        self.v = SH.sql_vocabulary()

    def test_vocabulary_patterns_are_embedded_verbatim(self):
        for f, pat in self.v["vocab"].items():
            self.assertIn(pat, self.sql, f)

    def test_ttp_allowlists_and_countries_match_python(self):
        for key in ("ttp_auth", "ttp_url", "ttp_domain", "countries", "generic_ttp_url", "generic_ttp_domain"):
            for item in self.v[key]:
                self.assertIn("'%s'" % item.replace("'", "''"), self.sql, (key, item))
        import attack_dna
        self.assertEqual(len(self.v["countries"]), len(attack_dna._ISO_3166_1_ALPHA2))

    def test_every_python_tag_in_the_test_corpus_is_valid_in_both_vocabularies(self):
        import re as _re
        for f, v in S.STRONG_TAGS.items():
            for t in v["tags"]:
                self.assertTrue(P.valid_tag(f, t))
                if f != "ttp":
                    self.assertTrue(_re.match(self.v["vocab"][f], t), (f, t))

    def test_generic_prefixes_present_in_sql(self):
        for f, prefixes in self.v["generic_prefixes"].items():
            if f in ("temporal", "ttp"):
                continue
            for p_ in prefixes:
                self.assertIn(p_, self.sql, (f, p_))

    def test_limits_and_generic_only_rejection_match(self):
        self.assertIn("not between 1 and %d" % self.v["max_tags"], self.sql)
        self.assertIn("v_total < %d or v_specific < %d" % (self.v["min_families"], self.v["min_families"]), self.sql)
        self.assertIn("private.operator_is_generic(v_f, x)", self.sql)
        self.assertIn("select %d;" % self.v["consent_version"], self.sql)

    def test_duplicate_detection_uses_the_same_canonical_string(self):
        ok, clean = SH.validate_submission(SH.build_submission(prof()))
        self.assertTrue(ok)
        reorder = copy.deepcopy(clean)
        for f in reorder["families"].values():
            f["tags"] = list(reversed(f["tags"]))
            f["origin"] = "untrusted_claim"
        reorder["observed_week"] = "2026-W01"
        self.assertEqual(SH.fingerprint_hash(clean), SH.fingerprint_hash(reorder))        # order, origin and week cannot dodge dedupe
        self.assertIn("string_agg(x, ',' order by x collate \"C\")", self.sql)
        self.assertIn("v_canon || v_f || '=' ||", self.sql)

    def test_python_rejects_what_sql_rejects(self):
        base = SH.build_submission(prof())
        dup = copy.deepcopy(base)
        dup["families"]["bec"]["tags"] = ["cue:wire", "cue:wire"]
        self.assertFalse(SH.validate_submission(dup)[0])
        bad_country = copy.deepcopy(base)
        bad_country["families"]["infrastructure"] = {"tags": ["country:ZZ", "shape:idn"], "origin": "inference"}
        self.assertFalse(SH.validate_submission(bad_country)[0])
        bad_ttp = copy.deepcopy(base)
        bad_ttp["families"]["ttp"]["tags"] = ["a:high:made up", "u:raw_ip_host"]
        self.assertFalse(SH.validate_submission(bad_ttp)[0])


class ServerSideSafeguardsStatic(unittest.TestCase):
    """Text-level review of the UNAPPLIED proposal (no PostgreSQL here)."""

    def setUp(self):
        self.sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")

    def test_server_enforces_consent_version_and_kill_switch(self):
        sub = self.sql.split("create or replace function public.submit_operator_fingerprint")[1].split("create or replace function public.review_operator_fingerprint")[0]
        self.assertIn("contributions_disabled", sub)
        self.assertIn("consent_required", sub)
        self.assertIn("private.operator_consent_version()", sub)
        self.assertRegex(self.sql, r"values \('contributions_enabled', false\)")                     # default OFF
        self.assertIn("private.is_admin()", self.sql.split("set_operator_sharing_enabled")[1])

    def test_withdrawal_recalculates_removes_orphans_and_keeps_rate_history(self):
        w = self.sql.split("create or replace function public.withdraw_operator_contributions")[1].split("create or replace function")[0]
        self.assertIn("set distinct_contributors = (select count(*)", w)
        self.assertRegex(w, r"delete from public\.operator_fingerprints f where f\.id = any \(v_ids\) and not exists")
        self.assertNotIn("operator_rate_events", w.replace("intentionally NOT touched", "").split("--")[0])
        self.assertIn("create table if not exists private.operator_rate_events", self.sql)

    def test_rate_limit_counts_independent_rate_events(self):
        sub = self.sql.split("create or replace function public.submit_operator_fingerprint")[1]
        self.assertIn("from private.operator_rate_events where contributor_ref = v_ref", sub)

    def test_self_review_blocked_and_review_audited(self):
        rev = self.sql.split("create or replace function public.review_operator_fingerprint")[1].split("create or replace function")[0]
        self.assertIn("self_review", rev)
        self.assertIn("private.operator_review_events", rev)
        self.assertIn("reviewer_id", self.sql)

    def test_pending_retention_documented_and_implemented(self):
        self.assertIn("pending 90 days", self.sql)
        self.assertIn("status = 'pending' and created_at < now() - interval '90 days'", self.sql)

    def test_new_internal_tables_closed_to_api_roles(self):
        self.assertRegex(self.sql, r"revoke all on private\.operator_contributions, private\.operator_rate_events, private\.operator_consents, private\.operator_review_events")
        self.assertIn("revoke all on private.operator_settings", self.sql)


class ConsentGenerations(Base):
    def gen_transport(self, generation, ok=True):
        t = Recorder(ok=ok, data={"granted": True, "generation": generation, "applied": True})
        return t

    def test_grant_records_server_generation_and_opens_new_period_only_when_needed(self):
        t = self.gen_transport(3)
        self.assertEqual(SH.grant_consent(transport=t), {"ok": True, "generation": 3, "error": ""})
        self.assertEqual(store.get_consent()["generation"], 3)
        self.assertTrue(t.calls[0][1]["p_new_period"])                      # no local consent before: fresh period
        SH.grant_consent(transport=t)
        self.assertFalse(t.calls[1][1]["p_new_period"])                     # already consenting: same period

    def test_grant_needs_server_confirmation(self):
        for t in (Recorder(ok=False, data="unavailable"), Recorder(data={"granted": True}), mock.Mock(side_effect=OSError("down"))):
            self.assertFalse(SH.grant_consent(transport=t)["ok"])
            self.assertFalse(store.get_consent()["granted"])

    def test_known_generation_withdrawal_names_its_generation_and_clears_marker(self):
        store.set_consent(True, generation=3)
        t = Recorder()
        r = SH.withdraw_consent(transport=t)
        self.assertLessEqual({"local": True, "server": "ok", "pending": False}.items(), (r).items())
        self.assertEqual(t.calls, [("withdraw", {"p_generation": 3})])
        self.assertFalse(store.get_consent()["granted"])
        self.assertFalse(store.withdrawal_pending())

    def test_stale_marker_cannot_reach_renewed_consent(self):
        store.set_consent(True, generation=3)
        self.assertEqual(SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))["pending"], True)
        self.assertEqual(store.get_withdrawal_pending(), 3)
        # user renews consent later: server opens generation 4
        self.assertTrue(SH.grant_consent(transport=self.gen_transport(4))["ok"])
        self.assertEqual((store.get_consent()["generation"], store.get_withdrawal_pending()), (4, 3))
        t = Recorder()
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=t)).items())
        self.assertEqual(t.calls, [("withdraw", {"p_generation": 3})])      # names generation 3 only, never 4
        self.assertNotIn("consent", [c[0] for c in t.calls])                # a retry never touches consent
        self.assertTrue(store.get_consent()["granted"])
        self.assertEqual(store.get_consent()["generation"], 4)

    def test_withdrawal_while_disabled_and_retry_later_while_disabled(self):
        store.set_consent(True, generation=2)
        with mock.patch.dict(os.environ, {FLAG: "0"}):
            r = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
            self.assertEqual((r["server"], r["pending"]), ("failed", True))
            self.assertTrue(SH.retry_pending_withdrawal(transport=Recorder(ok=False, data="auth_required"))["pending"])
            self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=Recorder())).items())

    def test_marker_keeps_highest_generation_and_is_not_lost_by_older_confirmation(self):
        store.set_withdrawal_pending(True, 2)
        store.set_withdrawal_pending(True, 5)
        store.set_withdrawal_pending(True, 1)
        self.assertEqual(store.get_withdrawal_pending(), 5)
        self.assertFalse(store.clear_withdrawal_pending(2))                 # a newer withdrawal was queued meanwhile
        self.assertEqual(store.get_withdrawal_pending(), 5)
        self.assertTrue(store.clear_withdrawal_pending(5))
        self.assertIsNone(store.get_withdrawal_pending())

    def test_legacy_or_garbage_marker_values_mean_unknown_generation(self):
        conn = __import__("tracker").get_connection()
        store._ensure(conn)
        conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('withdrawal_pending', '2026-11-29 10:00:00')")
        conn.commit()
        conn.close()
        self.assertEqual(store.get_withdrawal_pending(), 0)
        t = Recorder()
        SH.retry_pending_withdrawal(transport=t)
        self.assertEqual(t.calls, [("withdraw", {"p_generation": None})])

    def test_unknown_generation_interactive_withdrawal_never_revokes_server_consent(self):
        store.set_consent(True)                                              # no generation recorded
        t = Recorder()
        SH.withdraw_consent(transport=t)
        self.assertEqual(t.calls, [("withdraw", {"p_generation": None})])
        self.assertNotIn("consent", [c[0] for c in t.calls])

    def test_consent_removal_and_delete_all_keep_the_retry_marker(self):
        store.set_consent(True, generation=2)
        SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        store.delete_all()
        self.assertEqual(store.get_withdrawal_pending(), 2)

    def test_ephemeral_withdrawal_failure_is_reported_not_as_pending(self):
        import tracker
        with mock.patch.object(tracker, "MULTIUSER", True), mock.patch.object(tracker, "_session_id", return_value=None):
            r = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual((r["local"], r["server"], r["pending"]), (False, "failed", False))
        self.assertIs(r["queued"], False)                                  # honest: nothing can be retried in an ephemeral session

    def test_submit_never_changes_consent_state(self):
        store.set_consent(True, generation=1)
        SH.submit(prof(), explicit=True, transport=Recorder(data={"granted": True, "generation": 6, "applied": True}))
        self.assertEqual(store.get_consent()["generation"], 1)

    def test_ui_shows_withdrawal_controls_before_the_flag_check(self):
        src = _read("operator_detection_ui.py")
        body = src.split("def _shared(")[1]
        self.assertLess(body.index("_withdrawal_controls("), body.index("if not shared.enabled()"))
        ctl = src.split("def _withdrawal_controls(")[1].split("def _shared(")[0]
        self.assertIn("retry_pending_withdrawal", ctl)
        self.assertNotIn("grant_consent", ctl)
        self.assertNotIn("submit(", ctl)


class GenerationSqlStatic(unittest.TestCase):
    def setUp(self):
        self.sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")
        self.w = self.sql.split("create or replace function public.withdraw_operator_contributions")[1].split("create or replace function")[0]
        self.c = self.sql.split("create or replace function public.set_operator_consent")[1].split("-- ---- Submission")[0]

    def test_contributions_and_consent_carry_generations(self):
        self.assertIn("consent_generation int check (consent_generation is null or consent_generation >= 1)", self.sql)
        self.assertIn("generation int not null default 1 check (generation >= 0)", self.sql)
        self.assertIn("insert into private.operator_contributions (contributor_ref, fingerprint_id, consent_generation)", self.sql)

    def test_renewed_consent_always_opens_a_new_generation(self):
        self.assertIn("generation = generation + 1", self.c)
        self.assertIn("not v_was or coalesce(p_new_period, false)", self.c)

    def test_withdrawal_only_touches_named_and_older_generations(self):
        self.assertIn("coalesce(consent_generation, 0) <= v_max", self.w)
        self.assertIn("least(p_generation, v_cur)", self.w)
        self.assertIn("case when v_granted then v_cur - 1 else v_cur end", self.w)       # NULL never reaches an active period
        self.assertIn("if v_granted and v_max >= v_cur then update private.operator_consents set granted = false", self.w)

    def test_withdrawal_is_authenticated_owner_scoped_and_not_flag_gated(self):
        self.assertIn("auth.uid() is null or private.is_anonymous()", self.w)
        self.assertIn("contributor_ref = v_ref", self.w)
        self.assertNotIn("operator_settings", self.w)
        self.assertNotIn("contributions_enabled", self.w)

    def test_signatures_and_grants_updated(self):
        self.assertIn("withdraw_operator_contributions(p_generation int default null)", self.sql)
        self.assertIn("public.set_operator_consent(int, boolean, boolean, int)", self.sql)
        # the obsolete overloads may be DROPPED (explicit compatibility step) but never created or granted
        self.assertIn("drop function if exists public.withdraw_operator_contributions();", self.sql)
        self.assertNotRegex(self.sql, r"create (or replace )?function public\.withdraw_operator_contributions\(\)")
        self.assertNotRegex(self.sql, r"(grant|revoke)[^;]*withdraw_operator_contributions\(\)")
        for old in (r"set_operator_consent\(int, boolean\)", r"set_operator_consent\(int, boolean, boolean\)"):
            self.assertNotRegex(self.sql, r"create (or replace )?function public\." + old)
            self.assertNotRegex(self.sql, r"(grant|revoke)[^;]*public\." + old)
        self.assertIn("withdraw_operator_contributions(int)", _read("supabase/proposals/20261201204522_operator_shared_intel_phase7_rollback_draft.sql"))


def _wait(ev, what):
    if not ev.wait(10):
        raise AssertionError("timed out waiting for " + what)


class BlockingTransport:
    """Transport whose 'withdraw' call blocks mid-flight until released, so another operation can run while it is in progress."""

    def __init__(self, ok=True):
        self.started, self.release, self.ok, self.calls = threading.Event(), threading.Event(), ok, []

    def __call__(self, action, payload):
        self.calls.append((action, payload))
        if action == "withdraw":
            self.started.set()
            _wait(self.release, "release")
            if self.ok:
                return True, withdraw_reply(payload.get("p_generation"))        # a reply that satisfies the production schema
        return self.ok, {"deleted": 0}


def run_in_thread(fn):
    out = {}

    def target():
        try:
            out["r"] = fn()
        except BaseException as e:             # surfaced by join_thread
            out["e"] = e
    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, out


def join_thread(t, out):
    t.join(15)
    if t.is_alive():
        raise AssertionError("worker thread did not finish")
    if "e" in out:
        raise out["e"]
    return out["r"]


class _ConnProxy:
    """Runs a hook immediately BEFORE the marker DELETE executes (deterministic stand-in for another writer in the old race window)."""

    def __init__(self, conn, hook):
        self._c, self._hook = conn, hook

    def execute(self, sql, *a):
        if self._hook and sql.lstrip().startswith("DELETE FROM operator_meta WHERE k='withdrawal_pending'"):
            hook, self._hook = self._hook, None
            hook()
        return self._c.execute(sql, *a)

    def __getattr__(self, name):
        return getattr(self._c, name)


class MarkerAtomicity(Base):
    def test_hook_raising_marker_before_the_delete_is_never_lost(self):
        store.set_withdrawal_pending(True, 3)
        real, fired = store._open, []

        def fake_open():
            conn = real()
            return _ConnProxy(conn, None if fired else (lambda: (fired.append(1), store.set_withdrawal_pending(True, 5))))
        with mock.patch.object(store, "_open", fake_open):
            self.assertFalse(store.clear_withdrawal_pending(3))        # a newer generation appeared between "read" and "delete"
        self.assertEqual(fired, [1])
        self.assertEqual(store.get_withdrawal_marker(), (5, False))

    def test_older_retry_finishing_after_a_newer_marker_was_queued_keeps_the_newer_one(self):
        store.set_withdrawal_pending(True, 3)
        bt = BlockingTransport()
        t, out = run_in_thread(lambda: SH.retry_pending_withdrawal(transport=bt))
        _wait(bt.started, "retry in flight")
        store.set_withdrawal_pending(True, 5)                          # newer withdrawal queued while the old one is still in flight
        bt.release.set()
        r = join_thread(t, out)
        self.assertEqual((r["server"], r["pending"]), ("ok", True))
        self.assertEqual(store.get_withdrawal_marker(), (5, False))
        later = Recorder()
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=later)).items())
        self.assertEqual(later.calls, [("withdraw", {"p_generation": 5})])
        self.assertIsNone(store.get_withdrawal_marker())

    def test_two_overlapping_withdrawals_newer_fails_older_succeeds(self):
        store.set_consent(True, generation=3)
        a = BlockingTransport()
        ta, oa = run_in_thread(lambda: SH.withdraw_consent(transport=a))
        _wait(a.started, "first withdrawal in flight")
        store.set_consent(True, generation=4)                          # consent renewed, then withdrawn again while #1 is in flight
        rb = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual((rb["server"], rb["pending"], rb["error"]), ("failed", True, "unavailable"))
        a.release.set()
        ra = join_thread(ta, oa)
        self.assertEqual(ra["server"], "ok")
        self.assertEqual(store.get_withdrawal_marker(), (4, False))    # the older success did not clear the newer pending one
        self.assertTrue(ra["pending"])

    def test_two_overlapping_withdrawals_newer_succeeds_first(self):
        store.set_consent(True, generation=3)
        a = BlockingTransport()
        ta, oa = run_in_thread(lambda: SH.withdraw_consent(transport=a))
        _wait(a.started, "first withdrawal in flight")
        store.set_consent(True, generation=4)
        rb = SH.withdraw_consent(transport=Recorder())
        self.assertEqual((rb["server"], rb["pending"]), ("ok", False))  # generation 4 covers 3 and older
        a.release.set()
        self.assertEqual(join_thread(ta, oa)["server"], "ok")
        self.assertIsNone(store.get_withdrawal_marker())

    def test_concurrent_writers_never_lower_or_drop_a_higher_generation(self):
        store.set_withdrawal_pending(True, 20)
        start = threading.Event()

        def worker(i):
            _wait(start, "start")
            for _ in range(5):
                if i % 2:
                    store.set_withdrawal_pending(True, i)
                else:
                    store.clear_withdrawal_pending(i)
        threads = [run_in_thread(lambda i=i: worker(i)) for i in range(1, 20)]
        start.set()
        for t, out in threads:
            join_thread(t, out)
        self.assertEqual(store.get_withdrawal_marker(), (20, False))

    def test_failed_withdrawal_preserves_the_marker_exactly(self):
        store.set_withdrawal_pending(True, 4)
        for t in (Recorder(ok=False, data="auth_required"), mock.Mock(side_effect=OSError("down"))):
            self.assertTrue(SH.retry_pending_withdrawal(transport=t)["pending"])
            self.assertEqual(store.get_withdrawal_marker(), (4, False))

    def test_success_clears_only_what_was_confirmed(self):
        store.set_withdrawal_pending(True, 3)
        self.assertFalse(store.clear_withdrawal_pending(2))
        self.assertEqual(store.get_withdrawal_marker(), (3, False))
        self.assertTrue(store.clear_withdrawal_pending(3))
        self.assertIsNone(store.get_withdrawal_marker())
        self.assertTrue(store.clear_withdrawal_pending(3))              # nothing pending: idempotent

    def test_unknown_generation_is_never_dropped_or_invented(self):
        store.set_withdrawal_pending(True)                              # unknown
        store.set_withdrawal_pending(True, 4)                           # known queued later
        self.assertEqual(store.get_withdrawal_marker(), (4, True))
        self.assertFalse(store.clear_withdrawal_pending(4))             # the unknown part was not covered
        self.assertEqual(store.get_withdrawal_marker(), (4, True))
        self.assertTrue(store.clear_withdrawal_pending(4, True))

    def test_retry_sends_known_then_unknown_and_clears_only_if_both_confirmed(self):
        store.set_withdrawal_pending(True)
        store.set_withdrawal_pending(True, 4)
        calls = []

        def flaky(action, payload):
            calls.append((action, payload))
            g = payload.get("p_generation")
            return (True, withdraw_reply(g)) if g is not None else (False, "unavailable")      # the known call is validly confirmed; the NULL call fails
        r = SH.retry_pending_withdrawal(transport=flaky)
        self.assertEqual((r["server"], r["pending"]), ("failed", True))
        self.assertEqual(calls, [("withdraw", {"p_generation": 4}), ("withdraw", {"p_generation": None})])
        self.assertEqual(store.get_withdrawal_marker(), (4, True))
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=Recorder())).items())

    def test_legacy_and_garbage_markers_read_as_unknown(self):
        conn = __import__("tracker").get_connection()
        store._ensure(conn)
        for v in ("2026-11-29 10:00:00", "gen:x|unk:0|t", "", "gen:5"):
            conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('withdrawal_pending', ?)", (v,))
            conn.commit()
            self.assertEqual(store.get_withdrawal_marker(), (0, True), v)
        conn.close()

    def test_failure_reasons_are_reported(self):
        store.set_withdrawal_pending(True, 2)
        for data, want in (("auth_required", "auth_required"), ("not_configured", "not_configured"), ("weird", "unavailable"), (None, "unavailable")):
            self.assertEqual(SH.retry_pending_withdrawal(transport=Recorder(ok=False, data=data))["error"], want)
        self.assertEqual(SH.retry_pending_withdrawal(transport=mock.Mock(side_effect=OSError()))["error"], "unavailable")

    def test_retry_with_no_server_configuration_stays_pending(self):
        store.set_withdrawal_pending(True, 2)
        with mock.patch.dict(os.environ, {}, clear=False):
            for k in ("SIH26106_SUPABASE_URL", "SIH26106_SUPABASE_ANON_KEY"):
                os.environ.pop(k, None)
            with mock.patch("requests.post", side_effect=AssertionError("network")):
                r = SH.retry_pending_withdrawal(session_store={})
        self.assertEqual((r["server"], r["pending"], r["error"]), ("failed", True, "not_configured"))


class _StubSt:
    def __init__(self, buttons=()):
        self.calls, self.buttons = [], set(buttons)

    def expander(self, label, expanded=False):
        self.calls.append(("expander", label))
        return contextlib.nullcontext()

    def warning(self, t):
        self.calls.append(("warning", t))

    def caption(self, t):
        self.calls.append(("caption", t))

    def markdown(self, t):
        self.calls.append(("markdown", t))

    def button(self, label, key=None):
        self.calls.append(("button", label))
        return label in self.buttons

    def toggle(self, *a, **k):
        raise AssertionError("no consent toggle may be shown while sharing is off")

    def text(self, kind):
        return " | ".join(str(c[1]) for c in self.calls if c[0] == kind)


class UiWithdrawalWhenSharingOff(S.IsolatedDB):
    def setUp(self):
        super().setUp()
        self._off = mock.patch.dict(os.environ, {FLAG: "0"})
        self._off.start()
        for k in ("SIH26106_SUPABASE_URL", "SIH26106_SUPABASE_ANON_KEY"):
            os.environ.pop(k, None)
        import operator_detection_ui as ui
        self.ui = ui

    def tearDown(self):
        self._off.stop()
        super().tearDown()

    def test_nothing_pending_and_no_consent_shows_no_withdrawal_section(self):
        st = _StubSt()
        self.ui._shared(st, {"scan_id": S.sid(1)}, "k", {})
        self.assertFalse([c for c in st.calls if c[0] == "expander"])
        self.assertIn("Shared intelligence is off", st.text("caption"))

    def test_pending_withdrawal_is_visible_and_retry_explains_missing_configuration(self):
        store.set_withdrawal_pending(True, 2)
        st = _StubSt(buttons={"Retry withdrawal"})
        self.ui._shared(st, {"scan_id": S.sid(1)}, "k", {})
        self.assertIn(("expander", "Withdraw shared contributions"), st.calls)
        self.assertIn("PENDING", st.text("warning"))
        self.assertIn("NOT confirmed", st.text("caption"))
        self.assertIn("No shared-intelligence project is configured", st.text("caption"))
        self.assertNotIn("Withdrawal complete", st.text("caption"))
        self.assertEqual(store.get_withdrawal_marker(), (2, False))
        self.assertFalse([c for c in st.calls if c[0] == "button" and "Submit" in c[1]])         # no contribution controls while off

    def test_confirmed_retry_is_reported_only_after_server_confirmation(self):
        store.set_withdrawal_pending(True, 2)
        st = _StubSt(buttons={"Retry withdrawal"})
        with mock.patch.object(SH, "default_transport", return_value=Recorder()):
            self.ui._shared(st, {"scan_id": S.sid(1)}, "k", {})
        self.assertIn("Withdrawal complete", st.text("caption"))
        self.assertIsNone(store.get_withdrawal_marker())

    def test_withdraw_button_with_local_consent_while_off_reports_unconfirmed_server_state(self):
        store.set_consent(True, generation=3)
        st = _StubSt(buttons={"Withdraw consent and delete my contributions"})
        self.ui._shared(st, {"scan_id": S.sid(1)}, "k", {})
        self.assertIn("NOT confirmed", st.text("caption"))
        self.assertEqual(store.get_withdrawal_marker(), (3, False))
        self.assertFalse(store.get_consent()["granted"])

    def test_reason_texts_distinguish_causes(self):
        self.assertIn("configured", self.ui._why("not_configured"))
        self.assertIn("signed in", self.ui._why("auth_required"))
        self.assertIn("could not be reached", self.ui._why("unavailable"))
        self.assertNotEqual(self.ui._why("not_configured"), self.ui._why("auth_required"))


class MarkerGrammar(Base):
    """Python and SQLite apply ONE strict marker grammar; malformed/legacy values are always 'unknown' and never lose that state."""
    GOOD = "gen:%d|unk:%d|2026-11-29 10:00:00"
    CASES = ["gen:3junk|unk:0|legacy", "gen:|unk:0|2026-11-29 10:00:00", "gen:x|unk:1|2026-11-29 10:00:00", "gen:-3|unk:0|2026-11-29 10:00:00",
             "gen:3|unk:2|2026-11-29 10:00:00", "gen:3|unk:|2026-11-29 10:00:00", "gen:3|unk:0|", "gen:3|unk:0|2026-11-29", "gen:3|unk:0|2026-11-29T10:00:00",
             "gen:3|unk:0|2026-02-30 10:00:00", "gen:3|unk:0|2026-13-01 10:00:00", "gen:3|unk:0|2026-11-29 24:00:00", "gen:3|unk:0|2026-11-29 10:00:00 ",
             "gen:3|unk:0|2026-11-29 10:00:00x", "gen:3|unk:0|2026-11-29 10:00:00\n", "gen:99999999999|unk:0|2026-11-29 10:00:00",
             "gen:2147483648|unk:0|2026-11-29 10:00:00", "2026-11-29 10:00:00", "", "gen:5", "gen:\u0663|unk:0|2026-11-29 10:00:00",
             "gen:3|unk:0|unk:0|2026-11-29 10:00:00", " gen:3|unk:0|2026-11-29 10:00:00", "GEN:3|unk:0|2026-11-29 10:00:00"]
    VALID = [(0, 0), (0, 1), (1, 0), (3, 0), (3, 1), (12, 0), (123456, 1), (2147483647, 0)]

    def sql_eval(self, v):
        import sqlite3
        c = sqlite3.connect(":memory:")
        try:
            g, u = c.execute("SELECT " + store._g(":v") + ", " + store._u(":v"), {"v": v}).fetchone()
            return g, bool(u)
        finally:
            c.close()

    def test_malformed_and_legacy_values_are_unknown_in_python(self):
        for v in self.CASES:
            self.assertEqual(store.parse_marker(v), (0, True), repr(v))

    def test_malformed_and_legacy_values_are_unknown_in_sqlite(self):
        for v in self.CASES:
            self.assertEqual(self.sql_eval(v), (0, True), repr(v))

    def test_well_formed_values_including_multi_digit_generations(self):
        for g, u in self.VALID:
            v = self.GOOD % (g, u)
            self.assertEqual(store.parse_marker(v), (g, bool(u)), v)
            self.assertEqual(self.sql_eval(v), (g, bool(u)), v)

    def test_python_and_sqlite_agree_on_every_case(self):
        for v in self.CASES + [self.GOOD % x for x in self.VALID]:
            self.assertEqual(store.parse_marker(v), self.sql_eval(v), repr(v))

    def put(self, v):
        conn = __import__("tracker").get_connection()
        store._ensure(conn)
        conn.execute("INSERT OR REPLACE INTO operator_meta (k, v) VALUES ('withdrawal_pending', ?)", (v,))
        conn.commit()
        conn.close()

    def test_valid_generation_queued_after_malformed_marker_keeps_unknown(self):
        for bad in ("gen:3junk|unk:0|legacy", "", "gen:x|unk:0|2026-11-29 10:00:00", "gen:3|unk:7|2026-11-29 10:00:00"):
            self.put(bad)
            self.assertTrue(store.set_withdrawal_pending(True, 5))
            self.assertEqual(store.get_withdrawal_marker(), (5, True), bad)

    def test_junk_generation_is_never_read_as_the_digits_prefix(self):
        self.put("gen:3junk|unk:0|legacy")
        self.assertEqual(store.get_withdrawal_marker(), (0, True))            # not (3, False)
        self.assertFalse(store.clear_withdrawal_pending(3))                    # a known-generation confirmation cannot clear it
        self.assertFalse(store.clear_withdrawal_pending(99))
        self.assertEqual(store.get_withdrawal_marker(), (0, True))

    def test_malformed_marker_cleared_only_after_the_unknown_withdrawal_is_confirmed(self):
        for bad in ("gen:3junk|unk:0|legacy", "", "gen:3|unk:0|2026-02-30 10:00:00"):
            self.put(bad)
            self.assertFalse(store.clear_withdrawal_pending(7), bad)
            self.assertTrue(store.clear_withdrawal_pending(0, True), bad)
            self.assertIsNone(store.get_withdrawal_marker())

    def test_retry_of_a_malformed_marker_sends_only_the_unknown_withdrawal(self):
        self.put("gen:3junk|unk:0|legacy")
        t = Recorder()
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=t)).items())
        self.assertEqual(t.calls, [("withdraw", {"p_generation": None})])      # never an invented generation 3

    def test_failed_retry_of_a_malformed_marker_preserves_it(self):
        self.put("gen:3junk|unk:0|legacy")
        SH.retry_pending_withdrawal(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual(store.get_withdrawal_marker(), (0, True))

    def test_raising_never_lowers_and_unknown_is_sticky(self):
        store.set_withdrawal_pending(True)
        for g in (4, 9, 2):
            store.set_withdrawal_pending(True, g)
        self.assertEqual(store.get_withdrawal_marker(), (9, True))
        self.assertFalse(store.clear_withdrawal_pending(9))
        self.assertTrue(store.clear_withdrawal_pending(9, True))

    def test_out_of_range_generation_arguments_become_unknown_not_garbage(self):
        for g in (-1, 2 ** 31, 10 ** 12, True, "3", None, 1.5):
            store.set_withdrawal_pending(False)
            store.set_withdrawal_pending(True, g)
            self.assertEqual(store.get_withdrawal_marker(), (0, True), repr(g))


class DurableWithdrawal(Base):
    def test_marker_write_failure_with_server_failure_keeps_consent_and_reports_not_queued(self):
        store.set_consent(True, generation=3)
        t = Recorder(ok=False, data="unavailable")
        with mock.patch.object(store, "queue_withdrawal", return_value=False):
            r = SH.withdraw_consent(transport=t)
        self.assertEqual((r["local"], r["server"], r["queued"], r["error"]), (False, "failed", False, "unavailable"))
        self.assertTrue(store.get_consent()["granted"])                        # never cleared without a recovery path
        self.assertIsNone(store.get_withdrawal_marker())
        self.assertEqual(t.calls, [("withdraw", {"p_generation": 3})])

    def test_a_later_local_operation_can_succeed_after_a_marker_write_failure(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "queue_withdrawal", return_value=False):
            SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        r = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))     # storage works again: now queued
        self.assertEqual((r["local"], r["queued"], r["pending"]), (True, True, True))
        self.assertEqual(store.get_withdrawal_marker(), (3, False))
        self.assertFalse(store.get_consent()["granted"])
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=Recorder())).items())

    def test_marker_write_failure_with_server_success_removes_consent(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "queue_withdrawal", return_value=False):
            r = SH.withdraw_consent(transport=Recorder())
        self.assertEqual((r["local"], r["server"], r["pending"]), (True, "ok", False))
        self.assertFalse(store.get_consent()["granted"])
        self.assertIsNone(store.get_withdrawal_marker())

    def test_unknown_generation_queue_failure_sends_only_the_null_withdraw_and_keeps_consent_on_failure(self):
        store.set_consent(True)                                                # generation unknown
        t = Recorder(ok=False, data="auth_required")
        with mock.patch.object(store, "queue_withdrawal", return_value=False):
            r = SH.withdraw_consent(transport=t)
        self.assertEqual((r["local"], r["queued"], r["error"]), (False, False, "auth_required"))
        self.assertTrue(store.get_consent()["granted"])
        self.assertEqual(t.calls, [("withdraw", {"p_generation": None})])      # never an unconditional revoke

    def test_persistent_storage_success_path_clears_only_after_server_confirmation(self):
        store.set_consent(True, generation=2)
        seen = []

        def spy(action, payload):
            seen.append((action, store.get_withdrawal_marker(), store.get_consent()["granted"]))
            return True, withdraw_reply(payload.get("p_generation"))
        self.assertLessEqual({"local": True, "server": "ok", "pending": False}.items(), (SH.withdraw_consent(transport=spy)).items())
        self.assertEqual(seen, [("withdraw", (2, False), False)])             # marker was already stored and consent already removed when the server was called
        self.assertIsNone(store.get_withdrawal_marker())

    def test_ephemeral_storage_server_success_and_failure(self):
        import tracker
        with mock.patch.object(tracker, "MULTIUSER", True), mock.patch.object(tracker, "_session_id", return_value=None):
            ok = SH.withdraw_consent(transport=Recorder())
            bad = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual((ok["local"], ok["server"], ok["pending"]), (True, "ok", False))
        self.assertEqual((bad["local"], bad["server"], bad["queued"], bad["ephemeral"]), (False, "failed", False, True))

    def test_local_removal_failure_after_queueing_keeps_both_records(self):
        store.set_consent(True, generation=4)
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            r = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual((r["local"], r["local_pending"], r["queued"], r["complete"]), (False, True, True, False))
        self.assertEqual(store.get_withdrawal_marker(), (4, False))
        self.assertEqual(store.get_local_cleanup_pending(), 4)

    def test_ui_messages_distinguish_confirmed_queued_and_not_queued(self):
        import operator_detection_ui as ui
        self.assertIn("complete", ui._withdraw_message({"server": "ok", "pending": False, "complete": True}))
        self.assertIn("queued", ui._withdraw_message({"server": "failed", "queued": True, "error": "unavailable"}))
        m = ui._withdraw_message({"server": "failed", "queued": False, "error": "unavailable"})
        self.assertIn("NOT withdrawn", m)
        self.assertIn("left as it was", m)


class GrantCompensation(Base):
    def seq_transport(self, results):
        calls = []

        def t(action, payload):
            calls.append((action, copy.deepcopy(payload)))
            r = results[min(len(calls) - 1, len(results) - 1)]
            if isinstance(r, Exception):
                raise r
            return r
        t.calls = calls
        return t

    G = (True, {"granted": True, "generation": 7, "applied": True})

    def test_server_grant_then_local_failure_is_compensated_with_a_generation_aware_revoke(self):
        t = self.seq_transport([self.G, (True, {"granted": False, "generation": 7, "applied": True})])
        with mock.patch.object(store, "set_consent", return_value=False):
            r = SH.grant_consent(transport=t)
        self.assertEqual((r["ok"], r["error"], r["remote_consent"], r["generation"]), (False, "not_persisted", "revoked", 7))
        self.assertEqual([(c[0], c[1].get("p_granted"), c[1].get("p_expected_generation")) for c in t.calls], [("consent", True, None), ("consent", False, 7)])
        self.assertFalse(store.get_consent()["granted"])
        self.assertIsNone(store.get_withdrawal_marker())

    def test_failed_compensation_queues_a_durable_generation_marker_that_retry_resolves(self):
        t = self.seq_transport([self.G, (False, "unavailable")])
        with mock.patch.object(store, "set_consent", return_value=False):
            r = SH.grant_consent(transport=t)
        self.assertEqual((r["ok"], r["remote_consent"]), (False, "pending_withdrawal"))
        self.assertEqual(store.get_withdrawal_marker(), (7, False))
        later = Recorder()
        self.assertLessEqual({"server": "ok", "pending": False}.items(), (SH.retry_pending_withdrawal(transport=later)).items())
        self.assertEqual(later.calls, [("withdraw", {"p_generation": 7})])

    def test_compensation_exception_is_handled_like_a_failure(self):
        t = self.seq_transport([self.G, OSError("down")])
        with mock.patch.object(store, "set_consent", return_value=False):
            r = SH.grant_consent(transport=t)
        self.assertEqual(r["remote_consent"], "pending_withdrawal")

    def test_unresolved_remote_consent_is_reported_when_no_marker_can_be_stored(self):
        t = self.seq_transport([self.G, (False, "unavailable")])
        with mock.patch.object(store, "set_consent", return_value=False), mock.patch.object(store, "set_withdrawal_pending", return_value=False):
            r = SH.grant_consent(transport=t)
        self.assertEqual((r["ok"], r["error"], r["remote_consent"]), (False, "not_persisted", "active"))
        self.assertIsNone(store.get_withdrawal_marker())

    def test_old_compensation_marker_cannot_touch_a_renewed_period(self):
        t = self.seq_transport([self.G, (False, "unavailable")])
        with mock.patch.object(store, "set_consent", return_value=False):
            SH.grant_consent(transport=t)
        self.assertEqual(store.get_withdrawal_marker(), (7, False))
        self.assertTrue(SH.grant_consent(transport=Recorder(data={"granted": True, "generation": 8, "applied": True}))["ok"])      # genuine renewal: period 8
        later = Recorder()
        SH.retry_pending_withdrawal(transport=later)
        self.assertEqual(later.calls, [("withdraw", {"p_generation": 7})])      # names period 7 only, never 8; no consent call
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 8))

    def test_successful_grant_needs_no_compensation(self):
        t = self.seq_transport([self.G])
        r = SH.grant_consent(transport=t)
        self.assertEqual((r["ok"], r["generation"]), (True, 7))
        self.assertEqual(len(t.calls), 1)
        self.assertEqual(store.get_consent()["generation"], 7)

    def test_failed_server_grant_leaves_no_local_state_and_attempts_no_compensation(self):
        t = self.seq_transport([(False, "unavailable")])
        self.assertEqual(SH.grant_consent(transport=t), {"ok": False, "error": "unavailable"})
        self.assertFalse(store.get_consent()["granted"])
        self.assertEqual(len(t.calls), 1)

    def test_ui_states_describe_unresolved_remote_consent(self):
        import operator_detection_ui as ui
        base = {"ok": False, "error": "not_persisted"}
        self.assertIn("cancelled", ui._grant_message(dict(base, remote_consent="revoked")))
        self.assertIn("queued", ui._grant_message(dict(base, remote_consent="pending_withdrawal")))
        m = ui._grant_message(dict(base, remote_consent="active"))
        self.assertIn("may still hold a consent record", m)
        self.assertNotIn("nothing is active", m)
        self.assertEqual(ui._grant_message({"ok": True}), "Consent recorded.")


class UpgradeSqlStatic(unittest.TestCase):
    """Text-level review of fresh-install and upgrade paths of the UNAPPLIED proposal (no PostgreSQL here)."""

    def setUp(self):
        self.sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")
        self.rb = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7_rollback_draft.sql")

    def test_legacy_contributions_table_is_upgraded_not_assumed(self):
        self.assertRegex(self.sql, r"alter table private\.operator_contributions add column if not exists consent_generation int check \(consent_generation is null or consent_generation >= 1\)")
        self.assertIn("create table if not exists private.operator_contributions", self.sql)
        self.assertLess(self.sql.index("create table if not exists private.operator_contributions"), self.sql.index("add column if not exists consent_generation"))

    def test_no_generation_is_invented_for_legacy_rows(self):
        self.assertNotRegex(self.sql, r"update private\.operator_contributions\s+set consent_generation")
        self.assertNotRegex(self.sql, r"add column if not exists consent_generation int not null")
        self.assertNotRegex(self.sql, r"consent_generation int[^,;]*default \d")
        self.assertIn("NULL = made before generations existed", self.sql)

    def test_submit_and_withdraw_use_the_upgraded_column(self):
        sub = self.sql.split("create or replace function public.submit_operator_fingerprint")[1].split("create or replace function public.review_operator_fingerprint")[0]
        self.assertIn("(contributor_ref, fingerprint_id, consent_generation) values (v_ref, v_id, v_gen)", sub)
        w = self.sql.split("create or replace function public.withdraw_operator_contributions")[1].split("create or replace function")[0]
        self.assertIn("coalesce(consent_generation, 0) <= v_max", w)

    def test_obsolete_signatures_dropped_first_and_new_ones_granted(self):
        head = self.sql.split("create schema if not exists private;")[0]
        for d in ("drop function if exists public.set_operator_consent(int, boolean);", "drop function if exists public.set_operator_consent(int, boolean, boolean);",
                  "drop function if exists public.withdraw_operator_contributions();"):
            self.assertIn(d, head)
        grant = self.sql.rsplit("grant execute on function", 1)[1]
        self.assertIn("public.set_operator_consent(int, boolean, boolean, int)", grant)
        self.assertIn("public.withdraw_operator_contributions(int)", grant)

    def test_generation_aware_revoke_never_reaches_a_newer_period(self):
        c = self.sql.split("create or replace function public.set_operator_consent")[1].split("-- ---- Submission")[0]
        self.assertIn("p_expected_generation int default null", c)
        self.assertIn("v_gen is distinct from p_expected_generation", c)
        self.assertIn("'applied', false", c)
        self.assertIn("p_expected_generation is not null and (p_granted or p_expected_generation < 1)", c)     # an expected generation is only valid for a revoke

    def test_rollback_drops_every_signature_and_restores_nothing(self):
        for sig in ("set_operator_consent(int, boolean, boolean, int)", "set_operator_consent(int, boolean, boolean)", "set_operator_consent(int, boolean)",
                    "withdraw_operator_contributions(int)", "withdraw_operator_contributions()"):
            self.assertIn(sig, self.rb)
        statements = "\n".join(ln for ln in self.rb.splitlines() if not ln.strip().startswith("--"))
        self.assertNotRegex(statements, r"(?i)\b(insert|update|grant|create)\b")
        self.assertIn("private.operator_contributions", self.rb)

    def test_upgrade_notes_document_hash_and_consent_caveats(self):
        for frag in ("FRESH INSTALL and UPGRADE", "canonical tag string", "grant consent through"):
            self.assertIn(frag, self.sql)


def _grant_reply(generation=7, **over):
    d = {"granted": True, "generation": generation, "applied": True}
    d.update(over)
    return d


class WithdrawServer:
    """Models the proposal's withdraw semantics for tests: contributions per generation, the active consent period, NULL-generation rule."""

    def __init__(self, current=1, granted=True, contributions=None):
        self.cur, self.granted, self.contrib, self.calls = current, granted, set(contributions or ()), []

    def __call__(self, action, payload):
        self.calls.append((action, copy.deepcopy(payload)))
        if action == "consent":
            if payload.get("p_granted") is False:
                exp = payload.get("p_expected_generation")
                if exp is not None and exp != self.cur:
                    return True, {"granted": self.granted, "generation": self.cur, "applied": False}
                self.granted = False
                return True, {"granted": False, "generation": self.cur, "applied": True}
            if not self.granted or payload.get("p_new_period"):
                self.cur += 1
            self.granted = True
            return True, {"granted": True, "generation": self.cur, "applied": True}
        if action == "withdraw":
            g = payload.get("p_generation")
            vmax = (self.cur - 1 if self.granted else self.cur) if g is None else min(g, self.cur)
            self.contrib = {c for c in self.contrib if c > vmax}
            preserved, revoked = self.granted and vmax < self.cur, self.granted and vmax >= self.cur
            if revoked:
                self.granted = False
            return True, {"deleted": 0, "withdrawn_up_to": vmax, "current_generation": self.cur,
                          "active_consent_preserved": preserved, "consent_revoked": revoked}
        return True, {}


class UnknownGenerationWithdrawal(Base):
    """P1: an unknown-generation withdrawal from a stale device can never revoke a newer active server consent period."""

    def test_stale_device_with_newer_active_period_preserves_it_and_reports_unresolved(self):
        srv = WithdrawServer(current=3, granted=True, contributions={1, 2, 3})     # renewed elsewhere: period 3 active, contributions in 1..3
        store.set_consent(True)                                                    # this stale device: generation unknown
        r = SH.withdraw_consent(transport=srv)
        self.assertEqual(srv.calls, [("withdraw", {"p_generation": None})])        # no unconditional revoke
        self.assertTrue(srv.granted)                                               # the newer period is STILL active
        self.assertEqual(srv.contrib, {3})                                         # only older periods' contributions were removed
        self.assertEqual((r["server"], r["complete"], r["unresolved"], r["preserved_generation"]), ("ok", False, "active_consent_preserved", 3))
        self.assertFalse(store.get_consent()["granted"])                           # this device stopped contributing locally
        self.assertFalse(store.withdrawal_pending())                               # nothing left to retry: repeating cannot change the outcome

    def test_a_later_retry_cannot_revoke_the_renewed_consent_either(self):
        srv = WithdrawServer(current=3, granted=True, contributions={1, 2, 3})
        store.set_consent(True)
        SH.withdraw_consent(transport=srv)
        store.set_withdrawal_pending(True)                                         # an unknown marker queued again
        r = SH.retry_pending_withdrawal(transport=srv)
        self.assertTrue(srv.granted)
        self.assertEqual((r["unresolved"], r["complete"]), ("active_consent_preserved", False))
        self.assertTrue(all(c[0] == "withdraw" and c[1] == {"p_generation": None} for c in srv.calls))

    def test_without_an_active_period_the_unknown_withdrawal_is_complete(self):
        srv = WithdrawServer(current=2, granted=False, contributions={1, 2})
        store.set_consent(True)
        r = SH.withdraw_consent(transport=srv)
        self.assertEqual(srv.contrib, set())
        self.assertEqual((r["complete"], r["unresolved"], r["preserved_generation"]), (True, None, None))

    def test_unverifiable_reply_is_unresolved_never_complete(self):
        store.set_consent(True)
        r = SH.withdraw_consent(transport=Recorder(data={"deleted": 0}))           # old/malformed server reply: cannot tell
        self.assertEqual((r["server"], r["complete"], r["unresolved"], r["error"]), ("failed", False, "active_consent_unverified", "invalid_response"))
        self.assertEqual(store.get_withdrawal_marker(), (0, True))                 # NOT confirmed -> the marker stays and retry is offered
        for bad in (None, "ok", [], {"active_consent_preserved": "yes"}):
            store.set_consent(True)
            r = SH.withdraw_consent(transport=Raw(bad))
            self.assertEqual((r["complete"], r["unresolved"]), (False, "active_consent_unverified"), repr(bad))
            self.assertEqual(store.get_withdrawal_marker(), (0, True), repr(bad))

    def test_known_generation_withdrawal_on_a_current_device_still_revokes_its_own_period(self):
        srv = WithdrawServer(current=2, granted=True, contributions={1, 2})
        store.set_consent(True, generation=2)
        r = SH.withdraw_consent(transport=srv)
        self.assertEqual(srv.calls, [("withdraw", {"p_generation": 2})])
        self.assertFalse(srv.granted)
        self.assertEqual((r["complete"], r["unresolved"]), (True, None))

    def test_stale_known_generation_cannot_reach_a_renewed_period(self):
        srv = WithdrawServer(current=4, granted=True, contributions={1, 2, 3, 4})
        store.set_consent(True, generation=2)                                      # stale device that knows its own (old) period 2
        SH.withdraw_consent(transport=srv)
        self.assertTrue(srv.granted)
        self.assertEqual(srv.contrib, {3, 4})

    def test_message_does_not_claim_completion_when_a_newer_period_was_preserved(self):
        import operator_detection_ui as ui
        m = ui._withdraw_message({"server": "ok", "pending": False, "local_pending": False, "complete": False,
                                  "unresolved": "active_consent_preserved", "preserved_generation": 3})
        self.assertIn("NOT complete", m)
        self.assertIn("still ACTIVE", m)
        self.assertNotIn("Withdrawal complete", m)
        self.assertIn("generation 3", m)

    def test_sql_reports_preserved_period_and_null_rule(self):
        sql = _read("supabase/proposals/20261201204522_operator_shared_intel_phase7.sql")
        w = sql.split("create or replace function public.withdraw_operator_contributions")[1].split("create or replace function")[0]
        self.assertIn("'active_consent_preserved', (v_granted and v_max < v_cur)", w)
        self.assertIn("'current_generation', v_cur", w)
        self.assertIn("case when v_granted then v_cur - 1 else v_cur end", w)


class CompensationApplied(Base):
    G = (True, _grant_reply(7))

    def seq(self, *results):
        calls = []

        def t(action, payload):
            calls.append((action, copy.deepcopy(payload)))
            r = results[min(len(calls) - 1, len(results) - 1)]
            if isinstance(r, Exception):
                raise r
            return r
        t.calls = calls
        return t

    def grant_with_failed_local_save(self, revoke_reply, marker_ok=True):
        t = self.seq(self.G, revoke_reply)
        with mock.patch.object(store, "set_consent", return_value=False), \
                mock.patch.object(store, "set_withdrawal_pending", wraps=store.set_withdrawal_pending if marker_ok else (lambda *a, **k: False)):
            return SH.grant_consent(transport=t), t

    def test_applied_true_is_revoked(self):
        r, t = self.grant_with_failed_local_save((True, {"granted": False, "generation": 7, "applied": True}))
        self.assertEqual(r["remote_consent"], "revoked")
        self.assertIsNone(store.get_withdrawal_marker())

    def test_applied_false_with_a_newer_generation_is_reported_and_never_revoked_or_queued(self):
        r, t = self.grant_with_failed_local_save((True, {"granted": True, "generation": 9, "applied": False}))
        self.assertEqual((r["ok"], r["remote_consent"]), (False, "newer_consent_active"))
        self.assertIsNone(store.get_withdrawal_marker())                           # nothing to retry: the older period is superseded
        self.assertEqual([c[1].get("p_expected_generation") for c in t.calls], [None, 7])

    def test_contradictory_or_malformed_replies_are_not_treated_as_revoked(self):
        bad = [(True, {"granted": True, "generation": 7, "applied": True}),         # applied revoke that left consent granted
               (True, {"granted": False, "generation": 8, "applied": True}),        # applied for a different generation
               (True, {"granted": False, "generation": 7, "applied": False}),       # not applied but same generation
               (True, {"granted": False, "generation": 7}), (True, {"applied": True}), (True, "ok"), (True, None), (True, []),
               (True, {"granted": False, "generation": True, "applied": True}), (True, {"granted": False, "generation": 0, "applied": True}),
               (True, {"granted": True, "generation": 6, "applied": False})]         # an OLDER generation cannot be 'newer'
        for reply in bad:
            store.set_withdrawal_pending(False)
            r, _ = self.grant_with_failed_local_save(reply)
            self.assertEqual(r["remote_consent"], "pending_withdrawal", reply)
            self.assertEqual(store.get_withdrawal_marker(), (7, False), reply)

    def test_server_failure_and_exception_queue_a_marker(self):
        for reply in ((False, "unavailable"), OSError("down")):
            store.set_withdrawal_pending(False)
            r, _ = self.grant_with_failed_local_save(reply)
            self.assertEqual(r["remote_consent"], "pending_withdrawal")

    def test_unresolved_when_no_marker_can_be_stored(self):
        r, _ = self.grant_with_failed_local_save((False, "unavailable"), marker_ok=False)
        self.assertEqual(r["remote_consent"], "active")

    def test_newer_generation_scenario_end_to_end_with_a_model_server(self):
        srv = WithdrawServer(current=6, granted=True)
        t = lambda a, p: ((True, {"granted": True, "generation": 5, "applied": True}) if (a == "consent" and p.get("p_granted") is True) else srv(a, p))
        with mock.patch.object(store, "set_consent", return_value=False):
            r = SH.grant_consent(transport=t)
        self.assertEqual(r["remote_consent"], "newer_consent_active")
        self.assertTrue(srv.granted)                                               # the genuinely newer period 6 is untouched
        self.assertEqual(srv.cur, 6)

    def test_ui_never_claims_nothing_is_active_when_a_newer_consent_remains(self):
        import operator_detection_ui as ui
        m = ui._grant_message({"ok": False, "error": "not_persisted", "remote_consent": "newer_consent_active"})
        self.assertIn("newer consent period is active", m)
        self.assertNotIn("nothing from this attempt is active", m)
        self.assertIn("nothing from this attempt is active", ui._grant_message({"ok": False, "error": "not_persisted", "remote_consent": "revoked"}))


class LocalReconciliation(Base):
    """P3: marker is cleared only when server AND local cleanup are confirmed; retry reconciles local state; newer local consent survives."""

    def flaky_local(self, results):
        real, calls = store.remove_local_consent_upto, []

        def f(gen):
            calls.append(gen)
            r = results[min(len(calls) - 1, len(results) - 1)]
            return real(gen) if r == "real" else r
        f.calls = calls
        return f

    def test_local_failure_before_and_after_remote_success_keeps_the_marker_and_never_reports_complete(self):
        store.set_consent(True, generation=3)
        f = self.flaky_local([("failed", 0)])
        with mock.patch.object(store, "remove_local_consent_upto", f):
            r = SH.withdraw_consent(transport=Recorder())
        self.assertEqual((r["server"], r["local"], r["local_pending"], r["pending"], r["complete"]), ("ok", False, True, True, False))
        self.assertEqual(f.calls, [3, 3])                                           # once before and once after the remote confirmation
        self.assertEqual(store.get_withdrawal_marker(), (3, False))                 # NOT cleared
        self.assertEqual(store.get_local_cleanup_pending(), 3)
        self.assertTrue(store.get_consent()["granted"])                             # local consent genuinely still active

    def test_local_failure_before_but_success_after_remote_confirmation_completes(self):
        store.set_consent(True, generation=3)
        f = self.flaky_local([("failed", 0), "real"])
        with mock.patch.object(store, "remove_local_consent_upto", f):
            r = SH.withdraw_consent(transport=Recorder())
        self.assertEqual((r["server"], r["local"], r["complete"], r["pending"]), ("ok", True, True, False))
        self.assertFalse(store.get_consent()["granted"])
        self.assertIsNone(store.get_withdrawal_marker())
        self.assertIsNone(store.get_local_cleanup_pending())

    def test_retry_reconciles_local_state_even_though_the_server_already_confirmed(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            SH.withdraw_consent(transport=Recorder())
        t = Recorder()
        r = SH.retry_pending_withdrawal(transport=t)
        self.assertEqual((r["server"], r["local"], r["complete"], r["pending"]), ("ok", True, True, False))
        self.assertFalse(store.get_consent()["granted"])
        self.assertEqual(t.calls, [("withdraw", {"p_generation": 3})])             # idempotent re-send, named generation only

    def test_server_failure_with_local_success_is_reported_as_server_pending(self):
        store.set_consent(True, generation=3)
        r = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual((r["local"], r["server"], r["local_pending"], r["pending"], r["complete"]), (True, "failed", False, True, False))
        self.assertFalse(store.get_consent()["granted"])

    def test_both_sides_failing_is_reported_as_neither_confirmed(self):
        import operator_detection_ui as ui
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            r = SH.withdraw_consent(transport=Recorder(ok=False, data="auth_required"))
        self.assertEqual((r["server"], r["local_pending"], r["complete"]), ("failed", True, False))
        self.assertIn("Neither side is confirmed", ui._withdraw_message(r))

    def test_older_marker_never_removes_a_newly_granted_local_consent(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        store.set_consent(True, generation=5)                                       # genuine renewal while cleanup is still pending
        r = SH.retry_pending_withdrawal(transport=Recorder())
        self.assertTrue(store.get_consent()["granted"])
        self.assertEqual(store.get_consent()["generation"], 5)
        self.assertEqual((r["server"], r["local"], r["local_preserved_generation"], r["complete"], r["pending"]), ("ok", True, 5, True, False))

    def test_unknown_generation_cleanup_does_not_remove_a_renewed_local_consent(self):
        store.set_consent(True)                                                     # unknown generation
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        store.set_consent(True, generation=2)
        SH.retry_pending_withdrawal(transport=Recorder())
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 2))

    def test_concurrent_renewal_during_a_withdrawal_in_flight_is_not_touched(self):
        store.set_consent(True, generation=3)
        bt = BlockingTransport()
        t, out = run_in_thread(lambda: SH.withdraw_consent(transport=bt))
        _wait(bt.started, "withdrawal in flight")
        store.set_consent(True, generation=5)                                       # renewal while the old withdrawal is mid-flight
        bt.release.set()
        r = join_thread(t, out)
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 5))
        self.assertEqual((r["server"], r["pending"]), ("ok", False))
        self.assertEqual(bt.calls, [("withdraw", {"p_generation": 3})])

    def test_concurrent_renewal_with_a_pending_local_cleanup_is_preserved_by_the_retry(self):
        store.set_consent(True, generation=3)
        bt = BlockingTransport()
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            t, out = run_in_thread(lambda: SH.withdraw_consent(transport=bt))
            _wait(bt.started, "withdrawal in flight")
            store.set_consent(True, generation=5)
            bt.release.set()
            r = join_thread(t, out)
        self.assertEqual((r["server"], r["local_pending"], r["complete"]), ("ok", True, False))
        again = SH.retry_pending_withdrawal(transport=Recorder())
        self.assertEqual((again["complete"], again["local_preserved_generation"]), (True, 5))
        self.assertEqual(store.get_consent()["generation"], 5)

    def test_queue_withdrawal_is_atomic_and_all_or_nothing(self):
        self.assertTrue(store.queue_withdrawal(4))
        self.assertEqual((store.get_withdrawal_marker(), store.get_local_cleanup_pending()), ((4, False), 4))
        store.set_withdrawal_pending(False)
        store.clear_local_cleanup_pending(99)
        real_open = store._open

        def failing_open():
            conn = real_open()

            class P(_ConnProxy):
                def execute(self, sql, *a):
                    if "local_cleanup_pending" in sql and sql.lstrip().startswith("INSERT"):
                        raise OSError("disk full")
                    return self._c.execute(sql, *a)
            return P(conn, None)
        with mock.patch.object(store, "_open", failing_open):
            self.assertFalse(store.queue_withdrawal(6))
        self.assertIsNone(store.get_withdrawal_marker())                            # the marker write was rolled back with it
        self.assertIsNone(store.get_local_cleanup_pending())

    def test_nothing_queued_means_nothing_pending_and_local_consent_untouched_on_failure(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "queue_withdrawal", return_value=False):
            r = SH.withdraw_consent(transport=Recorder(ok=False, data="unavailable"))
        self.assertEqual((r["queued"], r["local"], r["complete"]), (False, False, False))
        self.assertTrue(store.get_consent()["granted"])

    def test_server_ok_but_local_removal_and_queue_both_failing_is_reported(self):
        import operator_detection_ui as ui
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "queue_withdrawal", return_value=False), \
                mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            r = SH.withdraw_consent(transport=Recorder())
        self.assertEqual((r["server"], r["local"], r["queued"], r["error"], r["complete"]), ("ok", False, False, "local_cleanup_failed", False))
        self.assertIn("could not remove your local consent", ui._withdraw_message(r))

    def test_messages_cover_every_state(self):
        import operator_detection_ui as ui
        base = {"pending": False, "local_pending": False, "unresolved": None, "preserved_generation": None, "local_preserved_generation": None}
        self.assertIn("Withdrawal complete", ui._withdraw_message(dict(base, server="ok", local=True, complete=True)))
        self.assertIn("THIS device is still pending", ui._withdraw_message(dict(base, server="ok", local=False, local_pending=True, pending=True, complete=False)).replace("on THIS device", "THIS device"))
        self.assertIn("Server deletion is NOT confirmed", ui._withdraw_message(dict(base, server="failed", local=True, pending=True, queued=True, error="unavailable")))
        self.assertIn("NOT withdrawn", ui._withdraw_message(dict(base, server="failed", local=False, queued=False, error="unavailable")))
        self.assertIn("newer consent you gave on this device afterwards was left untouched",
                      ui._withdraw_message(dict(base, server="ok", local=True, complete=True, local_preserved_generation=5)))
        self.assertIn("Nothing is pending", ui._withdraw_message(dict(base, server="none", local=True, complete=True)))


class GrantValidation(Base):
    def bad_replies(self):
        return [{"granted": False, "generation": 3, "applied": True}, {"granted": True, "generation": 3, "applied": False},
                {"granted": True, "applied": True}, {"granted": True, "generation": 0, "applied": True},
                {"granted": True, "generation": -1, "applied": True}, {"granted": True, "generation": True, "applied": True},
                {"granted": True, "generation": 3.0, "applied": True}, {"granted": True, "generation": "3", "applied": True},
                {"granted": True, "generation": None, "applied": True}, {"granted": True, "generation": 3},
                {"granted": "true", "generation": 3, "applied": True}, {"granted": True, "generation": 3, "applied": "yes"},
                {"granted": 1, "generation": 3, "applied": True}, {"granted": True, "generation": 3, "applied": 1},
                {}, {"generation": 3}, None, "ok", [], 7, [{"granted": True, "generation": 3, "applied": True}]]

    def test_every_invalid_reply_fails_closed_without_local_state_or_invented_generation(self):
        for reply in self.bad_replies():
            r = SH.grant_consent(transport=Recorder(data=reply))
            self.assertEqual((r["ok"], r["error"], r["remote_consent"]), (False, "invalid_response", "unknown"), repr(reply))
            self.assertFalse(store.get_consent()["granted"], repr(reply))
            self.assertEqual(store.get_consent()["generation"], 0, repr(reply))
            self.assertIsNone(store.get_withdrawal_marker(), repr(reply))                # no generation invented, nothing queued

    def test_inconsistent_transport_success_with_text_reply_fails_closed(self):
        self.assertEqual(SH.grant_consent(transport=Recorder(ok=True, data="granted"))["error"], "invalid_response")

    def test_valid_reply_is_accepted_and_recorded_with_the_server_generation(self):
        r = SH.grant_consent(transport=Recorder(data=_grant_reply(12)))
        self.assertEqual(r, {"ok": True, "generation": 12, "error": ""})
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 12))

    def test_transport_failure_is_unavailable_and_records_nothing(self):
        for t in (Recorder(ok=False, data="unavailable"), Recorder(ok=False, data=None), mock.Mock(side_effect=OSError("down"))):
            r = SH.grant_consent(transport=t)
            self.assertEqual((r["ok"], r["error"]), (False, "unavailable"))
            self.assertFalse(store.get_consent()["granted"])

    def test_renewal_forces_a_new_period_while_a_withdrawal_is_pending(self):
        store.set_consent(True, generation=3)
        store.queue_withdrawal(3)
        t = Recorder(data=_grant_reply(4))
        SH.grant_consent(transport=t)
        self.assertTrue(t.calls[0][1]["p_new_period"])

    def test_ui_describes_an_unverifiable_reply_without_inventing_state(self):
        import operator_detection_ui as ui
        m = ui._grant_message({"ok": False, "error": "invalid_response", "remote_consent": "unknown"})
        self.assertIn("NOT recorded", m)
        self.assertIn("may nevertheless have opened", m)



# =====================================================================================================================================
# Phase 7 final correction pass: validated withdrawal replies, tri-state store getters, one generation rule, regression coverage.
# =====================================================================================================================================
MAX_GEN = 2 ** 31 - 1


class _FailingConn:
    """A connection whose every statement fails like a broken database (read/write I/O error)."""

    def execute(self, *a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    def commit(self):
        raise sqlite3.OperationalError("disk I/O error")

    def rollback(self):
        pass

    def close(self):
        pass


def fail_open():
    return mock.patch.object(store, "_open", side_effect=sqlite3.OperationalError("unable to open database file"))


def fail_read():
    return mock.patch.object(store, "_open", return_value=_FailingConn())


class WithdrawInfoValidation(unittest.TestCase):
    """_withdraw_info(): the reply of ONE withdraw call must be a complete, correctly typed, request-consistent dict; nothing else confirms."""

    def valid(self, requested, data):
        return SH._withdraw_info(requested, data)["valid"]

    def test_valid_known_generation_replies_are_accepted(self):
        for d in (withdraw_reply(3),                                                                             # nothing active
                  withdraw_reply(3, consent_revoked=True),                                                       # its own period revoked
                  withdraw_reply(3, current_generation=5, withdrawn_up_to=3, active_consent_preserved=True),     # newer period preserved
                  withdraw_reply(3, current_generation=2, withdrawn_up_to=2, consent_revoked=True),              # older active period revoked
                  withdraw_reply(3, deleted=4)):
            info = SH._withdraw_info(3, d)
            self.assertEqual((info["valid"], info["verified"]), (True, True), repr(d))

    def test_empty_none_and_non_dict_replies_are_rejected(self):
        for g in (3, None):
            for bad in ({}, None, [], "ok", 7, True, [withdraw_reply(g)], {"status": "quarantined"}, {"granted": False, "generation": 3, "applied": True}):
                info = SH._withdraw_info(g, bad)
                self.assertEqual((info["valid"], info["verified"]), (False, False), (g, bad))

    def test_every_missing_field_is_rejected(self):
        for g in (3, None):
            for k in ("deleted", "withdrawn_up_to", "current_generation", "active_consent_preserved", "consent_revoked"):
                d = withdraw_reply(g)
                del d[k]
                self.assertFalse(self.valid(g, d), (g, k))

    def test_wrong_types_and_out_of_range_numbers_are_rejected(self):
        for g in (3, None):
            for k in ("deleted", "withdrawn_up_to", "current_generation"):
                for bad in ("3", "0", 3.0, 0.0, True, False, None, -1, MAX_GEN + 1, [3], {"n": 3}):
                    self.assertFalse(self.valid(g, withdraw_reply(g, **{k: bad})), (g, k, bad))
            for k in ("active_consent_preserved", "consent_revoked"):
                for bad in ("true", "false", 1, 0, None, [True]):
                    self.assertFalse(self.valid(g, withdraw_reply(g, **{k: bad})), (g, k, bad))

    def test_mismatched_generations_are_rejected(self):
        self.assertFalse(self.valid(3, withdraw_reply(3, withdrawn_up_to=2)))                                    # did not withdraw what was asked
        self.assertFalse(self.valid(3, withdraw_reply(3, withdrawn_up_to=4, current_generation=5)))             # went beyond the request
        self.assertFalse(self.valid(3, withdraw_reply(3, current_generation=5, withdrawn_up_to=5)))             # min(3, 5) is 3, not 5
        self.assertFalse(self.valid(3, withdraw_reply(7)))                                                       # reply for another generation

    def test_contradictory_flags_are_rejected(self):
        self.assertFalse(self.valid(3, withdraw_reply(3, active_consent_preserved=True, consent_revoked=True)))
        self.assertFalse(self.valid(3, withdraw_reply(3, current_generation=5, withdrawn_up_to=3, consent_revoked=True)))    # revoked a newer period
        self.assertFalse(self.valid(3, withdraw_reply(3, current_generation=3, withdrawn_up_to=3, active_consent_preserved=True)))   # preserved nothing newer
        self.assertFalse(self.valid(3, withdraw_reply(3, current_generation=1, withdrawn_up_to=1, active_consent_preserved=True)))
        self.assertFalse(self.valid(3, withdraw_reply(3, current_generation=0, withdrawn_up_to=0, consent_revoked=True)))   # revoked a period that does not exist

    def test_invalid_requested_generation_is_rejected(self):
        for g in (True, False, 0, -1, 1.0, "3", MAX_GEN + 1):
            self.assertFalse(self.valid(g, withdraw_reply(3)), repr(g))

    def test_unknown_generation_rules(self):
        self.assertTrue(self.valid(None, withdraw_reply(None)))                                                                # nothing active
        self.assertTrue(self.valid(None, withdraw_reply(None, current_generation=3, withdrawn_up_to=3)))                      # inactive period 3
        info = SH._withdraw_info(None, withdraw_reply(None, current_generation=3, withdrawn_up_to=2, active_consent_preserved=True))
        self.assertEqual((info["valid"], info["preserved_generation"]), (True, 3))
        self.assertFalse(self.valid(None, withdraw_reply(None, consent_revoked=True)))                                         # unknown never revokes
        self.assertFalse(self.valid(None, withdraw_reply(None, current_generation=0, withdrawn_up_to=0, active_consent_preserved=True)))
        self.assertFalse(self.valid(None, withdraw_reply(None, current_generation=3, withdrawn_up_to=3, active_consent_preserved=True)))
        self.assertFalse(self.valid(None, withdraw_reply(None, current_generation=3, withdrawn_up_to=1, active_consent_preserved=True)))
        self.assertFalse(self.valid(None, withdraw_reply(None, current_generation=3, withdrawn_up_to=2)))                      # not preserved but short

    def test_upper_bound_of_the_generation_range_is_honoured(self):
        self.assertTrue(self.valid(MAX_GEN, withdraw_reply(MAX_GEN)))
        self.assertFalse(self.valid(MAX_GEN, withdraw_reply(MAX_GEN, current_generation=MAX_GEN + 1)))
        self.assertFalse(self.valid(MAX_GEN + 1, withdraw_reply(MAX_GEN)))


class MalformedWithdrawResponses(Base):
    """Transport success is not confirmation: a malformed, incomplete or contradictory reply keeps every durable record."""

    def bad_known(self):
        return [{}, None, "ok", [], {"status": "quarantined"}, {"deleted": 0}, {"granted": False, "generation": 3, "applied": True},
                withdraw_reply(3, withdrawn_up_to=2), withdraw_reply(3, current_generation="3"), withdraw_reply(3, deleted=True),
                withdraw_reply(3, active_consent_preserved=True, consent_revoked=True),
                withdraw_reply(3, current_generation=5, withdrawn_up_to=3, consent_revoked=True),
                withdraw_reply(3, current_generation=MAX_GEN + 1)]

    def bad_unknown(self):
        return [{}, None, "ok", [], {"active_consent_preserved": True}, {"active_consent_preserved": True, "current_generation": 3},
                withdraw_reply(None, consent_revoked=True), withdraw_reply(None, current_generation=3, withdrawn_up_to=3, active_consent_preserved=True),
                withdraw_reply(None, active_consent_preserved="no")]

    def test_malformed_known_generation_reply_keeps_marker_and_is_incomplete(self):
        for bad in self.bad_known():
            store.set_withdrawal_pending(True, 3)
            t = Raw(bad)
            r = SH.retry_pending_withdrawal(transport=t)
            self.assertEqual(t.calls, [("withdraw", {"p_generation": 3})], repr(bad))
            self.assertLessEqual({"server": "failed", "complete": False, "pending": True, "queued": True, "error": "invalid_response"}.items(), r.items(), repr(bad))
            self.assertEqual(store.get_withdrawal_marker(), (3, False), repr(bad))
        again = SH.retry_pending_withdrawal(transport=Recorder())              # a genuine confirmation still completes it
        self.assertLessEqual({"server": "ok", "complete": True, "pending": False}.items(), again.items())
        self.assertIsNone(store.get_withdrawal_marker())

    def test_malformed_unknown_generation_reply_keeps_marker_and_is_incomplete(self):
        for bad in self.bad_unknown():
            store.set_withdrawal_pending(True)
            r = SH.retry_pending_withdrawal(transport=Raw(bad))
            self.assertLessEqual({"server": "failed", "complete": False, "pending": True, "error": "invalid_response"}.items(), r.items(), repr(bad))
            self.assertEqual(store.get_withdrawal_marker(), (0, True), repr(bad))

    def test_a_bad_known_reply_in_a_known_plus_unknown_marker_keeps_the_whole_marker(self):
        store.set_withdrawal_pending(True, 4)
        store.set_withdrawal_pending(True)                                      # (4, unknown)
        calls = []

        def tr(action, payload):
            calls.append(payload)
            return (True, {}) if payload["p_generation"] == 4 else (True, withdraw_reply(None))
        r = SH.retry_pending_withdrawal(transport=tr)
        self.assertEqual(calls, [{"p_generation": 4}])                          # stopped at the first unconfirmed call
        self.assertEqual((r["complete"], r["server"]), (False, "failed"))
        self.assertEqual(store.get_withdrawal_marker(), (4, True))

    def test_malformed_reply_with_local_cleanup_failure_keeps_both_records(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            for bad in self.bad_known()[:4]:
                r = SH.withdraw_consent(transport=Raw(bad))
                self.assertEqual((r["complete"], r["server"], r["local_pending"], r["pending"]), (False, "failed", True, True), repr(bad))
                self.assertEqual((store.get_withdrawal_marker(), store.get_local_cleanup_pending()), ((3, False), 3), repr(bad))
                self.assertTrue(store.get_consent()["granted"])
        done = SH.retry_pending_withdrawal(transport=Recorder())
        self.assertEqual((done["complete"], store.get_withdrawal_marker(), store.get_local_cleanup_pending()), (True, None, None))
        self.assertFalse(store.get_consent()["granted"])

    def test_withdraw_consent_with_a_malformed_reply_queues_a_retry_and_never_reports_complete(self):
        store.set_consent(True, generation=3)
        r = SH.withdraw_consent(transport=Raw({}))
        self.assertEqual((r["complete"], r["server"], r["queued"], r["error"]), (False, "failed", True, "invalid_response"))
        self.assertEqual(store.get_withdrawal_marker(), (3, False))
        self.assertTrue(store.withdrawal_pending())

    def test_not_queueable_withdrawal_with_a_malformed_reply_leaves_local_consent_alone(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "queue_withdrawal", return_value=False):
            r = SH.withdraw_consent(transport=Raw({}))
        self.assertEqual((r["complete"], r["server"], r["queued"], r["error"]), (False, "failed", False, "invalid_response"))
        self.assertEqual(store.get_consent()["generation"], 3)
        self.assertTrue(store.get_consent()["granted"])

    def test_ui_message_never_says_complete_and_says_why(self):
        import operator_detection_ui as ui
        m = ui._withdraw_message({"server": "failed", "pending": True, "local_pending": False, "complete": False, "queued": True,
                                  "error": "invalid_response", "unresolved": "active_consent_unverified"})
        self.assertNotIn("Withdrawal complete", m)
        self.assertIn("could not be verified", m)


class UiRetryOffered(S.IsolatedDB):
    def setUp(self):
        super().setUp()
        self._off = mock.patch.dict(os.environ, {FLAG: "0"})
        self._off.start()
        import operator_detection_ui as ui
        self.ui = ui

    def tearDown(self):
        self._off.stop()
        super().tearDown()

    def test_retry_is_still_offered_after_a_malformed_reply(self):
        store.set_withdrawal_pending(True, 2)
        st = _StubSt(buttons={"Retry withdrawal"})
        with mock.patch.object(SH, "default_transport", return_value=Raw({})):
            self.ui._shared(st, {"scan_id": S.sid(1)}, "k", {})
        self.assertNotIn("Withdrawal complete", st.text("caption"))
        self.assertIn("could not be verified", st.text("caption"))
        self.assertEqual(store.get_withdrawal_marker(), (2, False))
        again = _StubSt()
        self.ui._shared(again, {"scan_id": S.sid(1)}, "k", {})
        self.assertIn("PENDING", again.text("warning"))
        self.assertIn(("button", "Retry withdrawal"), again.calls)

    def test_retry_is_still_offered_and_nothing_is_cleared_when_storage_is_unreadable(self):
        store.set_withdrawal_pending(True, 2)
        st = _StubSt(buttons={"Retry withdrawal"})
        with fail_open(), mock.patch.object(SH, "default_transport", side_effect=AssertionError("nothing may be sent")):
            self.ui._withdrawal_controls(st, "k", {})
        self.assertIn("PENDING", st.text("warning"))
        self.assertIn(("button", "Retry withdrawal"), st.calls)
        self.assertIn("could not be read", st.text("caption"))
        self.assertNotIn("Withdrawal complete", st.text("caption"))
        self.assertEqual(store.get_withdrawal_marker(), (2, False))


class StoreTriState(Base):
    """Getters distinguish: nothing pending / a record exists / the record could not be read."""

    def test_absent_is_none(self):
        self.assertIsNone(store.get_withdrawal_marker())
        self.assertIsNone(store.get_withdrawal_pending())
        self.assertIsNone(store.get_local_cleanup_pending())
        self.assertFalse(store.withdrawal_pending())

    def test_present_is_a_value_even_for_generation_zero(self):
        self.assertTrue(store.queue_withdrawal(4))
        self.assertEqual((store.get_withdrawal_marker(), store.get_withdrawal_pending(), store.get_local_cleanup_pending()), ((4, False), 4, 4))
        store.set_withdrawal_pending(False)
        store.clear_local_cleanup_pending(MAX_GEN)
        self.assertTrue(store.queue_withdrawal(0))                                     # unknown generation: a record exists with generation 0
        self.assertEqual(store.get_withdrawal_marker(), (0, True))
        self.assertEqual(store.get_local_cleanup_pending(), 0)
        self.assertIsNotNone(store.get_local_cleanup_pending())

    def test_open_and_read_failures_are_unreadable_never_none(self):
        store.queue_withdrawal(4)
        for ctx in (fail_open, fail_read):
            with ctx():
                for v in (store.get_withdrawal_marker(), store.get_withdrawal_pending(), store.get_local_cleanup_pending()):
                    self.assertIs(v, store.UNREADABLE)
                    self.assertIsNotNone(v)
                    self.assertTrue(store.is_unreadable(v))
                self.assertTrue(store.withdrawal_pending())                            # fail closed
        self.assertEqual((store.get_withdrawal_marker(), store.get_local_cleanup_pending()), ((4, False), 4))
        self.assertFalse(store.is_unreadable(None))
        self.assertFalse(store.is_unreadable((4, False)))

    def test_unreadable_is_reported_even_when_nothing_was_stored(self):
        with fail_open():
            self.assertIs(store.get_withdrawal_marker(), store.UNREADABLE)
            self.assertTrue(store.withdrawal_pending())

    def test_clearing_calls_fail_without_removing_anything_when_unreadable(self):
        store.queue_withdrawal(4)
        with fail_read():
            self.assertFalse(store.clear_withdrawal_pending(4))
            self.assertFalse(store.clear_local_cleanup_pending(4))
            self.assertEqual(store.remove_local_consent_upto(4)[0], "failed")
        self.assertEqual((store.get_withdrawal_marker(), store.get_local_cleanup_pending()), ((4, False), 4))


class ReadFailuresPreservePending(Base):
    """SQLite open/read errors during retry never look like 'nothing pending' and never clear durable records."""

    def setUp(self):
        super().setUp()
        store.queue_withdrawal(3)
        store.set_consent(True, generation=3)                                           # local consent still to be cleaned up

    def intact(self):
        self.assertEqual((store.get_withdrawal_marker(), store.get_local_cleanup_pending()), ((3, False), 3))
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 3))

    def test_open_and_read_failures_during_retry_fail_closed(self):
        for ctx in (fail_open, fail_read):
            t = Recorder()
            with ctx():
                r = SH.retry_pending_withdrawal(transport=t)
            self.assertEqual(t.calls, [])                                               # nothing sent on unreadable state
            self.assertLessEqual({"complete": False, "server": "failed", "pending": True, "local_pending": True, "queued": True,
                                  "error": "storage_unreadable", "unresolved": "storage_unreadable"}.items(), r.items())
            self.intact()
        done = SH.retry_pending_withdrawal(transport=Recorder())
        self.assertEqual((done["complete"], store.get_withdrawal_marker(), store.get_local_cleanup_pending()), (True, None, None))
        self.assertFalse(store.get_consent()["granted"])

    def test_failure_after_remote_confirmation_never_reports_complete_and_keeps_the_marker(self):
        store.set_consent(False)
        store.clear_local_cleanup_pending(3)                                            # only the server half is outstanding
        patcher = fail_open()

        def tr(action, payload):
            patcher.start()                                                             # storage breaks right after the server answers
            return True, withdraw_reply(payload["p_generation"])
        try:
            r = SH.retry_pending_withdrawal(transport=tr)
        finally:
            patcher.stop()
        self.assertFalse(r["complete"])
        self.assertTrue(r["pending"])
        self.assertEqual(store.get_withdrawal_marker(), (3, False))

    def test_withdraw_consent_with_unreadable_storage_leaves_local_consent_and_records_alone(self):
        with fail_open():
            r = SH.withdraw_consent(transport=Recorder())
        self.assertFalse(r["complete"])
        self.assertEqual(r.get("error"), "local_cleanup_failed")
        self.intact()


class GenerationBounds(Base):
    """One generation rule everywhere: positive non-bool int <= 2**31 - 1."""
    VALID = (1, 2, 12345, MAX_GEN)
    INVALID = (MAX_GEN + 1, MAX_GEN + 2, 2 ** 40, True, False, 1.0, 3.0, float("nan"), "1", "3", "", 0, -1, -MAX_GEN, None, [1], {"g": 1})

    def test_valid_generation_boundaries(self):
        for g in self.VALID:
            self.assertTrue(store.valid_generation(g), repr(g))
        for g in self.INVALID:
            self.assertFalse(store.valid_generation(g), repr(g))

    def test_the_shared_module_uses_the_same_rule(self):
        for g in self.VALID + self.INVALID:
            self.assertEqual(SH._gen_ok(g), store.valid_generation(g), repr(g))

    def test_set_consent_rejects_invalid_generations_before_recording_anything(self):
        for g in self.INVALID[:-3]:
            self.assertFalse(store.set_consent(True, generation=g), repr(g))
            self.assertFalse(store.get_consent()["granted"], repr(g))
        self.assertEqual(store.get_consent()["generation"], 0)

    def test_set_consent_boundaries_are_stored(self):
        for g in (1, MAX_GEN):
            self.assertTrue(store.set_consent(True, generation=g))
            self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, g))
        store.set_consent(False)
        self.assertTrue(store.set_consent(True))                                        # no generation given: unknown, still allowed
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 0))

    def test_an_invalid_generation_does_not_disturb_an_existing_consent(self):
        store.set_consent(True, generation=5)
        before = store.get_consent()
        for g in (MAX_GEN + 1, True, 0, -1, 2.0, "5"):
            self.assertFalse(store.set_consent(True, generation=g), repr(g))
        self.assertEqual(store.get_consent(), before)

    def test_set_consent_generation_bounds(self):
        store.set_consent(True, generation=5)
        for g in (MAX_GEN + 1, True, False, 0, -1, 2.0, "6", None):
            self.assertFalse(store.set_consent_generation(g), repr(g))
            self.assertEqual(store.get_consent()["generation"], 5, repr(g))
        for g in (1, MAX_GEN):
            self.assertTrue(store.set_consent_generation(g))
            self.assertEqual(store.get_consent()["generation"], g)

    def test_grant_reply_generation_bounds(self):
        for g in (MAX_GEN + 1, 2 ** 40, True, 0, -1, 1.0, "3"):
            r = SH.grant_consent(transport=Recorder(data=_grant_reply(g)))
            self.assertEqual((r["ok"], r["error"], r["remote_consent"]), (False, "invalid_response", "unknown"), repr(g))
            self.assertFalse(store.get_consent()["granted"], repr(g))                   # rejected BEFORE any local consent is recorded
            self.assertIsNone(store.get_withdrawal_marker(), repr(g))
        for g in (1, MAX_GEN):
            r = SH.grant_consent(transport=Recorder(data=_grant_reply(g)))
            self.assertEqual((r["ok"], r["generation"]), (True, g))
            self.assertEqual(store.get_consent()["generation"], g)
            store.set_consent(False)

    def test_marker_generation_bounds(self):
        for g, want in ((1, (1, False)), (MAX_GEN, (MAX_GEN, False)), (MAX_GEN + 1, (0, True)), (True, (0, True)), (1.0, (0, True)),
                        ("3", (0, True)), (0, (0, True)), (-1, (0, True))):
            store.set_withdrawal_pending(False)
            self.assertTrue(store.set_withdrawal_pending(True, g))
            self.assertEqual(store.get_withdrawal_marker(), want, repr(g))
        self.assertEqual(store.parse_marker("gen:%d|unk:0|2026-11-29 12:00:00" % MAX_GEN), (MAX_GEN, False))
        self.assertEqual(store.parse_marker("gen:%d|unk:0|2026-11-29 12:00:00" % (MAX_GEN + 1)), (0, True))

    def test_compensation_ignores_a_revoke_reply_with_an_out_of_range_generation(self):
        t = CompensationApplied.seq(self, (True, _grant_reply(7)), (True, {"granted": False, "generation": MAX_GEN + 1, "applied": True}))
        with mock.patch.object(store, "set_consent", return_value=False):
            r = SH.grant_consent(transport=t)
        self.assertEqual(r["remote_consent"], "pending_withdrawal")

    def test_local_cleanup_with_an_out_of_range_bound_only_covers_unknown_generation(self):
        store.set_consent(True, generation=5)
        self.assertEqual(store.remove_local_consent_upto(MAX_GEN + 1), ("preserved_newer", 5))
        self.assertEqual(store.remove_local_consent_upto(True), ("preserved_newer", 5))
        self.assertTrue(store.get_consent()["granted"])


class Phase7Regression(Base):
    """Named regression coverage for the final correction pass."""
    seq = CompensationApplied.seq
    G = CompensationApplied.G
    grant_with_failed_local_save = CompensationApplied.grant_with_failed_local_save

    def test_1_unknown_generation_withdrawal_never_sends_unconditional_revoke(self):
        srv = WithdrawServer(current=3, granted=True, contributions={1, 2, 3})
        store.set_consent(True)                                                          # generation unknown
        SH.withdraw_consent(transport=srv)
        store.set_withdrawal_pending(True)
        SH.retry_pending_withdrawal(transport=srv)
        failing = Recorder(ok=False, data="unavailable")
        store.set_consent(True)
        SH.withdraw_consent(transport=failing)
        SH.retry_pending_withdrawal(transport=failing)
        for calls in (srv.calls, failing.calls):
            self.assertTrue(calls)
            for action, payload in calls:
                self.assertEqual((action, payload), ("withdraw", {"p_generation": None}))       # never a consent revoke / generation 0 / missing key
        self.assertTrue(srv.granted)

    def test_2_unknown_generation_active_consent_is_preserved_when_the_server_says_so(self):
        srv = WithdrawServer(current=4, granted=True, contributions={3, 4})
        store.set_consent(True)
        r = SH.withdraw_consent(transport=srv)
        self.assertTrue(srv.granted)
        self.assertEqual((r["server"], r["complete"], r["unresolved"], r["preserved_generation"]), ("ok", False, "active_consent_preserved", 4))
        self.assertEqual(srv.contrib, {4})
        self.assertIsNone(store.get_withdrawal_marker())                                  # a VALID reply confirmed the (older-periods) withdrawal
        # an unverifiable claim of 'preserved' is not accepted as confirmation
        store.set_consent(True)
        r = SH.withdraw_consent(transport=Raw({"active_consent_preserved": True, "current_generation": 4}))
        self.assertEqual((r["server"], r["complete"], r["unresolved"]), ("failed", False, "active_consent_unverified"))
        self.assertEqual(store.get_withdrawal_marker(), (0, True))

    def test_3_compensation_is_revoked_only_when_applied_is_true(self):
        r, _ = self.grant_with_failed_local_save((True, {"granted": False, "generation": 7, "applied": True}))
        self.assertEqual(r["remote_consent"], "revoked")
        store.set_withdrawal_pending(False)
        for applied in (False, None, "true", "True", 1, 0, [], {}):
            reply = (True, {"granted": False, "generation": 7, "applied": applied})
            r, _ = self.grant_with_failed_local_save(reply)
            self.assertNotEqual(r["remote_consent"], "revoked", repr(applied))
            self.assertEqual(r["remote_consent"], "pending_withdrawal", repr(applied))
            self.assertEqual(store.get_withdrawal_marker(), (7, False), repr(applied))
            store.set_withdrawal_pending(False)

    def test_4_local_cleanup_failure_preserves_durable_retry_state(self):
        store.set_consent(True, generation=3)
        with mock.patch.object(store, "remove_local_consent_upto", return_value=("failed", 0)):
            r = SH.withdraw_consent(transport=Recorder())
        self.assertEqual((r["complete"], r["server"], r["local_pending"], r["pending"]), (False, "ok", True, True))
        self.assertEqual((store.get_withdrawal_marker(), store.get_local_cleanup_pending()), ((3, False), 3))
        self.assertTrue(store.get_consent()["granted"])
        done = SH.retry_pending_withdrawal(transport=Recorder())
        self.assertEqual((done["complete"], store.get_withdrawal_marker(), store.get_local_cleanup_pending()), (True, None, None))
        self.assertFalse(store.get_consent()["granted"])

    def test_5_a_newer_local_consent_is_never_deleted_by_an_older_cleanup(self):
        store.set_consent(True, generation=5)
        self.assertEqual(store.remove_local_consent_upto(3), ("preserved_newer", 5))
        self.assertEqual(store.remove_local_consent_upto(4), ("preserved_newer", 5))
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 5))
        store.queue_withdrawal(3)
        r = SH.retry_pending_withdrawal(transport=Recorder())
        self.assertEqual((r["complete"], r["local_preserved_generation"]), (True, 5))
        self.assertEqual((store.get_consent()["granted"], store.get_consent()["generation"]), (True, 5))
        self.assertIsNone(store.get_local_cleanup_pending())
        self.assertEqual(store.remove_local_consent_upto(5), ("removed", 5))             # the period itself IS removable

    def test_8_grant_responses_fail_closed(self):
        bad = [{"granted": True, "generation": MAX_GEN + 1, "applied": True}, {"granted": True, "generation": 3, "applied": False},
               {"granted": False, "generation": 3, "applied": True}, {"granted": True, "generation": True, "applied": True},
               {"granted": True, "generation": 3.0, "applied": True}, {"generation": 3, "applied": True}, {}, None, "ok", []]
        for reply in bad:
            r = SH.grant_consent(transport=Raw(reply))
            self.assertEqual((r["ok"], r["error"]), (False, "invalid_response"), repr(reply))
            self.assertFalse(store.get_consent()["granted"], repr(reply))
            self.assertIsNone(store.get_withdrawal_marker(), repr(reply))


class StrictFakeDoubles(Base):
    """Successful fake withdrawals must satisfy the SAME schema as production replies; malformed ones still keep the retry marker."""

    def test_every_success_double_satisfies_the_strict_schema(self):
        for g in (None, 1, 3, MAX_GEN):
            info = SH._withdraw_info(g, withdraw_reply(g))
            self.assertEqual((info["valid"], info["verified"]), (True, True), repr(g))
        bt = BlockingTransport()
        bt.release.set()
        for g in (None, 3, MAX_GEN):
            ok, data = bt("withdraw", {"p_generation": g})
            self.assertTrue(ok)
            self.assertTrue(SH._withdraw_info(g, data)["valid"], repr(g))
        for g in (None, 3):
            ok, data = Recorder()("withdraw", {"p_generation": g})
            self.assertTrue(ok and SH._withdraw_info(g, data)["valid"], repr(g))
        for cur, granted in ((1, True), (3, True), (3, False)):
            for g in (None, 2, 3, 5):
                srv = WithdrawServer(current=cur, granted=granted)
                ok, data = srv("withdraw", {"p_generation": g})
                self.assertTrue(ok and SH._withdraw_info(g, data)["valid"], (cur, granted, g, data))

    def test_blocking_transport_withdrawal_completes_with_a_valid_reply(self):
        store.set_withdrawal_pending(True, 3)
        bt = BlockingTransport()
        bt.release.set()
        r = SH.retry_pending_withdrawal(transport=bt)
        self.assertLessEqual({"server": "ok", "pending": False, "complete": True}.items(), r.items())
        self.assertIsNone(store.get_withdrawal_marker())

    def test_known_then_unknown_marker_proceeds_to_the_unknown_call_only_after_a_valid_known_reply(self):
        store.set_withdrawal_pending(True)
        store.set_withdrawal_pending(True, 4)
        calls = []

        def tr(action, payload):
            calls.append(payload["p_generation"])
            g = payload["p_generation"]
            return True, withdraw_reply(g)
        r = SH.retry_pending_withdrawal(transport=tr)
        self.assertEqual(calls, [4, None])
        self.assertEqual((r["server"], r["complete"]), ("ok", True))
        self.assertIsNone(store.get_withdrawal_marker())

    def test_durable_withdrawal_with_a_valid_reply_clears_and_with_an_empty_reply_does_not(self):
        store.set_consent(True, generation=2)
        r = SH.withdraw_consent(transport=lambda a, p: (True, withdraw_reply(p["p_generation"])))
        self.assertEqual((r["server"], r["complete"], store.get_withdrawal_marker()), ("ok", True, None))
        store.set_consent(True, generation=2)
        r = SH.withdraw_consent(transport=lambda a, p: (True, {}))
        self.assertEqual((r["server"], r["complete"], store.get_withdrawal_marker()), ("failed", False, (2, False)))

    def test_every_single_field_corruption_of_a_valid_reply_keeps_the_marker(self):
        for g, marker in ((4, (4, False)), (None, (0, True))):
            good = withdraw_reply(g)
            mutants = []
            for k in good:
                m = dict(good)
                del m[k]
                mutants.append(m)                                              # missing field
                for bad in ("x", None, 1.5, [1]):
                    mutants.append(dict(good, **{k: bad}))                     # wrong type
            mutants += [dict(good, withdrawn_up_to=good["withdrawn_up_to"] + 1),            # mismatched generation
                        dict(good, active_consent_preserved=True, consent_revoked=True), {}]    # contradictory flags, empty reply
            for m in mutants:
                store.set_withdrawal_pending(True, g or 0)
                r = SH.retry_pending_withdrawal(transport=Raw(m))
                self.assertFalse(r["complete"], (g, m))
                self.assertEqual(r["server"], "failed", (g, m))
                self.assertEqual(store.get_withdrawal_marker(), marker, (g, m))
            store.set_withdrawal_pending(False)


if __name__ == "__main__":
    unittest.main()
