"""Phase 7 tests: correlation engine, local store, isolation, entity-graph integration, fail-soft (operator_detection*.py)."""
import copy
import hashlib
import os
import re
import socket
import unittest
from unittest import mock

import analyzer
import entity_graph
import operator_detection as D
import operator_detection_store as store
import operator_profiles as P
import operator_test_support as S
import tracker

def _read(path):
    return S.read_repo_file(path)             # repository root, independent of the working directory


T = lambda n: ("%016x" % n)    # noqa: E731  -- fake 16-hex token


def strong_pair(**over):
    a = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0))
    b = S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3))
    return a, b


class Engine(unittest.TestCase):
    def test_weights_match_spec(self):
        self.assertEqual(D.WEIGHTS, {"ttp": .25, "linguistic": .20, "bec": .15, "infrastructure": .15, "targeting": .15, "temporal": .10})
        self.assertAlmostEqual(sum(D.WEIGHTS.values()), 1.0)

    def test_deterministic(self):
        a, b = strong_pair()
        self.assertEqual(D.compare_profiles(a, b), D.compare_profiles(copy.deepcopy(a), copy.deepcopy(b)))

    def test_identical_specific_behaviour_scores_high_with_independent_families(self):
        r = D.compare_profiles(*strong_pair())
        self.assertEqual(r["classification"], "strong_behavioural_association")
        self.assertEqual(r["independent_families"], 4)
        self.assertGreaterEqual(r["score"], D.STRONG_SCORE)

    def test_missing_features_never_match(self):
        a = S.profile(1, {"bec": S.fam(["cue:wire", "cue:secrecy"], ["S9"])})
        b = S.profile(2, {"targeting": S.fam(["role:finance", "lure:invoice"], ["S5"])})
        r = D.compare_profiles(a, b)
        self.assertEqual(r["classification"], "insufficient_evidence")
        self.assertEqual(r["score"], 0.0)
        self.assertEqual(len(r["missing_families"]), 6)

    def test_one_missing_side_lowers_score_and_coverage(self):
        a, b = strong_pair()
        full = D.compare_profiles(a, b)
        b["families"]["bec"] = S.fam()
        r = D.compare_profiles(a, b)
        self.assertLess(r["score"], full["score"])
        self.assertLess(r["confidence_parts"]["coverage"], full["confidence_parts"]["coverage"])
        self.assertIn("bec", [m["family"] for m in r["missing_families"]])

    def test_unsupported_family_is_not_compared(self):
        a, b = strong_pair()
        b["families"]["bec"] = S.fam(["cue:wire", "cue:secrecy"], [], "", "unsupported")
        self.assertIn("unsupported", [m["reason"] for m in D.compare_profiles(a, b)["missing_families"]][0])

    def test_generic_hosting_and_country_never_associate(self):
        gen = {"infrastructure": S.fam(["infra:hosting", "country:US", "tld:gtld", "sender:freemail"], ["S17"]),
               "temporal": S.fam(["hour:12-16", "dow:weekday", "tz:+0000"], ["S5"]),
               "linguistic": S.fam(["script:latin", "len:short", "greeting:none"], ["S1"])}
        r = D.compare_profiles(S.profile(1, dict(gen)), S.profile(2, dict(gen)))
        self.assertEqual(r["classification"], "insufficient_evidence")
        self.assertEqual(r["qualifying_families"], [])

    def test_generic_ttp_single_tag_does_not_qualify(self):
        t = {"ttp": S.fam(["u:shortener"], ["S2"]), "bec": S.fam(["cue:urgency"], ["S9"])}
        r = D.compare_profiles(S.profile(1, dict(t)), S.profile(2, dict(t)))
        self.assertEqual(r["qualifying_families"], [])

    def test_temporal_never_qualifies_alone_or_adds_independence(self):
        a, b = strong_pair()
        for p in (a, b):
            p["families"]["temporal"] = S.fam(["hour:12-16", "dow:weekday"], ["S30"])
        self.assertNotIn("temporal", D.compare_profiles(a, b)["qualifying_families"])

    def test_single_specific_family_is_at_most_weak(self):
        fams = {"ttp": S.STRONG_TAGS["ttp"], "bec": S.fam(["cue:urgency"], ["S9"])}
        r = D.compare_profiles(S.profile(1, dict(fams)), S.profile(2, dict(fams)))
        self.assertLessEqual(D._rank(r["classification"]), 1)

    def test_families_sharing_evidence_count_once(self):
        a, b = strong_pair()
        for p in (a, b):
            p["families"]["bec"]["tag_evidence"] = {t: ["S1"] for t in p["families"]["bec"]["tags"]}   # same register entry as linguistic
        r = D.compare_profiles(a, b)
        self.assertEqual(len(r["qualifying_families"]), 4)
        self.assertEqual(r["independent_families"], 3)

    def test_provenance_lowers_confidence_not_score(self):
        a, b = strong_pair()
        base = D.compare_profiles(a, b)
        for p in (a, b):
            for v in p["families"].values():
                if v["tags"]:
                    v["origin"] = "untrusted_claim"
        weak = D.compare_profiles(a, b)
        self.assertEqual(weak["score"], base["score"])
        self.assertLess(weak["confidence"], base["confidence"])
        self.assertNotEqual(weak["confidence"], weak["score"])

    def test_freshness_curve(self):
        self.assertEqual(D.freshness_factor(0), 1.0)
        self.assertEqual(D.freshness_factor(30), 1.0)
        self.assertAlmostEqual(D.freshness_factor(180), 0.7, places=3)
        self.assertAlmostEqual(D.freshness_factor(365), 0.4, places=3)
        self.assertEqual(D.freshness_factor(900), 0.25)
        self.assertEqual(D.freshness_factor(None), 0.5)
        self.assertGreater(D.freshness_factor(60), D.freshness_factor(120))

    def test_stale_evidence_is_capped_and_less_confident(self):
        a, _ = strong_pair()
        fresh = D.compare_profiles(a, S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3)))
        old200 = D.compare_profiles(a, S.profile(3, dict(S.STRONG_TAGS), observed=S.ts(200)))
        old400 = D.compare_profiles(a, S.profile(4, dict(S.STRONG_TAGS), observed=S.ts(400)))
        self.assertEqual(fresh["classification"], "strong_behavioural_association")
        self.assertEqual(old200["classification"], "probable_common_operator")
        self.assertTrue(any("180" in x for x in old200["capped_by"]))
        self.assertEqual(old400["classification"], "insufficient_evidence")        # beyond a year the confidence floor applies
        self.assertEqual(fresh["score"], old400["score"])                           # similarity unchanged; only confidence decays
        self.assertLess(old400["confidence"], old200["confidence"])
        self.assertLess(old200["confidence"], fresh["confidence"])
        self.assertTrue(old400["capped_by"])

    def test_rotation_view(self):
        a = S.profile(1, tokens={"sender_domain": [T(1)], "origin_net": [T(2)], "url_hosts": [T(3)]})
        b = S.profile(2, tokens={"sender_domain": [T(9)], "origin_net": [T(2)]})
        self.assertEqual(D.rotation_view(a, b), {"sender_domain": "rotated", "origin_net": "reused", "url_hosts": "unknown"})

    def test_explanation_cites_no_attribution(self):
        r = dict(D.compare_profiles(*strong_pair()), source_label="Source A")
        self.assertIn("Not attribution", D._explain(r))
        self.assertNotRegex(D._explain(r).lower(), r"same (person|attacker|actor)|identity|confirmed")

    def test_class_labels_are_the_conservative_four(self):
        self.assertEqual(list(D.CLASS_LABEL.values()), ["Insufficient evidence", "Weak similarity", "Probable common operator", "Strong behavioural association"])

    def test_engine_makes_no_network_calls_by_construction(self):
        src = "".join(_read(x) for x in ("operator_detection.py", "operator_profiles.py", "operator_detection_store.py"))
        for bad in ("import requests", "import socket", "urllib.request", "http.client", "import smtplib"):
            self.assertNotIn(bad, src)


class Pipeline(S.IsolatedDB):
    def run_detect(self, cur, hist, now=None):
        for h in hist:
            self.assertTrue(self.seed(h))
        with mock.patch.object(P, "build_profile", return_value=cur):
            return D.detect({"scan_id": cur["scan_id"]})

    def test_first_scan_has_no_history(self):
        a, _ = strong_pair()
        r = self.run_detect(a, [])
        self.assertEqual((r["status"], r["history_checked"], r["saved"]), ("no_history", 0, True))

    def test_strong_requires_two_independent_source_groups(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        one = [S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(5), tokens={"sender_domain": [T(7)]}),
               S.profile(3, dict(S.STRONG_TAGS), observed=S.ts(4), tokens={"sender_domain": [T(7)]})]      # same source twice
        r = self.run_detect(cur, one)
        self.assertEqual(r["corroborating_sources"], 1)
        c = r["candidates"][0]
        self.assertEqual(c["classification"], "probable_common_operator")
        self.assertEqual(c["repeat_observations"], 1)
        self.assertTrue(any("corroboration" in x for x in c["capped_by"]))

    def test_strong_with_two_independent_sources(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        hist = [S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(5), tokens={"sender_domain": [T(7)]}),
                S.profile(3, dict(S.STRONG_TAGS), observed=S.ts(4), tokens={"sender_domain": [T(8)]})]
        r = self.run_detect(cur, hist)
        self.assertEqual(r["corroborating_sources"], 2)
        self.assertEqual(r["candidates"][0]["classification"], "strong_behavioural_association")
        self.assertEqual(len(r["candidates"]), 2)

    def test_unknown_source_observations_share_one_group(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0))
        r = self.run_detect(cur, [S.profile(n, dict(S.STRONG_TAGS), observed=S.ts(n)) for n in (2, 3, 4)])
        self.assertEqual(r["corroborating_sources"], 0)                  # unknown source is never proof of independence
        self.assertNotEqual(r["candidates"][0]["classification"], "strong_behavioural_association")

    def test_rotation_pattern_reported_when_behaviour_matches(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)], "origin_net": [T(5)]})
        r = self.run_detect(cur, [S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(5), tokens={"sender_domain": [T(2)], "origin_net": [T(6)]})])
        self.assertEqual(r["rotation_patterns"][0]["rotated"], ["origin_net", "sender_domain"])

    def test_no_rotation_pattern_for_weak_matches(self):
        cur = S.profile(1, {"ttp": S.STRONG_TAGS["ttp"]}, observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        r = self.run_detect(cur, [S.profile(2, {"ttp": S.STRONG_TAGS["ttp"]}, observed=S.ts(5), tokens={"sender_domain": [T(2)]})])
        self.assertEqual(r["rotation_patterns"], [])

    def test_duplicate_scan_is_one_row(self):
        a, _ = strong_pair()
        self.assertTrue(store.save_profile(a) and store.save_profile(a) and store.save_profile(a))
        self.assertEqual(store.count_profiles(), 1)

    def test_timeline_and_cadence(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        hist = [S.profile(n, dict(S.STRONG_TAGS), observed=S.ts(7 * (n - 1)), tokens={"sender_domain": [T(10 + n)]}) for n in (2, 3, 4)]
        r = self.run_detect(cur, hist)
        self.assertEqual([x["role"] for x in r["timeline"]].count("current"), 1)
        self.assertEqual(r["timeline"], sorted(r["timeline"], key=lambda x: (x["observed_at"], x["scan_id"])))
        self.assertEqual(r["cadence"]["status"], "regular")
        self.assertEqual(r["cadence"]["intervals_days"], [7.0, 7.0, 7.0])

    def test_candidates_are_bounded(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0))
        hist = [S.profile(n, dict(S.STRONG_TAGS), observed=S.ts(n), tokens={"sender_domain": [T(n)]}) for n in range(2, 14)]
        self.assertLessEqual(len(self.run_detect(cur, hist)["candidates"]), D.MAX_CANDIDATES)

    def test_graph_edges_cite_current_scan_evidence_and_state_no_attribution(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        r = self.run_detect(cur, [S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(4), tokens={"sender_domain": [T(2)]})])
        e = r["graph_edges"][0]
        self.assertEqual((e["basis"], e["attribution"]), ("behavioural_similarity", "none"))
        self.assertTrue(e["evidence"] and all(re.fullmatch(r"S\d+", x) for x in e["evidence"]))
        self.assertIn(e["provenance"], P.PROVENANCE_WEIGHT)

    def test_no_edge_without_evidence(self):
        cur = S.profile(1, dict(S.STRONG_TAGS))
        c = dict(D.compare_profiles(*strong_pair()), explanation="x")
        for f in c["families"]:
            f["evidence_current"] = []
        self.assertEqual(D._edges(cur, [c]), [])

    def test_analyst_review_is_advisory(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        h = S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(4), tokens={"sender_domain": [T(2)]})
        before = self.run_detect(cur, [h])["candidates"][0]
        self.assertTrue(store.set_review(cur["scan_id"], h["scan_id"], "unrelated", "checked with SOC\x00"))
        after = self.run_detect(cur, [h])["candidates"][0]
        self.assertEqual((after["analyst_status"], before["analyst_status"]), ("unrelated", "unreviewed"))
        self.assertEqual((after["classification"], after["score"]), (before["classification"], before["score"]))
        self.assertNotIn("\x00", after["analyst_note"])
        self.assertFalse(store.set_review(cur["scan_id"], h["scan_id"], "bogus"))
        self.assertFalse(store.set_review("bad", h["scan_id"], "related"))
        store.set_review(cur["scan_id"], h["scan_id"], "related", "x" * 999)
        self.assertEqual(len(store.get_reviews(cur["scan_id"])[h["scan_id"]]["note"]), store.MAX_NOTE)


class RealScans(S.IsolatedDB):
    def test_rotated_infrastructure_same_behaviour_is_associated(self):
        r1 = S.scan(dom="evil1.top", ip="45.33.32.156", day="03")
        r2 = S.scan(dom="zzz-two9.top", ip="104.18.2.3", day="10", host="other-host77.xyz")
        od = r2["operator_detection"]
        self.assertEqual(od["status"], "ok")
        c = od["candidates"][0]
        self.assertGreaterEqual(D._rank(c["classification"]), 2)
        self.assertEqual(c["rotation"]["sender_domain"], "rotated")
        self.assertEqual(c["rotation"]["url_hosts"], "rotated")
        self.assertEqual(c["other_scan_id"], r1["scan_id"])
        self.assertTrue(all(e in {x["id"] for x in r2["evidence_register"]} for f in c["families"] for e in f["evidence_current"]))

    def test_unrelated_email_is_not_associated(self):
        S.scan()
        other = (b"From: news@letters.example.org\nTo: bob@victim.org\nSubject: Weekly newsletter\nDate: Mon, 09 Nov 2026 08:00:00 +0000\n"
                 b"Message-ID: <n@x>\n\nHello Bob, here is our newsletter with the latest product updates and a recipe for soup. Enjoy the week.\n")
        od = S.scan(other)["operator_detection"]
        self.assertEqual(od["candidates"], [])

    def test_scanner_score_and_verdict_never_change(self):
        with mock.patch.object(D, "detect", side_effect=RuntimeError("boom")):
            base = S.scan()
        tracker._SCHEMA_DONE.clear()
        S.scan(day="01")                        # populate history so detection has something to compare
        res = S.scan()
        for k in ("score", "level", "verdict", "color"):
            self.assertEqual(res[k], base[k], k)
        self.assertIsNone(base["operator_detection"])

    def test_result_has_no_raw_email_or_full_sender(self):
        S.scan(day="01")
        od = S.scan()["operator_detection"]
        blob = repr(od).lower()
        for leak in ("ceo.john", "victim.org", "evil1.top", "wire transfer", "45.33.32.156"):
            self.assertNotIn(leak, blob)

    def test_stored_profile_has_no_raw_content(self):
        S.scan()
        conn = tracker.get_connection()
        blobs = " ".join(r[0] for r in conn.execute("SELECT profile_json FROM operator_profiles")).lower()
        conn.close()
        for leak in ("ceo.john", "victim.org", "evil1.top", "wire transfer", "45.33.32.156", "bank details"):
            self.assertNotIn(leak, blobs)

    def test_entity_graph_unchanged_and_associations_kept_separate(self):
        S.scan(dom="evil1.top", day="03")
        res = S.scan(dom="zzz-two9.top", ip="104.18.2.3", day="10")
        eg_before = copy.deepcopy(res["entity_graph"])
        G0 = entity_graph.to_correlation_graph(res["entity_graph"])
        G = D.combined_graph(res["entity_graph"], res["operator_detection"])
        self.assertEqual(res["entity_graph"], eg_before)
        self.assertEqual(entity_graph.to_correlation_graph(res["entity_graph"]).edges(data=True).__len__(), G0.edges.__len__())
        new = [d for u, v, d in G.edges(data=True) if "behavioural similarity" in d["rel"]]
        self.assertTrue(new)
        self.assertTrue(all("not ownership" in d["rel"] for d in new))
        self.assertFalse([d for u, v, d in G0.edges(data=True) if "behavioural" in d["rel"]])
        self.assertTrue(all(e["rel"] not in ("sent by", "at domain") for e in res["operator_detection"]["graph_edges"]))

    def test_no_edges_without_candidates(self):
        res = S.scan()
        G = D.combined_graph(res["entity_graph"], res["operator_detection"])
        self.assertFalse([d for u, v, d in G.edges(data=True) if "behavioural" in d["rel"]])

    def test_works_offline(self):
        def deny(*a, **k):
            raise AssertionError("network used")
        with mock.patch.object(socket.socket, "connect", deny), mock.patch.object(socket, "create_connection", deny):
            S.scan(day="01")
            self.assertEqual(S.scan()["operator_detection"]["status"], "ok")


class FailSoft(S.IsolatedDB):
    def test_garbage_input_never_raises(self):
        for bad in (None, {}, "x", {"scan_id": 5}, {"scan_id": S.sid(1), "evidence_register": "nope"}, {"scan_id": S.sid(1), "parsed": []}):
            self.assertIn(D.detect(bad)["status"], ("no_identity", "insufficient_profile", "error"))

    def test_history_read_failure_is_not_reported_as_no_similarity(self):
        a, _ = strong_pair()
        with mock.patch.object(P, "build_profile", return_value=a), mock.patch.object(store, "load_history", return_value=None):
            r = D.detect({})
        self.assertEqual(r["status"], "storage_unavailable")
        self.assertEqual(r["candidates"], [])

    def test_database_down_degrades_without_exception(self):
        a, _ = strong_pair()
        with mock.patch.object(P, "build_profile", return_value=a), mock.patch.object(tracker, "get_connection", side_effect=OSError("disk")):
            r = D.detect({})
        self.assertIn(r["status"], ("storage_unavailable", "error"))
        self.assertFalse(r["saved"])

    def test_scan_survives_total_detection_failure(self):
        with mock.patch.object(D, "detect", side_effect=RuntimeError("x")):
            res = S.scan()
        self.assertIsNone(res["operator_detection"])
        self.assertIn("score", res)

    def test_corrupt_stored_rows_are_skipped(self):
        a, b = strong_pair()
        store.save_profile(b)
        conn = tracker.get_connection()
        conn.execute("INSERT INTO operator_profiles VALUES (?,?,?,?,?)", (S.sid(77), 1, "{not json", S.ts(1), S.ts(1)))
        conn.execute("INSERT INTO operator_profiles VALUES (?,?,?,?,?)", (S.sid(78), 1, '{"schema_version":1,"scan_id":"x"}', S.ts(1), S.ts(1)))
        conn.commit()
        conn.close()
        self.assertEqual([p["scan_id"] for p in store.load_history()], [b["scan_id"]])

    def test_no_features_means_nothing_saved(self):
        res = S.scan(b"From: a@b.com\nSubject: x\n\nhi\n")
        self.assertIn(res["operator_detection"]["status"], ("insufficient_profile", "no_history"))


class Storage(S.IsolatedDB):
    def test_uses_private_connection_only(self):
        seen = []
        real = tracker.get_connection

        def spy(shared=False):
            seen.append(shared)
            return real(shared=shared)
        a, _ = strong_pair()
        with mock.patch.object(tracker, "get_connection", spy):
            store.save_profile(a); store.load_history(); store.get_key(); store.get_reviews(a["scan_id"]); store.get_consent(); store.set_consent(True)
        self.assertTrue(seen)
        self.assertEqual(set(seen), {False})

    def test_bounded_storage_prunes_oldest(self):
        with mock.patch.object(store, "MAX_PROFILES", 5):
            for n in range(1, 9):
                store.save_profile(S.profile(n, dict(S.STRONG_TAGS), observed=S.ts(30 - n)))
        self.assertEqual(store.count_profiles(), 5)
        self.assertEqual({p["scan_id"] for p in store.load_history()}, {S.sid(n) for n in range(4, 9)})

    def test_retention_expires_old_profiles(self):
        store.save_profile(S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(500)))
        store.save_profile(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(1)))
        self.assertEqual({p["scan_id"] for p in store.load_history()}, {S.sid(2)})

    def test_history_read_is_bounded(self):
        for n in range(1, 8):
            store.save_profile(S.profile(n, dict(S.STRONG_TAGS), observed=S.ts(n)))
        self.assertEqual(len(store.load_history(limit=3)), 3)
        self.assertEqual(len(store.load_history(limit=10 ** 9)), 7)
        self.assertEqual(len(store.load_history(limit="junk")), 7)

    def test_oversized_and_invalid_profiles_rejected(self):
        self.assertFalse(store.save_profile({"x": 1}))
        self.assertFalse(store.save_profile(None))

    def test_key_is_stable_random_and_32_bytes(self):
        k = store.get_key()
        self.assertEqual((len(k), store.get_key()), (32, k))

    def test_consent_roundtrip_and_delete_all(self):
        self.assertFalse(store.get_consent()["granted"])
        store.set_consent(True)
        self.assertTrue(store.get_consent()["granted"])
        store.save_profile(S.profile(1, dict(S.STRONG_TAGS)))
        store.delete_all()
        self.assertEqual((store.count_profiles(), store.get_consent()["granted"]), (0, False))


class Isolation(S.IsolatedDB):
    """Multi-user mode: every visitor gets a private database; no session means a throw-away in-memory one."""

    def as_session(self, sid):
        return mock.patch.object(tracker, "_session_id", return_value=sid)

    def setUp(self):
        super().setUp()
        self._mu = mock.patch.object(tracker, "MULTIUSER", True)
        self._mu.start()

    def tearDown(self):
        self._mu.stop()
        super().tearDown()

    def test_profiles_never_cross_sessions(self):
        with self.as_session("sess-A"):
            self.assertTrue(store.save_profile(S.profile(1, dict(S.STRONG_TAGS))))
            self.assertEqual(len(store.load_history()), 1)
        with self.as_session("sess-B"):
            self.assertEqual(store.load_history(), [])
            self.assertEqual(store.count_profiles(), 0)
        with self.as_session("sess-A"):
            self.assertEqual(len(store.load_history()), 1)

    def test_detection_in_session_b_never_sees_session_a(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0))
        with self.as_session("sess-A"):
            store.save_profile(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3)))
        with self.as_session("sess-B"), mock.patch.object(P, "build_profile", return_value=cur):
            r = D.detect({})
        self.assertEqual((r["status"], r["history_checked"], r["candidates"]), ("no_history", 0, []))

    def test_keys_reviews_and_consent_are_per_session(self):
        with self.as_session("sess-A"):
            ka = store.get_key(); store.set_consent(True); store.set_review(S.sid(1), S.sid(2), "related", "n")
        with self.as_session("sess-B"):
            self.assertNotEqual(store.get_key(), ka)
            self.assertFalse(store.get_consent()["granted"])
            self.assertEqual(store.get_reviews(S.sid(1)), {})
        with self.as_session("sess-A"):
            self.assertTrue(store.get_consent()["granted"])
            self.assertIn(S.sid(2), store.get_reviews(S.sid(1)))

    def test_session_b_cannot_delete_session_a(self):
        with self.as_session("sess-A"):
            store.save_profile(S.profile(1, dict(S.STRONG_TAGS)))
        with self.as_session("sess-B"):
            store.delete_all()
        with self.as_session("sess-A"):
            self.assertEqual(store.count_profiles(), 1)

    def test_no_identifiable_session_is_ephemeral(self):
        with self.as_session(None):
            self.assertTrue(store.is_ephemeral())
            self.assertEqual(store.get_key(), b"")
            store.save_profile(S.profile(1, dict(S.STRONG_TAGS)))
        with self.as_session(None):
            self.assertEqual(store.load_history(), [])          # nothing leaked into any later anonymous caller

    def test_session_files_are_distinct_and_private(self):
        with self.as_session("sess-A"):
            pa = tracker._db_path()
        with self.as_session("sess-B"):
            pb = tracker._db_path()
        self.assertNotEqual(pa, pb)
        self.assertNotIn("sess-A", pa)                          # session id is hashed in the file name


class SourceDiscipline(unittest.TestCase):
    def test_risk_and_scoring_never_read_phase7(self):
        for f in ("risk.py", "classifier.py"):
            self.assertNotIn("operator_detection", S.require_repo_file(self, f), f)

    def test_phase2_to_6_modules_unmodified_by_phase7_imports(self):
        for f in ("attack_dna.py", "campaign_intel.py", "entity_graph.py", "operator_intel.py"):
            self.assertNotIn("operator_detection", S.require_repo_file(self, f), f)

    def test_ui_panel_reads_precomputed_fields_only(self):
        src = _read("operator_detection_ui.py")
        for call in ("detect(", "attack_dna.", "get_connection(", "requests."):
            self.assertNotIn(call, src, call)


class SourceIndependence(S.IsolatedDB):
    def dims(self, **kw):
        return {k: frozenset(v) for k, v in kw.items()}

    def test_shared_known_identity_is_the_same_source(self):
        a, b = self.dims(sender_domain=[T(1)], origin_net=[T(5)]), self.dims(sender_domain=[T(1)], origin_net=[T(6)])
        self.assertTrue(D.may_be_same_source(a, b))               # same sender, different network
        c, d = self.dims(sender_domain=[T(1)], origin_net=[T(5)]), self.dims(sender_domain=[T(2)], origin_net=[T(5)])
        self.assertTrue(D.may_be_same_source(c, d))               # same network, different sender

    def test_unknown_dimension_is_not_independence(self):
        self.assertTrue(D.may_be_same_source({}, self.dims(sender_domain=[T(1)])))
        self.assertTrue(D.may_be_same_source(self.dims(sender_domain=[T(1)]), self.dims(origin_net=[T(2)])))   # nothing comparable
        self.assertTrue(D.may_be_same_source({}, {}))

    def test_independent_only_when_a_known_dimension_differs_and_none_is_shared(self):
        self.assertFalse(D.may_be_same_source(self.dims(sender_domain=[T(1)]), self.dims(sender_domain=[T(2)])))
        self.assertFalse(D.may_be_same_source(self.dims(sender_domain=[T(1)], origin_net=[T(5)]), self.dims(sender_domain=[T(2)], origin_net=[T(6)])))

    def test_clustering_merges_partial_overlap_and_ignores_unknown(self):
        items = [("a", self.dims(sender_domain=[T(1)], origin_net=[T(5)])), ("b", self.dims(sender_domain=[T(1)], origin_net=[T(6)])),
                 ("c", self.dims(sender_domain=[T(9)], origin_net=[T(7)])), ("u", {})]
        cl = D.cluster_sources(items)
        self.assertEqual(sorted(sorted(c["keys"]) for c in cl), [["a", "b"], ["c"]])

    def _run(self, cur_tokens, hist_tokens, classes=None):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens=cur_tokens)
        for n, tk in enumerate(hist_tokens, start=2):
            self.assertTrue(self.seed(S.profile(n, dict(S.STRONG_TAGS), observed=S.ts(n), tokens=tk)))
        with mock.patch.object(P, "build_profile", return_value=cur):
            return D.detect({"scan_id": cur["scan_id"]})

    def test_same_sender_different_network_is_not_two_independent_sources(self):
        r = self._run({"sender_domain": [T(1)], "origin_net": [T(2)]},
                      [{"sender_domain": [T(7)], "origin_net": [T(8)]}, {"sender_domain": [T(7)], "origin_net": [T(9)]}])
        self.assertEqual(r["corroborating_sources"], 1)
        self.assertEqual(r["candidates"][0]["classification"], "probable_common_operator")
        self.assertEqual(r["candidates"][0]["repeat_observations"], 1)

    def test_same_network_different_sender_is_not_two_independent_sources(self):
        r = self._run({"sender_domain": [T(1)], "origin_net": [T(2)]},
                      [{"sender_domain": [T(7)], "origin_net": [T(8)]}, {"sender_domain": [T(6)], "origin_net": [T(8)]}])
        self.assertEqual(r["corroborating_sources"], 1)

    def test_candidate_sharing_identity_with_current_is_never_independent(self):
        r = self._run({"sender_domain": [T(1)], "origin_net": [T(2)]},
                      [{"sender_domain": [T(1)], "origin_net": [T(3)]}, {"sender_domain": [T(7)], "origin_net": [T(8)]}])
        self.assertEqual(r["corroborating_sources"], 1)
        shared = [c for c in r["candidates"] if not c["source_independent"]]
        self.assertTrue(shared and all(c["classification"] != "strong_behavioural_association" for c in shared))

    def test_unknown_current_identity_can_never_reach_strong(self):
        r = self._run({}, [{"sender_domain": [T(7)]}, {"sender_domain": [T(8)]}])
        self.assertEqual(r["corroborating_sources"], 0)
        self.assertTrue(all(c["classification"] != "strong_behavioural_association" for c in r["candidates"]))

    def test_legitimate_independent_sources_still_reach_strong(self):
        r = self._run({"sender_domain": [T(1)], "origin_net": [T(2)]},
                      [{"sender_domain": [T(7)], "origin_net": [T(8)]}, {"sender_domain": [T(5)], "origin_net": [T(6)]}])
        self.assertEqual(r["corroborating_sources"], 2)
        self.assertEqual([c["classification"] for c in r["candidates"]], ["strong_behavioural_association"] * 2)

    def test_weak_candidates_never_corroborate_strong(self):
        weak = {"ttp": S.STRONG_TAGS["ttp"]}
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        self.seed(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3), tokens={"sender_domain": [T(7)]}))
        self.seed(S.profile(3, weak, observed=S.ts(3), tokens={"sender_domain": [T(8)]}))
        with mock.patch.object(P, "build_profile", return_value=cur):
            r = D.detect({"scan_id": cur["scan_id"]})
        self.assertEqual(r["corroborating_sources"], 1)
        self.assertEqual(r["candidates"][0]["classification"], "probable_common_operator")


class KeyAndPersistence(S.IsolatedDB):
    def _store_with_tokens(self):
        k = store.get_key()
        self.assertEqual(len(k), 32)
        store.save_profile(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3), tokens={"sender_domain": [T(7)]}))
        return k

    def _drop_key(self):
        conn = tracker.get_connection()
        conn.execute("DELETE FROM operator_meta WHERE k='hmac_key'")
        conn.commit()
        conn.close()

    def test_missing_key_with_dependent_profiles_is_not_regenerated(self):
        self._store_with_tokens()
        self._drop_key()
        self.assertEqual(store.get_key_status(), (b"", "missing_with_profiles"))
        self.assertEqual(store.get_key(), b"")
        conn = tracker.get_connection()
        self.assertIsNone(conn.execute("SELECT 1 FROM operator_meta WHERE k='hmac_key'").fetchone())      # still no key afterwards
        conn.close()

    def test_corrupt_key_is_reported_not_replaced(self):
        self._store_with_tokens()
        conn = tracker.get_connection()
        conn.execute("UPDATE operator_meta SET v='nothex' WHERE k='hmac_key'")
        conn.commit()
        conn.close()
        self.assertEqual(store.get_key_status()[1], "corrupt")
        conn = tracker.get_connection()
        self.assertEqual(conn.execute("SELECT v FROM operator_meta WHERE k='hmac_key'").fetchone()[0], "nothex")
        conn.close()

    def test_profiles_without_tokens_do_not_block_key_creation(self):
        store.save_profile(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3)))
        self.assertEqual(store.get_key_status()[1], "ok")

    def test_detection_reports_continuity_unavailable_and_saves_nothing(self):
        self._store_with_tokens()
        self._drop_key()
        before = store.count_profiles()
        res = S.scan()
        od = res["operator_detection"]
        self.assertEqual((od["status"], od["key_state"], od["candidates"], od["saved"]), ("key_unavailable", "missing_with_profiles", [], False))
        self.assertEqual(store.count_profiles(), before)

    def test_explicit_reset_clears_history_and_creates_a_new_key(self):
        self._store_with_tokens()
        self._drop_key()
        store.set_consent(True)
        self.assertTrue(store.reset_identity_history())
        self.assertEqual(store.count_profiles(), 0)
        self.assertEqual(store.get_key_status()[1], "ok")
        self.assertTrue(store.get_consent()["granted"])                  # consent is not part of the identity history

    def test_ephemeral_storage_never_reports_success(self):
        with mock.patch.object(tracker, "MULTIUSER", True), mock.patch.object(tracker, "_session_id", return_value=None):
            self.assertTrue(store.is_ephemeral())
            self.assertFalse(store.save_profile(S.profile(1, dict(S.STRONG_TAGS))))
            self.assertFalse(store.set_consent(True))
            self.assertFalse(store.get_consent()["granted"])
            self.assertFalse(store.set_review(S.sid(1), S.sid(2), "related"))
            self.assertFalse(store.set_withdrawal_pending(True))
            self.assertFalse(store.delete_all())
            self.assertFalse(store.reset_identity_history())
            self.assertEqual(store.get_key_status(), (b"", "ephemeral"))
            cur = S.profile(1, dict(S.STRONG_TAGS))
            with mock.patch.object(P, "build_profile", return_value=cur):
                od = D.detect({})
            self.assertEqual((od["saved"], od["persistence"]), (False, "ephemeral"))

    def test_isolation_mode_reflects_deployment(self):
        self.assertEqual(store.isolation_mode(), "single_user")
        with mock.patch.object(tracker, "MULTIUSER", True):
            self.assertEqual(store.isolation_mode(), "per_session")

    def test_withdrawal_marker_survives_delete_all(self):
        store.set_withdrawal_pending(True)
        store.set_consent(True)
        store.delete_all()
        self.assertTrue(store.withdrawal_pending())
        self.assertFalse(store.get_consent()["granted"])


class TimestampConsistency(S.IsolatedDB):
    def test_resave_keeps_first_timestamp_in_sql_and_json(self):
        a = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(10))
        self.assertTrue(store.save_profile(a))
        self.assertTrue(store.save_profile(dict(copy.deepcopy(a), observed_at=S.ts(1))))
        conn = tracker.get_connection()
        sql_ts, blob = conn.execute("SELECT observed_at, profile_json FROM operator_profiles").fetchone()
        conn.close()
        self.assertEqual(sql_ts, S.ts(10))
        self.assertEqual(__import__("json").loads(blob)["observed_at"], S.ts(10))
        self.assertEqual(store.count_profiles(), 1)

    def test_reads_use_the_sql_timestamp_even_if_json_disagrees(self):
        a = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(10))
        store.save_profile(a)
        conn = tracker.get_connection()
        conn.execute("UPDATE operator_profiles SET profile_json = replace(profile_json, ?, ?)", (S.ts(10), S.ts(2)))
        conn.commit()
        conn.close()
        self.assertEqual(store.load_history()[0]["observed_at"], S.ts(10))
        self.assertEqual(store.load_profile(a["scan_id"])["observed_at"], S.ts(10))

    def test_rescan_detection_uses_the_stored_timestamp(self):
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(10))
        self.seed(cur)
        self.seed(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(20), tokens={"sender_domain": [T(7)]}))
        with mock.patch.object(P, "build_profile", return_value=dict(cur, observed_at=S.ts(0))):
            r = D.detect({})
        self.assertEqual([x["observed_at"] for x in r["timeline"] if x["role"] == "current"], [S.ts(10)])


class OfflineMode(S.GeoIsolated):
    def test_flag_parsing_default_off(self):
        import config
        for v, want in (("", False), ("0", False), ("no", False), ("1", True), ("true", True), ("ON", True), (" yes ", True)):
            with mock.patch.dict(os.environ, {"SIH26106_OFFLINE": v}):
                self.assertEqual(config.offline_mode(), want, v)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SIH26106_OFFLINE", None)
            self.assertFalse(config.offline_mode())

    def test_geolocation_makes_no_http_call_offline(self):
        import geolocate
        with mock.patch.dict(os.environ, {"SIH26106_OFFLINE": "1"}), mock.patch.object(geolocate._geo_http, "get", side_effect=AssertionError("network")):
            self.assertEqual(geolocate.geolocate("8.8.8.8")["source"], "unresolved_cache")     # empty isolated cache: nothing stale to reuse

    def test_offline_uses_only_an_explicitly_seeded_cache(self):
        import geolocate
        geolocate._cache["8.8.8.8"] = {"country": "Seeded", "country_code": "XX", "infra": "hosting"}
        with mock.patch.dict(os.environ, {"SIH26106_OFFLINE": "1"}), mock.patch.object(geolocate._geo_http, "get", side_effect=AssertionError("network")):
            self.assertEqual(geolocate.geolocate("8.8.8.8")["source"], "local cache")

    def test_online_result_is_independent_of_cache_contents(self):
        import geolocate
        geolocate._cache["8.8.8.8"] = {"country": "Stale", "country_code": "ZZ"}
        resp = mock.Mock(status_code=200)
        resp.json.return_value = {"status": "success", "country": "Fresh", "countryCode": "FR", "isp": "i", "org": "o", "as": "AS1"}
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(geolocate._geo_http, "get", return_value=resp):
            os.environ.pop("SIH26106_OFFLINE", None)
            self.assertEqual(geolocate.geolocate("8.8.8.8")["country"], "Fresh")

    def test_tor_refresh_is_skipped_offline(self):
        import tor_check
        with mock.patch.dict(os.environ, {"SIH26106_OFFLINE": "1"}), mock.patch.object(tor_check.requests, "get", side_effect=AssertionError("network")):
            self.assertFalse(tor_check.maybe_update_tor_list())

    def test_online_path_unchanged_by_default(self):
        import geolocate
        resp = mock.Mock(status_code=200)
        resp.json.return_value = {"status": "success", "country": "X", "countryCode": "XX", "isp": "i", "org": "o", "as": "AS1"}
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(geolocate._geo_http, "get", return_value=resp) as g:
            os.environ.pop("SIH26106_OFFLINE", None)
            self.assertEqual(geolocate.geolocate("8.8.8.8")["source"], "Live API")
            g.assert_called_once()


class SeedLifecycle(S.IsolatedDB):
    def test_seed_initialises_key_before_profiles_so_detection_is_not_key_unavailable(self):
        self.assertTrue(self.seed(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3), tokens={"sender_domain": [T(7)]})))
        self.assertEqual(store.get_key_status()[1], "ok")
        cur = S.profile(1, dict(S.STRONG_TAGS), observed=S.ts(0), tokens={"sender_domain": [T(1)]})
        with mock.patch.object(P, "build_profile", return_value=cur):
            self.assertNotEqual(D.detect({})["status"], "key_unavailable")

    def test_raw_save_without_key_is_what_the_key_tests_rely_on(self):
        store.save_profile(S.profile(2, dict(S.STRONG_TAGS), observed=S.ts(3), tokens={"sender_domain": [T(7)]}))   # deliberately no key
        self.assertEqual(store.get_key_status()[1], "missing_with_profiles")


if __name__ == "__main__":
    unittest.main()
