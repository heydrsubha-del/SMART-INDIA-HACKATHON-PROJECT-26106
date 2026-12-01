"""Phase 7 tests: behavioural profile building and validation (operator_profiles.py)."""
import copy
import json
import re
import unittest

import operator_profiles as P
import operator_test_support as S


class Build(S.IsolatedDB):
    def setUp(self):
        super().setUp()
        self.res = S.scan()

    def test_none_without_scan_id_or_dict(self):
        self.assertIsNone(P.build_profile({}))
        self.assertIsNone(P.build_profile(None))
        self.assertIsNone(P.build_profile(dict(self.res, scan_id="nope")))

    def test_deterministic_and_pure(self):
        before = copy.deepcopy(self.res)
        a = P.build_profile(self.res, key=b"k" * 32, now=S.ts(0))
        b = P.build_profile(self.res, key=b"k" * 32, now=S.ts(0))
        self.assertEqual(a, b)
        self.assertEqual(before, self.res)                      # input never mutated

    def test_every_tag_is_vocabulary_valid_and_families_complete(self):
        p = P.build_profile(self.res)
        self.assertEqual(set(p["families"]), set(P.FAMILIES))
        for f, v in p["families"].items():
            self.assertLessEqual(len(v["tags"]), P.MAX_TAGS)
            for t in v["tags"]:
                self.assertTrue(P.valid_tag(f, t), (f, t))
        self.assertEqual(p["families"]["bec"]["status"], "present")

    def test_no_raw_content_or_identifiers_stored(self):
        p = P.build_profile(self.res, key=b"k" * 32)
        blob = json.dumps(p).lower()
        for leak in ("evil1.top", "ceo.john", "accounts", "victim.org", "45.33.32.156", "wire transfer", "bank details", "://", "@", "john"):
            self.assertNotIn(leak, blob, leak)

    def test_family_without_register_evidence_is_unsupported_not_present(self):
        res = dict(self.res, evidence_register=[])
        p = P.build_profile(res)
        for f, v in p["families"].items():
            self.assertNotEqual(v["status"], "present", f)
            self.assertEqual(v["evidence"], [])

    def test_evidence_must_be_ok_and_from_this_scan(self):
        res = copy.deepcopy(self.res)
        for e in res["evidence_register"]:
            e["scan_id"] = S.sid(999)
        self.assertTrue(all(v["status"] != "present" for v in P.build_profile(res)["families"].values()))
        res2 = copy.deepcopy(self.res)
        for e in res2["evidence_register"]:
            e["status"] = "missing"
        self.assertTrue(all(v["status"] != "present" for v in P.build_profile(res2)["families"].values()))

    def test_evidence_ids_are_register_ids_with_provenance(self):
        ids = {e["id"] for e in self.res["evidence_register"]}
        for f, v in P.build_profile(self.res)["families"].items():
            if v["status"] == "present":
                self.assertTrue(set(v["evidence"]) <= ids)
                self.assertIn(v["origin"], P.PROVENANCE_WEIGHT)

    def test_weakest_origin_wins(self):
        self.assertEqual(P.weakest_origin(["direct_machine", "untrusted_claim"]), "untrusted_claim")
        self.assertEqual(P.weakest_origin(["direct_machine", "inference"]), "inference")
        self.assertEqual(P.weakest_origin(["bogus"]), "")
        # the Date header has no register entry, so temporal features are unsupported (never invented evidence)
        t = P.build_profile(self.res)["families"]["temporal"]
        self.assertEqual((t["status"], t["tags"], t["evidence"]), ("unsupported", [], []))
        self.assertGreater(t["unsupported_tags"], 0)

    def test_tokens_keyed_private_and_optional(self):
        a = P.build_profile(self.res, key=b"a" * 32)
        b = P.build_profile(self.res, key=b"b" * 32)
        self.assertEqual(P.build_profile(self.res)["tokens"], {})
        self.assertTrue(a["tokens"]["sender_domain"])
        self.assertNotEqual(a["tokens"], b["tokens"])
        for toks in a["tokens"].values():
            self.assertTrue(all(re.fullmatch(r"[0-9a-f]{16}", t) for t in toks))

    def test_missing_date_leaves_temporal_missing(self):
        raw = S.raw_email().replace(b"Date: 03 Nov 2026 14:05:00 +0000\n", b"")
        self.assertEqual(P.build_profile(S.scan(raw))["families"]["temporal"]["status"], "missing")

    def test_extortion_category_tag_only_when_detected(self):
        res = copy.deepcopy(self.res)
        res["evidence_register"].append({"id": "S99", "scan_id": res["scan_id"], "type": "extortion", "source": "extortion_detection",
                                         "origin": "direct_machine", "observation": "Extortion pattern matched", "status": "ok",
                                         "source_reference": "result.extortion"})
        res["extortion"] = {"detected": True, "category": "sextortion"}
        self.assertIn("ext:sextortion", P.build_profile(res)["families"]["bec"]["tags"])
        self.assertEqual(P.build_profile(res)["families"]["bec"]["tag_evidence"]["ext:sextortion"], ["S99"])
        res["extortion"] = {"detected": True, "category": "../../etc"}
        self.assertFalse([t for t in P.build_profile(res)["families"]["bec"]["tags"] if t.startswith("ext:")])
        res["extortion"] = {"detected": False, "category": "sextortion"}
        self.assertFalse([t for t in P.build_profile(res)["families"]["bec"]["tags"] if t.startswith("ext:")])

    def test_reuses_phase2_fingerprint(self):
        res = copy.deepcopy(self.res)
        res["evidence_register"].append({"id": "S98", "scan_id": res["scan_id"], "type": "URL", "source": "ioc_extract", "origin": "direct_machine",
                                         "observation": "URL host 1.2.3.4 flagged by URL heuristics (risk 0.85): Link points at a raw IP address, not a domain name",
                                         "status": "ok", "source_reference": "result.iocs.urls[0]"})
        res["campaign_fingerprint"] = {"schema_version": 2, "families": {"auth_anomalies": [], "url_tactics": ["raw_ip_host"],
                                                                         "domain_alignment": [], "infra_class": [], "structural": []}}
        self.assertEqual(P.build_profile(res)["families"]["ttp"]["tags"], ["u:raw_ip_host"])


class Validation(unittest.TestCase):
    def good(self):
        return S.profile(1, {"bec": S.fam(["cue:wire"], ["S9"])})

    def test_roundtrip_is_stable(self):
        p = P.validate_profile(self.good())
        self.assertEqual(P.validate_profile(p), p)

    def test_rejects_bad_headers(self):
        for mut in ({"schema_version": 99}, {"scan_id": "x"}, {"observed_at": "yesterday"}, {"families": []}):
            self.assertIsNone(P.validate_profile(dict(self.good(), **mut)), mut)
        self.assertIsNone(P.validate_profile("x"))

    def test_strips_hostile_tags_and_unknown_keys(self):
        p = self.good()
        p["families"]["bec"]["tags"] += ["ceo@evil.com", "http://evil.top/x", "cue:wire; DROP TABLE", "<script>", "x" * 500]
        p["families"]["infrastructure"] = S.fam(["country:ZZ", "country:US", "198.51.100.7"], ["S17"])
        p["extra"] = "secret"
        v = P.validate_profile(p)
        self.assertEqual(v["families"]["bec"]["tags"], ["cue:wire"])
        self.assertEqual(v["families"]["infrastructure"]["tags"], ["country:US"])
        self.assertNotIn("extra", v)

    def test_tags_without_evidence_or_origin_become_unsupported(self):
        p = self.good()
        p["families"]["bec"]["tag_evidence"] = {"cue:wire": ["not-an-id"]}
        self.assertEqual(P.validate_profile(p)["families"]["bec"]["status"], "unsupported")
        p = self.good()
        p["families"]["bec"]["origin"] = "made_up"
        self.assertEqual(P.validate_profile(p)["families"]["bec"]["status"], "unsupported")

    def test_tokens_must_be_16_hex(self):
        p = self.good()
        p["tokens"] = {"sender_domain": ["0123456789abcdef", "evil.top", "XYZ"], "bogus": ["0123456789abcdef"]}
        self.assertEqual(P.validate_profile(p)["tokens"], {"sender_domain": ["0123456789abcdef"]})

    def test_generic_classification(self):
        for f, t in (("infrastructure", "infra:hosting"), ("infrastructure", "country:US"), ("temporal", "hour:12-16"),
                     ("linguistic", "len:short"), ("bec", "cue:urgency"), ("targeting", "rcpt:single"), ("ttp", "u:shortener"), ("ttp", "d:freemail_sender")):
            self.assertTrue(P.is_generic(f, t), (f, t))
        for f, t in (("bec", "cue:wire"), ("ttp", "u:raw_ip_host"), ("infrastructure", "shape:idn"), ("targeting", "role:finance")):
            self.assertFalse(P.is_generic(f, t), (f, t))


class TagTraceability(S.IsolatedDB):
    """Every tag is supported by evidence that is specifically relevant to it; generic evidence never supports unrelated tags."""

    def setUp(self):
        super().setUp()
        self.res = S.scan()
        self.reg = {e["id"]: e for e in self.res["evidence_register"]}

    def test_each_tag_cites_only_relevant_entries(self):
        p = P.build_profile(self.res)
        for f, v in p["families"].items():
            self.assertEqual(sorted(v["tag_evidence"]), v["tags"])
            for t, ids in v["tag_evidence"].items():
                self.assertTrue(ids, (f, t))
                for i in ids:
                    e = self.reg[i]
                    self.assertEqual(e["status"], "ok")
                    if t.startswith("a:"):
                        self.assertTrue(e["source_reference"].startswith("result.headers.anomalies["), (t, e))
                    if t.startswith("u:") or t.startswith("url:"):
                        self.assertEqual((e["type"], e["source"]), ("URL", "ioc_extract"))
                    if f == "linguistic":
                        self.assertEqual(e["source"], "classifier")
                    if t.startswith(("tld:", "shape:", "sender:", "d:")):
                        self.assertEqual((e["type"], e["source"]), ("header", "email_parser"))

    def test_family_evidence_is_the_union_of_tag_evidence(self):
        for v in P.build_profile(self.res)["families"].values():
            self.assertEqual(set(v["evidence"]), {i for ids in v["tag_evidence"].values() for i in ids})

    def test_unsupported_features_are_dropped_not_invented(self):
        p = P.build_profile(self.res)["families"]
        self.assertEqual(p["temporal"]["tags"], [])                       # Date header: no register entry
        self.assertFalse([t for t in p["targeting"]["tags"] if t.startswith(("rcpt:", "role:", "lure:", "attach:"))])

    def test_removing_the_specific_entry_removes_only_its_tags(self):
        res = copy.deepcopy(self.res)
        res["evidence_register"] = [e for e in res["evidence_register"] if e["source"] != "classifier"]
        p = P.build_profile(res)["families"]
        self.assertEqual(p["linguistic"]["status"], "unsupported")
        self.assertEqual(P.build_profile(self.res)["families"]["bec"]["status"], p["bec"]["status"])

    def test_domain_alignment_needs_all_claims(self):
        res = copy.deepcopy(self.res)
        res["evidence_register"] = [e for e in res["evidence_register"] if not (isinstance(e.get("metadata"), dict) and e["metadata"].get("claim") == "reply_to_domain")]
        self.assertFalse([t for t in P.build_profile(res)["families"]["ttp"]["tags"] if t.startswith("d:reply")])

    def test_schema_v1_rows_are_not_accepted(self):
        p = S.profile(1, dict(S.STRONG_TAGS))
        p["schema_version"] = 1
        self.assertIsNone(P.validate_profile(p))


if __name__ == "__main__":
    unittest.main()
