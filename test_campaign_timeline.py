"""Phase 8.7 tests (written, not executed by the author). Pure: no network, database or UI."""
import copy
from datetime import datetime, timezone

import campaign_timeline as ct

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)


def sid(n):
    return "SC-" + ("%032x" % n)


def case(n, date="Mon, 01 Jun 2026 10:00:00 +0000", domains=(), ips=(), sha=None, matches=(), shared=(), name=None):
    s = sid(n)
    reg = [{"id": "S1", "scan_id": s, "type": "authentication", "source": "header_analysis", "origin": "untrusted_claim",
            "observation": "DMARC fail", "status": "ok", "source_reference": "result.headers"}]
    if sha:
        reg.append({"id": "S2", "scan_id": s, "type": "AF", "source": "attachment_forensics", "origin": "direct_machine", "observation": "att",
                    "status": "ok", "source_reference": "r", "confidence": "high", "metadata": {"sha256": sha, "af_evidence_id": "AF1"}})
    reg.append({"id": "S3", "scan_id": s, "type": "GeoIP", "source": "geolocate", "origin": "inference", "observation": "approx", "status": "ok", "source_reference": "r"})
    return {"scan_id": s, "name": name or "m%d.eml", "parsed": {"date": date}, "iocs": {"domains": list(domains), "ips": list(ips), "urls": []},
            "evidence_register": reg, "scan_findings": [{"id": "SF1", "evidence_ids": ["S1"], "severity": "high"}],
            "campaign_matches": {"matches": list(matches)}, "entity_graph": {"edges": [], "shared_entities": list(shared)}}


def thread_of(*ids):
    return {"conversations": [{"id": "C1", "messages": {"M%d" % i: {"scan_id": s} for i, s in enumerate(ids)}}]}


def strong(n):
    return {"scan_id": sid(n), "classification": "strong", "qualifying_families": ["url_tactics", "auth_anomalies"]}


def test_empty_and_garbage():
    assert ct.build_timeline([], now=NOW)["status"] == "no_data"
    assert ct.build_timeline(None)["campaigns"] == []
    r = ct.build_timeline([None, 1, {}, {"scan_id": "bad"}], now=NOW)
    assert r["status"] == "no_data" and r["skipped"]["invalid"] == 4


def test_single_shared_domain_does_not_group():
    r = ct.build_timeline([case(1, domains=["evil.example"]), case(2, domains=["evil.example"])], now=NOW)
    assert r["campaigns"] == [] and sorted(r["unassigned_scans"]) == [sid(1), sid(2)]


def test_shared_ip_plus_domain_is_one_class_not_enough():
    r = ct.build_timeline([case(1, domains=["a.example"], ips=["8.8.4.4"]), case(2, domains=["a.example"], ips=["8.8.4.4"])], now=NOW)
    assert r["campaigns"] == []


def test_two_independent_classes_group():
    r = ct.build_timeline([case(1, domains=["a.example"], matches=[strong(2)]), case(2, domains=["a.example"])], now=NOW)
    assert len(r["campaigns"]) == 1 and r["campaigns"][0]["correlations"][0]["category"] == "strongly_supported"


def test_thread_link_is_direct_evidence_without_infra():
    r = ct.build_timeline([case(1), case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)
    assert r["campaigns"][0]["correlations"][0]["category"] == "direct_evidence"


def test_same_subject_never_groups():
    a, b = case(1), case(2)
    a["parsed"]["subject"] = b["parsed"]["subject"] = "Invoice"
    assert ct.build_timeline([a, b], now=NOW)["campaigns"] == []


def test_attack_dna_weak_is_unresolved_only():
    weak = {"scan_id": sid(2), "classification": "weak"}
    r = ct.build_timeline([case(1, matches=[weak], domains=["a.example"]), case(2, domains=["a.example"])], now=NOW)
    assert r["campaigns"] == []


def test_private_ip_and_freemail_ignored():
    r = ct.build_timeline([case(1, ips=["10.0.0.1"], domains=["gmail.com"]), case(2, ips=["10.0.0.1"], domains=["gmail.com"])], now=NOW)
    assert r["campaigns"] == []


def test_fanout_indicator_ignored():
    cs = [case(i, domains=["cdn.example"]) for i in range(1, ct.MAX_FANOUT + 3)]
    r = ct.build_timeline(cs, now=NOW)
    assert r["campaigns"] == [] and r["ignored_nondiscriminating_indicators"] == 1


def test_attachment_hash_plus_dna_groups():
    h = "a" * 64
    r = ct.build_timeline([case(1, sha=h, matches=[strong(2)]), case(2, sha=h)], now=NOW)
    assert len(r["campaigns"]) == 1


def test_timestamp_buckets_and_no_invention():
    cs = [case(1, date="Mon, 01 Jun 2026 10:00:00 +0530"), case(2, date=""), case(3, date="garbage"), case(4, date="2026-06-01 10:00:00"),
          case(5, date="Mon, 01 Jan 1980 10:00:00 +0000")]
    r = ct.build_timeline(cs, thread=thread_of(*[sid(i) for i in range(1, 6)]), now=NOW)
    c = r["campaigns"][0]
    msgs = [e for e in c["events"] if e["event_type"] == "message_observed"]
    assert len(msgs) == 1 and msgs[0]["timestamp"] == "2026-06-01T04:30:00+00:00" and msgs[0]["timestamp_tz_offset"] == "+05:30"
    assert all(e["timestamp"] is None for e in c["undated_events"] + c["uncertain_time_events"])
    assert {e["timestamp_quality"] for e in c["uncertain_time_events"]} == {"invalid", "no_timezone", "implausible"}
    assert {e["timestamp_quality"] for e in c["undated_events"]} == {"missing"}


def test_future_timestamp_is_uncertain():
    assert ct.parse_ts("Mon, 01 Jun 2031 10:00:00 +0000", "x", NOW)["quality"] == "implausible"


def test_provenance_and_observed_vs_inferred():
    r = ct.build_timeline([case(1), case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)
    evs = r["campaigns"][0]["events"]
    geo = [e for e in evs if e["source_module"] == "geolocate"][0]
    assert geo["inferred_data"] and geo["observed_data"] is None and geo["provenance"]["origin"] == "inference"
    auth = [e for e in evs if e["event_type"] == "authentication_observation"][0]
    assert auth["observed_data"] and auth["inferred_data"] is None and auth["severity"] == "high"
    assert auth["evidence_ids"][0].startswith(sid(1)[:5]) and auth["correlation_reasons"]
    assert auth["confidence"] is None          # never fabricated


def test_confidence_passthrough_only():
    r = ct.build_timeline([case(1, sha="b" * 64), case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)
    af = [e for e in r["campaigns"][0]["events"] if e["source_module"] == "attachment_forensics"][0]
    assert af["confidence"] == "high"


def test_duplicate_scan_ids_counted_once():
    r = ct.build_timeline([case(1), case(1), case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)
    assert r["skipped"]["duplicate_scan"] == 1 and len(r["campaigns"][0]["members"]) == 2
    ids = [e["event_id"] for c in r["campaigns"] for e in c["events"] + c["uncertain_time_events"] + c["undated_events"]]
    assert len(ids) == len(set(ids))


def test_retained_observation_event_keeps_phase2_values():
    rel = {"classification": "strong", "observation_ref": sid(99), "observed_at": "2026-05-01 09:00:00", "phase2_confidence": 0.6, "phase2_score": 0.7,
           "supporting_families": ["url_tactics"]}
    c = case(1, matches=[strong(2)])
    c["campaign_intel"] = {"relationships": [rel]}
    r = ct.build_timeline([c, case(2)], now=NOW)
    ev = [e for e in r["campaigns"][0]["uncertain_time_events"] if e["event_type"] == "related_retained_observation"][0]
    assert ev["confidence"] == 0.6 and ev["timestamp"] is None and ev["inferred_data"]


def test_entity_graph_shared_entity_is_infrastructure_class():
    sh = [{"entity": {"type": "domain", "label": "a.example"}, "scans": [{"scan_id": sid(2), "evidence": []}]}]
    r = ct.build_timeline([case(1, shared=sh, matches=[strong(2)]), case(2)], now=NOW)
    assert len(r["campaigns"]) == 1


def test_inputs_not_mutated_and_deterministic():
    cs = [case(1, matches=[strong(2)], domains=["a.example"]), case(2, domains=["a.example"])]
    before = copy.deepcopy(cs)
    a, b = ct.build_timeline(cs, now=NOW), ct.build_timeline(list(reversed(cs)), now=NOW)
    assert cs == before and a["campaigns"][0]["campaign_id"] == b["campaigns"][0]["campaign_id"]


def test_malformed_evidence_does_not_raise():
    c = case(1)
    c["evidence_register"] = [None, {"id": 5}, {"id": "S1", "scan_id": "other"}, "x"]
    c["iocs"] = {"domains": [None, 3, {"x": 1}], "ips": "bad", "urls": [{"host": "bad host!!"}]}
    c["entity_graph"] = {"edges": "no", "shared_entities": [None, {"entity": 1, "scans": "x"}]}
    assert ct.build_timeline([c, case(2)], thread={"conversations": [None, {"messages": 5}]}, now=NOW)["status"] == "ok"


def test_text_is_bounded_and_control_chars_removed():
    c = case(1)
    c["evidence_register"][0]["observation"] = "x\x00\n" * 5000
    ev = ct.build_timeline([c, case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)["campaigns"][0]["events"]
    assert all(len(e["description"]) <= ct.MAX_TEXT and "\x00" not in e["description"] for e in ev)


def test_large_collection_bounded():
    cs = [case(i, domains=["d%d.example" % (i % 7)]) for i in range(1, ct.MAX_CASES + 50)]
    r = ct.build_timeline(cs, now=NOW)
    assert r["truncated"] and sum(len(c["members"]) for c in r["campaigns"]) + len(r["unassigned_scans"]) <= ct.MAX_CASES


def test_summary_only_supported_metrics():
    r = ct.build_timeline([case(1, date=""), case(2, date="")], thread=thread_of(sid(1), sid(2)), now=NOW)
    s = r["campaigns"][0]["summary"]
    assert s["first_seen"] is None and s["duration_seconds"] is None and "malicious" in s["statement"]


def test_offline_no_network_imports():
    src = open(ct.__file__, encoding="utf-8").read()
    for bad in ("requests", "urllib", "socket", "sqlite3", "subprocess", "httpx"):
        assert "import " + bad not in src


# ---- Phase 8.7 corrections: regression tests (written, not executed by the author) ----
def test_malformed_shared_entities_do_not_crash_and_keep_rules():
    bad = [None, 5, "x", [], {}, {"entity": None, "scans": None}, {"entity": {"type": "domain"}, "scans": None},
           {"entity": {"type": "domain", "label": "a.example"}, "scans": [None, 5, {"scan_id": 5}, {"scan_id": "bad"}, {"scan_id": sid(2), "evidence": 7}]},
           {"entity": 3, "scans": [{"scan_id": sid(2)}]}]
    c1 = case(1, shared=bad, matches=[dict(strong(2), qualifying_families=5)])
    r = ct.build_timeline([c1, case(2)], now=NOW)
    assert r["status"] == "ok"
    # one valid entity-graph (infrastructure) record + strong Attack DNA = two independent classes -> still grouped
    assert len(r["campaigns"]) == 1
    # only malformed records and no other signal: no artificial relationship
    assert ct.build_timeline([case(1, shared=bad), case(2)], now=NOW)["status"] == "ok"
    only_valid_entity = [{"entity": {"type": "domain", "label": "a.example"}, "scans": [{"scan_id": sid(2)}]}]
    assert ct.build_timeline([case(1, shared=only_valid_entity), case(2)], now=NOW)["campaigns"] == []


def test_malformed_entity_graph_container_types():
    c = case(1)
    c["entity_graph"] = {"edges": [None, {"src": 1, "dst": []}], "shared_entities": "nope"}
    assert ct.build_timeline([c, case(2)], now=NOW)["status"] == "ok"
    c["entity_graph"] = "not a dict"
    assert ct.build_timeline([c, case(2)], now=NOW)["status"] == "ok"


def _fp(cs, th=None):
    return ct.input_fingerprint(cs, th, now=NOW)


def test_fingerprint_deterministic_bounded_and_order_independent():
    cs = [case(1, domains=["a.example"]), case(2)]
    f = _fp(cs)
    assert f == _fp(copy.deepcopy(cs)) == _fp(list(reversed(cs))) and len(f) == 64
    big = [case(i) for i in range(1, ct.MAX_CASES + 200)]
    assert len(_fp(big)) == 64
    assert _fp(None) is not None or _fp(None) is None      # never raises


def test_fingerprint_changes_with_each_timeline_input():
    th = thread_of(sid(1), sid(2))
    base = [case(1, domains=["a.example"]), case(2)]
    f0 = _fp(base, th)

    def changed(mut, thread=th):
        cs = copy.deepcopy(base)
        mut(cs)
        return _fp(cs, thread) != f0

    assert changed(lambda cs: cs[0]["evidence_register"][0].update(observation="DMARC pass"))
    assert changed(lambda cs: cs[0]["evidence_register"][0].update(metadata={"host": "z.example"}))
    assert changed(lambda cs: cs[0]["scan_findings"][0].update(severity="low"))
    assert changed(lambda cs: cs[0]["iocs"]["domains"].append("b.example"))
    assert changed(lambda cs: cs[0]["campaign_matches"]["matches"].append(strong(2)))
    assert changed(lambda cs: cs[0]["entity_graph"]["shared_entities"].append(
        {"entity": {"type": "domain", "label": "a.example"}, "scans": [{"scan_id": sid(2)}]}))
    assert changed(lambda cs: cs[0].update(campaign_intel={"relationships": [{"classification": "weak", "observation_ref": sid(9)}]}))
    assert changed(lambda cs: cs[0]["parsed"].update(date="Tue, 02 Jun 2026 10:00:00 +0000"))
    assert changed(lambda cs: None, thread=thread_of(sid(1)))       # thread relationships
    assert changed(lambda cs: cs.pop())                              # message set


def test_distinct_indicators_counts_validated_indicators_with_provenance():
    c1 = case(1, domains=["a.example"])
    c1["evidence_register"].append({"id": "S4", "scan_id": sid(1), "type": "URL", "source": "ioc_extract", "origin": "direct_machine",
                                    "observation": "mentions decoy.example only in prose", "status": "ok", "source_reference": "result.iocs.urls[0]",
                                    "metadata": {"host": "c.example"}})
    c2 = case(2, domains=["a.example", "b.example"], ips=["8.8.4.4", "10.0.0.1"])
    r = ct.build_timeline([c1, c2], thread=thread_of(sid(1), sid(2)), now=NOW)
    c = r["campaigns"][0]
    assert c["summary"]["distinct_indicators"] == 4          # a, b, c.example + 8.8.4.4 (private IP and decoy prose excluded)
    inds = {i["indicator"]: i for i in c["indicators"]}
    assert set(inds) == {"domain:a.example", "domain:b.example", "domain:c.example", "ip:8.8.4.4"}
    assert set(inds["domain:a.example"]["scans"]) == {sid(1), sid(2)}
    assert inds["domain:c.example"]["scans"][sid(1)][0]["evidence_id"] == "S4"
    assert inds["ip:8.8.4.4"]["scans"][sid(2)][0]["source_reference"] == "result.iocs.ips"
    ev = [e for e in c["events"] if e["event_id"] and e["evidence_ids"] == ["%s:S4" % sid(1)]][0]
    assert ev["related_indicators"] == ["domain:c.example"]


def test_indicator_count_ignores_substring_in_descriptions():
    c1 = case(1)
    c1["evidence_register"][0]["observation"] = "talks about evil.example and 1.2.3.4"
    r = ct.build_timeline([c1, case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)
    assert r["campaigns"][0]["summary"]["distinct_indicators"] == 0


# ---- Phase 8.7 final cache correction: regression tests (written, not executed by the author) ----
def test_fingerprint_changes_with_invalid_records():
    a = [case(1), case(2)]
    assert _fp(a) != _fp(a + [None])
    assert _fp(a + [None]) != _fp(a + [None, {"scan_id": "bad"}])
    assert ct.build_timeline(a + [None], now=NOW)["skipped"]["invalid"] == 1
    assert _fp(a + [None]) == _fp([None] + a)                      # position of an invalid record does not matter


def test_fingerprint_changes_with_duplicate_records():
    a = [case(1), case(2)]
    assert _fp(a) != _fp(a + [copy.deepcopy(a[0])])
    assert _fp(a + [copy.deepcopy(a[0])]) != _fp(a + [copy.deepcopy(a[0]), copy.deepcopy(a[0])])
    assert ct.build_timeline(a + [copy.deepcopy(a[0])], now=NOW)["skipped"]["duplicate_scan"] == 1


def test_fingerprint_order_independent_for_valid_unique_inputs():
    cs = [case(i, domains=["d%d.example" % i]) for i in range(1, 8)]
    assert _fp(cs) == _fp(list(reversed(cs))) == _fp(cs[3:] + cs[:3])


def test_fingerprint_truncation_boundaries():
    n = ct.MAX_CASES
    at = [case(i) for i in range(1, n + 1)]
    over = [case(i) for i in range(1, n + 2)]
    assert not ct.build_timeline(at, now=NOW)["truncated"] and ct.build_timeline(over, now=NOW)["truncated"]
    assert _fp(at) != _fp(over)
    # an invalid record at the boundary changes the accounting and therefore the signature
    assert _fp(at) != _fp(at + [None])
    # beyond the engine's 2*MAX intake bound, extra records are not read, but their existence is reported (intake_truncated),
    # so the signature differs while the accounting of the records actually read is identical
    far = [case(i) for i in range(1, 2 * n + 1)]
    assert _fp(far) != _fp(far + [None])
    assert ct.build_timeline(far, now=NOW)["skipped"] == ct.build_timeline(far + [None], now=NOW)["skipped"]
    assert not ct.build_timeline(far, now=NOW)["intake_truncated"] and ct.build_timeline(far + [None], now=NOW)["intake_truncated"]


def test_fingerprint_non_list_input_matches_empty():
    assert _fp(iter([case(1)])) == _fp([]) == _fp(None)
    assert ct.build_timeline(iter([case(1)]), now=NOW)["status"] == "no_data"


def test_fingerprint_size_and_format_unchanged():
    f = _fp([case(1)] + [None] * 1000)
    assert isinstance(f, str) and len(f) == 64


# ---- Phase 8.7 final verification corrections: regression tests (written, not executed by the author) ----
def _rel_case(n, observed_at):
    c = case(n)
    c["campaign_intel"] = {"relationships": [{"classification": "weak", "observation_ref": sid(99), "observed_at": observed_at}]}
    return c


def test_fingerprint_tracks_timestamp_plausibility_over_time():
    c = _rel_case(1, "2027-01-01T12:00:00+00:00")
    n1, n2 = datetime(2026, 12, 6, tzinfo=timezone.utc), datetime(2027, 1, 2, tzinfo=timezone.utc)
    assert ct.parse_ts("2027-01-01T12:00:00+00:00", "x", n1)["quality"] == "implausible"
    assert ct.parse_ts("2027-01-01T12:00:00+00:00", "x", n2)["quality"] == "ok"
    assert ct.input_fingerprint([c], None, now=n1) != ct.input_fingerprint([c], None, now=n2)


def test_fingerprint_stable_when_timeline_unchanged_by_time():
    c = _rel_case(1, "2027-01-01T12:00:00+00:00")
    a = ct.input_fingerprint([c], None, now=datetime(2026, 12, 6, tzinfo=timezone.utc))
    b = ct.input_fingerprint([c], None, now=datetime(2026, 12, 7, tzinfo=timezone.utc))
    assert a == b                                                   # same section before and after: no needless invalidation
    d = _rel_case(1, "2026-05-01T12:00:00+00:00")
    assert ct.input_fingerprint([d], None, now=NOW) == ct.input_fingerprint([d], None, now=datetime(2027, 6, 1, tzinfo=timezone.utc))


def test_fingerprint_tracks_zone_and_missing_vs_present_timestamp():
    f = lambda t: ct.input_fingerprint([_rel_case(1, t)], None, now=NOW)
    assert f("2026-05-01T12:00:00+00:00") != f("2026-05-01T12:00:00+05:30")
    assert f("2026-05-01T12:00:00+00:00") != f("") != f("2026-05-01 12:00:00")
    assert f("") != f("garbage")


def test_501_unique_messages_forward_and_reverse_identical():
    cs = [case(i) for i in range(1, ct.MAX_CASES + 2)]
    assert _fp(cs) == _fp(list(reversed(cs)))
    a, b = ct.build_timeline(cs, now=NOW), ct.build_timeline(list(reversed(cs)), now=NOW)
    assert a["unassigned_scans"] == b["unassigned_scans"] and a["truncated"] and b["truncated"]
    assert len(a["unassigned_scans"]) == ct.MAX_CASES and sid(ct.MAX_CASES + 1) not in a["unassigned_scans"]   # lowest scan ids are kept
    assert a["skipped"] == b["skipped"] == {"invalid": 0, "duplicate_scan": 0}


def test_boundary_accounting_preserved_with_invalid_and_duplicates():
    cs = [case(i) for i in range(1, ct.MAX_CASES + 3)] + [None, copy.deepcopy(case(5))]
    r1, r2 = ct.build_timeline(cs, now=NOW), ct.build_timeline(list(reversed(cs)), now=NOW)
    assert r1["skipped"] == r2["skipped"] == {"invalid": 1, "duplicate_scan": 1} and r1["unassigned_scans"] == r2["unassigned_scans"]
    assert _fp(cs) == _fp(list(reversed(cs)))


class _NoIter(list):
    def __iter__(self):
        raise AssertionError("whole input was traversed")


class _Touchy(dict):
    def get(self, *a, **k):
        raise AssertionError("record beyond the intake bound was read")


def test_intake_does_not_traverse_or_read_beyond_bound():
    window = [case(i) for i in range(1, 2 * ct.MAX_CASES + 1)]
    beyond = [_Touchy() for _ in range(50)]
    r = ct.build_timeline(_NoIter(window + beyond), now=NOW)       # list() / iteration of the input would raise
    assert r["status"] == "ok" and r["truncated"] and r["skipped"] == {"invalid": 0, "duplicate_scan": 0}
    assert len(r["unassigned_scans"]) == ct.MAX_CASES
    assert r["intake_truncated"] and ct.input_fingerprint(_NoIter(window + beyond), None, now=NOW) != ct.input_fingerprint(window, None, now=NOW)
    assert ct.input_fingerprint(_NoIter(window + beyond), None, now=NOW) == ct.input_fingerprint(window + [None], None, now=NOW)  # beyond-window content is never read
    assert ct.build_timeline(tuple(window + beyond), now=NOW)["status"] == "ok"


def test_intake_window_boundary_1000_records():
    w = [case(i) for i in range(1, 2 * ct.MAX_CASES + 1)]
    assert ct.build_timeline(w + [None], now=NOW)["skipped"]["invalid"] == 0      # record 1001 is outside the window
    assert ct.build_timeline(w[:-1] + [None], now=NOW)["skipped"]["invalid"] == 1  # record 1000 is inside


# ---- Phase 8.7 v4 corrections: truncation accounting + retained-observation provenance (written, not executed by the author) ----
def _acct(cs):
    r = ct.build_timeline(cs, now=NOW)
    return r, (r["truncated"], r["omitted_messages"], r["intake_truncated"])


def test_501_duplicates_are_not_truncation():
    r, a = _acct([case(1)] * (ct.MAX_CASES + 1))
    assert a == (False, 0, False) and r["status"] == "ok" and r["skipped"] == {"invalid": 0, "duplicate_scan": ct.MAX_CASES}


def test_501_invalid_records_are_not_truncation():
    r, a = _acct([None] * (ct.MAX_CASES + 1))
    assert a == (False, 0, False) and r["status"] == "no_data" and r["skipped"]["invalid"] == ct.MAX_CASES + 1


def test_exactly_500_and_501_unique_valid():
    n = ct.MAX_CASES
    assert _acct([case(i) for i in range(1, n + 1)])[1] == (False, 0, False)
    r, a = _acct([case(i) for i in range(1, n + 2)])
    assert a == (True, 1, False) and len(r["unassigned_scans"]) == n
    # invalid / duplicate records alongside exactly 500 valid unique messages do not trigger the warning
    assert _acct([case(i) for i in range(1, n + 1)] + [None, case(3)])[1] == (False, 0, False)


def test_more_than_1000_records_reports_intake_boundary():
    n2 = 2 * ct.MAX_CASES
    r, a = _acct([case(i) for i in range(1, n2 + 2)])                  # 1001 unique valid
    assert a == (True, ct.MAX_CASES, True) and r["intake_limit"] == n2
    r, a = _acct([None] * (n2 + 1))                                    # 1001 invalid: window read, nothing valid omitted
    assert a == (False, 0, True) and r["skipped"]["invalid"] == n2 and r["status"] == "no_data"
    assert _acct([None] * n2)[1] == (False, 0, False)


def test_fingerprint_covers_new_truncation_fields():
    n = ct.MAX_CASES
    assert _fp([case(1)] * 2) != _fp([case(1)]) and _fp([None] * 2) != _fp([None])
    assert _fp([case(i) for i in range(1, n + 1)]) != _fp([case(i) for i in range(1, n + 2)])
    assert _fp([None] * (2 * n)) != _fp([None] * (2 * n + 1))


class _St:
    def __init__(self):
        self.w, self.c = [], []

    def warning(self, t):
        self.w.append(t)

    def caption(self, t):
        self.c.append(t)


def test_ui_warning_describes_what_was_omitted():
    import campaign_timeline_ui as ui
    n = ct.MAX_CASES
    st = _St()
    ui.render(st, ct.build_timeline([None] * (n + 1), now=NOW), "k", lambda d: None)
    assert st.w == []                                                    # invalid records alone: no truncation warning
    st = _St()
    ui.render(st, ct.build_timeline([case(i) for i in range(1, 2 * n + 2)], now=NOW), "k", lambda d: None)
    assert any("not correlated" in w and str(n) in w for w in st.w) and any("beyond that point were not read" in w for w in st.w)


def _retained(ref, cls, conf, at="2026-05-01 09:00:00", fam="url_tactics", score=0.7):
    return {"classification": cls, "observation_ref": ref, "observed_at": at, "phase2_confidence": conf, "phase2_score": score, "supporting_families": [fam]}


def _with_rel(n, *rels):
    c = case(n)
    c["campaign_intel"] = {"relationships": list(rels)}
    return c


def _retained_events(camp):
    return [e for e in camp["events"] + camp["uncertain_time_events"] + camp["undated_events"] if e["event_type"] == "related_retained_observation"]


def test_two_messages_same_retained_observation_keep_all_provenance():
    c1 = _with_rel(1, _retained(sid(99), "strong", 0.6, fam="url_tactics"))
    c2 = _with_rel(2, _retained(sid(99), "weak", 0.4, fam="auth_anomalies", score=0.3))
    r = ct.build_timeline([c1, c2], thread=thread_of(sid(1), sid(2)), now=NOW)
    camp = r["campaigns"][0]
    evs = _retained_events(camp)
    assert len(evs) == 1                                                  # one historical observation, not duplicated
    e = evs[0]
    assert e["related_scan_ids"] == [sid(1), sid(2)] and e["provenance"]["originating_scans"] == [sid(1), sid(2)]
    assert {x["scan_id"]: (x["classification"], x["phase2_confidence"], x["phase2_score"]) for x in e["relations"]} == {
        sid(1): ("strong", 0.6, 0.7), sid(2): ("weak", 0.4, 0.3)}
    assert e["confidence"] is None and e["phase2_score"] is None          # disagreeing origins: nothing invented
    assert e["relation_strength"] == "strongly_supported" and e["inferred_data"]["classification"] == "strong"
    assert e["inferred_data"]["supporting_families"] == ["auth_anomalies", "url_tactics"]
    assert len(e["correlation_reasons"]) == 2 and sid(1) in e["correlation_reasons"][0] and sid(2) in e["correlation_reasons"][1]
    assert all(("Related to scan %s." % s) in e["limitations"] for s in (sid(1), sid(2)))
    ids = [x["event_id"] for x in camp["events"] + camp["uncertain_time_events"] + camp["undated_events"]]
    assert len(ids) == len(set(ids)) and e["campaign_id"] == camp["campaign_id"]


def test_agreeing_origins_keep_single_confidence_and_order_independent():
    c1 = _with_rel(1, _retained(sid(99), "strong", 0.5))
    c2 = _with_rel(2, _retained(sid(99), "strong", 0.5))
    a = ct.build_timeline([c1, c2], thread=thread_of(sid(1), sid(2)), now=NOW)["campaigns"][0]
    b = ct.build_timeline([c2, c1], thread=thread_of(sid(2), sid(1)), now=NOW)["campaigns"][0]
    ea, eb = _retained_events(a)[0], _retained_events(b)[0]
    assert ea["confidence"] == 0.5 and ea == eb


def test_same_retained_observation_in_two_campaigns_is_kept_in_both():
    th = {"conversations": thread_of(sid(1), sid(2))["conversations"] + [{"id": "C2", "messages": {"M0": {"scan_id": sid(3)}, "M1": {"scan_id": sid(4)}}}]}
    cs = [_with_rel(1, _retained(sid(99), "weak", 0.2)), case(2), _with_rel(3, _retained(sid(99), "strong", 0.9)), case(4)]
    r = ct.build_timeline(cs, thread=th, now=NOW)
    assert len(r["campaigns"]) == 2
    per = [_retained_events(c) for c in r["campaigns"]]
    assert all(len(p) == 1 for p in per) and per[0][0]["event_id"] != per[1][0]["event_id"]
    assert {tuple(p[0]["related_scan_ids"]) for p in per} == {(sid(1),), (sid(3),)}


def test_single_origin_retained_event_semantics_unchanged():
    c1 = _with_rel(1, _retained(sid(99), "strong", 0.6))
    r = ct.build_timeline([c1, case(2)], thread=thread_of(sid(1), sid(2)), now=NOW)
    e = _retained_events(r["campaigns"][0])[0]
    assert e["confidence"] == 0.6 and e["timestamp"] is None and e["related_scan_id"] == sid(1) and e["relation_strength"] == "strongly_supported"


# ---- Phase 8.7 v5: provenance truncation + conflicting relationship records (written, not executed by the author) ----
REF = sid(900)


def _many(n, ref=REF, reverse=False):
    cs = [_with_rel(i, _retained(ref, "strong", 0.5)) for i in range(1, n + 1)]
    ids = [sid(i) for i in range(1, n + 1)]
    if reverse:
        cs, ids = cs[::-1], ids[::-1]
    return cs, thread_of(*ids)


def _only_retained(cs, th):
    camp = ct.build_timeline(cs, thread=th, now=NOW)["campaigns"][0]
    evs = _retained_events(camp)
    assert len(evs) == 1
    return camp, evs[0]


def test_25_origins_not_truncated():
    e = _only_retained(*_many(ct.MAX_ORIGINS_PER_OBSERVATION))[1]
    assert e["origin_count"] == 25 and e["omitted_origin_count"] == 0 and e["omitted_record_count"] == 0 and e["origin_records_truncated"] is False
    assert not any("Provenance truncated" in x for x in e["limitations"])


def test_26_origins_truncation_counted_and_disclosed():
    camp, e = _only_retained(*_many(26))
    assert e["origin_count"] == 26 and e["omitted_origin_count"] == 1 and e["omitted_record_count"] == 1 and e["origin_records_truncated"] is True
    assert len(e["related_scan_ids"]) == 25 and sid(26) not in e["related_scan_ids"] and e["related_scan_ids"][0] == sid(1)
    assert e["provenance"]["origin_count"] == 26 and len(e["relations"]) == 25
    assert any("Provenance truncated: 1 originating message(s)" in x for x in e["limitations"])
    assert e["confidence"] == 0.5                                    # summary uses every record, including the unlisted one


def test_more_than_25_origins_accurate_omitted_count():
    e = _only_retained(*_many(40))[1]
    assert e["origin_count"] == 40 and e["omitted_origin_count"] == 15 and e["omitted_record_count"] == 15
    assert any("15 originating message(s)" in x for x in e["limitations"])


def test_truncated_consolidation_is_order_independent():
    a = _only_retained(*_many(30))[1]
    b = _only_retained(*_many(30, reverse=True))[1]
    assert a == b and a["related_scan_ids"] == [sid(i) for i in range(1, 26)]


def test_identical_duplicate_relationship_records_collapse():
    r = _retained(REF, "strong", 0.6)
    e = _only_retained([_with_rel(1, r, dict(r), dict(r)), case(2)], thread_of(sid(1), sid(2)))[1]
    assert len(e["relations"]) == 1 and e["conflicts"] == [] and e["origin_records_truncated"] is False
    assert e["confidence"] == 0.6 and e["relation_strength"] == "strongly_supported"
    assert not any("Conflicting" in x for x in e["limitations"])


def test_conflicting_classifications_same_message_preserved():
    e = _only_retained([_with_rel(1, _retained(REF, "strong", 0.6), _retained(REF, "weak", 0.6)), case(2)], thread_of(sid(1), sid(2)))[1]
    assert sorted(r["classification"] for r in e["relations"]) == ["strong", "weak"]
    assert e["inferred_data"]["classification"] == "conflicting" and e["relation_strength"] == "conflicting"
    assert e["conflicts"] == [{"scan_id": sid(1), "record_count": 2, "differing_fields": ["classification"]}]
    assert any("Conflicting relationship records from scan %s" % sid(1) in x and "none is treated as authoritative" in x for x in e["limitations"])
    assert e["confidence"] == 0.6


def test_conflicting_confidence_and_score_same_message_preserved():
    e = _only_retained([_with_rel(1, _retained(REF, "strong", 0.6, score=0.7), _retained(REF, "strong", 0.2, score=0.1)), case(2)], thread_of(sid(1), sid(2)))[1]
    assert len(e["relations"]) == 2 and e["confidence"] is None and e["phase2_score"] is None
    assert e["confidence_conflict"] is True and e["score_conflict"] is True
    assert e["conflicts"][0]["differing_fields"] == ["phase2_confidence", "phase2_score"] and e["inferred_data"]["classification"] == "strong"


def test_conflicting_supporting_families_same_message_preserved():
    e = _only_retained([_with_rel(1, _retained(REF, "strong", 0.6, fam="url_tactics"), _retained(REF, "strong", 0.6, fam="auth_anomalies")), case(2)],
                       thread_of(sid(1), sid(2)))[1]
    assert e["conflicts"][0]["differing_fields"] == ["supporting_families"]
    assert e["inferred_data"]["supporting_families"] == ["auth_anomalies", "url_tactics"] and len(e["relations"]) == 2


def test_conflict_consolidation_order_independent():
    r1, r2 = _retained(REF, "strong", 0.6, fam="a"), _retained(REF, "weak", 0.2, fam="b", at="2026-04-01 09:00:00")
    c = lambda a, b: [_with_rel(1, a, b), _with_rel(2, b, a)]
    x = _only_retained(c(r1, r2), thread_of(sid(1), sid(2)))[1]
    y = _only_retained(c(r2, r1)[::-1], thread_of(sid(2), sid(1)))[1]
    assert x == y and len(x["relations"]) == 4 and len(x["conflicts"]) == 2
    assert x["timestamp_original"] == "2026-05-01 09:00:00"          # first origin by scan id, first record in canonical order: input-order independent


def test_per_origin_record_cap_is_disclosed():
    rels = [_retained(REF, "strong", round(0.1 * i, 1)) for i in range(1, 8)]      # 7 distinct records from one message
    e = _only_retained([_with_rel(1, *rels), case(2)], thread_of(sid(1), sid(2)))[1]
    assert len(e["relations"]) == ct.MAX_RECORDS_PER_ORIGIN and e["omitted_record_count"] == 2 and e["omitted_origin_count"] == 0
    assert e["origin_records_truncated"] is True and e["confidence"] is None and e["conflicts"][0]["record_count"] == 7


class _Ctx:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _M:
    def metric(self, *a, **k):
        pass


class _St2(_St):
    def selectbox(self, label, options, **k):
        return options[0]

    def columns(self, n):
        return [_M() for _ in range(n)]

    def radio(self, *a, **k):
        return "Timeline"

    def expander(self, *a, **k):
        return _Ctx()

    def write(self, *a, **k):
        pass

    def markdown(self, *a, **k):
        pass


def test_ui_displays_provenance_truncation_and_conflicts():
    import campaign_timeline_ui as ui
    cs, th = _many(26)
    cs[0] = _with_rel(1, _retained(REF, "strong", 0.5), _retained(REF, "weak", 0.5))
    tl = ct.build_timeline(cs, thread=th, now=NOW)
    notes = ui.provenance_notes(tl["campaigns"][0])
    assert any(l == "warning" and "Provenance truncated for 1 retained observation(s)" in t and "1 originating message(s)" in t for l, t in notes)
    assert any(l == "caption" and "conflicting relationship records" in t for l, t in notes)
    st = _St2()
    ui.render(st, tl, "k", lambda d: None)
    assert any("Provenance truncated" in w for w in st.w) and any("conflicting relationship records" in c for c in st.c)
    cs3, th3 = _many(3)
    assert ui.provenance_notes(ct.build_timeline(cs3, thread=th3, now=NOW)["campaigns"][0]) == []
