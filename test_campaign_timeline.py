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
