"""Focused Phase 8.9 regression tests for comparison identity and THQL reuse."""
import hunt_automation as ha


def test_email_input_signature_requires_unique_stable_ids():
    assert ha.input_signature("emails", [{"scan_id": "a"}, {"_evidence_hash": "b"}])
    assert ha.input_signature("emails", [{"scan_id": "a"}, {"scan_id": "b"}]) == ha.input_signature(
        "emails", [{"scan_id": "b"}, {"scan_id": "a"}]
    )
    assert ha.input_signature("emails", [{"scan_id": "a"}, {"name": "without-id"}]) is None
    assert ha.input_signature("emails", [{"scan_id": "same"}, {"scan_id": "same"}]) is None


def test_memory_and_unidentified_email_absence_is_never_confirmed_gone():
    assert ha.input_signature("memory", []) is None
    old = {"fingerprint": "f1", "record_id": "record-1", "label": "indicator", "attr_digest": "digest", "evidence": []}
    _current, gone, counts = ha.compare_runs({"f1": old}, [], True, True, same_input=False)
    assert gone[0]["status"] == "unverified"
    assert counts["gone"] == 0
    assert counts["unverified"] == 1


def test_thql_classifies_empty_complete_memory_result_as_success():
    assert ha.classify({"ok": True, "dataset": "memory", "memory_sources": {"queried": 1, "failed": 0}}) == (
        "success",
        False,
    )
    assert ha.classify({"ok": True, "dataset": "memory", "memory_sources": {"queried": 0, "failed": 0}}) == (
        "failed",
        False,
    )
