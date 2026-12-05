"""The analysis pipeline - one call runs every module over one email.

    raw .eml bytes
        -> email_parser   (headers, Received chain, body)
        -> classifier     (ML phishing probability + explanation)
        -> header_analysis(SPF/DKIM/DMARC, spoof anomalies, BEC)
        -> ioc_extract    (URLs, look-alike domains, wallets)
        -> geolocate      (origin IP -> country, infrastructure)
        -> risk           (weighted fusion -> score + verdict)

Local threat memory is used to remember URLs, IPs and domains seen
during previous analyses.

Keeping this separate from app.py means the whole engine is testable
from the command line without Streamlit.
"""

import os

import config as C
import extortion_detection
import geolocate
import header_analysis
import ioc_extract
import qr_phishing                              # Phase 8.2: QR phishing detection (optional decoders; fail-soft)
import html_smuggling                           # Phase 8.3: HTML smuggling detection (static, dependency-free; fail-soft)
import attachment_forensics                     # Phase 8.4: static attachment forensics (never executes or extracts; fail-soft)
import community_intel
import risk

import investigation_agent                       # evidence vocabulary + scanner evidence builder (stdlib-only module)
import campaign_intel                          # Phase 3: campaign intelligence (pure, derived from Phase 2 data)
import operator_detection                       # Phase 7: common operator detection (local, deterministic, fail-soft)
import entity_graph                            # Phase 4: session-scoped, evidence-linked entity graph (derived from this result)
import attack_dna                                # Phase 2: campaign fingerprinting (pure feature extraction + local-only storage)
from classifier import load_or_train, predict
from email_parser import parse_eml
from tracker import (remember_indicator, lookup_indicator, stored_reputation,
                     refresh_stale_url_scores)

try:                                    # optional: offline origin-confidence engine
    import origin_intel
except Exception:
    origin_intel = None


def analyze_email(raw, name="uploaded", pipe=None):
    """Run every module over one raw email. Returns one result dict."""

    pipe = pipe or load_or_train()

    # ------------------------------------------------------------------
    # Core email analysis
    # ------------------------------------------------------------------
    parsed = parse_eml(raw)
    ml_prob, ml_label, top_terms = predict(pipe, parsed["full_text"])
    headers = header_analysis.analyze(parsed)
    iocs = ioc_extract.extract(parsed)
    # SCORING PATH (traced): decoded QR web URL -> merge_into_iocs() -> iocs["urls"] (risk = existing _judge_url risk, raised only by
    # structural QR evidence) -> iocs["url_score"] = max risk -> memory_url_risk below (also raised, never lowered, by stored
    # reputation) -> risk.score(url_risk=...) with the existing "suspicious_url" weight. There is no separate QR score. A clean QR URL has
    # risk 0 and adds nothing; message-context indicators alone never reach iocs; non-URL payloads (e.g. javascript:) are evidence
    # only and do not enter the score.
    # Phase 8.2: QR codes in images/attachments. Decoded web URLs are merged into iocs["urls"] (source "qr code") so threat memory,
    # URL scoring, Attack DNA, Entity Graph, Retro-Hunt and the agent use them through their existing interfaces. Fail-soft: a QR
    # problem is recorded in result["qr_phishing"] and never stops the scan; with no images the call changes nothing.
    try:
        qr_result = qr_phishing.analyze(raw=raw, parsed=parsed, iocs=iocs)
        qr_phishing.merge_into_iocs(iocs, qr_result)
    except Exception:
        qr_result = None
    # Phase 8.3: static HTML smuggling inspection of HTML bodies/attachments. Fail-soft and additive: a fault is recorded as an explicit
    # "failed" result (never a clean one), nothing is executed or rendered, and no score weight or IOC is changed.
    try:
        hs_result = html_smuggling.analyze(raw=raw, parsed=parsed)
    except Exception as exc:
        hs_result = html_smuggling.failure_result(type(exc).__name__)
    # Phase 8.4: static attachment forensics over the already size-limited parsed attachments. Fail-soft and additive: a fault is an explicit
    # "failed" result (never clean); nothing is executed, extracted to disk or fetched; no score weight or IOC is changed.
    try:
        af_result = attachment_forensics.analyze(raw=raw, parsed=parsed)
    except Exception as exc:
        af_result = attachment_forensics.failure_result(type(exc).__name__)
    # A detector fault or malformed output is an explicit ERROR result (-> manual review), never a clean one.
    try:
        extortion = extortion_detection.analyze(parsed.get("full_text", ""))
    except Exception as exc:
        extortion = extortion_detection.failure_result(type(exc).__name__)
    extortion = extortion_detection.checked(extortion)   # strict schema check; invalid -> InvalidDetectorOutput

    # ------------------------------------------------------------------
    # Local threat-intelligence memory
    # ------------------------------------------------------------------
    # A malformed URL score contributes 0 and is RECORDED (risk.score flags it and holds the verdict at Medium);
    # it must neither crash the analysis nor read as "no malicious links".
    memory_url_risk, _url_problem = risk.inspect_signal(iocs.get("url_score", 0.0))
    upstream_malformed = [{"input": "suspicious_url", "problem": _url_problem}] if _url_problem else []
    recorded = []   # (type, value) observations THIS analysis actually wrote to threat memory

    def _record(indicator, kind, reputation, category, source, score_version=None):
        if remember_indicator(indicator, kind, reputation, category, source, score_version):
            recorded.append((kind, str(indicator).strip().lower()))

    # Locally cached URL scores from an older version of the URL heuristics are recomputed once, so an
    # obsolete result (e.g. a false positive since fixed) is not reused as evidence.
    try:
        refresh_stale_url_scores(lambda u: ioc_extract._judge_url(u)["risk"], ioc_extract.URL_SCORE_VERSION)
    except Exception:
        pass

    # Remember URLs and reuse previous URL reputation.
    try:
        url_entries = list(iocs.get("urls", []))
    except Exception:
        url_entries = []
    for entry_index, url_info in enumerate(url_entries):
        # Each entry is processed independently: one malformed entry must not stop the rest, and threat memory
        # must never break email analysis.
        try:
            if not isinstance(url_info, dict):
                continue

            # An entry without a usable URL is skipped silently: there is nothing to score or remember, and its
            # "risk" must not raise irrelevant malformed-input warnings.
            indicator = url_info.get("url", "")
            if not isinstance(indicator, str) or not indicator.strip():
                continue

            # A URL is present, so its risk must be a valid 0..1 number. An ABSENT "risk" key is passed on as None
            # and is recorded as "missing" - it is never defaulted to a clean 0.0.
            current_risk, entry_problem = risk.inspect_signal(url_info.get("risk"))
            if entry_problem:
                # A malformed per-URL risk is RECORDED for review (it contributes nothing to the score) and is never
                # written to threat memory (storing 0.0 would plant a false "clean" reputation). Its previous
                # stored reputation, if any, is still consulted below.
                upstream_malformed.append({"input": "suspicious_url_entry[{}]".format(entry_index),
                                           "problem": entry_problem})

            # Save this URL in local memory (valid scores only).
            if not entry_problem:
                _record(indicator, "url", current_risk, "observed", "local_analysis",
                        ioc_extract.URL_SCORE_VERSION)

            # Check whether this URL was previously seen.
            previous = lookup_indicator(indicator, "url")

            if previous:
                # Obsolete local heuristic scores (older score_version) are ignored; feed
                # intelligence and current-version scores are kept.
                previous_reputation = stored_reputation(
                    previous, ioc_extract.URL_SCORE_VERSION
                )

                # Previous evidence can increase risk,
                # but never reduce current evidence.
                if previous_reputation is not None:
                    memory_url_risk = max(
                        memory_url_risk,
                        previous_reputation
                    )
        except Exception:
            continue

    # ------------------------------------------------------------------
    # Remember IPs and domains
    # ------------------------------------------------------------------
    try:
        for ip in iocs.get("ips", []):
            indicator = str(ip).strip()

            if indicator:
                _record(indicator, "ip", 0.5, "observed", "local_analysis")

        for domain in iocs.get("domains", []):
            indicator = str(domain).strip()

            if indicator:
                _record(indicator, "domain", 0.5, "observed", "local_analysis")

    except Exception:
        # Threat memory must never break email analysis.
        pass

    # ------------------------------------------------------------------
    # Geographic / infrastructure analysis
    # ------------------------------------------------------------------
    geo = geolocate.trace(parsed)

    # Origin confidence is computed ONCE here, with the raw headers, and stored on the result. The
    # Origin panel and the AI assessment both read this object, so they cannot report different numbers
    # for the same metric. (Never affects the score.)
    origin_assessment = None
    origin_status = {"state": "unavailable", "error": ""}       # additive record of WHY there may be no assessment (never scored)
    if origin_intel is not None:
        try:
            origin_assessment = origin_intel.assess_origin(parsed, geo, raw=raw)
            origin_status = {"state": "ok", "error": ""}
        except Exception as exc:
            origin_assessment = None
            origin_status = {"state": "failed", "error": type(exc).__name__}

    # ------------------------------------------------------------------
    # Final weighted risk score
    # ------------------------------------------------------------------
    verdict = risk.score(
        ml_prob=ml_prob,
        auth_fail=headers["auth_fail_score"],
        header_anomaly=headers["anomaly_score"],
        url_risk=memory_url_risk,
        origin_risk=geo["origin_risk"],
        bec_score=headers["bec"]["score"],
        # Defence in depth (checked() already guarantees this): a non-detected result can never feed the override.
        extortion_score=extortion.get("strength", 0.0) if extortion.get("detected") is True else 0.0,
        extortion_confidence=extortion.get("confidence", 0.0) if extortion.get("detected") is True else 0.0,
        extortion_review=bool(extortion.get("error") or (extortion.get("detected") and extortion.get("needs_review"))),
        upstream_malformed=upstream_malformed,
    )

    # Community intelligence (feature-flagged, OFF by default): contextual only, looked up AFTER scoring, never affects it.
    community = community_intel.lookup(parsed, iocs, geo)

    # ------------------------------------------------------------------
    # Unified result object
    # ------------------------------------------------------------------
    result = {
        "name": name,
        "parsed": parsed,
        "ml": {
            "prob": ml_prob,
            "label": ml_label,
            "top_terms": top_terms,
        },
        "headers": headers,
        "extortion": extortion,
        "iocs": iocs,
        "geo": geo,
        "origin_intel": origin_assessment,
        "origin_intel_status": origin_status,
        "recorded_indicators": recorded,
        "score": verdict["score"],
        "level": verdict["level"],
        "color": verdict["color"],
        "verdict": verdict,
    }
    if community is not None:               # key exists only when the feature is enabled
        result["community_intel"] = community
    if qr_result is not None:
        result["qr_phishing"] = qr_result
    result["html_smuggling"] = hs_result
    result["attachment_forensics"] = af_result
    # Phase 1: additive, traceable evidence. Never alters a score or verdict and never breaks the scan.
    try:
        result["scan_id"] = investigation_agent.scan_id_for(raw)
    except Exception:
        result.setdefault("scan_id", "")
    # Phase 2: campaign fingerprinting. Pure extraction + fail-soft local storage/lookup, computed
    # BEFORE build_scan_evidence() so that function can stay deterministic and DB-free -- it only
    # ever reads these two precomputed fields. Never alters score/verdict; a storage problem here
    # degrades to "no history available", never an exception that could break the scan.
    try:
        _hist = []                           # filled by find_matches() from its own single bounded read
        result["campaign_fingerprint"], result["campaign_matches"] = attack_dna.find_matches(result, history_sink=_hist)
    except Exception:
        _hist = []
        result["campaign_fingerprint"], result["campaign_matches"] = None, {"status": "error", "matches": [], "history_checked": 0}
    # Phase 3: pure derivation from the Phase 2 outputs above (no extra DB query); fail-soft, never touches score/verdict.
    try:
        result["campaign_intel"] = campaign_intel.build_campaign_intel(
            result.get("campaign_fingerprint"), result.get("campaign_matches"), _hist)
    except Exception:
        result["campaign_intel"] = None
    try:
        result["evidence_register"], result["scan_findings"] = investigation_agent.build_scan_evidence(result)
    except Exception as exc:
        result["evidence_register"], result["scan_findings"] = [], []
        result["evidence_error"] = type(exc).__name__
    # Phase 4: entity graph. Consumes the evidence register built just above (edges cite its ids) and persists to
    # the visitor's own database only; fail-soft, never touches score/verdict, never changes the register.
    try:
        result["entity_graph"] = entity_graph.build_entity_graph(result)
    except Exception:
        result["entity_graph"] = None
    # Phase 7: behavioural common-operator detection over this visitor's own retained scans. Reads the register/Phase 2 data
    # built above, persists only a minimal profile to the visitor's own database, makes no network call, never touches score/verdict.
    try:
        result["operator_detection"] = operator_detection.detect(result)
    except Exception:
        result["operator_detection"] = None
    return result


def list_samples():
    """Sample .eml files shipped in samples/, phishing first for the demo."""
    if not os.path.isdir(C.SAMPLE_DIR):
        return []

    files = sorted(
        f for f in os.listdir(C.SAMPLE_DIR)
        if f.endswith(".eml")
    )

    return [
        os.path.join(C.SAMPLE_DIR, f)
        for f in files
    ]


def analyze_all_samples(pipe=None):
    """Analyse every shipped sample - powers the case table and correlation."""

    pipe = pipe or load_or_train()

    results = []

    for path in list_samples():
        try:
            with open(path, "rb") as fh:
                results.append(
                    analyze_email(
                        fh.read(),
                        os.path.basename(path),
                        pipe
                    )
                )

        except Exception as exc:
            # Never kill the whole run because of one sample.
            results.append({
                "name": os.path.basename(path),
                "error": str(exc)
            })

    return results


if __name__ == "__main__":
    print(
        "{:28} {:>6}  {:9} {:5} {:5} {:5}  {}".format(
            "sample",
            "score",
            "verdict",
            "spf",
            "dkim",
            "dmarc",
            "origin"
        )
    )

    print("-" * 100)

    for result in analyze_all_samples():

        if "error" in result:
            print(
                "{:28} ERROR {}".format(
                    result["name"],
                    result["error"]
                )
            )
            continue

        origin = result["geo"]["origin"]

        print(
            "{:28} {:6.1f}  {:9} {:5} {:5} {:5}  {} ({}, {})".format(
                result["name"],
                result["score"],
                result["level"],
                result["headers"]["spf"],
                result["headers"]["dkim"],
                result["headers"]["dmarc"],
                origin.get("ip", "-"),
                origin.get("country", "?"),
                origin.get("infra_label", "?")
            )
        )