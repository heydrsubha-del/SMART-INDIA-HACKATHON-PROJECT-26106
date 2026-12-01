"""operator_detection.py -- Phase 7: Common Operator Detection (deterministic, explainable, local-first).

Finds *behavioural* similarity between this scan and the visitor's own earlier scans, even when sender domains, IPs, URLs and
hosting were rotated. It reports similarity to a prior observation; it NEVER identifies a person or organisation and NEVER
claims attribution. Exact-indicator overlap is Phase 3/4's job (correlate.py / entity_graph.py) and is not reused as a score here.

Method (documented in REVIEW.md):
  * score      = sum(weight[f] * similarity[f]) over families present and supported on BOTH sides; a missing / unsupported family
                 contributes 0 (it can never match). Weights are initial heuristics, not validated probabilities.
  * confidence = coverage * provenance * freshness (kept separate from the score).
  * a family QUALIFIES only on specific overlap (generic hosting/country/size/hour tags never qualify; temporal never qualifies).
  * qualifying families that cite the same evidence-register entry are ONE independent family.
  * observations are clustered into SOURCES conservatively (see may_be_same_source): sharing ANY known identity token (sender domain or
    origin network) means the same source, and an unknown dimension is never proof of independence. Repeats inside a cluster collapse
    to one candidate. A cluster is INDEPENDENT only if it cannot be the same source as this scan (some dimension known on both sides
    and different, none shared).
  * "strong" additionally needs >= 2 independent clusters that each match at probable level or better (weak matches never count);
    otherwise it is reported as "probable".
Nothing here is read by risk.py: the scanner score and verdict are never modified.
"""
from __future__ import annotations

import datetime

import attack_dna
import operator_detection_store as store
import operator_profiles as P

SCHEMA_VERSION = 1
WEIGHTS = {"ttp": 0.25, "linguistic": 0.20, "bec": 0.15, "infrastructure": 0.15, "targeting": 0.15, "temporal": 0.10}
GENERIC_DISCOUNT = 0.25
MIN_SPECIFIC = {"linguistic": 2, "bec": 2, "infrastructure": 2, "targeting": 2}      # ttp uses Phase 2's qualifier; temporal never
WEAK_SCORE, PROBABLE_SCORE, STRONG_SCORE, MIN_CONFIDENCE, STRONG_CONFIDENCE = 0.20, 0.40, 0.60, 0.25, 0.50
MIN_COMPARABLE, STRONG_FAMILIES, PROBABLE_FAMILIES, STRONG_SOURCES = 2, 3, 2, 2
STALE_PROBABLE_DAYS, STALE_WEAK_DAYS = 180, 365
MAX_CANDIDATES, MAX_SHARED_TAGS, MAX_TIMELINE = 5, 8, 20
CLASSES = ("insufficient_evidence", "weak_similarity", "probable_common_operator", "strong_behavioural_association")
CLASS_LABEL = {"insufficient_evidence": "Insufficient evidence", "weak_similarity": "Weak similarity",
               "probable_common_operator": "Probable common operator", "strong_behavioural_association": "Strong behavioural association"}
LIMITATIONS = (
    "Behavioural similarity is not attribution: it does not identify a person, group or organisation, and it is never proof that two emails share an author.",
    "Scores use initial heuristic weights and are not validated probabilities; evidence confidence is reported separately from similarity.",
    "Missing or unsupported feature families never count as matches; shared hosting, country, size or send-hour alone never produces an association.",
    "Only this visitor's own retained scans are compared; observation times are storage times, not send dates or confirmed attack events.",
    "Analyst review status is advisory and never changes a classification, the scanner score or the verdict.",
)


def _rank(c):
    return CLASSES.index(c) if c in CLASSES else 0


def _parse_ts(s):
    try:
        return datetime.datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def _age_days(older_ts, now_ts):
    a, b = _parse_ts(older_ts), _parse_ts(now_ts)
    return max(0.0, (b - a).total_seconds() / 86400.0) if a and b else None


def freshness_factor(age_days):
    """1.0 up to 30 days, falling to 0.7 at 180, 0.4 at 365 and 0.25 beyond; unknown age -> 0.5 (never full credit)."""
    if age_days is None:
        return 0.5
    if age_days <= 30:
        return 1.0
    if age_days <= 180:
        return round(1.0 - 0.3 * (age_days - 30) / 150.0, 4)
    if age_days <= 365:
        return round(0.7 - 0.3 * (age_days - 180) / 185.0, 4)
    return 0.25


def family_similarity(family, tags_a, tags_b):
    """-> (similarity 0..1, shared tags). Specific tags weigh 1, generic tags GENERIC_DISCOUNT."""
    a, b = set(tags_a), set(tags_b)
    w = lambda t: GENERIC_DISCOUNT if P.is_generic(family, t) else 1.0      # noqa: E731
    union = sum(w(t) for t in a | b)
    shared = sorted(a & b)
    return (round(sum(w(t) for t in shared) / union, 4) if union else 0.0), shared


def family_qualifies(family, shared):
    """Specific-overlap gate. temporal never qualifies; ttp reuses Phase 2's per-subfamily qualifier."""
    if family == "temporal":
        return False
    if family == "ttp":
        by = {}
        for t in shared:
            sub = P.ttp_subfamily(t)
            if sub:
                by.setdefault(sub, []).append(t[2:])
        return any(attack_dna._qualifies_for_strong(sub, sorted(tags)) for sub, tags in by.items())
    return sum(1 for t in shared if not P.is_generic(family, t)) >= MIN_SPECIFIC.get(family, 2)


def _tag_ev(fam, tags):
    te = fam.get("tag_evidence") if isinstance(fam.get("tag_evidence"), dict) else {}
    return sorted({e for t in tags for e in te.get(t, [])}, key=lambda x: (len(x), x))


def _components(fams, ev_a, ev_b):
    """Number of independent groups among qualifying families: families citing a common register entry are one group."""
    parent = {f: f for f in fams}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for i, f in enumerate(fams):
        for g in fams[i + 1:]:
            if (ev_a[f] & ev_a[g]) or (ev_b[f] & ev_b[g]):
                parent[find(f)] = find(g)
    return len({find(f) for f in fams})


def rotation_view(cur, other):
    out = {}
    for k in P.TOKEN_KINDS:
        a, b = (cur.get("tokens") or {}).get(k), (other.get("tokens") or {}).get(k)
        out[k] = "unknown" if not (a and b) else "reused" if set(a) & set(b) else "rotated"
    return out


SOURCE_DIMS = ("sender_domain", "origin_net")


def source_dims(profile):
    """{dimension: frozenset(keyed tokens)} for the identity dimensions known for this observation (unknown dimensions are absent)."""
    t = profile.get("tokens") or {}
    return {d: frozenset(t[d]) for d in SOURCE_DIMS if t.get(d)}


def may_be_same_source(a, b):
    """Conservative: True if the two observations share any known identity token, OR if no dimension is known on both sides
    (unknown is never proof of independence). Independent only when some dimension is known on both sides, differs, and nothing
    is shared."""
    comparable = False
    for d in SOURCE_DIMS:
        if a.get(d) and b.get(d):
            comparable = True
            if a[d] & b[d]:
                return True
    return not comparable


def cluster_sources(items):
    """items: list of (key, dims). Union observations that may be the same source. Observations with NO known dimension are never
    clustered or counted (they are 'unknown source'). -> list of {"keys": [...], "dims": {dim: frozenset}}."""
    known = [(k, d) for k, d in items if d]
    parent = list(range(len(known)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for i in range(len(known)):
        for j in range(i + 1, len(known)):
            if may_be_same_source(known[i][1], known[j][1]):
                parent[find(i)] = find(j)
    out = {}
    for i, (k, d) in enumerate(known):
        c = out.setdefault(find(i), {"keys": [], "dims": {}})
        c["keys"].append(k)
        for dim, toks in d.items():
            c["dims"][dim] = c["dims"].get(dim, frozenset()) | toks
    return [out[r] for r in sorted(out, key=lambda r: min(out[r]["keys"]))]


def compare_profiles(cur, other, now_ts=None):
    """PURE. Relationship between two validated profiles (cur = this scan, other = an earlier observation)."""
    now_ts = now_ts or cur.get("observed_at")
    fams, missing, comparable = [], [], []
    for f in P.FAMILIES:
        a, b = cur["families"][f], other["families"][f]
        if a["status"] != "present" or b["status"] != "present":
            why = ("missing" if "missing" in (a["status"], b["status"]) else "unsupported")
            missing.append({"family": f, "reason": why + (" (this scan)" if a["status"] != "present" else " (other observation)")})
            continue
        sim, shared = family_similarity(f, a["tags"], b["tags"])
        comparable.append(f)
        # evidence cited for a family is ONLY what supports the tags that actually matched (per-tag traceability)
        fams.append({"family": f, "weight": WEIGHTS[f], "similarity": sim, "shared_tags": shared[:MAX_SHARED_TAGS],
                     "qualifying": family_qualifies(f, shared), "evidence_current": _tag_ev(a, shared),
                     "evidence_other": _tag_ev(b, shared), "origin_current": a["origin"], "origin_other": b["origin"]})
    score = round(sum(x["weight"] * x["similarity"] for x in fams), 4)
    coverage = round(sum(WEIGHTS[f] for f in comparable), 4)
    prov = (sum(WEIGHTS[x["family"]] * min(P.PROVENANCE_WEIGHT[x["origin_current"]], P.PROVENANCE_WEIGHT[x["origin_other"]]) for x in fams)
            / coverage) if coverage else 0.0
    age = _age_days(min(cur["observed_at"], other["observed_at"]), max(cur["observed_at"], other["observed_at"], now_ts))
    fresh = freshness_factor(age)
    conf = round(coverage * prov * fresh, 4)
    qual = [x["family"] for x in fams if x["qualifying"]]
    ev_a = {x["family"]: set(x["evidence_current"]) for x in fams}
    ev_b = {x["family"]: set(x["evidence_other"]) for x in fams}
    indep = _components(qual, ev_a, ev_b) if qual else 0
    caps = []
    if len(comparable) < MIN_COMPARABLE:
        cls = "insufficient_evidence"
        caps.append("fewer than %d comparable feature families" % MIN_COMPARABLE)
    elif conf < MIN_CONFIDENCE:
        cls = "insufficient_evidence"
        caps.append("evidence confidence below %.2f" % MIN_CONFIDENCE)
    elif score >= STRONG_SCORE and indep >= STRONG_FAMILIES and conf >= STRONG_CONFIDENCE:
        cls = "strong_behavioural_association"
    elif score >= PROBABLE_SCORE and indep >= PROBABLE_FAMILIES:
        cls = "probable_common_operator"
    elif score >= WEAK_SCORE and indep >= 1:
        cls = "weak_similarity"
    else:
        cls = "insufficient_evidence"
        caps.append("no sufficiently specific overlapping family")
    if age is not None and cls != "insufficient_evidence":
        if age > STALE_WEAK_DAYS and _rank(cls) > 1:
            cls = "weak_similarity"
            caps.append("evidence older than %d days" % STALE_WEAK_DAYS)
        elif age > STALE_PROBABLE_DAYS and _rank(cls) > 2:
            cls = "probable_common_operator"
            caps.append("evidence older than %d days" % STALE_PROBABLE_DAYS)
    rot = rotation_view(cur, other)
    return {"other_scan_id": other["scan_id"], "other_observed_at": other["observed_at"], "classification": cls,
            "score": score, "confidence": conf, "confidence_parts": {"coverage": coverage, "provenance": round(prov, 4), "freshness": fresh},
            "families": fams, "missing_families": missing, "qualifying_families": qual, "independent_families": indep,
            "rotation": rot, "capped_by": caps, "source_dims": {d: sorted(t) for d, t in source_dims(other).items()}}


def _explain(c):
    fam = ", ".join(c["qualifying_families"]) or "none"
    rot = [k.replace("_", " ") for k, v in c["rotation"].items() if v == "rotated"]
    return ("%s: similarity %.2f, evidence confidence %.2f; specific overlap in %s (%d independent). %s%s" % (
        CLASS_LABEL[c["classification"]], c["score"], c["confidence"], fam, c["independent_families"],
        ("Infrastructure rotated (%s) while behaviour matched. " % ", ".join(rot)) if rot and _rank(c["classification"]) >= 2 else "",
        "Not attribution."))


def _label(i):
    return "Source " + (chr(65 + i) if i < 26 else str(i + 1))


def _timeline(sid, cur_ts, cands, hist_by_scan):
    rows = [{"scan_id": sid, "observed_at": cur_ts, "role": "current", "classification": None, "source": "This scan"}]
    for c in cands:
        rows.append({"scan_id": c["other_scan_id"], "observed_at": c["other_observed_at"], "role": "related",
                     "classification": c["classification"], "source": c["source_label"]})
    rows.sort(key=lambda r: (r["observed_at"], r["scan_id"]))
    rows = rows[:MAX_TIMELINE]
    times = [_parse_ts(r["observed_at"]) for r in rows]
    gaps = [(b - a).total_seconds() / 86400.0 for a, b in zip(times, times[1:]) if a and b]
    cadence = {"status": "insufficient", "intervals_days": [round(g, 2) for g in gaps]}
    if len(gaps) >= 2 and sum(gaps) > 0:
        mean = sum(gaps) / len(gaps)
        cv = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean if mean else 9.9
        cadence = {"status": "regular" if cv <= 0.35 else "irregular", "intervals_days": cadence["intervals_days"], "cv": round(cv, 2)}
    return rows, cadence


def _edges(cur, cands):
    out = []
    for c in cands:
        if _rank(c["classification"]) < 1:
            continue
        refs = sorted({e for x in c["families"] if x["qualifying"] for e in x["evidence_current"]})[:P.MAX_EVIDENCE]
        if not refs:                                    # no supported edge without evidence ids from THIS scan's register
            continue
        origin = P.weakest_origin(x["origin_current"] for x in c["families"] if x["qualifying"])
        out.append({"src": "scan:" + cur["scan_id"], "dst": "scan:" + c["other_scan_id"], "rel": "behavioural similarity to",
                    "basis": "behavioural_similarity", "attribution": "none", "classification": c["classification"],
                    "score": c["score"], "confidence": c["confidence"], "evidence": refs, "provenance": origin,
                    "observed_at": c["other_observed_at"], "explanation": c["explanation"]})
    return out


def detect(result, now=None, persist=True):
    """result["operator_detection"]. Never raises, never mutates `result`, never touches a score or verdict."""
    base = {"schema_version": SCHEMA_VERSION, "status": "error", "reason": "", "history_checked": 0, "candidates": [],
            "corroborating_sources": 0, "timeline": [], "cadence": {"status": "insufficient", "intervals_days": []},
            "rotation_patterns": [], "graph_edges": [], "profile_summary": {}, "saved": False, "persistence": "not_saved", "key_state": "", "limitations": list(LIMITATIONS)}
    try:
        return _detect(result, now, persist, base)
    except Exception:
        return dict(base, reason="unexpected")


def _detect(result, now, persist, base):
    key, kstate = store.get_key_status()
    base["key_state"] = kstate
    if kstate in ("missing_with_profiles", "corrupt"):
        # Never regenerate silently: older profiles carry tokens made with a key we no longer have, so continuity is unavailable
        # until the user explicitly resets (operator_detection_store.reset_identity_history()). Nothing is saved or compared.
        return dict(base, status="key_unavailable", reason=kstate)
    if kstate == "unavailable":
        return dict(base, status="storage_unavailable", reason="key_read_failed")
    cur = P.build_profile(result, key=key, now=now)
    if cur is None:
        return dict(base, status="no_identity", reason="no_valid_scan_id")
    base["profile_summary"] = {f: {"status": v["status"], "tags": len(v["tags"]), "origin": v["origin"], "evidence": list(v["evidence"]),
                                   "unsupported_tags": int(v.get("unsupported_tags") or 0)} for f, v in cur["families"].items()}
    present = [f for f in P.FAMILIES if cur["families"][f]["status"] == "present"]
    if not present:
        return dict(base, status="insufficient_profile", reason="no_supported_features")
    hist = store.load_history(exclude_scan_id=cur["scan_id"])
    saved = bool(store.save_profile(cur)) if persist else False
    base["saved"] = saved
    base["persistence"] = "persisted" if saved else ("ephemeral" if kstate == "ephemeral" else "not_saved")
    if saved:
        stored = store.load_profile(cur["scan_id"])
        if stored:
            cur["observed_at"] = stored["observed_at"]          # a re-scan keeps its first timestamp everywhere
    if hist is None:
        return dict(base, status="storage_unavailable", reason="history_read_failed")
    base["history_checked"] = len(hist)
    if not hist:
        return dict(base, status="no_history", reason="no_prior_observations")
    now_ts = cur["observed_at"]
    rels = [compare_profiles(cur, h, now_ts) for h in hist]
    useful = [r for r in rels if _rank(r["classification"]) >= 1]
    by_scan = {r["other_scan_id"]: r for r in useful}
    cur_dims = source_dims(cur)
    groups = []
    for c in cluster_sources([(r["other_scan_id"], {d: frozenset(t) for d, t in r["source_dims"].items()}) for r in useful]):
        groups.append(([by_scan[k] for k in c["keys"]], not may_be_same_source(cur_dims, c["dims"])))
    unknown = [r for r in useful if not r["source_dims"]]
    if unknown:
        groups.append((unknown, False))                           # unknown source: collapsed, never independent
    best = []
    for members, independent in groups:
        members.sort(key=lambda r: (-_rank(r["classification"]), -r["score"], -r["confidence"], r["other_scan_id"]))
        best.append(dict(members[0], repeat_observations=len(members) - 1, source_independent=independent))   # repeats reported, never corroboration
    best.sort(key=lambda r: (-_rank(r["classification"]), -r["score"], -r["confidence"], r["other_scan_id"]))
    # corroboration: independent clusters whose best match is at least PROBABLE (weak matches never count); judged BEFORE any cap
    corroborating = sum(1 for c in best if c["source_independent"] and _rank(c["classification"]) >= 2)
    reviews = store.get_reviews(cur["scan_id"])
    cands = []
    for i, c in enumerate(best[:MAX_CANDIDATES]):
        if c["classification"] == "strong_behavioural_association" and not (c["source_independent"] and corroborating >= STRONG_SOURCES):
            why = ("this source cannot be shown to be independent of the current scan (shared or unknown identity)" if not c["source_independent"]
                   else "strong needs corroboration from %d independent sources at probable level or better; found %d" % (STRONG_SOURCES, corroborating))
            c = dict(c, classification="probable_common_operator", capped_by=c["capped_by"] + [why])
        rv = reviews.get(c["other_scan_id"]) or {}
        c = dict(c, source_label=_label(i), analyst_status=rv.get("status", "unreviewed"), analyst_note=rv.get("note", ""))
        c["explanation"] = _explain(c)
        cands.append(c)
    rows, cadence = _timeline(cur["scan_id"], now_ts, cands, {})
    rotation = [{"other_scan_id": c["other_scan_id"], "rotated": sorted(k for k, v in c["rotation"].items() if v == "rotated"),
                 "reused": sorted(k for k, v in c["rotation"].items() if v == "reused")}
                for c in cands if _rank(c["classification"]) >= 2 and "rotated" in c["rotation"].values()]
    return dict(base, status="ok" if cands else "no_candidates", reason="", candidates=cands, corroborating_sources=corroborating,
                timeline=rows, cadence=cadence, rotation_patterns=rotation, graph_edges=_edges(cur, cands))


def combined_graph(entity_graph, detection):
    """Phase 4 graph (unchanged) plus behavioural-similarity edges, drawn as separate, clearly inferred relationships.
    Edges exist only for detection['graph_edges'] (each already requires evidence ids); nothing implies ownership."""
    import entity_graph as eg
    G = eg.to_correlation_graph(entity_graph)
    edges = [e for e in (detection.get("graph_edges") if isinstance(detection, dict) else []) or [] if isinstance(e, dict)]
    anchor = None
    for e in ((entity_graph or {}).get("edges") or []) if isinstance(entity_graph, dict) else []:
        side = e.get("src") if isinstance(e, dict) and isinstance(e.get("src"), dict) else {}
        if side.get("type") == "email" and side.get("id") in G:
            anchor = side["id"]
            break
    for e in edges:
        src = anchor or e["src"]
        for nid, label in ((src, "this scan"), (e["dst"], "earlier observation " + e["dst"][-8:])):
            if nid not in G:
                G.add_node(nid, kind="case", label=label)
        G.add_edge(src, e["dst"], rel="behavioural similarity (inferred; not ownership or attribution)", similarity=e["score"])
    return G
