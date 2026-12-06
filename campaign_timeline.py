"""campaign_timeline.py -- Phase 8.7: Unified Campaign Timeline.

PURE and LOCAL: no database, network, AI, URL fetch or attachment/HTML execution; inputs are never mutated and nothing here
changes a score or verdict. It only RE-ORGANISES data the scanner already produced (evidence register S#, scan findings SF#,
Attack DNA matches, campaign_intel, Entity Graph, Phase 8 thread reconstruction) into normalised events and evidence-backed
campaign groupings. Every event and every correlation cites its source module and evidence ids; nothing is invented.

Correlation rules (deliberately conservative; see CORRELATION_RULES):
  * A pair of messages is LINKED only through signal classes: thread (Message-ID/In-Reply-To/References), attack_dna (strong
    classification only), infrastructure (shared routable IP / domain / URL host / entity-graph entity), attachment_hash,
    sender_identity (shared sender entity). Subject, wording or a single shared indicator never creates membership.
  * direct_evidence  = thread link.  strongly_supported = >= 2 INDEPENDENT classes.  possible = exactly one non-thread class
    (reported as an unresolved association, never merged into a campaign).
  * An indicator seen in more than MAX_FANOUT messages is treated as non-discriminating and ignored.
Entry point: build_timeline(cases, thread=None, now=None) -> dict.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

SCHEMA_VERSION = 1
MAX_CASES = 500
MAX_EVENTS_PER_SCAN = 60
MAX_EVENTS_TOTAL = 20000
MAX_INDICATORS_PER_SCAN = 200
MAX_FANOUT = 25
MAX_PAIR_OPS = 50000
MAX_LINKS_SHOWN = 200
MAX_TEXT = 300
_SCAN_RE = re.compile(r"^SC-[0-9a-f]{32}$")
_EVID_RE = re.compile(r"^S\d{1,5}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

CORRELATION_RULES = (
    "Membership needs a direct thread link or at least two independent signal classes; one shared indicator never suffices.",
    "Shared IP, domain or subject alone never proves campaign identity; widely shared indicators are ignored as non-discriminating.",
    "Attack DNA contributes only its own 'strong' classification as a class; 'weak' is similarity and stays a possible association.",
    "Missing data never creates a relationship, a timestamp or a confidence value.",
)
LIMITATIONS = (
    "A campaign here is a group of messages linked by the evidence listed, not an attributed actor and not a malicious verdict.",
    "Finding events carry their message's email-reported Date; that header is sender-controlled and is not the time of detection.",
    "Retained-observation times are storage times with no recorded timezone; they are shown in the uncertain-time section.",
    "Only messages analysed in this session (and Attack DNA's retained observations) can be correlated.",
)
_CLASSES_STRONG = ("attack_dna", "infrastructure", "attachment_hash", "sender_identity")
_TYPE_MAP = {"authentication": "authentication_observation", "URL": "indicator_observed", "domain": "indicator_observed",
             "header": "sender_identity_observation", "BEC": "sender_identity_observation", "extortion": "content_indicator",
             "campaign fingerprint": "fingerprint_observation", "campaign intelligence": "fingerprint_observation",
             "infrastructure": "infrastructure_observation", "GeoIP": "infrastructure_observation",
             "threat intelligence": "intel_observation", "QR": "forensic_finding", "HTML": "forensic_finding", "AF": "forensic_finding"}
_RANK = {"message_observed": 0, "sender_identity_observation": 1, "authentication_observation": 2, "indicator_observed": 3,
         "infrastructure_observation": 4, "forensic_finding": 5}


def _txt(v, n=MAX_TEXT):
    return _CTRL_RE.sub(" ", str(v if v is not None else ""))[:n].strip()


def _id(*parts):
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8", "replace")).hexdigest()


def _unit(v):
    return round(float(v), 4) if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 1 else None


def parse_ts(text, ts_type, now=None):
    """-> timestamp dict. value is UTC ISO only when the text carried an explicit zone and is plausible; otherwise None
    (quality says why). Nothing is guessed: no_timezone / invalid / missing / implausible are never turned into a time."""
    now = now or datetime.now(timezone.utc)
    t = _txt(text, 120)
    out = {"value": None, "type": ts_type, "original": t or None, "tz_offset": None, "quality": "missing"}
    if not t:
        return out
    naive = False
    d = None
    iso = re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", t)
    try:
        if iso:
            d = datetime.fromisoformat(t.replace("Z", "+00:00").replace(" ", "T", 1))
        else:
            d = parsedate_to_datetime(t)
    except Exception:
        d = None
    if d is None:
        out["quality"] = "invalid"
        return out
    if d.tzinfo is None:
        out["quality"] = "no_timezone"
        return out
    try:
        off = d.utcoffset()
        u = d.astimezone(timezone.utc)
    except Exception:
        out["quality"] = "invalid"
        return out
    out["tz_offset"] = "%s%02d:%02d" % ("-" if off < timedelta(0) else "+", abs(off.total_seconds()) // 3600, abs(off.total_seconds()) % 3600 // 60)
    if u.year < 1995 or u > now + timedelta(days=1):
        out["quality"] = "implausible"
        return out
    out["value"] = u.isoformat(timespec="seconds")
    out["quality"] = "ok"
    return out


def _bucket(ts):
    return "dated" if ts["quality"] == "ok" else ("undated" if ts["quality"] == "missing" else "uncertain")


def _host(v):
    h = _txt(v, 260).lower().rstrip(".")
    return h if h and _HOST_RE.match(h) and ".." not in h else None


def _routable_ip(v):
    try:
        return str(ipaddress.ip_address(_txt(v, 64))) if ipaddress.ip_address(_txt(v, 64)).is_global else None
    except Exception:
        return None


def _vals(seq, keys):
    for x in (seq if isinstance(seq, list) else [])[:MAX_INDICATORS_PER_SCAN]:
        if isinstance(x, dict):
            for k in keys:
                if isinstance(x.get(k), str):
                    yield x[k]
                    break
        elif isinstance(x, str):
            yield x


def _freemail():
    try:
        import config
        return frozenset(str(d).lower() for d in getattr(config, "FREEMAIL_DOMAINS", ()))
    except Exception:
        return frozenset()


def _scan_view(r, free, now):
    """Validated, bounded view of one analysed result, or None when it has no valid scan id."""
    if not isinstance(r, dict):
        return None
    sid = r.get("scan_id")
    if not (isinstance(sid, str) and _SCAN_RE.match(sid)):
        return None
    p = r.get("parsed") if isinstance(r.get("parsed"), dict) else {}
    iocs = r.get("iocs") if isinstance(r.get("iocs"), dict) else {}
    reg = [e for e in (r.get("evidence_register") if isinstance(r.get("evidence_register"), list) else [])[:400]
           if isinstance(e, dict) and isinstance(e.get("id"), str) and _EVID_RE.match(e["id"]) and e.get("scan_id") == sid]
    sev = {}
    for f in (r.get("scan_findings") if isinstance(r.get("scan_findings"), list) else [])[:400]:
        if isinstance(f, dict) and isinstance(f.get("evidence_ids"), list):
            for i in f["evidence_ids"][:20]:
                if isinstance(i, str) and f.get("severity") in ("critical", "high", "medium", "low", "info"):
                    sev.setdefault(i, f["severity"])
    ind = {}      # indicator -> bounded provenance list (where it was validated from)

    def add_ind(key, prov):
        pv = ind.setdefault(key, [])
        if prov not in pv and len(pv) < 5:
            pv.append(prov)

    for d in _vals(iocs.get("domains"), ("domain", "value", "host")):
        h = _host(d)
        if h and h not in free:
            add_ind("domain:" + h, {"source_module": "ioc_extract", "source_reference": "result.iocs.domains"})
    for u in _vals(iocs.get("urls"), ("host", "domain")):
        h = _host(u)
        if h and h not in free:
            add_ind("domain:" + h, {"source_module": "ioc_extract", "source_reference": "result.iocs.urls"})
    for i in _vals(iocs.get("ips"), ("ip", "value")):
        a = _routable_ip(i)
        if a:
            add_ind("ip:" + a, {"source_module": "ioc_extract", "source_reference": "result.iocs.ips"})
    for e in reg:
        m = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        ep = {"source_module": _txt(e.get("source"), 60), "evidence_id": e["id"], "source_reference": _txt(e.get("source_reference"), 80)}
        if isinstance(m.get("sha256"), str) and _SHA_RE.match(m["sha256"].lower()):
            add_ind("sha256:" + m["sha256"].lower(), ep)
        for k in ("host", "domain"):
            h = _host(m.get(k)) if isinstance(m.get(k), str) else None
            if h and h not in free and e.get("type") in ("QR", "HTML", "AF", "URL"):
                add_ind("domain:" + h, ep)
    eg = r.get("entity_graph") if isinstance(r.get("entity_graph"), dict) else {}
    ents = {}
    for ed in (eg.get("edges") if isinstance(eg.get("edges"), list) else [])[:300]:
        if isinstance(ed, dict):
            for side in (ed.get("src"), ed.get("dst")):
                if isinstance(side, dict) and isinstance(side.get("id"), str) and len(ents) < 100:
                    ents[side["id"]] = {"id": _txt(side["id"], 80), "type": _txt(side.get("type"), 20), "label": _txt(side.get("label"), 80)}
    cm = r.get("campaign_matches") if isinstance(r.get("campaign_matches"), dict) else {}
    ci = r.get("campaign_intel") if isinstance(r.get("campaign_intel"), dict) else {}
    return {"sid": sid, "name": _txt(r.get("name"), 80), "reg": reg, "sev": sev, "ind": ind, "ents": ents,
            "msg_ts": parse_ts(p.get("date"), "email_reported_date", now), "eg": eg,
            "matches": [m for m in (cm.get("matches") if isinstance(cm.get("matches"), list) else [])[:20] if isinstance(m, dict)],
            "rels": [m for m in (ci.get("relationships") if isinstance(ci.get("relationships"), list) else [])[:20] if isinstance(m, dict)]}


def _event(sid, etype, title, desc, ts, src, evid, entities, indicators, prov, observed=None, inferred=None, sev=None, conf=None, limits=()):
    eid = "EV-" + _id(sid, src, etype, ",".join(evid), title)[:16]
    return {"event_id": eid, "campaign_id": None, "scan_id": sid, "timestamp": ts["value"], "timestamp_type": ts["type"],
            "timestamp_original": ts["original"], "timestamp_tz_offset": ts["tz_offset"], "timestamp_quality": ts["quality"],
            "event_type": etype, "title": _txt(title, 120), "description": _txt(desc), "severity": sev, "confidence": conf,
            "source_module": _txt(src, 60), "evidence_ids": ["%s:%s" % (sid, i) for i in evid], "related_entities": entities,
            "related_indicators": sorted(indicators)[:20], "provenance": prov, "observed_data": observed, "inferred_data": inferred,
            "correlation_reasons": [], "limitations": list(limits)}


def _scan_events(v, now):
    sid, ev, mts = v["sid"], [], v["msg_ts"]
    ents = sorted(v["ents"].values(), key=lambda e: e["id"])[:10]
    ev.append(_event(sid, "message_observed", "Message in campaign scope: %s" % (v["name"] or sid), "Email-reported Date of the message.", mts,
                     "email_parser", [], ents, [], {"scan_id": sid, "source_module": "email_parser", "origin": "untrusted_claim",
                     "source_reference": "result.parsed.date"}, observed={"date_header": mts["original"]},
                     limits=["Date header is sender-controlled."]))
    gaps = 0
    for e in v["reg"]:
        if e.get("status") not in ("ok", "partial"):
            gaps += 1
            continue
        m = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        typ = e.get("type")
        if typ in ("QR", "HTML", "AF") or any(k in m for k in ("qr_evidence_id", "hs_evidence_id", "af_evidence_id")):
            etype = "forensic_finding"
        else:
            etype = _TYPE_MAP.get(typ)
        if etype is None:
            continue
        origin = _txt(e.get("origin"), 24)
        inferred = origin in ("inference", "historical")
        obs = {"observation": _txt(e.get("observation")), "metadata": {k: (x if isinstance(x, (bool, int, float)) else _txt(x, 80))
               for k, x in list(m.items())[:8] if not isinstance(x, (dict, list))}}
        conf = _txt(e["confidence"], 10) if isinstance(e.get("confidence"), str) else (_unit(e.get("confidence")))
        inds = {i for i, pv in v["ind"].items() if any(x.get("evidence_id") == e["id"] for x in pv)}   # validated indicators only, by evidence id
        ev.append(_event(sid, etype, "%s: %s" % (typ, _txt(e.get("source"), 40)), e.get("observation"), dict(mts, type="inherited_email_reported_date"),
                         _txt(e.get("source"), 60), [e["id"]], ents if etype != "indicator_observed" else [], inds,
                         {"scan_id": sid, "source_module": _txt(e.get("source"), 60), "origin": origin, "evidence_id": e["id"],
                          "source_reference": _txt(e.get("source_reference"), 80)},
                         observed=None if inferred else obs, inferred=obs if inferred else None, sev=v["sev"].get(e["id"]), conf=conf,
                         limits=["Time is inherited from the message Date header, not a detection time."] + (
                             ["Inferred or historical evidence, not directly observed."] if inferred else [])))
    for rel in v["rels"]:
        ts = parse_ts(rel.get("observed_at"), "retained_storage_time", now)
        if rel.get("classification") not in ("strong", "weak") or not isinstance(rel.get("observation_ref"), str) or not _SCAN_RE.match(rel["observation_ref"]):
            continue
        strong = rel["classification"] == "strong"
        e = _event(rel["observation_ref"], "related_retained_observation", "Similar retained observation (%s similarity)" % rel["classification"],
                   "Attack DNA similarity between this message and a retained earlier observation. Similarity, not proof of common origin.", ts,
                   "attack_dna", [], [], [], {"scan_id": v["sid"], "source_module": "attack_dna", "origin": "historical",
                   "source_reference": "result.campaign_intel.relationships"},
                   inferred={"classification": rel["classification"], "supporting_families": [_txt(f, 30) for f in (rel.get("supporting_families") or [])[:8]]},
                   conf=_unit(rel.get("phase2_confidence")), limits=["Storage time has no recorded timezone.", "Related to scan %s." % v["sid"]])
        e["relation_strength"] = "strongly_supported" if strong else "possible"
        e["phase2_score"] = _unit(rel.get("phase2_score"))
        e["related_scan_id"] = v["sid"]
        e["correlation_reasons"] = ["attack_dna:%s:%s" % (rel["classification"], ",".join(_txt(f, 30) for f in (rel.get("supporting_families") or [])[:8]))]
        ev.append(e)
    return ev[:MAX_EVENTS_PER_SCAN], gaps, max(0, len(ev) - MAX_EVENTS_PER_SCAN)


def _links(views, thread):
    """-> pairs {(a,b): {class: {"reasons":[...], "evidence":[...]}}}; bounded."""
    pairs, ops, ignored = {}, 0, 0
    ids = set(views)

    def add(a, b, cls, reason, evidence=()):
        if a == b or a not in ids or b not in ids:
            return
        k = (a, b) if a < b else (b, a)
        c = pairs.setdefault(k, {}).setdefault(cls, {"reasons": [], "evidence": []})
        if reason not in c["reasons"] and len(c["reasons"]) < 6:
            c["reasons"].append(reason)
        for x in evidence:
            if x not in c["evidence"] and len(c["evidence"]) < 10:
                c["evidence"].append(x)

    index = {}
    for sid, v in views.items():
        for i in v["ind"]:
            index.setdefault(i, []).append(sid)
    for i, lst in sorted(index.items()):
        if len(lst) < 2:
            continue
        if len(lst) > MAX_FANOUT:
            ignored += 1
            continue
        cls = "attachment_hash" if i.startswith("sha256:") else "infrastructure"
        lst = sorted(lst)
        for x in range(len(lst)):
            for y in range(x + 1, len(lst)):
                ops += 1
                if ops > MAX_PAIR_OPS:
                    return pairs, ignored, True
                add(lst[x], lst[y], cls, "shared %s %s" % (i.split(":", 1)[0], i.split(":", 1)[1][:80]))
    for sid, v in views.items():
        for m in v["matches"]:
            o = m.get("scan_id")
            if m.get("classification") == "strong" and isinstance(o, str):
                fams = m.get("qualifying_families") if isinstance(m.get("qualifying_families"), list) else []
                add(sid, o, "attack_dna", "Attack DNA strong similarity (families: %s)" % ",".join(_txt(f, 30) for f in fams[:6] if isinstance(f, str)))
        eg = v["eg"] if isinstance(v.get("eg"), dict) else {}
        for se in (eg.get("shared_entities") if isinstance(eg.get("shared_entities"), list) else [])[:50]:
            if not isinstance(se, dict):
                continue                                   # malformed record: skipped, never an artificial relationship
            ent = se.get("entity") if isinstance(se.get("entity"), dict) else {}
            scans = se.get("scans") if isinstance(se.get("scans"), list) else []
            if not ent or not scans:
                continue
            cls = "sender_identity" if ent.get("type") == "sender" else "infrastructure"
            for sc in scans[:25]:
                if not isinstance(sc, dict) or not isinstance(sc.get("scan_id"), str) or not _SCAN_RE.match(sc["scan_id"]):
                    continue
                evs = sc.get("evidence") if isinstance(sc.get("evidence"), list) else []
                add(sid, sc["scan_id"], cls, "shared entity-graph %s %s" % (_txt(ent.get("type"), 12), _txt(ent.get("label"), 60)),
                    [_txt(x, 80) for x in evs[:5] if isinstance(x, str)])
    for c in (thread.get("conversations") if isinstance(thread, dict) and isinstance(thread.get("conversations"), list) else [])[:500]:
        if not isinstance(c, dict) or not isinstance(c.get("messages"), dict):
            continue
        mem = sorted({m.get("scan_id") for m in c["messages"].values() if isinstance(m, dict) and isinstance(m.get("scan_id"), str)} & ids)
        for a, b in zip(mem, mem[1:]):
            add(a, b, "thread", "same reconstructed conversation %s (Message-ID/In-Reply-To/References)" % _txt(c.get("id"), 20))
    return pairs, ignored, False


def _category(classes):
    if "thread" in classes:
        return "direct_evidence"
    return "strongly_supported" if sum(1 for c in classes if c in _CLASSES_STRONG) >= 2 else "possible"


def _find(p, x):
    while p[x] != x:
        p[x] = p[p[x]]
        x = p[x]
    return x


def _summary(members, events, links, unresolved, gaps, views):
    dated = sorted(e["timestamp"] for e in events if e["timestamp_quality"] == "ok" and e["event_type"] == "message_observed")
    first, last = (dated[0], dated[-1]) if dated else (None, None)
    dur = int((datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds()) if first and last else None
    inds = {i for s in members for i in views[s]["ind"]}      # every validated indicator of the member messages
    ents = {x["id"] for e in events for x in e["related_entities"]}
    cats = {}
    for l in links:
        cats[l["category"]] = cats.get(l["category"], 0) + 1
    return {"messages": len(members), "first_seen": first, "last_seen": last, "duration_seconds": dur,
            "first_last_basis": "email-reported Date headers of member messages (sender-controlled)" if first else "no reliable member timestamps",
            "distinct_indicators": len(inds), "related_entities": len(ents),
            "forensic_findings": sum(1 for e in events if e["event_type"] == "forensic_finding"),
            "source_modules": sorted({e["source_module"] for e in events}), "link_categories": cats,
            "unresolved_associations": len(unresolved), "evidence_gaps": gaps,
            "statement": "Grouping reflects shared evidence only; it does not establish that the campaign is malicious or attributed."}


def _indicator_list(mem, views):
    out = {}
    for s in mem:
        for i, pv in views[s]["ind"].items():
            o = out.setdefault(i, {"indicator": i, "type": i.split(":", 1)[0], "value": i.split(":", 1)[1], "scans": {}})
            if len(o["scans"]) < 25:
                o["scans"][s] = list(pv)
    return [out[k] for k in sorted(out)[:300]]


def input_fingerprint(cases, thread=None, now=None):
    """Deterministic, bounded SHA-256 over everything build_timeline() reads: validated per-message views (evidence register,
    findings severity, IOCs/indicators, entity graph, Attack DNA matches, campaign_intel relationships, Date header) in scan-id
    order, plus thread conversation membership. Returns None when it cannot be computed (callers must not cache then)."""
    import json
    try:
        now = now or datetime.now(timezone.utc)
        free = _freemail()
        seen, views = set(), []
        for r in (list(cases)[:MAX_CASES * 2] if isinstance(cases, (list, tuple)) else []):
            v = _scan_view(r, free, now)
            if v and v["sid"] not in seen and len(views) < MAX_CASES:
                seen.add(v["sid"])
                views.append(v)
        h = hashlib.sha256(b"ctl-fp-v1")
        for v in sorted(views, key=lambda x: x["sid"]):
            eg = v["eg"]
            c = {k: v[k] for k in ("sid", "name", "reg", "sev", "ind", "ents", "matches", "rels")}
            c["date"] = [v["msg_ts"]["original"], v["msg_ts"]["quality"]]
            c["shared"] = eg.get("shared_entities") if isinstance(eg.get("shared_entities"), list) else []
            c["shared"] = c["shared"][:50]
            h.update(json.dumps(c, sort_keys=True, default=str).encode("utf-8", "replace"))
        convs = []
        for c in (thread.get("conversations") if isinstance(thread, dict) and isinstance(thread.get("conversations"), list) else [])[:500]:
            if isinstance(c, dict) and isinstance(c.get("messages"), dict):
                convs.append([_txt(c.get("id"), 20), sorted({m.get("scan_id") for m in c["messages"].values()
                                                             if isinstance(m, dict) and isinstance(m.get("scan_id"), str)})])
        h.update(json.dumps(sorted(convs, key=lambda x: x[0]), default=str).encode("utf-8", "replace"))
        return h.hexdigest()
    except Exception:
        return None


def build_timeline(cases, thread=None, now=None):
    """Never raises. cases: iterable of analyzer result dicts (not mutated). thread: thread_reconstruction.reconstruct() output or None."""
    try:
        return _build(cases, thread, now)
    except Exception as exc:
        return {"schema": SCHEMA_VERSION, "status": "error", "reason": type(exc).__name__, "campaigns": [], "unassigned_scans": [],
                "skipped": {}, "limitations": list(LIMITATIONS)}


def _build(cases, thread, now):
    now = now or datetime.now(timezone.utc)
    free = _freemail()
    seq = list(cases)[:MAX_CASES * 2] if isinstance(cases, (list, tuple)) else []
    truncated = len(seq) > MAX_CASES
    skipped = {"invalid": 0, "duplicate_scan": 0}
    views = {}
    for r in seq:
        v = _scan_view(r, free, now)
        if v is None:
            skipped["invalid"] += 1
        elif v["sid"] in views:
            skipped["duplicate_scan"] += 1          # identical bytes -> identical scan id: one record, never double-counted
        elif len(views) < MAX_CASES:
            views[v["sid"]] = v
        else:
            truncated = True
    base = {"schema": SCHEMA_VERSION, "status": "ok" if views else "no_data", "rules": list(CORRELATION_RULES), "skipped": skipped,
            "truncated": truncated, "limit": MAX_CASES, "campaigns": [], "unassigned_scans": [], "limitations": list(LIMITATIONS),
            "ignored_nondiscriminating_indicators": 0}
    if not views:
        return base
    pairs, ignored, pair_trunc = _links(views, thread)
    base["ignored_nondiscriminating_indicators"] = ignored
    if pair_trunc:
        base["limitations"].append("Correlation was cut at %d comparisons; some relationships may be missing." % MAX_PAIR_OPS)
    par = {s: s for s in views}
    linkinfo = {}
    for k, classes in pairs.items():
        cat = _category(classes)
        linkinfo[k] = (cat, classes)
        if cat != "possible":
            par[_find(par, k[0])] = _find(par, k[1])
    groups = {}
    for s in sorted(views):
        groups.setdefault(_find(par, s), []).append(s)
    total, seen_ev, dup = 0, set(), 0
    retained = {}
    for gid, mem in sorted(groups.items()):
        strong_hist = any(m.get("classification") == "strong" for s in mem for m in views[s]["matches"])
        if len(mem) < 2 and not strong_hist:
            base["unassigned_scans"].extend(mem)
            continue
        cid = "CMP-" + _id(*mem)[:12]
        events, gaps, cut = [], 0, 0
        for s in mem:
            ev, g, c = _scan_events(views[s], now)
            gaps += g
            cut += c
            for e in ev:
                if e["event_id"] in seen_ev:
                    dup += 1
                    continue
                if total >= MAX_EVENTS_TOTAL:
                    base["truncated"] = True
                    break
                seen_ev.add(e["event_id"])
                total += 1
                e["campaign_id"] = cid
                if e["event_type"] != "related_retained_observation":
                    mine = [l for l in linkinfo.items() if s in l[0] and l[1][0] != "possible"][:3]
                    e["correlation_reasons"] = ["%s with %s: %s" % (c, o, "; ".join(r for cl in cls.values() for r in cl["reasons"][:2]))
                                                for (a, b), (c, cls) in mine for o in [b if a == s else a]][:3]
                events.append(e)
        links = [{"scans": list(k), "category": cat, "classes": {c: d for c, d in cls.items()}}
                 for k, (cat, cls) in sorted(linkinfo.items()) if cat != "possible" and k[0] in mem][:MAX_LINKS_SHOWN]
        unres = [{"scans": list(k), "category": "possible", "classes": cls} for k, (cat, cls) in sorted(linkinfo.items())
                 if cat == "possible" and (k[0] in mem or k[1] in mem)][:MAX_LINKS_SHOWN]
        key = lambda e: (e["timestamp"] or "", _RANK.get(e["event_type"], 9), e["event_id"])
        dated = sorted((e for e in events if _bucket({"quality": e["timestamp_quality"]}) == "dated"), key=key)
        uncertain = sorted((e for e in events if _bucket({"quality": e["timestamp_quality"]}) == "uncertain"), key=lambda e: (e["timestamp_original"] or "", e["event_id"]))
        undated = sorted((e for e in events if _bucket({"quality": e["timestamp_quality"]}) == "undated"), key=lambda e: e["event_id"])
        lim = list(LIMITATIONS)
        if cut:
            lim.append("%d event(s) beyond the per-message limit of %d were not listed." % (cut, MAX_EVENTS_PER_SCAN))
        base["campaigns"].append({"campaign_id": cid, "members": mem, "events": dated, "uncertain_time_events": uncertain,
                                  "undated_events": undated, "correlations": links, "unresolved_associations": unres,
                                  "summary": _summary(mem, events, links, unres, gaps, views),
                                  "indicators": _indicator_list(mem, views),
                                  "limitations": lim})
    base["duplicate_events_dropped"] = dup
    base["campaigns"].sort(key=lambda c: (c["summary"]["first_seen"] or "~", c["campaign_id"]))
    return base
