"""Phase 8: Email Thread Reconstruction Engine.

PURE and LOCAL: no database, no network, no AI, no HTML/attachment execution, no mutation of its inputs.
Relationships are built ONLY from Message-ID / In-Reply-To / References header values; sender, subject or
domain similarity never creates an edge or merges conversations. Every edge and finding cites thread evidence
items (TE#) that quote the original header value and name the scan it came from.

Finding categories (never everything-is-malicious):
  confirmed_structural      the headers contradict themselves or each other (self-reference, ID collision, cycle)
  suspicious                a pattern worth review that normal clients can also produce
  normal_client_behaviour   recorded for transparency, not a concern
  insufficient_evidence     the data needed to decide is missing
Scores/verdicts of the scanner are never read for decisions or changed; authentication results are only REUSED
as supporting context (header_analysis already computed them).

Entry points: reconstruct(cases) -> dict, thread_md(thr, scan_id), to_digraph(thr, conversation_id).
"""
import hashlib
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

MAX_EMAILS = 500
MAX_IDS_PER_HEADER = 50
MAX_MISSING_NODES = 200
MAX_FINDINGS = 500
MAX_EXCLUDED_IDS = 5000           # excluded (not reconstructed) scan ids remembered so a report can say so
EVIDENCE_PREVIEW = 300             # evidence values longer than this are shown as a bounded, explicitly marked excerpt
EVIDENCE_HEAD = 120                # leading characters kept when an excerpt must also show specific identifiers
EVIDENCE_CONTEXT = 40              # context kept on each side of a selected identifier
HEADER_ANALYSE_MAX = 20000         # longest In-Reply-To/References text analysed (first 2000 + last 18000 chars beyond that)
SKEW_TOLERANCE_S = 300            # clock skew tolerated before a child "older than its parent" is flagged
LONG_GAP_S = 86400                # Date header vs first-hop Received disagreement worth noting
_ID_RE = re.compile(r"<\s*([^<>\s@]{1,200})@([^<>\s@]{1,255})\s*>")
_PREFIX_RE = re.compile(r"^\s*((re|fw|fwd|aw|sv|vs|antw|tr|rv)\s*(\[\d+\])?\s*:\s*)+", re.I)
_ADDR_RE = re.compile(r"[\w.+'-]+@[\w.-]+")
ENGINE_VERSION = "9.1"
# Verified against investigation_agent.scan_id_for(): "SC-" + the FIRST 32 hex chars (128 bits) of the SHA-256 of the original bytes, or ""
# when no bytes were available. It is a TRUNCATED digest, never described as a full SHA-256. analyzer.py stores "" on failure; nothing else
# (no random, name-based or timestamp fallback) produces a scan id. Anything not matching this exact shape is treated as "no fingerprint".
_SCANID_RE = re.compile(r"SC-[0-9a-f]{32}")      # always used with fullmatch(): "$" would also accept a trailing newline
CATS = ("confirmed_structural", "suspicious", "normal_client_behaviour", "insufficient_evidence")


def normalize_id(text):
    """'<Abc@Example.COM>' -> 'Abc@example.com' (local part is case-sensitive, domain is not). None if malformed."""
    m = _ID_RE.search(str(text or ""))
    return "%s@%s" % (m.group(1), m.group(2).lower().rstrip(".")) if m else None


def _bound(t):
    """Bounded analysis text: beyond HEADER_ANALYSE_MAX characters keep BOTH ends (the first id is the root, the last id the parent).
    The two kept parts are joined by a visible marker that contains no angle bracket, '@' or id syntax, so an identifier can never be
    assembled across the artificial boundary (e.g. '<fake@domain' at the end of the first part and '>' at the start of the last part),
    and an excerpt of this text shows plainly that characters were not analysed."""
    if len(t) <= HEADER_ANALYSE_MAX:
        return t
    return t[:2000] + " [... %d chars not analysed ...] " % (len(t) - HEADER_ANALYSE_MAX) + t[-(HEADER_ANALYSE_MAX - 2000):]


def extract_ids_info(text):
    """-> (ids, info). ids: well-formed ids in order, at most MAX_IDS_PER_HEADER (first id + the LAST ids when there are more).
    info records whether the result is shortened so the report and UI can say so: found (ids seen in the analysed text), kept,
    chars (original header length), text_cut (header longer than HEADER_ANALYSE_MAX), shortened (any of the two limits applied)."""
    t = str(text or "")
    cut = len(t) > HEADER_ANALYSE_MAX
    allids = ["%s@%s" % (m.group(1), m.group(2).lower().rstrip(".")) for m in _ID_RE.finditer(_bound(t))]
    short = len(allids) > MAX_IDS_PER_HEADER
    ids = allids[:1] + allids[-(MAX_IDS_PER_HEADER - 1):] if short else allids
    return ids, {"found": len(allids), "kept": len(ids), "chars": len(t), "text_cut": cut, "shortened": short or cut}


def extract_ids(text):
    """All well-formed ids in a header value, in order, bounded. Malformed fragments are ignored, never raised."""
    return extract_ids_info(text)[0]


def _find_id_span(text, ident):
    last = None
    for m in _ID_RE.finditer(text):
        if "%s@%s" % (m.group(1), m.group(2).lower().rstrip(".")) == ident:
            last = (m.start(), m.end())
    return last


def _excerpt(text, ids=(), orig_len=None):
    """-> (value, complete). A header value of at most EVIDENCE_PREVIEW characters is returned whole. Longer values become a bounded
    excerpt: the first characters plus a window around every identifier in `ids` that the engine relied on, with every omitted part
    marked "[... N chars omitted ...]" - an excerpt is never presented as the complete header."""
    text = _ws(text)
    total = len(text) if orig_len is None else max(int(orig_len), len(text))
    if len(text) <= EVIDENCE_PREVIEW and total == len(text):
        return text, True
    ids = [i for i in dict.fromkeys(ids) if i]
    wins = [(0, EVIDENCE_HEAD if ids else EVIDENCE_PREVIEW)]
    for ident in ids:
        sp = _find_id_span(text, ident)
        if sp:
            wins.append((max(sp[0] - EVIDENCE_CONTEXT, 0), min(sp[1] + EVIDENCE_CONTEXT, len(text))))
    wins.sort()
    merged = []
    for lo, hi in wins:
        lo, hi = min(lo, len(text)), min(hi, len(text))
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    parts, pos = [], 0
    for lo, hi in merged:
        if lo > pos:
            parts.append("[... %d chars omitted ...]" % (lo - pos))
        parts.append(text[lo:hi])
        pos = hi
    if len(text) > pos:
        parts.append("[... %d more chars omitted ...]" % (len(text) - pos))
    if total > len(text):
        parts.append("[original header: %d chars; only its first 2000 and last %d chars were analysed]" % (total, HEADER_ANALYSE_MAX - 2000))
    return " ".join(parts), False


def norm_subject(s):
    return re.sub(r"\s+", " ", _PREFIX_RE.sub("", str(s or ""))).strip().casefold()


def _addr(v):
    m = _ADDR_RE.search(str(v or ""))
    return m.group(0).lower() if m else ""


def _addrs(v):
    return {a.lower() for a in _ADDR_RE.findall(str(v or ""))}


def _dom(a):
    return a.rsplit("@", 1)[-1] if "@" in a else ""


def parse_date(text):
    """-> (aware UTC datetime | None, flag) flag in ok | missing | invalid | no_timezone (assumed UTC)."""
    t = str(text or "").strip()
    if not t:
        return None, "missing"
    try:
        d = parsedate_to_datetime(t)
    except Exception:
        return None, "invalid"
    if d is None:
        return None, "invalid"
    flag = "ok"
    if d.tzinfo is None:
        d, flag = d.replace(tzinfo=timezone.utc), "no_timezone"
    try:
        return d.astimezone(timezone.utc), flag
    except Exception:
        return None, "invalid"


def _ws(v):
    """Unfold header whitespace without changing the characters (original value kept for evidence)."""
    return " ".join(str(v or "").split())


def _received_dt(chain):
    """(first_hop, last_hop) datetimes from the Received chain (oldest first), None when unparsable."""
    def one(h):
        d, f = parse_date(str(h).rsplit(";", 1)[-1]) if ";" in str(h) else (None, "missing")
        return d if f in ("ok", "no_timezone") else None
    ch = [h for h in (chain or []) if isinstance(h, str)]
    return (one(ch[0]), one(ch[-1]), _ws(ch[0])[:300], _ws(ch[-1])[:300]) if ch else (None, None, "", "")


def _hdr_all(parsed, key):
    v = parsed.get(key)
    return v if isinstance(v, list) else ([v] if v else [])


MAX_ID_VALUES = 50                # Message-ID header occurrences consumed per message
MAX_REGISTER_ENTRIES = 300        # Evidence Register entries consumed per message


def is_valid_scan_id(x):
    """True only for an EXACT scan id (str, "SC-" + 32 lowercase hex, nothing before or after - no trailing newline or whitespace)."""
    return isinstance(x, str) and _SCANID_RE.fullmatch(x) is not None


def _sv(field, v):
    """Expected string value: str (or a str subclass, normalised to an exact str) or None/"" for missing. Anything else is rejected
    with a field-specific DigestValueError instead of being coerced with str(), which could make different objects collide."""
    if v is None:
        return ""
    if isinstance(v, str):
        return str.__str__(v)
    raise DigestValueError("canonical field '%s': expected str or None, got %s" % (field, type(v).__name__))


def _scalar(field, v):
    """score / level: analyzer scalars. Accepts None, bool, int, float, str (a str subclass is normalised to a plain str); anything else
    -- containers, bytes, arbitrary objects, int/float subclasses -- raises a field-specific DigestValueError."""
    t = type(v)
    if v is None or t in (bool, int, float):
        return v
    if isinstance(v, str):
        return str.__str__(v)
    raise DigestValueError("canonical field '%s': expected a scalar (None, bool, int, float or str), got %s" % (field, t.__name__))


def _dict_field(r, key):
    """Optional dict-valued analyzer field: absent/None -> {}; present but not an EXACT dict -> DigestValueError (never silently {})."""
    v = r.get(key)
    if v is None:
        return {}
    if type(v) is dict:                       # exact built-in type: subclasses could override access/iteration
        return v
    raise DigestValueError("canonical field '%s': expected a plain dict, got %s" % (key, type(v).__name__))


def _id_values(p):
    """Message-ID occurrences: 'message_ids' (list) if it has values, else 'message_id' (str), as before; malformed containers rejected."""
    for key in ("message_ids", "message_id"):
        v = p.get(key)
        if v is None:
            continue
        if type(v) in (list, tuple):
            vals = list(v[:MAX_ID_VALUES])
        elif isinstance(v, str):
            vals = [v] if v else []
        else:
            raise DigestValueError("canonical field '%s': expected str or list of str, got %s" % (key, type(v).__name__))
        if vals:
            return [_sv(key, x) for x in vals]
    return []


def _canon(r):
    """The ONE canonical, normalised view of a result: exactly the values reconstruct() reads, complete (no per-field truncation).
    Only the engine's own consumption bounds (MAX_ID_VALUES, MAX_REGISTER_ENTRIES, first/last Received hop) are applied here, so
    the record digest, the cache fingerprint and _node() all consume this same definition.
    Absent optional fields (missing or None) are accepted; PRESENT but malformed values (wrong container or scalar type) raise a
    field-specific DigestValueError. Nothing is coerced with str()."""
    if type(r) is not dict:
        raise DigestValueError("result record: expected a plain dict, got %s" % type(r).__name__)
    p = _dict_field(r, "parsed")
    h = _dict_field(r, "headers")
    chain = p.get("received_chain")
    if chain is None:
        ch = []
    elif type(chain) in (list, tuple):
        ch = [chain[0], chain[-1]] if len(chain) else []          # only the first and last hops are consumed
    else:
        raise DigestValueError("canonical field 'received_chain': expected a plain list/tuple of str, got %s" % type(chain).__name__)
    rx = [_sv("received_chain[%s]" % w, x) for w, x in zip(("first", "last"), ch)]
    mids = _id_values(p)
    regsrc = r.get("evidence_register")
    if regsrc is None:
        regsrc = []
    elif type(regsrc) not in (list, tuple):
        raise DigestValueError("canonical field 'evidence_register': expected a plain list/tuple, got %s" % type(regsrc).__name__)
    # BOUND: at most MAX_REGISTER_ENTRIES entries are EXAMINED (not merely retained), so a huge or junk-filled register cannot cause
    # unbounded iteration. Examined entries must be plain dicts; one without a str "id" is not consumed (skipped); anything else raises.
    reg = []
    for e in regsrc[:MAX_REGISTER_ENTRIES]:
        if type(e) is not dict:
            raise DigestValueError("canonical field 'evidence_register': entry must be a plain dict, got %s" % type(e).__name__)
        if isinstance(e.get("id"), str):
            reg.append([str.__str__(e["id"]), _sv("evidence_register.source_reference", e.get("source_reference"))])
    auth = []
    for k in ("spf", "dkim", "dmarc"):
        v = _sv("headers.%s" % k, h.get(k))
        auth.append((v or "none").lower())
    cm = r.get("campaign_matches")
    if cm is not None and type(cm) is not dict:
        raise DigestValueError("canonical field 'campaign_matches': expected a plain dict, got %s" % type(cm).__name__)
    return {
        "scan_id": _sv("scan_id", r.get("scan_id")), "name": _sv("name", r.get("name")),
        "message_ids": mids,
        "in_reply_to": _sv("in_reply_to", p.get("in_reply_to")), "references": _sv("references", p.get("references")),
        "date": _sv("date", p.get("date")),
        "from_addr": _sv("from_addr", p.get("from_addr")), "from_display": _sv("from_display", p.get("from_display")),
        "reply_to": _sv("reply_to", p.get("reply_to")), "sender": _sv("sender", p.get("sender")),
        "return_path": _sv("return_path", p.get("return_path")), "to": _sv("to", p.get("to")), "cc": _sv("cc", p.get("cc")),
        "subject": _sv("subject", p.get("subject")),
        "rx": rx,
        "auth": auth, "register": reg,
        "campaign": (_sv("campaign_matches.status", cm.get("status")) or None) if cm is not None else None,
        "score": _scalar("score", r.get("score")), "level": _scalar("level", r.get("level")),
    }


_CANON_ORDER = ("scan_id", "name", "message_ids", "in_reply_to", "references", "date", "from_addr", "from_display", "reply_to", "sender",
                "return_path", "to", "cc", "subject", "rx", "auth", "register", "campaign", "score", "level")


class DigestValueError(TypeError):
    """Raised when a canonical record holds a value the digest cannot represent unambiguously (fail closed, never guess)."""


_MAX_DIGEST_DEPTH = 8


def _feed(h, v, _depth=0):
    """Length-prefixed, type-tagged streaming hash input with a DISTINCT tag per supported type and EXACT built-in type checks (a
    subclass such as numpy.float64 or a str subclass is rejected, so it cannot slip past the policy).
      N none | B0/B1 bool | S str | I int | F float | Y bytes | A bytearray | L list | T tuple | D dict (str keys only)
    bool is its own exact type (never reaches the int branch). Floats: exact hex form; nan/inf/-inf tagged; -0.0 hashes like 0.0.
    Dicts are hashed in sorted-key order (keys must be str, so they are unique and never collapse); insertion order is irrelevant.
    Unsupported values raise DigestValueError; repr(), ids and addresses are never used."""
    t = type(v)
    if v is None:
        h.update(b"N;")
    elif t is bool:
        h.update(b"B1;" if v else b"B0;")
    elif t is str:
        b = v.encode("utf-8", "surrogatepass")
        h.update(b"S%d:" % len(b)); h.update(b)
    elif t is int:
        x = str(v).encode("ascii")
        h.update(b"I%d:" % len(x)); h.update(x)
    elif t is float:
        if v != v:
            x = b"nan"
        elif v in (float("inf"), float("-inf")):
            x = b"inf" if v > 0 else b"-inf"
        else:
            x = (0.0 if v == 0 else v).hex().encode("ascii")
        h.update(b"F%d:" % len(x)); h.update(x)
    elif t is bytes:
        h.update(b"Y%d:" % len(v)); h.update(v)
    elif t is bytearray:
        h.update(b"A%d:" % len(v)); h.update(bytes(v))
    elif t in (list, tuple, dict):
        if _depth >= _MAX_DIGEST_DEPTH:
            raise DigestValueError("value nested deeper than %d levels" % _MAX_DIGEST_DEPTH)
        if t is dict:
            bad = sorted({type(k).__name__ for k in v if type(k) is not str})
            if bad:
                raise DigestValueError("dict keys must be str (got %s)" % bad[0])
            h.update(b"D%d:" % len(v))
            for k in sorted(v):
                _feed(h, k, _depth + 1); _feed(h, v[k], _depth + 1)
        else:
            h.update((b"L%d:" if t is list else b"T%d:") % len(v))
            for x in v:
                _feed(h, x, _depth + 1)
    else:
        raise DigestValueError("unsupported value type %s" % t.__name__)


def _canon_digest(c):
    """SHA-256 over the COMPLETE canonical values. Equal digests => identical reconstruction-relevant content."""
    h = hashlib.sha256()
    for k in _CANON_ORDER:
        try:
            _feed(h, c[k])
        except DigestValueError as exc:
            raise DigestValueError("canonical field '%s': %s" % (k, exc)) from None
    return h.hexdigest()


def _node(c, digest):
    """Build a node from a canonical record (never from the raw result), so digest and reconstruction share one definition."""
    mids_raw = list(c["message_ids"])
    mids = [x for x in (normalize_id(m) for m in mids_raw) if x]
    irt_t, ref_t = _ws(c["in_reply_to"]), _ws(c["references"])
    irt_ids, irt_info = extract_ids_info(irt_t)
    ref_ids, ref_info = extract_ids_info(ref_t)
    dt, dflag = parse_date(c["date"])
    first_rx, last_rx, first_rx_raw, last_rx_raw = _received_dt(c["rx"])
    reg = [(i, ref.casefold()) for i, ref in c["register"]]
    return {
        "scan_id": c["scan_id"], "digest": digest,
        "ident": c["scan_id"] if is_valid_scan_id(c["scan_id"]) else None,
        "name": c["name"] or "message-" + digest[:8],          # fallback derives from content, never from input position
        "msg_id": mids[0] if mids else None, "all_ids": mids, "msg_id_raw": [_ws(m) for m in mids_raw[:5]],
        "in_reply_to": irt_ids, "references": ref_ids, "irt_info": irt_info, "ref_info": ref_info,
        "irt_raw": _bound(irt_t), "ref_raw": _bound(ref_t), "irt_len": len(irt_t), "ref_len": len(ref_t), "register": reg,
        "first_rx_raw": first_rx_raw, "last_rx_raw": last_rx_raw,
        "from_addr": _addr(c["from_addr"]), "from_display": c["from_display"],
        "reply_to": _addr(c["reply_to"]), "sender": _addr(c["sender"]), "return_path": _addr(c["return_path"]),
        "to": _addrs(c["to"]), "cc": _addrs(c["cc"]),
        "subject": c["subject"], "date_raw": c["date"], "dt": dt, "dt_flag": dflag,
        "first_rx": first_rx, "last_rx": last_rx,
        "auth": dict(zip(("spf", "dkim", "dmarc"), c["auth"])),
        "score": c["score"], "level": c["level"], "campaign": c["campaign"],
    }


class _UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)    # deterministic representative


def _accepted(cases):
    """The single input-record filter shared by input_fingerprint() and reconstruct().
    Contract: `cases` is an iterable of analyzer result records. Each record must be a PLAIN dict (dict subclasses and non-dicts raise
    DigestValueError naming the position). A plain dict containing the key "error" is an analyzer error result: it is intentionally
    skipped, never a failure. Everything else is returned for canonicalisation."""
    out = []
    for i, r in enumerate(cases or []):
        if type(r) is not dict:
            raise DigestValueError("input record %d: expected a plain dict analyzer result, got %s" % (i, type(r).__name__))
        if "error" in r:
            continue
        out.append(r)
    return out


def input_fingerprint(cases):
    """Deterministic SHA-256 of the engine version, the configured limit and the digest of every record's canonical form (the SAME
    normalisation reconstruct() consumes). Order independent, not random, not time based; any reconstruction-relevant change alters it."""
    digs = sorted(_canon_digest(_canon(r)) for r in _accepted(cases))
    h = hashlib.sha256()
    _feed(h, [ENGINE_VERSION, MAX_EMAILS, MAX_ID_VALUES, MAX_REGISTER_ENTRIES, digs])
    return h.hexdigest()


def reconstruct(cases, now=None):
    """cases: iterable of analyzer result dicts (never mutated). Deterministic apart from the observation timestamp."""
    now = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
    src = _accepted(cases)
    input_count = len(src)
    truncated = input_count > MAX_EMAILS
    excluded_ids = []
    if truncated:
        # Deterministic selection independent of caller order: rank every record by (scan id, name, digest of its canonical content),
        # keeping only light tuples; canonical records are rebuilt for the selected ones only (bounded memory).
        ranked = []
        for i, r in enumerate(src):
            c = _canon(r)
            ranked.append((c["scan_id"], c["name"], _canon_digest(c), i))
        ranked.sort()
        excluded_ids = sorted({t[0] for t in ranked[MAX_EMAILS:] if is_valid_scan_id(t[0])})
        chosen = [src[t[3]] for t in ranked[:MAX_EMAILS]]
        canons = [_canon(r) for r in chosen]
    else:
        canons = [_canon(r) for r in src]
    nodes = [_node(c, _canon_digest(c)) for c in canons]
    # Stable order independent of upload / insertion order.
    nodes.sort(key=lambda n: (n["msg_id"] or "~", n["scan_id"], n["name"], n["digest"]))   # digest = final deterministic tie-break
    for k, n in enumerate(nodes):
        n["key"] = "M%d" % (k + 1)
    thr = {"excluded_scan_ids": excluded_ids[:MAX_EXCLUDED_IDS], "excluded_scan_ids_truncated": len(excluded_ids) > MAX_EXCLUDED_IDS,
           "emails": len(nodes), "input_count": input_count, "processed": len(nodes), "limit": MAX_EMAILS, "truncated": truncated, "conversations": [], "findings": [], "edges": [],
           "evidence": [], "orphans": [], "missing_messages": [], "limitations": [
               "Relationships come only from Message-ID, In-Reply-To and References headers; subject, sender and domain never link messages.",
               "Messages not uploaded cannot be seen: a missing parent is reported as unavailable, not as tampering.",
               "Date/Received chronology depends on sender-controlled headers and server clocks; it is not proof of authorship order.",
               "Duplicate detection relies on the scan id (first 128 bits of the SHA-256 of the original bytes): copies of one message with different transport headers are NOT merged and are reported as an ambiguous Message-ID.",
               "Cc/Bcc recipients are not retained by the parser, so 'unexpected participant' findings are low confidence."]}
    if not nodes:
        return thr

    ev, evmap = [], {}

    evsrc = {}

    def E(n, header, value, ids=(), orig_len=None):
        """Evidence item for one header of one message. `value` is bounded to an excerpt (value_is_complete says whether it is the whole
        header; original_length is the real length). `ids` are identifiers the engine relied on: they are guaranteed to be visible in
        the excerpt, and a later call may add more ids to an existing item."""
        k = (n["key"], header)
        ids = [i for i in ids if i]
        if k not in evmap:
            evmap[k] = "TE%d" % (len(ev) + 1)
            hl = header.casefold()
            ev.append({"id": evmap[k], "message": n["key"], "scan_id": n["scan_id"], "name": n["name"],
                       "header": header, "value": "", "value_is_complete": True, "original_length": 0, "provenance": "original_header",
                       # existing Evidence Register entries of the SAME scan that cite this header (no parallel register is kept)
                       "register_ids": [i for i, ref in n["register"] if hl in ref][:5]})
            evsrc[k] = (value, orig_len, [])
        src_value, src_len, have = evsrc[k]
        if not ev[int(evmap[k][2:]) - 1]["value"] or any(i not in have for i in ids):
            have = list(dict.fromkeys(have + ids))
            evsrc[k] = (src_value, src_len, have)
            item = ev[int(evmap[k][2:]) - 1]
            item["value"], item["value_is_complete"] = _excerpt(src_value, have, src_len)
            item["original_length"] = len(_ws(src_value)) if src_len is None else max(int(src_len), len(_ws(src_value)))
        return evmap[k]

    def ER(n, header, ids=()):
        """Evidence for In-Reply-To / References using the bounded analysed text and the ORIGINAL header length."""
        if header == "In-Reply-To":
            return E(n, header, n["irt_raw"], ids, n["irt_len"])
        return E(n, header, n["ref_raw"], ids, n["ref_len"])

    findings = []
    shortened = []                    # every shortened header, tracked independently of the (capped) findings list

    def F(code, cat, sev, msgs, header, refs, conf, why):
        if len(findings) >= MAX_FINDINGS:
            thr["findings_truncated"] = True
            thr["findings_dropped"] = thr.get("findings_dropped", 0) + 1
        else:
            findings.append({"id": "TF%d" % (len(findings) + 1), "code": code, "category": cat, "severity": sev,
                             "messages": [m["key"] for m in msgs], "header": header, "evidence": sorted(set(refs)),
                             "confidence": conf, "explanation": why, "basis": "observed"})

    # ---- A. identifiers ------------------------------------------------------------------------------
    by_id = {}
    for n in nodes:
        if len(set(n["all_ids"])) > 1:
            F("message_id_conflict_within_message", "confirmed_structural", "high", [n], "Message-ID",
              [E(n, "Message-ID", " ".join(n["msg_id_raw"]))], 0.9,
              "One message carries several different Message-ID values; a single message has exactly one.")
        if not n["msg_id"]:
            F("missing_message_id", "insufficient_evidence", "info", [n], "Message-ID", [E(n, "Message-ID", "(absent or malformed)")], 0.5,
              "No usable Message-ID, so this message cannot be placed by header relationships (drafts and some bulk systems omit it).")
        else:
            by_id.setdefault(n["msg_id"], []).append(n)
        for h, raw, ids_, info in (("In-Reply-To", n["irt_raw"], n["in_reply_to"], n["irt_info"]), ("References", n["ref_raw"], n["references"], n["ref_info"])):
            if raw and not ids_:
                if info["text_cut"]:
                    F("header_partly_unexamined", "insufficient_evidence", "low", [n], h, [ER(n, h)], 0.4,
                      "%s is %d characters long; only its first 2000 and last %d characters were examined and they contain no well-formed "
                      "<id@host> value. The omitted middle was NOT examined, so this header cannot be called malformed (or well-formed)."
                      % (h, info["chars"], HEADER_ANALYSE_MAX - 2000))
                else:
                    F("malformed_threading_header", "insufficient_evidence", "low", [n], h, [ER(n, h)], 0.5,
                      "%s is present but contains no well-formed <id@host> value; it was ignored." % h)
        for h, info in (("In-Reply-To", n["irt_info"]), ("References", n["ref_info"])):
            if info["shortened"]:
                shortened.append({"message": n["key"], "header": h, "found": info["found"], "chars": info["chars"], "text_cut": info["text_cut"]})
                F("header_ids_shortened", "insufficient_evidence", "low", [n], h, [ER(n, h, (n["in_reply_to"][-1:] if h == "In-Reply-To" else n["references"][-1:]))], 0.6,
                  "%s holds %s%d identifier(s) in %d characters. To stay bounded only %d were examined (the first and the last ones%s); the "
                  "identifiers in between were NOT checked." % (h, "at least " if info["text_cut"] else "", info["found"], info["chars"], info["kept"],
                                                                 "; the header text itself was also cut to its first 2000 and last %d characters" % (HEADER_ANALYSE_MAX - 2000) if info["text_cut"] else ""))
        if n["msg_id"] and (n["msg_id"] in n["in_reply_to"] or n["msg_id"] in n["references"]):
            F("self_reference", "confirmed_structural", "high", [n], "References",
              [E(n, "Message-ID", n["msg_id"]), ER(n, "References" if n["msg_id"] in n["references"] else "In-Reply-To", [n["msg_id"]])], 0.95,
              "The message lists its own Message-ID as an ancestor, which is impossible for a genuine reply.")
        if len(n["references"]) != len(set(n["references"])):
            F("duplicate_reference_ids", "normal_client_behaviour", "info", [n], "References", [ER(n, "References")], 0.6,
              "References repeats an identifier; some clients do this when appending to the chain.")
        if n["in_reply_to"] and n["references"]:
            pid_ = n["in_reply_to"][-1]
            refs_ = [ER(n, "In-Reply-To", [pid_]), ER(n, "References", [pid_, n["references"][-1]])]
            if pid_ not in n["references"]:
                F("in_reply_to_outside_references", "suspicious", "medium", [n], "In-Reply-To", refs_, 0.6,
                  "In-Reply-To names a message that appears nowhere in this message's References chain. Some gateways and clients "
                  "rebuild References, so this is a structural observation to review, not proof of manipulation.")
            elif pid_ != n["references"][-1]:
                F("in_reply_to_not_last_reference", "normal_client_behaviour", "info", [n], "In-Reply-To", refs_, 0.4,
                  "The direct parent is present in References but is not its last entry (a reply to an earlier message in the chain, "
                  "or a client that reorders References). Both headers still agree on the ancestry.")
    # Identity: result["scan_id"] is the truncated (128-bit) SHA-256 of the ORIGINAL BYTES (investigation_agent.scan_id_for). Equal valid scan ids are treated as proof of
    # byte-identical messages. Nothing weaker (From/Subject/Date, body text) is accepted as proof; no content hash is invented.
    # Different or unavailable fingerprints under one Message-ID => the id is AMBIGUOUS and every message stays a separate node.
    canon, dup_of, ambiguous = {}, {}, set()
    noid_first, noid_groups = {}, {}
    for n in nodes:                                    # byte-identical copies of a message that has no Message-ID collapse too
        if not n["msg_id"] and n["ident"]:
            first = noid_first.setdefault(n["ident"], n)
            if first is not n:
                dup_of[n["key"]] = first
                noid_groups.setdefault(n["ident"], [first]).append(n)
    for ident_, grp in sorted(noid_groups.items()):
        F("duplicate_message", "normal_client_behaviour", "info", grp, "Message-ID", [E(g, "Message-ID", "(absent)") for g in grp], 0.9,
          "The same file (identical 128-bit truncated SHA-256 scan id of the original bytes, no Message-ID) was supplied more than once; it is merged as one node.")
    for mid, group in sorted(by_id.items()):
        first_by_ident, uniq_nodes = {}, []
        for g in group:
            if g["ident"] and g["ident"] in first_by_ident:
                dup_of[g["key"]] = first_by_ident[g["ident"]]
            else:
                if g["ident"]:
                    first_by_ident[g["ident"]] = g
                uniq_nodes.append(g)
        if len(group) > len(uniq_nodes):
            F("duplicate_message", "normal_client_behaviour", "info", group, "Message-ID", [E(g, "Message-ID", mid) for g in group], 0.9,
              "The same file (identical 128-bit truncated SHA-256 scan id of the original bytes) was supplied more than once; it is merged as one node.")
        if len(uniq_nodes) == 1:
            canon[mid] = uniq_nodes[0]
            continue
        ambiguous.add(mid)
        refs = [E(g, "Message-ID", mid) for g in uniq_nodes]
        differ = len({(g["from_addr"], norm_subject(g["subject"]), g["date_raw"]) for g in uniq_nodes}) > 1
        if differ:
            F("message_id_collision", "confirmed_structural", "high", uniq_nodes, "Message-ID", refs, 0.9,
              "Messages with different sender, subject or Date share one Message-ID. Identifiers are meant to be unique; this can be a forged "
              "reply or a faulty generator. The messages are kept separate and the id is treated as ambiguous.")
        elif all(g["ident"] for g in uniq_nodes):
            F("message_id_shared_content_differs", "suspicious", "medium", uniq_nodes, "Message-ID", refs, 0.5,
              "Several files share one Message-ID and agree on sender, subject and Date, but their bytes differ. They may be copies of one message "
              "saved with different transport headers, or different messages; identity cannot be established, so they are not merged.")
        else:
            F("message_id_identity_unverifiable", "insufficient_evidence", "low", uniq_nodes, "Message-ID", refs, 0.4,
              "Several messages share one Message-ID and at least one has no content fingerprint, so identity cannot be shown. Kept separate.")

    # ---- B. parent resolution ------------------------------------------------------------------------
    edges, parent, missing = [], {}, {}

    def edge(typ, child, target_id, target_node, header, refs, conf, basis="observed"):
        edges.append({"type": typ, "source": child["key"], "source_id": child["msg_id"], "target": (target_node or {}).get("key"),
                      "target_id": target_id, "header": header, "evidence": sorted(set(refs)), "confidence": conf,
                      "provenance": "observed_header" if basis == "observed" else "inferred_from_headers", "observed_at": now,
                      "target_available": target_node is not None})

    for n in nodes:
        if n["key"] in dup_of:
            continue
        pid, typ, hdr, conf = None, None, None, 0.0
        if n["in_reply_to"]:
            pid, typ, hdr, conf = n["in_reply_to"][-1], "in_reply_to", "In-Reply-To", 0.95
        elif n["references"]:
            pid, typ, hdr, conf = n["references"][-1], "references_tail", "References", 0.75
        if not pid:
            continue
        refs = [ER(n, hdr, [pid])]
        if pid in ambiguous:                           # several different messages claim this id: no edge is invented
            edge("ambiguous_parent", n, pid, None, hdr, refs + [E(x, "Message-ID", pid) for x in by_id[pid][:5]], 0.3)
            parent[n["key"]] = ("ambiguous", pid)
            continue
        tgt = canon.get(pid)
        if tgt is not None and tgt["key"] == n["key"]:
            continue                                   # self-reference already reported
        if tgt is None:
            if pid in missing or len(missing) < MAX_MISSING_NODES:      # the LISTING is bounded; the relationship itself is always kept
                missing.setdefault(pid, {"id": pid, "children": []})["children"].append(n["key"])
            else:
                thr["missing_listing_truncated"] = True
            edge("missing_parent", n, pid, None, hdr, refs, 0.6)
            parent[n["key"]] = ("missing", pid)
            continue
        parent[n["key"]] = ("node", tgt["key"])
        edge(typ, n, pid, tgt, hdr, refs + [E(tgt, "Message-ID", pid)], conf)
    # cycles
    conflict = {}
    bykey = {n["key"]: n for n in nodes}
    for k in sorted(parent):
        seen, cur = [k], k
        while parent.get(cur, ("",))[0] == "node":
            cur = parent[cur][1]
            if cur in seen:
                cyc = seen[seen.index(cur):]
                F("reply_cycle", "confirmed_structural", "high", [bykey[c] for c in cyc], "In-Reply-To/References",
                  [E(bykey[c], "Message-ID", bykey[c]["msg_id"] or "") for c in cyc], 0.95,
                  "The reply relationships form a loop (A replies to B and B, directly or indirectly, replies to A).")
                for c in cyc:
                    conflict[c] = parent.pop(c)
                break
            seen.append(cur)
            if len(seen) > MAX_EMAILS:
                break
    for e in edges:                                   # cycle members keep their (contradictory) edge, labelled as such
        if e["source"] in conflict:
            e["type"], e["confidence"] = "conflicting_relationship", 0.2
    edges = [e for e in edges if e["source"] in parent or e["source"] in conflict]

    # ---- C. conversation grouping (header links only) ------------------------------------------------
    uf = _UF()
    for n in nodes:
        uf.find(dup_of[n["key"]]["key"] if n["key"] in dup_of else n["key"])
    for k, (kind, v) in conflict.items():
        uf.union(k, v)
    for k, (kind, v) in parent.items():
        uf.union(k, v if kind == "node" else ("missing:" if kind == "missing" else "ambiguous:") + v)
    for n in nodes:                                   # shared References root also ties orphans together
        if n["key"] in dup_of or n["key"] not in parent and not n["references"]:
            continue
        if n["references"]:
            root_id = n["references"][0]
            if root_id in ambiguous:
                continue
            uf.union(n["key"], canon[root_id]["key"] if root_id in canon and canon[root_id]["key"] != n["key"] else "missing:" + root_id)
    for n in nodes:
        if n["key"] in dup_of:
            uf.union(n["key"], dup_of[n["key"]]["key"])
    groups = {}
    for n in nodes:
        groups.setdefault(uf.find(n["key"]), []).append(n)

    # ---- D/E/F per conversation ------------------------------------------------------------------------
    child_count = {}
    for e in edges:
        if e["target"]:
            child_count[e["target"]] = child_count.get(e["target"], 0) + 1
    convs = []
    for gi, (rep, members) in enumerate(sorted(groups.items(), key=lambda kv: kv[0]), 1):
        cid = "CONV-%d" % gi
        keys = {m["key"] for m in members}
        roots = [m for m in members if m["key"] not in parent and m["key"] not in dup_of and not m["references"] and not m["in_reply_to"]]
        orphans = [m for m in members if parent.get(m["key"], ("",))[0] in ("missing", "ambiguous")]
        miss_ids = sorted({parent[m["key"]][1] for m in orphans if parent[m["key"]][0] == "missing"})
        uniq = [m for m in members if m["key"] not in dup_of]
        # chronology
        def sk(m):
            return (m["dt"] is None, m["dt"] or datetime.max.replace(tzinfo=timezone.utc), m["msg_id"] or "", m["key"])
        ordered = sorted(uniq, key=sk)
        for m in uniq:
            if m["dt_flag"] in ("missing", "invalid"):
                F("timestamp_" + m["dt_flag"], "insufficient_evidence", "low", [m], "Date", [E(m, "Date", m["date_raw"] or "(absent)")], 0.5,
                  "The Date header is %s, so this message cannot be placed chronologically; it is listed last." % m["dt_flag"])
            elif m["dt_flag"] == "no_timezone":
                F("timestamp_no_timezone", "normal_client_behaviour", "info", [m], "Date", [E(m, "Date", m["date_raw"])], 0.5,
                  "Date has no time zone; UTC was assumed for ordering only.")
            if m["dt"] and m["first_rx"] and abs((m["first_rx"] - m["dt"]).total_seconds()) > LONG_GAP_S:
                F("date_received_mismatch", "suspicious", "low", [m], "Date",
                  [E(m, "Date", m["date_raw"]), E(m, "Received", m["first_rx_raw"])], 0.45,
                  "Observation: the Date header and the earliest Received timestamp differ by more than a day. Queued sends, "
                  "delayed delivery and wrong clocks produce this as often as backdating.")
        for m in uniq:
            pk = parent.get(m["key"])
            if pk and pk[0] == "node":
                p = bykey[pk[1]]
                if m["dt"] and p["dt"] and (p["dt"] - m["dt"]).total_seconds() > SKEW_TOLERANCE_S:
                    F("reply_older_than_parent", "suspicious", "medium", [m, p], "Date",
                      [E(m, "Date", m["date_raw"]), E(p, "Date", p["date_raw"])], 0.7,
                      "Observation: the reply is dated earlier than the message it answers (beyond %d s of tolerated clock skew). Sender clocks are unreliable evidence." % SKEW_TOLERANCE_S)
                elif m["last_rx"] and p["last_rx"] and (p["last_rx"] - m["last_rx"]).total_seconds() > SKEW_TOLERANCE_S:
                    F("reply_received_before_parent", "suspicious", "low", [m, p], "Received",
                      [E(m, "Received", m["last_rx_raw"]), E(p, "Received", p["last_rx_raw"])], 0.5,
                      "Observation: delivery timestamps place the reply before its parent; receiving servers' clocks may differ.")
        # subject manipulation (never a link, only a finding inside an already header-linked conversation)
        base = next(iter(sorted(uniq, key=sk)), None)
        base_subj = norm_subject(base["subject"]) if base else ""
        for m in ordered[1:]:
            if base_subj and norm_subject(m["subject"]) and norm_subject(m["subject"]) != base_subj and parent.get(m["key"]):
                F("subject_changed_in_thread", "suspicious", "low", [m, base], "Subject",
                  [E(m, "Subject", m["subject"]), E(base, "Subject", base["subject"])], 0.5,
                  "The subject differs from the thread's earliest message beyond Re:/Fwd: prefixes. Users legitimately retitle threads; "
                  "review when payment or credentials are discussed.")
        # participants
        known_from = {}
        seen_disp = {}
        for m in ordered:
            pk = parent.get(m["key"])
            anc_addrs = set()
            cur = m["key"]
            hop = 0
            while parent.get(cur, ("",))[0] == "node" and hop < 100:
                cur = parent[cur][1]
                a = bykey[cur]
                anc_addrs |= {a["from_addr"]} | a["to"] | a["cc"]
                hop += 1
            auth_bad = [k for k, v in m["auth"].items() if v in ("fail", "softfail", "permerror", "temperror")]
            auth_txt = ("Existing authentication results for this message: " + ", ".join("%s=%s" % (k, m["auth"][k]) for k in ("spf", "dkim", "dmarc"))) + "."
            if pk and pk[0] == "node" and m["from_addr"] and anc_addrs and m["from_addr"] not in anc_addrs:
                F("unexpected_sender", "suspicious", "high" if auth_bad else "medium", [m], "From",
                  [E(m, "From", m["from_addr"])], 0.75 if auth_bad else 0.5,
                  "The reply is from an address that appears in no earlier From/To of its chain (Cc is not retained). " + auth_txt +
                  " A forwarded or newly added participant is a normal explanation.")
            if m["reply_to"] and m["from_addr"] and m["reply_to"] != m["from_addr"]:
                prev = known_from.get(m["from_addr"])
                cross = _dom(m["reply_to"]) != _dom(m["from_addr"])
                if prev is not None and prev != m["reply_to"] and pk:
                    F("reply_to_changed", "suspicious", "high" if (cross or auth_bad) else "medium", [m], "Reply-To",
                      [E(m, "Reply-To", m["reply_to"]), E(m, "From", m["from_addr"])], 0.8 if cross else 0.6,
                      "Earlier messages from %s used Reply-To %s; this one redirects replies to %s%s. %s" % (
                          m["from_addr"], prev or "(none)", m["reply_to"], " (a different domain)" if cross else "", auth_txt))
            if m["from_addr"]:
                known_from[m["from_addr"]] = m["reply_to"] or ""
            dn = m["from_display"].strip().casefold()
            if dn and m["from_addr"]:
                other = {a for a in seen_disp.get(dn, set()) if a != m["from_addr"]}
                if other:
                    F("display_name_reuse", "suspicious", "medium", [m], "From",
                      [E(m, "From", "%s <%s>" % (m["from_display"], m["from_addr"]))], 0.6,
                      "The display name '%s' was earlier used by a different address (%s): possible impersonation, or a person using two mailboxes." % (
                          m["from_display"], ", ".join(sorted(other))))
                seen_disp.setdefault(dn, set()).add(m["from_addr"])
            if m["sender"] and m["from_addr"] and m["sender"] != m["from_addr"] and _dom(m["sender"]) != _dom(m["from_addr"]):
                F("sender_header_differs", "suspicious", "low", [m], "Sender", [E(m, "Sender", m["sender"]), E(m, "From", m["from_addr"])], 0.45,
                  "Sender names a different domain than From (mailing lists and assistants do this legitimately).")
            if m["return_path"] and m["from_addr"] and _dom(m["return_path"]) and _dom(m["return_path"]) != _dom(m["from_addr"]):
                F("return_path_differs", "normal_client_behaviour", "info", [m], "Return-Path",
                  [E(m, "Return-Path", m["return_path"]), E(m, "From", m["from_addr"])], 0.4,
                  "Return-Path domain differs from From; common for mail platforms. Alignment is judged by the existing SPF/DKIM/DMARC analysis.")
        if miss_ids:
            F("missing_parent", "insufficient_evidence", "info", orphans, "In-Reply-To/References",
              [ER(m, parent_hdr(m), [parent[m["key"]][1]]) for m in orphans], 0.6,
              "%d referenced message(s) are not in the uploaded set. This is expected when only part of a conversation is supplied." % len(miss_ids))
        participants = []
        for m in ordered:
            if m["from_addr"] and (m["from_addr"], m["from_display"]) not in participants:
                participants.append((m["from_addr"], m["from_display"]))
        convs.append({
            "id": cid, "size": len(uniq), "duplicates": len(members) - len(uniq),
            "root": roots[0]["key"] if roots else None, "roots": [r["key"] for r in roots],
            "missing_parents": miss_ids, "ambiguous_parents": sorted({parent[m["key"]][1] for m in orphans if parent[m["key"]][0] == "ambiguous"}), "orphans": [o["key"] for o in orphans],
            "sequence": [m["key"] for m in ordered],
            "branches": sum(1 for k in keys if child_count.get(k, 0) > 1),
            "participants": [{"address": a, "display": d} for a, d in participants],
            "subject": (base["subject"] if base else ""), "keys": sorted(keys),
            "messages": {m["key"]: dict({k: (v.isoformat() if isinstance(v, datetime) else (sorted(v) if isinstance(v, set) else v))
                                    for k, v in m.items() if k in ("key", "scan_id", "name", "msg_id", "from_addr", "from_display", "reply_to", "subject",
                                                                   "date_raw", "dt", "dt_flag", "score", "level", "campaign", "auth")},
                                                 duplicate_of=(dup_of[m["key"]]["key"] if m["key"] in dup_of else None))
                         for m in members},
        })
    code_conv = {k: c["id"] for c in convs for k in c["keys"]}
    for f in findings:
        f["conversation"] = code_conv.get(f["messages"][0]) if f["messages"] else None
    for e in edges:
        e["conversation"] = code_conv.get(e["source"])
    thr.update(conversations=convs, findings=findings, edges=edges, evidence=ev,
               orphans=sorted({k for c in convs for k in c["orphans"]}),
               missing_messages=[{"id": k, "children": v["children"]} for k, v in sorted(missing.items())],
               counts={"roots": sum(len(c["roots"]) for c in convs), "replies": len([e for e in edges if e["type"] not in ("missing_parent", "ambiguous_parent")]),
                       "orphans": len({k for c in convs for k in c["orphans"]}),
                       "confirmed_structural": sum(f["category"] == "confirmed_structural" for f in findings),
                       "suspicious": sum(f["category"] == "suspicious" for f in findings),
                       "headers_shortened": len(shortened),
                       "headers_shortened_findings": sum(f["code"] == "header_ids_shortened" for f in findings)},
               shortened_headers=shortened, findings_dropped=thr.get("findings_dropped", 0))
    return thr


def parent_hdr(m):
    return "In-Reply-To" if m["in_reply_to"] else "References"


def to_digraph(thr, conversation_id=None):
    """NetworkX DiGraph in the shape correlate.graph_figure() draws. Node id = the unique stable message key (M#); scan id and
    Message-ID are attributes, so missing/duplicated scan ids can never collapse nodes. Unavailable, ambiguous and resolved
    parents are distinct node kinds (semantic / infra / case) and conflicting edges carry their own label."""
    import networkx as nx
    G = nx.DiGraph()
    convs = [c for c in (thr or {}).get("conversations", []) if conversation_id in (None, c["id"])]
    keys = {k for c in convs for k in c["keys"]}
    bad = {m for f in (thr or {}).get("findings", []) if f["category"] in ("confirmed_structural", "suspicious") for m in f["messages"]}
    for c in convs:
        for k in c["sequence"]:                       # unique messages only: merged duplicates are not separate graph nodes
            m = c["messages"][k]
            dups = sum(1 for mm in c["messages"].values() if mm.get("duplicate_of") == k)
            lab = "%s%s" % ("! " if k in bad else "", (m.get("from_addr") or m.get("name") or k))
            G.add_node(k, kind="case", label=(lab[:30] + (" (+%d dup)" % dups if dups else ""))[:40],
                       scan_id=m.get("scan_id") or "", message_id=m.get("msg_id") or "", merged_duplicates=dups)
    for e in (thr or {}).get("edges", []):
        if e["source"] not in keys:
            continue
        if e["target"]:
            tgt = e["target"]
        elif e["type"] == "ambiguous_parent":
            tgt = "ambiguous:" + str(e["target_id"])
            if tgt not in G:
                G.add_node(tgt, kind="infra", label="AMBIGUOUS " + str(e["target_id"])[:26], scan_id="", message_id=str(e["target_id"]))
        else:
            tgt = "missing:" + str(e["target_id"])
            if tgt not in G:
                G.add_node(tgt, kind="semantic", label="not uploaded " + str(e["target_id"])[:24], scan_id="", message_id=str(e["target_id"]))
        if not G.has_edge(e["source"], tgt):
            G.add_edge(e["source"], tgt, rel="%s (%s, %.2f)" % (e["type"].replace("_", " "), e["header"], e["confidence"]))
    return G


def _c(v):
    try:
        from md_export import md_cell
        return md_cell(v)
    except Exception:
        return str(v).replace("|", "/").replace("\n", " ").replace("`", "'")


def thread_md(thr, scan_id=None, limit=40):
    """Markdown section for the forensic report; only the conversation(s) containing scan_id (all when None)."""
    try:
        if not isinstance(thr, dict) or not thr.get("conversations"):
            return []
        # scan_id None = explicit whole-batch view (every conversation). Any given scan id that is not an exact valid one (empty, malformed,
        # trailing newline ...) means the caller has no usable id for ONE message: never "everything", never a match on messages that merely
        # carry a malformed id.
        if scan_id is not None and not is_valid_scan_id(scan_id):
            return []
        convs = [c for c in thr["conversations"] if scan_id is None or any(m.get("scan_id") == scan_id for m in c["messages"].values())]
        if not convs:
            if scan_id is not None and thr.get("truncated"):
                known = scan_id in (thr.get("excluded_scan_ids") or [])
                why = ("this email was not reconstructed because the session-wide processing limit was reached"
                       if known else
                       "this email is not part of any reconstructed conversation and the session-wide processing limit was reached, so it may have been excluded from reconstruction")
                return ["", "## Email Thread Reconstruction", "",
                        "> **Session-wide limitation (processing limit):** %s (%d of %d supplied emails were reconstructed, limit %d). "
                        "No conversation data is available for this email, and its completeness cannot be guaranteed." % (
                            why, thr.get("processed", 0), thr.get("input_count", 0), thr.get("limit", MAX_EMAILS)), ""]
            return []
        out = ["", "## Email Thread Reconstruction", ""]
        scoped = scan_id is not None                     # a report for ONE scan: only its own conversation(s) may be described as local
        conv_ids = {c["id"] for c in convs}
        conv_keys = {k for c in convs for k in c["keys"]}
        if thr.get("truncated"):
            if scoped:
                out += ["> **Session-wide limitation (processing limit):** only %d of %d supplied emails were reconstructed (limit %d). Emails that were "
                        "not reconstructed cannot appear here, so the completeness of this conversation cannot be guaranteed." % (
                            thr.get("processed", 0), thr.get("input_count", 0), thr.get("limit", MAX_EMAILS)), ""]
            else:
                out += ["> **Processing limit reached:** %d of %d supplied emails were reconstructed (limit %d); the rest were not analysed." % (
                    thr.get("processed", 0), thr.get("input_count", 0), thr.get("limit", MAX_EMAILS)), ""]
        if thr.get("findings_truncated"):
            if scoped:
                out += ["> **Session-wide limitation (findings limit):** the session reached its limit of %d recorded findings and %d further finding(s) "
                        "were not recorded. The engine cannot tell which conversation they belonged to, so the completeness of this conversation's "
                        "findings cannot be guaranteed." % (MAX_FINDINGS, thr.get("findings_dropped", 0)), ""]
            else:
                out += ["> **Findings limit reached:** at most %d findings are recorded; %d further finding(s) were not recorded." % (MAX_FINDINGS, thr.get("findings_dropped", 0)), ""]
        if thr.get("missing_listing_truncated") and not scoped:      # only the session-wide listing is capped; conversation reports use their own complete list
            out += ["> **Missing-parent listing limited to %d ids:** relationships to further missing parents are still recorded as edges, but those ids are not listed." % MAX_MISSING_NODES, ""]
        if scoped:
            sh = [x for x in (thr.get("shortened_headers") or []) if x.get("message") in conv_keys]
            kept = sum(1 for f in thr["findings"] if f["code"] == "header_ids_shortened" and f.get("conversation") in conv_ids)
            if sh:
                out += ["> **Long header(s) shortened in this conversation:** %d In-Reply-To/References header(s) were examined only in part (first and last identifiers)%s." % (
                    len(sh), "" if kept >= len(sh) else
                    "; a separate finding is listed for %d of them, the others could not be retained because the session-wide findings limit was reached" % kept), ""]
        elif (thr.get("counts") or {}).get("headers_shortened"):
            cnt = thr["counts"]
            out += ["> **Long header(s) shortened:** %d In-Reply-To/References header(s) were examined only in part (first and last identifiers)%s." % (
                cnt["headers_shortened"], "" if cnt.get("headers_shortened_findings", 0) >= cnt["headers_shortened"] else
                "; a separate finding is listed for %d of them, the others could not be retained because the findings limit was reached" % cnt.get("headers_shortened_findings", 0)), ""]
        out += [
               "_Observed = quoted from original headers (evidence TE#). Nothing below is inferred from subject, sender or domain similarity. "
               "Thread findings never change the threat score._", ""]
        for c in convs:
            out += ["### %s - %s" % (c["id"], _c((c["subject"] or "(no subject)")[:80])), "",
                    "- Root: %s" % (c["root"] and "%s (%s)" % (c["root"], _c(c["messages"][c["root"]].get("msg_id") or "-")) or "not in the uploaded set"),
                    "- Messages: %d (duplicates merged: %d) - orphaned: %d - missing parents: %d" % (c["size"], c["duplicates"], len(c["orphans"]), len(c["missing_parents"])),
                    "- Participants: " + _c(", ".join("%s%s" % (p["address"], " (%s)" % p["display"] if p["display"] else "") for p in c["participants"][:20]) + (" (+%d more not listed)" % (len(c["participants"]) - 20) if len(c["participants"]) > 20 else "") or "n/a"), "",
                    "| # | Message | Scan | From | Date (as sent) | Parent |", "|---|---|---|---|---|---|"]
            par = {e["source"]: e for e in thr["edges"]}
            for i, k in enumerate(c["sequence"][:limit], 1):
                m, e = c["messages"][k], par.get(k)
                out.append("| %d | %s | %s | %s | %s | %s |" % (i, k, _c(m.get("scan_id") or m.get("name") or "-"), _c(m.get("from_addr") or "-"), _c(str(m.get("date_raw") or "-")[:40]),
                                                            ("%s (%s, TE:%s)" % (e["target"] or "unavailable", e["type"], ",".join(e["evidence"]))) if e else "root"))
            if len(c["sequence"]) > limit:
                out.append("")
                out.append("_Showing %d of %d messages of this conversation._" % (limit, len(c["sequence"])))
            fs = [f for f in thr["findings"] if f.get("conversation") == c["id"]]
            if fs:
                out += ["", "| Finding | Category | Confidence | Evidence | Explanation |", "|---|---|---|---|---|"]
                for f in fs[:limit]:
                    out.append("| %s %s | %s | %.2f | %s | %s |" % (f["id"], f["code"], f["category"].replace("_", " "), f["confidence"],
                                                                    ",".join(f["evidence"]), _c(f["explanation"])))
                if len(fs) > limit:
                    out += ["", "_Showing %d of %d findings of this conversation._" % (limit, len(fs))]
            ids = {x for f in fs for x in f["evidence"]} | {x for e in thr["edges"] if e.get("conversation") == c["id"] for x in e["evidence"]}
            ev = [e for e in thr["evidence"] if e["id"] in ids]
            if ev:
                out += ["", "| Evidence | Message | Header | Register ids | Header value (an excerpt where marked) |", "|---|---|---|---|---|"]
                out += ["| %s | %s | %s | %s | `%s`%s |" % (e["id"], e["message"], e["header"], ",".join(e.get("register_ids") or []) or "-", _c(e["value"]).replace("`", "'"),
                                                         "" if e.get("value_is_complete", True) else " _(excerpt; original %d chars)_" % e.get("original_length", 0)) for e in ev[:limit * 2]]
                if len(ev) > limit * 2:
                    out += ["", "_Showing %d of %d evidence items of this conversation._" % (limit * 2, len(ev))]
            out.append("")
        out += ["_Limitations: " + " ".join(thr.get("limitations", [])[:3]) + "_", ""]
        return out
    except Exception as exc:
        return ["", "> **Thread reconstruction could not be rendered** (%s). Scores and verdicts are unaffected." % type(exc).__name__, ""]


def batch_thread_md(thr):
    """Whole-batch appendix: EVERY reconstructed conversation exactly once (conversation ids are the only dedup key), complete up to the
    engine's own 500-message bound. Emails with no Message-ID or no scan id appear as their own conversation. [] when nothing to show."""
    return thread_md(thr, None, limit=MAX_EMAILS)


def conversation_ids(thr, scan_id):
    """Explicit conversation ids containing the message with this scan id. Returns [] for a missing, empty or MALFORMED scan id
    (anything that is not an exact valid id, e.g. "BAD-ID", wrong length/case, or a valid id followed by a newline or whitespace):
    no guessing, no partial match."""
    try:
        if not is_valid_scan_id(scan_id) or not isinstance(thr, dict):
            return []
        return [c["id"] for c in thr.get("conversations", []) if any(m.get("scan_id") == scan_id for m in c["messages"].values())]
    except Exception:
        return []
