"""operator_profiles.py -- Phase 7: behavioural fingerprints for Common Operator Detection (pure).

Turns ONE finished scan result into a minimal, validated behavioural profile. Six feature families:
ttp (Phase 2 Attack DNA tags, reused), linguistic, bec (workflow cues), infrastructure (behaviour/shape, not identity),
targeting, temporal.

Rules (enforced here, covered by test_operator_profiles.py):
  * PURE: no database, network or UI; never mutates `result`; deterministic for the same input.
  * Only categorical tags from fixed vocabularies are kept -- never body text, subjects, addresses, URLs, IPs or domains.
    Every tag is checked by valid_tag(); validate_profile() re-checks anything read back from storage.
  * Every TAG carries the evidence-register ids that specifically support it (tag_evidence); a tag with no relevant register entry is
    dropped (counted as unsupported, never compared). A family keeps provenance (weakest origin of its supporting evidence).
    Features whose source field has no evidence entry in the current register (recipient role, lure themes, send time, message
    style other than the classifier's own text analysis) therefore cannot be supported and are not used.
  * Local-only `tokens` are keyed HMACs (per-user key) of sender domain / origin network / URL hosts, so infrastructure
    rotation can be seen without keeping raw identifiers. They are never part of a shared submission.
  * Nothing here is read by risk.py; the scanner score and verdict are never touched.
"""
from __future__ import annotations

import datetime
import email.utils
import hashlib
import hmac
import ipaddress
import re
from urllib.parse import urlsplit

import attack_dna
import campaign_intel
import config as C

SCHEMA_VERSION = 2      # v2: per-tag evidence (tag_evidence); v1 rows are skipped on read, never deleted or compared
FAMILIES = ("ttp", "linguistic", "bec", "infrastructure", "targeting", "temporal")
MAX_TAGS, MAX_EVIDENCE, MAX_TOKENS = 12, 12, 5
MAX_TAG_EVIDENCE = 8
PROVENANCE_WEIGHT = {"direct_machine": 1.0, "trusted_external": 1.0, "historical": 0.8, "inference": 0.6,
                     "untrusted_claim": 0.5}
_ORIGIN_ORDER = ("untrusted_claim", "inference", "historical", "trusted_external", "direct_machine")   # weakest first

_SCAN_RE = re.compile(r"^SC-[0-9a-f]{32}$")
_EVID_RE = re.compile(r"^S\d{1,4}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
_TOKEN_RE = re.compile(r"^[0-9a-f]{16}$")
TOKEN_KINDS = ("sender_domain", "origin_net", "url_hosts")

_VOCAB = {
    "linguistic": re.compile(
        r"^(script:(latin|cyrillic|cjk|arabic|devanagari|bengali|other|mixed)|greeting:(dear_generic|dear_named|informal|none)"
        r"|closing:(regards|sincerely|thanks|none)|caps:(low|mid|high)|punct:(exclaim_many|space_before_mark|double_space|ellipsis)"
        r"|len:(short|medium|long|verylong)|subj:(re_prefix|all_caps|urgent_word))$"),
    "bec": re.compile(r"^(cue:(payment_change|wire|gift_card|invoice|payroll|secrecy|urgency|availability_probe)"
                      r"|hdr:(bec_pattern|exec_freemail|reply_to_redirect)|ext:[a-z_]{3,32})$"),
    "infrastructure": re.compile(r"^(infra:(tor|vpn|proxy|hosting|residential|corporate)|country:[A-Z]{2}|tld:(cc|gtld)"
                                 r"|shape:(digits|hyphen|long|idn|deep_sub)|sender:freemail|url:(shortener|raw_ip))$"),
    "targeting": re.compile(r"^(rcpt:(single|few|many)|role:(finance|hr|exec|it|support)"
                            r"|lure:(invoice|password_reset|delivery|shared_doc|mfa|tax|prize|job)|brand:lookalike|attach:(none|risky))$"),
    "temporal": re.compile(r"^(hour:(00-04|04-08|08-12|12-16|16-20|20-24)|dow:(weekday|weekend)|tz:[+-]\d{4})$"),
}
_TTP_PREFIX = {"a": "auth_anomalies", "u": "url_tactics", "d": "domain_alignment"}
_GENERIC_PREFIXES = {
    "linguistic": ("script:", "len:", "greeting:none", "closing:none", "caps:low", "subj:re_prefix"),
    "bec": ("cue:urgency",),
    "infrastructure": ("infra:", "country:", "tld:", "sender:freemail", "url:shortener"),
    "targeting": ("rcpt:", "attach:none"),
    "temporal": ("",),                                   # every temporal tag is generic context
}

_GREET_GENERIC = re.compile(r"^(dear|hello|hi)\s+(sir|madam|customer|user|client|friend|beneficiary|valued|account holder|team|colleague)", re.I)
_GREET_NAMED = re.compile(r"^dear\s+\w+", re.I)
_GREET_INFORMAL = re.compile(r"^(hi|hey|hello|good (morning|afternoon|evening))\b", re.I)
_CLOSINGS = (("regards", re.compile(r"\b(kind|best|warm)?\s*regards\b", re.I)),
             ("sincerely", re.compile(r"\b(sincerely|yours (faithfully|truly|sincerely))\b", re.I)),
             ("thanks", re.compile(r"\b(thanks|thank you|cheers)\b", re.I)))
_BEC_CUES = (
    ("cue:payment_change", re.compile(r"(new|updated?|chang\w+).{0,20}(bank|account|payment) (details|number|information)", re.I)),
    ("cue:wire", re.compile(r"\bwire( transfer)?\b|\bswift\b|\bremittance\b", re.I)),
    ("cue:gift_card", re.compile(r"gift ?cards?|itunes|google play card", re.I)),
    ("cue:invoice", re.compile(r"\binvoice\b|\bpurchase order\b", re.I)),
    ("cue:payroll", re.compile(r"\bpayroll\b|direct deposit|\bsalary\b", re.I)),
    ("cue:secrecy", re.compile(r"confidential|do not (tell|share|discuss)|keep (this|it) (private|secret|between)|discreet", re.I)),
    ("cue:urgency", re.compile(r"\burgent(ly)?\b|\basap\b|immediately|right away", re.I)),
    ("cue:availability_probe", re.compile(r"are you (available|at your desk|free)|need a favou?r", re.I)),
)
_HDR_TAGS = (("hdr:bec_pattern", "business email compromise"), ("hdr:exec_freemail", "executive identity"),
             ("hdr:reply_to_redirect", "reply-to redirects"))
_LURES = (
    ("lure:invoice", re.compile(r"\binvoice\b|\bpayment (due|overdue)\b", re.I)),
    ("lure:password_reset", re.compile(r"password|verify your account|sign[- ]in|\blogin\b", re.I)),
    ("lure:delivery", re.compile(r"parcel|delivery|shipment|tracking number", re.I)),
    ("lure:shared_doc", re.compile(r"shared (a|the)? ?(document|file)|onedrive|sharepoint|docusign", re.I)),
    ("lure:mfa", re.compile(r"two-factor|\b2fa\b|authenticator|verification code", re.I)),
    ("lure:tax", re.compile(r"tax refund|\birs\b|\bhmrc\b", re.I)),
    ("lure:prize", re.compile(r"\bprize\b|\bwinner\b|\breward\b|voucher", re.I)),
    ("lure:job", re.compile(r"job offer|vacancy|we are hiring", re.I)),
)
_ROLES = (("role:finance", re.compile(r"account|financ|payable|billing|invoice|treasur", re.I)),
          ("role:hr", re.compile(r"^hr|payroll|recruit|career", re.I)),
          ("role:exec", re.compile(r"ceo|cfo|director|president|executive", re.I)),
          ("role:it", re.compile(r"^it$|helpdesk|sysadmin|admin", re.I)),
          ("role:support", re.compile(r"support|service|care", re.I)))


def is_generic(family, tag):
    """True when a tag is, on its own, too common to count as specific evidence (hosting class, country, size, hour...)."""
    if family == "ttp":
        sub = _TTP_PREFIX.get(str(tag)[:1])
        return bool(sub) and str(tag)[2:] in attack_dna._GENERIC_SINGLE_TAGS.get(sub, ())
    return any(str(tag).startswith(p) for p in _GENERIC_PREFIXES.get(family, ()))


def valid_tag(family, tag):
    if not isinstance(tag, str) or len(tag) > 90:
        return False
    if family == "ttp":
        sub = _TTP_PREFIX.get(tag[:1])
        return bool(sub) and tag[1:2] == ":" and campaign_intel._valid_tag(sub, tag[2:])
    rx = _VOCAB.get(family)
    if rx is None or not rx.match(tag):
        return False
    if tag.startswith("country:"):
        return tag[8:] in attack_dna._ISO_3166_1_ALPHA2
    return True


def ttp_subfamily(tag):
    return _TTP_PREFIX.get(str(tag)[:1])


def _now_ts(now):
    if isinstance(now, str) and _TS_RE.match(now):
        return now
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def make_key_token(key, kind, value):
    """Keyed, truncated HMAC: lets one user's own history recognise 'same / different' without storing the raw value."""
    if not key or not value or kind not in TOKEN_KINDS:
        return ""
    return hmac.new(key, ("%s|%s" % (kind, value)).encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _script(text):
    counts = {"latin": 0, "cyrillic": 0, "cjk": 0, "arabic": 0, "devanagari": 0, "bengali": 0, "other": 0}
    for ch in text:
        if not ch.isalpha():
            continue
        o = ord(ch)
        k = ("latin" if o < 0x250 else "cyrillic" if 0x400 <= o < 0x530 else "arabic" if 0x600 <= o < 0x700 else
             "devanagari" if 0x900 <= o < 0x980 else "bengali" if 0x980 <= o < 0xA00 else
             "cjk" if (0x3040 <= o < 0x3100 or 0x4E00 <= o < 0xA000 or 0xAC00 <= o < 0xD7B0) else "other")
        counts[k] += 1
    total = sum(counts.values())
    if not total:
        return None
    top = max(sorted(counts), key=lambda k: counts[k])
    return "script:" + (top if counts[top] / total >= 0.6 else "mixed")


def _linguistic(parsed):
    body = str(parsed.get("body_text") or "")[:6000]
    subj = str(parsed.get("subject") or "")[:200]
    tags = set()
    if len(body.strip()) < 15:
        return []
    sc = _script(body)
    if sc:
        tags.add(sc)
    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    first = lines[0] if lines else ""
    tags.add("greeting:dear_generic" if _GREET_GENERIC.match(first) else "greeting:dear_named" if _GREET_NAMED.match(first)
             else "greeting:informal" if _GREET_INFORMAL.match(first) else "greeting:none")
    tail = " ".join(lines[-3:])
    tags.add("closing:" + next((n for n, rx in _CLOSINGS if rx.search(tail)), "none"))
    letters = [c for c in body if c.isalpha()]
    if letters:
        ratio = sum(c.isupper() for c in letters) / len(letters)
        tags.add("caps:high" if ratio > 0.25 else "caps:mid" if ratio > 0.12 else "caps:low")
    if body.count("!") >= 3:
        tags.add("punct:exclaim_many")
    if re.search(r"\w [,.;:!?](\s|$)", body):
        tags.add("punct:space_before_mark")
    if re.search(r"[a-z,.] {2,}[A-Za-z]", body):
        tags.add("punct:double_space")
    if "..." in body or "\u2026" in body:
        tags.add("punct:ellipsis")
    n = len(body)
    tags.add("len:" + ("short" if n < 200 else "medium" if n < 1000 else "long" if n < 4000 else "verylong"))
    if re.match(r"^(re|fwd?):", subj, re.I):
        tags.add("subj:re_prefix")
    if subj and sum(c.isalpha() for c in subj) >= 6 and subj.upper() == subj:
        tags.add("subj:all_caps")
    if re.search(r"\burgent\b|\bimmediate", subj, re.I):
        tags.add("subj:urgent_word")
    return sorted(tags)


def _bec(parsed, headers, extortion):
    text = ("%s %s" % (parsed.get("subject") or "", parsed.get("body_text") or ""))[:6000]
    tags = {tag for tag, rx in _BEC_CUES if rx.search(text)}
    for a in (headers.get("anomalies") if isinstance(headers.get("anomalies"), list) else []):
        title = str(a.get("title") or "").lower() if isinstance(a, dict) else ""
        tags.update(tag for tag, frag in _HDR_TAGS if frag in title)
    if isinstance(extortion, dict) and extortion.get("detected") is True:
        cat = str(extortion.get("category") or "")
        if re.match(r"^[a-z_]{3,32}$", cat) and cat != "none":
            tags.add("ext:" + cat)
    return sorted(tags)


def _shape_tags(domain):
    tags = set()
    d = str(domain or "").strip().lower().rstrip(".")
    if not d or "." not in d or len(d) > 253:
        return tags
    labels = d.split(".")
    reg = labels[-2]
    tags.add("tld:cc" if len(labels[-1]) == 2 else "tld:gtld")
    if sum(c.isdigit() for c in reg) >= 3:
        tags.add("shape:digits")
    if "-" in reg:
        tags.add("shape:hyphen")
    if len(reg) >= 20:
        tags.add("shape:long")
    if any(lb.startswith("xn--") for lb in labels):
        tags.add("shape:idn")
    if len(labels) >= 4:
        tags.add("shape:deep_sub")
    return tags


def _infrastructure(parsed, fp_fams):
    tags = {t for t in fp_fams.get("infra_class", []) if isinstance(t, str)}
    mapped = set()
    for t in tags:
        mapped.add(("infra:" + t) if not t.startswith("country:") else t)
    from_domain = str(parsed.get("from_domain") or "").strip().lower()
    mapped |= _shape_tags(from_domain)
    if from_domain in getattr(C, "FREEMAIL_DOMAINS", ()):
        mapped.add("sender:freemail")
    urls = fp_fams.get("url_tactics", [])
    if "shortener" in urls:
        mapped.add("url:shortener")
    if "raw_ip_host" in urls:
        mapped.add("url:raw_ip")
    return sorted(mapped)


def _targeting(parsed, fp_fams):
    tags = set()
    rcpts = [a.strip() for a in str(parsed.get("to") or "").split(",") if a.strip()]
    if rcpts:
        tags.add("rcpt:" + ("single" if len(rcpts) == 1 else "few" if len(rcpts) <= 5 else "many"))
        for a in rcpts[:10]:
            local = a.split("@")[0]
            tags.update(tag for tag, rx in _ROLES if rx.search(local))
    text = ("%s %s" % (parsed.get("subject") or "", parsed.get("body_text") or ""))[:6000]
    tags.update(tag for tag, rx in _LURES if rx.search(text))
    if "brand_lookalike" in fp_fams.get("url_tactics", []):
        tags.add("brand:lookalike")
    atts = parsed.get("attachments") if isinstance(parsed.get("attachments"), list) else []
    if atts:
        tags.add("attach:risky" if any(isinstance(a, dict) and a.get("risky") for a in atts) else "attach:none")
    return sorted(tags)


def _temporal(parsed):
    raw = str(parsed.get("date") or "")[:100]
    if not raw:
        return []
    try:
        dt = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return []
    if dt is None or dt.tzinfo is None:
        return []
    utc = dt.astimezone(datetime.timezone.utc)
    off = dt.utcoffset()
    mins = int(off.total_seconds() // 60) if off is not None else 0
    sign = "+" if mins >= 0 else "-"
    tz = "tz:%s%02d%02d" % (sign, abs(mins) // 60, abs(mins) % 60)
    lo = utc.hour // 4 * 4
    return sorted({"hour:%02d-%02d" % (lo, lo + 4), "dow:" + ("weekend" if utc.weekday() >= 5 else "weekday"), tz})


_URL_FLAG_TEXT = {tag: prefix.lower() for prefix, tag in attack_dna._URL_FLAG_TAGS}


def _usable(e, sid):
    return (isinstance(e, dict) and e.get("scan_id") == sid and e.get("status") == "ok" and isinstance(e.get("id"), str)
            and _EVID_RE.match(e["id"]) and e.get("origin") in PROVENANCE_WEIGHT)


def _anomaly_refs(reg, sid, text):
    """Header-analysis anomaly entries ('[sev] title: detail') whose text starts with / contains `text` (case-insensitive)."""
    t = text.lower()
    return [e for e in reg if _usable(e, sid) and e.get("source") == "header_analysis" and e.get("type") in ("header", "BEC")
            and str(e.get("source_reference", "")).startswith("result.headers.anomalies[")
            and (str(e.get("observation", "")).lower().startswith(t) if t.startswith("[") else t in str(e.get("observation", "")).lower())]


def _claim_refs(reg, sid, *claims):
    """Sender-claim entries (email_parser). ALL requested claims must exist, otherwise nothing supports the tag."""
    out = []
    for c in claims:
        got = [e for e in reg if _usable(e, sid) and e.get("type") == "header" and e.get("source") == "email_parser"
               and isinstance(e.get("metadata"), dict) and e["metadata"].get("claim") == c]
        if not got:
            return []
        out += got[:1]
    return out


def _url_refs(reg, sid, tag):
    """Per-URL heuristic entries (individual entries exist only for the first flagged URLs) that name this flag."""
    frag = _URL_FLAG_TEXT.get(tag)
    return [e for e in reg if frag and _usable(e, sid) and e.get("type") == "URL" and e.get("source") == "ioc_extract"
            and str(e.get("source_reference", "")).startswith("result.iocs.urls[") and frag[:24] in str(e.get("observation", "")).lower()]


def _simple(reg, sid, typ, source, ref=None):
    return [e for e in reg if _usable(e, sid) and e.get("type") == typ and e.get("source") == source
            and (ref is None or str(e.get("source_reference", "")) == ref)]


_ALIGN_CLAIMS = {"reply_subdomain": ("reply_to_domain", "from_domain"), "reply_org_mismatch": ("reply_to_domain", "from_domain"),
                 "return_subdomain": ("return_path_domain", "from_domain"), "return_org_mismatch": ("return_path_domain", "from_domain"),
                 "freemail_sender": ("from_domain",)}
_HDR_FRAG = {"hdr:bec_pattern": "business email compromise", "hdr:exec_freemail": "executive identity", "hdr:reply_to_redirect": "reply-to redirects"}


def tag_refs(family, tag, reg, sid):
    """Register entries that SPECIFICALLY support one tag (auditable, never family-wide). [] = unsupported.
    Fields with no register entry today (recipient, lure text, Date header, attachments) are deliberately unsupported."""
    if family == "ttp":
        kind, _, rest = tag.partition(":")
        if kind == "a":
            sev, _, title = rest.partition(":")
            return _anomaly_refs(reg, sid, "[%s] %s" % (sev, title))
        if kind == "u":
            return _url_refs(reg, sid, rest)
        if kind == "d":
            return _claim_refs(reg, sid, *_ALIGN_CLAIMS.get(rest, ("?",)))
        return []
    if family == "linguistic":                       # message text style: only the classifier's own text analysis is evidence of it
        return _simple(reg, sid, "ML", "classifier", "result.ml")
    if family == "bec":
        if tag.startswith("cue:"):
            return _simple(reg, sid, "BEC", "header_analysis.bec")
        if tag in _HDR_FRAG:
            return _anomaly_refs(reg, sid, _HDR_FRAG[tag])
        if tag.startswith("ext:"):
            return [e for e in _simple(reg, sid, "extortion", "extortion_detection") if not str(e.get("observation", "")).startswith("No extortion")]
        return []
    if family == "infrastructure":
        if tag.startswith(("infra:", "country:")):
            return _simple(reg, sid, "GeoIP", "geolocate", "result.geo.origin")
        if tag.startswith(("tld:", "shape:", "sender:")):
            return _claim_refs(reg, sid, "from_domain")
        if tag == "url:shortener":
            return _url_refs(reg, sid, "shortener")
        if tag == "url:raw_ip":
            return _url_refs(reg, sid, "raw_ip_host")
        return []
    if family == "targeting":
        return _url_refs(reg, sid, "brand_lookalike") if tag == "brand:lookalike" else []
    return []                                        # temporal: the Date header has no register entry


def weakest_origin(origins):
    got = [o for o in origins if o in PROVENANCE_WEIGHT]
    return min(got, key=_ORIGIN_ORDER.index) if got else ""


def build_profile(result, key=b"", now=None):
    """-> profile dict, or None when the scan has no valid scan id (nothing can be bound to it). Never raises."""
    try:
        return _build(result, key, now)
    except Exception:
        return None


def _build(result, key, now):
    r = result if isinstance(result, dict) else {}
    sid = r.get("scan_id")
    if not (isinstance(sid, str) and _SCAN_RE.match(sid)):
        return None
    parsed = r.get("parsed") if isinstance(r.get("parsed"), dict) else {}
    headers = r.get("headers") if isinstance(r.get("headers"), dict) else {}
    iocs = r.get("iocs") if isinstance(r.get("iocs"), dict) else {}
    register = r.get("evidence_register") if isinstance(r.get("evidence_register"), list) else []
    fp = r.get("campaign_fingerprint")
    if not (isinstance(fp, dict) and isinstance(fp.get("families"), dict)):
        fp = attack_dna.extract_features(r)                      # Phase 2 reuse; pure
    fam = fp.get("families") if isinstance(fp.get("families"), dict) else {}
    ttp = ["%s:%s" % (p, t) for p, sub in sorted(_TTP_PREFIX.items()) for t in (fam.get(sub) or []) if isinstance(t, str)]
    raw = {"ttp": ttp, "linguistic": _linguistic(parsed), "bec": _bec(parsed, headers, r.get("extortion")),
           "infrastructure": _infrastructure(parsed, fam), "targeting": _targeting(parsed, fam), "temporal": _temporal(parsed)}
    families = {}
    for f in FAMILIES:
        wanted = sorted({t for t in raw[f] if valid_tag(f, t)})
        te, origins = {}, []
        for t in wanted:
            refs = tag_refs(f, t, register, sid)[:MAX_TAG_EVIDENCE]
            if refs:
                te[t] = [e["id"] for e in refs]
                origins += [e["origin"] for e in refs]
        tags = sorted(te)[:MAX_TAGS]
        te = {t: te[t] for t in tags}
        status = "missing" if not wanted else "present" if tags else "unsupported"
        families[f] = {"tags": tags, "tag_evidence": te, "evidence": sorted({i for v in te.values() for i in v}, key=lambda x: int(x[1:]))[:MAX_EVIDENCE],
                       "origin": weakest_origin(origins), "status": status, "unsupported_tags": len(wanted) - len(tags)}
    tokens = {}
    if key:
        origin_net = ""
        try:
            ip = ipaddress.ip_address(str(parsed.get("origin_ip") or "").strip())
            if ip.is_global:
                origin_net = str(ipaddress.ip_network("%s/%d" % (ip, 24 if ip.version == 4 else 48), strict=False))
        except ValueError:
            pass
        hosts = set()
        for u in (iocs.get("urls") if isinstance(iocs.get("urls"), list) else [])[:20]:
            try:
                h = urlsplit(str(u.get("url") if isinstance(u, dict) else u)).hostname
            except ValueError:
                h = None
            if h:
                hosts.add(h.lower())
        for kind, vals in (("sender_domain", [str(parsed.get("from_domain") or "").strip().lower()]),
                           ("origin_net", [origin_net]), ("url_hosts", sorted(hosts)[:MAX_TOKENS])):
            toks = sorted({make_key_token(key, kind, v) for v in vals if v} - {""})
            if toks:
                tokens[kind] = toks
    return {"schema_version": SCHEMA_VERSION, "scan_id": sid, "observed_at": _now_ts(now), "families": families, "tokens": tokens}


def validate_profile(p):
    """Never trust stored/received JSON: rebuild a clean profile from allow-listed parts, or None if unusable."""
    if not isinstance(p, dict) or p.get("schema_version") != SCHEMA_VERSION:
        return None
    sid, ts = p.get("scan_id"), p.get("observed_at")
    if not (isinstance(sid, str) and _SCAN_RE.match(sid) and isinstance(ts, str) and _TS_RE.match(ts)):
        return None
    src = p.get("families")
    if not isinstance(src, dict):
        return None
    fams = {}
    for f in FAMILIES:
        e = src.get(f) if isinstance(src.get(f), dict) else {}
        raw_te = e.get("tag_evidence") if isinstance(e.get("tag_evidence"), dict) else {}
        te = {}
        for t in sorted(raw_te):
            ids = raw_te[t]
            good = [x for x in (ids if isinstance(ids, list) else []) if isinstance(x, str) and _EVID_RE.match(x)][:MAX_TAG_EVIDENCE]
            if valid_tag(f, t) and good:
                te[t] = good
        tags = sorted(te)[:MAX_TAGS]
        te = {t: te[t] for t in tags}
        origin = e.get("origin") if e.get("origin") in PROVENANCE_WEIGHT else ""
        status = "missing" if not tags and not e.get("tags") else "present" if (tags and origin) else "unsupported"
        if status != "present":
            tags, te = [], {}
        ev = sorted({i for v in te.values() for i in v}, key=lambda x: int(x[1:]))[:MAX_EVIDENCE]
        fams[f] = {"tags": tags, "tag_evidence": te, "evidence": ev, "origin": origin if tags else "", "status": status,
                   "unsupported_tags": 0}
    toks = {}
    for k in TOKEN_KINDS:
        v = (p.get("tokens") or {}).get(k) if isinstance(p.get("tokens"), dict) else None
        good = sorted({t for t in (v if isinstance(v, list) else []) if isinstance(t, str) and _TOKEN_RE.match(t)})[:MAX_TOKENS]
        if good:
            toks[k] = good
    return {"schema_version": SCHEMA_VERSION, "scan_id": sid, "observed_at": ts, "families": fams, "tokens": toks}
