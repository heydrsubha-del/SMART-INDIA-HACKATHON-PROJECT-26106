"""Phase 8.3: HTML smuggling detection (static, offline, dependency-free).

Finds payload CONSTRUCTION inside HTML email bodies and HTML attachments: Base64 payloads, atob(), Uint8Array, Blob,
URL.createObjectURL, download-triggering script and risky data: URIs. Nothing is executed, rendered, fetched, opened or
written to disk; decoded bytes only live in memory long enough to hash and match a magic-number signature.

    raw .eml bytes (or parsed attachments)
        -> collect_sources()   bounded MIME walk: text/html parts, .html/.htm/.xhtml/.svg attachments
        -> _inspect_source()   script/handler contexts, API patterns, Base64 candidates, data: URIs, anchors
        -> _decode()           strict Base64, size-capped, bounded nested layers, SHA-256, signature, entropy
        -> correlation         API combinations in the same script (or document-wide, lower confidence)
        -> evidence records    HS1.. with observed / derived / inferred kept apart
        -> result["html_smuggling"]

Rules of the engine: a single API (Blob, atob, click(), a download attribute) never establishes intent; an ordinary Base64
string is not flagged; a byte signature is an observation about the first bytes, not a conclusion about file type;
"no findings" means "no indicator in the content that was inspected", never "safe". No score weight is touched here.
"""
import base64
import binascii
import hashlib
import math
import os
import re
from bisect import bisect_right
from datetime import datetime, timezone
from email import message_from_bytes, policy
from urllib.parse import unquote_to_bytes

ENGINE_VERSION = "8.3.0"
SOURCE_MODULE = "html_smuggling"
SEVERITIES = ("info", "low", "medium", "high", "critical")

_LIMITS = {}
LIMIT_ADJUSTMENTS = []


def _limit(name, default, ceiling):
    """Limit from SIH26106_HS_<name>, always within [1, ceiling]; bad values fall back to the default and are recorded."""
    eff, raw = default, os.environ.get("SIH26106_HS_" + name)
    if raw is not None and str(raw).strip():
        txt = str(raw).strip()[:40]
        try:
            v = int(txt)
            if v < 1:
                raise ValueError
            eff = min(v, ceiling)
            if v > ceiling:
                LIMIT_ADJUSTMENTS.append({"variable": "SIH26106_HS_" + name, "requested": txt, "effective": eff, "reason": "clamped to ceiling"})
        except ValueError:
            LIMIT_ADJUSTMENTS.append({"variable": "SIH26106_HS_" + name, "requested": txt, "effective": default, "reason": "invalid; default used"})
    _LIMITS[name] = {"default": default, "ceiling": ceiling, "effective": eff}
    return eff


MAX_RAW_BYTES = _limit("MAX_RAW_BYTES", 25 * 1024 * 1024, 100 * 1024 * 1024)
MAX_MIME_PARTS = _limit("MAX_MIME_PARTS", 200, 1000)
MAX_SOURCES = _limit("MAX_SOURCES", 25, 100)
MAX_HTML_CHARS = _limit("MAX_HTML_CHARS", 2_000_000, 8_000_000)
MAX_TOTAL_HTML_CHARS = _limit("MAX_TOTAL_HTML_CHARS", 6_000_000, 24_000_000)
MAX_CONTEXTS = _limit("MAX_CONTEXTS", 300, 2000)          # script blocks + event handlers per source
MAX_B64_CANDIDATES = _limit("MAX_B64_CANDIDATES", 60, 500)  # per source
MAX_DECODED_BYTES = _limit("MAX_DECODED_BYTES", 4 * 1024 * 1024, 16 * 1024 * 1024)   # per payload
MAX_TOTAL_DECODED = _limit("MAX_TOTAL_DECODED", 16 * 1024 * 1024, 64 * 1024 * 1024)
MAX_DEPTH = _limit("MAX_DEPTH", 3, 5)                      # nested Base64 layers
MAX_FINDINGS = _limit("MAX_FINDINGS", 100, 500)
NONB64_DECODE_CHARS = 200000                              # non-Base64 data: URI payload characters decoded (fixed cap)
MIN_B64_CHARS = _limit("MIN_B64_CHARS", 128, 4096)
MAX_HITS = 20                                              # hits kept per pattern per context
EXCERPT = 120

_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{%d,}={0,2}" % MIN_B64_CHARS)
_DATA_RE = re.compile(r"(?<![A-Za-z0-9])data:([A-Za-z0-9.+/-]{1,100})((?:;[A-Za-z0-9=._+-]{1,80}){0,5}),", re.I)
_PAYLOAD_CH = re.compile(r"[A-Za-z0-9+/=%_-]*")
_HANDLER_RE = re.compile(r"""\bon[a-z]{3,20}\s*=\s*(?:"([^"]{1,4000})"|'([^']{1,4000})')""", re.I)
_ANCHOR_RE = re.compile(r"<a\b[^>]{0,1500}>", re.I)
_ATTR_RE = re.compile(r"""\b([a-z-]{2,20})\s*=\s*(?:"([^"]{0,2000})"|'([^']{0,2000})'|([^\s>"']{1,2000}))""", re.I)

# name -> (regex, group). Patterns are linear (no nested quantifiers) and run on bounded contexts only.
_API = {
    "atob": re.compile(r"(?<![\w$.])(?:window\s*\.\s*|self\s*\.\s*|globalThis\s*\.\s*)?atob\s*\("),
    "blob_ctor": re.compile(r"\bnew\s+Blob\s*\(|(?<![\w$.])Blob\s*\("),
    "create_object_url": re.compile(r"\b(?:URL|webkitURL)\s*\.\s*createObjectURL\s*\("),
    "uint8array_new": re.compile(r"\bnew\s+Uint8Array\s*\("),
    "uint8array_from": re.compile(r"\bUint8Array\s*\.\s*from\s*\("),
    "byte_conversion": re.compile(r"\b(?:charCodeAt|codePointAt)\s*\("),
    "create_anchor": re.compile(r"""createElement\s*\(\s*['"]a['"]\s*\)""", re.I),
    "download_assign": re.compile(r"""\.\s*download\s*=|setAttribute\s*\(\s*['"]download['"]"""),
    "programmatic_click": re.compile(r"\.\s*click\s*\(\s*\)|dispatchEvent\s*\(\s*new\s+(?:Mouse)?Event\s*\(\s*['\"]click"),
    "save_api": re.compile(r"\b(?:msSaveOrOpenBlob|msSaveBlob|saveAs)\s*\("),
    "location_nav": re.compile(r"\b(?:window\s*\.\s*|document\s*\.\s*|top\s*\.\s*)?location\s*(?:\.\s*href\s*)?=(?!=)|\blocation\s*\.\s*(?:assign|replace)\s*\(|\bwindow\s*\.\s*open\s*\("),
}
_DYNAMIC = re.compile(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|(?<![\w$.])Function\s*\(|String\s*\.\s*fromCharCode|(?<![\w$.])unescape\s*\(|document\s*\.\s*write\s*\(")
_BLOB_TYPE = re.compile(r"""type\s*:\s*['"]([^'"]{1,100})['"]""", re.I)
_EXEC_MIME = ("x-msdownload", "x-dosexec", "x-msdos-program", "portable-executable", "x-executable", "x-elf", "x-msi", "vnd.microsoft.portable")
_ARCH_MIME = ("zip", "x-rar", "vnd.rar", "x-7z", "java-archive", "x-gzip", "gzip", "x-tar", "x-compressed")
_BENIGN_PREFIX = ("image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp", "image/x-icon", "image/vnd.microsoft.icon", "image/bmp", "image/avif", "font/", "application/font", "application/x-font", "audio/", "video/", "text/css")
_EXEC_SIGS = ("pe", "mz_unverified", "elf")
_ARCH_SIGS = ("zip", "zip_jar_candidate", "rar", "7z", "gzip", "cab")


# ---------------------------------------------------------------- small helpers
def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe(text, n=EXCERPT):
    """Bounded, control-character-free excerpt (inert text; the report escapes it again for Markdown)."""
    t = "" if text is None else str(text)
    t = "".join(c if (c.isprintable() and c not in "`") else "." for c in t[:n + 1])
    return t[:n] + ("..." if len(t) > n else "")


def _b64_excerpt(s):
    """Never a whole payload: head, tail and length only."""
    return "%s...%s (%d chars)" % (_safe(s[:24], 24), _safe(s[-8:], 8), len(s)) if len(s) > 40 else _safe(s, 40)


def _sev_max(a, b):
    return a if SEVERITIES.index(a) >= SEVERITIES.index(b) else b


def _bump(sev, n=1):
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, SEVERITIES.index(sev) + n))]


def _label(score):
    return "high" if score >= 0.75 else "medium" if score >= 0.5 else "low"


def _entropy(data):
    if not data:
        return 0.0
    sample = data[:65536]
    counts = [0] * 256
    for b in sample:
        counts[b] += 1
    n = len(sample)
    return round(-sum(c / n * math.log2(c / n) for c in counts if c), 2)


def _printable_ratio(data):
    s = data[:65536]
    return round(sum(1 for b in s if 32 <= b < 127 or b in (9, 10, 13)) / len(s), 3) if s else 1.0


def signature_of(data):
    """Magic-number OBSERVATION on the first bytes: {name, offset, verified, basis} or None. Not a file-type conclusion."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4:
        return None
    h = bytes(data[:8])
    if h[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        jar = b"META-INF/" in data[:65536] or b".class" in data[:65536]
        return {"name": "zip_jar_candidate" if jar else "zip", "offset": 0, "verified": False,
                "basis": "ZIP local-header magic" + ("; META-INF/ or .class name seen in the first 64 KB (Java archive candidate)" if jar else "")}
    if h[:6] == b"Rar!\x1a\x07":
        return {"name": "rar", "offset": 0, "verified": False, "basis": "RAR magic"}
    if h[:6] == b"7z\xbc\xaf\x27\x1c":
        return {"name": "7z", "offset": 0, "verified": False, "basis": "7-Zip magic"}
    if h[:5] == b"%PDF-":
        return {"name": "pdf", "offset": 0, "verified": False, "basis": "%PDF- header"}
    if h[:4] == b"\x7fELF":
        return {"name": "elf", "offset": 0, "verified": False, "basis": "ELF magic"}
    if h[:4] == b"\xca\xfe\xba\xbe":
        return {"name": "java_class", "offset": 0, "verified": False, "basis": "0xCAFEBABE (Java class or Mach-O universal header)"}
    if h[:2] == b"MZ":
        if len(data) >= 0x40:
            off = int.from_bytes(data[0x3c:0x40], "little")
            if 0 < off <= len(data) - 4 and data[off:off + 4] == b"PE\x00\x00":
                return {"name": "pe", "offset": 0, "verified": True, "basis": "MZ header with PE signature at e_lfanew=%d" % off}
        return {"name": "mz_unverified", "offset": 0, "verified": False, "basis": "MZ magic only; PE header not confirmed in the decoded bytes"}
    if h[:2] == b"\x1f\x8b":
        return {"name": "gzip", "offset": 0, "verified": False, "basis": "gzip magic"}
    if h[:4] == b"MSCF":
        return {"name": "cab", "offset": 0, "verified": False, "basis": "Microsoft cabinet magic"}
    if h[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return {"name": "ole2", "offset": 0, "verified": False, "basis": "OLE2 compound file magic (legacy Office)"}
    return None


def decode_base64(text, max_bytes=None):
    """Strict Base64 -> (bytes|None, status). status: ok | invalid_length | invalid_characters | invalid_padding |
    oversized. Never decodes more than max_bytes, never raises. Accepts the URL-safe alphabet (not a mix of both)."""
    cap = MAX_DECODED_BYTES if max_bytes is None else max_bytes
    try:
        s = "".join(str(text).split())
        pad = len(s) - len(s.rstrip("="))
        core = s.rstrip("=")
        if pad > 2:
            return None, "invalid_padding"
        std, url = ("+" in core or "/" in core), ("-" in core or "_" in core)
        if std and url:
            return None, "invalid_characters"
        if len(core) % 4 == 1:
            return None, "invalid_length"
        if pad and (len(core) + pad) % 4:
            return None, "invalid_padding"
        if len(core) * 3 // 4 > cap:
            return None, "oversized"
        if url:
            core = core.replace("-", "+").replace("_", "/")
        core += "=" * (-len(core) % 4)
        return base64.b64decode(core, validate=True), "ok"
    except (binascii.Error, ValueError):
        return None, "invalid_characters"
    except Exception:
        return None, "decode_error"


class _Budget:
    def __init__(self):
        self.decoded = 0
        self.limits = []

    def note(self, name):
        if name not in self.limits:
            self.limits.append(name)

    def take(self, n):
        if self.decoded + n > MAX_TOTAL_DECODED:
            self.note("total_decoded_bytes_limit")
            return False
        self.decoded += n
        return True


def _decode_layers(encoded, budget):
    """Decode a Base64 string and, while the result is itself a printable Base64 string, up to MAX_DEPTH layers.
    Returns derived-evidence dict (never the bytes themselves except internally via '_data')."""
    data, st = decode_base64(encoded)
    d = {"status": st, "layers": 0, "decoded_length": None, "sha256": None, "signature": None, "entropy": None,
         "printable_ratio": None, "decoded_kind": None, "_data": None}
    if st == "oversized":
        budget.note("payload_over_decoded_limit")
        return d
    if data is None:
        return d
    if not budget.take(len(data)):
        d["status"] = "budget_exhausted"
        return d
    layers = 1
    while layers < MAX_DEPTH and 0 < len(data) <= MAX_DECODED_BYTES and _printable_ratio(data) > 0.99:
        try:
            txt = data.decode("ascii").strip()
        except UnicodeDecodeError:
            break
        if len(txt) < 64 or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", txt):
            break
        inner, ist = decode_base64(txt)
        if inner is None or not budget.take(len(inner)):
            break
        data, layers = inner, layers + 1
    d.update(layers=layers, decoded_length=len(data), sha256=hashlib.sha256(data).hexdigest(), signature=signature_of(data),
             entropy=_entropy(data), printable_ratio=_printable_ratio(data), _data=data)
    head = bytes(data[:4096]).lower()
    if d["signature"] is None and d["printable_ratio"] > 0.95:
        d["decoded_kind"] = "html" if (b"<html" in head or b"<script" in head or b"<!doctype html" in head) else "script" if re.search(rb"\b(function|var|let|const)\b", head) else "text"
    elif d["signature"] is None:
        d["decoded_kind"] = "binary_unknown_signature"
    else:
        d["decoded_kind"] = "binary_" + d["signature"]["name"]
    return d


# ---------------------------------------------------------------- source collection
_HTML_NAMES = (".html", ".htm", ".xhtml", ".shtml", ".svg", ".mht", ".hta")


def _decode_text(payload, charset):
    try:
        return payload.decode(charset or "utf-8", errors="replace")
    except (LookupError, TypeError):
        return payload.decode("utf-8", errors="replace")


def collect_sources(raw=None, parsed=None):
    """Bounded HTML source collection. Returns (sources, limits_hit, notes). Each source: id, filename, source_type,
    mime_part, content_type, text, truncated. Raw MIME is preferred (it also yields the HTML body, which the parser does not
    keep); parsed attachments are the fallback and are used for attachments the walk could not decode."""
    sources, limits, notes, total = [], [], [], 0

    def add(filename, stype, idx, ctype, text, truncated=False):
        nonlocal total
        if len(sources) >= MAX_SOURCES:
            if "source_count_limit" not in limits:
                limits.append("source_count_limit")
            return
        if total >= MAX_TOTAL_HTML_CHARS:
            if "total_html_chars_limit" not in limits:
                limits.append("total_html_chars_limit")
            return
        room = MAX_TOTAL_HTML_CHARS - total
        cap = min(MAX_HTML_CHARS, room)
        if len(text) > cap:
            text, truncated = text[:cap], True
            limits.append("html_truncated:%s" % _safe(filename or stype, 40))
        total += len(text)
        sources.append({"id": "SRC%d" % (len(sources) + 1), "filename": _safe(filename or "(message body)", 120), "source_type": stype,
                        "mime_part": idx, "content_type": _safe(ctype, 60), "text": text, "truncated": truncated})

    seen_att = set()
    walked = False
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_RAW_BYTES:
            limits.append("raw_message_too_large")
        else:
            try:
                msg = message_from_bytes(bytes(raw), policy=policy.compat32)
                for n, part in enumerate(msg.walk()):
                    if n >= MAX_MIME_PARTS:
                        limits.append("mime_parts_limit")
                        break
                    try:
                        if part.is_multipart():
                            continue
                        ctype = (part.get_content_type() or "").lower()
                        name = part.get_filename()
                        name = str(name)[:255] if name else ""
                        is_html = ctype in ("text/html", "application/xhtml+xml", "image/svg+xml") or name.lower().endswith(_HTML_NAMES)
                        if not is_html:
                            continue
                        payload = part.get_payload(decode=True) or b""
                        if len(payload) > MAX_HTML_CHARS * 4:
                            limits.append("html_part_too_large:%s" % _safe(name or "body", 40))
                            payload = payload[:MAX_HTML_CHARS * 4]
                        stype = "html_attachment" if name else "html_body"
                        if name:
                            seen_att.add(name)
                        add(name, stype, n, ctype, _decode_text(payload, part.get_content_charset()))
                    except Exception:
                        limits.append("mime_part_failed:%d" % n)
                walked = True
            except Exception:
                limits.append("mime_walk_failed")
    atts = (parsed or {}).get("attachments") if isinstance(parsed, dict) else None
    if isinstance(atts, list):
        for a in atts[:MAX_MIME_PARTS]:
            if not isinstance(a, dict):
                continue
            name = str(a.get("filename") or "")
            if name.lower().endswith(_HTML_NAMES) and name[:255] not in seen_att:
                if a.get("skipped"):
                    limits.append("attachment_not_inspected:%s:%s" % (_safe(name, 40), _safe(a.get("skipped"), 30)))
                    continue
                data = a.get("data")
                if isinstance(data, (bytes, bytearray)) and data:
                    add(name, "html_attachment", None, "", _decode_text(bytes(data[:MAX_HTML_CHARS * 4]), None))
    if not walked and not sources and raw is None and not atts:
        notes.append("no raw message or parsed attachments were supplied")
    return sources, limits, notes


# ---------------------------------------------------------------- inspection
class _Src:
    """Offsets/lines/elements for one source text."""

    def __init__(self, s):
        self.s = s
        self.low = s.lower()
        self.nl = [i for i, c in enumerate(s) if c == "\n"] if len(s) < 8_000_001 else []

    def line(self, off):
        return bisect_right(self.nl, off - 1) + 1 if off else 1

    def element(self, off):
        i = self.s.rfind("<", max(0, off - 600), off)
        if i < 0:
            return "text"
        j = self.s.find(">", i, off)
        if j >= 0:
            return "text"
        m = re.match(r"<\s*/?\s*([a-zA-Z][a-zA-Z0-9:-]{0,20})", self.s[i:i + 40])
        return m.group(1).lower() if m else "text"


def _contexts(src):
    """Script blocks and inline event handlers as [(kind, start, end, text)], bounded. Unclosed <script> runs to end of source."""
    out, low, s, pos, hit_limit = [], src.low, src.s, 0, False
    while True:
        i = low.find("<script", pos)
        if i < 0:
            break
        if len(out) >= MAX_CONTEXTS:
            hit_limit = True
            break
        gt = low.find(">", i)
        if gt < 0:
            break
        attrs = low[i:gt]
        end = low.find("</script", gt)
        closed = end >= 0
        end = end if closed else len(s)
        has_src = re.search(r"\bsrc\s*=", attrs) is not None and not s[gt + 1:end].strip()
        if not has_src:
            out.append(("script" if closed else "script_unclosed", gt + 1, end, s[gt + 1:end]))
        pos = max(end, gt + 1)
    for m in _HANDLER_RE.finditer(s):
        if len(out) >= MAX_CONTEXTS:
            hit_limit = True
            break
        out.append(("event_handler", m.start(), m.end(), m.group(1) or m.group(2) or ""))
    return out, hit_limit


def _api_hits(text, base):
    hits = {}
    for name, rx in _API.items():
        for m in rx.finditer(text):
            lst = hits.setdefault(name, [])
            if len(lst) < MAX_HITS:
                lst.append({"offset": base + m.start(), "match": _safe(m.group(0), 40)})
            else:
                break
    return hits


def _merge(a, b):
    for k, v in b.items():
        a.setdefault(k, []).extend(v)
    return a


def _span_in(spans, off):
    for s, e, tag in spans:
        if s <= off < e:
            return tag
    return None


def _mk(category, subtype, src, stype_ctx, start, end, observed, derived, severity, score, indicators, explanation, conclusion, key, limits=None):
    return {"_key": key, "category": category, "subtype": subtype, "source": {"source_id": src["id"], "filename": src["filename"], "source_type": src["source_type"],
            "mime_part": src["mime_part"], "content_type": src["content_type"]}, "context": stype_ctx, "_start": start, "_end": end,
            "observed": observed, "derived": derived, "severity": severity, "confidence_score": round(min(score, 0.95), 2),
            "confidence": _label(score), "indicators": indicators, "explanation": explanation, "inferred": {"conclusion": conclusion},
            "related": [], "limitations": limits or []}


def _inspect_source(src, budget, findings, stats):
    text, S = src["text"], _Src(src["text"])
    ctxs, ctx_limit = _contexts(S)
    if ctx_limit:
        budget.note("script_context_limit")
    all_hits, per_ctx, dynamic = {}, [], False
    for kind, a, b, body in ctxs:
        h = _api_hits(body, a)
        if _DYNAMIC.search(body):
            dynamic = True
        per_ctx.append((kind, a, b, h))
        _merge(all_hits, h)
    anchors = []
    for m in _ANCHOR_RE.finditer(text):
        if len(anchors) >= 200:
            budget.note("anchor_limit")
            break
        tag = m.group(0)
        attrs = {k.lower(): (v1 or v2 or v3) for k, v1, v2, v3 in _ATTR_RE.findall(tag)}
        if re.search(r"\bdownload\b", tag, re.I):
            anchors.append({"offset": m.start(), "href": attrs.get("href", ""), "download": attrs.get("download", "")})
    api_counts = {k: len(v) for k, v in all_hits.items()}
    stats["api_counts"][src["id"]] = api_counts
    if dynamic:
        stats["dynamic_code_sources"].append(src["id"])

    # -- data: URIs (also protects the Base64 scan from double counting)
    dspans, payload_by_off = [], []
    for m in _DATA_RE.finditer(text):
        if len(dspans) >= 100:
            budget.note("data_uri_limit")
            break
        mime, params = m.group(1).lower(), m.group(2).lower()
        pm = _PAYLOAD_CH.match(text, m.end())
        pend = min(pm.end(), m.end() + int(MAX_DECODED_BYTES * 4 / 3) + 8)
        if pm.end() > pend:
            budget.note("data_uri_payload_oversized")
        payload = text[m.end():pend]
        dspans.append((m.start(), pend, mime))
        is_b64 = ";base64" in params
        benign = mime.startswith(_BENIGN_PREFIX)
        stats["data_uris"] += 1
        d, raw_bytes, partial = None, None, None
        if is_b64 and payload:
            d = _decode_layers(payload, budget)
            raw_bytes = d.get("_data")
        elif payload and not is_b64:
            try:
                cut = min(len(payload), NONB64_DECODE_CHARS)
                if len(payload) > cut:
                    while cut > 0 and "%" in payload[max(0, cut - 2):cut]:     # never split a %XX escape
                        cut -= 1
                    partial = {"payload_chars_total": len(payload), "payload_chars_decoded": cut}
                    budget.note("data_uri_decode_truncated")
                raw_bytes = unquote_to_bytes(payload[:cut])[:MAX_DECODED_BYTES]
                d = {"status": "truncated" if partial else "ok", "layers": 0, "decoded_length": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                     "signature": signature_of(raw_bytes), "entropy": _entropy(raw_bytes), "printable_ratio": _printable_ratio(raw_bytes), "decoded_kind": None, "_data": raw_bytes}
            except Exception:
                d = None
        sig = d.get("signature") if d else None
        sname = sig["name"] if sig else None
        head = bytes(raw_bytes[:8192]).lower() if raw_bytes else b""
        scripty = bool(head) and (b"<script" in head or b"atob(" in head or b"createobjecturl" in head)
        elem, pre = S.element(m.start()), text[max(0, m.start() - 40):m.start()].lower()
        attr = (re.search(r"([a-z-]{2,12})\s*=\s*[\"']?\s*$", pre) or [None, ""])[1]
        anchor_dl = next((a for a in anchors if a["href"].lower().startswith("data:") and abs(a["offset"] - m.start()) < 1600), None)
        sev, score, ind, why, concl = None, 0.5, [], "", ""
        if benign and sname in _EXEC_SIGS + _ARCH_SIGS:
            sev, score = "high", 0.8
            ind = [{"label": "declared type %s but decoded bytes begin with %s signature" % (mime, sname), "basis": "derived"}]
            why, concl = "The declared MIME type is a benign media type but the first decoded bytes match an %s signature." % sname, "MIME type and byte signature disagree; possible disguised payload"
        elif benign:
            continue
        elif mime in ("text/html", "application/xhtml+xml") or (mime == "image/svg+xml" and scripty):
            sev = "high" if scripty else "medium"
            score = 0.7 if scripty else 0.5
            ind = [{"label": "data:%s URI carrying %s" % (mime, "script content" if scripty else "markup"), "basis": "derived" if d else "observed"}]
            why, concl = "A data: URI carries an HTML/SVG document" + (" containing script APIs" if scripty else "") + "; it is not rendered by this engine.", "HTML delivered inline through a data: URI is a known way to stage content without a hosted page"
        elif mime in ("application/octet-stream", "application/force-download", "application/x-download") or any(t in mime for t in _EXEC_MIME + _ARCH_MIME) or mime == "application/pdf":
            exe = any(t in mime for t in _EXEC_MIME) or sname in _EXEC_SIGS
            arc = any(t in mime for t in _ARCH_MIME) or sname in _ARCH_SIGS
            sev = "high" if (exe and sname in _EXEC_SIGS) else "medium" if (exe or arc or mime != "application/pdf") else "low"
            score = 0.45 + (0.25 if sig else 0) + (0.1 if d and d["status"] == "ok" else 0)
            ind = [{"label": "data: URI with declared type %s" % mime, "basis": "observed"}]
            if sig:
                ind.append({"label": "decoded bytes begin with %s signature" % sname, "basis": "derived"})
            why, concl = "A data: URI embeds file content directly in the page.", "Embedded file content in a data: URI is consistent with payload staging; the declared type alone is not proof"
        else:
            continue
        if anchor_dl:
            sev = _bump(sev)
            ind.append({"label": "anchor with download attribute points at this data: URI", "basis": "observed"})
            score += 0.1
        derived = {k: (d or {}).get(k) for k in ("decoded_length", "sha256", "signature", "layers", "entropy", "printable_ratio", "decoded_kind")} if d else {}
        derived["decode_status"] = (d or {}).get("status", "not_decoded")
        if partial:
            derived.update(partial, decoded_partial=True, hash_scope="decoded_prefix_only")
            why += " Only the first %d of %d payload characters were decoded; the remainder was NOT inspected." % (partial["payload_chars_decoded"], partial["payload_chars_total"])
        observed = {"data_uri_mime": mime, "data_uri_params": _safe(params, 60), "base64": is_b64, "encoded_length": len(payload), "html_attribute": attr or None,
                    "excerpt": "data:%s%s,%s" % (mime, params, _b64_excerpt(payload))}
        findings.append(_mk("data_uri", "mime_" + mime.replace("/", "_")[:40], src, {"element": elem, "kind": "html_attribute" if attr else "text", "char_start": m.start(),
                            "char_end": pend, "line": S.line(m.start())}, m.start(), pend, observed, derived, sev, score, ind, why, concl, ("data", src["id"], m.start()),
                            ["Decoded bytes were hashed and matched against a signature list only; nothing was extracted, rendered or opened."]
                           + (["Incomplete: only a prefix of the data: URI payload was decoded; the SHA-256 and signature describe that prefix, not the whole payload."] if partial else [])))
        if d and d.get("sha256"):
            payload_by_off.append((m.start(), pend, d))
    stats["data_uri_spans"][src["id"]] = len(dspans)

    # -- Base64 candidates outside data: URIs
    cands, n_c = [], 0
    for m in _B64_RE.finditer(text):
        if _span_in(dspans, m.start()) is not None:
            continue
        if n_c >= MAX_B64_CANDIDATES:
            budget.note("base64_candidate_limit")
            break
        n_c += 1
        enc = m.group(0)
        if len(enc) * 3 // 4 > MAX_DECODED_BYTES:
            budget.note("payload_over_decoded_limit")
            stats["oversized_payloads"] += 1
            cands.append({"m": m, "d": {"status": "oversized", "decoded_length": None, "sha256": None, "signature": None, "layers": 0, "_data": None}})
            continue
        if not (re.search(r"[A-Z]", enc) and re.search(r"[a-z]", enc)) and not re.search(r"\d", enc):
            continue                                   # one character class only: not Base64-like prose/identifier
        cands.append({"m": m, "d": _decode_layers(enc, budget)})
    stats["base64_candidates"] += len(cands)
    for c in cands:
        m, d = c["m"], c["d"]
        enc, st = m.group(0), d["status"]
        sig, off = d.get("signature"), m.start()
        ctxname = None
        for kind, a, b, h in per_ctx:
            if a <= off < b:
                ctxname = kind
                break
        ctx_hits = next((h for kind, a, b, h in per_ctx if a <= off < b), {})
        uses_decode = bool(ctx_hits.get("atob") or ctx_hits.get("blob_ctor") or ctx_hits.get("uint8array_new") or ctx_hits.get("uint8array_from"))
        sname = sig["name"] if sig else None
        ind = [{"label": "Base64 string of %d characters" % len(enc), "basis": "observed"}]
        sev = score = None
        why = concl = ""
        if st == "ok" and sig and (sname in _EXEC_SIGS + _ARCH_SIGS or sname in ("pdf", "java_class", "ole2")):
            ind.append({"label": "decoded bytes begin with %s signature" % sname, "basis": "derived"})
            sev = "high" if sname in _EXEC_SIGS else "medium" if sname in _ARCH_SIGS or sname == "java_class" else "low"
            score = 0.6 + (0.15 if sig.get("verified") else 0) + (0.1 if uses_decode else 0)
            why = "A %d-character Base64 string decodes strictly to bytes whose first bytes match %s." % (len(enc), sname)
            concl = "Binary content is embedded as encoded text; whether it is malicious depends on how it is used (see correlated findings)"
        elif st == "ok" and (d.get("decoded_kind") == "html" or (d.get("decoded_kind") == "script" and uses_decode)):
            ind.append({"label": "decoded content is %s" % d["decoded_kind"], "basis": "derived"})
            sev, score = "medium", 0.55
            why, concl = "A Base64 string decodes to %s content." % d["decoded_kind"], "Encoded markup/script is consistent with staged or hidden content"
        elif st == "ok" and d.get("decoded_kind") == "binary_unknown_signature" and len(enc) >= 4096 and (d.get("entropy") or 0) >= 7.0:
            ind.append({"label": "high-entropy binary (%.2f bits/byte) without a known signature" % d["entropy"], "basis": "derived"})
            sev, score = "low", 0.4
            why, concl = "Large opaque binary blob encoded as text; no known signature matched.", "Could be compressed, encrypted or ordinary media data; intent is not established"
        elif st != "ok" and (uses_decode or len(enc) >= 1024):
            ind.append({"label": "Base64 validation failed: %s" % st, "basis": "derived"})
            sev, score = "low", 0.35
            why, concl = "A long Base64-like string is not valid Base64 (%s)." % st, "Malformed or truncated encoding; the content could not be inspected"
            stats["invalid_base64"] += 1
        elif d.get("layers", 0) >= 2 and st == "ok":
            ind.append({"label": "%d nested Base64 layers" % d["layers"], "basis": "derived"})
            sev, score = "medium", 0.55
            why, concl = "The payload is Base64 inside Base64.", "Repeated encoding is not normal for page content and hides the inner content from simple scanners"
        if sev is None:
            if st == "ok":
                stats["base64_ordinary"] += 1
            continue
        if d.get("layers", 0) >= 2 and st == "ok" and sev != "medium":
            sev = _bump(sev)
            ind.append({"label": "%d nested Base64 layers" % d["layers"], "basis": "derived"})
        derived = {k: d.get(k) for k in ("decoded_length", "sha256", "signature", "layers", "entropy", "printable_ratio", "decoded_kind")}
        derived["decode_status"] = st
        elem = S.element(off)
        findings.append(_mk("base64_payload", "base64_" + (sname or d.get("decoded_kind") or st), src, {"element": elem if ctxname is None else ctxname if ctxname == "event_handler" else "script",
                            "kind": ctxname or "html_text_or_attribute", "char_start": off, "char_end": m.end(), "line": S.line(off)}, off, m.end(),
                            {"encoded_length": len(enc), "excerpt": _b64_excerpt(enc), "within_decode_construction": uses_decode}, derived, sev, score, ind, why, concl,
                            ("b64", src["id"], off, d.get("sha256")), ["Decoded bytes were hashed and matched against a signature list only; nothing was extracted or opened."]))
        if d.get("sha256"):
            payload_by_off.append((off, m.end(), d))

    # -- correlation of API constructions
    def chain(h, where_kind, a, b, same):
        have = lambda *k: any(h.get(x) for x in k)
        blob, url, dec = have("blob_ctor"), have("create_object_url"), have("atob")
        u8 = have("uint8array_new", "uint8array_from")
        conv = have("byte_conversion")
        anchor = have("create_anchor")
        dl = have("download_assign")
        click = have("programmatic_click")
        save = have("save_api")
        nav = have("location_nav")
        trigger = (anchor and (dl or click)) or save or (url and nav)
        pats = [{"pattern": k, "occurrences": len(v), "first_offset": v[0]["offset"], "line": S.line(v[0]["offset"]), "match": v[0]["match"]} for k, v in sorted(h.items(), key=lambda kv: kv[1][0]["offset"]) if v]
        types = []
        for bm in h.get("blob_ctor", [])[:3]:
            t = _BLOB_TYPE.search(text[bm["offset"]:bm["offset"] + 400])
            if t:
                types.append(_safe(t.group(1), 60))
        if not (blob or url):
            return None
        if blob and url and trigger:
            sub = "decoded_payload_blob_download" if (dec or u8) else "blob_download"
            sev = "high" if (dec or u8) else "low"
            score = 0.55 + (0.15 if dec else 0) + (0.1 if (u8 or conv) else 0) + (0.1 if same else -0.1)
            why = "A Blob is built, exposed through URL.createObjectURL and a download/navigation is triggered by script" + (" with Base64/typed-array input" if (dec or u8) else "")
            concl = ("The combination assembles and delivers a file on the client without a server download, which is the HTML smuggling technique"
                     if (dec or u8) else "Client-side file generation is also used by legitimate export features; no encoded input was observed, so intent is not established")
        elif blob and (dec or u8) and not url:
            sub, sev, score = "decoded_payload_blob", "medium", 0.5 + (0.1 if same else -0.1)
            why = "A Blob is constructed from atob()/typed-array data; no object URL or download trigger was observed in the same scope."
            concl = "Possible staging of a decoded payload; delivery was not observed"
        elif blob and url and not trigger:
            sub, sev, score = "blob_object_url", "low", 0.35
            why, concl = "A Blob object URL is created without a download or navigation trigger.", "Common for previews and media; intent is not established"
        else:
            return None
        if types and any(t.lower().startswith("application/") and not t.lower().endswith(("json", "xml")) for t in types):
            sev, score = _bump(sev) if sev in ("low", "medium") and sub != "blob_object_url" else sev, score + 0.05
        ind = [{"label": "pattern %s x%d" % (p["pattern"], p["occurrences"]), "basis": "observed"} for p in pats]
        if not same:
            ind.append({"label": "operations are spread across different scripts (document-wide correlation, lower confidence)", "basis": "inferred"})
        return sub, sev, score, why, concl, pats, ind, types

    chain_found = None
    for kind, a, b, h in per_ctx:
        r = chain(h, kind, a, b, True)
        if r and (chain_found is None or SEVERITIES.index(r[1]) > SEVERITIES.index(chain_found[0][1])):
            chain_found = (r, a, b, kind)
    if chain_found is None and all_hits:
        r = chain(all_hits, "document", 0, len(text), False)
        if r:
            chain_found = (r, min(x["offset"] for v in all_hits.values() for x in v), len(text), "document_wide")
    # standalone anchor[download] pointing at blob:/data:  and download of a payload already flagged
    if chain_found:
        (sub, sev, score, why, concl, pats, ind, types), a, b, kind = chain_found
        rel_payload = [d for (s, e, d) in payload_by_off if (a <= s < b or kind == "document_wide")]
        sig_d = next((d for d in rel_payload if d.get("signature")), None)
        derived = {}
        if sig_d:
            sn = sig_d["signature"]["name"]
            derived = {k: sig_d.get(k) for k in ("decoded_length", "sha256", "signature", "layers")}
            ind.append({"label": "an embedded payload in the same %s begins with %s signature" % ("script" if kind != "document_wide" else "source", sn), "basis": "derived"})
            if sn in _EXEC_SIGS + _ARCH_SIGS:
                sev, score = _bump(sev) if sev in ("medium", "high") else sev, score + 0.1
                if sub == "decoded_payload_blob_download" and sn in _EXEC_SIGS:
                    sev = "critical"
        off = pats[0]["first_offset"]
        findings.append(_mk("smuggling_chain", sub, src, {"element": "script" if kind != "event_handler" else "event_handler", "kind": kind, "char_start": off, "char_end": b, "line": S.line(off)},
                            off, b, {"patterns": pats[:12], "blob_mime_types": types}, derived, sev, score, ind, why, concl, ("chain", src["id"], sub, off),
                            ["Static pattern matching only: string concatenation, aliasing or dynamic code can hide APIs, and correlation within one script is stronger evidence than correlation across scripts."]))
    # anchor download -> blob:/data: href without script
    for a in anchors:
        h = a["href"].strip().lower()
        if h.startswith("blob:"):
            findings.append(_mk("download_trigger", "anchor_download_blob_href", src, {"element": "a", "kind": "html_attribute", "char_start": a["offset"], "char_end": a["offset"] + 1, "line": S.line(a["offset"])},
                                a["offset"], a["offset"] + 1, {"download_attribute": _safe(a["download"], 80) or "(present)", "href_scheme": "blob"}, {}, "low", 0.35,
                                [{"label": "anchor with download attribute and blob: href", "basis": "observed"}],
                                "A static blob: URL cannot be resolved without script that created it.", "A download attribute alone does not establish intent", ("anchor", src["id"], a["offset"])))
    stats["scripts"][src["id"]] = len(ctxs)


# ---------------------------------------------------------------- orchestration
def _empty(status="not_applicable"):
    return {"status": status, "version": ENGINE_VERSION, "analyzed_utc": _now(), "incomplete": False, "limits_hit": [], "sources_examined": 0, "sources": [],
            "findings": [], "finding_count": 0, "max_severity": None, "limitations": [], "limits": {k: v["effective"] for k, v in _LIMITS.items()},
            "limit_adjustments": list(LIMIT_ADJUSTMENTS), "error": None}


def failure_result(reason):
    r = _empty("failed")
    r.update(incomplete=True, error=_safe(reason, 60), limitations=["HTML smuggling analysis failed (%s); this is a gap, not a clean result." % _safe(reason, 60)])
    return r


_LIMITATIONS = [
    "Static analysis only: JavaScript is never executed, so dynamically built strings, aliased APIs or code assembled at run time can hide a construction.",
    "A byte signature is an observation about the first decoded bytes, not proof of file type; payloads were never extracted, rendered or opened.",
    "Only HTML sources inside the message (bodies, .html/.htm/.xhtml/.svg/.hta attachments) were inspected; HTML inside archives was not opened.",
    "No findings means no indicator was found in the content that was inspected; it is not a safety verdict.",
]


def analyze(raw=None, parsed=None):
    """Never raises. Returns the result dict stored at result["html_smuggling"] (see module docstring)."""
    try:
        return _analyze(raw, parsed)
    except Exception as exc:                      # a detector fault is an explicit failed result, never a clean one
        return failure_result(type(exc).__name__)


def _analyze(raw, parsed):
    res = _empty()
    sources, limits, notes = collect_sources(raw, parsed)
    budget, findings = _Budget(), []
    stats = {"api_counts": {}, "scripts": {}, "data_uri_spans": {}, "data_uris": 0, "base64_candidates": 0, "base64_ordinary": 0, "invalid_base64": 0,
             "oversized_payloads": 0, "dynamic_code_sources": []}
    summaries = []
    for src in sources:
        before = len(findings)
        failed = None
        try:
            _inspect_source(src, budget, findings, stats)
        except Exception as exc:
            failed = type(exc).__name__
            limits.append("source_inspection_failed:%s:%s" % (src["id"], failed))
        if len(findings) > MAX_FINDINGS * 4:
            del findings[MAX_FINDINGS * 4:]
            budget.note("findings_limit")
        summaries.append({"source_id": src["id"], "filename": src["filename"], "source_type": src["source_type"], "mime_part": src["mime_part"], "content_type": src["content_type"],
                          "characters_inspected": len(src["text"]), "truncated": src["truncated"], "script_contexts": stats["scripts"].get(src["id"], 0),
                          "api_observations": stats["api_counts"].get(src["id"], {}), "dynamic_code_present": src["id"] in stats["dynamic_code_sources"],
                          "findings": len(findings) - before, "inspection_failed": failed})
    # dedupe on key, rank, cap, then assign evidence ids in document order
    uniq = {}
    for f in findings:
        uniq.setdefault(f["_key"], f)
    ranked = sorted(uniq.values(), key=lambda f: (-SEVERITIES.index(f["severity"]), int(f["source"]["source_id"][3:]), f["_start"]))
    if len(ranked) > MAX_FINDINGS:
        ranked = ranked[:MAX_FINDINGS]
        budget.note("findings_limit")
    ordered = sorted(ranked, key=lambda f: (int(f["source"]["source_id"][3:]), f["_start"], f["category"]))
    ts = _now()
    ids = {}
    for n, f in enumerate(ordered, 1):
        ids[f["_key"]] = f["evidence_id"] = "HS%d" % n
    for f in ordered:
        # link a construction to payload findings inside its span (same source) -- ids are real, never invented
        if f["category"] in ("smuggling_chain", "download_trigger"):
            f["related"] = [g["evidence_id"] for g in ordered if g is not f and g["source"]["source_id"] == f["source"]["source_id"] and g["category"] in ("base64_payload", "data_uri")
                            and (f["context"].get("kind") == "document_wide" or f["_start"] <= g["_start"] < f["_end"])][:10]
        f["finding_id"] = f["evidence_id"]
        f["observed_utc"] = ts
        f["provenance"] = {"module": SOURCE_MODULE, "version": ENGINE_VERSION, "method": "static_pattern_and_bounded_base64_inspection", "executed_content": False,
                           "rendered_content": False, "network_used": False, "evidence_basis": "html_source_text"}
        f["location"] = {k: f["context"].get(k) for k in ("element", "kind", "char_start", "char_end", "line")}
        f["inferred"].update(assessment=f["subtype"], severity=f["severity"], confidence=f["confidence"], confidence_score=f["confidence_score"],
                             basis="rule-based heuristic over observed and derived evidence; not a verdict")
        f.pop("_key"), f.pop("_start"), f.pop("_end"), f.pop("context", None)
    res["findings"] = ordered
    res["finding_count"] = len(ordered)
    res["max_severity"] = max((f["severity"] for f in ordered), key=SEVERITIES.index) if ordered else None
    res["sources"] = summaries
    res["sources_examined"] = len(sources)
    res["limits_hit"] = list(dict.fromkeys(limits + budget.limits))
    res["stats"] = {k: v for k, v in stats.items() if not isinstance(v, dict)}
    res["limitations"] = list(_LIMITATIONS) + notes
    if stats["dynamic_code_sources"]:
        res["limitations"].append("Dynamic code construction (eval, Function, fromCharCode, unescape, document.write) appears in %d source(s); static inspection may miss logic built at run time." % len(set(stats["dynamic_code_sources"])))
    res["incomplete"] = bool(res["limits_hit"])
    if not sources:
        res["status"] = "partial" if res["limits_hit"] else "not_applicable"
    else:
        res["status"] = "partial" if res["incomplete"] else "ok"
    return res


def for_evidence(result):
    """Normalised view for evidence builders: always a dict with status, findings list and limits list (never raises)."""
    r = result if isinstance(result, dict) else {}
    return {"status": r.get("status"), "findings": [f for f in (r.get("findings") or []) if isinstance(f, dict)], "limits_hit": r.get("limits_hit") or [],
            "sources_examined": r.get("sources_examined") if isinstance(r.get("sources_examined"), int) else 0}
