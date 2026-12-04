"""Phase 8.2: QR phishing detection ("quishing").

Finds QR codes in the images of ONE email, decodes them locally, and judges any decoded URL with the EXISTING URL
engine (ioc_extract._judge_url), adding only the QR-specific checks that engine does not have.

    raw .eml bytes (or parsed attachments)
        -> collect_images()   image sources: attachments, inline MIME images, HTML data: URIs, images in zip/Office files
        -> _open_image()      format allow-list, size/dimension limits BEFORE any pixel decoding
        -> _decode_image()    local QR decoding with bounded pre-processing variants (optional backends)
        -> classify_payload() / normalize_url()   what the code contains (treated as untrusted text, never opened)
        -> analyze_url()      ioc_extract._judge_url + QR-specific indicators + threat-memory (IOC) correlation
        -> email_context()    cross-QR / message-context indicators, only where the evidence supports them
        -> evidence records   observed vs derived vs inferred, one per decoded code
        -> merge_into_iocs()  decoded URLs join result["iocs"] so threat memory, Attack DNA, Entity Graph, Retro-Hunt and
                              the Investigation Agent see them through the interfaces they already use

Safety: nothing decoded is ever opened, fetched, executed or rendered. Redirect inspection (qr_redirect.py) is OFF unless
explicitly enabled, is skipped in offline mode, and is bounded and SSRF-protected. Decoding works fully offline.

Optional dependencies (nothing else is required): Pillow (image loading) plus at least one decoder: opencv-python-headless
(cv2.QRCodeDetector) or pyzbar (needs the zbar system library). Without them the result says "unavailable" -- never "clean".
"""
import hashlib
import io
import ipaddress
import os
import re
import socket
import time
import unicodedata
import zipfile
from datetime import datetime, timezone
from email import message_from_bytes, policy
from urllib.parse import parse_qsl, unquote, urlsplit

import config as C
import ioc_extract

ENGINE_VERSION = "8.2.0"
SOURCE_MODULE = "qr_phishing"


_LIMITS = {}              # name -> {default, ceiling, effective}; documents what is really in force
LIMIT_ADJUSTMENTS = []    # environment values that were rejected or clamped


def _limit(name, default, ceiling):
    """Resource limit from the environment, ALWAYS within [1, ceiling]. A missing value gives the default; a non-integer or a value
    below 1 is rejected (default used); a value above the absolute ceiling is clamped to it. Rejections are recorded and reported."""
    effective = default
    raw = os.environ.get(name)
    if raw is not None and str(raw).strip() != "":
        txt = str(raw).strip()[:40]
        try:
            v = int(txt)
        except ValueError:
            LIMIT_ADJUSTMENTS.append({"variable": name, "requested": txt, "effective": default, "reason": "not an integer; default used"})
        else:
            if v < 1:
                LIMIT_ADJUSTMENTS.append({"variable": name, "requested": txt, "effective": default, "reason": "must be at least 1; default used"})
            elif v > ceiling:
                effective = ceiling
                LIMIT_ADJUSTMENTS.append({"variable": name, "requested": txt, "effective": ceiling, "reason": "above the absolute ceiling; clamped"})
            else:
                effective = v
    _LIMITS[name] = {"default": default, "ceiling": ceiling, "effective": effective}
    return effective


def effective_limits():
    """The limits actually in force (after ceilings), their defaults/ceilings, and any rejected or clamped overrides."""
    return {"limits": {k: dict(v) for k, v in _LIMITS.items()}, "adjustments": list(LIMIT_ADJUSTMENTS)}


# ---------------------------------------------------------------- limits (override via env; all are hard ceilings)
MAX_IMAGES = _limit("SIH26106_QR_MAX_IMAGES", 20, 50)                    # distinct images examined per email
MAX_IMAGE_BYTES = _limit("SIH26106_QR_MAX_IMAGE_BYTES", 5 * 1024 * 1024, 10 * 1024 * 1024)
MAX_IMAGE_PIXELS = _limit("SIH26106_QR_MAX_IMAGE_PIXELS", 12_000_000, 25_000_000)
MAX_IMAGE_SIDE = _limit("SIH26106_QR_MAX_IMAGE_SIDE", 8000, 12000)
MAX_QR_PER_IMAGE = _limit("SIH26106_QR_MAX_PER_IMAGE", 8, 16)
MAX_QR_TOTAL = _limit("SIH26106_QR_MAX_TOTAL", 30, 100)
MAX_ARCHIVES = _limit("SIH26106_QR_MAX_ARCHIVES", 5, 10)
MAX_ARCHIVE_ENTRIES = _limit("SIH26106_QR_MAX_ARCHIVE_ENTRIES", 200, 1000)  # directory entries inspected per archive
MAX_ARCHIVE_MEMBER_BYTES = _limit("SIH26106_QR_MAX_ARCHIVE_MEMBER_BYTES", 5 * 1024 * 1024, 10 * 1024 * 1024)
MAX_ARCHIVE_TOTAL_BYTES = _limit("SIH26106_QR_MAX_ARCHIVE_TOTAL_BYTES", 20 * 1024 * 1024, 50 * 1024 * 1024)
MAX_ARCHIVE_RATIO = _limit("SIH26106_QR_MAX_ARCHIVE_RATIO", 100, 200)      # uncompressed/compressed, per member
MAX_ARCHIVE_BYTES = _limit("SIH26106_QR_MAX_ARCHIVE_BYTES", 15 * 1024 * 1024, 25 * 1024 * 1024)
MAX_SECONDS = _limit("SIH26106_QR_MAX_SECONDS", 20, 60)                   # wall-clock budget for all decoding of one email
MAX_PAYLOAD_CHARS = 2048
MAX_URL_CHARS = 2048
MAX_HTML_DATA_URIS = 20
MAX_MIME_PARTS = _limit("SIH26106_MAX_MIME_PARTS", 200, 500)
MAX_HTML_CHARS = _limit("SIH26106_QR_MAX_HTML_CHARS", 2_000_000, 8_000_000)
MAX_REDIRECT_URLS = 3
MAX_FINDINGS_IN_REPORT = 25

IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")
OFFICE_EXTS = (".docx", ".xlsx", ".pptx")                               # zip containers whose pictures live in */media/
ARCHIVE_EXTS = (".zip",) + OFFICE_EXTS
_MAGIC = ((b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF87a", "GIF"), (b"GIF89a", "GIF"), (b"BM", "BMP"))

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]{1,15}):")
_SCHEMELESS = re.compile(r"^(?:www\.|(?:[\w\-]+\.)+[A-Za-z]{2,24}(?:[:/?#]|$))", re.I)
_DANGEROUS_SCHEMES = {"javascript", "vbscript", "data", "file", "blob", "intent", "ms-msdt", "search-ms"}
_WEB = {"http", "https"}
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)
_LURE_RE = re.compile(
    r"\b(?:scan (?:the|this|your|with)?\s*(?:qr|code|barcode)|qr[- ]?code|scan (?:it |this )?with (?:your )?(?:phone|camera|mobile)|"
    r"authenticator|multi[- ]?factor|mfa|two[- ]?factor|2fa|re-?authenticat|verify (?:your )?(?:identity|account))\b", re.I)

# Visually confusable non-ASCII letters (Cyrillic/Greek/etc.) -> the ASCII letter they imitate. Deliberately small.
_CONFUSABLE = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "ɡ": "g",
    "һ": "h", "ԛ": "q", "ԝ": "w", "ӏ": "l", "ο": "o", "ν": "v", "ι": "i", "ρ": "p", "α": "a", "ε": "e", "κ": "k", "τ": "t",
    "ı": "i", "ⅼ": "l",
}

SEVERITIES = ("info", "low", "medium", "high")
EXTRACTION_SOURCES = ("attachment", "inline_image", "html_data_uri", "archive_member", "parsed_attachment")


def _utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_text(value, n=500):
    """Display-safe copy of untrusted text: control and bidirectional-override characters are made visible, length is capped."""
    s = str(value if value is not None else "")
    s = _BIDI.sub(lambda m: "<U+%04X>" % ord(m.group(0)), s)
    s = _CTRL.sub(lambda m: "<0x%02X>" % ord(m.group(0)), s)
    return s if len(s) <= n else s[: n - 1] + "…"


# ====================================================================== optional dependencies
_CACHE = {}


def pyzbar_allowed():
    """The pyzbar fallback is OFF unless SIH26106_QR_ALLOW_PYZBAR is set to 1/true/yes/on."""
    return os.environ.get("SIH26106_QR_ALLOW_PYZBAR", "").strip().lower() in ("1", "true", "yes", "on")


def _import(name):
    """Import ONE optional package on first use and cache the outcome (including 'not available'). Any import problem -- including a
    missing system library -- just means 'not available'. Nothing is imported at module load or for an email without images."""
    if name == "pyzbar" and not pyzbar_allowed():
        return None                              # not opted in: never imported, and nothing cached so a later opt-in still works
    if name in _CACHE:
        return _CACHE[name]
    mod = None
    try:
        if name == "PIL":
            from PIL import Image as mod
        elif name == "ImageOps":
            from PIL import ImageOps as mod
        elif name == "np":
            import numpy as mod
        elif name == "cv2":
            import cv2 as mod
        elif name == "pyzbar":
            # Importing pyzbar looks for the native zbar library; Python's library discovery can then start system utilities
            # (e.g. "ldconfig -p", gcc, ld). So this import is OPT-IN (SIH26106_QR_ALLOW_PYZBAR) and only a fallback when OpenCV
            # cannot be used; without the opt-in it is never imported.
            if pyzbar_allowed():
                from pyzbar import pyzbar as mod
    except Exception:
        mod = None
    _CACHE[name] = mod
    return mod


class _LazyDeps:
    """Mapping-style access that imports on first use: d["cv2"] imports OpenCV only when something asks for it."""

    def __getitem__(self, name):
        return _import(name)


_LAZY = _LazyDeps()


def _deps():
    return _LAZY


def decoder_status():
    """What this installation can do. 'available' needs Pillow AND one decoder. OpenCV (+NumPy) is preferred; pyzbar is imported and
    listed ONLY when OpenCV cannot be used AND SIH26106_QR_ALLOW_PYZBAR is enabled (see _import). Called only when an email actually contains an image to examine."""
    d = _deps()
    backends = []
    if d["cv2"] is not None and d["np"] is not None:
        backends.append("opencv")
    elif pyzbar_allowed() and d["pyzbar"] is not None:       # opt-in fallback only; never imported otherwise
        backends.append("pyzbar")
    return {"available": bool(d["PIL"] is not None and backends), "pillow": d["PIL"] is not None,
            "backends": backends, "numpy": d["np"] is not None}


# ====================================================================== image sources
def _mk_source(name, data, via, parent="", content_id="", referenced=False):
    return {"name": _safe_text(name, 255) or "(unnamed image)", "data": data, "via": via, "parent": _safe_text(parent, 255),
            "content_id": _safe_text(content_id, 120), "referenced_in_html": bool(referenced)}


def _is_image_name(name):
    return str(name or "").lower().endswith(IMAGE_EXTS)


def _sniff_format(data):
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        return None
    head = bytes(data[:12])
    for magic, fmt in _MAGIC:
        if head.startswith(magic):
            return fmt
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP"
    return None


def _hit(state, code, detail):
    """Record a structured 'this examination was incomplete' limitation (de-duplicated). Any entry makes the result 'partial'."""
    entry = {"code": code, "detail": detail}
    if entry not in state["limits_hit"]:
        state["limits_hit"].append(entry)


def _walk(msg, state):
    """MIME parts, capped at MAX_MIME_PARTS. Reaching the cap WITH more parts remaining is recorded, never silent."""
    try:
        for n, part in enumerate(msg.walk()):
            if n >= MAX_MIME_PARTS:
                _hit(state, "mime_parts_limit", "The MIME part limit (%d) was reached; the remaining parts were not examined and may contain images." % MAX_MIME_PARTS)
                return
            yield part
    except Exception as exc:
        _hit(state, "mime_walk_failed", "Walking the MIME structure stopped early (%s); later parts were not examined." % type(exc).__name__)


_IMG_DATA_URI = re.compile(r"""<img\b[^>]*?\bsrc\s*=\s*["']data:image/(?:png|jpe?g|gif|bmp|webp);base64,([A-Za-z0-9+/=\s]{16,})["']""", re.I)
_IMG_SRC = re.compile(r"""<img\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)""", re.I)


def _html_images(content, notes, state):
    """Images embedded in an HTML part as data: URIs (bounded). cid: references are resolved through the MIME image part itself;
    remote http(s) images are NEVER fetched -- they are counted and disclosed."""
    import base64
    out, cids = [], set()
    if len(content) > MAX_HTML_CHARS:
        _hit(state, "html_truncated", "An HTML part has %d characters; only the first %d were scanned, so inline data: images after that point were NOT examined." % (len(content), MAX_HTML_CHARS))
    text = content[:MAX_HTML_CHARS]
    for m in _IMG_SRC.finditer(text):
        src = m.group(1)
        low = src.lower()
        if low.startswith("cid:"):
            cids.add(low[4:].strip("<>"))
        elif low.startswith(("http://", "https://", "//")):
            state["remote_images"] += 1
    for n, m in enumerate(_IMG_DATA_URI.finditer(text)):
        if n >= MAX_HTML_DATA_URIS:
            _hit(state, "html_data_uri_limit", "More than %d inline data: images in the HTML; the rest were not examined." % MAX_HTML_DATA_URIS)
            break
        b64 = re.sub(r"\s+", "", m.group(1))
        if len(b64) * 3 // 4 > MAX_IMAGE_BYTES:
            state["skipped"].append({"name": "(html data: image %d)" % (n + 1), "reason": "image_too_large"})
            continue
        try:
            data = base64.b64decode(b64, validate=False)
        except Exception:
            state["skipped"].append({"name": "(html data: image %d)" % (n + 1), "reason": "invalid_base64"})
            continue
        out.append(_mk_source("html-data-image-%d" % (n + 1), data, "html_data_uri", referenced=True))
    return out, cids


def _archive_images(data, name, notes, state):
    """Images inside ONE zip / Office file. Never extracts to disk, never recurses into nested archives, rejects zip bombs by
    declared size AND by a hard read limit, and ignores member names (no path is ever used)."""
    out = []
    if len(data) > MAX_ARCHIVE_BYTES:
        state["skipped"].append({"name": _safe_text(name, 120), "reason": "archive_too_large"})
        _hit(state, "archive_too_large", "Archive '%s' exceeds the size limit and was not opened." % _safe_text(name, 80))
        return out
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        state["skipped"].append({"name": _safe_text(name, 120), "reason": "not_a_readable_archive"})
        return out
    total = 0
    try:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            _hit(state, "archive_entry_limit", "Archive '%s' has %d entries; only the first %d were inspected." % (_safe_text(name, 80), len(infos), MAX_ARCHIVE_ENTRIES))
        for info in infos[:MAX_ARCHIVE_ENTRIES]:
            member = info.filename
            if info.is_dir() or not _is_image_name(member):
                if member.lower().endswith(ARCHIVE_EXTS + (".rar", ".7z", ".gz", ".tar")):
                    state["nested_archives"] += 1
                continue
            if info.flag_bits & 0x1:
                state["skipped"].append({"name": _safe_text(member, 120), "reason": "encrypted_member"})
                continue
            if info.file_size > MAX_ARCHIVE_MEMBER_BYTES or info.file_size > MAX_IMAGE_BYTES:
                state["skipped"].append({"name": _safe_text(member, 120), "reason": "member_too_large"})
                continue
            if info.compress_size and info.file_size / max(1, info.compress_size) > MAX_ARCHIVE_RATIO:
                state["skipped"].append({"name": _safe_text(member, 120), "reason": "suspicious_compression_ratio"})
                continue
            if total + info.file_size > MAX_ARCHIVE_TOTAL_BYTES:
                _hit(state, "archive_size_limit", "Archive '%s': total extracted-size limit reached; remaining images were not examined." % _safe_text(name, 80))
                break
            try:
                with zf.open(info) as fh:
                    blob = fh.read(MAX_ARCHIVE_MEMBER_BYTES + 1)         # hard stop even if the header lied about the size
            except Exception:
                state["skipped"].append({"name": _safe_text(member, 120), "reason": "member_unreadable"})
                continue
            if len(blob) > MAX_ARCHIVE_MEMBER_BYTES:
                state["skipped"].append({"name": _safe_text(member, 120), "reason": "member_too_large"})
                continue
            total += len(blob)
            out.append(_mk_source(member.rsplit("/", 1)[-1] or member, blob, "archive_member", parent=name))
    finally:
        try:
            zf.close()
        except Exception:
            pass
    return out


def collect_images(raw=None, parsed=None):
    """Candidate image sources from one email -> (sources, notes, state). NEVER raises. `raw` (the original bytes) is preferred
    because it also holds inline images without a filename; without it, the attachments already parsed are used."""
    notes = []
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    state = {"remote_images": 0, "skipped": [], "nested_archives": 0, "archives_seen": 0, "limits_hit": []}
    sources, html_cids = [], set()
    try:
        if isinstance(raw, (bytes, bytearray, memoryview)) and raw:
            msg = message_from_bytes(bytes(raw), policy=policy.default)
            for part in _walk(msg, state):
                try:
                    if part.is_multipart():
                        continue
                    ctype = part.get_content_type()
                    fname = part.get_filename() or ""
                    if ctype == "text/html":
                        try:
                            content = part.get_content()
                        except Exception:
                            payload = part.get_payload(decode=True) or b""
                            content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                        found, cids = _html_images(content, notes, state)
                        sources.extend(found)
                        html_cids |= cids
                        continue
                    is_archive = fname.lower().endswith(ARCHIVE_EXTS) or ctype in ("application/zip", "application/x-zip-compressed")
                    is_image = ctype.startswith("image/") or _is_image_name(fname)
                    if not (is_image or is_archive):
                        continue
                    payload = part.get_payload(decode=True) or b""
                    cid = str(part.get("Content-ID") or "").strip("<> ")
                    if is_archive and not is_image:
                        state["archives_seen"] += 1
                        if state["archives_seen"] > MAX_ARCHIVES:
                            _hit(state, "archive_count_limit", "More than %d archives; the rest were not examined." % MAX_ARCHIVES)
                            continue
                        sources.extend(_archive_images(payload, fname or "(unnamed archive)", notes, state))
                    else:
                        if len(payload) > MAX_IMAGE_BYTES:
                            state["skipped"].append({"name": _safe_text(fname or cid or "(unnamed image)", 120), "reason": "image_too_large"})
                            continue
                        via = "attachment" if (fname and "attachment" in str(part.get("Content-Disposition") or "").lower()) else "inline_image"
                        sources.append(_mk_source(fname or cid or "(unnamed image)", payload, via, content_id=cid))
                except Exception:
                    _hit(state, "mime_part_unreadable", "At least one MIME part could not be processed and was skipped.")
                    continue
        elif isinstance(parsed, dict):
            for att in parsed.get("attachments") or []:
                if not isinstance(att, dict):
                    continue
                name, data = str(att.get("filename") or ""), att.get("data") or b""
                if att.get("skipped"):
                    if _is_image_name(name) or name.lower().endswith(ARCHIVE_EXTS):
                        state["skipped"].append({"name": _safe_text(name, 120), "reason": str(att.get("skipped"))})
                    continue
                if _is_image_name(name) and isinstance(data, (bytes, bytearray)):
                    if len(data) > MAX_IMAGE_BYTES:
                        state["skipped"].append({"name": _safe_text(name, 120), "reason": "image_too_large"})
                    else:
                        sources.append(_mk_source(name, bytes(data), "parsed_attachment"))
                elif name.lower().endswith(ARCHIVE_EXTS) and isinstance(data, (bytes, bytearray)):
                    state["archives_seen"] += 1
                    if state["archives_seen"] <= MAX_ARCHIVES:
                        sources.extend(_archive_images(bytes(data), name, notes, state))
                    else:
                        _hit(state, "archive_count_limit", "More than %d archives; the rest were not examined." % MAX_ARCHIVES)
            _hit(state, "raw_message_unavailable", "Original message bytes were not available: inline images without a filename and HTML data: images could not be examined.")
    except Exception as exc:
        _hit(state, "collection_failed", "Image collection stopped early (%s)." % type(exc).__name__)
    for s in sources:
        if s["content_id"] and s["content_id"].lower() in html_cids:
            s["referenced_in_html"] = True
    if state["remote_images"]:
        notes.append("%d remote (http/https) image reference(s) in the HTML were NOT fetched; a QR code served from a remote image cannot be seen offline."
                     % state["remote_images"])
    if state["nested_archives"]:
        notes.append("%d nested archive(s) were not opened." % state["nested_archives"])
    return sources, notes, state


# ====================================================================== image decoding
def _open_image(data):
    """-> (PIL image | None, info dict, reason). Validates format, byte size and dimensions BEFORE decoding any pixels."""
    d = _deps()
    fmt = _sniff_format(data)
    if fmt is None:
        return None, {}, "unsupported_format"
    if len(data) > MAX_IMAGE_BYTES:
        return None, {"format": fmt}, "image_too_large"
    try:
        img = d["PIL"].open(io.BytesIO(data))             # d["PIL"] is the PIL.Image module
    except Exception:
        return None, {"format": fmt}, "invalid_image_data"
    try:
        w, h = img.size
        info = {"format": fmt, "width": int(w), "height": int(h), "frames": int(getattr(img, "n_frames", 1) or 1)}
        if w < 21 or h < 21:
            return None, info, "image_too_small"
        if w > MAX_IMAGE_SIDE or h > MAX_IMAGE_SIDE or w * h > MAX_IMAGE_PIXELS:
            return None, info, "image_dimensions_exceed_limit"
        img.load()                      # first frame only; bounded by the checks above
        return img, info, ""
    except Exception:
        return None, {"format": fmt}, "invalid_image_data"


def _variants(img, deadline):
    """Bounded pre-processing variants of ONE image (grayscale). Each is produced lazily so the first success stops the work."""
    d = _deps()
    PIL_Image, ImageOps = d["PIL"], d["ImageOps"]
    try:
        if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
            rgba = img.convert("RGBA")                  # transparent pixels are often black: flatten onto white first
            bg = PIL_Image.new("RGBA", rgba.size, (255, 255, 255, 255))
            bg.alpha_composite(rgba)
            img = bg
        gray = img.convert("L")
    except Exception:
        return
    w, h = gray.size
    longest = max(w, h)
    if longest > 2000:
        scale = 2000.0 / longest
        gray = gray.resize((max(21, int(w * scale)), max(21, int(h * scale))))
    yield "original", gray
    if time.monotonic() > deadline:
        return
    if min(gray.size) < 400:
        yield "upscaled", gray.resize((gray.size[0] * 2, gray.size[1] * 2))
    if time.monotonic() > deadline:
        return
    try:
        yield "inverted", ImageOps.invert(gray)
        yield "contrast", ImageOps.autocontrast(gray, cutoff=2)
        yield "thresholded", gray.point(lambda p: 255 if p > 128 else 0)
        pad = max(10, min(gray.size) // 10)
        yield "quiet_zone_added", ImageOps.expand(gray, border=pad, fill=255)
    except Exception:
        return


def _decode_with_pyzbar(gray):
    d = _deps()
    out = []
    for sym in d["pyzbar"].decode(gray):
        if str(getattr(sym, "type", "")) == "QRCODE":
            out.append(bytes(sym.data))
    return out, 0


def _decode_with_opencv(gray):
    d = _deps()
    np, cv2 = d["np"], d["cv2"]
    arr = np.array(gray, dtype=np.uint8)
    det = cv2.QRCodeDetector()
    payloads, regions = [], 0
    try:
        ok, infos, points, _ = det.detectAndDecodeMulti(arr)
        if points is not None:
            regions = len(points)
        if ok:
            payloads = [i.encode("utf-8", errors="replace") for i in infos if i]
    except Exception:
        pass
    if not payloads:
        try:
            text, points, _ = det.detectAndDecode(arr)
            if points is not None:
                regions = max(regions, 1)
            if text:
                payloads = [text.encode("utf-8", errors="replace")]
        except Exception:
            pass
    return payloads, regions


def _decode_image(img, deadline):
    """-> {codes: [{payload: bytes, decoder, variant}], undecoded_regions: int, timed_out: bool}. Never raises."""
    st = decoder_status()
    codes, seen, max_regions, timed_out = [], set(), 0, False
    funcs = []
    if "pyzbar" in st["backends"]:
        funcs.append(("pyzbar", _decode_with_pyzbar))
    if "opencv" in st["backends"]:
        funcs.append(("opencv", _decode_with_opencv))
    try:
        for vname, gray in _variants(img, deadline):
            if time.monotonic() > deadline:
                timed_out = True
                break
            for dname, fn in funcs:
                try:
                    payloads, regions = fn(gray)
                except Exception:
                    continue
                max_regions = max(max_regions, regions)
                for p in payloads:
                    key = bytes(p)
                    if key and key not in seen and len(codes) < MAX_QR_PER_IMAGE:
                        seen.add(key)
                        codes.append({"payload": key, "decoder": dname, "variant": vname})
            if codes:
                break                      # something decoded: further variants only add cost
    except Exception:
        pass
    undecoded = max(0, max_regions - len(codes)) if max_regions else 0
    return {"codes": codes, "undecoded_regions": undecoded, "timed_out": timed_out}


# ====================================================================== payload classification
def _decode_text(payload):
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        text = payload.decode("latin-1", errors="replace")
    text = text.replace("\x00", "")
    truncated = len(text) > MAX_PAYLOAD_CHARS
    return text[:MAX_PAYLOAD_CHARS], truncated


def _redact_payload(kind, text):
    """Display copy: Wi-Fi passwords and one-time-password secrets are never kept in evidence."""
    t = text
    if kind == "wifi":
        t = re.sub(r"(?i)(P:)[^;]*", r"\1[redacted]", t)
    if kind == "otpauth":
        t = re.sub(r"(?i)(secret=)[^&\s]*", r"\1[redacted]", t)
    return _safe_text(t, 500)


def classify_payload(text):
    """What a decoded value is. Returns {kind, scheme, candidate_url, notes}. Pure; nothing is opened or fetched.
    kinds: url | url_no_scheme | embedded_url | dangerous_scheme | wifi | otpauth | mailto | tel | sms | geo | vcard | payment | text"""
    t = text.strip()
    m = _SCHEME.match(t)
    scheme = m.group(1).lower() if m else ""
    if scheme in _WEB:
        return {"kind": "url", "scheme": scheme, "candidate_url": t}
    if scheme in _DANGEROUS_SCHEMES:
        return {"kind": "dangerous_scheme", "scheme": scheme, "candidate_url": ""}
    simple = {"wifi": "wifi", "otpauth": "otpauth", "mailto": "mailto", "matmsg": "mailto", "tel": "tel", "sms": "sms", "smsto": "sms",
              "mms": "sms", "geo": "geo", "begin": "vcard", "bitcoin": "payment", "upi": "payment", "ethereum": "payment"}
    if scheme in simple:
        return {"kind": simple[scheme], "scheme": scheme, "candidate_url": ""}
    if t.upper().startswith("BEGIN:VCARD") or t.upper().startswith("BEGIN:VEVENT"):
        return {"kind": "vcard", "scheme": "begin", "candidate_url": ""}
    if scheme and len(t) > len(scheme) + 1 and t[len(scheme) + 1:len(scheme) + 3] == "//":
        return {"kind": "other_scheme_url", "scheme": scheme, "candidate_url": ""}
    if _SCHEMELESS.match(t) and not re.search(r"\s", t):
        return {"kind": "url_no_scheme", "scheme": "", "candidate_url": "http://" + t}
    um = ioc_extract.URL_RE.search(t)
    if um:
        return {"kind": "embedded_url", "scheme": "", "candidate_url": um.group(0).rstrip(".,);:!?'\"")}
    return {"kind": "text", "scheme": scheme, "candidate_url": ""}


def _script_of(ch):
    try:
        return unicodedata.name(ch).split(" ")[0]
    except ValueError:
        return "UNKNOWN"


def _skeleton(host):
    return "".join(_CONFUSABLE.get(c, c) for c in unicodedata.normalize("NFKC", host).lower())


def _numeric_ip(host):
    """IPv4 hidden as decimal / hex / octal / short form (http://3232235777/, http://0xC0.0xA8.1.1/) -> dotted quad, else ''."""
    if not _NUMERIC_HOST.match(host or ""):
        return ""
    try:
        dotted = socket.inet_ntoa(socket.inet_aton(host))
    except (OSError, ValueError):
        return ""
    return dotted if dotted != host else ""


def normalize_url(candidate):
    """Safe, non-fetching URL normalisation + structural facts. Never raises.
    -> {ok, url, scheme, host, ascii_host, port, facts{...}, reason}"""
    c = _BIDI.sub("", str(candidate or ""))
    facts = {}
    if _CTRL.search(c) or re.search(r"\s", c.strip()):
        facts["whitespace_or_control"] = True
    if _BIDI.search(str(candidate or "")):
        facts["bidi_or_zero_width"] = True
    c = re.sub(r"[\s\x00-\x1f\x7f-\x9f]+", "", c)
    if not c:
        return {"ok": False, "reason": "empty", "facts": facts}
    if len(c) > MAX_URL_CHARS:
        return {"ok": False, "reason": "url_too_long", "facts": facts}
    if "://" not in c:
        c = "http://" + c
    try:
        sp = urlsplit(c)
        host = (sp.hostname or "")
        port = sp.port
    except Exception:
        return {"ok": False, "reason": "unparseable_url", "facts": facts}
    if sp.scheme.lower() not in _WEB or not host:
        return {"ok": False, "reason": "not_a_web_url", "facts": facts}
    authority = c.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        facts["userinfo"] = True
        facts["userinfo_text"] = _safe_text(authority.rsplit("@", 1)[0].split(":", 1)[0], 60)
    if "%" in authority:
        facts["percent_encoded_authority"] = True
        host = unquote(host)
    if port and port not in (80, 443):
        facts["port"] = port
    ascii_host = host
    if any(ord(ch) > 127 for ch in host):
        facts["non_ascii_host"] = True
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except Exception:
            ascii_host = host
        for label in host.split("."):
            scripts = {_script_of(ch).split(" ")[0] for ch in label if ch.isalpha()}
            if len(scripts) > 1:
                facts["mixed_script_label"] = _safe_text(label, 60)
                break
        sk = _skeleton(host)
        if sk != host.lower():
            facts["skeleton_host"] = sk
    elif "xn--" in host:
        facts["punycode_host"] = True
        try:
            decoded = host.encode("ascii").decode("idna")
            if any(ord(ch) > 127 for ch in decoded):
                sk = _skeleton(decoded)
                if sk != decoded.lower():
                    facts["skeleton_host"] = sk
                for label in decoded.split("."):
                    scripts = {_script_of(ch).split(" ")[0] for ch in label if ch.isalpha()}
                    if len(scripts) > 1:
                        facts["mixed_script_label"] = _safe_text(label, 60)
                        break
        except Exception:
            pass
    ip = _numeric_ip(host)
    if ip:
        facts["obfuscated_ip"] = ip
    # An open-redirect style parameter: another full URL carried inside the query string.
    try:
        for _k, v in parse_qsl(sp.query, keep_blank_values=True)[:40]:
            vv = unquote(v)
            if re.match(r"(?i)^https?://", vv.strip()):
                inner = urlsplit(vv.strip())
                facts["embedded_url_host"] = (inner.hostname or "")[:120]
                break
    except Exception:
        pass
    if re.search(r"%25[0-9a-fA-F]{2}", c):
        facts["double_encoding"] = True
    return {"ok": True, "url": c, "scheme": sp.scheme.lower(), "host": host.lower(), "ascii_host": ascii_host.lower(),
            "port": port, "facts": facts, "reason": ""}


# ====================================================================== URL analysis (reuses ioc_extract)
def _ioc_matches(url, host, registrable):
    """Correlate with the visitor's own threat memory through the SAME interfaces analyzer.py uses. Merely having seen a value
    before is recorded as context, not as a threat match."""
    out = []
    try:
        import tracker
    except Exception:
        return out
    probes = [("url", url)]
    if host:
        probes.append(("ip" if _is_ip(host) else "domain", host))
    if registrable and registrable != host:
        probes.append(("domain", registrable))
    seen = set()
    for kind, value in probes:
        key = (kind, str(value).lower())
        if key in seen:
            continue
        seen.add(key)
        try:
            row = tracker.lookup_indicator(value, kind)
            rep = tracker.stored_reputation(row, ioc_extract.URL_SCORE_VERSION if kind == "url" else None) if row else None
        except Exception:
            continue
        if row is None or rep is None:
            continue
        category = str(row[4] if len(row) > 4 else "").strip().lower()
        source = str(row[8] if len(row) > 8 else "").strip().lower()
        neutral = category in ("", "observed", "unknown", "-", "none")
        out.append({"type": kind, "indicator": _safe_text(value, 120), "reputation": round(rep, 2), "category": _safe_text(category, 40),
                    "source": _safe_text(source, 40), "malicious_match": bool(rep >= 0.7 and not neutral)})
    return out


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


_BRAND_RE = {}


def _brands_in(text):
    found = []
    low = text.lower()
    for b in C.KNOWN_BRANDS:
        if len(b) < 5:
            continue
        rx = _BRAND_RE.get(b) or _BRAND_RE.setdefault(b, re.compile(r"\b%s\b" % re.escape(b)))
        if rx.search(low):
            found.append(b)
    return found


def analyze_url(candidate_url, context=None):
    """Judge ONE decoded URL. Returns a dict (never raises) with url/host/domain/risk/indicators/ioc_matches.
    The base verdict is ioc_extract._judge_url (not re-implemented); QR-specific structural checks are added on top.
    Each indicator is {code, label, weight, basis} so a reader can see WHY the risk is what it is."""
    n = normalize_url(candidate_url)
    res = {"ok": n["ok"], "reason": n.get("reason", ""), "url": "", "host": "", "domain": "", "scheme": "", "risk": 0.0,
           "indicators": [], "ioc_matches": [], "judge_flags": [], "facts": n.get("facts", {})}
    if not n["ok"]:
        return res
    url, host = n["url"], n["host"]
    judged = ioc_extract._judge_url(url)
    res.update(url=url, host=judged.get("host") or host, domain=judged.get("registrable") or "", scheme=n["scheme"],
               risk=float(judged.get("risk") or 0.0), judge_flags=list(judged.get("flags") or []))
    ind = []

    def add(code, label, weight, basis):
        ind.append({"code": code, "label": label, "weight": round(float(weight), 2), "basis": basis})

    for f in res["judge_flags"]:
        low = f.lower()
        code = ("url_shortener" if "shortener" in low else "raw_ip_destination" if "raw ip" in low else "punycode_host" if "punycode" in low
                else "brand_lookalike" if "look-alike" in low else "suspicious_tld" if "tld" in low else "credential_path" if "credential" in low
                else "deep_subdomains" if "nested" in low else "plain_http" if "unencrypted" in low else "ambiguous_authority")
        w = {"url_shortener": 0.75, "raw_ip_destination": 0.85, "punycode_host": 0.85, "brand_lookalike": 0.9, "suspicious_tld": 0.55,
             "credential_path": 0.5, "deep_subdomains": 0.5, "plain_http": 0.3, "ambiguous_authority": 0.5}[code]
        add(code, f, w, "ioc_extract._judge_url")
    facts = n["facts"]
    if facts.get("obfuscated_ip"):
        add("obfuscated_ip", "Host is an IPv4 address written in an obfuscated form (%s -> %s)" % (_safe_text(host, 40), facts["obfuscated_ip"]), 0.85,
            "structural (decimal/hex/octal host)")
    if facts.get("userinfo"):
        add("userinfo_deception", "URL has a user-info part before '@'%s; this is a common way to make the visible text look like a trusted site (credentials withheld)" %
            (" that resembles a domain name" if "." in facts.get("userinfo_text", "") else ""), 0.8, "structural (authority contains '@')")
    if facts.get("mixed_script_label"):
        add("mixed_script_host", "A host label mixes writing systems ('%s'), typical of homoglyph domains" % facts["mixed_script_label"], 0.8,
            "structural (Unicode script analysis)")
    sk = facts.get("skeleton_host")
    if sk:
        look = ioc_extract.lookalike_brand(sk)
        if look:
            add("unicode_brand_lookalike", "Non-ASCII look-alike characters imitate a known brand (%s)" % look[0], 0.9,
                "structural (confusable-character folding + brand list)")
        elif facts.get("non_ascii_host") and not facts.get("mixed_script_label"):
            add("idn_host", "Internationalised (non-ASCII) host name", 0.35, "structural")
    if facts.get("percent_encoded_authority"):
        add("encoded_host", "The host part contains percent-encoded characters", 0.6, "structural")
    if facts.get("embedded_url_host"):
        add("embedded_redirect_url", "A query parameter carries another URL (host %s), an open-redirect pattern" % _safe_text(facts["embedded_url_host"], 80), 0.45,
            "structural (query parameter value is a URL)")
    if facts.get("double_encoding"):
        add("double_encoding", "Double percent-encoding in the URL", 0.4, "structural")
    if facts.get("port"):
        add("nonstandard_port", "Non-standard port %s" % facts["port"], 0.35, "structural")
    if facts.get("whitespace_or_control"):
        add("hidden_characters", "Whitespace or control characters were embedded in the URL text", 0.4, "structural (removed before analysis)")
    if facts.get("bidi_or_zero_width"):
        add("bidi_or_zero_width", "Zero-width or bidirectional-override characters were embedded in the URL text", 0.6, "structural")
    matches = _ioc_matches(url, res["host"], res["domain"])
    res["ioc_matches"] = matches
    for mt in matches:
        if mt["malicious_match"]:
            add("known_ioc", "Matches stored threat intelligence (%s %s, reputation %.2f, %s)" % (mt["type"], mt["indicator"], mt["reputation"], mt["category"]),
                max(0.8, mt["reputation"]), "tracker.lookup_indicator")
    if facts.get("obfuscated_ip"):
        res["domain"] = ""                      # a numeric host is an address, not a registrable domain
    res["indicators"] = ind
    res["risk"] = round(max([res["risk"]] + [i["weight"] for i in ind]), 2)
    return res


# ====================================================================== scoring words
def _severity(risk):
    return "high" if risk >= 0.85 else "medium" if risk >= 0.5 else "low" if risk >= 0.3 else "info"


def _confidence(risk, indicators, ioc_hit, redirect_confirmed):
    """How well the evidence supports THIS assessment (not the probability of malice). Heuristic and documented: one heuristic
    gives a modest value, independent indicators and a stored-intelligence match raise it, and a clean result stays low because
    offline heuristics cannot prove a destination is safe."""
    codes = {i["code"] for i in indicators}
    if not indicators:
        return 0.3
    base = 0.35 + 0.12 * (len(codes) - 1)
    if ioc_hit:
        base += 0.25
    if redirect_confirmed:
        base += 0.1
    if risk < 0.5:
        base = min(base, 0.45)
    return round(min(0.95, max(0.3, base)), 2)


def _assessment(risk, kind):
    if kind not in ("url", "url_no_scheme", "embedded_url"):
        return "not_a_url"
    return "suspicious" if risk >= 0.5 else "weak_indicators" if risk >= 0.3 else "no_indicators_found"


def _explain(f):
    a = f["inferred"]["assessment"]
    kind = f["observed"]["payload_kind"]
    host = f["derived"].get("host") or "(none)"
    labels = [i["label"] for i in f["derived"]["indicators"][:4]]
    if a == "not_a_url":
        if kind == "dangerous_scheme":
            return ("The QR code carries a '%s:' value, which a scanner app could act on without showing a web page. It is reported as a risk because of the "
                    "scheme, not because a destination was analysed." % f["observed"].get("scheme", ""))
        return "The QR code does not contain a web URL (type: %s); no URL analysis applies." % kind
    if a == "no_indicators_found":
        return ("The QR code decodes to a web URL (host %s). None of the offline URL checks flagged it. That does not prove the destination is safe: "
                "reputation was not checked online." % host)
    return "The QR code decodes to a URL with host %s. Indicators: %s." % (host, "; ".join(labels) or "none recorded")


# ====================================================================== email-level context
def email_context(findings, parsed, iocs):
    """Indicators that need MORE than one code or the message text. Each states the evidence it rests on; none is a verdict."""
    out = []
    url_findings = [f for f in findings if f["derived"].get("domain") or f["derived"].get("host")]
    dests = {}
    for f in url_findings:
        key = f["derived"].get("domain") or f["derived"].get("host")
        dests.setdefault(key, []).append(f["evidence_id"])
    if len(dests) >= 2:
        out.append({"code": "multiple_destinations", "label": "%d QR codes lead to %d different destinations (%s)" % (len(url_findings), len(dests), ", ".join(sorted(dests)[:5])),
                    "weight": 0.4, "basis": "comparison of decoded destinations", "evidence_ids": [e for v in dests.values() for e in v][:10], "origin": "derived"})
    p = parsed if isinstance(parsed, dict) else {}
    text = "%s\n%s" % (p.get("subject", ""), p.get("body_text", ""))
    lure = _LURE_RE.search(text)
    sender = str(p.get("from_domain") or "").lower()
    try:
        import header_analysis
        same_org = header_analysis.same_org
    except Exception:
        same_org = lambda a, b: a == b
    brands = _brands_in(text)
    for f in url_findings[:10]:
        dom = f["derived"].get("domain") or f["derived"].get("host")
        host = f["derived"].get("host") or ""
        if not dom or _is_ip(host):
            continue
        offsite = bool(sender) and not same_org(sender, dom)
        branded_elsewhere = [b for b in brands if dom not in C.BRAND_DOMAINS and b not in dom.replace("-", "").replace(".", "")]
        if lure and offsite:
            basis = "message text matches a QR-lure phrase ('%s'); sender domain %s differs from the QR destination %s" % (_safe_text(lure.group(0), 40), _safe_text(sender, 60), _safe_text(dom, 60))
            w = 0.5 if (branded_elsewhere and dom not in C.BRAND_DOMAINS) else 0.35
            label = "QR destination (%s) is unrelated to the sender (%s) in a message that asks the reader to scan a code" % (_safe_text(dom, 60), _safe_text(sender, 60))
            if branded_elsewhere:
                label += "; the message names %s but the destination is not a domain this tool lists for that brand" % branded_elsewhere[0]
            out.append({"code": "context_mismatch", "label": label, "weight": w, "basis": basis, "evidence_ids": [f["evidence_id"]], "origin": "inferred"})
    body = str(p.get("body_text") or "")
    if url_findings and len(body.strip()) < 200:
        out.append({"code": "image_only_message", "label": "The message has almost no text; the QR image is the only call to action",
                    "weight": 0.25, "basis": "body text length %d characters" % len(body.strip()), "evidence_ids": [f["evidence_id"] for f in url_findings][:5],
                    "origin": "derived"})
    body_hosts = set()
    for u in (iocs or {}).get("urls", []) if isinstance(iocs, dict) else []:
        if isinstance(u, dict) and u.get("source") != "qr code" and u.get("host"):
            body_hosts.add(u["host"])
    for f in url_findings:
        if f["derived"].get("host") in body_hosts:
            f["derived"]["also_in_message_links"] = True
    return out


# ====================================================================== redirects (optional)
def redirect_enabled(requested=None):
    """Redirect inspection is OFF unless explicitly enabled; offline mode always wins."""
    try:
        if C.offline_mode():
            return False, "offline mode is on"
    except Exception:
        pass
    if requested is None:
        requested = os.environ.get("SIH26106_QR_REDIRECT_ANALYSIS", "").strip().lower() in ("1", "true", "yes", "on")
    return bool(requested), ("explicitly enabled" if requested else "not enabled (default)")


def _trace_redirects(findings, requested):
    ok, why = redirect_enabled(requested)
    info = {"enabled": ok, "reason": why, "traces": []}
    if not ok:
        return info
    try:
        import qr_redirect
    except Exception as exc:
        info.update(enabled=False, reason="redirect module unavailable (%s)" % type(exc).__name__)
        return info
    cands = [f for f in findings if f["derived"].get("url") and f["inferred"]["assessment"] != "not_a_url"]
    cands.sort(key=lambda f: (0 if any(i["code"] == "url_shortener" for i in f["derived"]["indicators"]) else 1, -f["derived"]["url_risk"]))
    for f in cands[:MAX_REDIRECT_URLS]:
        try:
            t = qr_redirect.trace(f["derived"]["url"])
        except Exception as exc:
            t = {"status": "error", "error": type(exc).__name__, "hops": [], "final_url": ""}
        t["evidence_id"] = f["evidence_id"]
        info["traces"].append(t)
        final = t.get("final_url")
        if final and t.get("status") == "ok" and t.get("hops"):
            fin = analyze_url(final)
            t["final_host"] = fin.get("host", "")
            t["final_risk"] = fin.get("risk", 0.0)
            f["derived"]["redirect"] = {"final_host": fin.get("host", ""), "hops": len(t["hops"]), "final_risk": fin.get("risk", 0.0)}
            if fin.get("risk", 0) >= 0.5:
                f["derived"]["indicators"].append({"code": "suspicious_redirect_destination", "weight": round(fin["risk"], 2), "basis": "bounded redirect inspection",
                                                   "label": "The redirect chain ends at %s, which is flagged: %s" % (fin.get("host"), "; ".join(i["label"] for i in fin["indicators"][:2]))})
                f["derived"]["url_risk"] = max(f["derived"]["url_risk"], fin["risk"])
        if t.get("status") == "blocked":
            f["derived"]["indicators"].append({"code": "redirect_blocked", "weight": 0.0, "basis": "SSRF protection",
                                               "label": "A redirect pointed at a non-public or disallowed destination and was not followed (%s)" % _safe_text(t.get("reason", ""), 60)})
    return info


# ====================================================================== main entry points
def _empty(status, **extra):
    base = {"version": ENGINE_VERSION, "status": status, "analyzed_utc": _utc(), "decoder": {"available": None, "pillow": None, "backends": [], "numpy": None, "probed": False},
            "sources_examined": 0,
            "images_decoded": 0, "images_skipped": [], "duplicates_skipped": 0, "qr_codes": 0, "undecodable_regions": 0, "findings": [],
            "email_indicators": [], "url_risk": 0.0, "limitations": [], "redirect_analysis": {"enabled": False, "reason": "not run", "traces": []},
            "limits": effective_limits()}
    base.update(extra)
    return base


def _limitations(extra):
    base = ["QR extraction depends on image quality: heavily damaged, tiny, curved or low-contrast codes may not decode.",
            "Only the first frame of animated images is examined; PDFs, SVG, TIFF and nested archives are not opened.",
            "Remote images are never fetched, so a QR code that is only referenced by an http(s) image URL is not seen.",
            "Offline checks cannot prove a destination is safe; no live reputation or page content was checked."]
    return base + list(extra)


def analyze(raw=None, parsed=None, iocs=None, redirects=None):
    """Run QR phishing detection over one email. NEVER raises. Returns a result dict (always with 'status'):
    not_applicable (no image to examine) | ok | partial (a limit or timeout hit) | unavailable (images but no decoder) | failed."""
    try:
        return _analyze(raw, parsed, iocs, redirects)
    except Exception as exc:
        r = _empty("failed", error=type(exc).__name__)
        r["limitations"] = _limitations(["QR analysis failed (%s); absence of QR findings is NOT a clean result." % type(exc).__name__])
        return r


def _analyze(raw, parsed, iocs, redirects):
    sources, notes, state = collect_images(raw, parsed)
    if not sources and not state["skipped"] and not state["limits_hit"]:
        r = _empty("not_applicable")
        r["limitations"] = _limitations(notes)
        return r
    result = _empty("ok", sources_examined=len(sources))
    result["images_skipped"] = list(state["skipped"])[:50]
    st = decoder_status()                       # first (and only) place optional decoders are probed: an image or archive was found
    result["decoder"] = dict(st, probed=True)
    if not st["available"] and (sources or state["skipped"]):
        missing = []
        if not st["pillow"]:
            missing.append("Pillow")
        if not st["backends"]:
            missing.append("a QR decoder (opencv-python-headless or pyzbar)")
        result["status"] = "unavailable"
        result["incomplete"] = list(state["limits_hit"])
        result["limitations"] = _limitations(notes + [h["detail"] for h in state["limits_hit"]] + ["%d image(s) could not be checked for QR codes because %s is not installed. This is a gap, not a clean result." %
                                                      (len(sources), " and ".join(missing))])
        return result
    deadline = time.monotonic() + MAX_SECONDS
    seen_hash, findings, partial = {}, [], False
    undecoded_total, decoded_images = 0, 0
    img_no = 0
    for src in sources:
        digest = hashlib.sha256(src["data"]).hexdigest()
        if digest in seen_hash:
            result["duplicates_skipped"] += 1
            seen_hash[digest]["seen_also_as"].append(src["name"])
            continue
        if img_no >= MAX_IMAGES:
            result["images_skipped"].append({"name": src["name"], "reason": "image_count_limit"})
            partial = True
            continue
        if time.monotonic() > deadline:
            result["images_skipped"].append({"name": src["name"], "reason": "time_budget_exceeded"})
            partial = True
            continue
        if len(findings) >= MAX_QR_TOTAL:
            result["images_skipped"].append({"name": src["name"], "reason": "qr_count_limit"})
            partial = True
            continue
        img_no += 1
        seen_hash[digest] = {"seen_also_as": []}
        img, info, reason = _open_image(src["data"])
        if img is None:
            result["images_skipped"].append({"name": src["name"], "reason": reason})
            continue
        if info.get("frames", 1) > 1:
            notes.append("'%s' has %d frames; only the first was examined." % (src["name"], info["frames"]))
        dec = _decode_image(img, deadline)
        try:
            img.close()
        except Exception:
            pass
        decoded_images += 1
        if dec["timed_out"]:
            partial = True
        undecoded_total += dec["undecoded_regions"]
        if dec["undecoded_regions"]:
            findings_hint = {"name": src["name"], "regions": dec["undecoded_regions"]}
            result.setdefault("undecoded", []).append(findings_hint)
        for qn, code in enumerate(dec["codes"], 1):
            if len(findings) >= MAX_QR_TOTAL:
                partial = True
                break
            findings.append(_finding(len(findings) + 1, src, info, digest, qn, code, seen_hash[digest]))
    result["incomplete"] = list(state["limits_hit"])
    if state["limits_hit"]:
        partial = True
        notes.extend(h["detail"] for h in state["limits_hit"])
    result["images_decoded"] = decoded_images
    result["qr_codes"] = len(findings)
    result["undecodable_regions"] = undecoded_total
    result["email_indicators"] = email_context(findings, parsed, iocs)
    # Apply context indicators to the findings they cite, then finalise severity/confidence/explanation.
    by_id = {f["evidence_id"]: f for f in findings}
    for ei in result["email_indicators"]:
        for eid in ei["evidence_ids"]:
            f = by_id.get(eid)
            if f is not None and ei["code"] in ("context_mismatch", "multiple_destinations", "image_only_message"):
                f["derived"]["indicators"].append({k: ei[k] for k in ("code", "label", "weight", "basis")})
    result["redirect_analysis"] = _trace_redirects(findings, redirects)
    for f in findings:
        _finalize(f)
    result["findings"] = findings
    result["url_risk"] = round(max([f["derived"]["score_risk"] for f in findings if f["inferred"]["assessment"] != "not_a_url"] + [0.0]), 2)
    if partial:
        result["status"] = "partial"
        notes.append("A configured limit or the time budget was reached, so not every image was examined.")
    if undecoded_total:
        notes.append("%d QR-like pattern(s) were detected but could not be decoded (damaged, obscured or too small); their content is unknown." % undecoded_total)
    if result["images_skipped"] and result["status"] == "ok":
        result["status"] = "partial"
    result["limitations"] = _limitations(notes)
    result["analyzed_utc"] = _utc()
    return result


def _finding(n, src, info, digest, qn, code, extra):
    text, truncated = _decode_text(code["payload"])
    cls = classify_payload(text)
    kind = cls["kind"]
    derived = {"url": "", "host": "", "domain": "", "scheme": cls.get("scheme", ""), "indicators": [], "ioc_matches": [], "url_risk": 0.0,
               "judge_flags": []}
    if cls["candidate_url"]:
        a = analyze_url(cls["candidate_url"])
        if a["ok"]:
            derived.update(url=a["url"], host=a["host"], domain=a["domain"], scheme=a["scheme"], indicators=list(a["indicators"]),
                           ioc_matches=a["ioc_matches"], url_risk=a["risk"], judge_flags=a["judge_flags"])
            if kind == "url_no_scheme":
                derived["indicators"].append({"code": "scheme_less_url", "label": "The code holds a bare address without http(s); readers apply their own default",
                                              "weight": 0.0, "basis": "structural"})
        else:
            kind = "text"
            derived["parse_problem"] = a["reason"]
    elif kind == "dangerous_scheme":
        derived["indicators"].append({"code": "dangerous_scheme", "label": "Non-web scheme '%s:' that a scanner app could act on" % _safe_text(cls["scheme"], 20),
                                      "weight": 0.85, "basis": "scheme allow-list"})
        derived["url_risk"] = 0.0           # no destination was analysed, so it feeds no URL score
    elif kind == "other_scheme_url":
        derived["indicators"].append({"code": "uncommon_scheme", "label": "Uncommon scheme '%s://' (app-specific deep link)" % _safe_text(cls["scheme"], 20),
                                      "weight": 0.3, "basis": "scheme allow-list"})
    if _BIDI.search(text) or _CTRL.search(text):
        derived["indicators"].append({"code": "hidden_characters_in_payload", "label": "The decoded text contains control or direction-override characters",
                                      "weight": 0.5, "basis": "structural"})
    return {
        "evidence_id": "QR%d" % n,
        "source_filename": src["name"],
        "extraction_source": src["via"],
        "source_reference": ("%s in %s" % (src["name"], src["parent"])) if src["parent"] else src["name"],
        "image_sha256": digest,
        "qr_index_in_image": qn,
        "seen_also_as": extra["seen_also_as"],
        "referenced_in_html": src["referenced_in_html"],
        "observed": {"decoded_content": _redact_payload(kind if kind in ("wifi", "otpauth") else "", text), "decoded_length": len(text), "truncated": truncated,
                     "payload_kind": kind, "scheme": cls.get("scheme", ""), "decoder": code["decoder"], "preprocessing": code["variant"],
                     "image": {k: info.get(k) for k in ("format", "width", "height")}},
        "derived": derived,
        "inferred": {},
        "source_module": SOURCE_MODULE,
        "analyzed_utc": _utc(),
    }


def _finalize(f):
    d = f["derived"]
    kind = f["observed"]["payload_kind"]
    ctx_codes = ("context_mismatch", "multiple_destinations", "image_only_message")
    structural = max([d["url_risk"]] + [i["weight"] for i in d["indicators"] if i["code"] not in ctx_codes])
    context = max([i["weight"] for i in d["indicators"] if i["code"] in ctx_codes] + [0.0])
    # Message-context indicators alone stay below the 'suspicious' threshold; they only add weight to structural evidence.
    risk = max(structural, min(context, 0.45))
    if context and structural >= 0.3:
        risk = min(0.95, max(risk, structural + 0.1))
    d["url_risk"] = round(risk if kind in ("url", "url_no_scheme", "embedded_url") else d["url_risk"], 2)
    # Value that may feed the existing URL score: structural evidence only. Message-context indicators raise it only when structural
    # evidence of at least 0.3 already exists; context alone never moves the score.
    d["score_risk"] = d["url_risk"] if (kind in ("url", "url_no_scheme", "embedded_url") and structural >= 0.3) else round(
        structural if kind in ("url", "url_no_scheme", "embedded_url") else 0.0, 2)
    eff = round(risk, 2)
    ioc_hit = any(m["malicious_match"] for m in d["ioc_matches"])
    redirect_ok = bool(d.get("redirect"))
    assess = _assessment(eff, kind)
    sev = _severity(eff) if (assess != "not_a_url" or eff >= 0.5) else "info"
    conf = _confidence(eff, [i for i in d["indicators"] if i["weight"] > 0], ioc_hit, redirect_ok)
    f["inferred"] = {"assessment": assess, "severity": sev, "confidence": conf,
                     "conclusion": {"suspicious": "Indicators on this QR code are consistent with a phishing destination (not proof)",
                                    "weak_indicators": "Weak indicators only; not enough to call this QR code phishing",
                                    "no_indicators_found": "No phishing indicators found by offline checks",
                                    "not_a_url": "Not a web link"}[assess]}
    f["url"], f["domain"] = d["url"], d["domain"] or d["host"]
    f["decoded_content"] = f["observed"]["decoded_content"]
    f["indicators"] = [i["label"] for i in d["indicators"] if i["weight"] > 0]
    f["ioc_matches"] = d["ioc_matches"]
    f["severity"], f["confidence"] = sev, conf
    f["explanation"] = _explain(f)
    f["limitations"] = ["Offline URL heuristics only" + ("; redirect chain inspected" if redirect_ok else "; redirects were not followed"),
                        "Confidence reflects evidence strength, not the probability that the destination is malicious"]


# ====================================================================== integration with ioc_extract output
def _unit_or_none(value):
    """A finite number in [0, 1] as float, else None (booleans, strings, NaN, inf and out-of-range values are malformed)."""
    if isinstance(value, (bool, str, bytes, bytearray)) or value is None:
        return None
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return v if (v == v and 0.0 <= v <= 1.0) else None


def _add_qr_refs(entry, evidence_id):
    """Record which QR findings reference this URL entry. 'also_in_qr' keeps the FIRST id (older readers); 'qr_evidence_ids' keeps all."""
    ids = entry.get("qr_evidence_ids")
    if not isinstance(ids, list):
        ids = []
    if evidence_id not in ids:
        ids.append(evidence_id)
    entry["qr_evidence_ids"] = ids
    entry.setdefault("also_in_qr", ids[0])


def merge_into_iocs(iocs, qr):
    """Make decoded web URLs visible to every consumer of result['iocs'] (threat memory, URL score, Attack DNA, Entity Graph,
    Retro-Hunt, Investigation Agent, reports). Mutates `iocs` in place and never raises.

    For each QR URL finding (finding['derived']['score_risk'] = existing URL risk + structural QR evidence, never message-context alone):
      * URL not yet in iocs['urls']  -> one new entry (source 'qr code').
      * URL already present (body link, or an earlier QR code with the same URL) -> NO second entry. The existing entry keeps its
        url/source/flags/evidence; its risk becomes max(existing, QR score) (never lower), QR indicator labels are added to its flags
        without duplicates, 'suspicious' is recalculated (never cleared), and every QR evidence id is kept in 'qr_evidence_ids'.
    Malformed QR scores (not finite / outside 0..1) add no risk. A malformed EXISTING risk is left untouched so the analyzer still
    records and reviews it. After merging, suspicious_urls, url_score (max, never lowered), domains, ips and counts are recomputed.
    The analyzer's threat-memory loop runs afterwards on the same entry objects, so the updated risk is what gets remembered."""
    try:
        if not isinstance(iocs, dict) or not isinstance(qr, dict):
            return iocs
        urls = iocs.get("urls")
        if not isinstance(urls, list):
            return iocs
        known = {}
        for u in urls:
            if isinstance(u, dict) and isinstance(u.get("url"), str):
                known.setdefault(u["url"].strip().lower(), u)
        added, touched = [], []
        for f in qr.get("findings") or []:
            if not isinstance(f, dict):
                continue
            d = f.get("derived") if isinstance(f.get("derived"), dict) else {}
            eid = f.get("evidence_id")
            if not d.get("url") or not eid or (f.get("inferred") or {}).get("assessment") == "not_a_url":
                continue
            qr_score = _unit_or_none(d.get("score_risk"))
            labels = [i["label"] for i in d.get("indicators", []) if isinstance(i, dict) and i.get("weight", 0) > 0 and i.get("label")]
            key = d["url"].strip().lower()
            entry = known.get(key)
            if entry is None:
                entry = ioc_extract._judge_url(d["url"])
                base = _unit_or_none(entry.get("risk")) or 0.0
                entry["risk"] = max(base, qr_score or 0.0)
                entry["flags"] = list(entry.get("flags") or [])
                entry["suspicious"] = entry["risk"] >= 0.5
                entry["source"] = "qr code"
                entry["qr_evidence_id"] = eid
                known[key] = entry
                added.append(entry)
            else:
                cur = _unit_or_none(entry.get("risk"))
                if cur is not None and qr_score is not None and qr_score > cur:
                    entry["risk"] = qr_score
                if cur is not None and _unit_or_none(entry.get("risk")) is not None:
                    entry["suspicious"] = bool(entry.get("suspicious")) or entry["risk"] >= 0.5
            if isinstance(entry.get("flags"), list):
                for lab in labels:
                    if lab not in entry["flags"]:
                        entry["flags"].append(lab)
            _add_qr_refs(entry, eid)
            if not any(entry is t for t in touched):
                touched.append(entry)
        if not touched:
            return iocs
        urls.extend(added)
        iocs["suspicious_urls"] = [u for u in urls if isinstance(u, dict) and u.get("suspicious")]
        if added:
            iocs["domains"] = sorted(set(iocs.get("domains") or []) | {u["registrable"] for u in added if u.get("registrable")})
            iocs["ips"] = sorted(set(iocs.get("ips") or []) | ioc_extract._url_host_ips(added))
        cur_score = _unit_or_none(iocs.get("url_score"))
        if cur_score is not None or iocs.get("url_score") is None:
            iocs["url_score"] = max([cur_score or 0.0] + [r for r in (_unit_or_none(t.get("risk")) for t in touched) if r is not None])
        iocs["qr_urls"] = len(touched)                 # distinct URL entries linked to at least one QR code
        iocs["qr_urls_added"] = len(added)             # of which created by the QR step (the rest were already in the message)
        counts = iocs.get("counts")
        if isinstance(counts, dict):
            counts.update(urls=len(urls), suspicious=len(iocs["suspicious_urls"]), domains=len(iocs.get("domains") or []), ips=len(iocs.get("ips") or []))
    except Exception:
        pass
    return iocs


if __name__ == "__main__":
    import json
    import sys

    path = sys.argv[1] if len(sys.argv) > 1 else "samples/phishing_credential.eml"
    with open(path, "rb") as fh:
        data = fh.read()
    from email_parser import parse_eml
    out = analyze(raw=data, parsed=parse_eml(data))
    slim = dict(out)
    print(json.dumps(slim, indent=2, default=str))
