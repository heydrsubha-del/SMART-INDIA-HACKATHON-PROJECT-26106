"""Phase 8.4: advanced static attachment forensics (offline, dependency-free).

Identifies what each attachment really is (magic bytes), compares that with the declared MIME type and filename, lists archive
metadata, inspects Office/PDF/script structure and records SHA-256 evidence. Attachments are NEVER executed, opened by an
application, rendered, written to disk or fetched; archives are read in memory through bounded reads only (central-directory
metadata, 4 KB member heads, size-capped nested archives and relationship files).

    parsed["attachments"] (existing, already size-limited) + declared MIME types from a bounded raw MIME walk
        -> _inspect_attachment()  hash, signature, MIME/extension/name checks (isolated: one failure never stops the rest)
        -> _zip_forensics()       entries, traversal/absolute names, encryption, ratios, nesting, OOXML parts and relationships
        -> _pdf / _ole / _rtf / _pe / _script checks (bounded scans of the first SCAN_BYTES)
        -> evidence records AF1.. -> result["attachment_forensics"]

Finding classes: confirmed_observation (a parsing fact: a flag, a name, a byte signature), suspicious_indicator (a heuristic
combination; never a malware verdict) and unsupported_inspection (a gap). "No findings" means nothing suspicious was found in
what could be inspected; unsupported or truncated inspection makes the result partial and is never reported as clean.
No score weight is touched here.
"""
import bz2
import hashlib
import io
import lzma
import os
import re
import struct
import tarfile
import time
import zipfile
import zlib
from collections import Counter
from types import SimpleNamespace
from datetime import datetime, timezone
from email import message_from_bytes, policy
from urllib.parse import urlsplit

import html_smuggling as _hs

try:                                              # existing strict ZIP structural validation (Phase 2-7); reused, not re-implemented
    import antivirus_scan as _av
except Exception:                                 # pragma: no cover - fails closed in _zip_preflight
    _av = None

ENGINE_VERSION = "8.4.0"
SOURCE_MODULE = "attachment_forensics"
SEVERITIES = ("info", "low", "medium", "high", "critical")
_LIMITS, LIMIT_ADJUSTMENTS = {}, []


def _limit(name, default, ceiling):
    eff, raw = default, os.environ.get("SIH26106_AF_" + name)
    if raw is not None and str(raw).strip():
        txt = str(raw).strip()[:40]
        try:
            v = int(txt)
            if v < 1:
                raise ValueError
            eff = min(v, ceiling)
            if v > ceiling:
                LIMIT_ADJUSTMENTS.append({"variable": "SIH26106_AF_" + name, "requested": txt, "effective": eff, "reason": "clamped to ceiling"})
        except ValueError:
            LIMIT_ADJUSTMENTS.append({"variable": "SIH26106_AF_" + name, "requested": txt, "effective": default, "reason": "invalid; default used"})
    _LIMITS[name] = {"default": default, "ceiling": ceiling, "effective": eff}
    return eff


MAX_ATTACHMENTS = _limit("MAX_ATTACHMENTS", 25, 100)
MAX_ATTACH_BYTES = _limit("MAX_ATTACH_BYTES", 15 * 1024 * 1024, 64 * 1024 * 1024)
MAX_ENTRIES = _limit("MAX_ENTRIES", 2000, 20000)            # archive entries examined per archive
MAX_HEAD_READS = _limit("MAX_HEAD_READS", 300, 2000)        # 4 KB member heads read per archive
MAX_DEPTH = _limit("MAX_DEPTH", 3, 6)                       # archive nesting depth examined
MAX_NESTED = _limit("MAX_NESTED", 50, 500)                  # nested containers opened per attachment
MAX_MEMBER_READ = _limit("MAX_MEMBER_READ", 8 * 1024 * 1024, 32 * 1024 * 1024)   # per nested container / member read
MAX_TOTAL_DECOMPRESS = _limit("MAX_TOTAL_DECOMPRESS", 32 * 1024 * 1024, 128 * 1024 * 1024)   # actual bytes decompressed per attachment
MAX_DECLARED_TOTAL = _limit("MAX_DECLARED_TOTAL", 1024 * 1024 * 1024, 16 * 1024 ** 3)       # declared size above which a flag is raised
RATIO_LIMIT = _limit("RATIO_LIMIT", 100, 100000)            # declared/compressed ratio flagged when the member is >= 1 MB
MAX_RELS = _limit("MAX_RELS", 100, 1000)
MAX_REL_BYTES = _limit("MAX_REL_BYTES", 262144, 4 * 1024 * 1024)
SCAN_BYTES = _limit("SCAN_BYTES", 5 * 1024 * 1024, 32 * 1024 * 1024)   # bytes scanned for PDF/OLE/RTF/script indicators
MAX_FINDINGS = _limit("MAX_FINDINGS", 150, 1000)
# Phase 8.5 (TAR / GZIP / TGZ content forensics)
MAX_ARCHIVE_MEMBERS = _limit("MAX_ARCHIVE_MEMBERS", 2000, 20000)                        # TAR members examined per archive
MAX_ARCHIVE_DECOMPRESSED = _limit("MAX_ARCHIVE_DECOMPRESSED", 16 * 1024 * 1024, 64 * 1024 * 1024)   # bytes decompressed/read per archive
MAX_MEMBER_BYTES = _limit("MAX_MEMBER_BYTES", 2 * 1024 * 1024, 16 * 1024 * 1024)       # bytes read from one member for inspection
MAX_MEMBER_READS = _limit("MAX_MEMBER_READS", 200, 2000)                                # member content reads per archive
MAX_NAME_CHARS = _limit("MAX_NAME_CHARS", 255, 1024)                                    # TAR member name length flagged
MAX_SECONDS = _limit("MAX_SECONDS", 10, 60)                                             # wall-clock budget per attachment (archive loops)
HEAD = 4096

_ARCH_EXT = (".zip", ".rar", ".7z", ".gz", ".tgz", ".bz2", ".tbz2", ".tbz", ".xz", ".txz", ".cab", ".iso", ".img", ".jar", ".apk", ".tar")
_EXEC_EXT = (".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".msi", ".msp", ".drv")
_SCRIPT_EXT = (".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".psm1", ".bat", ".cmd", ".hta", ".sh", ".py", ".lnk", ".jar", ".reg", ".inf", ".sct")
_MACRO_EXT = (".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam", ".ppam", ".ppsm", ".sldm")
_OOXML_EXT = {".docx": "docx", ".dotx": "docx", ".docm": "docx", ".dotm": "docx", ".xlsx": "xlsx", ".xltx": "xlsx", ".xlsm": "xlsx", ".xltm": "xlsx", ".xlam": "xlsx",
              ".pptx": "pptx", ".potx": "pptx", ".pptm": "pptx", ".potm": "pptx", ".ppsx": "pptx", ".ppsm": "pptx", ".ppam": "pptx"}
_BENIGN_EXT = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".zip", ".htm", ".html")
_EXT_FAMILY = {**{e: "executable" for e in _EXEC_EXT}, ".pdf": "pdf", ".rtf": "rtf", ".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image",
               ".txt": "text", ".csv": "text", ".log": "text", ".zip": "archive", ".tar": "archive", ".rar": "archive", ".7z": "archive", ".gz": "archive", ".cab": "archive",
               ".doc": "office_legacy", ".xls": "office_legacy", ".ppt": "office_legacy", ".lnk": "shortcut", ".iso": "disk_image", ".jar": "archive_java",
               **{e: "office_ooxml" for e in _OOXML_EXT}}
_EXT_FAMILY.update({e: "archive" for e in (".bz2", ".tbz2", ".tbz", ".xz", ".txz")})
_TYPE_FAMILY = {"pe": "executable", "mz_unverified": "executable", "elf": "executable", "java_class": "java", "zip": "archive", "zip_jar_candidate": "archive_java",
                "jar": "archive_java", "apk": "archive_java", "docx": "office_ooxml", "xlsx": "office_ooxml", "pptx": "office_ooxml", "rar": "archive", "7z": "archive",
                "gzip": "archive", "bzip2": "archive", "xz": "archive", "cab": "archive", "tar": "archive", "pdf": "pdf", "ole2": "office_legacy", "rtf": "rtf", "png": "image", "jpeg": "image", "gif": "image",
                "lnk": "shortcut", "iso": "disk_image", "script": "script", "text": "text"}
_MIME_FAMILY = (("application/pdf", "pdf"), ("application/zip", "archive"), ("application/x-zip", "archive"), ("application/x-rar", "archive"), ("application/vnd.rar", "archive"),
                ("application/x-7z", "archive"), ("application/gzip", "archive"), ("application/x-gzip", "archive"), ("application/java-archive", "archive_java"),
                ("application/x-msdownload", "executable"), ("application/x-dosexec", "executable"), ("application/vnd.microsoft.portable-executable", "executable"),
                ("application/vnd.openxmlformats-officedocument", "office_ooxml"), ("application/vnd.ms-word", "office_legacy"), ("application/vnd.ms-excel", "office_legacy"),
                ("application/vnd.ms-powerpoint", "office_legacy"), ("application/msword", "office_legacy"), ("application/rtf", "rtf"), ("text/rtf", "rtf"),
                ("image/", "image"), ("text/plain", "text"), ("text/csv", "text"))
_DOUBLE_EXT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|rtf|csv|zip|htm|html)[ .]*\.(?:exe|scr|com|pif|js|jse|vbs|vbe|wsf|bat|cmd|ps1|hta|lnk|jar|cpl|msi|reg)\s*$", re.I)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


# ---------------------------------------------------------------- helpers
def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe(text, n=120):
    t = "" if text is None else str(text)
    t = "".join(c if (c.isprintable() and c != "`") else "." for c in t[:n + 1])
    return t[:n] + ("..." if len(t) > n else "")


def _ext(name):
    n = str(name or "").strip().rstrip(". ").lower()
    i = n.rfind(".")
    return n[i:] if 0 <= i < len(n) - 1 and len(n) - i <= 12 else ""


def _bump(sev, n=1):
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, SEVERITIES.index(sev) + n))]


def _label(score):
    return "high" if score >= 0.75 else "medium" if score >= 0.5 else "low"


class _Budget:
    def __init__(self):
        self.limits, self.decompressed, self.nested, self.deadline = [], 0, 0, None

    def expired(self):
        return self.deadline is not None and time.monotonic() > self.deadline

    def note(self, name):
        if name not in self.limits:
            self.limits.append(name)

    def take(self, n):
        if self.decompressed + n > MAX_TOTAL_DECOMPRESS:
            self.note("decompression_budget_limit")
            return False
        self.decompressed += n
        return True


# ---------------------------------------------------------------- identification
def decode_text(data):
    """Best-effort text of the first SCAN_BYTES (UTF-8/UTF-16 BOM or NUL-interleaved UTF-16LE); never raises."""
    b = bytes(data[:SCAN_BYTES])
    try:
        if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return b.decode("utf-16", errors="replace")
        if len(b) > 8 and b[1:9:2] == b"\x00" * 4 and b[0:8:2] != b"\x00" * 4:
            return b.decode("utf-16-le", errors="replace")
        return b.decode("utf-8", errors="replace")
    except Exception:
        return ""


_SCRIPT_CUES = re.compile(r"(?im)^#!\s*/|\bpowershell\b|\bwscript\.|\bcreateobject\s*\(|\bactivexobject\b|^\s*@echo\s+off|<script\b|\bfunction\s+\w+\s*\(|\bset-executionpolicy\b|\binvoke-expression\b")


def identify(data, name=""):
    """Magic-byte identification -> {type, family, basis, signature}. A signature is an observation about the first bytes;
    'text'/'script' are content heuristics. Never raises."""
    ext = _ext(name)
    sig = _hs.signature_of(data)
    if sig:
        t = sig["name"]
        return {"type": t, "family": _TYPE_FAMILY.get(t), "basis": sig["basis"], "signature": sig["name"]}
    h = bytes(data[:16])
    extra = ((h[:5] == b"{\\rtf", "rtf", "RTF header"), (h[:8] == b"\x89PNG\r\n\x1a\n", "png", "PNG magic"), (h[:3] == b"\xff\xd8\xff", "jpeg", "JPEG magic"),
             (h[:4] in (b"GIF8",), "gif", "GIF magic"),
             (h[:3] == b"BZh" and h[3:4] != b"" and h[3:4] in b"123456789", "bzip2", "BZIP2 stream header (BZh + block-size digit)"),
             (h[:6] == b"\xfd7zXZ\x00", "xz", "XZ stream header magic"), (h[:4] == b"L\x00\x00\x00" and bytes(data[4:20]) == bytes.fromhex("0114020000000000c000000000000046"), "lnk", "Windows shortcut header"),
             (len(data) > 0x8006 and bytes(data[0x8001:0x8006]) == b"CD001", "iso", "ISO 9660 volume descriptor"))
    for ok, t, basis in extra:
        if ok:
            return {"type": t, "family": _TYPE_FAMILY[t], "basis": basis, "signature": t}
    tb = _tar_basis(data)
    if tb:
        return {"type": "tar", "family": "archive", "basis": tb, "signature": "tar"}
    if data and _printable(data):
        txt = decode_text(data[:65536])
        if ext in _SCRIPT_EXT or _SCRIPT_CUES.search(txt):
            return {"type": "script", "family": "script", "basis": "text content with script extension or script cues (heuristic)", "signature": None}
        return {"type": "text", "family": "text", "basis": "mostly printable text (heuristic)", "signature": None}
    return {"type": "unknown", "family": None, "basis": "no known signature", "signature": None}


def _tar_basis(data):
    """Structural TAR identification (not the extension): ustar magic at offset 257 and/or a valid header checksum. None if neither."""
    if len(data) < 512:
        return None
    h = bytes(data[:512])
    try:
        stored = int(h[148:156].split(b"\0")[0].strip() or b"x", 8)
        ok = (sum(h[:148]) + 8 * 32 + sum(h[156:])) == stored
    except ValueError:
        ok = False
    if h[257:262] == b"ustar":
        return "ustar magic at offset 257 and %s header checksum" % ("valid" if ok else "invalid")
    return "valid tar header checksum (pre-POSIX format)" if ok and h[:1] != b"\0" else None


def _zip_preflight(data):
    """Reason string if the strict structural preflight (antivirus_scan.inspect_zip: bounded, central-directory-only, finds ZIPs hidden in
    prefixes/comments/gaps) rejects the data, else None. Fails CLOSED: errors or an unavailable validator give a reason for anything
    that looks like a ZIP."""
    try:
        if _av is None:
            looks = bytes(data[:2]) == b"PK" or b"PK\x05\x06" in bytes(data[-70000:])
            return "ZIP structural validator unavailable" if looks else None
        return _av.inspect_zip(bytes(data))
    except Exception:
        return "ZIP could not be inspected safely"


# Recognised non-ZIP containers that never legitimately carry an appended ZIP. PE/MZ and ELF are deliberately absent: self-extracting
# archives are executable stubs followed by a ZIP, and keep their existing supported behaviour (accepted or rejected by the validator).
_NO_APPENDED_ZIP = ("pdf", "png", "jpeg", "gif", "rtf", "ole2", "gzip", "bzip2", "xz", "rar", "7z", "cab", "iso", "lnk", "java_class")


def _hidden_zip_after_file(data, ident):
    """Bounded structural check run AFTER the strict preflight accepted the data (the validator may itself build a ZipFile for its own bounded metadata checks; this function does not): a valid ZIP end record in a
    file that identified (by signature, not extension) as a non-ZIP, non-executable format means archive content hidden behind that
    format's own header. Returns facts or None. Offsets come from the end record only; nothing is extracted."""
    try:
        if _av is None or ident.get("type") not in _NO_APPENDED_ZIP or bytes(data[:4]) in (b"PK\x03\x04", b"PK\x05\x06"):
            return None
        raw = bytes(data)
        eocd = _av._find_eocd(raw)
        if eocd is None or eocd + 22 > len(raw):
            return None
        n_total = struct.unpack("<H", raw[eocd + 10:eocd + 12])[0]
        cd_size, cd_off = struct.unpack("<II", raw[eocd + 12:eocd + 20])
        prefix = eocd - cd_size - cd_off if cd_off != 0xFFFFFFFF else None
        if prefix is not None and not (0 < prefix <= eocd):
            prefix = None
        lfh = prefix is not None and raw[prefix:prefix + 4] in (b"PK\x03\x04", b"PK\x05\x06")
        facts = {"container_type": ident["type"], "zip_entries_declared": n_total, "zip_offset": prefix, "prefix_length": prefix,
                 "local_header_at_offset": bool(lfh), "end_record_offset": eocd}
        if ident["type"] == "pdf":
            facts["pdf_eof_marker_before_zip"] = prefix is not None and b"%%EOF" in raw[max(0, prefix - 2048):prefix]
        return facts
    except Exception:
        return None


def _hidden_zip_finding(cx, facts, name, path, budget):
    cx.add("archive", "hidden_zip_after_file", "suspicious_indicator", "high", 0.8, facts,
           "A valid ZIP end-of-central-directory record follows a file that identifies as %s%s." % (
               facts["container_type"], " at offset %s" % facts["zip_offset"] if facts.get("zip_offset") is not None else ""),
           "Archive content appended behind another format's data is a known way to smuggle files past scanners and viewers; its members were not deeply inspected by attachment forensics",
           [{"label": "valid ZIP end record after %s content" % facts["container_type"], "basis": "derived"}] + (
               [{"label": "PDF %%EOF marker precedes the ZIP", "basis": "observed"}] if facts.get("pdf_eof_marker_before_zip") else []), member=path,
           limits=["Archive members were NOT inspected: attachment forensics skipped its own detailed ZIP analysis (no member extraction or decompression); only the validator's bounded metadata checks ran."])
    budget.note("hidden_zip_after_file:%s" % _safe(path or name, 40))


def _preflight_finding(cx, reason, name, path, budget):
    low = str(reason).lower()
    sub = "hidden_zip_content" if "hidden" in low else "malformed_archive" if ("malformed" in low or "truncated" in low) else "zip_preflight_rejected"
    sev = "high" if any(k in low for k in ("hidden", "ratio", "excessive", "oversized")) else "medium"
    cx.add("archive", sub, "suspicious_indicator", sev, 0.75, {"preflight_reason": _safe(reason, 160)},
           "ZIP structural preflight rejected the data: %s." % _safe(reason, 160),
           "An ambiguous, malformed or oversized ZIP structure can hide content from scanners; attachment forensics did not analyse it and its contents were NOT inspected",
           [{"label": "structural preflight: %s" % _safe(reason, 120), "basis": "derived"}], member=path,
           limits=["Archive contents were not inspected; the structure was rejected before attachment forensics' own ZIP analysis."])
    budget.note("zip_preflight_rejected:%s" % _safe(path or name, 40))


def _printable(data):
    s = bytes(data[:8192])
    if s[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    return bool(s) and sum(1 for b in s if 32 <= b < 127 or b in (9, 10, 13) or b >= 0xC2) / len(s) > 0.95 and b"\x00" not in s[:4096]


def _mime_family(ctype):
    c = str(ctype or "").lower().split(";")[0].strip()
    for pre, fam in _MIME_FAMILY:
        if c.startswith(pre):
            return fam
    return None


# ---------------------------------------------------------------- finding factory
class _Ctx:
    def __init__(self, att, findings, budget):
        self.att, self.findings, self.budget = att, findings, budget

    def add(self, category, subtype, cls, sev, score, observed, explanation, conclusion, indicators=None, derived=None, member=None, limits=None, key=None):
        self.findings.append({
            "_key": (self.att["attachment_id"], category, subtype, member or "", key or ""), "_idx": self.att["_index"], "category": category, "subtype": subtype,
            "classification": cls, "severity": sev, "attachment": None, "confidence_score": None if cls == "unsupported_inspection" else round(min(score, 0.95), 2),
            "confidence": "none" if cls == "unsupported_inspection" else _label(score), "member_path": _safe(member, 200) if member else None,
            "observed": observed, "derived": derived or {}, "inferred": {"conclusion": conclusion},
            "indicators": indicators or [], "explanation": explanation, "limitations": limits or []})


# ---------------------------------------------------------------- filename / type checks
def _name_checks(cx, name, ident, ctype, member=None):
    ext, fam, mfam = _ext(name), ident["family"], _mime_family(ctype)
    ind = []
    if _DOUBLE_EXT.search(name):
        ind.append({"label": "double extension (document-like extension followed by an executable/script extension)", "basis": "observed"})
    if _BIDI.search(name):
        ind.append({"label": "bidirectional-control character in filename (can reverse the displayed extension)", "basis": "observed"})
    if _CTRL.search(name):
        ind.append({"label": "control character in filename", "basis": "observed"})
    if re.search(r"\s{8,}\.\w{2,5}$", name) or name != name.rstrip(" ."):
        ind.append({"label": "padding spaces or trailing dot/space around the extension", "basis": "observed"})
    if len(name) > 150:
        ind.append({"label": "very long filename (%d characters)" % len(name), "basis": "observed"})
    if ind:
        strong = any(("double" in i["label"] or "bidirectional" in i["label"]) for i in ind)
        cx.add("filename", "suspicious_filename", "suspicious_indicator", "high" if strong and (fam in ("executable", "script", "shortcut") or ext in _EXEC_EXT + _SCRIPT_EXT) else "medium" if strong else "low",
               0.75 if strong else 0.45, {"filename": _safe(name, 200)}, "The filename contains patterns used to disguise the real file type.",
               "Misleading filenames are a masquerading technique; they do not prove malicious content", ind, member=member)
    exp = _EXT_FAMILY.get(ext)
    if fam and exp and exp != fam and not (exp == "text" and fam == "script"):
        risky = fam in ("executable", "script", "shortcut", "disk_image", "java") and exp not in ("executable", "script", "shortcut", "disk_image")
        sev = "high" if risky else "medium" if fam in ("archive", "archive_java", "office_ooxml", "office_legacy", "pdf") and exp in ("image", "text", "pdf") else "low"
        cx.add("type_validation", "extension_signature_mismatch", "confirmed_observation", sev, 0.85,
               {"extension": ext, "detected_type": ident["type"], "detected_family": fam, "expected_family": exp, "signature_basis": ident["basis"]},
               "The filename extension %s implies %s but the content identifies as %s." % (ext, exp, ident["type"]),
               "Extension and content disagree" + ("; an executable or script behind a document-like extension is a classic masquerade" if risky else "") + ". This is a type observation, not a malware verdict.",
               [{"label": "extension implies %s, content signature indicates %s" % (exp, ident["type"]), "basis": "derived"}], member=member)
    if fam and mfam and mfam != fam and not (mfam == "text" and fam == "script") and not (mfam == "archive" and fam in ("office_ooxml", "archive_java")):
        risky = fam in ("executable", "script", "shortcut", "disk_image") and mfam not in ("executable",)
        cx.add("type_validation", "mime_signature_mismatch", "confirmed_observation", "high" if risky else "medium", 0.8,
               {"declared_mime": _safe(ctype, 80), "declared_family": mfam, "detected_type": ident["type"], "detected_family": fam},
               "The declared MIME type %s does not match the detected content type %s." % (_safe(ctype, 60), ident["type"]),
               "Declared metadata is attacker-controlled; the byte signature is the stronger observation", [{"label": "declared MIME family %s vs detected %s" % (mfam, fam), "basis": "derived"}], member=member)
    if fam == "executable":
        cx.add("executable", "executable_content", "confirmed_observation", "high", 0.85, {"detected_type": ident["type"], "signature_basis": ident["basis"]},
               "The content begins with an executable signature (%s)." % ident["type"], "An executable is present as an attachment; the signature alone does not show it is malware",
               [{"label": "executable signature: %s" % ident["type"], "basis": "derived"}], member=member)
    elif ident["type"] == "java_class":
        cx.add("executable", "java_class_content", "confirmed_observation", "medium", 0.7, {"signature_basis": ident["basis"]}, "Java class header observed.", "Possible Java program component; not a malware verdict", member=member)
    elif fam == "shortcut":
        cx.add("executable", "windows_shortcut", "confirmed_observation", "high", 0.8, {"signature_basis": ident["basis"]}, "Windows shortcut (.lnk) header observed.",
               "Shortcut files can launch commands; target was not parsed", member=member, limits=["Shortcut target and arguments were not parsed."])
    elif fam == "disk_image":
        cx.add("archive", "disk_image", "confirmed_observation", "medium", 0.7, {"signature_basis": ident["basis"]}, "Disk-image volume descriptor observed.", "Disk images are used to bypass mark-of-the-web; contents not listed",
               member=member)


# ---------------------------------------------------------------- script / obfuscation
_SCRIPT_PATTERNS = (
    ("encoded PowerShell command or Base64 conversion", re.compile(r"(?i)-enc(?:odedcommand)?\b|frombase64string"), 2),
    ("download-and-execute primitive", re.compile(r"(?i)downloadstring|downloadfile|invoke-webrequest|\biwr\b|bitsadmin|certutil\s+-(?:urlcache|decode)|xmlhttp|msxml2"), 2),
    ("dynamic code execution", re.compile(r"(?i)invoke-expression|(?<![\w.])iex\b|(?<![\w$.])eval\s*\(|new\s+function\s*\(|\bexecute\s*\(|\bexecuteglobal\b"), 2),
    ("shell/host object use", re.compile(r"(?i)wscript\.shell|shell\.application|createobject\s*\(|activexobject|\bmshta\b|\bregsvr32\b|\brundll32\b|cmd(?:\.exe)?\s*/c"), 1),
    ("character-code string building", re.compile(r"(?i)fromcharcode|(?:\bchr[w$]?\(\s*\d+\s*\)\s*&?\s*){6,}"), 1),
    ("long Base64-like literal", re.compile(r"[A-Za-z0-9+/]{300,}={0,2}"), 1),
)


def _script_indicators(text):
    found = []
    for label, rx, w in _SCRIPT_PATTERNS:
        if rx.search(text):
            found.append((label, w))
    lines = text.split("\n", 2000)[:2000]
    if any(len(l) > 5000 for l in lines):
        found.append(("very long line (over 5000 characters), typical of packed/minified or obfuscated code", 1))
    if len(re.findall(r"\\x[0-9a-fA-F]{2}", text[:200000])) >= 50:
        found.append(("dense hex escape sequences", 1))
    if len(re.findall(r"`\w", text[:200000])) >= 15:
        found.append(("PowerShell backtick-escape obfuscation", 1))
    if text.count('"+"') + text.count("'+'") >= 40:
        found.append(("heavy string concatenation", 1))
    return found


def _script_forensics(cx, data, name, ident, member=None):
    text = decode_text(data)
    ind = _script_indicators(text)
    total = sum(w for _, w in ind)
    sev = "high" if total >= 4 else "medium" if total >= 2 else "low"
    cx.add("script", "script_content", "suspicious_indicator" if ind else "confirmed_observation", sev, 0.45 + 0.1 * min(len(ind), 4),
           {"script_kind_basis": ident["basis"], "indicator_count": len(ind), "characters_scanned": len(text)},
           "Script-like content%s." % (" with %d suspicious construct(s)" % len(ind) if ind else " without matching suspicious constructs"),
           "Scripts can run code when opened; the constructs found are indicators, not proof of malicious behaviour" if ind else "A script file is present; its behaviour was not evaluated",
           [{"label": l, "basis": "observed"} for l, _ in ind], member=member,
           limits=["Pattern matching only; the script was not executed or emulated and strings assembled at run time are not resolved."]
           + (["Only the first %d bytes were scanned." % SCAN_BYTES] if len(data) > SCAN_BYTES else []))
    if len(data) > SCAN_BYTES:
        cx.budget.note("scan_truncated:%s" % _safe(name, 40))


# ---------------------------------------------------------------- PDF / OLE / RTF / PE
_PDF_TOKEN = re.compile(rb"/[A-Za-z0-9_#.+-]{1,60}")
_PDF_INTEREST = {"JavaScript": "JS", "JS": "JS", "OpenAction": "OpenAction", "AA": "AdditionalActions", "Launch": "Launch", "EmbeddedFile": "EmbeddedFile", "EmbeddedFiles": "EmbeddedFile",
                 "URI": "URI", "SubmitForm": "SubmitForm", "GoToR": "GoToR", "GoToE": "GoToE", "RichMedia": "RichMedia", "XFA": "XFA", "Encrypt": "Encrypt", "ObjStm": "ObjStm", "AcroForm": "AcroForm"}


def _pdf_forensics(cx, data, name):
    scan = bytes(data[:SCAN_BYTES])
    names, obf = Counter(), 0
    for m in _PDF_TOKEN.finditer(scan):
        tok = m.group(0)[1:].decode("latin-1")
        if "#" in tok:
            norm = re.sub(r"#([0-9A-Fa-f]{2})", lambda x: chr(int(x.group(1), 16)), tok)
            obf += 1 if norm in _PDF_INTEREST and norm != tok else 0
            tok = norm
        if tok in _PDF_INTEREST:
            names[_PDF_INTEREST[tok]] += 1
    trunc = len(data) > SCAN_BYTES
    limits = ["Static token scan only: nothing was rendered or executed.", "Actions inside compressed object streams are not visible to this scan."] + (["Only the first %d bytes were scanned." % SCAN_BYTES] if trunc else [])
    if trunc:
        cx.budget.note("scan_truncated:%s" % _safe(name, 40))
    ind = [{"label": "/%s present (%d)" % (k, v), "basis": "observed"} for k, v in sorted(names.items()) if k not in ("AcroForm", "URI", "ObjStm")]
    if obf:
        ind.append({"label": "%d PDF name(s) written with #xx escapes (name obfuscation)" % obf, "basis": "observed"})
    active = names.get("JS", 0) and (names.get("OpenAction", 0) or names.get("AdditionalActions", 0))
    sev = "high" if (active or names.get("Launch")) else "medium" if (names.get("JS") or names.get("EmbeddedFile") or names.get("SubmitForm") or names.get("GoToR") or names.get("RichMedia") or obf) else "info"
    if ind or names.get("URI"):
        cx.add("document", "pdf_active_content", "suspicious_indicator" if sev != "info" else "confirmed_observation", sev, 0.55 + 0.1 * min(len(ind), 3) + (0.1 if active else 0),
               {"pdf_names": dict(sorted(names.items())), "name_obfuscation": obf, "bytes_scanned": len(scan)},
               "PDF structure contains %s." % (", ".join("/%s" % k for k in sorted(names) if k not in ("AcroForm", "ObjStm")) or "link actions only"),
               "JavaScript, launch or embedded-file objects in a PDF are common in malicious documents but also in legitimate forms; this is an indicator, not a verdict", ind, limits=limits)
    if names.get("Encrypt"):
        cx.add("document", "pdf_encrypted", "unsupported_inspection", "low", 0, {"pdf_names": {"Encrypt": names["Encrypt"]}},
               "The PDF declares encryption (/Encrypt); content streams cannot be inspected.", "Inspection of this PDF is incomplete", limits=limits)
        cx.budget.note("unsupported:encrypted_pdf:%s" % _safe(name, 40))
    if bytes(data[:5]) != b"%PDF-":
        cx.add("document", "pdf_header_offset", "confirmed_observation", "low", 0.6, {}, "The %PDF- header is not at offset 0.", "Junk before the header is used to evade type checks", limits=limits)


def _ole_forensics(cx, data, name):
    scan = bytes(data[:SCAN_BYTES])
    u16 = lambda s: s.encode("utf-16-le")
    marks = [lbl for lbl, pats in (("VBA project storage", (b"_VBA_PROJECT", u16("_VBA_PROJECT"), b"VBA/", u16("VBA"))), ("macro storage", (u16("Macros"),)),
                                   ("auto-run macro name", (b"AutoOpen", b"Auto_Open", b"Document_Open", b"Workbook_Open", b"AutoExec")), ("shell/download call in macro text", (b"Shell(", b"URLDownloadToFile", b"CreateObject")))
             if any(p in scan for p in pats)]
    if len(data) > SCAN_BYTES:
        cx.budget.note("scan_truncated:%s" % _safe(name, 40))
    if marks:
        cx.add("document", "legacy_office_macro_indicator", "suspicious_indicator", "high" if len(marks) >= 3 else "medium", 0.5 + 0.1 * len(marks),
               {"markers": marks, "bytes_scanned": len(scan)}, "Legacy Office (OLE2) file contains %s." % ", ".join(marks),
               "Macro markers suggest embedded VBA; the macro was not extracted, decompressed or run", [{"label": m, "basis": "observed"} for m in marks],
               limits=["Marker search only; VBA streams are compressed and were not decoded."])


def _rtf_forensics(cx, data, name):
    scan = bytes(data[:SCAN_BYTES]).lower()
    marks = [m.decode() for m in (b"\\objdata", b"\\objemb", b"\\objupdate", b"\\*\\template", b"\\objautlink", b"\\mhtmltag") if m in scan]
    if marks:
        cx.add("document", "rtf_embedded_object", "suspicious_indicator", "high" if b"\\objdata" in scan else "medium", 0.65, {"control_words": marks},
               "RTF contains %s." % ", ".join(marks), "Embedded objects and remote templates in RTF are a known exploit/delivery vector; not a verdict",
               [{"label": m, "basis": "observed"} for m in marks], limits=["Object data was not decoded."])


def _pe_facts(data):
    try:
        off = int.from_bytes(data[0x3c:0x40], "little")
        if data[off:off + 4] != b"PE\x00\x00":
            return {}
        ch = int.from_bytes(data[off + 22:off + 24], "little")
        return {"machine": hex(int.from_bytes(data[off + 4:off + 6], "little")), "sections": int.from_bytes(data[off + 6:off + 8], "little"),
                "is_dll": bool(ch & 0x2000), "subsystem": int.from_bytes(data[off + 92:off + 94], "little") if len(data) >= off + 94 else None}
    except Exception:
        return {}


# ---------------------------------------------------------------- ZIP / OOXML
_REL = re.compile(rb"<Relationship\b[^>]*>", re.I)
_REL_ATTR = re.compile(rb"(\w+)\s*=\s*\"([^\"]{0,600})\"")


def _bad_member_name(n):
    parts = re.split(r"[\\/]", n)
    flags = []
    if ".." in parts:
        flags.append("path_traversal")
    if n.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", n):
        flags.append("absolute_path")
    if _CTRL.search(n) or _BIDI.search(n):
        flags.append("control_or_bidi_characters")
    if len(n) > 255:
        flags.append("very_long_name")
    return flags


def _read_member(zf, zi, limit, budget):
    """Bounded read of one member; returns (bytes|None, reason)."""
    if zi.flag_bits & 0x1:
        return None, "encrypted"
    if zi.file_size > limit:
        budget.note("member_over_read_limit")
        return None, "over_read_limit"
    try:
        with zf.open(zi) as fh:
            data = fh.read(limit + 1)
    except Exception as exc:
        return None, "read_error:" + type(exc).__name__
    if len(data) > limit:
        budget.note("member_over_read_limit")
        return None, "over_read_limit"
    if not budget.take(len(data)):
        return None, "decompression_budget"
    return data, "ok"


def _refine_zip(names, base):
    low = set(n.lower() for n in names)
    if "[content_types].xml" in low:
        if any(n.startswith("word/") for n in low):
            return "docx"
        if any(n.startswith("xl/") for n in low):
            return "xlsx"
        if any(n.startswith("ppt/") for n in low):
            return "pptx"
    if "androidmanifest.xml" in low and "classes.dex" in low:
        return "apk"
    if "meta-inf/manifest.mf" in low or any(n.endswith(".class") for n in low):
        return "jar"
    return base


def _zip_forensics(cx, data, name, depth, budget, path=None):
    """Metadata + bounded inspection of one ZIP held in memory. Returns an archive summary dict."""
    summ = {"depth": depth, "entries": 0, "entries_examined": 0, "declared_uncompressed_total": 0, "compressed_total": 0, "max_ratio": 0.0, "encrypted_entries": 0,
            "nested_archives": 0, "detected_type": "zip", "status": "inspected"}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:
        cx.add("archive", "malformed_archive", "confirmed_observation", "medium", 0.7, {"error": type(exc).__name__}, "The ZIP structure could not be parsed (%s)." % type(exc).__name__,
               "A damaged or deliberately malformed archive can evade scanners; contents were not inspected", member=path,
               limits=["Archive contents are unknown."])
        budget.note("unsupported:malformed_zip:%s" % _safe(path or name, 40))
        summ["status"] = "unsupported"
        return summ
    with zf:
        infos = zf.infolist()
        summ["entries"] = len(infos)
        if len(infos) > MAX_ENTRIES:
            budget.note("archive_entry_limit:%s" % _safe(path or name, 40))
            summ["status"] = "partial"
            cx.add("archive", "excessive_entries", "confirmed_observation", "medium", 0.7, {"entries": len(infos), "limit": MAX_ENTRIES},
                   "The archive declares %d entries; only the first %d were examined." % (len(infos), MAX_ENTRIES), "A very large entry count is used for resource exhaustion and to hide content", member=path,
                   limits=["Entries beyond the limit were not examined."])
        infos = infos[:MAX_ENTRIES]
        names = [zi.filename for zi in infos]
        summ["detected_type"] = _refine_zip(names, "zip")
        flagged, heads, nested_done = {"path_traversal": [], "absolute_path": [], "control_or_bidi_characters": [], "very_long_name": []}, 0, 0
        ratios, execs, enc, mism = [], [], [], []
        for zi in infos:
            summ["entries_examined"] += 1
            summ["declared_uncompressed_total"] += max(zi.file_size, 0)
            summ["compressed_total"] += max(zi.compress_size, 0)
            for f in _bad_member_name(zi.filename):
                flagged[f].append(zi.filename)
            if zi.flag_bits & 0x1:
                enc.append(zi.filename)
            if zi.file_size >= 1024 * 1024:
                ratio = zi.file_size / zi.compress_size if zi.compress_size else float("inf")
                summ["max_ratio"] = max(summ["max_ratio"], ratio if ratio != float("inf") else 1e12)
                if ratio >= RATIO_LIMIT:
                    ratios.append((zi.filename, zi.file_size, zi.compress_size))
            e = _ext(zi.filename)
            if e in _EXEC_EXT + _SCRIPT_EXT and not zi.filename.endswith("/"):
                execs.append(zi.filename)
            if zi.is_dir() or (zi.flag_bits & 0x1):
                continue
            ident = None
            if heads < MAX_HEAD_READS and zi.file_size > 0:
                heads += 1
                try:
                    with zf.open(zi) as fh:
                        h = fh.read(HEAD)
                    ident = identify(h, zi.filename)
                except Exception:
                    ident = None
            is_arch = e in _ARCH_EXT + tuple(_OOXML_EXT) or (ident and ident["family"] in ("archive", "archive_java", "office_ooxml") and ident["type"] in ("zip", "zip_jar_candidate", "jar", "docx", "xlsx", "pptx", "rar", "7z", "gzip", "cab"))
            if ident and ident["family"] in ("executable",) and e not in _EXEC_EXT:
                mism.append((zi.filename, ident["type"]))
            if is_arch:
                summ["nested_archives"] += 1
                if depth + 1 >= MAX_DEPTH:
                    budget.note("archive_depth_limit:%s" % _safe(path or name, 40))
                    summ["status"] = "partial"
                elif nested_done >= MAX_NESTED or budget.nested >= MAX_NESTED:
                    budget.note("nested_archive_limit")
                    summ["status"] = "partial"
                elif ident and ident["type"] in ("zip", "zip_jar_candidate", "jar", "docx", "xlsx", "pptx"):
                    sub, why = _read_member(zf, zi, MAX_MEMBER_READ, budget)
                    if sub is None:
                        summ["status"] = "partial"
                        cx.add("archive", "nested_archive_not_inspected", "unsupported_inspection", "low", 0, {"member": _safe(zi.filename, 120), "reason": why},
                               "Nested archive %s was not opened (%s)." % (_safe(zi.filename, 80), why), "Contents of this nested archive are unknown", member=(path or "") + "!" + zi.filename)
                    else:
                        nested_done += 1
                        budget.nested += 1
                        if len(sub) != zi.file_size:
                            mism.append((zi.filename, "declared %d actual %d" % (zi.file_size, len(sub))))
                        _inspect_bytes(cx, sub, zi.filename, "", depth + 1, budget, (path or "") + "!" + zi.filename if path else zi.filename, nested=True)
                else:
                    summ["status"] = "partial"
                    cx.add("archive", "nested_archive_unsupported", "unsupported_inspection", "low", 0, {"member": _safe(zi.filename, 120), "type": ident["type"] if ident else _ext(zi.filename)},
                           "Nested %s archive %s cannot be listed by this engine." % (ident["type"] if ident else _ext(zi.filename), _safe(zi.filename, 80)), "Contents of this nested archive are unknown",
                           member=(path or "") + "!" + zi.filename)
        _zip_findings(cx, summ, flagged, ratios, execs, enc, mism, path)
        if summ["detected_type"] in ("docx", "xlsx", "pptx"):
            _ooxml_forensics(cx, zf, infos, names, summ, budget, path, name)
    return summ


def _zip_findings(cx, summ, flagged, ratios, execs, enc, mism, path):
    for key, label in (("path_traversal", "path traversal (..) in member names"), ("absolute_path", "absolute paths in member names"), ("control_or_bidi_characters", "control/bidi characters in member names"),
                       ("very_long_name", "member names over 255 characters")):
        if flagged[key]:
            cx.add("archive", key, "confirmed_observation", "high" if key == "path_traversal" else "medium", 0.9, {"count": len(flagged[key]), "examples": [_safe(x, 100) for x in flagged[key][:5]]},
                   "Archive contains %s (%d member(s))." % (label, len(flagged[key])), "Such names can write outside the extraction folder when unpacked by a vulnerable tool (zip-slip); nothing was extracted here",
                   [{"label": label, "basis": "observed"}], member=path)
    if enc:
        cx.add("archive", "encrypted_entries", "confirmed_observation", "medium", 0.9, {"count": len(enc), "examples": [_safe(x, 100) for x in enc[:5]]},
               "%d archive member(s) are flagged as encrypted." % len(enc), "Encrypted members hide content from inspection and scanners; their contents are unknown",
               [{"label": "encryption flag set in member header", "basis": "observed"}], member=path, limits=["Encrypted members were not read."])
        summ["encrypted_entries"] = len(enc)
        summ["status"] = "partial" if summ["status"] == "inspected" else summ["status"]
        cx.budget.note("unsupported:encrypted_members:%s" % _safe(path or cx.att["filename"], 40))
    if ratios:
        cx.add("archive", "suspicious_compression_ratio", "suspicious_indicator", "high" if len(ratios) > 1 or ratios[0][1] > 100 * 1024 * 1024 else "medium", 0.65,
               {"members": [{"name": _safe(n, 100), "declared_size": s, "compressed_size": c} for n, s, c in ratios[:5]], "ratio_limit": RATIO_LIMIT},
               "%d member(s) declare an uncompressed/compressed ratio of at least %d:1." % (len(ratios), RATIO_LIMIT),
               "A very high ratio is characteristic of a decompression bomb (declared sizes are unverified header values)", [{"label": "declared ratio >= %d:1" % RATIO_LIMIT, "basis": "derived"}], member=path)
    if summ["declared_uncompressed_total"] > MAX_DECLARED_TOTAL:
        cx.add("archive", "declared_size_very_large", "suspicious_indicator", "medium", 0.6, {"declared_uncompressed_total": summ["declared_uncompressed_total"], "threshold": MAX_DECLARED_TOTAL},
               "The archive declares more than %d bytes uncompressed." % MAX_DECLARED_TOTAL, "Declared sizes come from headers and can be false; nothing was decompressed beyond the engine's limits", member=path)
    if execs:
        cx.add("archive", "executable_or_script_members", "suspicious_indicator", "high" if any(_ext(x) in _EXEC_EXT for x in execs) else "medium", 0.6,
               {"count": len(execs), "examples": [_safe(x, 100) for x in execs[:8]]}, "Archive contains %d member(s) with executable or script extensions." % len(execs),
               "Delivering executables inside archives is common for malware and for legitimate software; not a verdict", member=path)
    for n, what in mism[:10]:
        cx.add("archive", "member_type_or_size_mismatch", "confirmed_observation", "high" if "declared" not in what else "medium", 0.8, {"member": _safe(n, 120), "observed": _safe(what, 60)},
               "Member %s: %s." % (_safe(n, 80), "content begins with a %s signature although its extension is not executable" % what if "declared" not in what else what),
               "Disguised members or lying size headers are indicators of evasion", member=(path + "!" if path else "") + n, key=n)
    if summ["nested_archives"]:
        cx.add("archive", "nested_archives", "confirmed_observation", "low" if summ["nested_archives"] < 3 else "medium", 0.8, {"count": summ["nested_archives"], "depth": summ["depth"]},
               "Archive contains %d nested archive(s)." % summ["nested_archives"], "Nesting is used to evade scanners but is also normal for installers; not a verdict", member=path)


def _ooxml_forensics(cx, zf, infos, names, summ, budget, path, name):
    t = summ["detected_type"]
    low = {n.lower(): zi for n, zi in zip(names, infos)}
    macro = [n for n in names if n.lower().endswith("vbaproject.bin") or "/vbadata.xml" in n.lower()]
    ct_macro = False
    zi = low.get("[content_types].xml")
    if zi is not None:
        d, _ = _read_member(zf, zi, MAX_REL_BYTES, budget)
        ct_macro = bool(d) and (b"macroEnabled" in d or b"vbaProject" in d)
    ext = _ext(name if not path else path.split("!")[-1])
    if macro or ct_macro or ext in _MACRO_EXT:
        cx.add("document", "ooxml_macro", "confirmed_observation" if (macro or ct_macro) else "suspicious_indicator", "high" if macro else "medium", 0.9 if macro else 0.5,
               {"document_type": t, "vba_parts": [_safe(x, 80) for x in macro[:5]], "macro_content_type": ct_macro, "macro_extension": ext in _MACRO_EXT},
               "Macro-enabled Office package%s." % (" with a VBA project part" if macro else ""), "A VBA project is present; it was not extracted or run, and its behaviour is unknown",
               [{"label": "vbaProject.bin part present" if macro else "macro-enabled content type or extension", "basis": "observed"}], member=path, limits=["VBA code was not extracted or decoded."])
    emb = [n for n in names if re.search(r"/(?:embeddings|activex)/|oleobject", n, re.I) and not n.endswith("/")]
    if emb:
        cx.add("document", "ooxml_embedded_objects", "confirmed_observation", "medium", 0.8, {"count": len(emb), "examples": [_safe(x, 100) for x in emb[:6]]},
               "Office package contains %d embedded object / ActiveX part(s)." % len(emb), "Embedded objects can carry other files or code; they were not opened", member=path)
    rels = [(n, zi) for n, zi in zip(names, infos) if n.lower().endswith(".rels")]
    if len(rels) > MAX_RELS:
        budget.note("relationship_file_limit")
        summ["status"] = "partial"
    ext_rels = []
    for n, zi in rels[:MAX_RELS]:
        d, why = _read_member(zf, zi, MAX_REL_BYTES, budget)
        if d is None:
            summ["status"] = "partial"
            budget.note("relationship_unreadable:%s" % why)
            continue
        for m in _REL.finditer(d):
            at = {k.decode().lower(): v.decode("utf-8", "replace") for k, v in _REL_ATTR.findall(m.group(0))}
            if at.get("targetmode", "").lower() == "external":
                tgt = at.get("target", "")
                try:
                    u = urlsplit(tgt[:400])
                    scheme, host = u.scheme.lower(), (u.hostname or "")
                except ValueError:
                    scheme, host = "invalid", ""
                ext_rels.append({"relationship": _safe(at.get("type", "").rsplit("/", 1)[-1], 40), "scheme": _safe(scheme, 12), "host": _safe(host, 100), "part": _safe(n, 80)})
    if ext_rels:
        tmpl = any(r["relationship"].lower() in ("attachedtemplate", "oleobject", "frame", "externallink") for r in ext_rels)
        cx.add("document", "ooxml_external_relationships", "suspicious_indicator" if tmpl else "confirmed_observation", "high" if tmpl else "low", 0.7 if tmpl else 0.5,
               {"count": len(ext_rels), "relationships": ext_rels[:8]}, "Office package references %d external target(s) (host and scheme only recorded)." % len(ext_rels),
               "Remote templates and linked objects can fetch content when the document is opened; nothing was fetched here" if tmpl else "External hyperlinks and images are common; not a verdict",
               [{"label": "external %s -> %s" % (r["relationship"], r["host"] or r["scheme"]), "basis": "observed"} for r in ext_rels[:6]], member=path)


# ---------------------------------------------------------------- per-attachment dispatch
# ---------------------------------------------------------------- Phase 8.5: TAR / GZIP / TGZ content forensics
# Static, in-memory and bounded: member bytes are sliced out of the already-held archive bytes (no extraction API, no disk, no links followed),
# gzip is inflated with a hard output cap, every limit reached is recorded (partial result), nothing is executed or rendered.
_ARCHIVE_TYPES = ("zip", "zip_jar_candidate", "jar", "docx", "xlsx", "pptx", "apk", "tar", "gzip", "bzip2", "xz", "rar", "7z", "cab", "iso")
_HTML_EXT = (".html", ".htm", ".xhtml", ".svg", ".hta", ".mht")


def _gzip_name(data):
    """Original filename from the gzip header (FNAME), untrusted and bounded; None if absent or malformed."""
    try:
        if len(data) < 10 or bytes(data[:2]) != b"\x1f\x8b":
            return None
        flg, pos = data[3], 10
        if flg & 4:
            pos += 2 + int.from_bytes(data[pos:pos + 2], "little")
        if flg & 8:
            end = bytes(data[pos:pos + 300]).find(b"\0")
            return bytes(data[pos:pos + end]).decode("latin-1")[:255] if end >= 0 else None
    except Exception:
        pass
    return None


def _gunzip_bounded(data, limit):
    """(output, state, decompressobj): state complete | truncated | over_limit | corrupt. Output never exceeds `limit` bytes."""
    d = zlib.decompressobj(31)
    try:
        out = d.decompress(bytes(data), limit + 1)
    except zlib.error:
        # zlib's gzip mode also validates the CRC/ISIZE trailer and raises on a mismatch, discarding the output. A valid stream with a lying
        # trailer must still be inspected and reported, so retry on the raw deflate data and verify the trailer ourselves.
        return _gunzip_lenient(data, limit)
    if len(out) > limit:
        return out[:limit], "over_limit", d
    return out, ("complete" if d.eof else "truncated"), d


def _gzip_header_len(data):
    """Length of the gzip header (incl. FEXTRA/FNAME/FCOMMENT/FHCRC) or None if malformed. Bounded; reads nothing past the header."""
    try:
        if len(data) < 18 or bytes(data[:3]) != b"\x1f\x8b\x08":
            return None
        flg, pos = data[3], 10
        if flg & 4:
            pos += 2 + int.from_bytes(data[pos:pos + 2], "little")
        for bit in (8, 16):
            if flg & bit:
                end = bytes(data[pos:pos + 1024]).find(b"\0")
                if end < 0:
                    return None
                pos += end + 1
        if flg & 2:
            pos += 2
        return pos if pos <= len(data) else None
    except Exception:
        return None


def _gunzip_lenient(data, limit):
    """Raw-deflate retry used only after the strict gzip decode failed. Genuinely corrupt deflate data still returns 'corrupt'; a good stream
    with a wrong CRC32/ISIZE returns 'complete' with the declared trailer values in info.trailer. Output never exceeds `limit` bytes."""
    hdr = _gzip_header_len(data)
    if hdr is None:
        return None, "corrupt", None
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(bytes(data[hdr:]), limit + 1)
    except zlib.error:
        return None, "corrupt", None
    if len(out) > limit:
        return out[:limit], "over_limit", d
    tr = bytes(d.unused_data[:8]) if d.eof else b""
    if len(tr) < 8:
        return out, "truncated", d
    info = SimpleNamespace(unused_data=bytes(d.unused_data[8:]), trailer={"crc_ok": (zlib.crc32(out) & 0xFFFFFFFF) == int.from_bytes(tr[:4], "little"),
                                                                       "isize": int.from_bytes(tr[4:8], "little")})
    return out, "complete", info


def _base(name):
    return re.split(r"[\\/]", str(name))[-1] or str(name)


def _link_escapes(member_norm, target, hard):
    """True if a link target leaves the archive root (absolute or climbing above it), resolved lexically only; never followed."""
    if target.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", target):
        return True
    base = [] if hard else [p for p in member_norm.split("/")[:-1] if p]
    for part in re.split(r"[\\/]", target):
        if part in ("", "."):
            continue
        if part == "..":
            if not base:
                return True
            base.pop()
        else:
            base.append(part)
    return False


def _html_member(cx, base, data, path, budget):
    """Reuse the Phase 8.3 engine on an HTML-like archive member (bytes only; nothing rendered or executed)."""
    if _ext(base) not in _HTML_EXT:
        return
    r = _hs.analyze(parsed={"attachments": [{"filename": base, "size": len(data), "data": bytes(data)}]})
    fnd = [f for f in (r.get("findings") or []) if isinstance(f, dict)]
    if fnd:
        sev = r.get("max_severity") if r.get("max_severity") in SEVERITIES else "medium"
        cx.add("archive", "html_smuggling_in_member", "suspicious_indicator", sev, 0.6,
               {"finding_count": len(fnd), "categories": sorted({str(f.get("category")) for f in fnd})[:8], "subtypes": sorted({str(f.get("subtype")) for f in fnd})[:8]},
               "Archive member %s contains HTML/script constructs flagged by the HTML smuggling engine (%d finding(s))." % (_safe(base, 80), len(fnd)),
               "An indicator derived from static inspection of the member bytes; not a malware verdict", [{"label": "HTML smuggling engine findings in archive member", "basis": "derived"}],
               derived={"html_smuggling_status": r.get("status"), "html_smuggling_max_severity": r.get("max_severity")}, member=path, key=base)
    if r.get("incomplete"):
        budget.note("member_html_inspection_incomplete:%s" % _safe(base, 40))


def _tar_forensics(cx, data, name, depth, budget, path=None):
    """Bounded in-memory TAR inspection. Returns an archive summary dict (same keys as the ZIP summary where applicable)."""
    summ = {"depth": depth, "entries": 0, "entries_examined": 0, "declared_uncompressed_total": 0, "compressed_total": len(data), "max_ratio": 0.0, "encrypted_entries": 0,
            "nested_archives": 0, "links": 0, "member_reads": 0, "detected_type": "tar", "status": "inspected"}
    where = _safe(path or name, 40)

    def partial(limit_name):
        budget.note("%s:%s" % (limit_name, where))
        summ["status"] = "partial"

    try:
        tf = tarfile.open(fileobj=io.BytesIO(bytes(data)), mode="r:")      # uncompressed streams only; gzip is handled by _gzip_forensics
    except Exception as exc:
        cx.add("archive", "malformed_archive", "confirmed_observation", "medium", 0.7, {"error": type(exc).__name__}, "The TAR structure could not be parsed (%s)." % type(exc).__name__,
               "A damaged or deliberately malformed archive can evade scanners; contents were not inspected", member=path, limits=["Archive contents are unknown."])
        budget.note("unsupported:malformed_tar:%s" % where)
        summ["status"] = "unsupported"
        return summ
    flagged = {"path_traversal": [], "absolute_path": [], "control_or_bidi_characters": [], "very_long_name": []}
    execs, mism, seen, symlinks, links, link_bad, special, perm, size_bad, thru = [], [], {}, set(), [], [], [], [], [], []
    arch_used = reads = nested_done = 0
    malformed = False
    with tf:
        while True:
            if budget.expired():
                partial("attachment_time_limit")
                break
            try:
                ti = tf.next()
            except Exception as exc:
                malformed = True
                cx.add("archive", "malformed_archive", "confirmed_observation", "medium", 0.7, {"error": type(exc).__name__, "entries_before_error": summ["entries"]},
                       "The TAR stream became unreadable after %d member(s) (%s)." % (summ["entries"], type(exc).__name__),
                       "Truncated or malformed archives can hide later content; the remainder was not inspected", member=path, limits=["Members after the error were not examined."])
                partial("tar_stream_incomplete")
                break
            if ti is None:
                break
            summ["entries"] += 1
            if summ["entries"] > MAX_ARCHIVE_MEMBERS:
                partial("archive_member_limit")
                cx.add("archive", "excessive_entries", "confirmed_observation", "medium", 0.7, {"limit": MAX_ARCHIVE_MEMBERS},
                       "The archive has more than %d members; only the first %d were examined." % (MAX_ARCHIVE_MEMBERS, MAX_ARCHIVE_MEMBERS),
                       "A very large member count is used for resource exhaustion and to hide content", member=path, limits=["Members beyond the limit were not examined."])
                break
            summ["entries_examined"] += 1
            mname = ti.name
            mpath = (path + "!" if path else "") + mname
            norm = "/".join(p for p in re.split(r"[\\/]", mname) if p not in ("", "."))
            for f in _bad_member_name(mname):
                if f != "very_long_name":
                    flagged[f].append(mname)
            if len(mname) > MAX_NAME_CHARS:
                flagged["very_long_name"].append(mname)
            kind = "symlink" if ti.issym() else "hardlink" if ti.islnk() else "dir" if ti.isdir() else "special" if (ti.ischr() or ti.isblk() or ti.isfifo()) else "file"
            parts = norm.split("/")
            if any("/".join(parts[:i]).lower() in symlinks for i in range(1, len(parts))):
                thru.append(mname)
            seen.setdefault(norm.lower(), []).append((mname, kind, ti.size if kind == "file" else 0))
            if kind in ("symlink", "hardlink"):
                summ["links"] += 1
                links.append({"member": _safe(mname, 100), "type": kind, "target": _safe(ti.linkname, 100)})
                if _link_escapes(norm, ti.linkname, kind == "hardlink") or any(f in ("path_traversal", "absolute_path") for f in _bad_member_name(ti.linkname)):
                    link_bad.append({"member": _safe(mname, 100), "type": kind, "target": _safe(ti.linkname, 100)})
                if kind == "symlink":
                    symlinks.add(norm.lower())
            elif kind == "special":
                special.append((mname, "char" if ti.ischr() else "block" if ti.isblk() else "fifo"))
            if kind != "file":
                continue
            if ti.issparse():                       # GNU/PAX sparse member: content is never read or reconstructed; explicit gap, archive partial
                budget.note("sparse_member_not_inspected:%s" % _safe(mpath, 40))
                summ["status"] = "partial"
                cx.add("archive", "sparse_member_not_inspected", "unsupported_inspection", "low", 0, {"member": _safe(mname, 120), "logical_size": ti.size},
                       "Sparse TAR member %s was not inspected: its content was neither read nor reconstructed." % _safe(mname, 80),
                       "The content of this member is unknown; this is a gap, not a clean result", member=mpath, key=mname,
                       limits=["Sparse members are not supported; only the member header was examined."])
                continue
            summ["declared_uncompressed_total"] += max(ti.size, 0)
            if ti.mode & 0o6000:
                perm.append((mname, oct(ti.mode & 0o7777)))
            if ti.offset_data + ti.size > len(data):
                size_bad.append((mname, ti.size, max(0, len(data) - ti.offset_data)))
            if ti.size <= 0:                         # ordinary zero-length file: nothing to read
                continue
            e, bname = _ext(mname), _base(mname)
            if e in _EXEC_EXT + _SCRIPT_EXT:
                execs.append(mname)
            avail = max(0, min(ti.size, len(data) - ti.offset_data))
            take = min(avail, MAX_MEMBER_BYTES)
            if reads >= MAX_MEMBER_READS:
                partial("member_read_limit")
                continue
            if arch_used + take > MAX_ARCHIVE_DECOMPRESSED or not budget.take(take):
                partial("archive_decompressed_bytes_limit")
                continue
            reads += 1
            summ["member_reads"] = reads
            arch_used += take
            mb = bytes(data[ti.offset_data:ti.offset_data + take])
            ident = identify(mb[:HEAD], mname)
            if ident["family"] == "executable" and e not in _EXEC_EXT:
                mism.append((mname, ident["type"]))
            if avail > MAX_MEMBER_BYTES:
                partial("member_over_read_limit")
                _name_checks(cx, bname, ident, "", member=mpath)
                continue
            is_arch = ident["type"] in _ARCHIVE_TYPES or e in _ARCH_EXT
            if is_arch and depth + 1 >= MAX_DEPTH:
                partial("archive_depth_limit")
                _name_checks(cx, bname, ident, "", member=mpath)
                continue
            if is_arch and (nested_done >= MAX_NESTED or budget.nested >= MAX_NESTED):
                partial("nested_archive_limit")
                _name_checks(cx, bname, ident, "", member=mpath)
                continue
            if is_arch:
                nested_done += 1
                budget.nested += 1
                summ["nested_archives"] += 1
            _inspect_bytes(cx, mb, bname, "", depth + 1, budget, mpath, nested=True)
            _html_member(cx, bname, mb, mpath, budget)
    dup = {k: v for k, v in seen.items() if len(v) > 1}
    if dup:
        conflict = [k for k, v in dup.items() if len({t for _, t, _ in v}) > 1 or len({sz for _, _, sz in v}) > 1]
        cx.add("archive", "duplicate_member_paths", "confirmed_observation", "high" if conflict else "medium", 0.85,
               {"duplicate_paths": len(dup), "conflicting": len(conflict), "examples": [_safe(v[0][0], 100) for v in list(dup.values())[:5]]},
               "%d member path(s) appear more than once%s." % (len(dup), " with differing type or size" if conflict else ""),
               "Later members can silently overwrite earlier ones when unpacked; conflicting duplicates are used to show one thing to a scanner and another to the user", member=path)
    if links:
        cx.add("archive", "link_entries", "confirmed_observation", "medium", 0.85, {"count": len(links), "examples": links[:5]},
               "Archive contains %d symlink/hardlink member(s); links were recorded, never followed." % len(links), "Links can redirect writes outside the extraction folder when unpacked by a vulnerable tool", member=path)
    if link_bad:
        cx.add("archive", "link_target_escape", "confirmed_observation", "high", 0.9, {"count": len(link_bad), "examples": link_bad[:5]},
               "%d link member(s) point to an absolute path or outside the archive root." % len(link_bad), "A classic archive-extraction escape primitive; the target was not resolved or opened", member=path)
    if thru:
        cx.add("archive", "symlink_path_write", "confirmed_observation", "high", 0.9, {"count": len(thru), "examples": [_safe(x, 100) for x in thru[:5]]},
               "%d member path(s) pass through an earlier symlink member of the same archive." % len(thru), "Writing through a symlink can place files outside the extraction folder; nothing was extracted", member=path)
    if special:
        cx.add("archive", "special_file_member", "confirmed_observation", "medium", 0.85, {"count": len(special), "examples": [{"member": _safe(n, 100), "type": t} for n, t in special[:5]]},
               "Archive contains device or FIFO member(s).", "Special files are not expected in mail attachments", member=path)
    if perm:
        cx.add("archive", "setuid_setgid_member", "confirmed_observation", "medium", 0.85, {"count": len(perm), "examples": [{"member": _safe(n, 100), "mode": m} for n, m in perm[:5]]},
               "Archive contains %d member(s) with setuid/setgid permission bits." % len(perm), "Privilege bits in a delivered archive are unusual; the files were not unpacked", member=path)
    if size_bad:
        cx.add("archive", "declared_size_inconsistent", "confirmed_observation", "medium", 0.85,
               {"count": len(size_bad), "examples": [{"member": _safe(n, 100), "declared": d, "available": a} for n, d, a in size_bad[:5]]},
               "%d member(s) declare more bytes than the archive contains." % len(size_bad), "Declared sizes cannot be trusted; the archive is truncated or its headers are false", member=path)
        partial("declared_size_inconsistent")
    _zip_findings(cx, summ, flagged, [], execs, [], mism, path)
    return summ


def _gzip_forensics(cx, data, name, depth, budget, path=None):
    """Bounded gzip inspection: inflate to at most the per-archive/per-attachment cap, then inspect the result (TGZ -> TAR) in memory."""
    summ = {"depth": depth, "entries": None, "compressed_total": len(data), "declared_uncompressed_total": None, "max_ratio": 0.0, "nested_archives": 0,
            "detected_type": "gzip", "status": "inspected"}
    where = _safe(path or name, 40)
    if depth >= MAX_DEPTH:
        budget.note("archive_depth_limit:%s" % where)
        summ["status"] = "partial"
        return summ
    cap = min(MAX_ARCHIVE_DECOMPRESSED, MAX_TOTAL_DECOMPRESS - budget.decompressed)
    if cap <= 0 or budget.expired():
        budget.note("decompression_budget_limit" if cap <= 0 else "attachment_time_limit")
        summ["status"] = "partial"
        return summ
    out, state, d = _gunzip_bounded(data, cap)
    if state == "corrupt":
        cx.add("archive", "malformed_archive", "confirmed_observation", "medium", 0.7, {"error": "zlib_error"}, "The gzip stream is corrupt and could not be inflated.",
               "A damaged or deliberately malformed stream can evade scanners; contents were not inspected", member=path, limits=["Compressed content is unknown."])
        budget.note("unsupported:corrupt_gzip:%s" % where)
        summ["status"] = "unsupported"
        return summ
    budget.take(len(out))
    summ["declared_uncompressed_total"] = len(out)
    ratio = len(out) / max(len(data), 1)
    summ["max_ratio"] = round(ratio, 1)
    if state == "over_limit":
        budget.note("archive_decompressed_bytes_limit:%s" % where)
        summ["status"] = "partial"
        cx.add("archive", "decompression_limit_reached", "suspicious_indicator", "medium", 0.6, {"limit_bytes": cap, "compressed_bytes": len(data), "minimum_ratio": round(cap / max(len(data), 1), 1)},
               "Inflating the gzip stream reached the %d byte limit; the rest was not decompressed." % cap,
               "Either a very large legitimate file or a decompression bomb; the remainder was NOT inspected", [{"label": "output limit reached while inflating", "basis": "observed"}], member=path,
               limits=["Only the first %d decompressed bytes were inspected." % cap])
    elif state == "truncated":
        budget.note("gzip_stream_incomplete:%s" % where)
        summ["status"] = "partial"
        cx.add("archive", "truncated_gzip", "confirmed_observation", "medium", 0.8, {"decompressed_bytes": len(out)}, "The gzip stream ends before its end-of-stream marker.",
               "Truncated streams hide content; only the data before the break was inspected", member=path, limits=["Data after the truncation point does not exist or was not decodable."])
    if state != "over_limit" and len(out) >= 1024 * 1024 and ratio >= RATIO_LIMIT:
        cx.add("archive", "suspicious_compression_ratio", "suspicious_indicator", "high" if ratio >= 10 * RATIO_LIMIT else "medium", 0.65,
               {"compressed_bytes": len(data), "decompressed_bytes": len(out), "ratio": round(ratio, 1), "ratio_limit": RATIO_LIMIT},
               "The gzip stream inflates by %.0f:1 (limit %d:1)." % (ratio, RATIO_LIMIT), "A very high ratio is characteristic of a decompression bomb", [{"label": "ratio >= %d:1" % RATIO_LIMIT, "basis": "derived"}], member=path)
    if state == "complete" and getattr(d, "unused_data", b""):
        summ["status"] = "partial"
        budget.note("gzip_trailing_data_not_inspected:%s" % where)
        cx.add("archive", "gzip_trailing_data", "suspicious_indicator", "medium", 0.7, {"trailing_bytes": len(d.unused_data)},
               "%d byte(s) follow the end of the gzip stream (another member or appended data)." % len(d.unused_data),
               "Appended data or extra gzip members can hide content; the trailing bytes were NOT inspected", member=path, limits=["Trailing bytes were not decompressed or analysed."])
    if state == "complete" and getattr(d, "trailer", None):          # strict decode rejected the trailer; values come from the lenient retry
        tr = d.trailer
        if tr["isize"] != (len(out) & 0xFFFFFFFF):
            cx.add("archive", "declared_size_inconsistent", "confirmed_observation", "medium", 0.85, {"declared_isize": tr["isize"], "observed": len(out)},
                   "The gzip trailer size does not match the inflated length.", "Declared sizes cannot be trusted; the stream itself was inflated and inspected", member=path)
        if not tr["crc_ok"]:
            cx.add("archive", "gzip_checksum_mismatch", "confirmed_observation", "medium", 0.85, {"observed_length": len(out)},
                   "The gzip CRC-32 trailer does not match the inflated data.", "A bad checksum means the stream was altered or is damaged; the data was still inspected", member=path)
    elif state == "complete" and len(data) >= 4 and (len(out) & 0xFFFFFFFF) != int.from_bytes(data[-4:], "little"):
        cx.add("archive", "declared_size_inconsistent", "confirmed_observation", "medium", 0.85, {"declared_isize": int.from_bytes(data[-4:], "little"), "observed": len(out)},
               "The gzip trailer size does not match the inflated length.", "Declared sizes cannot be trusted", member=path)
    gname = _gzip_name(data)
    if gname:
        fl = [f for f in _bad_member_name(gname) if f != "very_long_name"]
        if fl:
            cx.add("archive", "gzip_original_name_suspicious", "confirmed_observation", "medium", 0.8, {"original_name": _safe(gname, 100), "flags": fl},
                   "The gzip header's original filename contains %s." % ", ".join(fl), "Header names are untrusted; nothing was written to disk", member=path)
    if not out:
        return summ
    low = str(name).lower()
    inner = _base(gname) if gname and not [f for f in _bad_member_name(gname)] else (name[:-3] if low.endswith(".gz") else name[:-4] + ".tar" if low.endswith(".tgz") else name + ".out")
    inner = _base(inner) or "decompressed"
    itype = identify(out[:HEAD], inner)["type"]
    ipath = (path + "!" if path else "") + inner
    ident, extra = _inspect_bytes(cx, out, inner, "", depth + 1 if itype == "gzip" else depth, budget, ipath, nested=True)
    summ["inner_type"] = ident["type"]
    inner_ar = extra.get("archive") if isinstance(extra.get("archive"), dict) else {}
    summ["entries"] = inner_ar.get("entries")
    if inner_ar.get("status") in ("partial", "unsupported") and summ["status"] == "inspected":
        summ["status"] = inner_ar["status"]
    summ["nested_archives"] += inner_ar.get("nested_archives", 0) or 0
    _html_member(cx, inner, out, ipath, budget)
    return summ


# ---------------------------------------------------------------- Phase 8.6: BZIP2 / XZ stream forensics
# Same model as GZIP: structural identification, in-memory decompression with a hard per-call output cap (never an unbounded call), every limit
# recorded, nothing written to disk, executed or rendered. Output of a stream that fails to decode is discarded (no recovery); stdlib bz2/lzma
# cannot tell a checksum failure from other corruption, so both are reported as a corrupt, uninspected stream.
_STEP = 1024 * 1024                                  # decoder output granularity; the deadline is checked between steps
_IN_STEP = 64 * 1024                                 # compressed input fed per decoder call (bounds input-heavy, output-light work per step)
_XZ_MEMLIMIT = 64 * 1024 * 1024                      # decoder dictionary/memory ceiling (an XZ header can request far more than the output cap)
_XZ_MAGIC = b"\xfd7zXZ\x00"
_BZ_NEXT_MAGICS = (b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90")      # first block header / end-of-stream marker
_COMPRESSED_TYPES = ("gzip", "bzip2", "xz")
_WRAP = {"bzip2": {"label": "BZIP2", "ext": (".bz2",), "tar_ext": (".tbz2", ".tbz")}, "xz": {"label": "XZ", "ext": (".xz",), "tar_ext": (".txz",)}}


def _decompress_bounded(kind, data, limit, budget):
    """(output, state, tail). state: complete | truncated | over_limit | corrupt | memory_limit | time_limit | stalled.
    Every decoder call carries max_length and at most _IN_STEP input bytes, so output never exceeds limit + 1 bytes and the deadline is checked at least every
    _STEP output / _IN_STEP input bytes. Output of corrupt/stalled/limit-by-memory/time streams is
    discarded (b'') because it cannot be trusted. `tail` is the unused input after a complete first stream."""
    try:
        dec = bz2.BZ2Decompressor() if kind == "bzip2" else lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=_XZ_MEMLIMIT)
    except Exception:
        return b"", "corrupt", b""
    out, src, pos, idle = bytearray(), (data if isinstance(data, bytes) else bytes(data)), 0, 0
    while True:
        if dec.needs_input and pos >= len(src):
            return bytes(out), "truncated", b""
        if budget.expired():
            return b"", "time_limit", b""
        piece = b""
        if dec.needs_input:                                  # feed compressed input in slices so one call never has unbounded input work either
            piece = src[pos:pos + _IN_STEP]
            pos += len(piece)
        try:
            chunk = dec.decompress(piece, min(_STEP, limit + 1 - len(out)))
        except MemoryError:
            return b"", "memory_limit", b""
        except lzma.LZMAError as exc:
            return b"", ("memory_limit" if "memory" in str(exc).lower() else "corrupt"), b""
        except (OSError, ValueError, EOFError):
            return b"", "corrupt", b""
        out += chunk
        if len(out) > limit:
            return bytes(out[:limit]), "over_limit", b""
        if dec.eof:
            return bytes(out), "complete", bytes(dec.unused_data) + src[pos:]
        idle = 0 if (chunk or piece) else idle + 1
        if idle > 8:
            return b"", "stalled", b""


def _next_stream(kind, tail):
    """True if the bytes after the first stream begin another structurally valid stream header (concatenated stream); else plain trailing data."""
    if kind == "bzip2":
        t = bytes(tail[:10])
        return len(t) == 10 and t[:3] == b"BZh" and t[3:4] in (b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9") and t[4:10] in _BZ_NEXT_MAGICS
    return bytes(tail[:4096]).lstrip(b"\0")[:6] == _XZ_MAGIC


def _wrapped_name(name, kind):
    n, low = str(name), str(name).lower()
    for e in _WRAP[kind]["tar_ext"]:
        if low.endswith(e):
            return _base(n[:-len(e)] + ".tar") or "decompressed"
    for e in _WRAP[kind]["ext"]:
        if low.endswith(e) and len(n) > len(e):
            return _base(n[:-len(e)]) or "decompressed"
    return _base(n + ".out") or "decompressed"


def _compressed_forensics(cx, data, name, depth, budget, path, kind):
    """Bounded BZIP2/XZ inspection: decompress to at most the per-archive/per-attachment cap, then inspect the result (TAR, ZIP, PDF, script, HTML) in memory."""
    label = _WRAP[kind]["label"]
    summ = {"depth": depth, "entries": None, "compressed_total": len(data), "declared_uncompressed_total": None, "max_ratio": 0.0, "nested_archives": 0,
            "detected_type": kind, "status": "inspected"}
    where = _safe(path or name, 40)
    if depth >= MAX_DEPTH:
        budget.note("archive_depth_limit:%s" % where)
        summ["status"] = "partial"
        return summ
    cap = min(MAX_ARCHIVE_DECOMPRESSED, MAX_TOTAL_DECOMPRESS - budget.decompressed)
    if cap <= 0 or budget.expired():
        budget.note("decompression_budget_limit" if cap <= 0 else "attachment_time_limit")
        summ["status"] = "partial"
        return summ
    out, state, tail = _decompress_bounded(kind, data, cap, budget)
    if state in ("corrupt", "stalled"):
        cx.add("archive", "malformed_archive", "confirmed_observation", "medium", 0.7, {"format": kind, "error": "decode_error"},
               "The %s stream is invalid, truncated mid-structure, corrupt or failed its integrity check and could not be decompressed." % label,
               "A damaged or deliberately malformed stream can evade scanners; contents were not inspected and no recovery was attempted", member=path,
               limits=["Compressed content is unknown; output of an untrustworthy stream is discarded."])
        budget.note("unsupported:corrupt_%s:%s" % (kind, where))
        summ["status"] = "unsupported"
        return summ
    if state == "memory_limit":
        cx.add("archive", "decompression_limit_reached", "suspicious_indicator", "medium", 0.6, {"limit": "decoder_memory", "limit_bytes": _XZ_MEMLIMIT, "compressed_bytes": len(data)},
               "The %s decoder would need more than %d bytes of memory; the stream was not decompressed." % (label, _XZ_MEMLIMIT),
               "A very large decoder dictionary is a resource-exhaustion technique; the content was NOT inspected", [{"label": "decoder memory limit reached", "basis": "observed"}], member=path,
               limits=["Compressed content was not inspected."])
        budget.note("%s_memory_limit:%s" % (kind, where))
        summ["status"] = "partial"
        return summ
    if state == "time_limit":
        budget.note("attachment_time_limit")
        summ["status"] = "partial"
        return summ
    budget.take(len(out))
    summ["declared_uncompressed_total"] = len(out)
    ratio = len(out) / max(len(data), 1)
    summ["max_ratio"] = round(ratio, 1)
    if state == "over_limit":
        budget.note("archive_decompressed_bytes_limit:%s" % where)
        summ["status"] = "partial"
        cx.add("archive", "decompression_limit_reached", "suspicious_indicator", "medium", 0.6, {"limit_bytes": cap, "compressed_bytes": len(data), "minimum_ratio": round(cap / max(len(data), 1), 1)},
               "Decompressing the %s stream reached the %d byte limit; the rest was not decompressed." % (label, cap),
               "Either a very large legitimate file or a decompression bomb; the remainder was NOT inspected", [{"label": "output limit reached while decompressing", "basis": "observed"}], member=path,
               limits=["Only the first %d decompressed bytes were inspected." % cap])
    elif state == "truncated":
        budget.note("%s_stream_incomplete:%s" % (kind, where))
        summ["status"] = "partial"
        cx.add("archive", "truncated_" + kind, "confirmed_observation", "medium", 0.8, {"decompressed_bytes": len(out)}, "The %s stream ends before its end-of-stream marker." % label,
               "Truncated streams hide content; only the unverified data before the break was inspected", member=path, limits=["Data after the truncation point does not exist or was not decodable."])
    if state != "over_limit" and len(out) >= 1024 * 1024 and ratio >= RATIO_LIMIT:
        cx.add("archive", "suspicious_compression_ratio", "suspicious_indicator", "high" if ratio >= 10 * RATIO_LIMIT else "medium", 0.65,
               {"compressed_bytes": len(data), "decompressed_bytes": len(out), "ratio": round(ratio, 1), "ratio_limit": RATIO_LIMIT},
               "The %s stream decompresses by %.0f:1 (limit %d:1)." % (label, ratio, RATIO_LIMIT), "A very high ratio is characteristic of a decompression bomb", [{"label": "ratio >= %d:1" % RATIO_LIMIT, "basis": "derived"}], member=path)
    if state == "complete" and tail:
        conc = _next_stream(kind, tail)
        sub = kind + ("_concatenated_stream" if conc else "_trailing_data")
        summ["status"] = "partial"
        budget.note("%s_not_inspected:%s" % (sub, where))
        cx.add("archive", sub, "suspicious_indicator", "medium", 0.7, {"trailing_bytes": len(tail), "next_stream_header": bool(conc)},
               "%d byte(s) follow the end of the first %s stream (%s)." % (len(tail), label, "a further concatenated stream" if conc else "appended data"),
               "Extra streams or appended data can hide content; the bytes after the first stream were NOT decompressed or analysed", member=path,
               limits=["Only the first stream was inspected; bytes after it were not decompressed or analysed."])
    if not out:
        return summ
    inner = _wrapped_name(name, kind)
    ident0 = identify(out[:HEAD], inner)
    ipath = (path + "!" if path else "") + inner
    wrapped = ident0["type"] in _COMPRESSED_TYPES
    if wrapped:
        if budget.nested >= MAX_NESTED:
            budget.note("nested_archive_limit:%s" % where)
            summ["status"] = "partial"
            _name_checks(cx, inner, ident0, "", member=ipath)
            return summ
        budget.nested += 1
        summ["nested_archives"] += 1
    ident, extra = _inspect_bytes(cx, out, inner, "", depth + 1 if wrapped else depth, budget, ipath, nested=True)
    summ["inner_type"] = ident["type"]
    inner_ar = extra.get("archive") if isinstance(extra.get("archive"), dict) else {}
    summ["entries"] = inner_ar.get("entries")
    if inner_ar.get("status") in ("partial", "unsupported") and summ["status"] == "inspected":
        summ["status"] = inner_ar["status"]
    summ["nested_archives"] += inner_ar.get("nested_archives", 0) or 0
    _html_member(cx, inner, out, ipath, budget)
    return summ


def _inspect_bytes(cx, data, name, ctype, depth, budget, path=None, nested=False):
    ident = identify(data, name)
    if nested:
        _name_checks(cx, name.rsplit("/", 1)[-1], ident, ctype, member=path)
    ctyp = ident["type"]
    reject = _zip_preflight(data)
    rej_extra = {}
    if reject:
        _preflight_finding(cx, reject, name, path, budget)
        rej_extra = {"archive": {"depth": depth, "entries": None, "status": "unsupported", "detected_type": ctyp, "preflight_rejected": _safe(reject, 120)}}
    if not reject:
        hidden = _hidden_zip_after_file(data, ident)
        if hidden:
            _hidden_zip_finding(cx, hidden, name, path, budget)
            reject = "hidden ZIP appended after %s content" % ident["type"]
            rej_extra = {"archive": {"depth": depth, "entries": None, "status": "unsupported", "detected_type": ctyp, "preflight_rejected": _safe(reject, 120)}}
    if ctyp in ("zip", "zip_jar_candidate"):
        if reject:
            return ident, rej_extra                  # AF skips its own _zip_forensics(): contents not inspected, result partial
        summ = _zip_forensics(cx, data, name, depth, budget, path)
        ident["type"] = summ["detected_type"] if summ["detected_type"] != "zip" or ctyp == "zip" else ctyp
        ident["family"] = _TYPE_FAMILY.get(ident["type"], ident["family"])
        return ident, {"archive": summ}
    if ctyp == "pdf":
        _pdf_forensics(cx, data, name)
    elif ctyp == "ole2":
        _ole_forensics(cx, data, name)
    elif ctyp == "rtf":
        _rtf_forensics(cx, data, name)
    elif ctyp == "script":
        _script_forensics(cx, data, name, ident, path)
    elif ctyp == "tar":
        return ident, {**rej_extra, "archive": _tar_forensics(cx, data, name, depth, budget, path)}
    elif ctyp == "gzip":
        return ident, {**rej_extra, "archive": _gzip_forensics(cx, data, name, depth, budget, path)}
    elif ctyp in ("bzip2", "xz"):
        return ident, {**rej_extra, "archive": _compressed_forensics(cx, data, name, depth, budget, path, ctyp)}
    elif ctyp in ("rar", "7z", "cab", "iso"):
        budget.note("unsupported:%s_contents:%s" % (ctyp, _safe(path or name, 40)))
        cx.add("archive", "unsupported_archive_format", "unsupported_inspection", "low", 0, {"detected_type": ctyp, "signature_basis": ident["basis"]},
               "%s archives are identified by structure but their contents were NOT inspected by this engine." % ctyp.upper(), "Contents were not inspected and are unknown; this is a gap, not a clean result", member=path,
               limits=["No entry listing, encryption check or nested inspection for this format (no standard-library parser; optional third-party parsers are not used)."])
        return ident, {"archive": {"status": "unsupported", "detected_type": ctyp}}
    elif ctyp in ("pe", "mz_unverified"):
        facts = _pe_facts(data)
        return ident, {**rej_extra, "executable": facts}
    return ident, dict(rej_extra)


def _declared_types(raw):
    """[(filename, content_type)] from a bounded MIME walk (headers only; payloads are not decoded)."""
    out = []
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 100 * 1024 * 1024:
        return out
    try:
        msg = message_from_bytes(bytes(raw), policy=policy.compat32)
        for n, part in enumerate(msg.walk()):
            if n >= 1000:
                break
            try:
                fn = part.get_filename()
                if fn and not part.is_multipart():
                    out.append((str(fn)[:255], part.get_content_type()))
            except Exception:
                continue
    except Exception:
        pass
    return out


def _inspect_attachment(i, a, ctype, findings, budget):
    name = str(a.get("filename") or "")[:255]
    data = a.get("data") if isinstance(a.get("data"), (bytes, bytearray)) else b""
    att = {"_index": i, "attachment_id": "ATT%d" % (i + 1), "filename": _safe(name, 200), "declared_mime": _safe(ctype, 80) or None, "declared_extension": _ext(name) or None,
           "size": a.get("size") if isinstance(a.get("size"), int) else len(data), "sha256": None, "detected_type": None, "detected_family": None, "status": "inspected", "reasons": []}
    cx = _Ctx(att, findings, budget)
    if a.get("skipped") or not data:
        att["status"] = "skipped" if a.get("skipped") else "empty"
        att["reasons"].append(str(a.get("skipped") or "no content"))
        if a.get("skipped"):
            budget.note("attachment_not_inspected:%s:%s" % (_safe(name, 40), _safe(a.get("skipped"), 30)))
            cx.add("attachment", "attachment_not_inspected", "unsupported_inspection", "low", 0, {"reason": _safe(a.get("skipped"), 40), "size": att["size"]},
                   "The attachment was not inspected (%s)." % _safe(a.get("skipped"), 40), "Its content is unknown; this is a gap, not a clean result")
        _name_checks(cx, name, {"type": "unknown", "family": None, "basis": "content unavailable"}, ctype)
        return att
    if len(data) > MAX_ATTACH_BYTES:
        att["status"] = "skipped"
        budget.note("attachment_too_large:%s" % _safe(name, 40))
        cx.add("attachment", "attachment_not_inspected", "unsupported_inspection", "low", 0, {"reason": "attachment_too_large", "size": len(data)},
               "The attachment exceeds the %d byte inspection limit." % MAX_ATTACH_BYTES, "Its content is unknown; this is a gap, not a clean result")
        return att
    att["sha256"] = hashlib.sha256(data).hexdigest()
    ident, extra = _inspect_bytes(cx, data, name, ctype, 0, budget)
    att.update(detected_type=ident["type"], detected_family=ident["family"], signature_basis=ident["basis"])
    att.update(extra)
    cx.att = att
    _name_checks(cx, name, ident, ctype)
    if ident["type"] == "unknown":
        att["reasons"].append("no known signature; identified only")
    ar = att.get("archive")
    if isinstance(ar, dict) and ar.get("status") in ("partial", "unsupported"):
        att["status"] = ar["status"]
    return att


_RANK = {"filename": 0, "type_validation": 1, "executable": 2, "archive": 3, "document": 4, "script": 5, "attachment": 6}


def failure_result(reason):
    r = _empty("failed")
    r.update(incomplete=True, error=_safe(reason, 60), limitations=["Attachment forensics failed (%s); this is a gap, not a clean result." % _safe(reason, 60)])
    return r


def _empty(status="not_applicable"):
    return {"status": status, "version": ENGINE_VERSION, "analyzed_utc": _now(), "incomplete": False, "limits_hit": [], "attachments_examined": 0, "attachments": [],
            "findings": [], "finding_count": 0, "max_severity": None, "limitations": [], "limits": {k: v["effective"] for k, v in _LIMITS.items()},
            "limit_adjustments": list(LIMIT_ADJUSTMENTS), "error": None}


_LIMITATIONS = [
    "Static inspection only: attachments were never executed, opened by an application, rendered, extracted to disk or fetched; macros, scripts and document actions were not run.",
    "A byte signature or heuristic is an observation or indicator, not a malware verdict; this engine does not detect malware.",
    "Supported container inspection: ZIP (incl. OOXML/JAR), PDF token scan, legacy Office/RTF markers, script heuristics. RAR, 7z, CAB and ISO are identified by structure only (contents not inspected, result partial); TAR, GZIP, TGZ, BZIP2, XZ and TAR wrapped in them (TBZ/TBZ2/TXZ) are inspected in memory within the stated limits (concatenated streams and trailing bytes are reported, not inspected); encrypted content, compressed PDF object streams and VBA code are not decoded.",
    "Declared archive sizes and ratios are header values and can be false; nested archives are opened only within the stated limits.",
    "No findings means nothing suspicious was found in what could be inspected; unsupported or truncated inspection makes the result partial and is never a clean result.",
]


def analyze(raw=None, parsed=None):
    """Never raises. Returns the result stored at result["attachment_forensics"]."""
    try:
        return _analyze(raw, parsed)
    except Exception as exc:
        return failure_result(type(exc).__name__)


def _analyze(raw, parsed):
    res = _empty()
    atts = parsed.get("attachments") if isinstance(parsed, dict) else None
    atts = [a for a in atts if isinstance(a, dict)] if isinstance(atts, list) else []
    if not atts:
        return res
    types, used = _declared_types(raw), set()
    findings, summaries, budget = [], [], _Budget()
    for i, a in enumerate(atts[:MAX_ATTACHMENTS]):
        if a.get("skipped") == "attachment_count_limit":
            budget.note("attachment_count_limit_in_parser")
            continue
        ctype = ""
        for k, (fn, ct) in enumerate(types):
            if k not in used and fn == str(a.get("filename") or "")[:255]:
                used.add(k)
                ctype = ct
                break
        before = len(findings)
        budget.decompressed, budget.nested = 0, 0          # decompression and nesting budgets apply per attachment
        budget.deadline = time.monotonic() + MAX_SECONDS   # wall-clock budget per attachment
        try:
            summ = _inspect_attachment(i, a, ctype, findings, budget)
        except Exception as exc:
            summ = {"_index": i, "attachment_id": "ATT%d" % (i + 1), "filename": _safe(a.get("filename"), 200), "status": "failed", "reasons": [type(exc).__name__], "sha256": None}
            budget.note("attachment_inspection_failed:ATT%d:%s" % (i + 1, type(exc).__name__))
        summ["findings"] = len(findings) - before
        summaries.append(summ)
    if len(atts) > MAX_ATTACHMENTS:
        budget.note("attachment_limit")
    uniq = {}
    for f in findings:
        uniq.setdefault(f["_key"], f)
    ranked = sorted(uniq.values(), key=lambda f: (-SEVERITIES.index(f["severity"]), f["_idx"], _RANK.get(f["category"], 9), f["subtype"], f["member_path"] or ""))[:MAX_FINDINGS]
    if len(uniq) > MAX_FINDINGS:
        budget.note("findings_limit")
    ordered = sorted(ranked, key=lambda f: (f["_idx"], _RANK.get(f["category"], 9), f["subtype"], f["member_path"] or "", str(f["_key"][4])))
    ts = _now()
    by_idx = {s["_index"]: s for s in summaries}
    for n, f in enumerate(ordered, 1):
        sm = by_idx.get(f["_idx"], {})
        f["attachment"] = {k: sm.get(k) for k in ("attachment_id", "filename", "declared_mime", "size", "sha256", "detected_type")}
        f["evidence_id"] = f["finding_id"] = "AF%d" % n
        f["observed_utc"] = ts
        f["provenance"] = {"module": SOURCE_MODULE, "version": ENGINE_VERSION, "method": "static_bounded_inspection", "executed_content": False, "extracted_to_disk": False, "network_used": False}
        f["inferred"].update(assessment=f["subtype"], severity=f["severity"], classification=f["classification"], confidence=f["confidence"], confidence_score=f["confidence_score"],
                             basis="rule-based heuristic over observed and derived evidence; not a malware verdict")
        for k in ("_key", "_idx"):
            f.pop(k, None)
    for s in summaries:
        s.pop("_index", None)
    res.update(findings=ordered, finding_count=len(ordered), attachments=summaries, attachments_examined=len(summaries),
               max_severity=max((f["severity"] for f in ordered), key=SEVERITIES.index) if ordered else None)
    unsupported = [s for s in summaries if s.get("status") in ("skipped", "unsupported", "failed")]
    res["limits_hit"] = list(dict.fromkeys(budget.limits))
    res["limitations"] = list(_LIMITATIONS)
    res["incomplete"] = bool(res["limits_hit"] or unsupported or any(s.get("status") == "partial" for s in summaries))
    res["status"] = "partial" if res["incomplete"] else "ok"
    return res
