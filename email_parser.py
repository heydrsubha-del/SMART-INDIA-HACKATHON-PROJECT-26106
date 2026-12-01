"""Module 2 (part 1): parse a raw .eml file into structured evidence.

Uses Python's standard-library `email` package, so RFC 5322 edge cases
(folded headers, MIME multipart, encoded words) are handled for us.

The important forensic step is the Received chain: mail servers PREPEND their
Received header, so the LAST one in the file is the oldest hop - closest to the
true sender. We walk it oldest-first and take the first public IP as the origin.

Standalone:  python email_parser.py samples/phishing_credential.eml
"""
import html
import ipaddress
import os
import re
from email import message_from_bytes, policy
from email.utils import getaddresses, parseaddr

# Resource limits (override via env). Oversized input is rejected; excess parts/attachments/hops are skipped.
def _env_int(name, default):
    try:
        return max(1, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


MAX_MESSAGE_BYTES = _env_int("SIH26106_MAX_MESSAGE_BYTES", 25 * 1024 * 1024)
MAX_ATTACHMENTS = _env_int("SIH26106_MAX_ATTACHMENTS", 25)
MAX_ATTACHMENT_BYTES = _env_int("SIH26106_MAX_ATTACHMENT_BYTES", 15 * 1024 * 1024)
MAX_TOTAL_ATTACHMENT_BYTES = _env_int("SIH26106_MAX_TOTAL_ATTACHMENT_BYTES", 40 * 1024 * 1024)
MAX_MIME_PARTS = _env_int("SIH26106_MAX_MIME_PARTS", 200)
MAX_RECEIVED_HOPS = 100
MAX_BODY_CHARS = 1_000_000
MAX_HTML_LINKS = 500


class EmailRejectedError(ValueError):
    """Input refused for safety (too large, too deeply nested, wrong type). Callers must treat it as a clean failure."""


class EmailTooLargeError(EmailRejectedError):
    """Raised when raw input exceeds MAX_MESSAGE_BYTES."""


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TAG_RE = re.compile(r"<[^>]+>")
SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b.*?</\1>", re.S | re.I)


def is_public_ip(text):
    """True only for globally routable IPv4 - filters out internal relay hops."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def domain_of(addr):
    """'Bob <b@Example.COM>' -> 'example.com'; '' when there is no domain."""
    email_addr = parseaddr(addr or "")[1]
    return email_addr.rsplit("@", 1)[-1].strip().lower() if "@" in email_addr else ""


def _html_to_text(raw):
    """Crude but dependency-free HTML -> text for body analysis."""
    txt = SCRIPT_STYLE_RE.sub(" ", raw)
    txt = re.sub(r"<br\s*/?>|</p>|</div>|</tr>", "\n", txt, flags=re.I)
    txt = TAG_RE.sub(" ", txt)
    return re.sub(r"[ \t]{2,}", " ", html.unescape(txt))


def _extract_body(msg):
    """Best-effort plain text of the message, whatever the MIME shape."""
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        if part is not None:
            content = part.get_content()
            content = content[:MAX_BODY_CHARS]
            if part.get_content_subtype() == "html":
                return _html_to_text(content)
            return content
    except Exception:
        pass

    # Fallback for malformed messages the modern API refuses to walk.
    chunks = []
    for n, part in enumerate(_walk_limited(msg)):
        if n >= MAX_MIME_PARTS or sum(map(len, chunks)) > MAX_BODY_CHARS:
            break
        if part.get_content_maintype() != "text":
            continue
        try:
            payload = part.get_payload(decode=True)
            text = (payload.decode(part.get_content_charset() or "utf-8",
                                   errors="replace")
                    if payload else str(part.get_payload()))
            chunks.append(_html_to_text(text)
                          if part.get_content_subtype() == "html" else text)
        except Exception:
            continue
    return "\n".join(chunks)[:MAX_BODY_CHARS]


def _walk_limited(msg):
    """msg.walk() capped at MAX_MIME_PARTS; never raises (deep nesting / malformed MIME)."""
    try:
        for n, part in enumerate(msg.walk()):
            if n >= MAX_MIME_PARTS:
                return
            yield part
    except Exception:
        return


_A_HREF_RE = re.compile(
    r"<a\b[^>]*?\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a\s*>", re.I | re.S)


def _html_links(msg):
    """Real <a href> destinations from EVERY text/html part (even when a text/plain part is preferred for
    the body), as [{'href', 'text'}]. _html_to_text() drops tag attributes, so without this the destination
    of an 'Unsubscribe' / 'Click here' link is never seen. Never raises."""
    out, seen = [], set()
    try:
        parts = list(_walk_limited(msg)) if msg.is_multipart() else [msg]
    except Exception:
        return out
    for part in parts:
        if len(out) >= MAX_HTML_LINKS:
            break
        try:
            if part.get_content_type() != "text/html":
                continue
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            for m in _A_HREF_RE.finditer(content[:MAX_BODY_CHARS]):
                if len(out) >= MAX_HTML_LINKS:
                    break
                href = html.unescape((m.group(1) or m.group(2) or m.group(3) or "")).strip()
                text = re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", m.group(4) or ""))).strip()
                if href and (href, text) not in seen:
                    seen.add((href, text))
                    out.append({"href": href, "text": text[:120]})
        except Exception:
            continue
    return out


def _attachments(msg):
    """Filenames + sizes of attached parts, flagging risky extensions.

    Includes the decoded raw bytes (`data`) alongside the existing metadata
    so downstream tools (e.g. a real antivirus scan) can inspect actual
    content, not just the filename and size.
    """
    risky = (".exe", ".scr", ".js", ".vbs", ".jar", ".bat", ".cmd", ".com",
             ".pif", ".hta", ".iso", ".lnk", ".docm", ".xlsm", ".zip", ".rar")
    out = []
    if not msg.is_multipart():
        return out
    total = 0
    for part in _walk_limited(msg):
        try:
            name = part.get_filename()
        except Exception:
            continue
        if not name:
            continue
        name = str(name)[:255]
        if len(out) >= MAX_ATTACHMENTS:
            out.append({"filename": "(additional attachments omitted)", "size": 0, "risky": False,
                        "data": b"", "skipped": "attachment_count_limit"})
            break
        skipped = ""
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload, skipped = b"", "decode_error"      # undecodable content must not look like an empty (clean) file
        if skipped:
            pass
        elif len(payload) > MAX_ATTACHMENT_BYTES:
            skipped = "attachment_too_large"
        elif total + len(payload) > MAX_TOTAL_ATTACHMENT_BYTES:
            skipped = "aggregate_size_limit"
        size = len(payload)
        if skipped:
            payload = b""               # keep metadata only; never scan or retain oversized content
        else:
            total += size
        entry = {
            "filename": name,
            "size": size,
            "risky": name.lower().endswith(risky),
            "data": payload,
        }
        if skipped:
            entry["skipped"] = skipped
        out.append(entry)
    return out


def _all_heads(msg, name, limit=5):
    """Every occurrence of a header (bounded), never raising on malformed values."""
    try:
        return [str(v).strip() for v in msg.get_all(name, [])][:limit]
    except Exception:
        return []


def parse_eml(data):
    """Parse raw .eml bytes/str into a dict of forensic fields."""
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    elif isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    elif not isinstance(data, bytes):
        raise EmailRejectedError("Unsupported input type.")
    if len(data) > MAX_MESSAGE_BYTES:
        raise EmailTooLargeError("Message exceeds the %d MB limit." % (MAX_MESSAGE_BYTES // (1024 * 1024)))
    try:
        msg = message_from_bytes(data, policy=policy.default)
    except (RecursionError, MemoryError) as exc:     # pathologically nested / huge MIME
        raise EmailRejectedError("Malformed message: MIME nesting too deep.") from exc

    def head(name):
        try:
            value = msg.get(name, "")
            return str(value).strip() if value else ""
        except Exception:
            return ""

    from_raw = head("From")
    reply_to = head("Reply-To")
    return_path = head("Return-Path")

    # Received headers: file order is newest-first, so reverse for the path.
    try:
        received = [str(v).strip() for v in msg.get_all("Received", [])]
    except Exception:
        received = []
    received = received[-MAX_RECEIVED_HOPS:]   # keep the OLDEST hops (origin side)
    received_oldest_first = list(reversed(received))

    hops = []
    for hop in received_oldest_first:
        ips, seen_ip = [], set()
        for ip in IP_RE.findall(hop):
            if ip in seen_ip or not is_public_ip(ip):
                continue          # skip repeats and internal/reserved relays
            seen_ip.add(ip)
            ips.append(ip)
        hops.append({"raw": hop, "ips": ips})
    origin_ip = next((h["ips"][0] for h in hops if h["ips"]), "")

    # Per-header authentication records, in file order (topmost first), plus the
    # position of every Received header. header_analysis needs these to decide
    # whether an authentication claim sits inside the receiving server's own block.
    auth_headers, received_positions = [], []
    try:
        for i, (k, v) in enumerate(msg.items()):
            lk = k.lower()
            if lk == "received":
                received_positions.append(i)
            elif lk in ("authentication-results", "received-spf",
                        "arc-authentication-results"):
                auth_headers.append({"name": k, "value": str(v).strip(), "index": i})
    except Exception:
        pass

    body = _extract_body(msg) or ""

    return {
        "from_display": parseaddr(from_raw)[0],
        "from_addr": parseaddr(from_raw)[1],
        "from_domain": domain_of(from_raw),
        "to": ", ".join(a for _, a in getaddresses([head("To")]) if a),
        "reply_to": parseaddr(reply_to)[1],
        "reply_to_domain": domain_of(reply_to),
        "return_path": parseaddr(return_path)[1],
        "return_path_domain": domain_of(return_path),
        "subject": head("Subject"),
        "date": head("Date"),
        "message_id": head("Message-ID"),
        # Phase 8 (additive, raw values preserved for thread reconstruction)
        "message_ids": _all_heads(msg, "Message-ID"),
        "in_reply_to": " ".join(_all_heads(msg, "In-Reply-To")),
        "references": " ".join(_all_heads(msg, "References")),
        "sender": parseaddr(head("Sender"))[1],
        "cc": ", ".join(a for _, a in getaddresses([head("Cc")]) if a),
        "auth_results": " ".join(
            filter(None, [head("Authentication-Results"),
                          head("Received-SPF"),
                          head("ARC-Authentication-Results")])
        ),
        "auth_headers": auth_headers,
        "received_positions": received_positions,
        "x_mailer": head("X-Mailer") or head("User-Agent"),
        "received_chain": received_oldest_first,
        "hops": hops,
        "origin_ip": origin_ip,
        "body_text": body,
        "full_text": "{} {}".format(head("Subject"), body).strip(),
        "attachments": _attachments(msg),
        "html_links": _html_links(msg),
    }


if __name__ == "__main__":
    import json
    import sys

    path = sys.argv[1] if len(sys.argv) > 1 else "samples/phishing_credential.eml"
    with open(path, "rb") as fh:
        parsed = parse_eml(fh.read())
    slim = {k: v for k, v in parsed.items()
            if k not in ("body_text", "full_text", "hops", "received_chain")}
    print(json.dumps(slim, indent=2))
    print("\nhops (oldest first):")
    for i, hop in enumerate(parsed["hops"], 1):
        print("  {}. ips={} {}".format(i, hop["ips"], hop["raw"][:90]))