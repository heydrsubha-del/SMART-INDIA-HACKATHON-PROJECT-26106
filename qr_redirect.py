"""Optional redirect inspection for QR-decoded URLs (Phase 8.2). Imported ONLY when redirect analysis is explicitly enabled.

Why a separate, small client: the decoded URL is attacker-controlled, so a normal HTTP client that follows redirects would be
an SSRF primitive. This module therefore:
  * never follows redirects automatically -- it reads the Location header of each hop itself (max MAX_HOPS hops);
  * allows only http/https on ports 80/443, hosts that are DNS names or public IP literals; malformed URLs (e.g. "http://[::1") and any
    C0 control character or DEL in the URL or in a Location header are REJECTED with a structured result, never encoded or repaired;
  * resolves the host itself and requires EVERY resolved address to be globally routable (no loopback, private, link-local,
    CGNAT, multicast, reserved, unspecified), then connects to that resolved address directly (pinned) so a second DNS answer
    cannot redirect the connection to an internal host (DNS-rebinding);
  * re-applies all of the above to every hop;
  * resolves names through ONE bounded helper thread (single semaphore slot, DNS_TIMEOUT per lookup, capped by the remaining budget);
  * sends one HEAD request per hop with no cookies or credentials and reads only the status line and headers (never a body);
  * verifies the TLS certificate and host name (default context, SNI = the original name).

Absolute deadline. The whole trace has ONE monotonic deadline (started + TOTAL_SECONDS). After DNS, the connection, the TLS handshake,
the request, and the status-line/header reads are all done on NON-BLOCKING sockets, and every wait (selectors) is limited to the time
left until that deadline -- not to an inactivity timeout -- so a server that trickles bytes cannot extend it. Header size is capped
(MAX_HEADER_BYTES). No extra threads are used for network I/O.
Honest limits: (1) the operating-system DNS lookup cannot be cancelled; it runs in its single helper thread, and if it outlives its
timeout that thread may keep running until the OS resolver returns -- the trace itself does not wait for it and later lookups are
refused ('dns_busy') rather than starting more threads; (2) the guarantee is that trace() returns by the deadline plus negligible local
CPU/scheduling time; a stalled or heavily loaded process can delay that, and no real-time guarantee is claimed.
It is skipped entirely in offline mode (the caller checks) and makes no call unless enabled.
"""
import errno
import ipaddress
import re
import selectors
import socket
import ssl
import threading
import time
from urllib.parse import quote, urljoin, urlsplit

MAX_HOPS = 4
CONNECT_TIMEOUT = 4.0
DNS_TIMEOUT = 3.0           # per lookup; also capped by what is left of TOTAL_SECONDS
TOTAL_SECONDS = 10.0        # one absolute deadline for the whole trace (all hops, all phases)
MAX_HEADER_BYTES = 16384
USER_AGENT = "Algorithmistic-QR-redirect-check/1.0 (no-body HEAD)"


def _is_global(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None) is not None:
        a = a.ipv4_mapped
    return bool(a.is_global and not (a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_private or a.is_unspecified))


_DNS_SLOT = threading.Semaphore(1)     # at most ONE resolver thread can exist at any time


def _resolve(host, port, timeout):
    """getaddrinfo() with a caller-side deadline. -> (addresses, reason).
    The C resolver cannot be interrupted, so the lookup runs in ONE helper thread and the caller waits at most `timeout` seconds.
    Thread growth is bounded: a single semaphore slot means that, if a lookup is still stuck in the OS resolver after its timeout,
    every later lookup is refused ('dns_busy') instead of starting another thread. HONEST LIMIT: the abandoned lookup keeps running
    inside the operating system until the resolver itself gives up (typically seconds, platform-dependent); what is guaranteed is
    that THIS function returns, and therefore the trace ends, within `timeout`."""
    if timeout <= 0:
        return [], "dns_timeout"
    if not _DNS_SLOT.acquire(blocking=False):
        return [], "dns_busy"
    box = {}

    def work():
        try:
            box["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except Exception as exc:
            box["error"] = exc
        finally:
            _DNS_SLOT.release()

    t = threading.Thread(target=work, name="qr-redirect-dns", daemon=True)
    try:
        t.start()
    except Exception:
        _DNS_SLOT.release()
        return [], "dns_failure"
    t.join(timeout)
    if t.is_alive():
        return [], "dns_timeout"
    if "infos" not in box:
        return [], "dns_failure"
    addrs = []
    for _fam, _t, _p, _c, sockaddr in box["infos"][:16]:
        if sockaddr[0] not in addrs:
            addrs.append(sockaddr[0])
    return addrs, ""


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")      # C0 controls and DEL
MAX_URL_CHARS = 2048
_BLOCKED = ("non_public_address", "port_not_allowed", "scheme_not_allowed", "missing_host_or_userinfo", "control_characters")


def _validate(url, deadline=None):
    """-> (host, port, scheme, path, address, reason). address is the pinned IP to connect to; reason != '' means the URL was rejected.
    Never raises: malformed input gives reason 'bad_url' / 'malformed_url' / 'bad_host'; control characters anywhere in the ORIGINAL
    text (host, path, query, fragment) give 'control_characters' and are never encoded away."""
    if not isinstance(url, str) or not url.strip() or len(url) > MAX_URL_CHARS:
        return None, None, "", "", "", "bad_url"
    if _CONTROL.search(url):
        return None, None, "", "", "", "control_characters"      # checked BEFORE urlsplit, which would silently drop tab/CR/LF
    try:
        return _validate_parsed(url, deadline)
    except (ValueError, UnicodeError):
        return None, None, "", "", "", "malformed_url"


def _validate_parsed(url, deadline):
    sp = urlsplit(url)
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, None, scheme, "", "", "scheme_not_allowed"
    try:
        host, port = sp.hostname, sp.port
    except ValueError:
        return None, None, scheme, "", "", "bad_port"
    if not host or sp.username or sp.password:
        return None, None, scheme, "", "", "missing_host_or_userinfo"
    try:
        host = host.encode("idna").decode("ascii") if any(ord(c) > 127 for c in host) else host
    except UnicodeError:
        return None, None, scheme, "", "", "bad_host"
    if re.search(r"[\x00-\x20\x7f]", host):
        return None, None, scheme, "", "", "bad_host"
    port = port or (443 if scheme == "https" else 80)
    if port not in (80, 443):
        return host, port, scheme, "", "", "port_not_allowed"
    try:
        literal = ipaddress.ip_address(host)
        addrs = [str(literal)]
    except ValueError:
        left = (deadline - time.monotonic()) if deadline is not None else TOTAL_SECONDS
        addrs, why = _resolve(host, port, min(DNS_TIMEOUT, left))
        if why:
            return host, port, scheme, "", "", why
    if not addrs:
        return host, port, scheme, "", "", "dns_failure"
    if not all(_is_global(a) for a in addrs):
        return host, port, scheme, "", "", "non_public_address"
    path = quote((sp.path or "/") + ("?" + sp.query if sp.query else ""), safe="/%?&=:@!$'()*+,;~-._")      # non-ASCII text becomes UTF-8 %XX; control characters were already rejected
    return host, port, scheme, path, addrs[0], ""


class _Timeout(Exception):
    """The absolute deadline passed."""


def _wait(sock, deadline, want_read):
    """Wait until `sock` is readable/writable, but never past the absolute deadline. selectors (poll/epoll) avoids select()'s fd limit."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise _Timeout()
    with selectors.DefaultSelector() as sel:
        sel.register(sock, selectors.EVENT_READ if want_read else selectors.EVENT_WRITE)
        if not sel.select(left):
            raise _Timeout()


_IN_PROGRESS = {0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, getattr(errno, "WSAEWOULDBLOCK", 10035), getattr(errno, "WSAEINPROGRESS", 10036)}


def _connect(address, port, deadline):
    """Non-blocking TCP connect to the PINNED address, bounded by the deadline (and by CONNECT_TIMEOUT)."""
    sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        err = sock.connect_ex((address, port))
        if err not in _IN_PROGRESS:
            raise OSError(err, "connect failed")
        if err != 0:
            _wait(sock, min(deadline, time.monotonic() + CONNECT_TIMEOUT), False)
            soerr = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if soerr:
                raise OSError(soerr, "connect failed")
        return sock
    except BaseException:
        sock.close()
        raise


def _handshake(sock, host, deadline):
    """TLS handshake on a non-blocking socket, every step bounded by the deadline. Certificate AND host name are verified (default context)."""
    ctx = ssl.create_default_context()
    try:
        tls = ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
    except BaseException:
        sock.close()
        raise
    try:
        while True:
            try:
                tls.do_handshake()
                return tls
            except ssl.SSLWantReadError:
                _wait(tls, deadline, True)
            except ssl.SSLWantWriteError:
                _wait(tls, deadline, False)
    except BaseException:
        tls.close()
        raise


def _send_all(sock, data, deadline):
    view = memoryview(data)
    while len(view):
        if time.monotonic() >= deadline:
            raise _Timeout()
        try:
            n = sock.send(view)
        except (ssl.SSLWantWriteError, BlockingIOError):
            _wait(sock, deadline, False)
            continue
        except ssl.SSLWantReadError:
            _wait(sock, deadline, True)
            continue
        if not n or n < 0:
            raise ConnectionError("send made no progress")      # zero-byte send: never retry without progress
        view = view[n:]


def _read_head(sock, deadline):
    """Read until the end of the response headers (or EOF / MAX_HEADER_BYTES). Never reads a body."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEADER_BYTES:
            raise ValueError("response headers too large")
        try:
            chunk = sock.recv(4096)
        except (ssl.SSLWantReadError, BlockingIOError):
            _wait(sock, deadline, True)
            continue
        except ssl.SSLWantWriteError:
            _wait(sock, deadline, False)
            continue
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")


def _head(host, port, scheme, path, address, deadline):
    """ONE HEAD transaction, every phase bounded by the same absolute deadline. -> (status, location)."""
    sock = _connect(address, port, deadline)
    try:
        if scheme == "https":
            sock = _handshake(sock, host, deadline)
        hostline = host if port in (80, 443) else "%s:%d" % (host, port)
        if ":" in host:
            hostline = "[%s]" % host if port in (80, 443) else "[%s]:%d" % (host, port)
        req = ("HEAD %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, hostline, USER_AGENT)).encode("ascii")
        _send_all(sock, req, deadline)
        head = _read_head(sock, deadline)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        raise ValueError("not an HTTP response")
    location = ""
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "location":
            location = value.strip()[:2048]
            break
    return int(parts[1]), location


def trace(url):
    """Public entry point: never raises (any unexpected fault becomes a structured 'error' result). See _trace."""
    try:
        return _trace(url)
    except Exception as exc:
        return {"status": "error", "hops": [], "final_url": "", "reason": type(exc).__name__}


def _trace(url):
    """Follow redirects of ONE URL by hand. -> {status: ok|blocked|error|too_many_redirects|timeout, hops:[{host,status,location_host}] (redirecting responses only),
    final_url, reason}. Never raises; never reads a response body. One absolute deadline (TOTAL_SECONDS) covers DNS, connect, TLS,
    request and response headers of every hop (see the module docstring for the exact guarantee and its limits)."""
    started = time.monotonic()
    deadline = started + TOTAL_SECONDS
    hops, current = [], url
    for _ in range(MAX_HOPS + 1):
        if time.monotonic() >= deadline:
            return {"status": "timeout", "hops": hops, "final_url": current, "reason": "total time limit"}
        host, port, scheme, path, address, reason = _validate(current, deadline)
        if reason:
            if reason in ("dns_timeout", "dns_busy"):
                return {"status": "timeout", "hops": hops, "final_url": current, "reason": reason}
            return {"status": "blocked" if reason in _BLOCKED else "error",
                    "hops": hops, "final_url": current, "reason": reason}
        try:
            status, location = _head(host, port, scheme, path, address, deadline)
        except _Timeout:
            return {"status": "timeout", "hops": hops, "final_url": current, "reason": "total time limit"}
        except Exception as exc:
            return {"status": "error", "hops": hops, "final_url": current, "reason": type(exc).__name__}
        hop = {"host": host, "status": status, "location_host": ""}
        if status in (301, 302, 303, 307, 308) and location:
            if _CONTROL.search(location):                       # same rule as for the original URL, applied BEFORE urljoin
                hops.append(hop)
                return {"status": "blocked", "hops": hops, "final_url": current, "reason": "control_characters"}
            try:
                nxt = urljoin(current, location)
                hop["location_host"] = urlsplit(nxt).hostname or ""
            except (ValueError, UnicodeError):
                hops.append(hop)
                return {"status": "error", "hops": hops, "final_url": current, "reason": "malformed_location"}
            hops.append(hop)
            current = nxt
            continue
        return {"status": "ok", "hops": hops, "final_url": current, "reason": "", "last_status": status}   # hops = redirecting responses only
    return {"status": "too_many_redirects", "hops": hops, "final_url": current, "reason": "hop limit"}
