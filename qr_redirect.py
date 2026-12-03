"""Optional redirect inspection for QR-decoded URLs (Phase 8.2). Imported ONLY when redirect analysis is explicitly enabled.

Why a separate, small client: the decoded URL is attacker-controlled, so a normal HTTP client that follows redirects would be
an SSRF primitive. This module therefore:
  * never follows redirects automatically -- it reads the Location header of each hop itself (max MAX_HOPS hops);
  * allows only http/https on ports 80/443, hosts that are DNS names or public IP literals;
  * resolves the host itself and requires EVERY resolved address to be globally routable (no loopback, private, link-local,
    CGNAT, multicast, reserved, unspecified), then connects to that resolved address directly (pinned) so a second DNS answer
    cannot redirect the connection to an internal host (DNS-rebinding);
  * re-applies all of the above to every hop;
  * sends one HEAD request per hop with no cookies or credentials, reads no body, and enforces a wall-clock deadline;
  * never returns page content -- only status codes and redirect targets.
It is skipped entirely in offline mode (the caller checks) and makes no call unless enabled.
"""
import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

MAX_HOPS = 4
CONNECT_TIMEOUT = 4.0
TOTAL_SECONDS = 10.0
USER_AGENT = "Algorithmistic-QR-redirect-check/1.0 (no-body HEAD)"


def _is_global(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None) is not None:
        a = a.ipv4_mapped
    return bool(a.is_global and not (a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_private or a.is_unspecified))


def _validate(url):
    """-> (host, port, scheme, path, address, reason). address is the pinned IP to connect to; reason != '' means blocked."""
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
    port = port or (443 if scheme == "https" else 80)
    if port not in (80, 443):
        return host, port, scheme, "", "", "port_not_allowed"
    try:
        literal = ipaddress.ip_address(host)
        addrs = [str(literal)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return host, port, scheme, "", "", "dns_failure"
        addrs = []
        for fam, _t, _p, _c, sockaddr in infos[:16]:
            if sockaddr[0] not in addrs:
                addrs.append(sockaddr[0])
    if not addrs:
        return host, port, scheme, "", "", "dns_failure"
    if not all(_is_global(a) for a in addrs):
        return host, port, scheme, "", "", "non_public_address"
    path = (sp.path or "/") + ("?" + sp.query if sp.query else "")
    return host, port, scheme, path, addrs[0], ""


class _Pinned(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self):
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedTLS(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._address = address

    def connect(self):
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)      # certificate + SNI checked against the NAME


def trace(url):
    """Follow redirects of ONE URL by hand. -> {status: ok|blocked|error|too_many_redirects|timeout, hops:[{host,status,location_host}] (redirecting responses only),
    final_url, reason}. Never raises; never reads a response body."""
    started = time.monotonic()
    hops, current = [], url
    for _ in range(MAX_HOPS + 1):
        if time.monotonic() - started > TOTAL_SECONDS:
            return {"status": "timeout", "hops": hops, "final_url": current, "reason": "total time limit"}
        host, port, scheme, path, address, reason = _validate(current)
        if reason:
            return {"status": "blocked" if reason in ("non_public_address", "port_not_allowed", "scheme_not_allowed", "missing_host_or_userinfo") else "error",
                    "hops": hops, "final_url": current, "reason": reason}
        conn = None
        try:
            conn = (_PinnedTLS if scheme == "https" else _Pinned)(host, port, address, min(CONNECT_TIMEOUT, max(0.5, TOTAL_SECONDS - (time.monotonic() - started))))
            conn.request("HEAD", path, headers={"Host": host, "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()
            status, location = resp.status, resp.getheader("Location") or ""
        except Exception as exc:
            return {"status": "error", "hops": hops, "final_url": current, "reason": type(exc).__name__}
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
        hop = {"host": host, "status": status, "location_host": ""}
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, location.strip()[:2048])
            try:
                hop["location_host"] = urlsplit(nxt).hostname or ""
            except ValueError:
                hop["location_host"] = ""
            hops.append(hop)
            current = nxt
            continue
        return {"status": "ok", "hops": hops, "final_url": current, "reason": "", "last_status": status}   # hops = redirecting responses only
    return {"status": "too_many_redirects", "hops": hops, "final_url": current, "reason": "hop limit"}
