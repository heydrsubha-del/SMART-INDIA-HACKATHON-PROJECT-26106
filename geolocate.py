import json
import os
import requests 
import config as C
import tor_check
from functools import lru_cache

INFRA_RISK = {"tor": 1.0, "proxy": 0.85, "vpn": 0.8, "hosting": 0.6, "residential": 0.2, "corporate": 0.1, "unknown": 0.35}
INFRA_LABEL = {"tor": "Tor exit node", "proxy": "Anonymising proxy", "vpn": "VPN exit node", "hosting": "Hosting / VPS provider", "residential": "Residential ISP", "corporate": "Corporate mail infrastructure", "unknown": "Unattributed"}
_ANON_HINTS = (("tor", "tor"), ("exit relay", "tor"), ("vpn", "vpn"), ("proxy", "proxy"), ("hosting", "hosting"), ("vps", "hosting"), ("datacenter", "hosting"), ("data center", "hosting"))

_cache = None
_geo_http = requests.Session()

def _load_cache():
    global _cache
    if _cache is None:
        try:
            with open(C.GEO_CACHE, encoding="utf-8") as fh:
                _cache = json.load(fh)
        except Exception:
            _cache = {}
    return _cache

def _unknown(ip):
    return {"ip": ip, "city": "", "region": "", "country": "Unknown", "country_code": "", "lat": None, "lon": None, "asn": "", "isp": "", "infra": "unknown", "note": "No geolocation data available for this IP.", "source": "unresolved_cache"}

def _annotate_tor_exit(record):
    """Confirmed-exit-node check from tor_check.py's published-list lookup --
    a separate signal from the `infra`/`infra_label` guess above, which is
    only a keyword heuristic on the ISP/org string (see _ANON_HINTS) and
    misses exits hosted on plain VPS providers whose ISP field never
    mentions Tor. This never rewrites `infra`, `infra_label`, `origin_risk`
    or `anonymised` -- it's an additional, separately-labelled signal, not
    a replacement for the existing classification or the score.

    Deliberately NOT done inside geolocate()/lru_cache above: that cache is
    keyed on IP for the life of the process, but the published exit list
    changes over time (tor_check refreshes it on its own throttle), so a
    hop record built early in a long-running session shouldn't freeze
    today's Tor-exit answer forever. Called instead from trace(), fresh
    per call, and made idempotent (see the guard below) so re-annotating
    the same record twice in one trace() doesn't cost a second DB query.
    """
    if "tor_exit_confirmed" in record:
        return record
    try:
        sources = tor_check.tor_exit_sources(record.get("ip"))
    except Exception:
        # A DB hiccup here should never take down geolocation or report
        # generation -- same asymmetric, never-wrong-just-weaker failure
        # philosophy tor_check.py itself uses for its two upstream sources.
        sources = []
    record["tor_exit_confirmed"] = bool(sources)
    record["tor_exit_sources"] = sources
    return record

# ---------------------------------------------------------------------------
# Optional local MaxMind GeoLite2 databases (data/GeoLite2-City.mmdb and
# data/GeoLite2-ASN.mmdb). Used only AFTER the live lookup and the bundled
# cache, so existing results never change -- it just turns many former
# "Unknown" results (rate-limited / offline lookups) into real ones.
# Needs the `maxminddb` package; absent files or package => silently skipped.
# ---------------------------------------------------------------------------
_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_geolite_readers = {}

def _geolite_reader(filename):
    r = _geolite_readers.get(filename)
    if r is not None:
        return r
    path = os.path.join(_DATA_DIR, filename)
    if not os.path.exists(path):
        return None
    try:
        import maxminddb
        _geolite_readers[filename] = maxminddb.open_database(path)
    except Exception:
        return None
    return _geolite_readers[filename]

def _geolite_asn(ip):
    """Raw GeoLite2-ASN record for an IP, or {} (no file / no match / bad IP)."""
    db = _geolite_reader("GeoLite2-ASN.mmdb")
    try:
        return (db.get(ip) if db else None) or {}
    except Exception:
        return {}

def _geolite_lookup(ip):
    city_db = _geolite_reader("GeoLite2-City.mmdb")
    if city_db is None and _geolite_reader("GeoLite2-ASN.mmdb") is None:
        return None
    try:
        c = (city_db.get(ip) if city_db else None) or {}
    except Exception:
        c = {}
    a = _geolite_asn(ip)
    if not c and not a:
        return None
    def name(d):
        return ((d or {}).get("names") or {}).get("en", "")
    loc, subs = c.get("location") or {}, c.get("subdivisions") or []
    country = name(c.get("country")) or name(c.get("registered_country")) or "Unknown"
    code = (c.get("country") or c.get("registered_country") or {}).get("iso_code", "")
    num, org = a.get("autonomous_system_number"), a.get("autonomous_system_organization") or ""
    return {
        "ip": ip,
        "city": name(c.get("city")),
        "region": name(subs[0]) if subs else "",
        "country": country,
        "country_code": code,
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
        "asn": f"AS{num} {org}".strip() if num else "",
        "isp": org,
        "infra": next((k for h, k in _ANON_HINTS if h in org.lower()), "unknown"),
        "note": "Resolved from the local GeoLite2 database (city-level accuracy is approximate).",
        "source": "GeoLite2",
    }

@lru_cache(maxsize=4096)
def geolocate(ip):

    if not ip: return _unknown(ip)
    
    # 1. LIVE INTERNET API (ip-api.com) -- skipped entirely in offline mode (SIH26106_OFFLINE=1)
    try:
        if C.offline_mode():
            raise RuntimeError("offline mode")
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as"
        response = _geo_http.get(
    url,
    timeout=5
)
        if response.status_code == 200 and response.json().get("status") == "success":
            data = response.json()
            isp = (data.get("isp", "") + " " + data.get("org", "")).lower()
            infra = next((k for h, k in _ANON_HINTS if h in isp), "unknown")
            return dict({
    "ip": ip,
    "city": data.get("city", ""),
    "region": data.get("regionName", ""),
    "country": data.get("country", "Unknown"),
    "country_code": data.get("countryCode", ""),
    "lat": data.get("lat"),
    "lon": data.get("lon"),
    "asn": str(data.get("as", "")),
    "isp": data.get("isp", ""),
    "infra": infra,
    "note": "Resolved live via IP-API",
    "source": "Live API",
})
    except Exception:
        pass

    # 2. OFFLINE CACHE FALLBACK
    hit = _load_cache().get(ip)
    if hit:
        record = dict(hit)
        record["ip"] = ip
        record.setdefault("infra", "unknown")
        record["source"] = "local cache"
        if not record.get("asn"):  # older cache entries have no ASN: fill only that gap, offline
            a = _geolite_asn(ip)
            if a.get("autonomous_system_number"):
                org = a.get("autonomous_system_organization") or ""
                record["asn"] = f"AS{a['autonomous_system_number']} {org}".strip()
                record["isp"] = record.get("isp") or org
        return record

    # 3. LOCAL GEOLITE2 DATABASES (optional)
    local = _geolite_lookup(ip)
    if local:
        return local

    return _unknown(ip)

def trace(parsed):
    # Throttled per-source (default 30 min) and never raises -- safe to call
    # on every trace(), same as every other call site in this app. Refreshes
    # the published exit-node list _annotate_tor_exit() below checks against.
    try:
        tor_check.maybe_update_tor_list()
    except Exception:
        pass

    hops = []
    for index, hop in enumerate(parsed.get("hops", [])):
        for ip in hop["ips"]:
            record = geolocate(ip)
            record["hop_index"] = index + 1
            record["raw"] = hop["raw"]
            record["infra_label"] = INFRA_LABEL.get(record["infra"], "Unattributed")
            _annotate_tor_exit(record)
            hops.append(record)

    seen, ordered = set(), []
    for hop in hops:
        if hop["ip"] in seen: continue
        seen.add(hop["ip"])
        ordered.append(hop)

    origin = ordered[0] if ordered else _unknown(parsed.get("origin_ip", ""))
    origin.setdefault("infra_label", INFRA_LABEL.get(origin.get("infra", "unknown")))
    origin_risk = INFRA_RISK.get(origin.get("infra", "unknown"), 0.35)
    _annotate_tor_exit(origin)  # no-op if this IP was already annotated above

    countries = []
    for hop in ordered:
        if hop["country"] and hop["country"] not in countries:
            countries.append(hop["country"])

    anonymised = origin.get("infra") in ("tor", "vpn", "proxy")
    if origin.get("lat") is None:
        summary = "Origin IP could not be geolocated."
        if origin.get("tor_exit_confirmed"):
            summary += (" It is, however, confirmed on a published Tor "
                        "exit-node list ({}).").format(
                            "; ".join(origin.get("tor_exit_sources", [])))
    else:
        where = ", ".join(p for p in [origin.get("city"), origin.get("country")] if p)
        summary = "Earliest external hop {} traced to {} ({}).".format(
            origin["ip"], where, origin["infra_label"])
        if anonymised:
            summary += (" This is anonymising infrastructure, so the physical location shown is the relay - not the operator.")
        if origin.get("tor_exit_confirmed"):
            cite = "; ".join(origin.get("tor_exit_sources", []))
            if anonymised:
                summary += " Corroborated by a published Tor exit-node list ({}).".format(cite)
            else:
                # The ISP-name heuristic above missed this one (infra != "tor"),
                # but the confirmed-exit-list check still caught it -- worth
                # surfacing even though it doesn't change the infra label.
                summary += (" Separately, the origin IP is confirmed on a "
                            "published Tor exit-node list ({}), even though "
                            "it wasn't flagged by the ISP-name heuristic "
                            "above.").format(cite)

    return {"hops": ordered, "origin": origin, "origin_risk": origin_risk, "countries": countries, "anonymised": anonymised, "summary": summary}