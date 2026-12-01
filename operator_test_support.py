"""Shared helpers for the Phase 7 tests (not a test module): isolated per-test databases and synthetic scan results."""
import copy
import datetime
import os
import shutil
import tempfile
import unittest
from unittest import mock

import tracker

SID = "SC-%032x"
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))        # tests live at the repository root; never depend on the working directory


def repo_path(rel):
    return os.path.join(REPO_ROOT, rel)


def read_repo_file(rel):
    with open(repo_path(rel), encoding="utf-8") as fh:
        return fh.read()


def require_repo_file(testcase, rel):
    """Return the file's text, or SKIP (with an explicit reason) when the file is absent. A patch-only overlay is not a complete
    checkout: a repository-level assertion is reported as skipped, never silently turned into a pass."""
    if not os.path.exists(repo_path(rel)):
        testcase.skipTest("requires a complete repository checkout: %s is not present in this tree" % rel)
    return read_repo_file(rel)


def sid(n):
    return SID % n


def ts(days_ago=0, base=None):
    base = base or datetime.datetime(2026, 11, 29, 12, 0, 0)
    return (base - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")


def fam(tags=(), evidence=("S1",), origin="direct_machine", status=None):
    tags = list(tags)
    ev = list(evidence) if tags else []
    return {"tags": tags, "tag_evidence": {t: list(ev) for t in tags} if ev else {}, "evidence": ev, "origin": origin if tags else "",
            "status": status or ("present" if tags else "missing"), "unsupported_tags": 0}


def profile(n, families=None, observed=None, tokens=None):
    """A validated-shape profile with the given {family: fam(...)} (others missing)."""
    import operator_profiles as P
    f = {k: fam() for k in P.FAMILIES}
    f.update(copy.deepcopy(families or {}))             # never share mutable fixtures between tests
    return {"schema_version": P.SCHEMA_VERSION, "scan_id": sid(n), "observed_at": observed or ts(0), "families": f, "tokens": tokens or {}}


STRONG_TAGS = {
    "ttp": fam(["a:high:SPF fail", "a:high:Reply-To redirects elsewhere", "u:raw_ip_host"], ["S2", "S6"]),
    "linguistic": fam(["greeting:dear_generic", "closing:regards", "punct:space_before_mark", "script:latin"], ["S1"]),
    "bec": fam(["cue:wire", "cue:secrecy", "hdr:bec_pattern"], ["S9"]),
    "targeting": fam(["role:finance", "lure:invoice", "rcpt:single"], ["S5"]),
}


class GeoIsolated(unittest.TestCase):
    """Isolates geolocation state per test: an empty in-memory cache (so no cached result from an earlier online run or a developer's
    geo cache file can leak into an offline test) and no local GeoLite lookup. Network access stays controllable by each test."""

    def setUp(self):
        super().setUp()
        import geolocate
        geolocate.geolocate.cache_clear()                  # @lru_cache on geolocate(): no result may carry over between tests (either direction)
        self.addCleanup(geolocate.geolocate.cache_clear)
        for p in (mock.patch.object(geolocate, "_cache", {}), mock.patch.object(geolocate, "_geolite_lookup", return_value=None),
                  mock.patch.object(geolocate, "_geolite_asn", return_value={})):
            p.start()
            self.addCleanup(p.stop)


class IsolatedDB(GeoIsolated):
    """Fresh single-user database per test; the real threat_memory.db is never touched."""

    def setUp(self):
        super().setUp()                                  # isolated geolocation cache (GeoIsolated)
        self._dir = tempfile.mkdtemp()
        self._patches = [mock.patch.dict(os.environ, {"SIH26106_OFFLINE": "1"}),    # scans in tests never make outbound geolocation/Tor calls
                         mock.patch.object(tracker, "DB_FILE", os.path.join(self._dir, "t.db")),
                         mock.patch.object(tracker, "MULTIUSER", False),
                         mock.patch.object(tracker, "SESSION_DIR", os.path.join(self._dir, "sessions"))]
        for p in self._patches:
            p.start()
        tracker._SCHEMA_DONE.clear()

    def seed(self, profile):
        """Store a profile the way the app would: the per-user HMAC key is initialised BEFORE any profile exists, so seeding can never
        manufacture a 'missing key with dependent profiles' condition. Tests of that condition delete/corrupt the key explicitly."""
        import operator_detection_store as store
        self.assertEqual(store.get_key_status()[1], "ok")
        return store.save_profile(profile)

    def tearDown(self):
        for p in self._patches:
            p.stop()
        tracker._SCHEMA_DONE.clear()
        shutil.rmtree(self._dir, ignore_errors=True)


def raw_email(dom="evil1.top", ip="45.33.32.156", day="03", hour=14, host=None, body_extra=""):
    host = host or dom
    return ("From: \"CEO John\" <ceo.john@%s>\nTo: accounts@victim.org\nReply-To: pay@other-%s\nSubject: Urgent wire transfer\n"
            "Date: %s Nov 2026 %02d:05:00 +0000\nMessage-ID: <%s@x>\nReceived: from x (x [%s]) by mx; Tue, 03 Nov 2026 14:05:00 +0000\n"
            "Authentication-Results: mx; spf=fail; dkim=none\n\nDear Sir ,\n\nare you available? I need you to process a confidential wire transfer today. "
            "Keep this secret.  Update bank details at http://%s/pay%s now.\n\nKind regards\nJohn\n"
            % (dom, dom, day, hour, dom, ip, host, body_extra)).encode()


def scan(raw=None, **kw):
    import analyzer
    return analyzer.analyze_email(raw or raw_email(**kw), "a.eml")
