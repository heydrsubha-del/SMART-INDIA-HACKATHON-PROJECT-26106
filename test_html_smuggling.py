"""Phase 8.3 HTML smuggling tests. Written, NOT executed by the author; verification is independent."""
import base64
import unittest
from email.message import EmailMessage
from urllib.parse import quote, unquote_to_bytes

import html_smuggling as HS
import report

PE = b"MZ" + b"\x90" * 58 + (64).to_bytes(4, "little") + b"PE\x00\x00" + bytes(range(256)) * 8
ZIP = b"PK\x03\x04" + bytes(range(256)) * 8
ELF = b"\x7fELF" + bytes(range(256)) * 8
PDF = b"%PDF-1.7\n" + bytes(range(256)) * 8


def b64(b):
    return base64.b64encode(b).decode()


def eml(html_body=None, attachments=()):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "a@example.test", "b@example.test", "t"
    m.set_content("plain")
    if html_body is not None:
        m.add_alternative(html_body, subtype="html")
    for name, text in attachments:
        m.add_attachment(text.encode(), maintype="text", subtype="html", filename=name)
    return m.as_bytes()


CHAIN = """<html><body><script>
var d = atob("%s"); var u = new Uint8Array(d.length);
for (var i = 0; i < d.length; i++) u[i] = d.charCodeAt(i);
var b = new Blob([u], {type: "application/octet-stream"});
var a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = "x.exe"; a.click();
</script></body></html>"""


def cats(res):
    return {f["category"] for f in res["findings"]}


class Base64Tests(unittest.TestCase):
    def test_decode_strict(self):
        self.assertEqual(HS.decode_base64(b64(b"hello world" * 20))[1], "ok")
        self.assertEqual(HS.decode_base64("abcde")[1], "invalid_length")
        self.assertEqual(HS.decode_base64("ab+c-d==")[1], "invalid_characters")
        self.assertEqual(HS.decode_base64("YQ===")[1], "invalid_padding")
        self.assertEqual(HS.decode_base64(b64(b"x" * 100), max_bytes=10)[1], "oversized")

    def test_signatures_are_observations(self):
        for data, name in ((PE, "pe"), (ZIP, "zip"), (ELF, "elf"), (PDF, "pdf"), (b"Rar!\x1a\x07\x00abc", "rar"), (b"7z\xbc\xaf\x27\x1c\x00\x04", "7z")):
            sig = HS.signature_of(data)
            self.assertEqual(sig["name"], name)
            self.assertIn("basis", sig)
        self.assertEqual(HS.signature_of(b"MZ" + b"\x00" * 100)["name"], "mz_unverified")
        self.assertIsNone(HS.signature_of(b"plain text"))

    def test_embedded_pe_in_script_is_flagged_with_hash(self):
        res = HS.analyze(raw=eml(CHAIN % b64(PE)))
        f = [x for x in res["findings"] if x["category"] == "base64_payload"][0]
        self.assertEqual(f["derived"]["signature"]["name"], "pe")
        self.assertEqual(f["derived"]["sha256"], __import__("hashlib").sha256(PE).hexdigest())
        self.assertEqual(f["derived"]["decoded_length"], len(PE))
        self.assertNotIn(b64(PE), repr(f))                 # whole payload never stored in a finding

    def test_archive_signature(self):
        res = HS.analyze(raw=eml("<script>var x='%s';</script>" % b64(ZIP)))
        self.assertTrue(any(f["derived"].get("signature", {}).get("name") == "zip" for f in res["findings"]))

    def test_ordinary_base64_not_flagged(self):
        res = HS.analyze(raw=eml("<p>token %s</p>" % b64(b"just some ordinary readable text " * 12)))
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["status"], "ok")

    def test_invalid_base64_in_decode_context_is_low_and_explicit(self):
        res = HS.analyze(raw=eml("<script>atob('%s');</script>" % ("A" * 129 + "b0")))
        for f in res["findings"]:
            self.assertIn(f["severity"], ("info", "low"))

    def test_nested_encoding(self):
        inner = b64(PE)
        res = HS.analyze(raw=eml("<script>var x='%s';</script>" % b64(inner.encode())))
        f = res["findings"][0]
        self.assertGreaterEqual(f["derived"]["layers"], 2)
        self.assertEqual(f["derived"]["signature"]["name"], "pe")


class ConstructionTests(unittest.TestCase):
    def test_full_chain(self):
        res = HS.analyze(raw=eml(CHAIN % b64(PE)))
        ch = [f for f in res["findings"] if f["category"] == "smuggling_chain"][0]
        self.assertEqual(ch["subtype"], "decoded_payload_blob_download")
        self.assertIn(ch["severity"], ("high", "critical"))
        names = {p["pattern"] for p in ch["observed"]["patterns"]}
        self.assertTrue({"atob", "blob_ctor", "create_object_url", "uint8array_new", "programmatic_click"} <= names)
        self.assertTrue(any(r.startswith("HS") for r in ch["related"]))

    def test_download_api_alone_is_not_malicious(self):
        res = HS.analyze(raw=eml("<script>var a=document.createElement('a');a.download='x.csv';a.click();</script>"))
        self.assertEqual(res["findings"], [])

    def test_blob_export_without_encoded_input_is_low(self):
        res = HS.analyze(raw=eml("<script>var b=new Blob(['a,b'],{type:'text/csv'});var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='r.csv';a.click();</script>"))
        ch = [f for f in res["findings"] if f["category"] == "smuggling_chain"]
        self.assertEqual(ch[0]["subtype"], "blob_download")
        self.assertEqual(ch[0]["severity"], "low")

    def test_atob_only_is_not_a_finding(self):
        self.assertEqual(HS.analyze(raw=eml("<script>var s=atob('aGk=');</script>"))["findings"], [])

    def test_cross_script_is_lower_confidence(self):
        same = HS.analyze(raw=eml(CHAIN % b64(PE)))
        split = HS.analyze(raw=eml("<script>var d=atob('aGk=');var b=new Blob([d]);</script><script>var u=URL.createObjectURL(window.b);var a=document.createElement('a');a.download='x';a.click();</script>"))
        c1 = [f for f in same["findings"] if f["category"] == "smuggling_chain"][0]
        c2 = [f for f in split["findings"] if f["category"] == "smuggling_chain"][0]
        self.assertLess(c2["confidence_score"], c1["confidence_score"])

    def test_event_handler_context(self):
        res = HS.analyze(raw=eml("""<a onclick="var b=new Blob([atob('aGk=')]);var u=URL.createObjectURL(b);var a=document.createElement('a');a.download='q';a.click()">x</a>"""))
        self.assertIn("smuggling_chain", cats(res))


class DataUriTests(unittest.TestCase):
    def test_html_data_uri(self):
        res = HS.analyze(raw=eml('<iframe src="data:text/html;base64,%s"></iframe>' % b64(b"<html><script>atob('x')</script></html>")))
        f = [x for x in res["findings"] if x["category"] == "data_uri"][0]
        self.assertIn(f["severity"], ("medium", "high"))

    def test_octet_stream_exe(self):
        res = HS.analyze(raw=eml('<a download="a.exe" href="data:application/octet-stream;base64,%s">go</a>' % b64(PE)))
        f = [x for x in res["findings"] if x["category"] == "data_uri"][0]
        self.assertIn(f["severity"], ("high", "critical"))
        self.assertEqual(f["derived"]["signature"]["name"], "pe")

    def test_benign_image_not_flagged_but_mismatch_is(self):
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 200
        self.assertEqual(HS.analyze(raw=eml('<img src="data:image/png;base64,%s">' % b64(png)))["findings"], [])
        res = HS.analyze(raw=eml('<img src="data:image/png;base64,%s">' % b64(PE)))
        self.assertEqual(res["findings"][0]["severity"], "high")

    def test_percent_encoded_data_uri(self):
        res = HS.analyze(raw=eml('<a href="data:text/html,%3Cscript%3Eatob(1)%3C/script%3E">x</a>'))
        self.assertIn("data_uri", cats(res))


class DataUriTruncationTests(unittest.TestCase):
    PREFIX = quote("<script>atob(1)</script>", safe="")        # percent-encoded: every payload character stays inside the data: URI

    def _payload(self, n):
        self.assertGreaterEqual(n, len(self.PREFIX))
        p = self.PREFIX + "A" * (n - len(self.PREFIX))
        self.assertEqual(len(p), n)                            # encoded payload length is exactly the requested length
        return p

    def _res(self, n):
        payload = self._payload(n)
        return HS.analyze(raw=eml('<a href="data:text/html,%s">x</a>' % payload)), payload

    def _finding(self, res):
        found = [x for x in res["findings"] if x["category"] == "data_uri"]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_below_cap_is_complete(self):
        res, _ = self._res(1000)
        f = self._finding(res)
        self.assertEqual(res["status"], "ok")
        self.assertFalse(res["incomplete"])
        self.assertNotIn("data_uri_decode_truncated", res["limits_hit"])
        self.assertEqual(f["derived"]["decode_status"], "ok")
        self.assertNotIn("decoded_partial", f["derived"])

    def test_at_cap_is_complete(self):
        res, _ = self._res(HS.NONB64_DECODE_CHARS)
        f = self._finding(res)
        self.assertEqual(f["derived"]["decode_status"], "ok")
        self.assertEqual(res["status"], "ok")
        self.assertFalse(res["incomplete"])
        self.assertNotIn("data_uri_decode_truncated", res["limits_hit"])
        self.assertNotIn("decoded_partial", f["derived"])

    def test_above_cap_is_partial_and_disclosed(self):
        cap = HS.NONB64_DECODE_CHARS
        res, payload = self._res(cap + 100000)
        f = self._finding(res)
        self.assertEqual(res["status"], "partial")
        self.assertIs(res["incomplete"], True)
        self.assertIn("data_uri_decode_truncated", res["limits_hit"])
        d = f["derived"]
        self.assertEqual(d["decode_status"], "truncated")
        self.assertTrue(d["decoded_partial"])
        self.assertEqual(d["payload_chars_decoded"], cap)
        self.assertEqual(d["payload_chars_total"], len(payload))
        self.assertEqual(d["decoded_length"], len(unquote_to_bytes(payload[:cap])))
        self.assertLess(d["decoded_length"], cap)              # escapes shrink the decoded byte count: it is not the character cap
        self.assertEqual(d["hash_scope"], "decoded_prefix_only")
        self.assertIn("NOT inspected", f["explanation"])
        self.assertTrue(any("prefix" in x for x in f["limitations"]))

    def test_truncation_reaches_report_and_evidence(self):
        import investigation_agent as ia
        res, _ = self._res(HS.NONB64_DECODE_CHARS + 100000)
        md = "\n".join(report.html_smuggling_md({"html_smuggling": res}))
        self.assertIn("Incomplete analysis", md)
        reg, fnd = ia.build_scan_evidence({"scan_id": ia.scan_id_for(b"x"), "html_smuggling": res})
        self.assertTrue([f for f in fnd if f["kind"] == "uncertain" and "incomplete" in f["statement"]])


class RobustnessTests(unittest.TestCase):
    def test_benign_and_empty(self):
        self.assertEqual(HS.analyze(raw=eml("<html><body><p>Hello</p></body></html>"))["findings"], [])
        self.assertEqual(HS.analyze(raw=eml())["status"], "not_applicable")
        self.assertEqual(HS.analyze()["status"], "not_applicable")

    def test_malformed_html(self):
        res = HS.analyze(raw=eml("<script><<<>>> atob( new Blob( <a download <div"))
        self.assertIn(res["status"], ("ok", "partial"))

    def test_garbage_input_never_raises(self):
        for raw in (b"", b"\x00\xff" * 100, "not bytes", 12):
            res = HS.analyze(raw=raw, parsed={"attachments": "bad"})
            self.assertIn(res["status"], ("ok", "partial", "failed", "not_applicable"))

    def test_html_attachment_inspected(self):
        res = HS.analyze(raw=eml(None, [("invoice.html", CHAIN % b64(PE))]))
        self.assertTrue(all(f["source"]["source_type"] == "html_attachment" for f in res["findings"]))
        self.assertEqual(res["findings"][0]["source"]["filename"], "invoice.html")

    def test_parsed_attachment_fallback(self):
        res = HS.analyze(parsed={"attachments": [{"filename": "a.html", "size": 1, "data": (CHAIN % b64(PE)).encode()}]})
        self.assertGreater(res["finding_count"], 0)

    def test_oversized_html_is_truncated_and_partial(self):
        old = HS.MAX_HTML_CHARS
        HS.MAX_HTML_CHARS = 5000
        try:
            res = HS.analyze(raw=eml("<p>" + "x" * 20000 + "</p>"))
        finally:
            HS.MAX_HTML_CHARS = old
        self.assertEqual(res["status"], "partial")
        self.assertTrue(res["incomplete"])
        self.assertTrue(any(x.startswith("html_truncated") for x in res["limits_hit"]))

    def test_oversized_payload_not_decoded(self):
        old = HS.MAX_DECODED_BYTES
        HS.MAX_DECODED_BYTES = 100
        try:
            res = HS.analyze(raw=eml("<script>var x='%s';</script>" % b64(PE)))
        finally:
            HS.MAX_DECODED_BYTES = old
        self.assertTrue(res["incomplete"])
        self.assertIn("payload_over_decoded_limit", res["limits_hit"])

    def test_finding_cap(self):
        old = HS.MAX_FINDINGS
        HS.MAX_FINDINGS = 3
        try:
            body = "".join("<a href='data:application/zip;base64,%s'>%d</a>" % (b64(ZIP + bytes([i])), i) for i in range(10))
            res = HS.analyze(raw=eml(body))
        finally:
            HS.MAX_FINDINGS = old
        self.assertEqual(len(res["findings"]), 3)
        self.assertIn("findings_limit", res["limits_hit"])

    def test_dynamic_code_is_declared(self):
        res = HS.analyze(raw=eml("<script>eval(String.fromCharCode(97));</script>"))
        self.assertTrue(any("Dynamic code" in s for s in res["limitations"]))


class EvidenceAndReportTests(unittest.TestCase):
    def setUp(self):
        self.res = HS.analyze(raw=eml(CHAIN % b64(PE)))

    def test_evidence_integrity(self):
        ids = [f["evidence_id"] for f in self.res["findings"]]
        self.assertEqual(len(ids), len(set(ids)))
        for n, f in enumerate(self.res["findings"], 1):
            self.assertEqual(f["evidence_id"], "HS%d" % n)
            for k in ("source", "location", "observed", "derived", "inferred", "indicators", "severity", "confidence", "explanation", "observed_utc", "provenance", "limitations"):
                self.assertIn(k, f)
            self.assertFalse(f["provenance"]["executed_content"])
            for r in f["related"]:
                self.assertIn(r, ids)

    def test_deterministic_ids(self):
        again = HS.analyze(raw=eml(CHAIN % b64(PE)))
        self.assertEqual([(f["evidence_id"], f["category"], f["subtype"]) for f in again["findings"]], [(f["evidence_id"], f["category"], f["subtype"]) for f in self.res["findings"]])

    def test_report_markdown(self):
        md = "\n".join(report.html_smuggling_md({"html_smuggling": self.res}))
        self.assertIn("HTML smuggling detection (Phase 8.3)", md)
        self.assertIn("HS1", md)
        self.assertNotIn(b64(PE), md)
        self.assertEqual(report.html_smuggling_md({}), [])
        self.assertEqual(report.html_smuggling_md({"html_smuggling": {"status": "not_applicable"}}), [])
        self.assertEqual(report.html_smuggling_md({"html_smuggling": "junk"}), [])

    def test_report_escapes_pipes_and_backticks(self):
        res = HS.analyze(raw=eml(None, [("a|b`c.html", CHAIN % b64(PE))]))
        md = "\n".join(report.html_smuggling_md({"html_smuggling": res}))
        self.assertNotIn("a|b`c", md)

    def test_failed_state_is_a_gap_not_clean(self):
        md = "\n".join(report.html_smuggling_md({"html_smuggling": HS.failure_result("Boom")}))
        self.assertIn("not a clean result", md)


class IntegrationTests(unittest.TestCase):
    def test_evidence_builder(self):
        import investigation_agent as ia
        reg, fnd = ia.build_scan_evidence({"scan_id": ia.scan_id_for(b"x"), "html_smuggling": HS.analyze(raw=eml(CHAIN % b64(PE)))})
        hs = [e for e in reg if e["type"] == "HS"]
        self.assertTrue(hs)
        self.assertTrue(all(e["id"].startswith("S") for e in reg))
        self.assertTrue(any(f["kind"] == "suspicious" for f in fnd))
        self.assertEqual(ia.validate_scan_register({"scan_id": ia.scan_id_for(b"x"), "evidence_register": reg, "scan_findings": fnd}), [])

    def test_no_evidence_when_not_applicable_or_clean(self):
        import investigation_agent as ia
        for hs in (HS.analyze(), HS.analyze(raw=eml("<p>hi</p>"))):
            reg, _ = ia.build_scan_evidence({"scan_id": ia.scan_id_for(b"x"), "html_smuggling": hs})
            self.assertFalse([e for e in reg if e["type"] == "HS"])

    def test_failed_result_is_uncertain_evidence(self):
        import investigation_agent as ia
        reg, fnd = ia.build_scan_evidence({"scan_id": ia.scan_id_for(b"x"), "html_smuggling": HS.failure_result("X")})
        self.assertTrue([e for e in reg if e["type"] == "HS" and e["status"] == "failed"])
        self.assertTrue([f for f in fnd if f["kind"] == "uncertain"])

    def test_analyzer_stores_result_and_keeps_existing_keys(self):
        import analyzer
        res = analyzer.analyze_email(eml(CHAIN % b64(PE)), "t.eml")
        self.assertIn("html_smuggling", res)
        self.assertIn("qr_phishing", res)
        self.assertIn("score", res)
        self.assertGreater(res["html_smuggling"]["finding_count"], 0)

    def test_detector_failure_is_not_clean(self):
        import analyzer
        from unittest import mock
        with mock.patch.object(HS, "_analyze", side_effect=RuntimeError("x")):
            res = analyzer.analyze_email(eml("<p>x</p>"), "t.eml")
        self.assertEqual(res["html_smuggling"]["status"], "failed")

    def test_no_score_weight_change(self):
        import analyzer
        a = analyzer.analyze_email(eml(CHAIN % b64(PE)), "t.eml")
        from unittest import mock
        with mock.patch.object(HS, "analyze", return_value=HS.analyze()):
            b = analyzer.analyze_email(eml(CHAIN % b64(PE)), "t.eml")
        self.assertEqual(a["score"], b["score"])


class SourceSafetyTests(unittest.TestCase):
    def test_module_does_not_use_dangerous_calls(self):
        src = open(HS.__file__, encoding="utf-8").read()
        for bad in ("eval(", "exec(", "subprocess", "webbrowser", "requests", "urlopen", "socket", "open(", "tempfile"):
            for line in src.splitlines():
                if bad in line and not line.lstrip().startswith(("#", '"', "r\"")) and "_API" not in line and "_DYNAMIC" not in line and "re.compile" not in line:
                    self.assertNotIn(bad, line.split("#")[0].replace('"%s"' % bad, ""), line)


if __name__ == "__main__":
    unittest.main()
