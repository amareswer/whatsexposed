"""webcheck tests. The only server involved is a throw-away fake 'vulnerable' site on loopback inside the
test container; the code under test is never pointed at a real website (the opener is injected)."""

import contextlib
import http.client
import http.server
import io
import json
import re
import socket
import ssl
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whatsexposed import webcheck as wc  # noqa: E402
from whatsexposed.cli import main  # noqa: E402

HTML = (b'<html><script src="https://cdn.example.net/lib.js"></script>'
        b'<link rel="stylesheet" href="http://static.example.org/a.css">'
        b'<script src="/local.js"></script>'
        b'<script src="https://cdn.ok.example/x.js" integrity="sha384-abc" crossorigin></script></html>')


class Site(http.server.BaseHTTPRequestHandler):
    server_version = "Apache/2.2.8"
    sys_version = ""
    paths = []
    token = ""

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", headers=()):
        try:  # the client may hang up early (size cap, timeout): that is expected, not an error
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        Site.paths.append(self.path)
        if self.path == wc.PROOF_PATH:
            return self._send(200, Site.token.encode())
        if self.path == "/":
            return self._send(200, HTML, [
                ("Content-Type", "text/html"),
                ("Set-Cookie", "sessionid=SECRETVALUE123; Path=/"),
                ("Set-Cookie", "pref=1; Secure; HttpOnly; SameSite=Lax"),
                ("Access-Control-Allow-Origin", "null"),
                ("X-Powered-By", "PHP/5.6.0")])
        if self.path == "/redir":
            return self._send(302, b"", [("Location", "https://elsewhere.example.org/x")])
        if self.path == "/big":
            return self._send(200, b"a" * 5_000_000, [("Content-Type", "text/html")])
        if self.path == "/slow":
            time.sleep(2)
            return self._send(200, b"x")
        if self.path == "/badloc":
            return self._send(302, b"", [("Location", "https://[")])
        if self.path == "/badsrc":
            return self._send(200, b'<html><script src="https://["></script></html>', [("Content-Type", "text/html")])
        if self.path == "/trickle":
            try:  # one byte every 0.2 s: beats a per-read timeout, never finishes
                self.send_response(200)
                self.send_header("Content-Length", "100000")
                self.end_headers()
                for _ in range(40):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:
                pass
            return
        if self.path == "/ctrl":
            return self._send(200, b"<html></html>", [("Content-Type", "text/html"), ("X-Powered-By", "PHP/5.6\x1b[2J")])
        if self.path == "/hardened":
            return self._send(200, b"<html></html>", [
                ("Content-Type", "text/html"),
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Lax")])
        return self._send(404)


class SiteCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        Site.paths = []
        self.now = 1_800_000_000.0
        Site.token = wc.make_token(self.now)
        self.opened, self.resolved = [], []

    def opener(self, host, ip, port, timeout):
        self.opened.append((host, ip, port))
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)

    def resolver(self, host, port, type=None):
        self.resolved.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    def scan(self, url="https://example.com/", **kw):
        return wc.run_scan(url, opener=self.opener, resolver=self.resolver, now=self.now, **kw)

    def rules(self, res):
        return {f.rule for f in res.findings}


class TargetTests(unittest.TestCase):
    def test_rejected_urls(self):
        for url in ("http://example.com/", "https://user:pw@example.com/", "https://example.com:8443/",
                    "https://127.0.0.1/", "https://[::1]/", "https://localhost/", "https://internal/",
                    "https://exa mple.com/", "https://example.com/a b", "ftp://example.com/", "example.com"):
            with self.assertRaises(wc.UrlRejected, msg=url):
                wc.parse_target(url)

    def test_accepted_urls_drop_query_and_fragment(self):
        self.assertEqual(wc.parse_target("https://Example.COM/a/b?x=1#f"), ("example.com", "/a/b"))
        self.assertEqual(wc.parse_target("https://example.com"), ("example.com", "/"))
        self.assertEqual(wc.parse_target("https://bücher.example/")[0], "xn--bcher-kva.example")


class AddressTests(unittest.TestCase):
    def test_non_public_addresses_are_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
                   "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
                   "64:ff9b::a00:1", "2002:a00:1::1", "2001::1", "not-an-ip"):
            self.assertFalse(wc.address_allowed(ip), ip)

    def test_public_addresses_are_allowed(self):
        for ip in ("93.184.216.34", "8.8.8.8", "2606:4700::1111"):
            self.assertTrue(wc.address_allowed(ip), ip)

    def test_resolution_fails_closed(self):
        def mixed(host, port, type=None):
            return [(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("10.0.0.5", 443))]

        def empty(host, port, type=None):
            return []

        def broken(host, port, type=None):
            raise socket.gaierror("no")

        for r in (mixed, empty, broken):
            with self.assertRaises(wc.AddressRejected):
                wc.resolve_public("example.com", r)

    def test_pinned_connection_dials_the_validated_ip_not_the_hostname(self):
        with mock.patch.object(wc.socket, "create_connection", side_effect=RuntimeError("stop")) as m:
            conn = wc._PinnedHTTPSConnection("example.com", "93.184.216.34", 443, 3.0)
            with self.assertRaises(RuntimeError):
                conn.connect()
        m.assert_called_once_with(("93.184.216.34", 443), 3.0)


class ProofTests(unittest.TestCase):
    now = 1_800_000_000.0

    def resp(self, body, status=200, truncated=False):
        return wc.Response(status, [], body.encode(), truncated, None)

    def test_valid_and_invalid_tokens(self):
        wc.verify_proof(self.resp(wc.make_token(self.now) + "\n"), self.now)
        bad = [self.resp(wc.make_token(self.now - 25 * 3600)), self.resp(wc.make_token(self.now + 3600)),
               self.resp("hello"), self.resp(wc.make_token(self.now), status=404),
               self.resp(wc.make_token(self.now), status=301), self.resp(wc.make_token(self.now), truncated=True),
               self.resp("whatsexposed-verify:1800000000:zz")]
        for r in bad:
            with self.assertRaises(wc.ProofFailed):
                wc.verify_proof(r, self.now)


class FlowTests(SiteCase):
    def test_only_two_requests_and_no_probes(self):
        self.scan()
        self.assertEqual(Site.paths, [wc.PROOF_PATH, "/"])
        self.assertNotIn("/.env", Site.paths)

    def test_resolves_once_and_connects_only_to_the_validated_ip(self):
        self.scan()
        self.assertEqual(self.resolved, ["example.com"])
        self.assertEqual({ip for _h, ip, _p in self.opened}, {"93.184.216.34"})
        self.assertEqual(len(self.opened), 2)

    def test_findings_on_a_deliberately_weak_site(self):
        got = self.rules(self.scan())
        for rule in ("web.hsts_missing", "web.csp_missing", "web.nosniff_missing", "web.framing_unprotected",
                     "web.banner_version", "web.cors_null", "web.cookie_no_secure", "web.cookie_no_httponly",
                     "web.cookie_no_samesite", "web.sri_missing", "web.mixed_content"):
            self.assertIn(rule, got)

    def test_session_cookie_without_httponly_is_medium_and_values_never_appear(self):
        res = self.scan()
        httponly = [f for f in res.findings if f.rule == "web.cookie_no_httponly"][0]
        self.assertEqual(httponly.severity, "medium")
        self.assertNotIn("SECRETVALUE123", wc.to_json(res) + wc.to_text(res))

    def test_hardened_page_lacks_header_and_cookie_findings(self):
        got = self.rules(self.scan("https://example.com/hardened"))
        for rule in ("web.hsts_missing", "web.csp_missing", "web.nosniff_missing", "web.framing_unprotected",
                     "web.referrer_policy_missing", "web.cookie_no_secure", "web.cookie_no_httponly",
                     "web.cookie_no_samesite"):
            self.assertNotIn(rule, got)

    def test_redirects_are_reported_not_followed(self):
        res = self.scan("https://example.com/redir")
        self.assertEqual(Site.paths, [wc.PROOF_PATH, "/redir"])
        self.assertIn("web.redirect_not_followed", self.rules(res))

    def test_proof_is_required_before_the_page_is_requested(self):
        for token in ("wrong", wc.make_token(self.now - 25 * 3600)):
            Site.paths = []
            Site.token = token
            with self.assertRaises(wc.ProofFailed):
                self.scan()
            self.assertEqual(Site.paths, [wc.PROOF_PATH])

    def test_response_body_is_capped(self):
        r = wc.fetch("example.com", ["93.184.216.34"], "/big", self.opener, timeout=5, max_bytes=1000,
                     deadline=time.monotonic() + 10)
        self.assertEqual((len(r.body), r.truncated), (1000, True))

    def test_slow_server_times_out(self):
        with self.assertRaises(wc.FetchFailed) as ctx:
            wc.fetch("example.com", ["93.184.216.34"], "/slow", self.opener, timeout=0.5,
                     deadline=time.monotonic() + 10, max_bytes=1000)
        self.assertEqual(ctx.exception.kind, "timeout")

    def test_trickling_server_cannot_outlast_the_overall_deadline(self):
        start = time.monotonic()
        with self.assertRaises(wc.FetchFailed) as ctx:
            wc.fetch("example.com", ["93.184.216.34"], "/trickle", self.opener, timeout=5, max_bytes=1_000_000,
                     deadline=time.monotonic() + 1)
        self.assertEqual(ctx.exception.kind, "timeout")
        self.assertLess(time.monotonic() - start, 3)

    def test_silent_peer_cannot_hold_a_tls_handshake_past_the_deadline(self):
        a, b = socket.socketpair()  # b never answers the TLS ClientHello
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        start = time.monotonic()
        with mock.patch.object(socket, "create_connection", return_value=a):
            with self.assertRaises(wc.FetchFailed) as ctx:
                wc.fetch("example.com", ["93.184.216.34"], "/", wc.default_opener, timeout=5, max_bytes=1000,
                         deadline=time.monotonic() + 0.3)
        self.assertEqual(ctx.exception.kind, "timeout")
        self.assertLess(time.monotonic() - start, 2)

    def test_malformed_urls_in_responses_do_not_crash(self):
        loc = self.scan("https://example.com/badloc")
        self.assertIn("web.redirect_not_followed", self.rules(loc))
        self.scan("https://example.com/badsrc")  # must not raise

    def test_total_time_budget_is_enforced(self):
        with self.assertRaises(wc.FetchFailed):
            wc.fetch("example.com", ["93.184.216.34"], "/", self.opener, timeout=5, max_bytes=1000,
                     deadline=time.monotonic() - 1)

    def test_terminal_control_characters_are_neutralised(self):
        out = wc.to_text(self.scan("https://example.com/ctrl"))
        self.assertNotIn("\x1b", out)

    def test_output_states_scope_and_what_was_not_assessed(self):
        out = wc.to_text(self.scan())
        self.assertIn("NOT a vulnerability scan", out)
        self.assertIn("NOT ASSESSED", out)
        self.assertIn("Requests made (2)", out)
        data = json.loads(wc.to_json(self.scan()))
        self.assertEqual(len(data["requests"]), 2)
        self.assertTrue(data["not_assessed"])


class AnalyzerTests(unittest.TestCase):
    def test_csp_weakness_rules(self):
        weak = wc._csp_findings({"content-security-policy": ["script-src 'unsafe-inline' *"]}, "o")
        self.assertEqual([f.rule for f in weak], ["web.csp_weak"])
        strict = wc._csp_findings({"content-security-policy": ["script-src 'nonce-abc' 'unsafe-inline'"]}, "o")
        self.assertEqual(strict, [])
        report_only = wc._csp_findings({"content-security-policy-report-only": ["default-src 'self'"]}, "o")
        self.assertEqual([f.rule for f in report_only], ["web.csp_report_only"])

    def test_hsts_weak_max_age(self):
        self.assertEqual([f.rule for f in wc._hsts_findings({"strict-transport-security": ["max-age=10"]}, "o")],
                         ["web.hsts_weak"])
        self.assertEqual(wc._hsts_findings({"strict-transport-security": ["max-age=31536000"]}, "o"), [])

    def test_certificate_expiry_thresholds(self):
        cert = {"cert": {"notAfter": "Jan  1 00:00:00 2027 GMT"}}
        end = ssl.cert_time_to_seconds("Jan  1 00:00:00 2027 GMT")
        day = 86400
        self.assertEqual(wc.analyze_tls(cert, "o", end - 7 * day)[0].severity, "medium")
        self.assertEqual(wc.analyze_tls(cert, "o", end - 20 * day)[0].severity, "low")
        self.assertEqual(wc.analyze_tls(cert, "o", end - 60 * day), [])
        self.assertEqual(wc.analyze_tls(cert, "o", end + day)[0].rule, "web.cert_expired")
        self.assertEqual(wc.analyze_tls(None, "o", end), [])


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_scan_requires_explicit_authorisation_flag(self):
        code, _out, err = self.run_cli("webcheck", "scan", "https://example.com/")
        self.assertEqual(code, 2)
        self.assertIn("--confirm-authorized", err)

    def test_unsafe_targets_are_refused_before_any_network_use(self):
        for url in ("https://127.0.0.1/", "https://localhost/", "http://example.com/", "https://[::1]/"):
            code, _out, err = self.run_cli("webcheck", "scan", url, "--confirm-authorized")
            self.assertEqual(code, 2, url)
            self.assertIn("refused", err)

    def test_token_command(self):
        code, out, _err = self.run_cli("webcheck", "token")
        self.assertEqual(code, 0)
        self.assertTrue(re.search(r"whatsexposed-verify:\d{10}:[0-9a-f]{16}", out))
        self.assertIn("NOT legal permission", out)

    def test_no_cli_switch_can_relax_the_safety_checks(self):
        for flag in ("--allow-private", "--allow-http", "--port", "--no-proof", "--skip-proof"):
            with self.assertRaises(SystemExit):
                with contextlib.redirect_stderr(io.StringIO()):
                    main(["webcheck", "scan", "https://example.com/", "--confirm-authorized", flag])


if __name__ == "__main__":
    unittest.main()
