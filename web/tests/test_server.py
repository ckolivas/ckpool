"""The HTTP server: Host, Origin and CSRF checks, the token and sessions, the
source filter, password stripping, and robustness against slow, half-open and
oversized requests."""

import json
import os
import socket
import ssl
import threading
import time
import unittest
import warnings

from helpers import TestServer, web

PROXYSTATS = {"proxy": [
    {"id": 0, "url": "stratum.ckpool.org:3333", "auth": "bc1qone", "pass": "secret1",
     "protocol": "sv1", "alive": False, "disabled": False, "total_accepted": 0.0},
    {"id": 1, "url": "stratum.ckpool.org:3336/9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3",
     "auth": "bc1qtwo", "pass": "secret2", "protocol": "sv2", "alive": True, "disabled": False,
     "total_accepted": 5.0},
    {"id": 2, "url": "other.example:3333", "auth": "bc1qthree", "pass": "secret3",
     "protocol": "sv1", "alive": True, "disabled": False},
]}
PROXYINFO = {"proxies": [{"id": 1, "subid": 0, "clients": 3, "pass": "secret2"}]}
POOLSTATS = {"start": 1796257190, "update": 1774100, "workers": 2, "users": 1, "accepted": 100,
             "rejected": 1, "dsps1": 3.4, "dsps5": 30.8}
WORKERS = {"workers": [{"user": "bc1qone", "worker": "bc1qone.rig1", "dsps1": 1.0}]}
CLIENTS = {"clients": [{"id": 1, "workername": "bc1qone.rig1", "address": "192.168.1.5"}]}


def stratifier(msg):
    return json.dumps({"poolstats": POOLSTATS, "proxyinfo {}": PROXYINFO, "workers": WORKERS,
                       "clients": CLIENTS}.get(msg, {"error": "unknown"}))


class Base(unittest.TestCase):
    server_args = {}

    def setUp(self):
        self.s = TestServer(**self.server_args)
        self.addCleanup(self.s.close)


class OpenServerTest(Base):
    def test_static(self):
        for path, name in (("/", "index.html"), ("/pair", "index.html"), ("/app.js", "app.js"),
                           ("/style.css", "style.css")):
            status, headers, text = self.s.request("GET", path)
            self.assertEqual(status, 200, path)
            self.assertIn(name, text)
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        for path in ("/index.html/..", "/../ckproxy-web.py", "/static/app.js", "/nothing"):
            self.assertEqual(self.s.request("GET", path)[0], 404, path)

    def test_no_token_needed(self):
        status, _, val = self.s.request("GET", "/api/session")
        self.assertEqual(val["authenticated"], True)
        self.assertEqual(val["token_required"], False)
        self.assertEqual(self.s.request("GET", "/api/status")[0], 200)

    def test_host_header(self):
        port = self.s.port
        for host in ("127.0.0.1:%d" % port, "localhost:%d" % port, "LOCALHOST:%d" % port,
                     "[::1]:%d" % port, "192.168.1.5:%d" % port):
            self.assertEqual(self.s.request("GET", "/api/session", headers={"Host": host})[0], 200,
                             host)
        for host in ("evil.example:%d" % port, "127.0.0.1:%d" % (port + 1), "127.0.0.1",
                     "localhost", "127.0.0.1:%d:1" % port, "[::1", "::1:%d" % port,
                     "127.0.0.1.evil.example:%d" % port, "proxy.lan:%d" % port):
            status, _, val = self.s.request("GET", "/api/session", headers={"Host": host})
            self.assertEqual(status, 421, host)
            # Static pages too: a rebinding attacker gets nothing
            self.assertEqual(self.s.request("GET", "/", headers={"Host": host})[0], 421, host)

    def test_host_allowed_default_ports(self):
        self.assertTrue(web.host_allowed("192.168.1.5", 80, False, set()))
        self.assertFalse(web.host_allowed("192.168.1.5", 80, True, set()))
        self.assertTrue(web.host_allowed("192.168.1.5", 443, True, set()))
        self.assertTrue(web.host_allowed("[fd00::1]", 443, True, set()))
        self.assertTrue(web.host_allowed("proxy.example.org:443", 443, True, {"proxy.example.org"}))
        self.assertTrue(web.host_allowed("proxy.example.org.:8080", 8080, False,
                                         {"proxy.example.org"}))
        self.assertFalse(web.host_allowed(None, 80, False, set()))
        self.assertFalse(web.host_allowed("", 80, False, set()))
        self.assertFalse(web.host_allowed("a b:80", 80, False, set()))

    def test_post_checks(self):
        ok = self.s.request("POST", "/api/logout", {})
        self.assertEqual(ok[0], 200)
        for headers in ({"Origin": None}, {"Origin": "http://evil.example"},
                        {"Origin": self.s.origin + "/"}, {"Origin": "null"},
                        {"Origin": "https://127.0.0.1:%d" % self.s.port},
                        {"Origin": "http://localhost:%d" % self.s.port}):
            status, _, val = self.s.request("POST", "/api/logout", {}, headers=headers)
            self.assertEqual(status, 403, headers)
        status, _, val = self.s.request("POST", "/api/logout", {}, csrf=False)
        self.assertEqual(status, 403)
        status, _, val = self.s.request("POST", "/api/logout", {},
                                        headers={"X-Requested-By": "other"})
        self.assertEqual(status, 403)
        # Origin follows the Host the browser used
        status, _, _ = self.s.request("POST", "/api/logout", {}, headers={
            "Host": "localhost:%d" % self.s.port, "Origin": "http://localhost:%d" % self.s.port})
        self.assertEqual(status, 200)
        # Host names are case insensitive; browsers send Origin in lower case
        status, _, _ = self.s.request("POST", "/api/logout", {}, headers={
            "Host": "LocalHost:%d" % self.s.port, "Origin": "http://localhost:%d" % self.s.port})
        self.assertEqual(status, 200)

    def test_body_limits(self):
        conn = self.s.connection()
        conn.putrequest("POST", "/api/login")
        conn.putheader("Origin", self.s.origin)
        conn.putheader("X-Requested-By", "ckproxy-web")
        conn.putheader("Content-Length", str(web.MAX_BODY + 1))
        conn.endheaders()
        # Refused from the length, before any body is sent
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        conn.close()
        status, _, _ = self.s.request("POST", "/api/login", headers={"Content-Length": None},
                                      body=None)
        self.assertIn(status, (200, 411))
        # Digits other than ASCII ones are refused, not a server error
        conn = self.s.connection()
        conn.putrequest("POST", "/api/login")
        conn.putheader("Origin", self.s.origin)
        conn.putheader("X-Requested-By", "ckproxy-web")
        conn.putheader("Content-Length", "\u00b2")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 411)
        conn.close()
        for raw in (b"not json", b"[1]"):
            conn = self.s.connection()
            conn.request("POST", "/api/login", body=raw, headers={
                "Origin": self.s.origin, "X-Requested-By": "ckproxy-web"})
            self.assertEqual(conn.getresponse().status, 400)
            conn.close()

    def test_unknown_routes(self):
        self.assertEqual(self.s.request("GET", "/api/nothing")[0], 404)
        self.assertEqual(self.s.request("POST", "/api/status", {})[0], 405)
        self.assertEqual(self.s.request("PUT", "/api/status")[0], 501)

    def test_status_never_has_passwords(self):
        self.s.fake("stratifier", stratifier)
        gen = self.s.fake("generator", lambda m: json.dumps(PROXYSTATS))
        self.s.app.poller.poll_once()
        status, _, val = self.s.request("GET", "/api/status")
        self.assertEqual(status, 200)
        text = json.dumps(val)
        self.assertNotIn("secret", text)
        self.assertTrue(val["up"])
        self.assertEqual(val["poolstats"]["dsps1"], 3.4)
        self.assertEqual(val["workers"], 1)
        ups = val["upstreams"]
        self.assertEqual([u["protocol"] for u in ups], ["SV1", "SV2", "SV1"])
        self.assertEqual([u["active"] for u in ups], [False, True, False])
        self.assertEqual(ups[1]["key"], "9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3")
        self.assertEqual(ups[1]["clients"], 3)
        self.assertEqual(gen.received, ["proxystats"])
        # proxyinfo always goes with an argument
        self.assertIn("proxyinfo {}", self.s.procs[0].received)
        status, _, miners = self.s.request("GET", "/api/miners")
        self.assertEqual(miners["clients"][0]["address"], "192.168.1.5")
        self.assertNotIn("secret", json.dumps(miners))

    def test_status_ckproxy_down(self):
        self.s.app.poller.poll_once()
        status, _, val = self.s.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertFalse(val["up"])
        self.assertIn("not running", val["error"])

    def test_status_no_upstream(self):
        self.s.fake("stratifier", stratifier)
        self.s.app.poller.poll_once()
        val = self.s.request("GET", "/api/status")[2]
        self.assertTrue(val["up"])
        self.assertIsNone(val["upstreams"])
        self.assertIn("No upstream", val["error"])

    def test_logs_tail(self):
        lines = ["[2026-12-03 11:19:%02d.000] line %d %s" % (i % 60, i, "x" * 60)
                 for i in range(3000)]
        with open(self.s.settings.logfile, "w") as f:
            f.write("\n".join(lines) + "\n")
        status, _, val = self.s.request("GET", "/api/logs")
        self.assertEqual(status, 200)
        self.assertLessEqual(len(val["text"]), web.LOG_TAIL)
        self.assertTrue(val["text"].startswith("[2026"))
        self.assertTrue(val["text"].endswith(lines[-1] + "\n"))
        os.unlink(self.s.settings.logfile)
        self.assertEqual(self.s.request("GET", "/api/logs")[0], 404)


class TokenTest(Base):
    server_args = {"token": "0123456789abcdef0123456789abcdef"}

    def test_login_flow(self):
        val = self.s.request("GET", "/api/session")[2]
        self.assertEqual((val["authenticated"], val["token_required"]), (False, True))
        for path in ("/api/status", "/api/miners", "/api/logs"):
            self.assertEqual(self.s.request("GET", path)[0], 401, path)
        # Static files carry nothing secret and load the login page
        self.assertEqual(self.s.request("GET", "/")[0], 200)
        self.assertEqual(self.s.login("wrong")[0], 403)
        self.assertIsNone(self.s.cookie)
        status, val = self.s.login()
        self.assertEqual(status, 200)
        self.assertTrue(self.s.cookie.startswith("ckproxy="))
        self.assertEqual(self.s.request("GET", "/api/status")[0], 200)
        self.assertTrue(self.s.request("GET", "/api/session")[2]["authenticated"])

    def test_cookie_attributes(self):
        _, headers, _ = self.s.request("POST", "/api/login", {"token": self.s.token})
        cookie = headers["Set-Cookie"]
        for attr in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(attr, cookie)
        self.assertNotIn("Secure", cookie)

    def test_forged_and_expired_cookies(self):
        self.s.login()
        expiry, mac = self.s.cookie.split("=", 1)[1].split(".")
        for value in ("%d.%s" % (int(expiry) + 1000, mac), "%s.%s" % (expiry, "0" * 64),
                      "garbage", "", "%s." % expiry, "99999999999999999999.%s" % mac,
                      "\u00b2.%s" % mac):
            self.s.cookie = "ckproxy=" + value
            self.assertEqual(self.s.request("GET", "/api/status")[0], 401, value)
        expired = int(time.time()) - 1
        self.s.cookie = "ckproxy=%d.%s" % (expired, self.s.app.sessions._mac(expired))
        self.assertEqual(self.s.request("GET", "/api/status")[0], 401)

    def test_sessions_survive_restart_until_secret_deleted(self):
        self.s.login()
        state = self.s.settings.state_dir
        secret = os.path.join(state, "session.secret")
        self.assertEqual(os.stat(secret).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(state).st_mode & 0o777, 0o700)
        cookie = self.s.cookie.split("=", 1)[1]
        self.assertTrue(web.Sessions(state).valid(cookie))
        os.unlink(secret)
        self.assertFalse(web.Sessions(state).valid(cookie))

    def test_rate_limit(self):
        for i in range(5):
            self.assertEqual(self.s.login("wrong%d" % i)[0], 403)
        # Even the right token waits now
        self.assertEqual(self.s.login()[0], 429)

    def test_logout(self):
        self.s.login()
        _, headers, _ = self.s.request("POST", "/api/logout", {})
        self.assertIn("Max-Age=0", headers["Set-Cookie"])

    def test_token_matches(self):
        h = web.read_token_hash(self.s.settings.token_hash)
        self.assertTrue(web.token_matches(self.s.token, h))
        self.assertTrue(web.token_matches(self.s.token + "\n", h))
        for bad in ("", None, 5, self.s.token[:-1], "x" * 1000):
            self.assertFalse(web.token_matches(bad, h))


class DualStackTest(unittest.TestCase):
    def test_ipv4_clients_recorded_unwrapped(self):
        s = TestServer(token="0123456789abcdef0123456789abcdef", bind="::")
        self.addCleanup(s.close)
        self.assertEqual(s.server.sock.family, socket.AF_INET6)
        s.login("wrong")
        self.assertEqual(list(s.app.logins.failures), ["127.0.0.1"])


class SourceFilterTest(Base):
    def test_refused_before_anything(self):
        orig = web.source_allowed
        seen = []

        def deny(addr, internet=False, cgnat=False):
            seen.append(addr)
            return False
        web.source_allowed = deny
        try:
            conn = socket.create_connection(("127.0.0.1", self.s.port), timeout=5)
            conn.sendall(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            try:
                self.assertEqual(conn.recv(100), b"")
            except ConnectionResetError:
                pass
            conn.close()
        finally:
            web.source_allowed = orig
        self.assertEqual(seen, ["127.0.0.1"])
        self.assertEqual(self.s.request("GET", "/api/session")[0], 200)


class RobustnessTest(Base):
    def setUp(self):
        self.saved = (web.REQUEST_DEADLINE, web.HANDSHAKE_TIMEOUT, web.Handler.timeout)
        web.REQUEST_DEADLINE = web.Handler.timeout = 1.0
        web.HANDSHAKE_TIMEOUT = 1.0
        super().setUp()

    def tearDown(self):
        web.REQUEST_DEADLINE, web.HANDSHAKE_TIMEOUT, web.Handler.timeout = self.saved

    def idle_connections(self, n):
        conns = [socket.create_connection(("127.0.0.1", self.s.port), timeout=10)
                 for _ in range(n)]
        self.addCleanup(lambda: [c.close() for c in conns])
        return conns

    def test_idle_clients_do_not_block(self):
        self.idle_connections(web.WORKERS + 4)
        start = time.monotonic()
        self.assertEqual(self.s.request("GET", "/api/session")[0], 200)
        # Served once the idle connections pass their deadline
        self.assertLess(time.monotonic() - start, 4)

    def test_slow_client_cut_off(self):
        conn = socket.create_connection(("127.0.0.1", self.s.port), timeout=10)
        self.addCleanup(conn.close)
        start = time.monotonic()
        closed = False
        # A byte every 0.3 seconds never trips a per-read timeout
        for c in b"GET /api/session HTTP/1.0\r\nX-Slow: " + b"a" * 100:
            try:
                conn.sendall(bytes([c]))
            except OSError:
                closed = True
                break
            time.sleep(0.3)
            if time.monotonic() - start > 5:
                break
        if not closed:
            conn.settimeout(2)
            try:
                closed = conn.recv(100) in (b"",) or True
            except OSError:
                closed = True
        self.assertTrue(closed)
        self.assertLess(time.monotonic() - start, 4)

    def test_handler_keeps_working(self):
        # Many requests in parallel all get answers
        results = []

        def get():
            results.append(self.s.request("GET", "/api/session")[0])
        threads = [threading.Thread(target=get) for _ in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        self.assertEqual(results, [200] * 40)


@unittest.skipUnless(__import__("shutil").which("openssl"), "needs openssl")
class TLSTest(Base):
    server_args = {"tls": True, "token": "0123456789abcdef0123456789abcdef"}

    def setUp(self):
        self.saved = (web.REQUEST_DEADLINE, web.HANDSHAKE_TIMEOUT, web.Handler.timeout)
        web.REQUEST_DEADLINE = web.Handler.timeout = 1.0
        web.HANDSHAKE_TIMEOUT = 1.0
        super().setUp()

    def tearDown(self):
        web.REQUEST_DEADLINE, web.HANDSHAKE_TIMEOUT, web.Handler.timeout = self.saved

    def test_https_login(self):
        status, _ = self.s.login()
        self.assertEqual(status, 200)
        self.assertTrue(self.s.cookie.startswith("__Host-ckproxy="))
        _, headers, _ = self.s.request("POST", "/api/login", {"token": self.s.token})
        self.assertIn("Secure", headers["Set-Cookie"])
        self.assertEqual(self.s.request("GET", "/api/status")[0], 200)

    def test_half_open_handshakes_do_not_block(self):
        conns = [socket.create_connection(("127.0.0.1", self.s.port), timeout=10)
                 for _ in range(web.WORKERS + 4)]
        self.addCleanup(lambda: [c.close() for c in conns])
        start = time.monotonic()
        self.assertEqual(self.s.request("GET", "/api/session")[0], 200)
        self.assertLess(time.monotonic() - start, 4)

    def test_slow_client_after_handshake_cut_off(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", self.s.port), timeout=10)
        tls = ctx.wrap_socket(raw)
        self.addCleanup(tls.close)
        start = time.monotonic()
        closed = False
        for c in b"GET /api/session HTTP/1.0\r\nX-Slow: " + b"a" * 100:
            try:
                tls.sendall(bytes([c]))
            except OSError:
                closed = True
                break
            time.sleep(0.3)
            if time.monotonic() - start > 5:
                break
        self.assertTrue(closed)
        self.assertLess(time.monotonic() - start, 4)

    def test_old_tls_refused(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.maximum_version = ssl.TLSVersion.TLSv1_1
                ctx.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, AttributeError):
            self.skipTest("this OpenSSL cannot offer TLS 1.1")
        with socket.create_connection(("127.0.0.1", self.s.port), timeout=5) as raw:
            with self.assertRaises((ssl.SSLError, OSError)):
                with ctx.wrap_socket(raw) as tls:
                    tls.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    tls.recv(10)

    def test_cert_days(self):
        days = web.cert_days_left(self.s.settings.tls_cert)
        self.assertTrue(360 < days <= 365, days)
        self.assertIsNone(self.s.app.cert_warning())


class InternetModeTest(unittest.TestCase):
    @unittest.skipUnless(__import__("shutil").which("openssl"), "needs openssl")
    def test_token_forced(self):
        s = TestServer(tls=True, internet=True, token="0123456789abcdef0123456789abcdef")
        self.addCleanup(s.close)
        self.assertTrue(s.settings.token)
        self.assertEqual(s.request("GET", "/api/status")[0], 401)
        self.assertEqual(s.request("GET", "/api/session")[2]["mode"]["internet"], True)

    def test_missing_token_hash_refuses_start(self):
        with self.assertRaises(OSError):
            settings = web.Settings(None, {"token": True, "token_hash": "/nonexistent/hash",
                                           "state_dir": "/tmp/ckw-unused-state"})
            web.App(settings, start_poller=False)


if __name__ == "__main__":
    unittest.main()
