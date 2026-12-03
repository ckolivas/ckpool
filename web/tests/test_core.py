"""Control socket client, password stripping, pool validation, config
editing, the source address filter and settings."""

import json
import os
import struct
import tempfile
import unittest

from helpers import FakeProcess, short_tempdir, web

CKPOOL_KEY = "9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3"
# sv2-spec 04 4.7.1 test vector, as in test/sv2_authority_b58.c
SPEC_KEY = "9bXiEd8boQVhq7WddEcERUL5tyyJVFYdU8th3HfbNXK3Yw6GRXh"
SPEC_RAW = bytes([118, 99, 112, 0, 151, 156, 28, 17, 175, 12, 48, 11, 205, 140, 127, 228,
                  134, 16, 252, 233, 185, 193, 30, 61, 174, 227, 90, 224, 176, 138, 116, 85])


class SocketClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = short_tempdir()
        self.dir = self.tmp.name
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.close()
        self.tmp.cleanup()

    def fake(self, name, handler):
        p = FakeProcess(self.dir, name, handler)
        self.procs.append(p)
        return p

    def test_round_trip(self):
        p = self.fake("listener", lambda m: "pong")
        self.assertEqual(web.ckp_command(self.dir, "listener", "ping"), "pong")
        self.assertEqual(p.received, ["ping"])

    def test_large_reply(self):
        big = {"clients": [{"id": i, "workername": "bc1qexample.rig%d" % i} for i in range(40000)]}
        text = json.dumps(big)
        self.assertGreater(len(text), 1 << 20)
        self.fake("stratifier", lambda m: text)
        self.assertEqual(web.ckp_json(self.dir, "stratifier", "clients"), big)

    def test_reply_over_cap(self):
        self.fake("stratifier", lambda m: struct.pack("<I", web.MAX_REPLY + 1))
        with self.assertRaises(web.CkproxyError):
            web.ckp_command(self.dir, "stratifier", "clients")

    def test_truncated_reply(self):
        self.fake("stratifier", lambda m: struct.pack("<I", 100) + b"{}")
        with self.assertRaises(web.CkproxyDown):
            web.ckp_command(self.dir, "stratifier", "clients")

    def test_no_reply_times_out(self):
        import threading
        hold = threading.Event()
        self.fake("generator", lambda m: hold.wait(5) and None)
        with self.assertRaises(web.CkproxyDown):
            web.ckp_command(self.dir, "generator", "proxystats", timeout=0.3)
        hold.set()

    def test_down(self):
        with self.assertRaises(web.CkproxyDown):
            web.ckp_command(self.dir, "listener", "ping")
        # A socket file left behind by a stopped ckproxy refuses connections
        p = self.fake("listener", lambda m: "pong")
        p.stop()
        self.assertTrue(os.path.exists(p.path))
        with self.assertRaises(web.CkproxyDown):
            web.ckp_command(self.dir, "listener", "ping")

    def test_json_errors(self):
        self.fake("stratifier", lambda m: '{"error":"Failed to find id key"}' if m.startswith("getproxy")
                  else "not json" if m == "x" else "[1]")
        with self.assertRaisesRegex(web.CkproxyError, "Failed to find id key"):
            web.ckp_json(self.dir, "stratifier", "getproxy {}")
        with self.assertRaisesRegex(web.CkproxyError, "not JSON"):
            web.ckp_json(self.dir, "stratifier", "x")
        with self.assertRaisesRegex(web.CkproxyError, "not a JSON object"):
            web.ckp_json(self.dir, "stratifier", "y")


class StripPasswordsTest(unittest.TestCase):
    def test_proxystats_and_proxyinfo(self):
        # Shapes as ckproxy sends them
        proxystats = {"proxy": [{"id": 0, "url": "a:1", "auth": "u", "pass": "secret",
                                 "subproxies": [{"pass": "secret2"}]}]}
        proxyinfo = {"proxies": [{"id": 0, "baseurl": "a:1", "pass": "secret"}]}
        for reply in (proxystats, proxyinfo):
            stripped = web.strip_passwords(reply)
            self.assertNotIn("secret", json.dumps(stripped))
            self.assertNotIn('"pass"', json.dumps(stripped))
        self.assertEqual(web.strip_passwords(proxystats)["proxy"][0]["auth"], "u")


class PoolUrlTest(unittest.TestCase):
    def test_authority_key(self):
        self.assertEqual(web.authority_pubkey(SPEC_KEY), SPEC_RAW)
        self.assertIsNotNone(web.authority_pubkey(CKPOOL_KEY))
        # One character changed breaks the checksum
        self.assertIsNone(web.authority_pubkey(CKPOOL_KEY[:-1] + "4"))
        for bad in ("", "0OIl", CKPOOL_KEY[:-2], "1" * 51, "x" * 200):
            self.assertIsNone(web.authority_pubkey(bad), bad)

    def test_sv1(self):
        for url in ("stratum.ckpool.org:3333", "stratum+tcp://stratum.ckpool.org:3333",
                    "10.0.0.2:3333"):
            info = web.parse_pool_url(url)
            self.assertFalse(info["sv2"], url)
            self.assertEqual(info["port"], 3333)
        info = web.parse_pool_url("[2001:db8::1]:3333")
        self.assertEqual((info["host"], info["port"]), ("2001:db8::1", 3333))

    def test_sv2(self):
        for url in ("stratum.ckpool.org:3336/" + CKPOOL_KEY,
                    "stratum2+tcp://stratum.ckpool.org:3336/" + CKPOOL_KEY):
            info = web.parse_pool_url(url)
            self.assertTrue(info["sv2"], url)
            self.assertEqual(info["key"], CKPOOL_KEY)

    def test_rejected(self):
        for url in ("", "stratum.ckpool.org", "stratum.ckpool.org:0", "stratum.ckpool.org:65536",
                    "stratum.ckpool.org:33x", ":3333", "://a:1", "a b:1", "a:1\n",
                    "2001:db8::1:3333", "[2001:db8::1]3333", "[nothost]:1",
                    # A mistyped key must not quietly become an SV1 pool
                    "stratum.ckpool.org:3336/" + CKPOOL_KEY[:-1] + "4",
                    "stratum.ckpool.org:3336/" + CKPOOL_KEY + "/x",
                    "stratum.ckpool.org:3336/notakey",
                    "stratum2+tcp://stratum.ckpool.org:3336",
                    "a" * 300 + ":1"):
            with self.assertRaises(ValueError, msg=url):
                web.parse_pool_url(url)

    def test_entry(self):
        web.check_pool_entry({"url": "a:1", "auth": "bc1q", "pass": None})
        for bad in ({"url": "a:1", "auth": ""}, {"url": "a:1", "auth": "a b"},
                    {"url": "a:1", "auth": "x", "pass": "a\nb"}, {"url": "a:1", "auth": "x", "pass": 3}):
            with self.assertRaises(ValueError, msg=bad):
                web.check_pool_entry(bad)

    def test_downgrade(self):
        sv1 = web.parse_pool_url("a:1")
        sv2 = web.parse_pool_url("b:2/" + CKPOOL_KEY)
        self.assertEqual(web.downgrade_warnings([sv2, sv2]), [])
        self.assertEqual(web.downgrade_warnings([sv1, sv2]), [])
        warnings = web.downgrade_warnings([sv2, sv1, sv2, sv1])
        self.assertEqual(len(warnings), 2)
        self.assertEqual(warnings[0], "Pool 2 (a:1) is Stratum V1, which is less secure than "
                                      "Stratum V2.")


CONFIG = {
    "proxy": [
        {"url": "stratum.ckpool.org:3333", "auth": "bc1qone", "pass": "secret1"},
        {"url": "stratum.ckpool.org:3336/" + CKPOOL_KEY, "auth": "bc1qtwo", "pass": "secret2",
         "jds": "127.0.0.1:3334"},
    ],
    "serverurl": ["0.0.0.0:3334"],
    "mindiff": 1,
    "startdiff": 10000,
    "maxclients": 50,
    "logdir": "/var/log/ckproxy",
}


class ConfigTest(unittest.TestCase):
    def test_view_has_no_passwords(self):
        pools = web.config_pools(CONFIG)
        self.assertEqual([p["url"] for p in pools], [e["url"] for e in CONFIG["proxy"]])
        self.assertNotIn("secret", json.dumps(pools))
        self.assertTrue(all(p["has_pass"] for p in pools))

    def test_reorder_keeps_passwords_and_members(self):
        new = web.build_config(CONFIG, [
            {"url": CONFIG["proxy"][1]["url"], "auth": "bc1qtwo", "pass": None, "orig": 1},
            {"url": CONFIG["proxy"][0]["url"], "auth": "bc1qone", "pass": None, "orig": 0},
        ])
        self.assertEqual(new["proxy"][0], CONFIG["proxy"][1])
        self.assertEqual(new["proxy"][1], CONFIG["proxy"][0])
        for key in ("serverurl", "mindiff", "startdiff", "maxclients", "logdir"):
            self.assertEqual(new[key], CONFIG[key])
        self.assertEqual(list(new), list(CONFIG))

    def test_new_and_changed(self):
        new = web.build_config(CONFIG, [
            {"url": "pool.example:3333", "auth": "bc1qnew", "pass": "pw", "orig": 0},
            {"url": "other.example:3333", "auth": "bc1qnew", "pass": None, "orig": None},
            {"url": "third.example:3333", "auth": "bc1qnew", "pass": "", "orig": None},
        ])
        self.assertEqual(new["proxy"][0], {"url": "pool.example:3333", "auth": "bc1qnew", "pass": "pw"})
        self.assertEqual(new["proxy"][1]["pass"], "x")
        self.assertEqual(new["proxy"][2]["pass"], "x")
        # The original is untouched
        self.assertEqual(CONFIG["proxy"][0]["pass"], "secret1")

    def test_rejects(self):
        good = {"url": "a:1", "auth": "u", "pass": None, "orig": None}
        for pools in ([], None, [dict(good, orig=2)], [dict(good, orig=True)],
                      [dict(good, url="a")], [good] * 65):
            with self.assertRaises(ValueError, msg=pools):
                web.build_config(CONFIG, pools)

    def test_listen_port(self):
        pools = [{"url": "a:1", "auth": "u", "pass": None, "orig": 0}]
        self.assertEqual(web.config_listen(CONFIG)["port"], 3334)
        new = web.build_config(CONFIG, pools, 3350)
        self.assertEqual(new["serverurl"], ["0.0.0.0:3350"])
        self.assertEqual(web.build_config(CONFIG, pools, 3334)["serverurl"], ["0.0.0.0:3334"])
        for port in (0, 70000, "3334", True):
            with self.assertRaises(ValueError):
                web.build_config(CONFIG, pools, port)
        hand = dict(CONFIG, serverurl=["0.0.0.0:3334", "[::]:3335"])
        self.assertFalse(web.config_listen(hand)["editable"])
        with self.assertRaises(ValueError):
            web.build_config(hand, pools, 3350)
        # Unchanged is fine even when not editable
        web.build_config(hand, pools, 3334)
        self.assertFalse(web.config_listen(dict(CONFIG, sv2url=["0.0.0.0:3336"]))["editable"])
        # str.isdigit() takes "²", which int() refuses
        odd = web.config_listen({"serverurl": "0.0.0.0:\u00b2"})
        self.assertEqual((odd["port"], odd["editable"]), (None, False))
        default = web.config_listen({"proxy": []})
        self.assertEqual(default["port"], 3334)
        self.assertEqual(web.build_config({"proxy": []}, [dict(pools[0], orig=None)], 3340)["serverurl"], ["0.0.0.0:3340"])

    def test_load_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ckproxy.conf")
            with open(path, "wb") as f:
                f.write(web.dump_config(CONFIG))
            doc, version = web.load_config(path)
            self.assertEqual(doc, CONFIG)
            self.assertEqual(len(version), 64)
            with open(path, "w") as f:
                f.write('{"proxy": [')
            with self.assertRaisesRegex(ValueError, "not valid JSON"):
                web.load_config(path)


class SourceFilterTest(unittest.TestCase):
    LAN = ("127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.10",
           "169.254.1.1", "::1", "fd00::1", "fe80::1", "fe80::1%eth0", "::ffff:192.168.1.10",
           "::ffff:127.0.0.1")
    INTERNET = ("8.8.8.8", "172.32.0.1", "192.169.0.1", "100.64.0.1", "2001:4860::8888",
                "::ffff:8.8.8.8", "::ffff:100.100.1.1", "0.0.0.0", "::", "not an address")
    TAILSCALE = ("100.64.0.1", "100.127.255.254", "::ffff:100.100.1.1")

    def test_lan_only(self):
        for addr in self.LAN:
            self.assertTrue(web.source_allowed(addr), addr)
        for addr in self.INTERNET:
            self.assertFalse(web.source_allowed(addr), addr)

    def test_cgnat_opt_in(self):
        for addr in self.TAILSCALE:
            self.assertTrue(web.source_allowed(addr, cgnat=True), addr)
        self.assertFalse(web.source_allowed("100.128.0.1", cgnat=True))
        self.assertFalse(web.source_allowed("8.8.8.8", cgnat=True))

    def test_internet(self):
        for addr in self.LAN + self.INTERNET:
            self.assertTrue(web.source_allowed(addr, internet=True), addr)


class SettingsTest(unittest.TestCase):
    def write(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_defaults(self):
        s = web.Settings(self.write("[web]\n"))
        self.assertEqual(s.port, 8080)
        self.assertFalse(s.internet)
        self.assertFalse(s.token)
        self.assertFalse(s.tls)

    def test_lan_token(self):
        s = web.Settings(self.write("[web]\ntoken = true\nhostnames = proxy.lan, Rig.Local\n"))
        self.assertTrue(s.token)
        self.assertEqual(s.hostnames, {"proxy.lan", "rig.local"})

    def test_internet_forces_token(self):
        s = web.Settings(self.write("[web]\ninternet = true\ntoken = false\n"
                                    "tls_cert = /c.pem\ntls_key = /k.pem\n"))
        self.assertTrue(s.token)
        self.assertTrue(s.tls)

    def test_internet_needs_tls(self):
        with self.assertRaisesRegex(web.SettingsError, "tls_cert"):
            web.Settings(self.write("[web]\ninternet = true\n"))
        with self.assertRaises(web.SettingsError):
            web.Settings(self.write("[web]\ninternet = true\ntls_cert = /c.pem\n"))

    def test_bad(self):
        for text in ("[web]\nport = 0\n", "[web]\nport = x\n", "[web]\ninternet = maybe\n",
                     "[web]\ntls_cert = /c.pem\n", "no section\n"):
            with self.assertRaises(web.SettingsError, msg=text):
                web.Settings(self.write(text))
        with self.assertRaises(web.SettingsError):
            web.Settings("/nonexistent/ckproxy-web.conf")


if __name__ == "__main__":
    unittest.main()
