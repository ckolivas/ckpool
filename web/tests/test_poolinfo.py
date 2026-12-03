"""The pool in use: its TCP connect latency, and the block ckproxy's miners
are working on, read by subscribing to ckproxy's miner port and decoding the
coinbase."""

import json
import os
import socket
import threading
import time
import unittest

from helpers import TestServer, free_port, short_tempdir, web

OURS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def coinbase_job(height=978563, tag=b"/ckpool.org/", outputs=None, enonce1="cb0f116b",
                 nonce2len=8, witness=False):
    """A stratum job, as (subscribe result, notify params), whose coinbase
    pays outputs, a list of (satoshis, script hex)."""
    if outputs is None:
        outputs = [(306932257, "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
                   (6263923, "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"),
                   (0, "6a24aa21a9ed" + "11" * 32)]
    hb = height.to_bytes((height.bit_length() + 8) // 8, "little")
    prefix = bytes([len(hb)]) + hb + b"\x01\x02" + tag
    scriptlen = len(prefix) + len(enonce1) // 2 + nonce2len
    coinb1 = ("01000000" + ("0001" if witness else "") + "01" + "00" * 32 + "ffffffff"
              + bytes([scriptlen]).hex() + prefix.hex())
    outs = bytes([len(outputs)]).hex()
    for value, script in outputs:
        outs += value.to_bytes(8, "little").hex() + bytes([len(script) // 2]).hex() + script
    coinb2 = "ffffffff" + outs + "00000000"
    sub = [[["mining.notify", "1"]], enonce1, nonce2len]
    notify = ["1", "00" * 32, coinb1, coinb2, [], "20000000", "1701f0a3", "6939a1c5", True]
    return sub, notify


class FakeStratum:
    """A stratum server that answers a subscribe with a job, as ckproxy
    does for a client that never authorises."""

    def __init__(self, job=None, send_notify=True, refuse=False):
        self.job = job or coinbase_job()
        self.send_notify = send_notify
        self.refuse = refuse
        self.received = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            f = conn.makefile("rb")
            line = f.readline()
            if not line:
                continue
            msg = json.loads(line)
            self.received.append(msg)
            sub, notify = self.job
            if self.refuse:
                reply = [{"id": msg["id"], "result": None, "error": [20, "no"]}]
            else:
                reply = [{"id": msg["id"], "result": sub, "error": None},
                         {"id": None, "method": "mining.set_difficulty", "params": [10000]}]
                if self.send_notify:
                    reply.append({"id": None, "method": "mining.notify", "params": notify})
            conn.sendall(b"".join(json.dumps(m).encode() + b"\n" for m in reply))

    def close(self):
        # A plain close leaves accept() blocked and the port listening
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        for c in self.conns:
            c.close()


class DecodeTest(unittest.TestCase):
    def test_addresses(self):
        # BIP173, BIP350 and base58 vectors
        cases = [
            ("0014751e76e8199196d454941c45d1b3a323f1433bd6", "main", OURS),
            ("00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", "test",
             "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"),
            ("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "main",
             "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
            ("76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac", "main",
             "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),
            ("a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87", "main",
             "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"),
        ]
        for script, network, address in cases:
            self.assertEqual(web.decode_output_script(bytes.fromhex(script), network),
                             {"address": address}, script)
        regtest = web.decode_output_script(bytes.fromhex(cases[0][0]), "regtest")["address"]
        self.assertTrue(regtest.startswith("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k"))

    def test_other_outputs(self):
        self.assertEqual(web.decode_output_script(bytes.fromhex("6a0568656c6c6f"), "main"),
                         {"op_return": "hello"})
        self.assertEqual(web.decode_output_script(bytes.fromhex("6a4c0568656c6c6f"), "main"),
                         {"op_return": "hello"})
        self.assertEqual(web.decode_output_script(b"\x6a", "main"), {"op_return": ""})
        self.assertEqual(web.decode_output_script(b"\x51", "main"), {"script": "51"})
        # A version 0 program must be 20 or 32 bytes
        odd = "0010" + "00" * 16
        self.assertEqual(web.decode_output_script(bytes.fromhex(odd), "main"), {"script": odd})

    def test_networks(self):
        h160 = bytes(range(20))
        cases = [
            (OURS + ".rig", "main"),
            ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "main"),
            ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "main"),
            # BIP173 testnet vector, upper case is valid bech32 too
            ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "test"),
            ("TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX.x", "test"),
            (web.base58check(0x6f, h160), "test"),
            (web.base58check(0xc4, h160) + ".rig", "test"),
            (web.segwit_address("bcrt", 0, h160) + ".x", "regtest"),
            (web.segwit_address("bcrt", 1, bytes(32)), "regtest"),
            # Account names, and things that only look like addresses
            ("miner.rig1", "main"), ("Mike.s19", "main"), ("nick", "main"), ("2fast", "main"),
            ("tb1qabc", "main"), ("bcrt1qabc.x", "main"), ("someuser.worker", "main"),
            ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsy", "main"),
            ("Tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "main"),
            (web.base58check(0x6f, h160)[:-1] + "z", "main"),
            (web.base58check(0x6f, h160 + b"\0"), "main"),
            ("m" * 200, "main"), (None, "main"), ("", "main"),
        ]
        for auth, network in cases:
            self.assertEqual(web.address_network(auth), network, auth)

    def test_difficulty(self):
        self.assertAlmostEqual(web.nbits_difficulty("1d00ffff"), 1.0)
        self.assertAlmostEqual(web.nbits_difficulty("1701f0a3") / 1e12, 145.0889, places=3)
        # Only 4 bytes of hex: a longer one would take forever to raise to
        for bad in ("ff" * 64, "1d00ff", "1d00ffzz", ""):
            with self.assertRaises(ValueError):
                web.nbits_difficulty(bad)
        sub, notify = coinbase_job()
        notify[6] = "ff" * 64
        with self.assertRaises(ValueError):
            web.decode_job(sub, notify)

    def test_height(self):
        self.assertEqual(web.coinbase_height(bytes.fromhex("0383ee0e")), 978563)
        self.assertEqual(web.coinbase_height(b"\x51"), 1)
        self.assertEqual(web.coinbase_height(b"\x00"), 0)
        self.assertIsNone(web.coinbase_height(b""))
        self.assertIsNone(web.coinbase_height(b"\x4c\x01\x02"))

    def test_decode_job(self):
        for witness in (False, True):
            block = web.decode_job(*coinbase_job(witness=witness), auth=OURS + ".ckproxy")
            self.assertEqual(block["height"], 978563)
            self.assertAlmostEqual(block["difficulty"] / 1e12, 145.0889, places=3)
            self.assertIn("/ckpool.org/", block["scriptsig"])
            self.assertEqual(block["value"], 306932257 + 6263923)
            outs = block["outputs"]
            self.assertEqual([o.get("address") for o in outs],
                             [OURS, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", None])
            self.assertEqual([o["ours"] for o in outs], [True, False, False])
            self.assertTrue(outs[2]["op_return"].startswith(".!.."))
        # Not ours when ckproxy authorises as someone else
        block = web.decode_job(*coinbase_job(), auth="someone")
        self.assertFalse(any(o["ours"] for o in block["outputs"]))

    def test_malformed_jobs(self):
        sub, notify = coinbase_job()
        bad = [
            (sub, notify[:5]),
            (sub[:2], notify),
            ([sub[0], 5, 8], notify),
            ([sub[0], sub[1], 99], notify),
            (sub, notify[:2] + ["zz"] + notify[3:]),
            (sub, notify[:3] + [notify[3][:20]] + notify[4:]),
        ]
        for s, n in bad:
            with self.assertRaises(ValueError):
                web.decode_job(s, n)

    def test_miner_address(self):
        self.assertEqual(web.miner_address({"host": "0.0.0.0", "port": 3333}), ("127.0.0.1", 3333))
        self.assertEqual(web.miner_address({"host": "", "port": 3333}), ("127.0.0.1", 3333))
        self.assertEqual(web.miner_address({"host": "[::]", "port": 3333}), ("::1", 3333))
        self.assertEqual(web.miner_address({"host": "192.168.1.170", "port": 3334}),
                         ("192.168.1.170", 3334))
        self.assertIsNone(web.miner_address({"host": "x", "port": None}))


class NetworkTest(unittest.TestCase):
    def test_latency(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        ms = web.tcp_connect_ms("127.0.0.1", listener.getsockname()[1])
        self.assertIsInstance(ms, float)
        self.assertLess(ms, 1000)
        self.assertIsNone(web.tcp_connect_ms("127.0.0.1", free_port()))
        self.assertIsNone(web.tcp_connect_ms("no-such-host.invalid", 3333))

    def test_latency_timeout_is_overall(self):
        # Several addresses that never answer share one timeout
        real = web.socket.getaddrinfo
        blackhole = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 3333))
        web.socket.getaddrinfo = lambda *a, **k: [blackhole] * 4
        self.addCleanup(setattr, web.socket, "getaddrinfo", real)
        start = time.monotonic()
        self.assertIsNone(web.tcp_connect_ms("pool.example", 3333, timeout=0.6))
        self.assertLess(time.monotonic() - start, 1.5)

    def test_fetch_job(self):
        pool = FakeStratum()
        self.addCleanup(pool.close)
        sub, notify = web.fetch_job("127.0.0.1", pool.port)
        self.assertEqual((sub, notify), tuple(json.loads(json.dumps(coinbase_job()))))
        # Subscribed under its own agent, and never authorised
        self.assertEqual(pool.received, [{"id": 1, "method": "mining.subscribe",
                                          "params": [web.POOLINFO_AGENT]}])

    def test_fetch_job_failures(self):
        silent = FakeStratum(send_notify=False)
        self.addCleanup(silent.close)
        with self.assertRaises(TimeoutError):
            web.fetch_job("127.0.0.1", silent.port, timeout=0.5)
        refused = FakeStratum(refuse=True)
        self.addCleanup(refused.close)
        with self.assertRaises(ValueError):
            web.fetch_job("127.0.0.1", refused.port)
        with self.assertRaises(OSError):
            web.fetch_job("127.0.0.1", free_port())


class FakePoller:
    def __init__(self, upstreams):
        self.snapshot = {"upstreams": upstreams}


class PoolInfoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = short_tempdir()
        self.addCleanup(self.tmp.cleanup)
        self.pool = FakeStratum()
        self.addCleanup(self.pool.close)
        self.conf = os.path.join(self.tmp.name, "ckproxy.conf")
        with open(self.conf, "w") as f:
            json.dump({"proxy": [], "serverurl": ["0.0.0.0:%d" % self.pool.port]}, f)

    def settings(self):
        return web.Settings(None, {"proxy_conf": self.conf, "state_dir": self.tmp.name,
                                   "sockdir": self.tmp.name})

    def test_refresh(self):
        url = "127.0.0.1:%d" % self.pool.port
        upstreams = [{"url": "down.example:3333", "active": False},
                     {"url": url, "auth": OURS + ".ckproxy", "active": True}]
        info = web.PoolInfo(self.settings(), FakePoller(upstreams))
        info.refresh()
        snap = info.snapshot
        self.assertEqual(snap["latency"]["url"], url)
        self.assertIsInstance(snap["latency"]["ms"], float)
        self.assertIsNone(snap["block_error"])
        self.assertEqual(snap["block"]["height"], 978563)
        self.assertEqual(snap["block"]["url"], url)
        self.assertTrue(snap["block"]["outputs"][0]["ours"])

    def test_latency_once_a_minute(self):
        calls = []
        real = web.tcp_connect_ms
        web.tcp_connect_ms = lambda host, port, timeout=5.0: calls.append((host, port)) or 12.5
        self.addCleanup(setattr, web, "tcp_connect_ms", real)
        pools = [{"url": "127.0.0.1:%d" % self.pool.port, "active": True},
                 {"url": "127.0.0.1:1", "active": False}]
        info = web.PoolInfo(self.settings(), FakePoller(pools))
        info.refresh()
        info.refresh()
        # The job is read each time, the latency only once
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(self.pool.received), 2)
        self.assertEqual(info.snapshot["latency"]["ms"], 12.5)
        # Again after a minute
        info.latency_at -= web.LATENCY_INTERVAL
        info.refresh()
        self.assertEqual(len(calls), 2)
        # and straight away for another pool
        pools[0]["active"], pools[1]["active"] = False, True
        info.refresh()
        self.assertEqual(calls[-1], ("127.0.0.1", 1))
        self.assertEqual(info.snapshot["latency"]["url"], "127.0.0.1:1")

    def test_refresh_without_job(self):
        self.pool.send_notify = False
        url = "127.0.0.1:%d" % free_port()
        info = web.PoolInfo(self.settings(), FakePoller([{"url": url, "active": True}]))
        info.timeout = 0.5
        start = time.monotonic()
        info.refresh()
        self.assertLess(time.monotonic() - start, 3)
        self.assertIsNone(info.snapshot["latency"]["ms"])
        self.assertIsNone(info.snapshot["block"])
        self.assertIn("Cannot read the current job", info.snapshot["block_error"])
        # Before ckproxy opens its miner port
        self.pool.close()
        info.refresh()
        self.assertEqual(info.snapshot["block_error"], "ckproxy is not accepting miners yet")

    def test_no_active_pool(self):
        info = web.PoolInfo(self.settings(), FakePoller([{"url": "a:1", "active": False}]))
        info.refresh()
        self.assertIsNone(info.snapshot["latency"])
        self.assertIsNone(info.snapshot["block"])
        self.assertFalse(self.pool.received)

    def test_not_wanted_at_boot(self):
        # monotonic() starts near zero at boot: nobody has looked yet then
        info = web.PoolInfo(self.settings(), FakePoller([]))
        self.assertFalse(info.wanted_recently(1.0))
        info.wanted = 0.5
        self.assertTrue(info.wanted_recently(1.0))
        self.assertFalse(info.wanted_recently(0.5 + web.POOLINFO_IDLE))

    def test_only_while_wanted(self):
        url = "127.0.0.1:%d" % self.pool.port
        info = web.PoolInfo(self.settings(), FakePoller([{"url": url, "active": True}]))
        info.start()
        time.sleep(0.5)
        # Nobody has looked at the status page yet
        self.assertFalse(self.pool.received)
        info.want()
        for _ in range(50):
            if info.snapshot.get("block"):
                break
            time.sleep(0.1)
        self.assertEqual(info.snapshot["block"]["height"], 978563)


class ActiveChangeTest(unittest.TestCase):
    def test_pool_switch_wakes_pool_info(self):
        s = TestServer()
        self.addCleanup(s.close)
        stats = {"proxy": [
            {"id": 0, "url": "a.example:3333", "auth": "x", "alive": True, "disabled": False},
            {"id": 1, "url": "b.example:3333", "auth": "x", "alive": True, "disabled": False}]}
        s.fake("stratifier", lambda m: json.dumps(
            {"poolstats": {}, "proxyinfo {}": {}, "workers": {"workers": []},
             "clients": {"clients": []}}.get(m, {})))
        s.fake("generator", lambda m: json.dumps(stats))
        wake = s.app.poolinfo.wake
        s.app.poller.poll_once()
        self.assertTrue(wake.is_set())
        wake.clear()
        s.app.poller.poll_once()
        self.assertFalse(wake.is_set())
        # Failover to the second pool
        stats["proxy"][0]["alive"] = False
        s.app.poller.poll_once()
        self.assertTrue(wake.is_set())


class StatusTest(unittest.TestCase):
    def test_status_and_clients(self):
        s = TestServer()
        self.addCleanup(s.close)
        clients = {"clients": [
            {"id": 1, "workername": "a.rig", "useragent": "cgminer", "authorised": True},
            {"id": 2, "useragent": web.POOLINFO_AGENT, "authorised": False},
            {"id": 3, "useragent": web.POOLINFO_AGENT, "authorised": True}]}
        s.fake("stratifier", lambda m: json.dumps(
            {"poolstats": {}, "proxyinfo {}": {}, "workers": {"workers": []},
             "clients": clients}.get(m, {})))
        s.app.poller.poll_once()
        # Its own short lived subscribe is not a miner; anything authorised is
        self.assertEqual([c["id"] for c in s.app.poller.snapshot["clients"]], [1, 3])
        self.assertIsNone(s.app.poolinfo.wanted)
        status, _, val = s.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertIn("poolinfo", val)
        self.assertIsNotNone(s.app.poolinfo.wanted)


if __name__ == "__main__":
    unittest.main()
