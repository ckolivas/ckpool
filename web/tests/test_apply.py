"""The pool editor: validation, the connection test, and saving and applying
a config against a real ckproxy restarted the way systemd does, including the
rollback when the new config cannot start and the lock against a second
save."""

import json
import os
import socket
import subprocess
import threading
import time
import unittest

from helpers import TestServer, free_port, web

CKPOOL = os.environ.get("CKPOOL_BIN") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src", "ckpool")
KEY = "9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3"
ADDR = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


class Supervisor:
    """Restart=always for ckproxy, as systemd runs it."""

    def __init__(self, binary, conf, sockdir, delay=0.5):
        self.cmd = [binary, "-q", "-c", conf, "-s", sockdir]
        self.delay = delay
        self.starts = 0
        self.proc = None
        self.running = True
        self.log = open(os.path.join(os.path.dirname(conf), "supervisor.log"), "ab")
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while self.running:
            self.proc = subprocess.Popen(self.cmd, stdout=self.log, stderr=subprocess.STDOUT)
            self.starts += 1
            self.proc.wait()
            time.sleep(self.delay)

    def stop(self):
        self.running = False
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.thread.join(15)
        self.log.close()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


class CheckTest(unittest.TestCase):
    def test_check_pools(self):
        app = TestServer()
        self.addCleanup(app.close)
        res = app.app.check_pools({"pools": [
            {"url": "pool.example:3336/" + KEY, "auth": ADDR},
            {"url": "pool.example:3333", "auth": ADDR}]})
        self.assertTrue(res["ok"])
        self.assertEqual([p["protocol"] for p in res["pools"]], ["SV2", "SV1"])
        self.assertEqual(res["pools"][0]["key"], KEY)
        self.assertEqual(len(res["warnings"]), 1)
        res = app.app.check_pools({"pools": [
            {"url": "pool.example:3336/" + KEY[:-1] + "4", "auth": ADDR},
            {"url": "pool.example:3333", "auth": ""}]})
        self.assertFalse(res["ok"])
        self.assertIn("authority key", res["errors"][0])
        self.assertIn("username", res["errors"][1])
        res = app.app.check_pools({"pools": [{"url": "pool.example:3333", "auth": ADDR}]})
        self.assertIn("No pool uses Stratum V2", res["warnings"][0])
        for body in ({}, {"pools": []}, {"pools": "x"}):
            with self.assertRaises(web.HTTPError):
                app.app.check_pools(body)


class FakePool:
    def __init__(self, reply):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.reply = reply
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(4096)
                    if self.reply is not None:
                        conn.sendall(self.reply)
                        time.sleep(0.2)
                except OSError:
                    pass

    def close(self):
        self.sock.close()


class PoolTestTest(unittest.TestCase):
    def setUp(self):
        saved = web.PoolTester.TIMEOUT
        self.addCleanup(setattr, web.PoolTester, "TIMEOUT", saved)
        web.PoolTester.TIMEOUT = 1.0
        self.tester = web.PoolTester()
        self.tester.INTERVAL = 0

    def pool(self, reply):
        p = FakePool(reply)
        self.addCleanup(p.close)
        return p

    def test_sv1(self):
        p = self.pool(b'{"id":1,"result":[[["mining.notify","ae6812eb"]],"08000002",4],"error":null}\n')
        self.assertTrue(self.tester.test("127.0.0.1:%d" % p.port)["ok"])
        p = self.pool(b'HTTP/1.0 400 Bad Request\r\n\r\n')
        self.assertFalse(self.tester.test("127.0.0.1:%d" % p.port)["ok"])
        p = self.pool(b'{"id":1,"result":null,"error":[20,"no"]}\n')
        self.assertFalse(self.tester.test("127.0.0.1:%d" % p.port)["ok"])
        p = self.pool(None)
        res = self.tester.test("127.0.0.1:%d" % p.port)
        self.assertFalse(res["ok"])

    def test_sv2_reachability(self):
        p = self.pool(None)
        res = self.tester.test("127.0.0.1:%d/%s" % (p.port, KEY))
        self.assertTrue(res["ok"])
        self.assertIn("SV2", res["message"])

    def test_closed_port(self):
        res = self.tester.test("127.0.0.1:%d" % free_port())
        self.assertFalse(res["ok"])
        self.assertIn("Could not connect", res["message"])

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            self.tester.test("nothing")

    def test_rate_limited(self):
        tester = web.PoolTester()
        p = self.pool(None)
        tester.test("127.0.0.1:%d/%s" % (p.port, KEY))
        with self.assertRaises(web.HTTPError) as cm:
            tester.test("127.0.0.1:%d/%s" % (p.port, KEY))
        self.assertEqual(cm.exception.code, 429)
        # And only one at a time
        tester.lock.acquire()
        tester.last = -10
        with self.assertRaises(web.HTTPError):
            tester.test("127.0.0.1:%d/%s" % (p.port, KEY))
        tester.lock.release()


class WaitRestartedTest(unittest.TestCase):
    def applier(self, pids, healthy=True):
        a = web.Applier(web.Settings(None, {}))
        seq = iter(pids)
        last = [None]

        def main_pid():
            last[0] = next(seq, last[0])
            return last[0]
        a.main_pid = main_pid
        a.healthy = lambda: healthy
        return a

    def test_old_process_slow_to_exit(self):
        # Still the old pid, still answering: not restarted
        self.assertIsNone(self.applier(["100"] * 100).wait_restarted("100", 0.6))

    def test_new_process(self):
        self.assertEqual(self.applier(["100", "100", "200"]).wait_restarted("100", 5), "200")

    def test_new_process_that_dies(self):
        self.assertIsNone(self.applier(["200", "300", "400", "500"] * 30)
                          .wait_restarted("100", 0.6))

    def test_never_bound(self):
        self.assertIsNone(self.applier(["200"], healthy=False).wait_restarted("100", 0.6))


def write_conf(path, port, pools=None, extra=None):
    doc = {"proxy": pools or [{"url": "127.0.0.1:1", "auth": ADDR, "pass": "storedsecret"}],
           "serverurl": ["127.0.0.1:%d" % port], "mindiff": 1, "startdiff": 42,
           "logdir": os.path.join(os.path.dirname(path), "logs")}
    doc.update(extra or {})
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(doc, f, indent="\t")
    return doc


class FakeTestconfigTest(unittest.TestCase):
    """ckproxy -T refusing a config: nothing is installed or restarted."""

    def test_rejected_config_not_installed(self):
        s = TestServer()
        self.addCleanup(s.close)
        fake = os.path.join(s.tmp.name, "ckproxy")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\necho '[2026-12-03 11:00:00.000] Bad config with newsecret in it'\n"
                    "echo 'mode = proxy'\nexit 1\n")
        os.chmod(fake, 0o755)
        s.settings.ckproxy = fake
        write_conf(s.settings.proxy_conf, 3334)
        before = read_bytes(s.settings.proxy_conf)
        version = s.request("GET", "/api/pools")[2]["version"]
        status, _, val = s.request("POST", "/api/pools", {"version": version, "pools": [
            {"url": "pool.example:3333", "auth": ADDR, "pass": "newsecret", "orig": None}]})
        self.assertEqual(status, 400)
        self.assertIn("rejected", val["error"])
        self.assertIn("Bad config", val["detail"])
        self.assertNotIn("newsecret", val["detail"])
        self.assertNotIn("mode = proxy", val["detail"])
        self.assertEqual(read_bytes(s.settings.proxy_conf), before)
        self.assertFalse(os.path.exists(s.settings.proxy_conf + ".bak"))
        self.assertEqual([n for n in os.listdir(os.path.dirname(s.settings.proxy_conf))
                          if n.startswith(".")], [])
        self.assertIsNone(s.request("GET", "/api/status")[2]["changed"])

    def test_pools_view(self):
        s = TestServer()
        self.addCleanup(s.close)
        write_conf(s.settings.proxy_conf, 3334)
        status, _, val = s.request("GET", "/api/pools")
        self.assertEqual(status, 200)
        self.assertNotIn("storedsecret", json.dumps(val))
        self.assertEqual(val["pools"][0]["has_pass"], True)
        self.assertEqual(val["listen"]["port"], 3334)


@unittest.skipUnless(os.access(CKPOOL, os.X_OK), "needs a built src/ckpool")
class ApplyTest(unittest.TestCase):
    """Against the real ckproxy. Each apply restarts it, so these take a few
    seconds each."""

    def setUp(self):
        self.listen = free_port()
        self.s = TestServer(apply_timeout=6)
        self.addCleanup(self.s.close)
        d = self.s.tmp.name
        binary = os.path.join(d, "ckproxy")
        os.symlink(CKPOOL, binary)
        self.s.settings.ckproxy = binary
        self.conf = self.s.settings.proxy_conf
        self.orig = write_conf(self.conf, self.listen)
        self.sup = Supervisor(binary, self.conf, self.s.sockdir)
        self.addCleanup(self.sup.stop)
        self.assertTrue(self.s.app.applier.wait_restarted(None, 10), "ckproxy did not start")
        self.first_pid = self.s.app.applier.main_pid()

    def read_conf(self):
        with open(self.conf) as f:
            return json.load(f)

    def save(self, pools, listen_port=None, version=None):
        if version is None:
            version = self.s.request("GET", "/api/pools")[2]["version"]
        body = {"version": version, "pools": pools}
        if listen_port is not None:
            body["listen_port"] = listen_port
        return self.s.request("POST", "/api/pools", body)

    def test_apply_and_banner(self):
        status, _, val = self.save([
            {"url": "127.0.0.1:2/" + KEY, "auth": ADDR, "pass": None, "orig": None},
            {"url": "127.0.0.1:1", "auth": ADDR, "pass": None, "orig": 0}])
        self.assertEqual(status, 200, val)
        conf = self.read_conf()
        self.assertEqual([p["url"] for p in conf["proxy"]], ["127.0.0.1:2/" + KEY, "127.0.0.1:1"])
        # The stored password followed its pool, and other keys survived
        self.assertEqual(conf["proxy"][1]["pass"], "storedsecret")
        self.assertEqual(conf["startdiff"], 42)
        with open(self.conf + ".bak") as f:
            self.assertEqual(json.load(f), self.orig)
        pid = self.s.app.applier.main_pid()
        self.assertNotEqual(pid, self.first_pid)
        self.assertTrue(self.s.app.applier.healthy())
        changed = self.s.request("GET", "/api/status")[2]["changed"]
        self.assertEqual(changed["source"], "127.0.0.1")
        self.s.request("POST", "/api/changes/ack", {})
        self.assertIsNone(self.s.request("GET", "/api/status")[2]["changed"])

    def test_listen_port_in_use_rolls_back(self):
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        self.addCleanup(busy.close)
        before = read_bytes(self.conf)
        status, _, val = self.save([{"url": "127.0.0.1:1", "auth": ADDR, "pass": None, "orig": 0}],
                                   listen_port=busy.getsockname()[1])
        self.assertEqual(status, 502, val)
        self.assertIn("previous one was restored", val["error"])
        self.assertEqual(read_bytes(self.conf), before)
        self.assertTrue(self.s.app.applier.healthy())
        # Running the restored config: its own port answers
        socket.create_connection(("127.0.0.1", self.listen), timeout=2).close()
        self.assertIsNone(self.s.request("GET", "/api/status")[2]["changed"])

    def test_second_save_conflicts(self):
        version = self.s.request("GET", "/api/pools")[2]["version"]
        results = {}

        def first():
            results["first"] = self.save([{"url": "127.0.0.1:3", "auth": ADDR, "pass": None,
                                           "orig": 0}], version=version)
        t = threading.Thread(target=first)
        t.start()
        # Wait until the first apply holds the lock
        deadline = time.monotonic() + 5
        while not self.s.app.applier.lock.locked() and time.monotonic() < deadline:
            time.sleep(0.01)
        status, _, val = self.save([{"url": "127.0.0.1:4", "auth": ADDR, "pass": None,
                                     "orig": 0}], version=version)
        t.join(30)
        self.assertEqual(status, 409, val)
        self.assertEqual(results["first"][0], 200, results["first"])
        # The backup is the config from before the first save
        with open(self.conf + ".bak") as f:
            self.assertEqual(json.load(f), self.orig)
        self.assertEqual(self.read_conf()["proxy"][0]["url"], "127.0.0.1:3")
        # And a save from the stale page is refused
        status, _, val = self.save([{"url": "127.0.0.1:5", "auth": ADDR, "pass": None,
                                     "orig": 0}], version=version)
        self.assertEqual(status, 409)
        self.assertIn("changed since", val["error"])

    def test_invalid_not_saved(self):
        before = read_bytes(self.conf)
        status, _, val = self.save([{"url": "127.0.0.1:2/" + KEY[:-1] + "4", "auth": ADDR,
                                     "pass": None, "orig": None}])
        self.assertEqual(status, 400)
        self.assertIn("authority key", val["errors"][0])
        self.assertEqual(read_bytes(self.conf), before)
        self.assertEqual(self.s.app.applier.main_pid(), self.first_pid)


if __name__ == "__main__":
    unittest.main()
