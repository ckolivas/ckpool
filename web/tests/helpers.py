"""Shared test helpers: load ckproxy-web.py as a module and fake ckproxy's
control sockets."""

import errno
import importlib.util
import logging
import os
import socket
import struct
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.dirname(HERE)


def load_web():
    spec = importlib.util.spec_from_file_location(
        "ckproxy_web", os.path.join(WEB_DIR, "ckproxy-web.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


web = load_web()
if not os.environ.get("CKPROXY_WEB_TEST_LOG"):
    logging.getLogger("ckproxy-web").setLevel(logging.CRITICAL)


def short_tempdir():
    """A directory with a path short enough for AF_UNIX socket names."""
    base = "/run/user/%d" % os.getuid()
    if not os.access(base, os.W_OK):
        base = "/tmp"
    return tempfile.TemporaryDirectory(prefix="ckw", dir=base)


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError
        buf += chunk
    return buf


class FakeProcess:
    """A ckproxy control socket answering each message with handler(msg).

    handler returns the reply text, or bytes to send raw (to fake a broken
    reply), or None to close without replying."""

    def __init__(self, sockdir, name, handler):
        self.path = os.path.join(sockdir, name)
        self.handler = handler
        self.received = []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.path)
        self.sock.listen(16)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    length = struct.unpack("<I", _recv_exact(conn, 4))[0]
                    msg = _recv_exact(conn, length).decode()
                except (ConnectionError, OSError):
                    continue
                self.received.append(msg)
                reply = self.handler(msg)
                if reply is None:
                    continue
                if isinstance(reply, str):
                    data = reply.encode()
                    reply = struct.pack("<I", len(data)) + data
                try:
                    conn.sendall(reply)
                except OSError:
                    pass

    def stop(self):
        """Stop answering but leave the socket file, as a stopped ckproxy
        does."""
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        self.thread.join(5)

    def close(self):
        self.stop()
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def make_cert(directory, names=("127.0.0.1",)):
    """A self-signed certificate and key, or None without openssl."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        return None
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    san = ",".join(("IP:" if n[0].isdigit() else "DNS:") + n for n in names)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-days", "365",
                    "-subj", "/CN=ckproxy-web test", "-addext", "subjectAltName=" + san,
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


class TestServer:
    """ckproxy-web on a free loopback port with fake ckproxy sockets, and a
    small http.client wrapper."""

    def __init__(self, token=None, tls=False, internet=False, **overrides):
        import hashlib
        self.tmp = short_tempdir()
        d = self.tmp.name
        self.sockdir = os.path.join(d, "run")
        # ckproxy refuses a socket directory others can write to, whatever
        # the umask
        os.mkdir(self.sockdir, 0o700)
        os.chmod(self.sockdir, 0o700)
        static = os.path.join(d, "static")
        os.mkdir(static)
        for name in ("index.html", "app.js", "style.css"):
            with open(os.path.join(static, name), "w") as f:
                f.write("<!-- %s -->" % name)
        settings = { "bind": "127.0.0.1", "sockdir": self.sockdir,
                    "static_dir": static, "state_dir": os.path.join(d, "state"),
                    "proxy_conf": os.path.join(d, "proxy", "ckproxy.conf"),
                    "logfile": os.path.join(d, "ckproxy.log"), "internet": internet}
        self.token = token
        if token is not None:
            settings["token"] = True
            settings["token_hash"] = os.path.join(d, "webui.token.sha256")
            with open(settings["token_hash"], "w") as f:
                f.write(hashlib.sha256(token.encode()).hexdigest() + "\n")
        self.tls = tls
        if tls:
            cert, key = make_cert(d)
            settings["tls_cert"], settings["tls_key"] = cert, key
        settings.update(overrides)
        # Another process can take the free port before the server binds it
        for attempt in range(5):
            self.port = free_port()
            settings["port"] = self.port
            self.settings = web.Settings(None, settings)
            self.app = web.App(self.settings, start_poller=False)
            try:
                self.server = web.Server(self.settings, self.app)
                break
            except OSError as e:
                if e.errno != errno.EADDRINUSE or attempt == 4:
                    raise
        self.server.start()
        self.procs = []
        self.cookie = None
        self.origin = "%s://127.0.0.1:%d" % ("https" if tls else "http", self.port)

    def fake(self, name, handler):
        p = FakeProcess(self.sockdir, name, handler)
        self.procs.append(p)
        return p

    def connection(self, timeout=10):
        import http.client
        import ssl
        if self.tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection("127.0.0.1", self.port, timeout=timeout, context=ctx)
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)

    def request(self, method, path, body=None, headers=None, csrf=True, cookie=True):
        """Returns (status, headers, decoded JSON or text)."""
        import json as _json
        conn = self.connection()
        hdrs = {}
        if method == "POST":
            hdrs["Origin"] = self.origin
            if csrf:
                hdrs["X-Requested-By"] = "ckproxy-web"
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        hdrs.update(headers or {})
        hdrs = {k: v for k, v in hdrs.items() if v is not None}
        data = _json.dumps(body).encode() if body is not None else (b"" if method == "POST" else None)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read()
        conn.close()
        try:
            val = _json.loads(text)
        except ValueError:
            val = text.decode(errors="replace")
        return resp.status, resp.headers, val

    def login(self, token=None):
        status, headers, val = self.request("POST", "/api/login",
                                            {"token": token if token is not None else self.token})
        if status == 200 and headers.get("Set-Cookie"):
            self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        return status, val

    def close(self):
        self.server.stop()
        for p in self.procs:
            p.close()
        self.tmp.cleanup()
