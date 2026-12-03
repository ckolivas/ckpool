"""Shared test helpers: load ckproxy-web.py as a module and fake ckproxy's
control sockets."""

import importlib.util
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
