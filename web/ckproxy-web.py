#!/usr/bin/env python3
#
# Copyright 2026 Con Kolivas
#
# This program is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation; either version 3 of the License, or (at your option)
# any later version.  See COPYING for more details.

"""Web interface for ckproxy.

Monitors a running ckproxy through its unix control sockets and edits the
upstream pools in its config file. It runs as its own service, as ckproxy's
user, and uses only the Python standard library.
"""

import sys

if sys.version_info < (3, 9):
    sys.exit("ckproxy-web needs Python 3.9 or later")

import argparse
import configparser
import errno
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import queue
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

log = logging.getLogger("ckproxy-web")

# ---------------------------------------------------------------------------
# ckproxy control sockets
#
# Each command is one connection to <sockdir>/<process>: send a 4 byte little
# endian length then the message, read a 4 byte little endian length then the
# reply. ckpool accepts up to 64 MiB; replies here are capped well below that.
# ---------------------------------------------------------------------------

MAX_REPLY = 16 << 20
SOCKET_TIMEOUT = 5.0


class CkproxyError(Exception):
    """A control socket command failed or returned something unusable."""


class CkproxyDown(CkproxyError):
    """ckproxy is not running, or not answering on its control sockets."""


def _recv_exact(sock, n, deadline):
    buf = bytearray()
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(min(n - len(buf), 1 << 20))
        if not chunk:
            raise ConnectionError("connection closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return bytes(buf)


def ckp_command(sockdir, process, msg, timeout=SOCKET_TIMEOUT, max_reply=MAX_REPLY):
    """Send msg to ckproxy's process socket and return the reply text."""
    path = os.path.join(sockdir, process)
    deadline = time.monotonic() + timeout
    data = msg.encode()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            sock.settimeout(timeout)
            sock.connect(path)
        except OSError as e:
            raise CkproxyDown("%s: %s" % (path, e.strerror or e)) from None
        try:
            sock.sendall(struct.pack("<I", len(data)) + data)
            length = struct.unpack("<I", _recv_exact(sock, 4, deadline))[0]
            if length > max_reply:
                raise CkproxyError("%s reply of %d bytes is too large" % (process, length))
            reply = _recv_exact(sock, length, deadline)
        except OSError as e:
            raise CkproxyDown("%s: %s" % (path, e.strerror or e)) from None
    finally:
        sock.close()
    # ckpool terminates its messages; the terminator may be counted
    return reply.rstrip(b"\0").decode("utf-8", "replace")


def ckp_json(sockdir, process, msg, timeout=SOCKET_TIMEOUT):
    """Send a JSON API command and return the decoded reply.

    Raises CkproxyError for replies that are not JSON objects or carry an
    "error" member."""
    reply = ckp_command(sockdir, process, msg, timeout)
    try:
        val = json.loads(reply)
    except ValueError:
        raise CkproxyError("%s %s: reply is not JSON: %.100s" % (process, msg, reply)) from None
    if not isinstance(val, dict):
        raise CkproxyError("%s %s: reply is not a JSON object" % (process, msg))
    if "error" in val:
        raise CkproxyError("%s %s: %s" % (process, msg, val["error"]))
    return val


def strip_passwords(val):
    """Return val with every "pass" member removed, at any depth.

    Every API reply that describes a pool, and the config file, carries the
    pool's plaintext password; none of it is ever sent to a browser."""
    if isinstance(val, dict):
        return {k: strip_passwords(v) for k, v in val.items() if k != "pass"}
    if isinstance(val, list):
        return [strip_passwords(v) for v in val]
    return val


# ---------------------------------------------------------------------------
# Pool urls and SV2 authority keys
#
# ckproxy's own --testconfig stores pool urls as strings without checking
# them, so this is the only check before it tries to connect. It follows
# proxy_parse_sv2_url() in generator.c, but refuses a path that is not a valid
# authority key rather than quietly treating the pool as SV1: a mistyped key
# must not turn into an unauthenticated, hijackable connection.
# ---------------------------------------------------------------------------

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MAX_FIELD = 255


def b58decode(text):
    num = 0
    for c in text:
        i = B58_ALPHABET.find(c)
        if i < 0:
            raise ValueError("invalid base58 character %r" % c)
        num = num * 58 + i
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\0" * pad + body


def authority_pubkey(key):
    """Decode a base58check SV2 authority key (sv2-spec 04 4.7) to its 32 byte
    x-only public key, or return None if it is not one."""
    if not key or len(key) > 128:
        return None
    try:
        payload = b58decode(key)
    except ValueError:
        return None
    # 2 byte little endian version 1, 32 byte key, 4 byte checksum
    if len(payload) != 38 or payload[:2] != b"\x01\x00":
        return None
    check = hashlib.sha256(hashlib.sha256(payload[:34]).digest()).digest()[:4]
    if check != payload[34:]:
        return None
    return payload[2:34]


def _printable(text):
    return all(0x20 < ord(c) < 0x7f for c in text)


def is_digits(text):
    """ASCII digits only: str.isdigit() also takes characters such as "²",
    which int() refuses."""
    return text.isascii() and text.isdigit()


def parse_pool_url(url):
    """Check a pool url as ckproxy will read it.

    Returns a dict with host, port, sv2 and key (the authority key, or None),
    or raises ValueError with a message for the user."""
    if not isinstance(url, str) or not url:
        raise ValueError("The pool url is empty")
    if len(url) > MAX_FIELD or not _printable(url):
        raise ValueError("The pool url must be printable ASCII without spaces")
    scheme, sep, rest = url.partition("://")
    if not sep:
        scheme, rest = "", url
    elif not scheme:
        raise ValueError("The pool url has an empty scheme")
    explicit_sv2 = scheme.lower().startswith("stratum2")
    hostport, slash, path = rest.partition("/")
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0 or hostport[end + 1:end + 2] != ":":
            raise ValueError("An IPv6 pool address must be written as [address]:port")
        host, port = hostport[1:end], hostport[end + 2:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError("%s is not an IPv6 address" % host) from None
    else:
        host, colon, port = hostport.rpartition(":")
        if not colon:
            raise ValueError("The pool url needs a port, as host:port")
        if ":" in host:
            raise ValueError("An IPv6 pool address must be written as [address]:port")
    if not host:
        raise ValueError("The pool url has no host")
    if not is_digits(port) or not 1 <= int(port) <= 65535:
        raise ValueError("%r is not a valid port" % port)
    key = None
    if slash and path:
        token = path[:len(path) - len(path.lstrip(B58_ALPHABET))]
        if token != path or authority_pubkey(token) is None:
            raise ValueError("The path %r is not a valid SV2 authority key. Check it against "
                             "the key the pool publishes." % path)
        key = token
    elif explicit_sv2:
        raise ValueError("A stratum2 url needs the pool's authority key, as host:port/KEY")
    return {"host": host, "port": int(port), "sv2": key is not None, "key": key}


def check_pool_entry(entry):
    """Validate one pool from the editor: url, auth and optional pass."""
    info = parse_pool_url(entry.get("url"))
    auth = entry.get("auth")
    if not isinstance(auth, str) or not auth:
        raise ValueError("Each pool needs a username or bitcoin address")
    if len(auth) > MAX_FIELD or not _printable(auth):
        raise ValueError("The username must be printable ASCII without spaces")
    password = entry.get("pass")
    if password is not None:
        if not isinstance(password, str) or len(password) > MAX_FIELD or \
                any(ord(c) < 0x20 or ord(c) == 0x7f for c in password):
            raise ValueError("The password must be at most %d printable characters" % MAX_FIELD)
    return info


def downgrade_warnings(infos):
    """Warn about SV1 pools that ckproxy would fail over to from an SV2 one.

    Anyone able to block the SV2 pool's port could then move the proxy to an
    unauthenticated SV1 connection and hijack it."""
    warnings = []
    seen_sv2 = False
    for i, info in enumerate(infos):
        if info["sv2"]:
            seen_sv2 = True
        elif seen_sv2:
            warnings.append("Pool %d (%s:%d) is Stratum V1, which is less secure than "
                            "Stratum V2." % (i + 1, info["host"], info["port"]))
    return warnings


# ---------------------------------------------------------------------------
# ckproxy.conf
#
# Only the "proxy" array and the "serverurl" port are edited. Every other key,
# and any other member of a pool entry, is written back untouched so
# hand-tuned settings survive edits.
# ---------------------------------------------------------------------------

def config_version(data):
    return hashlib.sha256(data).hexdigest()


def load_config(path):
    """Return (config dict, version) for ckproxy.conf."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        doc = json.loads(data)
    except ValueError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e)) from None
    if not isinstance(doc, dict):
        raise ValueError("%s is not a JSON object" % path)
    return doc, config_version(data)


def config_pools(doc):
    """The pools in a config as the editor shows them, without passwords."""
    pools = []
    for entry in doc.get("proxy") or []:
        if not isinstance(entry, dict):
            continue
        pools.append({"url": entry.get("url", ""), "auth": entry.get("auth", ""),
                      "has_pass": bool(entry.get("pass"))})
    return pools


def config_listen(doc):
    """The listen address, and whether the editor can change its port.

    Only a config with a single serverurl and no sv2url is editable here;
    anything more elaborate was set up by hand and is left alone."""
    urls = doc.get("serverurl")
    if isinstance(urls, str):
        urls = [urls]
    if not urls:
        return {"host": "0.0.0.0", "port": 3334, "editable": not doc.get("sv2url"),
                "default": True}
    editable = len(urls) == 1 and isinstance(urls[0], str) and not doc.get("sv2url")
    first = urls[0] if isinstance(urls[0], str) else ""
    host, _, port = first.rpartition(":")
    if not is_digits(port):
        editable = False
    return {"host": host, "port": int(port) if is_digits(port) else None,
            "editable": editable, "urls": urls}


def build_config(doc, pools, listen_port=None):
    """Return a copy of doc with its pools replaced.

    pools is the editor's list. Each entry has url and auth, a new "pass" or
    None to keep the stored one, and "orig", the index of the pool it was
    edited from (None for a new pool), whose password and other members are
    carried over."""
    if not isinstance(pools, list) or not pools:
        raise ValueError("At least one pool is required")
    if len(pools) > 64:
        raise ValueError("Too many pools")
    old = [e for e in (doc.get("proxy") or []) if isinstance(e, dict)]
    new_pools = []
    for entry in pools:
        if not isinstance(entry, dict):
            raise ValueError("Malformed pool entry")
        check_pool_entry(entry)
        orig = entry.get("orig")
        if orig is not None:
            if not isinstance(orig, int) or isinstance(orig, bool) or not 0 <= orig < len(old):
                raise ValueError("The pools changed while you were editing them. Reload and try again.")
            out = dict(old[orig])
        else:
            out = {}
        out["url"] = entry["url"]
        out["auth"] = entry["auth"]
        if entry.get("pass") is not None:
            out["pass"] = entry["pass"] or "x"
        elif not out.get("pass"):
            out["pass"] = "x"
        new_pools.append(out)
    new = dict(doc)
    new["proxy"] = new_pools
    if listen_port is not None:
        listen = config_listen(doc)
        if not isinstance(listen_port, int) or isinstance(listen_port, bool) or \
                not 1 <= listen_port <= 65535:
            raise ValueError("The listen port must be between 1 and 65535")
        if listen_port != listen["port"]:
            if not listen["editable"]:
                raise ValueError("The listen addresses were set up by hand; edit ckproxy.conf "
                                 "to change them")
            new["serverurl"] = ["%s:%d" % (listen["host"], listen_port)]
    return new


def dump_config(doc):
    return (json.dumps(doc, indent="\t", ensure_ascii=False) + "\n").encode()


# ---------------------------------------------------------------------------
# Source address filter
#
# Explicit network lists, never ipaddress's is_private, whose meaning has
# changed between Python versions (CVE-2024-4032) and which covers ranges that
# are not a home LAN.
# ---------------------------------------------------------------------------

LAN_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10"))
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def source_ip(addr):
    """The client address as an ip_address, IPv4-mapped IPv6 unwrapped."""
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def source_allowed(addr, internet=False, cgnat=False):
    """Whether a connection from addr may use the interface at all."""
    if internet:
        return True
    try:
        ip = source_ip(addr)
    except ValueError:
        return False
    networks = LAN_NETWORKS + ((CGNAT_NETWORK,) if cgnat else ())
    return any(ip.version == net.version and ip in net for net in networks)


# ---------------------------------------------------------------------------
# Settings, from /etc/ckproxy/ckproxy-web.conf
# ---------------------------------------------------------------------------

class SettingsError(Exception):
    pass


class Settings:
    DEFAULTS = {
        "port": "8080",
        "bind": "::",
        "internet": "false",
        "token": "false",
        "cgnat": "false",
        "tls_cert": "",
        "tls_key": "",
        "hostnames": "",
        "token_hash": "/etc/ckproxy/webui.token.sha256",
        "sockdir": "/run/ckproxy",
        "proxy_conf": "/etc/ckproxy/proxy/ckproxy.conf",
        "ckproxy": "/usr/local/bin/ckproxy",
        "logfile": "/var/log/ckproxy/ckproxy.log",
        "state_dir": "/var/lib/ckproxy-web",
        "static_dir": "",
        "poll_interval": "3",
        "apply_timeout": "15",
    }

    def __init__(self, path=None, overrides=None):
        parser = configparser.ConfigParser(defaults=self.DEFAULTS, interpolation=None)
        parser.add_section("web")
        if path:
            try:
                with open(path) as f:
                    parser.read_file(f, path)
            except OSError as e:
                raise SettingsError("Cannot read %s: %s" % (path, e.strerror)) from None
            except configparser.Error as e:
                raise SettingsError("Cannot parse %s: %s" % (path, e)) from None
        for key, val in (overrides or {}).items():
            parser.set("web", key, str(val))
        sect = parser["web"]
        try:
            self.port = sect.getint("port")
            self.internet = sect.getboolean("internet")
            self.token = sect.getboolean("token")
            self.cgnat = sect.getboolean("cgnat")
            self.poll_interval = max(1.0, sect.getfloat("poll_interval"))
            self.apply_timeout = max(5.0, sect.getfloat("apply_timeout"))
        except ValueError as e:
            raise SettingsError("%s: %s" % (path or "settings", e)) from None
        if not 1 <= self.port <= 65535:
            raise SettingsError("port %d is out of range" % self.port)
        self.bind = sect.get("bind").strip()
        self.tls_cert = sect.get("tls_cert").strip()
        self.tls_key = sect.get("tls_key").strip()
        self.hostnames = {h.lower() for h in sect.get("hostnames").replace(",", " ").split()}
        for key in ("token_hash", "sockdir", "proxy_conf", "ckproxy", "logfile", "state_dir"):
            setattr(self, key, sect.get(key).strip())
        self.static_dir = sect.get("static_dir").strip() or \
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
        # The service's StateDirectory, when systemd provides one
        if os.environ.get("STATE_DIRECTORY") and not (overrides or {}).get("state_dir"):
            self.state_dir = os.environ["STATE_DIRECTORY"].split(":")[0]
        if self.internet:
            # Internet access always needs the token, and TLS so that the
            # token and session cookie never cross the internet in clear text
            self.token = True
            if not self.tls_cert or not self.tls_key:
                raise SettingsError("internet access needs tls_cert and tls_key: the token and "
                                    "session cookie must not cross the internet unencrypted")
        self.tls = bool(self.tls_cert and self.tls_key)
        if bool(self.tls_cert) != bool(self.tls_key):
            raise SettingsError("tls_cert and tls_key must be set together")

    def mode(self):
        """The access mode as the interface shows it."""
        return {"internet": self.internet, "token": self.token, "tls": self.tls,
                "cgnat": self.cgnat}


# ---------------------------------------------------------------------------
# Status poller
#
# One thread fetches ckproxy's status into a cache, so any number of open
# browser tabs costs ckproxy one set of commands per interval.
# ---------------------------------------------------------------------------

def upstream_view(proxystats, proxyinfo):
    """The upstream pools as the status page shows them, without passwords.

    ckproxy fails over in config order, so the pool in use is the first one
    alive and enabled."""
    info = {p.get("id"): p for p in (proxyinfo or {}).get("proxies", [])
            if isinstance(p, dict) and p.get("subid", 0) == 0}
    upstreams = []
    for p in (proxystats or {}).get("proxy", []):
        if not isinstance(p, dict):
            continue
        url = p.get("url") or p.get("baseurl") or ""
        try:
            parsed = parse_pool_url(url)
        except ValueError:
            parsed = {"sv2": p.get("protocol") == "sv2", "key": None}
        pi = info.get(p.get("id"), {})
        upstreams.append({
            "id": p.get("id"),
            "url": url,
            "auth": p.get("auth"),
            "protocol": "SV2" if p.get("protocol") == "sv2" else "SV1",
            "key": parsed.get("key"),
            "alive": bool(p.get("alive")),
            "disabled": bool(p.get("disabled")),
            "connect": p.get("connect"),
            "subscribe": p.get("subscribe"),
            "authorise": p.get("authorise"),
            "diff": p.get("diff"),
            "accepted": p.get("total_accepted"),
            "rejected": p.get("total_rejected"),
            "lastshare": p.get("lastshare"),
            "clients": pi.get("clients"),
            "active": False,
        })
    for u in upstreams:
        if u["alive"] and not u["disabled"]:
            u["active"] = True
            break
    return upstreams


# ---------------------------------------------------------------------------
# The pool in use: its latency, and the block ckproxy's miners are working on
#
# Both are measured from outside ckproxy. The latency is the time a TCP
# connect to the pool takes, after the name is resolved. The block comes from
# subscribing to ckproxy's own miner port without authorising, which gets the
# job every miner gets: in proxy mode ckproxy hands them all the upstream job,
# whose coinbase the pool built for the user ckproxy authorises as. Neither
# runs unless someone is looking at the status page.
# ---------------------------------------------------------------------------

POOLINFO_INTERVAL = 20
POOLINFO_IDLE = 60
# The pool's latency is measured less often than the job is read, and again
# straight away when the pool in use changes
LATENCY_INTERVAL = 60
POOLINFO_AGENT = "ckproxy-web"
MAX_JOB = 1 << 20
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
# bech32 prefix, base58 P2PKH and P2SH versions
NETWORKS = {"main": ("bc", 0x00, 0x05), "test": ("tb", 0x6f, 0xc4),
            "regtest": ("bcrt", 0x6f, 0xc4)}


def tcp_connect_ms(host, port, timeout=5.0):
    """Milliseconds a TCP connect to host:port takes, not counting the name
    lookup, or None if no address connects."""
    try:
        addrs = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    deadline = time.monotonic() + timeout
    for family, kind, proto, _, addr in addrs:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, kind, proto)
        sock.settimeout(remaining)
        try:
            start = time.perf_counter()
            sock.connect(addr)
            return (time.perf_counter() - start) * 1000
        except OSError:
            continue
        finally:
            sock.close()
    return None


def fetch_job(host, port, timeout=5.0):
    """Subscribe to a stratum server and return (subscribe result, the
    first mining.notify's params). Never authorises."""
    deadline = time.monotonic() + timeout
    req = {"id": 1, "method": "mining.subscribe", "params": [POOLINFO_AGENT]}
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(json.dumps(req).encode() + b"\n")
        buf, sub, notify = b"", None, None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no job from ckproxy within %gs" % timeout)
            sock.settimeout(remaining)
            data = sock.recv(65536)
            if not data:
                raise ConnectionError("ckproxy closed the connection without a job")
            buf += data
            if len(buf) > MAX_JOB:
                raise ValueError("ckproxy sent an oversized message")
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    continue
                if msg.get("id") == 1:
                    if not isinstance(msg.get("result"), list):
                        raise ValueError("ckproxy refused the subscribe: %r" % msg.get("error"))
                    sub = msg["result"]
                elif msg.get("method") == "mining.notify":
                    notify = msg.get("params")
                if sub is not None and notify is not None:
                    return sub, notify


def b58encode(data):
    num = int.from_bytes(data, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = B58_ALPHABET[rem] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def base58check(version, payload):
    data = bytes([version]) + payload
    return b58encode(data + hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4])


def _bech32_polymod(values):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def segwit_address(hrp, version, program):
    """BIP173 (version 0, bech32) or BIP350 (version 1+, bech32m) address."""
    data, acc, bits = [version], 0, 0
    for b in program:
        acc = acc << 8 | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append(acc >> bits & 31)
    if bits:
        data.append(acc << (5 - bits) & 31)
    const = 1 if version == 0 else 0x2bc830a3
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    mod = _bech32_polymod(expanded + data + [0] * 6) ^ const
    data += [mod >> 5 * (5 - i) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data)


def bech32_hrp(address):
    """The human readable part of a valid bech32 or bech32m string, or
    None."""
    a = address.lower()
    pos = a.rfind("1")
    if pos < 1 or len(a) > 90 or len(a) - pos < 7 or address not in (a, address.upper()):
        return None
    hrp, data = a[:pos], a[pos + 1:]
    if any(c not in BECH32_CHARSET for c in data):
        return None
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + [BECH32_CHARSET.index(c) for c in data]) not in (1, 0x2bc830a3):
        return None
    return hrp


def base58_version(address):
    """The version byte of a valid base58check P2PKH or P2SH address, or
    None."""
    if len(address) > 40:
        return None
    try:
        raw = b58decode(address)
    except ValueError:
        return None
    if len(raw) != 25 or hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] != raw[21:]:
        return None
    return raw[0]


def address_network(auth):
    """Which network the address in a pool username belongs to, mainnet if it
    is not a valid address, as with account names such as miner.rig1."""
    name = (auth or "").split(".")[0]
    hrp = bech32_hrp(name)
    for network, (prefix, p2pkh, p2sh) in NETWORKS.items():
        if hrp == prefix:
            return network
    if base58_version(name) in (0x6f, 0xc4):
        return "test"
    return "main"


def printable(data):
    """Bytes as text, with anything but printable ASCII shown as a dot."""
    return "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in data)


def decode_output_script(script, network):
    """An output as {"address": ...}, {"op_return": text} or {"script": hex}."""
    hrp, p2pkh, p2sh = NETWORKS[network]
    n = len(script)
    if n == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return {"address": base58check(p2pkh, script[3:23])}
    if n == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        return {"address": base58check(p2sh, script[2:22])}
    if 4 <= n <= 42 and (script[0] == 0 or 0x51 <= script[0] <= 0x60) and script[1] == n - 2:
        version = script[0] - 0x50 if script[0] else 0
        if version or n - 2 in (20, 32):
            return {"address": segwit_address(hrp, version, script[2:])}
    if n and script[0] == 0x6a:
        data = script[1:]
        # Without the push opcode in front of the data
        if data and 1 <= data[0] <= 0x4b:
            data = data[1:]
        elif data[:1] == b"\x4c":
            data = data[2:]
        return {"op_return": printable(data)}
    return {"script": script.hex()}


class _Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("the coinbase transaction is truncated")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def uint(self, n):
        return int.from_bytes(self.take(n), "little")

    def varint(self):
        first = self.uint(1)
        if first < 0xfd:
            return first
        return self.uint({0xfd: 2, 0xfe: 4, 0xff: 8}[first])


def coinbase_height(scriptsig):
    """The BIP34 height pushed first in a coinbase scriptsig, or None."""
    if not scriptsig:
        return None
    op = scriptsig[0]
    if 1 <= op <= 8 and len(scriptsig) > op:
        return int.from_bytes(scriptsig[1:1 + op], "little")
    if 0x51 <= op <= 0x60:
        return op - 0x50
    return 0 if op == 0 else None


def nbits_difficulty(nbits):
    """Network difficulty from the compact target in a job, as hex."""
    if len(nbits) != 8 or any(c not in "0123456789abcdefABCDEF" for c in nbits):
        raise ValueError("invalid nbits %r" % nbits[:16])
    bits = int(nbits, 16)
    target = (bits & 0xffffff) * 256 ** ((bits >> 24) - 3)
    return 0xffff * 256 ** (0x1d - 3) / target if target else None


def decode_job(sub, notify, auth=None):
    """The block a stratum job builds: height, difficulty, coinbase scriptsig
    and outputs. auth is the user ckproxy authorises as upstream, whose
    address the outputs are matched against and whose network they are
    encoded for."""
    if not isinstance(sub, list) or len(sub) < 3 or not isinstance(notify, list) or len(notify) < 8:
        raise ValueError("ckproxy sent a malformed job")
    enonce1, nonce2len = sub[1], sub[2]
    coinb1, coinb2, nbits = notify[2], notify[3], notify[6]
    if not all(isinstance(x, str) for x in (enonce1, coinb1, coinb2, nbits)) or \
            not isinstance(nonce2len, int) or not 0 <= nonce2len <= 16:
        raise ValueError("ckproxy sent a malformed job")
    tx = _Reader(bytes.fromhex(coinb1 + enonce1 + "00" * nonce2len + coinb2))
    tx.take(4)
    count = tx.varint()
    if count == 0:  # segwit marker and flag
        tx.take(1)
        count = tx.varint()
    if count != 1:
        raise ValueError("the coinbase transaction has %d inputs" % count)
    tx.take(36)
    scriptsig = tx.take(tx.varint())
    tx.take(4)
    network = address_network(auth)
    ours = (auth or "").split(".")[0]
    outputs, total = [], 0
    for _ in range(tx.varint()):
        value = tx.uint(8)
        out = decode_output_script(tx.take(tx.varint()), network)
        out["value"] = value
        out["ours"] = bool(ours) and out.get("address", "").lower() == ours.lower()
        outputs.append(out)
        total += value
    return {"height": coinbase_height(scriptsig), "difficulty": nbits_difficulty(nbits),
            "scriptsig": printable(scriptsig), "value": total, "outputs": outputs,
            "network": network}


def miner_address(listen):
    """Where to reach ckproxy's own miner port, from config_listen()."""
    if not listen or not listen.get("port"):
        return None
    host = (listen.get("host") or "").strip("[]")
    if host in ("", "0.0.0.0"):
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    return host, listen["port"]


class PoolInfo(threading.Thread):
    def __init__(self, settings, poller):
        super().__init__(name="poolinfo", daemon=True)
        self.settings = settings
        self.poller = poller
        # monotonic() counts from boot, so no time is "long ago"
        self.wanted = None
        self.latency_at = None
        self.timeout = 5.0
        self.wake = threading.Event()
        self.snapshot = {"latency": None, "block": None, "block_error": None}

    def wanted_recently(self, now):
        return self.wanted is not None and now - self.wanted < POOLINFO_IDLE

    def want(self):
        """The status page was fetched: keep refreshing for a while."""
        now = time.monotonic()
        idle = not self.wanted_recently(now)
        self.wanted = now
        if idle:
            self.wake.set()

    def refresh(self):
        upstreams = self.poller.snapshot.get("upstreams") or []
        active = next((u for u in upstreams if u.get("active")), None)
        snap = {"latency": None, "block": None, "block_error": None, "fetched": time.time()}
        if active is None:
            self.snapshot = snap
            return
        try:
            pool = parse_pool_url(active.get("url"))
        except ValueError:
            pool = None
        last = self.snapshot.get("latency")
        if pool and last and last.get("url") == active.get("url") and \
                self.latency_at is not None and \
                time.monotonic() - self.latency_at < LATENCY_INTERVAL:
            snap["latency"] = last
        elif pool:
            snap["latency"] = {"url": active.get("url"),
                               "ms": tcp_connect_ms(pool["host"], pool["port"], self.timeout)}
            self.latency_at = time.monotonic()
        try:
            where = miner_address(config_listen(load_config(self.settings.proxy_conf)[0]))
            if where is None:
                raise ValueError("ckproxy's miner port is not in its config")
            sub, notify = fetch_job(where[0], where[1], self.timeout)
            block = decode_job(sub, notify, active.get("auth"))
            block["url"] = active.get("url")
            snap["block"] = block
        except ConnectionRefusedError:
            snap["block_error"] = "ckproxy is not accepting miners yet"
        except (OSError, ValueError) as e:
            snap["block_error"] = "Cannot read the current job from ckproxy: %s" % e
        self.snapshot = snap

    def run(self):
        while True:
            if self.wanted_recently(time.monotonic()):
                try:
                    self.refresh()
                except Exception:
                    log.exception("Pool info refresh failed")
                self.wake.wait(POOLINFO_INTERVAL)
            else:
                self.wake.wait()
            self.wake.clear()


class Poller(threading.Thread):
    def __init__(self, settings):
        super().__init__(name="poller", daemon=True)
        self.settings = settings
        self.wake = threading.Event()
        self.snapshot = {"up": False, "error": "Not polled yet", "fetched": None}
        # Called when the pool in use changes
        self.on_active_change = None
        self.active_url = None

    def poll_once(self):
        sockdir = self.settings.sockdir
        snap = {"up": True, "error": None, "fetched": time.time()}
        try:
            snap["poolstats"] = ckp_json(sockdir, "stratifier", "poolstats")
            # Always with an argument: a bare proxyinfo made older ckproxy
            # read past the end of the message
            proxyinfo = ckp_json(sockdir, "stratifier", "proxyinfo {}")
            snap["workers"] = strip_passwords(ckp_json(sockdir, "stratifier", "workers")
                                              .get("workers", []))
            # Without the pool info's own short lived connections
            snap["clients"] = [c for c in strip_passwords(
                ckp_json(sockdir, "stratifier", "clients").get("clients", []))
                if not (isinstance(c, dict) and c.get("useragent") == POOLINFO_AGENT
                        and not c.get("authorised"))]
        except CkproxyDown as e:
            self.snapshot = {"up": False, "error": "ckproxy is not running (%s)" % e,
                             "fetched": snap["fetched"]}
            return
        except CkproxyError as e:
            snap["error"] = str(e)
            self.snapshot = dict(snap, up=True)
            return
        # The generator answers only once an upstream is alive, so it gets a
        # shorter timeout and its absence is not ckproxy being down
        try:
            proxystats = ckp_json(sockdir, "generator", "proxystats", timeout=2.0)
            snap["upstreams"] = upstream_view(proxystats, proxyinfo)
        except CkproxyError as e:
            snap["upstreams"] = None
            snap["error"] = "No upstream pool connected yet (%s)" % e
        self.snapshot = snap
        active = next((u["url"] for u in snap["upstreams"] or [] if u["active"]), None)
        if active != self.active_url:
            self.active_url = active
            if self.on_active_change:
                self.on_active_change()

    def run(self):
        while True:
            try:
                self.poll_once()
            except Exception:
                log.exception("Status poll failed")
            self.wake.wait(self.settings.poll_interval)
            self.wake.clear()


# ---------------------------------------------------------------------------
# Sessions and the access token
#
# The token is exchanged once for a session cookie, HMAC(secret, expiry). The
# secret lives in the service's state directory: it survives restarts, and
# deleting it revokes every session. Only the token's SHA-256 is readable by
# the service; 128 random bits cannot be guessed, so a fast hash is enough.
# ---------------------------------------------------------------------------

SESSION_TTL = 7 * 86400


class Sessions:
    def __init__(self, state_dir):
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        path = os.path.join(state_dir, "session.secret")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            with open(path, "rb") as f:
                self.secret = f.read()
            if len(self.secret) < 32:
                raise SettingsError("%s is too short; delete it to make a new one" % path)
        else:
            self.secret = os.urandom(32)
            with os.fdopen(fd, "wb") as f:
                f.write(self.secret)

    def _mac(self, expiry):
        return hmac.new(self.secret, str(expiry).encode(), hashlib.sha256).hexdigest()

    def issue(self):
        expiry = int(time.time()) + SESSION_TTL
        return "%d.%s" % (expiry, self._mac(expiry))

    def valid(self, cookie):
        expiry, _, mac = (cookie or "").partition(".")
        if not is_digits(expiry) or len(expiry) > 12:
            return False
        if not hmac.compare_digest(mac.encode(), self._mac(int(expiry)).encode()):
            return False
        return int(expiry) > time.time()


def read_token_hash(path):
    with open(path) as f:
        text = f.read().split()
    if not text or len(text[0]) != 64:
        raise SettingsError("%s does not hold a SHA-256 hash" % path)
    try:
        bytes.fromhex(text[0])
    except ValueError:
        raise SettingsError("%s does not hold a SHA-256 hash" % path) from None
    return text[0].lower()


def token_matches(token, token_hash):
    if not isinstance(token, str) or not token or len(token) > 256:
        return False
    digest = hashlib.sha256(token.strip().encode()).hexdigest()
    return hmac.compare_digest(digest, token_hash)


class RateLimit:
    """Failed logins: at most per_source in window seconds from one address,
    and total from everywhere."""

    def __init__(self, per_source=5, total=30, window=60.0):
        self.per_source, self.total, self.window = per_source, total, window
        self.failures = {}
        self.lock = threading.Lock()

    def _prune(self, now):
        for addr in list(self.failures):
            times = [t for t in self.failures[addr] if now - t < self.window]
            if times:
                self.failures[addr] = times
            else:
                del self.failures[addr]

    def blocked(self, addr):
        now = time.monotonic()
        with self.lock:
            self._prune(now)
            total = sum(len(t) for t in self.failures.values())
            return total >= self.total or len(self.failures.get(addr, ())) >= self.per_source

    def fail(self, addr):
        with self.lock:
            self.failures.setdefault(addr, []).append(time.monotonic())


# ---------------------------------------------------------------------------
# Request checks
# ---------------------------------------------------------------------------

def parse_host(value):
    """Split a Host header into (name, port or None), or None if malformed."""
    if not value or len(value) > 255 or not _printable(value):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        name, rest = value[1:end], value[end + 1:]
        try:
            ipaddress.IPv6Address(name)
        except ValueError:
            return None
    else:
        name, colon, port = value.partition(":")
        rest = colon + port
        if ":" in port:
            return None
    if not rest:
        return name.lower(), None
    if rest[0] != ":" or not is_digits(rest[1:]) or len(rest) > 6:
        return None
    return name.lower(), int(rest[1:])


def host_allowed(value, port, tls, hostnames):
    """Whether a Host header names this server: an IP literal, localhost or a
    configured name, on the port it listens on. This blocks DNS rebinding."""
    parsed = parse_host(value)
    if parsed is None:
        return False
    name, given = parsed
    if given is None:
        given = 443 if tls else 80
    if given != port:
        return False
    name = name.rstrip(".") if not value.startswith("[") else name
    if name == "localhost" or name in hostnames:
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

MAX_BODY = 64 << 10
REQUEST_DEADLINE = 10.0
HANDSHAKE_TIMEOUT = 5.0
RESPONSE_DEADLINE = 30.0
WORKERS = 16
CSRF_HEADER = "X-Requested-By"
LOG_TAIL = 64 << 10
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/pair": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy",
     "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"),
)


class HTTPError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "ckproxy-web"
    sys_version = ""
    # One request per connection
    protocol_version = "HTTP/1.0"
    timeout = REQUEST_DEADLINE

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.source, fmt % args)

    def log_error(self, fmt, *args):
        log.info("%s %s", self.source, fmt % args)

    @property
    def app(self):
        return self.server.app

    @property
    def source(self):
        """The client address as people write it: IPv4 clients of the dual
        stack socket arrive as ::ffff:a.b.c.d."""
        addr = self.client_address[0]
        try:
            return str(source_ip(addr))
        except ValueError:
            return addr

    # Responses

    def _send(self, code, body, ctype, headers=()):
        self.server.watch(self.connection, RESPONSE_DEADLINE)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, val in SECURITY_HEADERS + tuple(headers):
            self.send_header(key, val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj, headers=()):
        self._send(code, json.dumps(obj).encode(), "application/json", headers)

    def send_error_json(self, code, message):
        self.send_json(code, {"error": message})

    # Checks every request passes

    def scheme(self):
        return "https" if self.app.settings.tls else "http"

    def check_host(self):
        s = self.app.settings
        host = self.headers.get("Host")
        if not host_allowed(host, s.port, s.tls, s.hostnames):
            raise HTTPError(421, "Unrecognised Host header. Use the proxy's IP address, or add "
                                 "the name to hostnames in ckproxy-web.conf.")

    def check_post(self):
        """Cross-site requests: Origin must be exactly this server, and the
        custom header, which a cross-site page cannot send without a CORS
        preflight that is never approved, must be present."""
        origin = (self.headers.get("Origin") or "").lower()
        if origin != "%s://%s" % (self.scheme(), (self.headers.get("Host") or "").lower()):
            raise HTTPError(403, "Cross-origin request refused")
        if self.headers.get(CSRF_HEADER) != "ckproxy-web":
            raise HTTPError(403, "Missing %s header" % CSRF_HEADER)

    def cookie_name(self):
        # __Host- cookies must be Secure, so only under TLS
        return "__Host-ckproxy" if self.app.settings.tls else "ckproxy"

    def session_cookie(self):
        name = self.cookie_name()
        for part in (self.headers.get("Cookie") or "").split(";"):
            key, _, val = part.strip().partition("=")
            if key == name:
                return val
        return None

    def authenticated(self):
        return not self.app.settings.token or self.app.sessions.valid(self.session_cookie())

    def read_body(self):
        length = self.headers.get("Content-Length")
        if length is None or not is_digits(length):
            raise HTTPError(411, "Content-Length required")
        if int(length) > MAX_BODY:
            raise HTTPError(413, "Request too large")
        data = self.rfile.read(int(length)) if int(length) else b""
        if len(data) != int(length):
            raise HTTPError(400, "Short request body")
        if not data:
            return {}
        try:
            body = json.loads(data)
        except ValueError:
            raise HTTPError(400, "Request body is not JSON") from None
        if not isinstance(body, dict):
            raise HTTPError(400, "Request body must be a JSON object")
        return body

    # Dispatch

    def do_GET(self):
        self.dispatch("GET")

    def do_HEAD(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def dispatch(self, method):
        try:
            self.check_host()
            path = self.path.split("?", 1)[0]
            body = None
            if method == "POST":
                self.check_post()
                body = self.read_body()
            # The request is read: what follows may take longer than a client
            # is allowed to take sending it
            self.server.unwatch(self.connection)
            if method == "GET" and path in STATIC_FILES:
                return self.static(path)
            route = self.app.routes.get((method, path))
            if route is None:
                raise HTTPError(404 if method == "GET" else 405, "Not found")
            public, func = route
            if not public and not self.authenticated():
                raise HTTPError(401, "Log in with the access token")
            func(self, body)
        except HTTPError as e:
            self.send_error_json(e.code, e.message)
        except (OSError, ssl.SSLError):
            raise
        except Exception:
            log.exception("Error handling %s %s", method, self.path)
            self.send_error_json(500, "Internal error, see the ckproxy-web log")

    def static(self, path):
        name, ctype = STATIC_FILES[path]
        try:
            with open(os.path.join(self.app.settings.static_dir, name), "rb") as f:
                data = f.read()
        except OSError:
            raise HTTPError(404, "Not found") from None
        self._send(200, data, ctype)


class Server:
    """http.server is not built for exposed servers, so this wraps it.

    A fixed pool of workers takes connections, and the accept thread waits
    while they are all busy, leaving further connections in the listen
    backlog. The source filter runs before anything else, and TLS handshakes
    run in the worker. Every connection has a deadline to finish sending its
    request; a reaper shuts down any that miss it, so a slow or half-open
    client ties up a worker only briefly."""

    def __init__(self, settings, app):
        self.settings = settings
        self.app = app
        self.sock = self._listen(settings.bind, settings.port)
        self.ssl_ctx = None
        if settings.tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(settings.tls_cert, settings.tls_key)
            self.ssl_ctx = ctx
        self.slots = threading.Semaphore(WORKERS)
        self.queue = queue.Queue()
        self.deadlines = {}
        self.deadline_lock = threading.Lock()
        self.running = True

    @staticmethod
    def _listen(bind, port):
        try:
            ip = ipaddress.ip_address(bind)
        except ValueError:
            raise SettingsError("bind must be an IP address, not %r" % bind) from None
        family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                # Dual stack: IPv4 clients arrive as ::ffff:a.b.c.d
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            try:
                sock.bind((bind, port))
            except OSError:
                sock.close()
                raise
        except OSError as e:
            if bind == "::" and e.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                # IPv6 is disabled on this host
                return Server._listen("0.0.0.0", port)
            raise
        sock.listen(128)
        return sock

    @property
    def address(self):
        return self.sock.getsockname()

    # Deadlines

    def watch(self, conn, seconds):
        with self.deadline_lock:
            self.deadlines[id(conn)] = (conn, time.monotonic() + seconds)

    def rewatch(self, old, new):
        with self.deadline_lock:
            if id(old) in self.deadlines:
                deadline = self.deadlines.pop(id(old))[1]
                self.deadlines[id(new)] = (new, deadline)

    def unwatch(self, conn):
        with self.deadline_lock:
            self.deadlines.pop(id(conn), None)

    def _reaper(self):
        while self.running:
            time.sleep(0.25)
            now = time.monotonic()
            with self.deadline_lock:
                for key, (conn, deadline) in list(self.deadlines.items()):
                    if now < deadline:
                        continue
                    del self.deadlines[key]
                    try:
                        # The plain socket's shutdown, also for an SSLSocket:
                        # wakes the worker's blocked read with end of file
                        socket.socket.shutdown(conn, socket.SHUT_RDWR)
                    except OSError:
                        pass

    # Connections

    def _accept(self):
        s = self.settings
        while self.running:
            self.slots.acquire()
            try:
                conn, addr = self.sock.accept()
            except OSError:
                self.slots.release()
                if self.running:
                    time.sleep(0.1)
                continue
            if not source_allowed(addr[0], s.internet, s.cgnat):
                self.app.refused(addr[0])
                conn.close()
                self.slots.release()
                continue
            self.queue.put((conn, addr))

    def _worker(self):
        while True:
            conn, addr = self.queue.get()
            try:
                self.handle(conn, addr)
            except Exception as e:
                log.debug("%s: connection ended: %s", addr[0], e)
            finally:
                self.unwatch(conn)
                try:
                    conn.close()
                except OSError:
                    pass
                self.slots.release()

    def handle(self, conn, addr):
        if not self.ssl_ctx:
            self.watch(conn, REQUEST_DEADLINE)
            Handler(conn, addr, self)
            return
        self.watch(conn, HANDSHAKE_TIMEOUT)
        conn.settimeout(HANDSHAKE_TIMEOUT)
        # wrap_socket takes over the file descriptor, leaving conn detached
        tls = self.ssl_ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        self.rewatch(conn, tls)
        try:
            tls.do_handshake()
            self.watch(tls, REQUEST_DEADLINE)
            Handler(tls, addr, self)
        finally:
            self.unwatch(tls)
            tls.close()

    def serve_forever(self):
        for i in range(WORKERS):
            threading.Thread(target=self._worker, name="worker%d" % i, daemon=True).start()
        threading.Thread(target=self._reaper, name="reaper", daemon=True).start()
        self._accept()

    def start(self):
        """Serve from a background thread, for tests."""
        t = threading.Thread(target=self.serve_forever, name="accept", daemon=True)
        t.start()
        return t

    def stop(self):
        self.running = False
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


# ---------------------------------------------------------------------------
# The application: API routes and shared state
# ---------------------------------------------------------------------------

def route(method, path, public=False):
    def mark(func):
        func.route = (method, path, public)
        return func
    return mark


def cert_days_left(path):
    """Days until the certificate at path expires, or None if unknown."""
    try:
        info = ssl._ssl._test_decode_cert(path)
        return (ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) / 86400
    except Exception:
        pass
    try:
        out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", path],
                             capture_output=True, text=True, timeout=10).stdout
        return (ssl.cert_time_to_seconds(out.strip().split("=", 1)[1]) - time.time()) / 86400
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Applying pool changes
#
# One apply at a time, so a second save cannot overwrite the backup with a
# config that is still being tried. The new config must pass ckproxy's own
# --testconfig before it is installed; then ckproxy is told to shut down and
# systemd starts it again with the new config. ckpool's own "restart"
# handover is not used: it forks the new process from the old, and under
# systemd the new one goes with the old one's control group.
#
# A config can pass --testconfig and still fail at startup, most likely
# because its listen port is taken. ckproxy does not exit then: it retries
# the bind every 5 seconds while its other sockets answer as usual. Only the
# connector waits for every listen socket to bind before it answers, so a new
# main.pid and a connector that answers ping is what "came back" means.
# ---------------------------------------------------------------------------

class ApplyError(Exception):
    def __init__(self, code, message, detail=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file_atomic(path, data, mode=0o640):
    """Write data to path through a temp file in the same directory."""
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix="." + os.path.basename(path) + ".",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(directory)


def pool_summary(doc):
    """The pools and listen addresses of a config for the log: urls and
    users, never passwords."""
    pools = ", ".join("%s as %s" % (e.get("url"), e.get("auth"))
                      for e in doc.get("proxy") or [] if isinstance(e, dict)) or "none"
    listen = config_listen(doc)
    return "%s; miners on %s" % (pools, ", ".join(str(u) for u in listen.get("urls") or
                                                  ["%s:%s" % (listen["host"], listen["port"])]))


class Applier:
    def __init__(self, settings):
        self.settings = settings
        self.lock = threading.Lock()

    @property
    def backup_path(self):
        return self.settings.proxy_conf + ".bak"

    def main_pid(self):
        try:
            with open(os.path.join(self.settings.sockdir, "main.pid")) as f:
                return f.read().strip() or None
        except OSError:
            return None

    def healthy(self):
        """ckproxy is up with every listen port bound."""
        try:
            ckp_command(self.settings.sockdir, "connector", "ping", timeout=1.0)
            return True
        except CkproxyError:
            return False

    def wait_restarted(self, old_pid, timeout):
        """Wait for a ckproxy other than old_pid to come up and stay up."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pid = self.main_pid()
            if pid and pid != old_pid and self.healthy():
                # Still the same process, still bound, a moment later
                time.sleep(2)
                if self.main_pid() == pid and self.healthy():
                    return pid
            time.sleep(0.25)
        return None

    def restart(self):
        """Ask ckproxy to exit for systemd to start again. Returns the pid
        that was running, or None if none was."""
        pid = self.main_pid()
        try:
            ckp_command(self.settings.sockdir, "listener", "shutdown", timeout=5.0)
        except CkproxyDown:
            # Not running, or already restarting: systemd starts it anyway
            pass
        return pid

    def test_config(self, path, doc):
        """Run ckproxy's own config check on path."""
        try:
            proc = subprocess.run([self.settings.ckproxy, "-T", "-c", path],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ApplyError(500, "Could not run %s -T: %s" % (self.settings.ckproxy, e)) from None
        if proc.returncode == 0:
            return
        # Its log lines, without the settings dump, and no passwords
        lines = [l for l in proc.stdout.decode("utf-8", "replace").splitlines()
                 if l.startswith("[")] or ["exit status %d" % proc.returncode]
        text = "\n".join(lines[:20])
        for entry in doc.get("proxy") or []:
            password = entry.get("pass") if isinstance(entry, dict) else None
            if isinstance(password, str) and len(password) >= 4:
                text = text.replace(password, "****")
        raise ApplyError(400, "ckproxy rejected the new config", text)

    def apply(self, version, pools, listen_port, source):
        if not self.lock.acquire(blocking=False):
            raise ApplyError(409, "Another change is being applied, try again when it finishes")
        try:
            return self._apply(version, pools, listen_port, source)
        finally:
            self.lock.release()

    def _apply(self, version, pools, listen_port, source):
        s = self.settings
        try:
            doc, current = load_config(s.proxy_conf)
        except (OSError, ValueError) as e:
            raise ApplyError(500, "Cannot read the current config: %s" % e) from None
        if version != current:
            raise ApplyError(409, "ckproxy.conf changed since you loaded it. Reload the page "
                                  "and make your changes again.")
        try:
            new = build_config(doc, pools, listen_port)
        except ValueError as e:
            raise ApplyError(400, str(e)) from None
        data = dump_config(new)
        directory = os.path.dirname(s.proxy_conf)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".ckproxy.conf.", suffix=".new")
        try:
            with os.fdopen(fd, "wb") as f:
                os.fchmod(f.fileno(), 0o640)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            self.test_config(tmp, new)
            with open(s.proxy_conf, "rb") as f:
                write_file_atomic(self.backup_path, f.read())
            os.replace(tmp, s.proxy_conf)
            _fsync_dir(directory)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        log.warning("Pools changed from %s: %s (was: %s)", source, pool_summary(new),
                    pool_summary(doc))
        old_pid = self.restart()
        pid = self.wait_restarted(old_pid, s.apply_timeout)
        if pid:
            log.warning("ckproxy restarted with the new pools (pid %s)", pid)
            return {"ok": True, "message": "Saved. ckproxy restarted with the new pools."}
        # Roll back to the config that was running
        log.error("ckproxy did not come back within %d seconds with the pools from %s; "
                  "restoring the previous config", s.apply_timeout, source)
        with open(self.backup_path, "rb") as f:
            write_file_atomic(s.proxy_conf, f.read())
        failed_pid = self.restart()
        if self.wait_restarted(failed_pid, s.apply_timeout):
            log.warning("ckproxy restarted with the previous config")
            raise ApplyError(502, "ckproxy did not start with the new config, so the previous "
                                  "one was restored and is running again. Check the log: the "
                                  "listen port may be in use.")
        log.error("ckproxy did not come back with the previous config either")
        raise ApplyError(502, "ckproxy did not start with the new config, and has not come "
                              "back with the previous one either. Check the log and "
                              "'systemctl status ckproxy'.")


class PoolTester:
    """Connection tests, one at a time and at most one every 2 seconds, so
    they cannot tie up the server or scan a network quickly."""

    TIMEOUT = 5.0
    INTERVAL = 2.0

    def __init__(self):
        self.lock = threading.Lock()
        self.last = -self.INTERVAL

    def test(self, url):
        info = parse_pool_url(url)
        if not self.lock.acquire(blocking=False):
            raise HTTPError(429, "Another connection test is running")
        try:
            wait = self.last + self.INTERVAL - time.monotonic()
            if wait > 0:
                raise HTTPError(429, "Wait a moment before testing again")
            try:
                return self._test(info)
            finally:
                self.last = time.monotonic()
        finally:
            self.lock.release()

    def _test(self, info):
        where = "%s:%d" % (info["host"], info["port"])
        try:
            sock = socket.create_connection((info["host"], info["port"]), timeout=self.TIMEOUT)
        except OSError as e:
            return {"ok": False, "message": "Could not connect to %s: %s" % (
                where, e.strerror or e)}
        with sock:
            if info["sv2"]:
                # The SV2 handshake is encrypted; reaching it is all this checks
                return {"ok": True, "message": "Connected to %s. The SV2 handshake and its "
                                                "authority key are checked when ckproxy "
                                                "connects." % where}
            deadline = time.monotonic() + self.TIMEOUT
            try:
                sock.sendall(b'{"id": 1, "method": "mining.subscribe", '
                             b'"params": ["ckproxy-web"]}\n')
                buf = b""
                while b"\n" not in buf and len(buf) < 16384:
                    sock.settimeout(max(0.01, deadline - time.monotonic()))
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            except OSError as e:
                return {"ok": False, "message": "Connected to %s but got no stratum reply: %s"
                        % (where, e.strerror or e)}
        try:
            reply = json.loads(buf.split(b"\n", 1)[0])
            ok = isinstance(reply, dict) and reply.get("result") is not None and \
                not reply.get("error")
        except ValueError:
            ok = False
        if ok:
            return {"ok": True, "message": "%s answered a stratum subscribe." % where}
        return {"ok": False, "message": "Connected to %s but it did not answer as a stratum "
                                        "pool." % where}


class App:
    def __init__(self, settings, start_poller=True):
        self.settings = settings
        self.sessions = Sessions(settings.state_dir)
        self.token_hash = read_token_hash(settings.token_hash) if settings.token else None
        self.logins = RateLimit()
        self.poller = Poller(settings)
        self.poolinfo = PoolInfo(settings, self.poller)
        self.poller.on_active_change = self.poolinfo.wake.set
        self.applier = Applier(settings)
        self.pool_tester = PoolTester()
        self.changes_path = os.path.join(settings.state_dir, "pools-changed.json")
        self.changes_lock = threading.Lock()
        self.refused_log = {}
        self.refused_hour = (0, 0)
        self.routes = {}
        for name in dir(self):
            func = getattr(self, name)
            spec = getattr(func, "route", None)
            if spec:
                method, path, public = spec
                self.routes[(method, path)] = (public, func)
        if start_poller:
            self.poller.start()
            self.poolinfo.start()

    def refused(self, addr):
        """Log refused sources: each at most once an hour, and at most 20
        an hour in all, so scanners cannot fill the log."""
        now = time.monotonic()
        hour, count = self.refused_hour
        if now - hour >= 3600:
            hour, count = now, 0
            self.refused_log.clear()
        if addr in self.refused_log or count >= 20:
            return
        self.refused_log[addr] = now
        self.refused_hour = (hour, count + 1)
        log.warning("Refused connection from %s: not a local network address%s", addr,
                    ". Set internet = true in ckproxy-web.conf to allow it." if count < 19
                    else "; no more refusals will be logged this hour.")

    def cert_warning(self):
        if not self.settings.tls:
            return None
        days = cert_days_left(self.settings.tls_cert)
        if days is None or days > 30:
            return None
        if days <= 0:
            return "The HTTPS certificate has expired. Re-run the installer to renew it."
        return "The HTTPS certificate expires in %d days. Re-run the installer to renew it." % days

    # Routes

    @route("GET", "/api/session", public=True)
    def api_session(self, h, body):
        h.send_json(200, {"authenticated": h.authenticated(),
                          "token_required": self.settings.token,
                          "mode": self.settings.mode()})

    @route("POST", "/api/login", public=True)
    def api_login(self, h, body):
        addr = h.source
        if not self.settings.token:
            return h.send_json(200, {"authenticated": True})
        if self.logins.blocked(addr):
            raise HTTPError(429, "Too many failed logins, try again in a minute")
        if not token_matches(body.get("token"), self.token_hash):
            self.logins.fail(addr)
            log.warning("Failed login from %s", addr)
            raise HTTPError(403, "Wrong access token")
        log.info("Login from %s", addr)
        cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict%s" % (
            h.cookie_name(), self.sessions.issue(), SESSION_TTL,
            "; Secure" if self.settings.tls else "")
        h.send_json(200, {"authenticated": True}, (("Set-Cookie", cookie),))

    @route("POST", "/api/logout", public=True)
    def api_logout(self, h, body):
        cookie = "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict%s" % (
            h.cookie_name(), "; Secure" if self.settings.tls else "")
        h.send_json(200, {"authenticated": False}, (("Set-Cookie", cookie),))

    @route("GET", "/api/status")
    def api_status(self, h, body):
        snap = self.poller.snapshot
        out = {k: v for k, v in snap.items() if k not in ("workers", "clients")}
        out["workers"] = len(snap.get("workers") or [])
        out["clients"] = len(snap.get("clients") or [])
        out["mode"] = self.settings.mode()
        self.poolinfo.want()
        out["poolinfo"] = self.poolinfo.snapshot
        out["cert_warning"] = self.cert_warning()
        out["changed"] = self.last_change()
        out["now"] = time.time()
        h.send_json(200, out)

    @route("GET", "/api/miners")
    def api_miners(self, h, body):
        snap = self.poller.snapshot
        h.send_json(200, {"up": snap.get("up"), "fetched": snap.get("fetched"),
                          "workers": snap.get("workers") or [],
                          "clients": snap.get("clients") or [], "now": time.time()})

    @route("GET", "/api/logs")
    def api_logs(self, h, body):
        path = self.settings.logfile
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - LOG_TAIL))
                data = f.read(LOG_TAIL)
        except OSError as e:
            raise HTTPError(404, "Cannot read %s: %s" % (path, e.strerror)) from None
        if size > LOG_TAIL:
            # Drop the partial first line
            data = data.partition(b"\n")[2]
        h.send_json(200, {"path": path, "text": data.decode("utf-8", "replace")})

    # Pools

    def last_change(self):
        """The unacknowledged pool change, for the banner."""
        try:
            with open(self.changes_path) as f:
                change = json.load(f)
        except (OSError, ValueError):
            return None
        return change if isinstance(change, dict) and not change.get("acknowledged") else None

    def record_change(self, source):
        with self.changes_lock:
            write_file_atomic(self.changes_path, json.dumps(
                {"time": time.time(), "source": source, "acknowledged": False}).encode(), 0o600)

    def check_pools(self, body):
        """Validate the editor's pools without saving: per pool errors, the
        protocol and authority key of each, and downgrade warnings."""
        pools = body.get("pools")
        if not isinstance(pools, list) or not pools:
            raise HTTPError(400, "At least one pool is required")
        if len(pools) > 64:
            raise HTTPError(400, "Too many pools")
        errors, infos, out = [], [], []
        for entry in pools:
            try:
                if not isinstance(entry, dict):
                    raise ValueError("Malformed pool entry")
                info = check_pool_entry(entry)
                errors.append(None)
                infos.append(info)
                out.append({"protocol": "SV2" if info["sv2"] else "SV1", "key": info["key"],
                            "host": info["host"], "port": info["port"]})
            except ValueError as e:
                errors.append(str(e))
                out.append(None)
        warnings = downgrade_warnings(infos) if all(e is None for e in errors) else []
        if infos and not any(i["sv2"] for i in infos):
            warnings.append("No pool uses Stratum V2. Stratum V1 is less secure than "
                            "Stratum V2.")
        return {"ok": all(e is None for e in errors), "errors": errors, "pools": out,
                "warnings": warnings}

    @route("GET", "/api/pools")
    def api_pools(self, h, body):
        try:
            doc, version = load_config(self.settings.proxy_conf)
        except (OSError, ValueError) as e:
            raise HTTPError(500, "Cannot read %s: %s" % (self.settings.proxy_conf, e)) from None
        h.send_json(200, {"version": version, "pools": config_pools(doc),
                          "listen": config_listen(doc), "path": self.settings.proxy_conf})

    @route("POST", "/api/pools/check")
    def api_pools_check(self, h, body):
        h.send_json(200, self.check_pools(body))

    @route("POST", "/api/pools")
    def api_pools_save(self, h, body):
        check = self.check_pools(body)
        if not check["ok"]:
            return h.send_json(400, dict(check, error="Fix the pools marked in red first"))
        listen_port = body.get("listen_port")
        version = body.get("version")
        if not isinstance(version, str):
            raise HTTPError(400, "Missing config version")
        source = h.source
        try:
            result = self.applier.apply(version, body["pools"], listen_port, source)
        except ApplyError as e:
            return h.send_json(e.code, {"error": e.message, "detail": e.detail})
        finally:
            self.poller.wake.set()
        self.record_change(source)
        h.send_json(200, result)

    @route("POST", "/api/pooltest")
    def api_pooltest(self, h, body):
        try:
            result = self.pool_tester.test(body.get("url"))
        except ValueError as e:
            raise HTTPError(400, str(e)) from None
        h.send_json(200, result)

    @route("POST", "/api/changes/ack")
    def api_changes_ack(self, h, body):
        # Locked so that a change recorded meanwhile is not marked as seen
        with self.changes_lock:
            change = self.last_change()
            if change:
                change["acknowledged"] = True
                write_file_atomic(self.changes_path, json.dumps(change).encode(), 0o600)
        h.send_json(200, {"ok": True})


def main():
    ap = argparse.ArgumentParser(description="Web interface for ckproxy")
    ap.add_argument("-c", "--config", default="/etc/ckproxy/ckproxy-web.conf",
                    help="settings file (default: %(default)s)")
    ap.add_argument("-v", "--verbose", action="store_true", help="log every request")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(message)s")
    try:
        settings = Settings(args.config)
        for name in set(n for n, _ in STATIC_FILES.values()):
            if not os.path.isfile(os.path.join(settings.static_dir, name)):
                raise SettingsError("Missing %s in %s" % (name, settings.static_dir))
        app = App(settings)
        server = Server(settings, app)
    except (SettingsError, OSError, ssl.SSLError) as e:
        log.error("%s", e)
        sys.exit(1)
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    host, port = server.address[:2]
    log.info("Listening on %s port %d (%s), %s, %s", host, port,
             "https" if settings.tls else "http",
             "internet access allowed" if settings.internet else "local networks only",
             "access token required" if settings.token else "no access token")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
