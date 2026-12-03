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

import configparser
import hashlib
import ipaddress
import json
import os
import socket
import struct
import time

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
    if not port.isdigit() or not 1 <= int(port) <= 65535:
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
            warnings.append("Pool %d (%s:%d) is Stratum V1 but follows a Stratum V2 pool. Anyone "
                            "who can block the SV2 connection can force the proxy onto it, "
                            "where its work can be hijacked." % (i + 1, info["host"], info["port"]))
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
    if not port.isdigit():
        editable = False
    return {"host": host, "port": int(port) if port.isdigit() else None,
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


def main():
    raise SystemExit("not yet")


if __name__ == "__main__":
    main()
