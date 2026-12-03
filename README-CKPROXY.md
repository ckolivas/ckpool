# Stratum proxy installation

## All-in-one proxy & web interface quickstart

```bash
wget https://api.bitbucket.org/2.0/repositories/ckolivas/ckpool/src/master/scripts/install-ckproxy.sh
sudo scripts/install-ckproxy.sh
```

This will download the latest ckpool source code, install the required build
packages, build and install ckpool, and set up ckproxy as a systemd service.
Follow the prompts to configure your upstream pool(s) and the local port for
your miners to connect to.

Should work on any .deb or .rpm based linux distribution (ubuntu, debian,
fedora, centos, rhel, and derivatives such as mint, pop, raspbian, kali,
devuan, rocky, alma, oracle and amazon linux, identified by the ID_LIKE field
in /etc/os-release) to download required packages. Installs as a systemd
service running as the current user but can configure a new ckpool user
instead.

You will be prompted for one or more upstream pools to connect to. Pools are
tried in the order entered, with automatic failover to the next entry if the
first becomes unreachable. Each pool needs a URL, a username (usually your
bitcoin payout address for solo pools, or worker name for regular pools) and
a password (often unused - defaults to `x`). Accepted URL formats:

| URL form | Protocol |
|----------|----------|
| `host:port` | Stratum V1 (e.g. `solo.ckpool.org:3333`) |
| `stratum+tcp://host:port` | Stratum V1 (explicit scheme) |
| `host:port/AUTHORITYKEY` | Stratum V2 (Noise-encrypted) |
| `stratum2+tcp://host:port/KEY` | Stratum V2 (explicit scheme) |

Each pool's connection is tested as it is entered. Stratum V1 pools are tested
with a real stratum handshake; Stratum V2 pools are encrypted so only TCP
reachability is tested. A pool that fails the test can still be kept, which is
useful for adding a failover pool that is currently down.

You will then be asked which local port ckproxy should listen on for your
miners (default 3334). Point your miners at the IP address of the proxy
machine on that port, e.g.:

```
stratum+tcp://192.168.1.100:3334
```

The proxy aggregates all your miners into a single upstream connection, which
substantially reduces bandwidth to the upstream pool and keeps working through
brief upstream outages.

Configuration is written to `/etc/ckproxy/proxy/ckproxy.conf` and logs go to
`/var/log/ckproxy`. The service starts on boot and can be managed with:

```bash
systemctl status ckproxy
systemctl restart ckproxy
journalctl -u ckproxy -f
```

To change pools or ports later, use the web interface below, or edit
`/etc/ckproxy/proxy/ckproxy.conf` and restart the service. See the
`ckproxy.conf` example in the source directory for the full list of
configuration options, including Stratum V2 job declaration.

Installs from before the web interface kept the config in
`/etc/ckpool/ckproxy.conf`. Re-running the installer copies it to the new
location, and offers to keep its pools, leaving the original untouched.

## Web interface

The installer offers a web interface, `ckproxy-web`, on port 8080 by default.
It shows the hashrate, shares, connected miners, the upstream pools with
their protocol and SV2 authority key, and ckproxy's log, and it can add,
remove, reorder and test upstream pools.

While the status page is open, it also measures the TCP connect time to the
pool in use once a minute, and shows the block being mined: the height, network
difficulty, coinbase scriptsig and outputs, with the address ckproxy
authorises as starred. It reads these by subscribing to ckproxy's miner port
like a miner, without authorising, so it needs no extra logging from
ckproxy.

Saving pools checks each url and SV2 authority key, shows the keys to compare
against the ones the pools publish, warns about a Stratum V1 pool placed
after a Stratum V2 one (blocking the SV2 port would then move the proxy to a
hijackable connection), and restarts ckproxy with the new config. The restart
disconnects every miner: most reconnect within seconds, but some (cgminer
based ones such as Avalons) fail over to their backup pool and take a few
minutes to return, so avoid saving more often than needed. If ckproxy
does not come back with it, for example because the new miner port is in
use, the previous config is restored. Every change is logged with the
address it came from and shown in a banner until acknowledged.

It runs as its own service, as ckproxy's user, using only Python 3.9 or later
from the distribution:

```bash
systemctl status ckproxy-web
journalctl -u ckproxy-web -f
```

### Access

Anyone who can use the web interface can redirect your hashrate, so access is
limited, and changing it means re-running the installer: the web interface
cannot change its own access settings, which are in
`/etc/ckproxy/ckproxy-web.conf`.

- **Local network only (the default).** Only connections from loopback and
  private network addresses (10/8, 172.16/12, 192.168/16, link local and IPv6
  ULA) are accepted, wherever they arrive. Tailscale and other 100.64/10
  addresses can be allowed too. No token is needed unless you ask for one.
- **Access token on the local network.** For networks shared with others, and
  for setups that make internet clients look local: a reverse proxy on the
  same machine, or a port forward that rewrites source addresses (some
  routers, Docker, VPS NAT rules).
- **Internet access.** Any address is accepted, but the access token and
  HTTPS are required. The installer makes a self-signed certificate valid for
  a year for the public name or address you give, or copies your own (for
  example from certbot; re-run the installer after renewing it). Forward the
  same port number on your router as the web interface uses.

The installer prints a pairing link, `/pair#TOKEN`, that logs a browser in;
the token after `#` is never sent to the server or recorded in the browser
history. With a self-signed certificate, check the SHA-256 fingerprint the
installer prints against the one the browser shows before accepting it.
Re-run the installer to see the token again, make a new one, or renew the
certificate.

Good luck.
