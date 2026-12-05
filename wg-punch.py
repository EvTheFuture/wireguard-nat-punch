#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Magnus Sandin
"""
wg-punch: keep a direct WireGuard link between two NATed sites.

Both sites also have a WireGuard tunnel to a relay host, which only forwards
packets between them. The two agents talk to each other over that relay path
(UDP, one small JSON message per datagram) to agree on when and where to
punch. Nothing custom runs on the relay.

Every round (epoch) both sites move the direct interface to a fresh random
UDP port and announce "epoch, public ip:port" to each other. The higher epoch
always wins, so either side starts a new round just by incrementing it. Once
both have announced the same epoch they start sending to each other. A failed
punch, a link that goes silent or a changed public IP starts a new round, so
both sides retry on brand new 5-tuples instead of reusing NAT or firewall
state that has gone bad.

The public IP comes from STUN, an HTTPS what-is-my-IP page or a local WAN
interface. The port needs no discovery, which is why the NATs on both sides
must preserve source ports.

Configuration is read from the interfaces: the local control address from the
relay interface, the other site's control address from the relay peer's /32
AllowedIPs (whichever answers), and the direct peer from the direct interface.
Networks in the direct peer's AllowedIPs that the relay also accepts are
routed via the direct link while it is healthy and via the relay otherwise.

Requires Linux, Python 3.10+, wireguard-tools (wg) and iproute2 (ip).
"""

import argparse
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import select
import socket
import struct
import subprocess
import time
import urllib.request

__version__ = "0.1.0"

LOG = logging.getLogger("wg-punch")

# Linux value, used when Python does not export the constant
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)

STUN_COOKIE = 0x2112A442
STUN_SERVERS = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"]
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# HMAC-SHA256 tag prepended to authenticated control messages
TAG_LEN = 32

# Largest epoch accepted from the peer (exactly representable in JSON everywhere)
MAX_EPOCH = 2**53

# Control messages handled per step, and the minimum pause between steps,
# so a flood on the control port cannot turn into a flood of wg/ip calls
DRAIN_MAX = 32
MIN_STEP = 0.2

NEVER = float("-inf")


def run(*cmd):
    """Run a command and return stdout, raising CalledProcessError on failure."""
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def usable_ipv4(text):
    """Return text as an IPv4Address if it can be a WireGuard endpoint, else None."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None

    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        return None

    return ip


def parse_endpoint(value):
    """Return value normalised as "ip:port" if it is a usable IPv4 endpoint, else None."""
    if not isinstance(value, str) or value.count(":") != 1:
        return None

    host, port = value.split(":")

    if not (port.isascii() and port.isdigit()) or not 1 <= int(port) <= 65535:
        return None

    if usable_ipv4(host) is None:
        return None

    return f"{host}:{int(port)}"


def stun_ip(server, timeout=2.0):
    """Return our public IPv4 address as seen by a STUN server (RFC 5389), or None."""
    host, port = server.rsplit(":", 1)
    txid = os.urandom(12)
    request = struct.pack("!HHI", 0x0001, 0, STUN_COOKIE) + txid

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)

            # A connected socket drops datagrams from anyone but the server
            sock.connect((host, int(port)))
            sock.send(request)
            data = sock.recv(2048)
    except (OSError, ValueError):
        return None

    # Must be a binding success response to our transaction
    if len(data) < 20 or data[0:2] != b"\x01\x01" or data[8:20] != txid:
        return None

    pos = 20

    # Walk the attributes looking for an IPv4 (XOR-)MAPPED-ADDRESS
    while pos + 4 <= len(data):
        atype, alen = struct.unpack_from("!HH", data, pos)
        value = data[pos + 4 : pos + 4 + alen]
        pos += 4 + alen + (-alen % 4)

        if len(value) < 8 or value[1] != 0x01:
            continue

        raw = struct.unpack_from("!I", value, 4)[0]

        if atype == 0x0020:
            raw ^= STUN_COOKIE
        elif atype != 0x0001:
            continue

        ip = usable_ipv4(socket.inet_ntoa(struct.pack("!I", raw)))
        return str(ip) if ip else None

    return None


def url_ip(url, timeout=5.0):
    """Return the first public IPv4 address found on an HTTPS what-is-my-IP page, or None."""
    req = urllib.request.Request(url, headers={"User-Agent": f"wg-punch/{__version__}"})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None

    # The page may be plain text or HTML, so skip anything that is not a global address
    for match in IPV4_RE.finditer(body):
        try:
            ip = ipaddress.IPv4Address(match.group())
        except ValueError:
            continue

        if ip.is_global:
            return str(ip)

    return None


def public_ip(urls, stun_servers):
    """Ask the HTTPS pages first (if any), then the STUN servers."""
    for url in urls:
        ip = url_ip(url)

        if ip:
            return ip

    for server in stun_servers:
        ip = stun_ip(server)

        if ip:
            return ip

    return None


def iface_addr(iface):
    """Return the first IPv4 address/prefix on a local interface, or None."""
    for line in run("ip", "-4", "-o", "addr", "show", "dev", iface).splitlines():
        fields = line.split()

        if "inet" in fields:
            return ipaddress.ip_interface(fields[fields.index("inet") + 1])

    return None


def wg_allowed(iface):
    """Return {peer public key: [IPv4 AllowedIPs networks]} for a WireGuard interface."""
    peers = {}

    for line in run("wg", "show", iface, "allowed-ips").splitlines():
        key, _, rest = line.partition("\t")
        nets = []

        for item in rest.split():
            if item == "(none)":
                continue

            net = ipaddress.ip_network(item, strict=False)

            if net.version == 4:
                nets.append(net)

        peers[key] = nets

    return peers


def wg_field(iface, what, key):
    """Return the values `wg show <iface> <what>` prints for one peer, or []."""
    for line in run("wg", "show", iface, what).splitlines():
        fields = line.split("\t")

        if fields[0] == key:
            return fields[1:]

    return []


def load_key(path):
    """Read the shared control channel key, refusing files others can read."""
    if os.stat(path).st_mode & 0o077:
        raise SystemExit(f"{path} must not be readable by group or others")

    with open(path, "rb") as fh:
        key = fh.read().strip()

    if len(key) < 16:
        raise SystemExit(f"{path} must hold at least 16 bytes of secret")

    return key


def reject_constant(name):
    """Refuse the non-standard JSON constants NaN, Infinity and -Infinity."""
    raise ValueError(f"unsupported JSON constant {name}")


class Agent:
    def __init__(self, args):
        self.a = args
        self.key = load_key(args.key_file) if args.key_file else None
        self.peer_key = args.peer_key or self.only_peer()
        relay_addr = iface_addr(args.relay)

        if relay_addr is None:
            raise SystemExit(f"{args.relay} has no IPv4 address")

        self.ctl = args.ctl or str(relay_addr.ip)
        self.relay_net = relay_addr.network
        self.relay_allowed = [n for nets in wg_allowed(args.relay).values() for n in nets]
        self.peer_ctl = args.peer_ctl
        self.candidates = [args.peer_ctl] if args.peer_ctl else self.find_candidates()
        self.routes = self.find_routes()
        LOG.info(
            "direct %s peer %s, control %s -> %s via %s (%s), fallback routes: %s",
            args.direct,
            self.peer_key[:8],
            self.ctl,
            " or ".join(self.candidates),
            args.relay,
            "authenticated" if self.key else "unauthenticated",
            ", ".join(map(str, self.routes)) or "none",
        )

        self.sock = None
        self.relay_index = None
        self.direct_index = None

        # Rounds: the one in use and the highest one asked for
        self.epoch = 0
        self.want = 0
        self.want_reason = ""
        self.round_at = NEVER
        self.port = None

        # Our public address
        self.ip = None
        self.ip_at = NEVER

        # The other site, as last announced
        self.peer_epoch = 0
        self.peer_ep = None

        # Punch and link health
        self.punch_at = NEVER
        self.punch_rx = None
        self.punched_ep = None
        self.last_rx = -1
        self.rx_at = NEVER
        self.up = False

        # Timers
        self.route_plan = None
        self.route_at = NEVER
        self.announced_at = NEVER
        self.dropped_at = NEVER

    def find_candidates(self):
        """Possible control addresses of the other site: single hosts the relay peer carries."""
        hosts = []

        for net in self.relay_allowed:
            if net.prefixlen == 32 and str(net.network_address) != self.ctl:
                hosts.append(str(net.network_address))

        if not hosts:
            raise SystemExit(f"no /32 AllowedIPs on {self.a.relay} to find the other site, use --peer-ctl")

        return hosts

    def find_routes(self):
        """Networks that can fail over: --route, else direct peer AllowedIPs the relay also accepts."""
        if self.a.route:
            return [ipaddress.ip_network(p, strict=False) for p in self.a.route]

        ctl_hosts = [ipaddress.ip_address(h) for h in self.candidates + [self.ctl]]
        routes = []

        for net in wg_allowed(self.a.direct).get(self.peer_key, []):
            # Never steer a default route or anything carrying the control channel
            if net.prefixlen == 0 or net.overlaps(self.relay_net):
                continue

            if any(h in net for h in ctl_hosts):
                continue

            if any(net.subnet_of(r) for r in self.relay_allowed):
                routes.append(net)

        return routes

    def only_peer(self):
        """The direct interface is expected to have exactly one peer."""
        peers = run("wg", "show", self.a.direct, "peers").split()

        if len(peers) != 1:
            raise SystemExit(f"{self.a.direct} has {len(peers)} peers, use --peer-key")

        return peers[0]

    def wg_set(self, *args):
        run("wg", "set", self.a.direct, *args)

    def endpoint(self):
        if self.ip and self.port:
            return f"{self.ip}:{self.port}"

        return None

    def open_socket(self):
        """Open the control socket, again whenever the relay interface is recreated."""
        index = socket.if_nametoindex(self.a.relay)

        if self.sock and index == self.relay_index:
            return

        if self.sock:
            self.sock.close()
            self.sock = None

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        try:
            # Only accept datagrams that came in through the relay tunnel, where
            # WireGuard has already matched the source address to a peer key
            sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, self.a.relay.encode())
            sock.bind((self.ctl, self.a.ctl_port))
        except OSError:
            sock.close()
            raise

        sock.setblocking(False)
        self.sock = sock
        self.relay_index = index
        LOG.info("control channel on %s:%d via %s", self.ctl, self.a.ctl_port, self.a.relay)

    def seal(self, payload):
        if self.key is None:
            return payload

        return hmac.new(self.key, payload, hashlib.sha256).digest() + payload

    def unseal(self, data):
        if self.key is None:
            return data

        tag, payload = data[:TAG_LEN], data[TAG_LEN:]
        good = hmac.new(self.key, payload, hashlib.sha256).digest()
        return payload if hmac.compare_digest(tag, good) else None

    def parse(self, data):
        """Return (epoch, endpoint or None) from a control message, or None if invalid."""
        payload = self.unseal(data)

        if payload is None:
            return None

        try:
            msg = json.loads(payload, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            return None

        if not isinstance(msg, dict):
            return None

        epoch = msg.get("epoch")

        if not isinstance(epoch, int) or isinstance(epoch, bool) or not 0 <= epoch <= MAX_EPOCH:
            return None

        return epoch, parse_endpoint(msg.get("endpoint"))

    def announce(self, now):
        """Tell the other site our epoch and public endpoint (via the relay)."""
        payload = json.dumps({"epoch": self.epoch, "endpoint": self.endpoint()}, separators=(",", ":"))
        data = self.seal(payload.encode())
        self.announced_at = now

        # Until the other site has answered, try every candidate address
        for host in [self.peer_ctl] if self.peer_ctl else self.candidates:
            try:
                self.sock.sendto(data, (host, self.a.ctl_port))
            except OSError as exc:
                LOG.debug("announce to %s failed: %s", host, exc)

    def dropped(self, src, now):
        """Report rejected control messages, at most once a minute."""
        if now - self.dropped_at >= 60:
            self.dropped_at = now
            LOG.warning("dropping invalid or unauthenticated control messages (latest from %s)", src)

    def receive(self, now):
        """Read pending announcements from the other site, adopting a higher epoch."""
        for _ in range(DRAIN_MAX):
            try:
                data, (src, _) = self.sock.recvfrom(2048)
            except OSError:
                return

            msg = self.parse(data) if src in self.candidates else None

            if msg is None:
                self.dropped(src, now)
                continue

            if self.peer_ctl != src:
                LOG.info("other site answers on %s", src)
                self.peer_ctl = src

            epoch, ep = msg

            # Reordered or pre-restart messages from an older round carry nothing useful
            if epoch < self.epoch:
                continue

            if epoch > self.epoch:
                self.request_round(epoch, "peer started a new round")

            self.peer_epoch = epoch
            self.peer_ep = ep

    def request_round(self, epoch, reason):
        if epoch > self.want:
            self.want = epoch
            self.want_reason = reason

    def maybe_start_round(self, now):
        """Move to a fresh random port for the wanted epoch, go quiet and announce it."""
        if self.want <= self.epoch or now - self.round_at < self.a.min_round_interval:
            return

        port = self.a.port_min + secrets.randbelow(self.a.port_span)
        self.round_at = now

        try:
            self.wg_set("listen-port", str(port), "peer", self.peer_key, "persistent-keepalive", "0")
        except subprocess.CalledProcessError:
            LOG.warning("epoch %d: port %d unavailable", self.want, port)
            return

        self.set_up(False)
        self.epoch = self.want
        self.port = port
        self.punch_at = NEVER
        self.punch_rx = None
        self.punched_ep = None
        LOG.info("epoch %d: %s, listen-port %d", self.epoch, self.want_reason, port)
        self.announce(now)

    def check_direct(self):
        """A recreated direct interface has lost our port and endpoint: start over."""
        index = socket.if_nametoindex(self.a.direct)

        if index != self.direct_index:
            reason = "direct interface recreated" if self.direct_index else "starting"
            self.direct_index = index
            self.request_round(self.epoch + 1, reason)

    def check_ip(self, now):
        """Refresh our public IP, slowly while the link is up; a change starts a new round."""
        interval = self.a.ip_interval if self.up else self.a.ip_interval_down

        if now - self.ip_at < interval:
            return

        self.ip_at = now

        if self.a.wan_iface:
            addr = iface_addr(self.a.wan_iface)
            ip = str(addr.ip) if addr and usable_ipv4(str(addr.ip)) else None
        else:
            ip = public_ip(self.a.ip_url, self.a.stun)

        if ip is None:
            LOG.warning("could not determine public IP")
            return

        if ip == self.ip:
            return

        old, self.ip = self.ip, ip

        if old is None:
            LOG.info("public IP %s", ip)
            self.announce(now)
        else:
            self.request_round(self.epoch + 1, f"public IP {old} -> {ip}")

    def punch(self, now):
        """Both sides announced the same epoch: aim at the peer and start sending."""
        if self.want > self.epoch or self.peer_epoch != self.epoch:
            return

        if not self.peer_ep or not self.endpoint() or self.peer_ep == self.punched_ep:
            return

        LOG.info("epoch %d: punching %s -> %s", self.epoch, self.endpoint(), self.peer_ep)

        # A keepalive change from 0 to N makes the kernel send to the peer right away
        self.wg_set("peer", self.peer_key, "endpoint", self.peer_ep, "persistent-keepalive", "0")
        self.wg_set("peer", self.peer_key, "persistent-keepalive", str(self.a.keepalive))
        self.punched_ep = self.peer_ep
        self.punch_at = now
        self.punch_rx = self.last_rx

    def check(self, now):
        """Track the direct link and ask for a new round when it failed."""
        fields = wg_field(self.a.direct, "transfer", self.peer_key)
        rx = int(fields[0]) if fields else 0

        # The peer's keepalives guarantee rx grows at least every keepalive interval
        if rx != self.last_rx:
            self.last_rx = rx
            self.rx_at = now

        if self.punch_rx is None or self.want > self.epoch:
            return

        # Success is anything received after the punch: while its keys are fresh
        # WireGuard keeps the existing session, so a new handshake may never happen
        got = self.last_rx > self.punch_rx
        reason = None

        if not got and now - self.punch_at > self.a.punch_timeout:
            reason = f"nothing received {int(now - self.punch_at)}s after punch"
        elif got and now - self.rx_at > self.a.dead_after:
            reason = f"nothing received for {int(now - self.rx_at)}s"

        if reason:
            self.set_up(False)
            self.request_round(self.epoch + 1, reason)

            # An address change is the usual cause, so look it up right away
            self.ip_at = NEVER
            return

        self.set_up(got)

    def set_up(self, up):
        """Record and log transitions of the direct link."""
        if up == self.up:
            return

        self.up = up

        if not up:
            LOG.info("epoch %d: direct link down", self.epoch)
            return

        fields = wg_field(self.a.direct, "latest-handshakes", self.peer_key)
        hs = int(fields[0]) if fields else 0
        age = f"{int(time.time() - hs)}s ago" if hs else "never"
        LOG.info("epoch %d: direct link up via %s (last handshake %s)", self.epoch, self.punched_ep, age)

    def route(self, now):
        """Point fallback networks at the direct link when up, else at the relay."""
        if not self.routes:
            return

        dev = self.a.direct if self.up else self.a.relay
        plan = dict.fromkeys(self.routes, dev)

        # Re-apply once a minute in case an interface restart dropped the routes
        if plan == self.route_plan and now - self.route_at < 60:
            return

        for net in self.routes:
            run("ip", "route", "replace", str(net), "dev", dev)

        if plan != self.route_plan:
            LOG.info("routing %s via %s", ", ".join(map(str, self.routes)), dev)

        self.route_plan = plan
        self.route_at = now

    def step(self):
        now = time.monotonic()
        self.open_socket()
        self.receive(now)
        self.check_direct()
        self.check(now)
        self.check_ip(now)
        self.maybe_start_round(now)
        self.punch(now)
        self.route(now)

        if now - self.announced_at >= self.a.interval:
            self.announce(now)

    def loop(self):
        while True:
            started = time.monotonic()

            try:
                self.step()
            except subprocess.CalledProcessError as exc:
                LOG.warning("%s failed: %s", " ".join(exc.cmd), (exc.stderr or "").strip())
            except OSError as exc:
                LOG.warning("%s", exc)

            # Wake up early when the other site says something
            timeout = max(0.0, self.a.interval - (time.monotonic() - started))

            if self.sock:
                select.select([self.sock], [], [], timeout)
            else:
                time.sleep(timeout)

            time.sleep(MIN_STEP)


def positive(kind):
    """argparse type for numbers greater than zero."""

    def convert(text):
        value = kind(text)

        if value <= 0:
            raise argparse.ArgumentTypeError(f"must be greater than 0: {text}")

        return value

    return convert


def main():
    ap = argparse.ArgumentParser(
        description="Direct WireGuard link between two NATed sites, coordinated over a relay",
    )
    add = ap.add_argument
    add("--version", action="version", version=f"%(prog)s {__version__}")
    add("-v", "--verbose", action="store_true", help="debug logging")
    add("--direct", default="wg0", help="WireGuard interface for the direct link (default: %(default)s)")
    add("--relay", default="wg1", help="WireGuard interface towards the relay (default: %(default)s)")
    add("--ctl", help="our address on the relay network (default: read from --relay)")
    add("--peer-ctl", help="other site's address on the relay network (default: found automatically)")
    add("--ctl-port", type=int, default=51900, help="UDP control port on the relay network (default: %(default)s)")
    add("--key-file", help="shared secret authenticating control messages, same file on both sites")
    add("--peer-key", help="other site's public key on the direct interface (default: its only peer)")
    add("--route", action="append", help="network to fail over to the relay, repeatable (default: derived)")
    add("--wan-iface", help="read our public IP from this local interface instead of asking")
    add("--ip-url", action="append", default=[], help="HTTPS what-is-my-IP page, tried before STUN (repeatable)")
    add("--stun", action="append", help="STUN server host:port (repeatable, default: Google and Cloudflare)")
    add(
        "--ip-interval",
        type=positive(float),
        default=300.0,
        help="seconds between public IP checks while the link is up (default: %(default)s)",
    )
    add(
        "--ip-interval-down",
        type=positive(float),
        default=30.0,
        help="seconds between public IP checks while the link is down (default: %(default)s)",
    )
    add(
        "--interval",
        type=positive(float),
        default=2.0,
        help="seconds between announcements and checks (default: %(default)s)",
    )
    add(
        "--min-round-interval",
        type=positive(float),
        default=3.0,
        help="minimum seconds between port changes (default: %(default)s)",
    )
    add(
        "--punch-timeout",
        type=positive(int),
        default=25,
        help="seconds to wait for traffic from the peer after punching (default: %(default)s)",
    )
    add(
        "--dead-after",
        type=positive(int),
        default=60,
        help="seconds without traffic before the link counts as dead (default: %(default)s)",
    )
    add(
        "--keepalive",
        type=positive(int),
        default=25,
        help="persistent keepalive on the direct link (default: %(default)s)",
    )
    add("--port-min", type=int, default=20000, help="lowest random listen port (default: %(default)s)")
    add(
        "--port-span",
        type=positive(int),
        default=40000,
        help="size of the random listen port range (default: %(default)s)",
    )
    args = ap.parse_args()
    args.stun = args.stun or STUN_SERVERS

    if args.port_min < 1024 or args.port_min + args.port_span - 1 > 65535:
        ap.error("--port-min/--port-span must stay within 1024-65535")

    if not 1 <= args.ctl_port <= 65535:
        ap.error("--ctl-port must be within 1-65535")

    if args.keepalive >= args.dead_after:
        ap.error("--keepalive must be shorter than --dead-after")

    for url in args.ip_url:
        if not url.startswith("https://"):
            ap.error(f"--ip-url must use https: {url}")

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    try:
        agent = Agent(args)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"{' '.join(exc.cmd)} failed: {(exc.stderr or '').strip()}") from None
    except OSError as exc:
        raise SystemExit(str(exc)) from None

    agent.loop()


if __name__ == "__main__":
    main()
