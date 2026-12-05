# wg-punch

[![CI](https://github.com/EvTheFuture/wireguard-nat-punch/actions/workflows/ci.yml/badge.svg)](https://github.com/EvTheFuture/wireguard-nat-punch/actions/workflows/ci.yml)

Keeps a **direct WireGuard link between two sites that are both behind NAT**,
even when both public IP addresses change every day and both ISPs drop
inbound UDP that was not preceded by outbound traffic.

wg-punch is a single Python script with no dependencies outside the standard
library. It runs on both sites. The only other thing you need is a host with a
public IP address (a small VPS) that both sites can reach over WireGuard. That
host runs plain WireGuard and IP forwarding, nothing else.

## Why

Classic UDP hole punching with WireGuard uses fixed listen ports. That works
in theory, but on many consumer connections it fails in practice:

- both sides must know each other's current public address and port before
  any packet gets through, and the addresses change;
- a punch attempt that goes wrong leaves stale NAT or firewall state for that
  exact address and port pair, and WireGuard's keepalives keep refreshing it,
  so every retry on the same ports hits the same broken state;
- an ISP may silently drop a working mapping after a few hours.

wg-punch never reuses a broken pair. Every attempt uses a **new random port on
both sides**, so each retry starts with state nothing has seen before.

## How it works

```
        site A                       relay (VPS)                      site B
  +-----------------+           +-----------------+           +-----------------+
  | wg1 10.10.0.2 --+-----------+-- wg-relay   ---+-----------+-- 10.10.0.3 wg1 |
  |                 |  tunnel   |   forwarding    |  tunnel   |                 |
  |  wg-punch.py <..|...........|.. control msgs .|...........|..> wg-punch.py  |
  |                 |           +-----------------+           |                 |
  | wg0 (random port) <======== direct WireGuard link =======> (random port) wg0|
  +-----------------+                                         +-----------------+
```

- `wg1` on each site is an ordinary WireGuard tunnel to the relay. The relay
  forwards packets between the two sites, so the sites can always reach each
  other this way, just slower.
- `wg0` is the direct link that wg-punch manages.
- The two agents talk to each other over `wg1` (UDP port 51900 by default).

Each attempt is a numbered round (an *epoch*):

1. A site starts a new round by incrementing the epoch. It moves `wg0` to a
   random UDP port and tells the other site "epoch N, my public endpoint is
   ip:port". The public IP comes from STUN (or a page or a local interface);
   the port is the listen port itself, which is why the NATs must preserve
   source ports.
2. A site that hears a higher epoch than its own adopts it, picks its own new
   random port and announces it.
3. As soon as both sides have announced the same epoch, both set the other's
   endpoint on `wg0` and start sending. The first packets open each side's NAT
   and firewall for the other, and the link comes up.
4. A new round starts when nothing arrives within 25 seconds of the punch,
   when nothing has been received for 60 seconds, when the public IP changes,
   or when `wg0` is recreated.

Optionally, networks behind the other site can be routed over `wg0` while the
direct link works and over `wg1` while it does not (see
[Failover routing](#failover-routing)).

## Requirements

- Linux on both sites, with Python 3.10 or newer, `wireguard-tools` (`wg`)
  and `iproute2` (`ip`).
- A relay host with a public IP address running WireGuard.
- **Every NAT between a site and the internet must preserve the source port**
  and use the same public port for all destinations (endpoint-independent
  mapping). Most home routers and Linux masquerading do this. Carrier-grade
  NAT that assigns a new port per destination does not, and then a direct
  link is not possible at all.

To check port preservation, send two packets from the same local port to two
different ports on the relay and watch where they arrive:

```sh
# On the relay
tcpdump -ni eth0 'udp and (port 3478 or port 3479)'

# On the site
echo a | nc -u -w1 -p 40000 <relay-ip> 3478
echo b | nc -u -w1 -p 40000 <relay-ip> 3479
```

Both packets must arrive from source port 40000.

## Setup

The examples use these addresses; change them to suit your network:

| | relay network (`wg1`) | direct link (`wg0`) | LAN |
|---|---|---|---|
| relay | 10.10.0.1 | | |
| site A | 10.10.0.2 | 10.20.0.1 | 192.168.1.0/24 |
| site B | 10.10.0.3 | 10.20.0.2 | 192.168.2.0/24 |

Each site needs two WireGuard key pairs, one per interface
(`wg genkey | tee wg0.key | wg pubkey > wg0.pub`).

### Relay

`/etc/wireguard/wg-relay.conf`:

```ini
[Interface]
Address = 10.10.0.1/24
ListenPort = 51820
PrivateKey = <relay private key>

[Peer]
# Site A
PublicKey = <site A wg1 public key>
AllowedIPs = 10.10.0.2/32, 192.168.1.0/24

[Peer]
# Site B
PublicKey = <site B wg1 public key>
AllowedIPs = 10.10.0.3/32, 192.168.2.0/24
```

The LAN entries are only needed for failover routing. Enable forwarding
between the two peers:

```sh
sysctl -w net.ipv4.ip_forward=1
nft add rule inet filter forward iifname "wg-relay" oifname "wg-relay" accept
```

### Sites

Site A, `/etc/wireguard/wg1.conf` (the tunnel to the relay):

```ini
[Interface]
Address = 10.10.0.2/24
PrivateKey = <site A wg1 private key>
# Only with failover routing: wg-punch manages the route to the other LAN
Table = off

[Peer]
PublicKey = <relay public key>
Endpoint = relay.example.com:51820
AllowedIPs = 10.10.0.1/32, 10.10.0.3/32, 192.168.2.0/24
PersistentKeepalive = 25
```

Site A, `/etc/wireguard/wg0.conf` (the direct link):

```ini
[Interface]
Address = 10.20.0.1/24
PrivateKey = <site A wg0 private key>
# Any value works, wg-punch picks a new random port every round
ListenPort = 51821
Table = off

[Peer]
PublicKey = <site B wg0 public key>
AllowedIPs = 10.20.0.2/32, 192.168.2.0/24
```

Do not set `Endpoint` or `PersistentKeepalive` on the `wg0` peer; wg-punch
manages both. Site B mirrors this with its own keys and addresses.

On both sites, allow UDP port 51900 in on `wg1`. Nothing needs to be opened
on the WAN side: the punch opens it.

### Authenticating control messages (recommended)

Without a key, the relay host is trusted not to forge control messages. With
a shared key, it does not have to be:

```sh
wg genpsk > /etc/wg-punch.key
chmod 600 /etc/wg-punch.key
```

Copy the same file to the other site over a secure channel and add
`--key-file /etc/wg-punch.key` on both sides.

## Installation

```sh
install -m 755 wg-punch.py /usr/local/bin/wg-punch.py
```

Try it in the foreground first; on both sites:

```sh
wg-punch.py --key-file /etc/wg-punch.key
```

Within a few seconds both sides should log `direct link up`.

### OpenRC (Alpine, Gentoo)

```sh
install -m 755 contrib/openrc/wg-punch.initd /etc/init.d/wg-punch
install -m 644 contrib/openrc/wg-punch.confd /etc/conf.d/wg-punch
install -m 644 contrib/logrotate/wg-punch /etc/logrotate.d/wg-punch
rc-update add wg-punch default
rc-service wg-punch start
tail -f /var/log/wg-punch.log
```

Set options in `/etc/conf.d/wg-punch` (`WG_PUNCH_ARGS="..."`).

### systemd

```sh
install -m 644 contrib/systemd/wg-punch.service /etc/systemd/system/
install -m 644 contrib/systemd/wg-punch.default /etc/default/wg-punch
systemctl daemon-reload
systemctl enable --now wg-punch
journalctl -fu wg-punch
```

Set options in `/etc/default/wg-punch`.

Both service files restart the agent five seconds after it exits, forever, so
it does not matter whether the WireGuard interfaces are up before it starts.

## Configuration

With the default interface names nothing has to be configured. At startup the
agent reads:

- its own control address from the address on `wg1`;
- the other site's control address from the `/32` entries in the AllowedIPs of
  the `wg1` peer (it tries all of them until one answers);
- the direct peer from `wg0`, which must have exactly one peer.

Common options (`wg-punch.py --help` lists all of them):

| Option | Default | Meaning |
|---|---|---|
| `--direct` | `wg0` | WireGuard interface for the direct link |
| `--relay` | `wg1` | WireGuard interface towards the relay |
| `--key-file` | none | shared secret for control messages |
| `--ctl-port` | `51900` | UDP control port on the relay network |
| `--wan-iface` | none | read the public IP from this interface instead of STUN |
| `--ip-url` | none | HTTPS what-is-my-IP page, tried before STUN |
| `--stun` | Google, Cloudflare | STUN servers (`host:port`) |
| `--route` | derived | networks to fail over (see below) |
| `--punch-timeout` | `25` | seconds to wait for traffic after punching |
| `--dead-after` | `60` | seconds without traffic before the link is dead |
| `--keepalive` | `25` | keepalive on the direct link, in seconds |
| `--port-min`, `--port-span` | `20000`, `40000` | range for random ports |
| `-v` | off | debug logging |

## Failover routing

Networks that appear in the AllowedIPs of **both** the `wg0` peer and the
`wg1` peer are routed by wg-punch: over `wg0` while the direct link is up and
over `wg1` otherwise. In the example above that is `192.168.2.0/24` on site A.
For this to work:

- set `Table = off` on both `wg0` and `wg1`, so `wg-quick` does not add its
  own routes for those networks;
- set loose reverse path filtering (`sysctl -w net.ipv4.conf.all.rp_filter=2`),
  because during a switch one site may already send direct while the other
  still uses the relay;
- add the LANs to the relay's peer AllowedIPs as shown.

Expect about a second of packet loss when the route switches. Existing TCP
connections survive.

## Log messages

| Message | Meaning |
|---|---|
| `public IP 203.0.113.10` | first successful public IP lookup |
| `epoch N: starting, listen-port P` | first round after start |
| `other site answers on 10.10.0.3` | control channel works |
| `epoch N: punching A -> B` | both sides agreed on round N, sending direct |
| `epoch N: direct link up via ...` | traffic from the other site arrived |
| `epoch N: direct link down` | link lost, a new round follows |
| `nothing received Ns after punch` | punch failed, trying new ports |
| `nothing received for Ns` | working link went silent, trying new ports |
| `public IP X -> Y` | address changed, trying new ports |
| `peer started a new round` | the other site asked for new ports |
| `dropping invalid or unauthenticated control messages` | key mismatch, or someone sends bad messages |
| `could not determine public IP` | STUN and IP pages unreachable |

## Troubleshooting

**No `other site answers`.** The control channel does not work. Check that both
sites can ping each other's `wg1` address through the relay, that UDP 51900 is
allowed in on `wg1`, and that both sides use the same key file.

**Punches never succeed.** Capture on the WAN side of each router during a
round:

```sh
tcpdump -ni <wan> udp and host <other site's public ip>
```

If packets leave with a different source port than the logged listen port,
a NAT on the way rewrites ports. On a Linux or OpenWrt router you can see what
it does in the connection tracking table:

```sh
conntrack -L -p udp -d <other site's public ip>
# or: grep <other site's public ip> /proc/net/nf_conntrack
```

The `dport` of the reply tuple must equal the listen port. Never use
`--random` / `fully-random` on masquerade rules. If WireGuard runs on a host
behind a Linux router, the router may choose another port when a conflicting
entry already exists; running wg-punch on the router itself, or forwarding the
whole random port range to the WireGuard host, avoids that.

**The link drops after the same amount of time, again and again.** Some NAT
or firewall on the way expires idle UDP state early. Try a lower
`--keepalive`, for example 15.

**Double NAT** (a router behind the ISP's router) works as long as every layer
preserves ports.

## Security

See [SECURITY.md](SECURITY.md) for the trust model and how to report
vulnerabilities. In short: the agent runs as root, cannot read or alter tunnel
traffic, and an attacker who gets past its checks can at most disturb the
direct path. Use `--key-file` so that not even the relay can do that.

## Development

```sh
pip install pytest ruff
ruff check . && ruff format --check .
python -m pytest -v
```

The tests include an end-to-end simulation of two sites, using fake `wg` and
`ip` tools from `tests/fakebin` and the loopback interface as relay. No root
and no WireGuard are needed.

## Related work

- [WireGuard's nat-hole-punching example](https://git.zx2c4.com/wireguard-tools/tree/contrib/nat-hole-punching),
  a demonstration that its own README says is not for real use.
- [natpunch-go](https://github.com/malcolmseyd/natpunch-go), hole punching
  for WireGuard meshes with a dedicated rendezvous server.
- [wirespider](https://github.com/SFTtech/wirespider), configuration
  distribution with NAT traversal and relaying.

wg-punch differs in rotating ports on every attempt and in needing nothing
but WireGuard on the relay.

## License

[GPL-2.0-only](LICENSE). Copyright (C) 2026 Magnus Sandin.
