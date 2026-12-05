# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the
**Security** tab of this repository and choose **Report a vulnerability**.
Do not open a public issue for security problems.

Only the latest release is supported with fixes.

## Trust model

wg-punch never handles WireGuard keys and never sees tunnel traffic. All it
does is change the listen port and the peer endpoint of the direct interface,
and optionally one route per failover network. The worst a successful attack
on wg-punch can achieve is therefore denial of service on the direct path:
WireGuard still encrypts and authenticates everything, so traffic sent to a
wrong endpoint can be dropped, but not read or modified.

### Privileges

The agent runs as root, because it needs `CAP_NET_ADMIN` for `wg set` and
`ip route`, and on kernels older than 5.7 `CAP_NET_RAW` for
`SO_BINDTODEVICE`. The systemd unit in `contrib/systemd` drops every other
capability and applies the usual sandboxing options.

### Control channel

The two agents exchange small JSON messages (epoch and public endpoint) over
UDP on the relay tunnel.

- The control socket is bound to the relay interface (`SO_BINDTODEVICE`), so
  only datagrams that WireGuard has decrypted on that interface are accepted.
  WireGuard only delivers a packet if its source address is within the
  AllowedIPs of the peer that sent it, so hosts on the LAN cannot spoof the
  other site's address, even with loose reverse path filtering.
- Messages are only accepted from the other site's control address.
- Without `--key-file`, the relay host is trusted: whoever controls it can
  forge control messages.
- With `--key-file`, every message carries an HMAC-SHA256 tag computed with a
  secret shared by the two sites, so the relay cannot forge messages. The key
  file must not be readable by group or others; the agent refuses to start
  otherwise.
- All received fields are validated strictly: the epoch must be an integer
  between 0 and 2^53, and the endpoint must be a unicast IPv4 address with a
  port between 1 and 65535. Anything else is dropped and logged at most once
  a minute.
- Message handling and port changes are rate limited, so a flood on the
  control port cannot turn into a flood of `wg` and `ip` processes.

### Known limitations

- Messages carry no nonce or timestamp. A relay that recorded messages earlier
  can replay them after both agents have restarted (their epoch counters then
  start from zero again). The effect is a few failed punch rounds towards an
  old endpoint, after which the agents recover on their own.
- Public IP discovery is not authenticated end to end. STUN is plain UDP, and
  an HTTPS what-is-my-IP page is only as trustworthy as its operator. A wrong
  answer makes the other site punch to the wrong address, which again only
  breaks the direct path. Use `--wan-iface` when the public address is
  configured on a local interface.

### Privacy

- STUN servers and what-is-my-IP pages see your public IP address and how
  often it is checked (every 5 minutes while the link is up, every 30 seconds
  while it is down, by default).
- The log contains public IP addresses and ports of both sites.
