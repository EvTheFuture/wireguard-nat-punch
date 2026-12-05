# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-05

### Added

- First public release.
- Port-rotating hole punching: every round both sites move the direct
  WireGuard interface to a fresh random port and punch again.
- Peer-to-peer coordination over the relay tunnel, nothing custom on the relay.
- Automatic configuration from the relay and direct interfaces.
- Public IP discovery via STUN, HTTPS pages or a local WAN interface.
- Optional HMAC-SHA256 authentication of control messages (`--key-file`).
- Optional failover routing between the direct link and the relay.
- OpenRC and systemd service files, logrotate configuration.

[Unreleased]: https://github.com/EvTheFuture/wireguard-nat-punch/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/EvTheFuture/wireguard-nat-punch/releases/tag/v0.1.0
