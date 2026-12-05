# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Magnus Sandin

import json
import os
import re
import socket
import struct
import threading
import time

import pytest

from conftest import ROOT

KEY = b"0123456789abcdef0123456789abcdef"


def make_agent(wp, key=None):
    """An Agent with its state set up but without touching any interface."""
    agent = wp.Agent.__new__(wp.Agent)
    agent.key = key
    agent.sock = None
    agent.candidates = ["127.0.0.5"]
    agent.peer_ctl = None
    agent.epoch = 0
    agent.want = 0
    agent.want_reason = ""
    agent.peer_epoch = 0
    agent.peer_ep = None
    agent.dropped_at = wp.NEVER
    return agent


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("203.0.113.7:51820", "203.0.113.7:51820"),
        ("203.0.113.7:00080", "203.0.113.7:80"),
        ("203.0.113.7:0", None),
        ("203.0.113.7:65536", None),
        ("127.0.0.1:5000", None),
        ("0.0.0.0:5000", None),
        ("224.0.0.1:5000", None),
        ("169.254.1.1:5000", None),
        ("240.0.0.1:5000", None),
        ("relay.example.com:5000", None),
        ("203.0.113.7:5000\nINFO forged", None),
        ("203.0.113.07:5000", None),
        ("203.0.113.7:٥", None),
        ("[2001:db8::1]:5000", None),
        (None, None),
        (5000, None),
    ],
)
def test_parse_endpoint(wp, value, expected):
    assert wp.parse_endpoint(value) == expected


@pytest.mark.parametrize(
    "data",
    [
        b'{"epoch":Infinity}',
        b'{"epoch":NaN}',
        b'{"epoch":true}',
        b'{"epoch":-1}',
        b'{"epoch":1.5}',
        b'{"epoch":1e308}',
        b'{"epoch":9007199254740993}',
        b'{"endpoint":"203.0.113.7:1"}',
        b"[1]",
        b"[" * 5000 + b"]" * 5000,
        b"\xff\xfe",
        b"",
    ],
)
def test_parse_rejects(wp, data):
    assert make_agent(wp).parse(data) is None


def test_parse_accepts(wp):
    agent = make_agent(wp)
    assert agent.parse(b'{"epoch":3,"endpoint":"203.0.113.7:9"}') == (3, "203.0.113.7:9")
    assert agent.parse(b'{"epoch":3,"endpoint":"127.0.0.1:9"}') == (3, None)
    assert agent.parse(b'{"epoch":0,"endpoint":null}') == (0, None)


def test_hmac_roundtrip_and_tamper(wp):
    agent = make_agent(wp, KEY)
    payload = b'{"epoch":4,"endpoint":"203.0.113.7:9"}'
    sealed = agent.seal(payload)
    assert agent.parse(sealed) == (4, "203.0.113.7:9")

    # Any change to tag or payload, or a missing tag, is rejected
    assert agent.parse(sealed[:-1] + b"]") is None
    assert agent.parse(bytes([sealed[0] ^ 1]) + sealed[1:]) is None
    assert agent.parse(sealed.replace(b'"epoch":4', b'"epoch":5')) is None
    assert agent.parse(payload) is None

    # A different key does not verify
    assert make_agent(wp, KEY[::-1]).parse(sealed) is None


def test_load_key(wp, tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"x" * 44 + b"\n")

    os.chmod(path, 0o644)

    with pytest.raises(SystemExit):
        wp.load_key(str(path))

    os.chmod(path, 0o600)
    assert wp.load_key(str(path)) == b"x" * 44

    path.write_bytes(b"short")

    with pytest.raises(SystemExit):
        wp.load_key(str(path))


def stun_server(build_reply):
    """Answer one STUN request on 127.0.0.1 with build_reply(request)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)

    def serve():
        with sock:
            data, addr = sock.recvfrom(2048)
            sock.sendto(build_reply(data), addr)

    threading.Thread(target=serve, daemon=True).start()
    return f"127.0.0.1:{sock.getsockname()[1]}"


def xor_mapped(request, ip, cookie=0x2112A442):
    raw = struct.unpack("!I", socket.inet_aton(ip))[0] ^ cookie
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 0x01, 0, raw)
    return struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + request[8:20] + attr


def test_stun_ip(wp):
    server = stun_server(lambda req: xor_mapped(req, "203.0.113.5"))
    assert wp.stun_ip(server) == "203.0.113.5"


def test_stun_ip_wrong_transaction(wp):
    server = stun_server(lambda req: xor_mapped(req[:8] + b"\0" * 12, "203.0.113.5"))
    assert wp.stun_ip(server) is None


def test_stun_ip_rejects_unusable_address(wp):
    server = stun_server(lambda req: xor_mapped(req, "127.0.0.1"))
    assert wp.stun_ip(server) is None


def test_stun_ip_garbage(wp):
    server = stun_server(lambda req: b"\x01\x01" + os.urandom(40))
    assert wp.stun_ip(server) is None


@pytest.mark.parametrize(
    ("page", "expected"),
    [
        (b"<p>Router 192.168.1.1, bogus 999.1.1.1</p><h2>Your IP: 8.8.4.4</h2> 1.1.1.1", "8.8.4.4"),
        (b"8.8.4.4\n", "8.8.4.4"),
        (b"<p>Only 192.168.1.1, 10.0.0.1 and 203.0.113.9 here</p>", None),
        (b"<html>no address</html>", None),
    ],
)
def test_url_ip(wp, monkeypatch, page, expected):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size):
            return page[:size]

    monkeypatch.setattr(wp.urllib.request, "urlopen", lambda req, timeout: Response())
    assert wp.url_ip("https://example.com") == expected


def test_url_ip_error(wp, monkeypatch):
    def fail(req, timeout):
        raise OSError("unreachable")

    monkeypatch.setattr(wp.urllib.request, "urlopen", fail)
    assert wp.url_ip("https://example.com") is None


def test_request_round_keeps_highest(wp):
    agent = make_agent(wp)
    agent.request_round(3, "three")
    agent.request_round(2, "two")
    assert (agent.want, agent.want_reason) == (3, "three")


def test_receive_epochs(wp):
    agent = make_agent(wp, KEY)
    agent.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.sock.bind(("127.0.0.1", 0))
    agent.sock.setblocking(False)
    agent.epoch = 5
    agent.want = 5
    target = agent.sock.getsockname()

    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other,
    ):
        peer.bind(("127.0.0.5", 0))
        other.bind(("127.0.0.6", 0))

        def send(sock, msg):
            sock.sendto(agent.seal(json.dumps(msg).encode()), target)

        # Older round: ignored, but the sender is now known
        send(peer, {"epoch": 4, "endpoint": "203.0.113.1:1"})

        # Not a candidate address: ignored even with a valid tag
        send(other, {"epoch": 50, "endpoint": "203.0.113.2:2"})

        # Newer round: adopted
        send(peer, {"epoch": 7, "endpoint": "203.0.113.3:3"})

        # Unsigned: dropped
        peer.sendto(b'{"epoch":99}', target)

        time.sleep(0.2)
        agent.receive(0.0)

    agent.sock.close()
    assert agent.peer_ctl == "127.0.0.5"
    assert (agent.want, agent.want_reason) == (7, "peer started a new round")
    assert (agent.peer_epoch, agent.peer_ep) == (7, "203.0.113.3:3")


def test_versions_match(wp):
    pyproject = (ROOT / "pyproject.toml").read_text()
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1) == wp.__version__
    assert re.search(r"^## \[(\d[^\]]*)\]", changelog, re.M).group(1) == wp.__version__
