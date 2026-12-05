# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Magnus Sandin
"""
Two agents against fake wg/ip tools (tests/fakebin), talking over loopback.

Covers the first punch, a link that dies and comes back, a public IP change,
and forged control messages, end to end through the real control channel.
"""

import os
import signal
import socket
import subprocess
import sys
import time

import pytest

from conftest import ROOT, SCRIPT

FAKEBIN = ROOT / "tests" / "fakebin"
CTL = {"a": "127.0.0.2", "b": "127.0.0.3"}
WAN = {"a": "203.0.113.10", "b": "198.51.100.20"}
NEW_WAN_A = "192.0.2.30"


def direct_iface():
    """Any real interface except lo will do, the fake wg only needs its name."""
    for _, name in socket.if_nameindex():
        if name != "lo":
            return name

    return None


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Site:
    def __init__(self, world, name, other, *, iface, port, key):
        self.dir = world / name
        self.dir.mkdir()
        (self.dir / "wanip").write_text(WAN[name])
        self.log = self.dir / "agent.log"
        env = dict(
            os.environ,
            PATH=f"{FAKEBIN}{os.pathsep}{os.environ['PATH']}",
            FAKE_SITE=str(self.dir),
            FAKE_PEER=str(world / other),
            FAKE_CTL=CTL[name],
            FAKE_PEER_CTL=CTL[other],
        )
        cmd = [
            sys.executable,
            str(SCRIPT),
            "--direct", iface,
            "--relay", "lo",
            "--ctl-port", str(port),
            "--key-file", str(key),
            "--wan-iface", "fakewan",
            "--interval", "0.3",
            "--punch-timeout", "3",
            "--dead-after", "3",
            "--keepalive", "1",
            "--min-round-interval", "0.5",
            "--ip-interval", "1",
            "--ip-interval-down", "0.5",
        ]  # fmt: skip
        with open(self.log, "w") as fh:
            self.proc = subprocess.Popen(cmd, env=env, stderr=fh)

    def text(self):
        return self.log.read_text()

    def count(self, needle):
        return self.text().count(needle)

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(timeout=5)


def wait_for(check, what, sites, timeout=20):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if check():
            return

        for site in sites:
            assert site.proc.poll() is None, f"agent exited:\n{site.text()}"

        time.sleep(0.1)

    logs = "\n".join(f"--- {s.dir.name}\n{s.text()}" for s in sites)
    pytest.fail(f"timed out waiting for {what}\n{logs}")


@pytest.fixture
def sites(tmp_path):
    iface = direct_iface()

    if iface is None:
        pytest.skip("needs a network interface other than lo")

    key = tmp_path / "key"
    key.write_bytes(os.urandom(32).hex().encode())
    key.chmod(0o600)
    port = free_port()
    a = Site(tmp_path, "a", "b", iface=iface, port=port, key=key)
    b = Site(tmp_path, "b", "a", iface=iface, port=port, key=key)
    yield a, b, port

    for site in (a, b):
        site.stop()


def test_two_sites(sites, tmp_path):
    a, b, port = sites
    both = (a, b)
    up = "direct link up"

    wait_for(lambda: a.count(up) >= 1 and b.count(up) >= 1, "first punch", both)

    # Unsigned and malformed messages from B's control address are dropped
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as forger:
        forger.bind((CTL["b"], 0))

        for data in (b'{"epoch":999,"endpoint":"8.8.8.8:53"}', b'{"epoch":Infinity}', b"[" * 5000):
            forger.sendto(data, (CTL["a"], port))

    wait_for(lambda: "dropping invalid" in a.text(), "forged messages dropped", both)
    assert "epoch 999" not in a.text()

    # The link dies: both sides move to a new round, then it comes back
    (tmp_path / "broken").touch()
    wait_for(lambda: "epoch 2:" in a.text() and "epoch 2:" in b.text(), "new round after failure", both)
    (tmp_path / "broken").unlink()
    wait_for(lambda: a.count(up) >= 2 and b.count(up) >= 2, "link back up", both)

    # A's public IP changes: a new round, and B punches to the new address
    (a.dir / "wanip").write_text(NEW_WAN_A)
    wait_for(lambda: f"-> {NEW_WAN_A}:" in b.text() and b.count(up) >= 3, "punch to new IP", both)
    assert f"public IP {WAN['a']} -> {NEW_WAN_A}" in a.text()

    for site in both:
        assert "Traceback" not in site.text()
