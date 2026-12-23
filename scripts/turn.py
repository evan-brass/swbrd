"""A small TURN client, and what the end-to-end tests share. They run in a network namespace: see test.sh."""

import hashlib
import hmac
import os
import signal
import socket
import struct
import subprocess
import sys
import time

COOKIE = 0x2112A442
KEY = hashlib.md5(b"u:none:password").digest()

# Message types
BIND, ALLOCATE, REFRESH, SEND, DATA, PERMISSION, CHANNEL_BIND = 1, 3, 4, 0x16, 0x17, 8, 9
BIND_INDICATION = 0x11
SUCCESS = 0x100
# Attributes
USERNAME, INTEGRITY, ERROR_CODE, CHANNEL_NUMBER, LIFETIME = 6, 8, 9, 0xC, 0xD
XOR_PEER, DATA_ATTR, REALM, NONCE, XOR_RELAYED = 0x12, 0x13, 0x14, 0x15, 0x16
TRANSPORT, XOR_MAPPED, ICMP = 0x19, 0x20, 0x8004

# Socket options that Python doesn't name
UDP_SEGMENT = 103
IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE, IPV6_RECVERR = 23, 3, 25
SO_EE_ORIGIN_ICMP6 = 3
CLONE_NEWNET = 0x40000000

PEER = "2001:db8:ffff::1"
PORT_UNREACHABLE = (1, 4, 0)

failed = False


def ok(name, passed, info=""):
    global failed
    failed |= not passed
    print("PASS" if passed else "FAIL", name, info, flush=True)


def sh(command):
    return subprocess.run(command, shell=True, check=True, capture_output=True, text=True).stdout


# ---- Messages


def attribute(typ, value):
    return struct.pack("!HH", typ, len(value)) + value + bytes(-len(value) % 4)


def message(typ, body=b"", tx=None):
    return struct.pack("!HHI", typ, len(body), COOKIE) + (tx or os.urandom(12)) + body


def channel_data(channel, data):
    return struct.pack("!HH", channel, len(data)) + data


def xor_address(address, tx):
    ip, port = address
    key = struct.pack("!I", COOKIE) + tx
    raw = socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
    header = struct.pack("!BBH", 0, 2 if len(raw) == 16 else 1, port ^ (COOKIE >> 16))
    return header + bytes(a ^ b for a, b in zip(raw, key))


def parse_xor_address(value, tx):
    key = struct.pack("!I", COOKIE) + tx
    raw = bytes(a ^ b for a, b in zip(value[4:], key))
    family = socket.AF_INET6 if len(raw) == 16 else socket.AF_INET
    return socket.inet_ntop(family, raw), struct.unpack("!H", value[2:4])[0] ^ (COOKIE >> 16)


def indication(peer, data, tx=None):
    tx = tx or os.urandom(12)
    return message(SEND, attribute(XOR_PEER, xor_address(peer, tx)) + attribute(DATA_ATTR, data), tx)


class Message:
    """A STUN message, or ChannelData (then `typ` is None)"""

    def __init__(self, raw):
        self.typ = self.channel = self.error = self.peer = None
        self.attributes = {}
        if raw[0] >> 6 == 1:
            self.channel, length = struct.unpack("!HH", raw[:4])
            self.data = raw[4 : 4 + length]
            return
        self.typ, length, _ = struct.unpack("!HHI", raw[:8])
        self.tx = raw[8:20]
        at = 20
        while at < 20 + length:
            typ, size = struct.unpack("!HH", raw[at : at + 4])
            self.attributes[typ] = raw[at + 4 : at + 4 + size]
            at += 4 + size + -size % 4
        if ERROR_CODE in self.attributes:
            self.error = self.attributes[ERROR_CODE][2] * 100 + self.attributes[ERROR_CODE][3]
        self.data = self.attributes.get(DATA_ATTR)
        if XOR_PEER in self.attributes:
            self.peer = self.address(XOR_PEER)

    def address(self, typ):
        return parse_xor_address(self.attributes[typ], self.tx)


CLOSED = "closed"


class Client:
    def __init__(self, ip, port=3478, tcp=False, tls=None):
        """`tls` is an SSLContext, for TLS over TCP"""
        tcp = self.tcp = tcp or tls is not None
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        self.socket = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        self.socket.connect((ip, port))
        if tls:
            self.socket = tls.wrap_socket(self.socket)
        self.buffer = b""
        self.nonce = self.relay = self.mapped = None
        self.challenges = []

    def send(self, data):
        self.socket.send(data + (bytes(-len(data) % 4) if self.tcp else b""))

    def receive(self, timeout=1):
        """The next message, None after the timeout, or CLOSED"""
        self.socket.settimeout(timeout)
        try:
            if not self.tcp:
                return Message(self.socket.recv(65535))
            while True:
                if len(self.buffer) >= 4:
                    length = struct.unpack("!H", self.buffer[2:4])[0]
                    length += 4 + -length % 4 if self.buffer[0] >> 6 == 1 else 20
                    if len(self.buffer) >= length:
                        frame, self.buffer = self.buffer[:length], self.buffer[length:]
                        return Message(frame)
                received = self.socket.recv(65535)
                if not received:
                    return CLOSED
                self.buffer += received
        except TimeoutError:
            return None

    def request(self, typ, attributes=lambda tx: b"", nonce=None):
        tx = os.urandom(12)
        body = attributes(tx)
        nonce = nonce or self.nonce
        if nonce:
            body += attribute(USERNAME, b"u") + attribute(REALM, b"none") + attribute(NONCE, nonce)
            # The header's length includes MESSAGE-INTEGRITY
            signed = message(typ, body + bytes(24), tx)[:20] + body
            body += attribute(INTEGRITY, hmac.new(KEY, signed, hashlib.sha1).digest())
        self.send(message(typ, body, tx))
        response = self.receive()
        assert response not in (None, CLOSED), f"no response to {typ:#x}"
        assert response.typ is not None and response.tx == tx, "not the response"
        return response

    def call(self, typ, attributes=lambda tx: b""):
        """A request that gets itself a nonce if it needs one"""
        for _ in range(3):
            response = self.request(typ, attributes)
            if response.error not in (401, 438) or NONCE not in response.attributes:
                break
            self.nonce = response.attributes[NONCE]
            self.challenges.append(response.error)
        return response

    def allocate(self):
        m = self.call(ALLOCATE, lambda tx: attribute(TRANSPORT, b"\x11\0\0\0"))
        assert m.typ == SUCCESS | ALLOCATE, (m.typ, m.error)
        assert m.attributes[LIFETIME] == struct.pack("!I", 600)
        self.relay, self.mapped = m.address(XOR_RELAYED), m.address(XOR_MAPPED)
        return self.relay

    def refresh(self, lifetime):
        return self.call(REFRESH, lambda tx: attribute(LIFETIME, struct.pack("!I", lifetime)))

    def permit(self, peer):
        return self.call(PERMISSION, lambda tx: attribute(XOR_PEER, xor_address(peer, tx)))

    def bind(self, channel, peer):
        number = attribute(CHANNEL_NUMBER, struct.pack("!HH", channel, 0))
        return self.call(CHANNEL_BIND, lambda tx: number + attribute(XOR_PEER, xor_address(peer, tx)))


# ---- Peers


class Peer:
    def __init__(self, port=0):
        self.socket = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.socket.bind((PEER, port))
        self.socket.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
        # Send what we're told to, whatever the path MTU seems to be
        self.socket.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE)
        self.address = self.socket.getsockname()[:2]

    def send(self, data, to, segment=None):
        control = [(socket.IPPROTO_UDP, UDP_SEGMENT, struct.pack("H", segment))] if segment else []
        for _ in range(3):
            try:
                return self.socket.sendmsg([data], control, 0, to)
            except OSError:
                pass  # A pending ICMP error, which this cleared: `errors` has the details
        raise OSError("send keeps failing")

    def receive(self, timeout=1):
        """(data, address), or None"""
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            self.socket.settimeout(left)
            try:
                data, address = self.socket.recvfrom(65535)
                return data, address[:2]
            except TimeoutError:
                break
            except OSError:
                pass
        return None

    def errors(self):
        """The ICMPv6 errors we got, as (type, code, MTU, where our datagram was going)"""
        time.sleep(0.15)
        errors = []
        while True:
            try:
                _, control, _, to = self.socket.recvmsg(2000, 512, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT)
            except BlockingIOError:
                return errors
            for level, typ, value in control:
                if (level, typ) == (socket.IPPROTO_IPV6, IPV6_RECVERR):
                    _, origin, icmp, code, _, info = struct.unpack("=IBBBBI", value[:12])
                    if origin == SO_EE_ORIGIN_ICMP6:
                        errors.append((icmp, code, info, to[:2]))


# ---- The server


def interfaces():
    with open("/proc/net/dev") as f:
        lines = [line for line in f if "turn" in line]
    return {line.split(":")[0].strip(): line.split(":")[1].split() for line in lines}


def servers():
    """The pids of all running processes (not zombies)"""
    pids = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/stat") as f:
                name, rest = f.read().split(" (", 1)[1].rsplit(") ", 1)
        except FileNotFoundError:
            continue
        if name == "turnserver" and rest[0] != "Z":
            pids.append(int(pid))
    return pids


class Server:
    def __init__(self, jobs=1):
        self.jobs = jobs
        sh(f"ip link set lo up; ip -6 addr add {PEER}/128 dev lo nodad")
        sh("echo 1 >/proc/sys/net/ipv6/conf/all/forwarding")
        # Our own, where tlsd and the applications meet
        sh("mount -t tmpfs tmpfs /run; mkdir /run/switchboard")
        self.start()

    def start(self):
        jobs = self.jobs
        command = [sys.argv[1], "--jobs", str(jobs), "--prefix", "2001:db8:7:8::/64"]
        with open(sys.argv[2], "w") as log:
            env = {**os.environ, "RUST_LOG": "debug"}
            self.process = subprocess.Popen(command, stdout=log, stderr=log, env=env)
        deadline = time.monotonic() + 10
        while self.log().count("Relaying from") < jobs:
            assert time.monotonic() < deadline and self.process.poll() is None, self.log()
            time.sleep(0.05)
        time.sleep(0.2)  # It logs that just before it binds its sockets

    def log(self):
        with open(sys.argv[2]) as f:
            return f.read()

    def stop(self):
        ok("all processes are alive", len(servers()) == self.jobs)
        self.process.send_signal(signal.SIGTERM)
        self.process.wait()
        deadline = time.monotonic() + 5
        while servers() and time.monotonic() < deadline:
            time.sleep(0.05)
        ok("workers exit", not servers() and not interfaces())
        trouble = [line for line in self.log().splitlines() if any(w in line for w in ("WARN", "ERROR", "panicked"))]
        ok("nothing to warn about", not trouble, trouble[:5] or "")

    def finish(self):
        """Stop it, and exit with the result of the tests"""
        self.stop()
        sys.exit(failed)
