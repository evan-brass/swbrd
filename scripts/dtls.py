"""dtlsd, with DTLS clients (OpenSSL) whose SCTP is the kernel's. sk_lookup needs real root, not a user namespace, so this
runs in a network namespace made with sudo: see test.sh.

server: dtls0, s0 2001:db8:5::1 (and 2001:db8:7:8::1 for SCTP) -- MTU 1400 behind the first hop -- clients: 2001:db8:c::/64
"""

import ctypes
import fcntl
import hashlib
import hmac
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time
import zlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import SSL

from turn import BIND, COOKIE, INTEGRITY, SUCCESS, USERNAME, XOR_MAPPED, Message, attribute, message, ok, sh
import sctp
import turn

PREFIX = "2001:db8:7:8"
SCTP_ADDRESS = f"{PREFIX}::1"
APP = "/run/switchboard/app-sctp"
PASSWORD = b"the/ice/password/constant"
FINGERPRINT = 0x8028
IPPROTO_SCTP = 132
SCTP_STATUS = 14
SCTP_MAXSEG, SCTP_RECONFIG_SUPPORTED, SCTP_ENABLE_STREAM_RESET, SCTP_RESET_STREAMS = 13, 117, 118, 119
CLONE_NEWNET = 0x40000000
libc = ctypes.CDLL(None, use_errno=True)

MTU = 1400  # Of the clients' link


def namespace():
    return subprocess.Popen(["unshare", "-n", "sleep", "100"])


def tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x1001))
    return fd


def pton(ip):
    return socket.inet_pton(socket.AF_INET6, ip)


def wait_for(what, condition, timeout=5):
    deadline = time.monotonic() + timeout
    while not (value := condition()):
        assert time.monotonic() < deadline, f"timed out: {what}"
        time.sleep(0.02)
    return value


class Dtlsd:
    def __init__(self):
        self.path = sys.argv[2]
        self.start()

    def start(self):
        with open(self.path, "a") as log:
            env = {**os.environ, "RUST_LOG": "debug", "RUST_BACKTRACE": "1"}
            # As in switchboard-dtlsd.service: only these capabilities
            caps = "+net_admin,+bpf,+net_raw"
            command = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs"]
            command += [f"--inh-caps={caps}", f"--ambient-caps={caps}", f"--bounding-set=-all,{caps}"]
            command += [os.path.abspath(os.path.join(os.path.dirname(sys.argv[1]), "dtlsd")), "--prefix", f"{PREFIX}::/64"]
            before = self.log().count("Serving")
            self.process = subprocess.Popen(command, stdout=log, stderr=log, env=env)
        wait_for("dtlsd", lambda: self.log().count("Serving") > before or self.process.poll() is not None)
        assert self.process.poll() is None, self.log()
        pid = self.process.pid
        self.mirror = f"{PREFIX}:{pid >> 16:x}:{pid & 0xFFFF:x}"

    def log(self):
        with open(self.path) as f:
            return f.read()

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        self.process.wait()


def address(net, x):
    return socket.inet_ntop(socket.AF_INET6, pton(f"{net}::")[:12] + struct.pack("!I", x))


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([])
    now = datetime.now(timezone.utc)
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
    builder = builder.serial_number(1).not_valid_before(now - timedelta(1)).not_valid_after(now + timedelta(30))
    return builder.sign(key, hashes.SHA256()), key


count = 0


class Browser:
    """DTLS over UDP, and an SCTP stack in a network namespace of its own"""

    def __init__(self, x, port, net="fd01:0:0:0:0:0"):
        global count
        count += 1
        self.x, self.port, self.net = x, port, net.removesuffix("::")
        self.udp = self.open()
        self.certificate, key = certificate()
        context = SSL.Context(SSL.DTLS_METHOD)
        context.use_certificate(self.certificate)
        context.use_privatekey(key)
        context.set_verify(SSL.VERIFY_NONE)
        self.dtls = SSL.Connection(context, None)
        self.dtls.set_connect_state()
        self.dtls.set_ciphertext_mtu(1200)
        self.tun = None
        self.largest = 0
        self.ignore = False

    def open(self):
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.setblocking(False)
        return s

    def to(self):
        return address(self.net, self.x), self.port

    def send_records(self):
        while True:
            try:
                data = self.dtls.bio_read(65536)
            except SSL.WantReadError:
                return
            # A BIO is a stream: find the records' ends again
            while data:
                end = 13 + struct.unpack("!H", data[11:13])[0]
                self.udp.sendto(data[:end], self.to())
                data = data[end:]

    def handshake(self, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.dtls.do_handshake()
                self.send_records()
                return True
            except SSL.WantReadError:
                pass
            self.send_records()
            if select.select([self.udp], [], [], 0.3)[0]:
                data, source = self.udp.recvfrom(65536)
                assert source[:2] == self.to(), source
                self.dtls.bio_write(data)
            else:
                self.dtls.DTLSv1_handle_timeout()
        return False

    def associate(self, port=5000):
        """Connect SCTP through the DTLS connection. Its addresses are its own: dtlsd replaces them."""
        assert libc.unshare(CLONE_NEWNET) == 0
        try:
            self.tun = tun("c0")
            sh("ip link set c0 up mtu 9000; ip -6 addr add fd99::2/64 dev c0 nodad")
            self.sctp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, IPPROTO_SCTP)
            self.sctp.setsockopt(IPPROTO_SCTP, SCTP_RECONFIG_SUPPORTED, struct.pack("iI", 0, 1))
            self.sctp.setsockopt(IPPROTO_SCTP, SCTP_ENABLE_STREAM_RESET, struct.pack("iI", 0, 7))
            self.sctp.setblocking(False)
            self.sctp.bind(("fd99::2", 5000))
            try:
                self.sctp.connect(("fd99::1", port))
            except BlockingIOError:
                pass
        finally:
            enter_clients()

    def pump(self, seconds=0.3, until=lambda: False):
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0 and not until():
            for fd in select.select([self.udp, self.tun], [], [], min(left, 0.02))[0]:
                if fd is self.udp:
                    data, source = self.udp.recvfrom(65536)
                    self.source = source[:2]
                    self.largest = max(self.largest, len(data))
                    if self.ignore:
                        continue
                    self.dtls.bio_write(data)
                    try:
                        body = self.dtls.recv(65536)
                    except SSL.WantReadError:
                        continue
                    header = struct.pack("!IHBB", 6 << 28, len(body), IPPROTO_SCTP, 64)
                    os.write(self.tun, header + pton("fd99::1") + pton("fd99::2") + body)
                else:
                    packet = os.read(self.tun, 65536)
                    if packet[6] == IPPROTO_SCTP:
                        self.dtls.send(packet[40:])
                        self.send_records()


def receive(s):
    data = b""
    while True:
        try:
            got = s.recv(65536)
        except BlockingIOError:
            return data
        if not got:
            return data
        data += got


def binding(ip, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.settimeout(1)
    request = message(BIND, attribute(USERNAME, b"dissolve:abcd"))
    s.sendto(request, (ip, port))
    raw, source = s.recvfrom(2000)
    m = Message(raw)
    crc = struct.pack("!I", zlib.crc32(raw[:-8]) ^ 0x5354554E)
    signed = raw[:2] + struct.pack("!H", len(raw) - 28) + raw[4:-32]
    integrity = hmac.new(PASSWORD, signed, hashlib.sha1).digest()
    mapped = m.address(XOR_MAPPED)
    return (
        source[:2] == (ip, port)
        and m.typ == BIND | SUCCESS
        and m.tx == request[8:20]
        and m.attributes[FINGERPRINT] == crc
        and m.attributes[INTEGRITY] == integrity
        and mapped[1] == s.getsockname()[1]
    )


# ---- The network

sh("mount --make-rprivate /; mount -t tmpfs tmpfs /run; mkdir /run/switchboard")
router, clients = namespace(), namespace()
time.sleep(0.3)
in_router, in_clients = (f"nsenter -t {n.pid} -n sh -ec" for n in (router, clients))
sh(f"""
set -e
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
ip link set lo up
ip link add s0 type veth peer name r0 netns {router.pid}
ip addr add 2001:db8:5::1/64 dev s0 nodad; ip addr add {SCTP_ADDRESS}/128 dev s0 nodad; ip link set s0 up
{in_router} '
    ip link add r1 type veth peer name c0 netns {clients.pid}
    echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
    ip addr add 2001:db8:5::2/64 dev r0 nodad; ip link set r0 up
    ip addr add 2001:db8:c::2/64 dev r1 nodad; ip link set r1 mtu {MTU} up
    ip route add fd01::/96 via 2001:db8:5::1; ip route add {PREFIX}::/64 via 2001:db8:5::1'
{in_clients} '
    ip link set lo up
    ip addr add 2001:db8:c::1/64 dev c0 nodad; ip link set c0 mtu {MTU} up; ip route add default via 2001:db8:c::2'
ip route add 2001:db8:c::/64 via 2001:db8:5::2
{in_clients} 'timeout 10 sh -c "until ping -c1 -W1 2001:db8:5::1; do sleep .1; done"'
""")

server = Dtlsd()
app = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
app.bind(APP)
os.chmod(APP, 0o666)
app.settimeout(3)
home = os.open("/proc/self/ns/net", os.O_RDONLY)
clients_ns = os.open(f"/proc/{clients.pid}/ns/net", os.O_RDONLY)


def enter_clients():
    os.setns(clients_ns, CLONE_NEWNET)


def handed_off():
    data, control, _, _ = app.recvmsg(65536, 1000)
    ((_, _, fd),) = control
    s = socket.socket(fileno=struct.unpack("i", fd)[0])
    return s, socket.inet_ntop(socket.AF_INET6, data[:16]), struct.unpack("!H", data[16:18])[0], data[18:50], data[50:]


def accepted(browser):
    browser.pump(3, lambda: select.select([app], [], [], 0)[0])
    return handed_off()


enter_clients()

# ---- ICE and DTLS

for name, net in {"deter": "fd01:0:0:0:0:0", "mirror": server.mirror}.items():
    answers = [binding(address(net, x), port) for x, port in [(1, 1), (0x12345678, 10000), (0xFFFFFFFF, 65535)]]
    ok(f"{name} answers ICE", all(answers), answers)

DER = serialization.Encoding.DER
b = Browser(0x12345678, 23456)
ok("handshake", b.handshake())
expected = b.dtls.get_peer_certificate().to_cryptography()
ok("even ports are January's", expected.not_valid_before_utc.month == 1, expected.not_valid_before_utc)
ok("ICE during a connection", binding(*b.to()))
taken = Browser(b.x, 23458)
ok("another port can't take the address", not taken.handshake(0.7))

# Through TURN, with the packaged rules
os.setns(home, CLONE_NEWNET)
nft = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "packaging/switchboard/etc/nftables.d")
for _ in range(2):
    sh(f"for f in {nft}/*.nft; do /usr/sbin/nft -f $f; done")
with open(sys.argv[2] + ".turn", "w") as log:
    env = {**os.environ, "RUST_LOG": "info"}
    turnd = subprocess.Popen([sys.argv[1], "--prefix", f"{PREFIX}::/64"], stdout=log, stderr=log, env=env)
wait_for("turnd", lambda: "Relaying from" in open(sys.argv[2] + ".turn").read())
time.sleep(0.2)
enter_clients()
c = turn.Client("2001:db8:5::1")
relay = c.allocate()
for name, net in {"deter": "fd01:0:0:0:0:0", "mirror": server.mirror}.items():
    peer = (address(net, 0x77), 34567)
    c.send(turn.indication(peer, message(BIND)))
    m = c.receive()
    inner = m and Message(m.data)
    ok(f"ICE through TURN to {name}", m and m.peer == peer and inner.address(XOR_MAPPED) == relay)
c.send(turn.indication((SCTP_ADDRESS, 3478), message(BIND)))
ok("no TURN through TURN", (m := c.receive(0.5)) is None, m and m.typ)
c.send(turn.indication((SCTP_ADDRESS, 3479), message(BIND)))
ok("other ports are unaffected", (m := c.receive()) and turn.ICMP in m.attributes, m and m.attributes)

# ---- Handoff

b.associate()
s, ip, port, fingerprint, der = accepted(b)
mirror = address(server.mirror, b.x)
ok("public address", (ip, port) == (mirror, b.port), (ip, port))
ok("our fingerprint", fingerprint == expected.fingerprint(hashes.SHA256()))
ok("certificate", der == b.certificate.public_bytes(DER))
ok("the association's peer", s.getpeername()[:2] == (mirror, 5000), s.getpeername())
ok("non-blocking", not os.get_blocking(s.fileno()))
flags = [struct.unpack("iI", s.getsockopt(IPPROTO_SCTP, o, 8))[1] for o in (SCTP_ENABLE_STREAM_RESET,)]
ok("stream resets are enabled", flags == [7], flags)
try:
    s.setsockopt(IPPROTO_SCTP, SCTP_RESET_STREAMS, struct.pack("iHHH", 0, 2, 1, 1))  # Outgoing, one: number 1
    ok("stream resets were negotiated", True)
except OSError as e:
    ok("stream resets were negotiated", False, e)

b.pump()
s.send(b"to the browser")
b.sctp.send(b"to the server")
b.pump()
ok("data to the browser", (got := receive(b.sctp)) == b"to the browser", got)
ok("data to the server", (got := receive(s)) == b"to the server", got)

# ---- Path MTU: with SCTP_MAXSEG, nothing is too large. Without, SCTP hears about it.

s.setsockopt(IPPROTO_SCTP, SCTP_MAXSEG, struct.pack("iI", 0, 1100))
s.send(b"m" * 20000)
b.pump(1)
ok("large message with SCTP_MAXSEG", len(got := receive(b.sctp)) == 20000, len(got))
ok("no fragmentation", b.largest <= MTU - 48, b.largest)

# ---- Moving

b.udp = b.open()  # Another port, as after an ICE restart
b.net = server.mirror
b.sctp.send(b"moved")
b.pump()
s.send(b"found you")
b.pump()
ok("which is logged", " moved: now " in server.log())
ok("follows the client", (got := receive(b.sctp)) == b"found you", got)
ok("answers from the address it's sent to", b.source == b.to(), b.source)
ok("the association survives", (got := receive(s)) == b"moved", got)

stranger = b.open()
stranger.sendto(b"\x17\xfe\xfd" + bytes(50), b.to())
stranger.sendto(message(BIND), b.to())
s.send(b"still you")
b.pump()
ok("doesn't follow a stranger", (got := receive(b.sctp)) == b"still you", got)

# ---- A connection without SCTP_MAXSEG

u = Browser(0x9999, 40001)
ok("handshake on an odd port", u.handshake())
ok("odd ports are July's", u.dtls.get_peer_certificate().to_cryptography().not_valid_before_utc.month == 7)
u.associate()
us, *_ = accepted(u)
u.pump()
us.send(b"x" * 1380)  # One chunk that fits the TUN, but not the path
u.pump(8, lambda: "Packet too big for" in server.log())  # The first one is lost, and resent after RTO.Initial, 3 s
log = server.log()
ok("too big is noticed", "Packet too big for" in log)
fits = [int(line.split(": ")[-1].split()[0]) for line in log.splitlines() if "Packet too big for" in line]
ok("the MTU accounts for our headers", all(MTU - 48 - 37 + 40 <= f <= MTU - 40 for f in fits), fits)
time.sleep(0.1)
# struct sctp_status ends with the path MTU
mtu = struct.unpack("I", us.getsockopt(IPPROTO_SCTP, SCTP_STATUS, 176)[172:])[0]
ok("the association isn't bound to the TUN", us.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16) == b"")
ok("the kernel's SCTP knows", mtu in range(fits[0] - 3, fits[0] + 1), mtu)

# ---- Strangers

raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, IPPROTO_SCTP)
raw.settimeout(1)
try:
    raw.connect((SCTP_ADDRESS, 5000))
    refused = False
except OSError as e:
    refused = str(e)
ok("SCTP without DTLS is refused", refused, refused)
raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, IPPROTO_SCTP)
b.largest = 0
raw.sendto(struct.pack("!HHII", 5000, 5000, 1, 0) + b"\x01\0\0\x14" + bytes(16), (mirror, 0))
b.pump(0.3)
ok("SCTP to the public address isn't passed on", b.largest == 0, b.largest)
app.settimeout(0.1)
try:
    ok("nothing else was handed off", not app.recvmsg(65536, 1000))
except TimeoutError:
    ok("nothing else was handed off", True)
app.settimeout(3)

# ---- Closing

b.dtls.shutdown()
b.send_records()
time.sleep(0.2)
try:
    s.recv(100)
    reset = False
except ConnectionResetError:
    reset = True
ok("closing DTLS ends the association", reset)
again = Browser(b.x, 23456)
ok("the address is free again", again.handshake())
again.associate()
s2, *_, der = accepted(again)
ok("and has the new certificate", der == again.certificate.public_bytes(DER) != b.certificate.public_bytes(DER))

# ---- Restarting, while an application still has a socket

os.setns(home, CLONE_NEWNET)
turnd.terminate()
server.stop()
ok("nothing is left", "dtls0" not in open("/proc/net/dev").read())
sh("ip -6 rule del pref 100 ipproto udp")  # As systemd-networkd does
server.start()
rules = sh("ip -6 rule")
ok("rules", rules.count("lookup 5000") == 2, rules.splitlines())
sh("ip -6 rule del pref 100 ipproto udp")
wait_for("the rule", lambda: "ipproto udp" in sh("ip -6 rule"), 12)
enter_clients()
c = Browser(b.x, 23456)
ok("handshake after a restart", c.handshake())
c.associate()
ok("handoff after a restart", accepted(c)[-1] == c.certificate.public_bytes(DER))

# ---- The real application: renegotiating to the public address

app.close()
with open(sys.argv[2] + ".swbrd", "w") as log:
    command = [os.path.join(os.path.dirname(sys.argv[1]), "swbrd")]
    swbrd = subprocess.Popen(command, stdout=log, stderr=log, env={**os.environ, "RUST_LOG": "info"})
wait_for("swbrd", lambda: "Waiting for dtlsd" in open(sys.argv[2] + ".swbrd").read())
os.chmod(APP, 0o666)
d = Browser(0xABCDEF, 40003)
ok("handshake for swbrd", d.handshake())
d.associate()
sctp.enable(d.sctp)
readable = lambda: select.select([d.sctp], [], [], 0)[0]
d.pump(3, lambda: select.select([], [d.sctp], [], 0)[1])  # Connected
sctp.send(d.sctp, json.dumps({"description": {"type": "offer", "sdp": sctp.offer(*sctp.DATA)}}).encode(), sctp.TEXT)
d.pump(3, readable)
sdp = json.loads(sctp.receive(d.sctp)[0])["description"]["sdp"].split("\r\n")
candidate = next(line for line in sdp if line.startswith("a=candidate:")).split()
ok("candidate", (candidate[4], int(candidate[5])) == (address(server.mirror, d.x), d.port), candidate)
used = "SHA256:" + ":".join(f"{b:02X}" for b in d.dtls.get_peer_certificate().to_cryptography().fingerprint(hashes.SHA256()))
ok("fingerprint", "a=fingerprint:" + used.replace("SHA256:", "sha-256 ") in sdp, sdp)
d.udp, d.net = d.open(), server.mirror
ok("ICE at the candidate", binding(*d.to()))
for size in (5, 50000):
    data = os.urandom(size)
    sctp.send(d.sctp, data, sctp.BINARY)
    d.pump(3, readable)
    ok(f"echo of {size} bytes at the candidate", sctp.receive(d.sctp)[0] == data and d.source == d.to(), d.source)
ok("no fragmentation by swbrd", d.largest <= 1280 - 48, d.largest)

os.setns(home, CLONE_NEWNET)
swbrd.terminate()
server.stop()
trouble = [line for line in server.log().splitlines() if any(w in line for w in ("WARN", "ERROR", "panicked"))]
ok("nothing to warn about", not trouble, trouble[:5] or "")
for n in (router, clients):
    n.kill()
sys.exit(turn.failed)
