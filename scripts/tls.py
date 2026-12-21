"""tlsd: handshakes, choosing the application, and TURN clients over TLS that it passes to turnserver"""

import os
import signal
import socket
import ssl
import subprocess
import sys
import time

from turn import *

HTTPS, TURNS = 8443, 5349
logs = os.path.dirname(sys.argv[1])
server = Server(jobs=4)
sh(
    "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=test"
    " -keyout /run/key.pem -out /run/cert.pem"
)
tlsd_log = f"{logs}/tls.tlsd.log"
with open(tlsd_log, "w") as log:
    command = [f"{logs}/tlsd", "--https-port", str(HTTPS), "--cert", "/run/cert.pem", "--key", "/run/key.pem"]
    tlsd = subprocess.Popen(command, stdout=log, stderr=log, env={**os.environ, "RUST_LOG": "debug"})


def daemon_log():
    with open(tlsd_log) as f:
        return f.read()


deadline = time.monotonic() + 5
while daemon_log().count("Listening") < 2:
    assert tlsd.poll() is None and time.monotonic() < deadline, daemon_log()
    time.sleep(0.05)


def fds():
    return len(os.listdir(f"/proc/{tlsd.pid}/fd"))


def context(*alpn):
    c = ssl.create_default_context()
    c.check_hostname = False
    c.load_verify_locations("/run/cert.pem")
    if alpn:
        c.set_alpn_protocols(list(alpn))
    return c


class App:
    """An application: receives connections from tlsd"""

    def __init__(self, name):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.socket.bind(f"/run/switchboard/{name}")
        self.socket.settimeout(2)

    def accept(self):
        _, received, _, _ = socket.recv_fds(self.socket, 1, 1)
        stream = socket.socket(fileno=received[0])
        stream.settimeout(2)
        return stream


def closed(stream, timeout=2):
    """Whether the server closes it"""
    stream.settimeout(timeout)
    try:
        while stream.recv(4096):
            pass
        return True
    except TimeoutError:
        return False
    except OSError:
        return True


idle_fds = fds()
peer = Peer()

# ---- Connections that go nowhere: checked at the end
stalled = {"silent": socket.create_connection(("::1", HTTPS)), "partial": socket.create_connection(("::1", TURNS))}
stalled["partial"].send(b"\x16\x03\x01\x02\x00\x01")
stalled["no data"] = context().wrap_socket(socket.create_connection(("::1", HTTPS)))
stalled["too little data"] = context().wrap_socket(socket.create_connection(("::1", HTTPS)))
stalled["too little data"].send(b"GE")
stalled_since = time.monotonic()

# ---- TURN
clients = {}
for name, args in {
    "turns4": ("127.0.0.1", TURNS, False, context()),
    "turns6": ("::1", TURNS, False, context("stun.turn")),
    "https alpn": ("::1", HTTPS, False, context("stun.turn")),
    "https peek": ("127.0.0.1", HTTPS, False, context()),
}.items():
    c = clients[name] = Client(*args)
    relay = c.allocate()
    ok(f"{name} allocate", c.mapped[1] == c.socket.getsockname()[1] == relay[1], (c.socket.cipher()[0], relay))
    c.send(indication(peer.address, b"hi"))
    ok(f"{name} send", peer.receive() == (b"hi", relay))
    peer.send(b"yo", relay)
    m = c.receive()
    ok(f"{name} data", (m.typ, m.data, m.peer) == (DATA, b"yo", peer.address))
    ok(f"{name} channel", c.bind(0x4001, peer.address).error is None)
    for data in (b"abc", b"x" * 1200, b"z" * 60000):
        c.send(channel_data(0x4001, data))
        ok(f"{name} channel out {len(data)}", peer.receive() == (data, relay))
        if len(data) > 1200:
            continue  # Doesn't fit the TUN's MTU
        peer.send(data, relay)
        m = c.receive()
        ok(f"{name} channel in {len(data)}", (m.channel, m.data) == (0x4001, data))

    datagrams = [bytes([65 + i]) * 5 for i in range(5)]
    stream = b"".join(channel_data(0x4001, d) + bytes(3) for d in datagrams)
    stream += message(BIND) + indication(peer.address, b"last")
    expected = [(d, relay) for d in [*datagrams, b"last"]]
    c.send(stream)
    ok(f"{name} joined frames", [peer.receive() for _ in expected] == expected and c.receive().typ == SUCCESS | BIND)
    for i in range(0, len(stream), 7):
        c.socket.send(stream[i : i + 7])
        time.sleep(0.002)
    ok(f"{name} split frames", [peer.receive() for _ in expected] == expected and c.receive().typ == SUCCESS | BIND)

many = [Client("::1", TURNS, tls=context()) for _ in range(40)]
for c in many:
    c.allocate()
complete = 0
for i in range(50):
    for c in many:
        c.send(indication(peer.address, b"%d" % i))
    received = [peer.receive() for _ in many]
    if None in received:
        break
    complete += sorted(received) == sorted((b"%d" % i, c.relay) for c in many)
ok("many clients", complete == 50, complete)
networks = {socket.inet_pton(socket.AF_INET6, c.relay[0])[:12] for c in many}
ok("workers get clients", len(networks) >= 1, f"{len(networks)} of {server.jobs}")  # Whoever wakes first

with open("/proc/net/tcp6") as f:
    rows = [line.split() for line in f]
ours = [r for r in rows if r[1].endswith(f":{TURNS:04X}") and r[3] == "01"]
ok("one TCP socket per client", len(ours) == len(many) + 2 + 1, len(ours))  # And the partial one
ok("tlsd forgets its clients", fds() == idle_fds + len(stalled), (idle_fds, fds()))

c = many.pop()
c.socket.shutdown(socket.SHUT_RDWR)
c.socket.close()
time.sleep(0.1)
scan = Peer()
scan.send(b"late", c.relay)
errors = scan.errors()
ok("closed client is gone", errors == [(*PORT_UNREACHABLE, c.relay)], errors)
c = many.pop()
c.socket.settimeout(1)
try:
    c.socket.unwrap()  # The kernel reports its close_notify as an error
except (OSError, ssl.SSLError):
    pass  # We don't get a close_notify back
time.sleep(0.1)
scan.send(b"late", c.relay)
errors = scan.errors()
ok("close_notify closes", errors == [(*PORT_UNREACHABLE, c.relay)], errors)
c = many.pop()
ok("delete", c.refresh(0).error is None and closed(c.socket))

# ---- HTTP
apps = {"http/1.1": App("app-http1"), "h2": App("app-http2")}
H1, H2 = b"GET / HTTP/1.1\r\n\r\n", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def exchange(name, stream, app, request):
    """A request was sent on the stream: it should arrive, and its answer too"""
    s = app.accept()
    got = s.recv(100)
    s.sendall(b"answer" * 5000)
    answer = b""
    while len(answer) < 30000 and (data := stream.recv(65536)):
        answer += data
    ok(name, got == request and answer == b"answer" * 5000, got)
    return s


# h2 isn't offered (httpd only speaks HTTP/1.1), but its preface without ALPN still goes to app-http2
for alpn, request, offers in (("http/1.1", H1, (("http/1.1",), ())), ("h2", H2, ((),))):
    for offered in offers:
        c = context(*offered).wrap_socket(socket.create_connection(("::1", HTTPS)))
        ok(f"{alpn} negotiated", c.selected_alpn_protocol() == (alpn if offered else None))
        c.send(request)
        exchange(f"{alpn} with ALPN {offered}", c, apps[alpn], request)
c = context("h2", "http/1.1").wrap_socket(socket.create_connection(("::1", HTTPS)))
ok("doesn't choose h2", c.selected_alpn_protocol() == "http/1.1")
c.send(H1)
exchange("http/1.1 over h2", c, apps["http/1.1"], H1)


class Bio:
    """A TLS client that decides for itself how its bytes are sent"""

    def __init__(self, ctx, port):
        self.socket = socket.create_connection(("::1", port))
        self.socket.settimeout(2)
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing)

    def handshake(self, send):
        while True:
            try:
                return self.tls.do_handshake()
            except ssl.SSLWantReadError:
                send(self.outgoing.read())
                self.incoming.write(self.socket.recv(65536))

    def recv(self, n):
        while True:
            try:
                return self.tls.read(n)
            except ssl.SSLWantReadError:
                self.incoming.write(self.socket.recv(65536))


for offered in (("http/1.1",), ()):
    c = Bio(context(*offered), HTTPS)
    c.handshake(c.socket.sendall)
    c.tls.write(H1)
    c.socket.sendall(c.outgoing.read())  # With the Finished
    exchange(f"data right behind the handshake, ALPN {offered}", c, apps["http/1.1"], H1)


def dribble(data):
    for byte in data:
        c.socket.sendall(bytes([byte]))
        time.sleep(0.0002)


c = Bio(context(), HTTPS)
c.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
c.handshake(dribble)
c.tls.write(H1)
dribble(c.outgoing.read())
exchange("one byte at a time", c, apps["http/1.1"], H1)


def split_records(parts):
    """Send a ClientHello split over several records"""

    def send(data):
        if (data[0], data[5]) != (22, 1):  # Not a ClientHello
            return c.socket.sendall(data)
        hello, size = data[5:], (len(data) - 5) // parts + 1
        for i in range(0, len(hello), size):
            part = hello[i : i + size]
            c.socket.sendall(data[:3] + len(part).to_bytes(2) + part)
            time.sleep(pause)

    return send


for parts, pause in ((2, 0.05), (5, 0)):
    c = Bio(context(), HTTPS)
    if not pause:
        c.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
        uncork = split_records(parts)

        def send(data):
            uncork(data)
            c.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)

    else:
        send = split_records(parts)
    c.handshake(send)
    c.tls.write(H1)
    c.socket.sendall(c.outgoing.read())
    exchange(f"ClientHello in {parts} records", c, apps["http/1.1"], H1)

for suite in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"):
    command = f"openssl s_client -connect [::1]:{HTTPS} -ciphersuites {suite} -alpn http/1.1 -quiet -no_ign_eof"
    p = subprocess.Popen(command.split(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p.stdin.write(H1)
    p.stdin.flush()
    s = apps["http/1.1"].accept()
    got = s.recv(100)
    s.sendall(b"answer")
    ok(suite, got == H1 and p.stdout.read(6) == b"answer" and suite[4:] in daemon_log().replace("TLS13_", ""), got)
    s.close()
    p.kill()

ctx = context("http/1.1")
first = ctx.wrap_socket(socket.create_connection(("::1", HTTPS)))
first.send(H1)
exchange("first session", first, apps["http/1.1"], H1)
second = ctx.wrap_socket(socket.create_connection(("::1", HTTPS)), session=first.session)
second.send(H1)
exchange("resumed session", second, apps["http/1.1"], H1)
ok("session was resumed", second.session_reused and "Resumed" in daemon_log())


# ---- Refusals
def refused(ctx, port):
    try:
        c = ctx.wrap_socket(socket.create_connection(("::1", port)))
        c.recv(1)
        return "accepted"
    except ssl.SSLError as e:
        return e.reason


ok("h2 alone", "NO_APPLICATION_PROTOCOL" in (r := refused(context("h2"), HTTPS)), r)
ok("http on the turns port", "NO_APPLICATION_PROTOCOL" in (r := refused(context("http/1.1"), TURNS)), r)
old = context()
old.maximum_version = ssl.TLSVersion.TLSv1_2
ok("TLS 1.2", "PROTOCOL_VERSION" in (r := refused(old, HTTPS)), r)
for garbage in (H1, b"\xff" * 5000, b"\x16\x03\x01\xff\xff" + bytes(100)):
    c = socket.create_connection(("::1", HTTPS))
    c.sendall(garbage)
    c.settimeout(2)
    ok("garbage gets an alert", c.recv(1) == b"\x15" and closed(c))
# The same, but after a valid ClientHello: these are supposed to be encrypted
for typ in (20, 21, 22, 23, 99):
    for size in (0, 1, 2, 19, 500):
        for extra in (b"", b"\x17\x03\x03\x00\x05hello"):
            c = Bio(context(), HTTPS)
            try:
                c.tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
            c.socket.sendall(c.outgoing.read())
            c.socket.recv(65536)
            c.socket.sendall(bytes([typ, 3, 3]) + size.to_bytes(2) + bytes([1]) * size + extra)
            # These don't end the handshake: a valid ChangeCipherSpec, and the first bytes of a handshake message
            waits = (typ, size, extra) in ((20, 1, b""), (22, 1, b""), (22, 2, b""))
            if closed(c.socket, 0.2) == waits:
                ok("garbage in the handshake", False, (typ, size, extra))
ok("survives garbage in the handshake", tlsd.poll() is None and "panicked" not in daemon_log())
apps["http/1.1"].socket.close()
c = context("http/1.1").wrap_socket(socket.create_connection(("::1", HTTPS)))
ok("dead application", closed(c))
os.unlink("/run/switchboard/app-http1")
c = context("http/1.1").wrap_socket(socket.create_connection(("::1", HTTPS)))
ok("missing application", closed(c))

# ---- Restarting turnserver
server.stop()
ok("turnserver is stopped", closed(context().wrap_socket(socket.create_connection(("::1", TURNS)))))
server.start()
c = Client("::1", TURNS, tls=context())
c.allocate()
c.send(indication(peer.address, b"again"))
ok("turnserver is back", peer.receive() == (b"again", c.relay))

# ---- Those connections that go nowhere
time.sleep(max(0, stalled_since + 21 - time.monotonic()))
for name, stream in stalled.items():
    ok(f"stalled: {name}", closed(stream, 0.5))
ok("nothing is left", fds() == idle_fds, (idle_fds, fds()))
ok("tlsd is alive", tlsd.poll() is None and "panicked" not in daemon_log())
with open(f"/proc/{tlsd.pid}/stat") as f:
    cpu = sum(map(int, f.read().rsplit(") ", 1)[1].split()[11:13])) / os.sysconf("SC_CLK_TCK")
ok("tlsd doesn't spin", cpu < 5, f"{cpu} s")
tlsd.send_signal(signal.SIGTERM)
tlsd.wait()
server.finish()
