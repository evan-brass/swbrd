"""swbrd, with this script as dtlsd: associations over loopback, which it hands over. Needs the kernel's sctp module."""

import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time

import sctp
from sctp import AUDIO, BINARY, BINARY_EMPTY, DATA, IPPROTO_SCTP, TEXT
from turn import ok, sh
import turn

APP = "/run/switchboard/app-sctp"
FINGERPRINT = bytes(range(32))
PUBLIC, PORT = "2001:db8::9:1234:5678", 4660
sh("ip link set lo up; mount -t tmpfs tmpfs /run; mkdir /run/switchboard")


def log():
    with open(sys.argv[2]) as f:
        return f.read()


def wait_for(what, condition, timeout=5):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, f"timed out: {what}\n{log()}"
        time.sleep(0.02)


def start():
    before = log().count("Waiting for dtlsd")
    with open(sys.argv[2], "a") as f:
        command = [os.path.join(os.path.dirname(sys.argv[1]), "swbrd")]
        process = subprocess.Popen(command, stdout=f, stderr=f, env={**os.environ, "RUST_LOG": "debug"})
    wait_for("swbrd", lambda: log().count("Waiting for dtlsd") > before or process.poll() is not None)
    assert process.poll() is None, log()
    return process


swbrd = start()
listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, IPPROTO_SCTP)
listener.bind(("::1", 5000))
listener.listen()
app = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)


def handoff(fds, data=socket.inet_pton(socket.AF_INET6, PUBLIC) + struct.pack("!H", PORT) + FINGERPRINT + b"certificate"):
    app.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack(f"{len(fds)}i", *fds))], 0, APP)


def client(early=None, partial=False):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, IPPROTO_SCTP)
    s.settimeout(5)
    sctp.enable(s)
    s.connect(("::1", 5000))
    if early:
        sctp.send(s, early, BINARY)
    theirs, _ = listener.accept()
    with theirs:
        if partial:  # SCTP_PARTIAL_DELIVERY_POINT: hand over messages from this size before they're complete
            theirs.setsockopt(IPPROTO_SCTP, 19, 1000)
            theirs.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        handoff([theirs.fileno()])
    return s


def is_closed(s):
    try:
        while sctp.receive(s):
            pass
    except ConnectionResetError:
        pass
    except TimeoutError:
        return False
    return True


def quiet(s):
    s.settimeout(0.3)
    try:
        return False, sctp.receive(s)
    except TimeoutError:
        return True, ""
    finally:
        s.settimeout(5)


# ---- Echo

c = client(early=b"sent before the handoff")
ok("early message", (got := sctp.receive(c)) == (b"sent before the handoff", BINARY, 0), got)
wait_for("the client's log line", lambda: hashlib.sha256(b"certificate").hexdigest() in log())
ok("client is logged", f"[{PUBLIC}]:{PORT}" in log())
for name, data, ppid in [("small", b"x", BINARY), ("empty", b"\0", BINARY_EMPTY), ("largest", os.urandom(65536), BINARY)]:
    sctp.send(c, data, ppid)
    got = sctp.receive(c)
    ok(f"echo: {name}", got == (data, ppid, 0), got and (len(got[0]), got[1:]))
for i in range(500):
    sctp.send(c, struct.pack("!I", i), BINARY)
got = [sctp.receive(c)[0] for _ in range(500)]
ok("echo: many, in order", got == [struct.pack("!I", i) for i in range(500)])
sctp.send(c, b"another channel", BINARY, stream=3)
sctp.send(c, b"\x03" + bytes(11), 50, stream=5)  # DCEP
sctp.send(c, b"text", TEXT)
ok("only dc0's binary messages are echoed", *quiet(c))

# ---- Renegotiation


def negotiate(sdp, typ="offer"):
    sctp.send(c, json.dumps({"description": {"type": typ, "sdp": sdp}}).encode(), TEXT)


negotiate(sctp.offer(*DATA, *AUDIO, bundle=("dc", "audio")))
got, ppid, stream = sctp.receive(c)
description = json.loads(got)["description"]
lines = description["sdp"].split("\r\n")
ok("answer", (ppid, stream, description["type"]) == (TEXT, 0, "answer"))
ok("candidate", f"a=candidate:1 1 udp 2130706431 {PUBLIC} {PORT} typ host" in lines, lines)
ok("fingerprint", "a=fingerprint:sha-256 " + ":".join(f"{b:02X}" for b in FINGERPRINT) in lines, lines)
ok("sections", [l for l in lines if l[:2] == "m="] == [DATA[0], "m=audio 0 UDP/TLS/RTP/SAVPF 111"], lines)
negotiate(sctp.offer(*DATA))
ok("again", "answer" in (got := sctp.receive(c))[0].decode(), got)
for text in (b"", b"{", b"[]", b"null", b'"offer"', b"\xff", b'{"candidate":{"candidate":"candidate:1"}}', b'{"description":1}'):
    sctp.send(c, text or b"\0", TEXT if text else 56)
negotiate(sctp.offer(*DATA), "answer")
ok("nothing else is answered", *quiet(c))
ok("nor warned about", "WARN" not in log())
negotiate("nonsense")
negotiate(sctp.offer(*AUDIO, bundle=("audio",)))
ok("impossible offers aren't answered", *quiet(c))
ok("but warned about", log().count("can't answer") == 2)

# ---- Sizes and backpressure

d = client()
sctp.send(d, bytes(65536), BINARY)
ok("another client", len(sctp.receive(d)[0]) == 65536)
sctp.send(d, bytes(65537), BINARY)
ok("a message that is too large closes the association", is_closed(d))
ok("which is logged", "more than 65536 bytes" in log())

p = client(partial=True)
for size in (60000, 65536):
    data = os.urandom(size)
    sctp.send(p, data, BINARY)
    ok(f"echo: {size} bytes that arrive in parts", (got := sctp.receive(p)) and got[0] == data, got and len(got[0]))
sctp.send(p, bytes(65537), BINARY)
ok("too large in parts", is_closed(p))

slow = client()
slow.settimeout(1)
sent = 0
try:
    while sent < 2000:
        sctp.send(slow, struct.pack("!I", sent) * 4000, BINARY)
        sent += 1
except (TimeoutError, BlockingIOError):
    pass
with open(f"/proc/{swbrd.pid}/statm") as f:
    resident = int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
ok("a client that doesn't read has to stop", sent < 2000, f"{sent} messages of 16 kB")
ok("and costs little", resident < 32 << 20, f"{resident >> 20} MiB")
sctp.send(c, b"still there?", BINARY)
ok("the others don't notice", sctp.receive(c)[0] == b"still there?")
slow.settimeout(5)
got = [sctp.receive(slow)[0] for _ in range(sent)]
ok("it gets everything once it reads", got == [struct.pack("!I", i) * 4000 for i in range(sent)])

# ---- Handoffs that make no sense

r, w = os.pipe()
warnings = log().count("WARN")
handoff([r])  # Not a socket
handoff([])
handoff([r, w])
handoff([r], b"short")
wait_for("four warnings", lambda: log().count("WARN") == warnings + 4)
sctp.send(c, b"unharmed", BINARY)
ok("bad handoffs are dropped", sctp.receive(c)[0] == b"unharmed")

# ---- Closing and restarting

fds = lambda: len(os.listdir(f"/proc/{swbrd.pid}/fd"))
before = fds()
slow.close()
wait_for("closing", lambda: fds() == before - 1)
for _ in range(20):
    client().close()
wait_for("closing them all", lambda: fds() == before - 1)
ok("closed associations leave nothing", True)
swbrd.send_signal(signal.SIGTERM)
swbrd.wait()
ok("stopping closes them", is_closed(c))
swbrd = start()  # Over the path that is still there
c = client(b"back")
ok("restarts", sctp.receive(c)[0] == b"back")
ok("no panics", "panicked" not in log())
swbrd.terminate()
sys.exit(turn.failed)
