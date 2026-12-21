"""httpd: plain HTTP redirected to HTTPS, and static files over the connections that tlsd hands it"""

import os
import signal
import socket
import ssl
import subprocess
import sys
import time

from turn import ok, sh

HTTP, HTTPS = 80, 443
logs = os.path.dirname(sys.argv[1])
# Our own /run, where tlsd and httpd meet, and the files
sh("ip link set lo up; mount -t tmpfs tmpfs /run; mkdir -p /run/switchboard /run/www/sub /run/www/.well-known/acme-challenge")
sh(
    "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=test"
    " -keyout /run/key.pem -out /run/cert.pem"
)
BIG = os.urandom(8 << 20)
FILES = {
    "index.html": b"<p>home",
    "robots.txt": b"User-agent: *\nAllow: /\n",
    "sub/index.html": b"<p>sub",
    "big.bin": BIG,
    ".well-known/acme-challenge/token": b"acme",
}
for path, content in FILES.items():
    with open(f"/run/www/{path}", "wb") as f:
        f.write(content)
with open("/run/secret", "w") as f:
    f.write("secret")
os.symlink("robots.txt", "/run/www/inside")
os.symlink("/run/secret", "/run/www/absolute")
os.symlink("../secret", "/run/www/relative")


def start(name, command, log, ready):
    with open(log, "w") as f:
        process = subprocess.Popen(command, stdout=f, stderr=f, env={**os.environ, "RUST_LOG": "debug"})
    deadline = time.monotonic() + 5
    while ready not in read(log):
        assert process.poll() is None and time.monotonic() < deadline, f"{name}: {read(log)}"
        time.sleep(0.05)
    return process


def read(path):
    with open(path) as f:
        return f.read()


tlsd_log, httpd_log = f"{logs}/http.tlsd.log", sys.argv[2]
tlsd = start(
    "tlsd",
    [f"{logs}/tlsd", "--https-port", str(HTTPS), "--cert", "/run/cert.pem", "--key", "/run/key.pem"],
    tlsd_log,
    "Listening on port 5349",
)
httpd = start("httpd", [f"{logs}/httpd", "--root", "/run/www"], httpd_log, "Listening")


def fds():
    return len(os.listdir(f"/proc/{httpd.pid}/fd"))


idle_fds = fds()


def context(*alpn):
    c = ssl.create_default_context()
    c.check_hostname = False
    c.load_verify_locations("/run/cert.pem")
    if alpn:
        c.set_alpn_protocols(list(alpn))
    return c


class Conn:
    """A client that reads responses one at a time"""

    def __init__(self, secure=True, alpn=("http/1.1",), ip="::1"):
        stream = socket.create_connection((ip, HTTPS if secure else HTTP))
        self.stream = context(*alpn).wrap_socket(stream) if secure else stream
        self.stream.settimeout(3)
        self.buf = b""

    def fill(self):
        data = self.stream.recv(1 << 20)
        if not data:
            raise EOFError
        self.buf += data

    def send(self, target, method="GET", headers=""):
        self.stream.sendall(f"{method} {target} HTTP/1.1\r\nHost: test.example\r\n{headers}\r\n".encode())

    def response(self, head=False):
        """The status, the headers and the body"""
        while b"\r\n\r\n" not in self.buf:
            self.fill()
        top, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = top.decode().split("\r\n")
        headers = {name.lower(): value for name, value in (line.split(": ", 1) for line in lines[1:])}
        status = int(lines[0].split()[1])
        length = 0 if head or status == 304 else int(headers.get("content-length", 0))
        while len(self.buf) < length:
            self.fill()
        body, self.buf = self.buf[:length], self.buf[length:]
        return status, headers, body

    def get(self, target, method="GET", headers=""):
        self.send(target, method, headers)
        return self.response(method == "HEAD")

    def closed(self):
        """Whether the server closed it, after what we've read"""
        if self.buf:
            return False
        try:
            return self.stream.recv(1) == b""
        except TimeoutError:
            return False
        except OSError:  # Such as an SSLEOFError
            return True


# ---- Plain HTTP
for ip in ("127.0.0.1", "::1"):
    c = Conn(secure=False, ip=ip)
    status, headers, _ = c.get("/x/y?z")
    ok(f"redirect over {ip}", (status, headers.get("location")) == (301, "https://test.example/x/y?z"), status)
    status, _, body = c.get("/.well-known/acme-challenge/token")
    ok("ACME over plain HTTP", (status, body) == (200, b"acme"), status)
    status, headers, _ = c.get("/.well-known/acme-challenge/token", "POST")
    ok("posting is redirected", status == 301)
c.stream.sendall(b"GET / HTTP/1.1\r\n\r\n")
status, _, _ = c.response()
ok("no host", status == 400, status)

# ---- HTTPS: with ALPN, without (as Google's robots.txt fetch), and over IPv4
for name, args in {"ALPN": {}, "no ALPN": {"alpn": ()}, "IPv4": {"ip": "127.0.0.1"}}.items():
    c = Conn(**args)
    status, headers, body = c.get("/robots.txt")
    ok(f"robots.txt, {name}", (status, body) == (200, FILES["robots.txt"]), status)
    ok(f"content type, {name}", headers.get("content-type", "").startswith("text/plain"), headers)
    status, _, body = c.get("/")
    ok(f"index, {name}", (status, body) == (200, FILES["index.html"]), status)

status, headers, body = c.get("/", "HEAD")
ok("HEAD", status == 200 and headers["content-length"] == str(len(FILES["index.html"])), headers)
status, _, body = c.get("/inside")
ok("a symlink inside the root", (status, body) == (200, FILES["robots.txt"]), status)
for target in ("/missing", "/../secret", "/%2e%2e/secret", "/absolute", "/relative", "/sub/missing/"):
    ok(f"not found: {target}", c.get(target)[0] == 404)
status, headers, _ = c.get("/sub?q")
ok("directory", (status, headers.get("location")) == (301, "/sub/?q"), status)
status, _, body = c.get("/sub/")
ok("its index", (status, body) == (200, FILES["sub/index.html"]), status)
status, headers, _ = c.get("/")
status, _, body = c.get("/", headers=f"If-Modified-Since: {headers['last-modified']}\r\n")
ok("not modified", (status, body) == (304, b""), status)
ok("cached", headers.get("cache-control") == "public, max-age=259200", headers)

c.send("/robots.txt")
c.send("/big.bin")
c.send("/", "HEAD")
c.send("/sub/")
responses = [c.response(), c.response(), c.response(True), c.response()]
expected = [(200, FILES["robots.txt"]), (200, BIG), (200, b""), (200, FILES["sub/index.html"])]
ok("pipelined", [(s, b) for s, _, b in responses] == expected, [s for s, _, _ in responses])

# Doesn't read until the server has filled every buffer on the way
c.send("/big.bin")
time.sleep(0.5)
status, _, body = c.response()
ok("slow reader", (status, body) == (200, BIG), status)

status, _, _ = c.get("/robots.txt", headers="Connection: close\r\n")
ok("Connection: close", status == 200 and c.closed(), status)
c = Conn()
status, headers, _ = c.get("/", "POST", "Content-Length: 5\r\n")
ok("POST", status == 405 and headers.get("allow") == "GET, HEAD" and c.closed(), status)
for name, headers in (("many headers", b"X: y\r\n" * 100), ("a long header", b"X: " + b"y" * 10000 + b"\r\n")):
    c = Conn()
    c.stream.sendall(b"GET / HTTP/1.1\r\n" + headers + b"\r\n")
    ok(name, c.response()[0] == 431 and c.closed())
c = Conn(alpn=())
c.stream.sendall(b"GET /\x01 HTTP/1.1\r\n\r\n")
ok("garbage", c.response()[0] == 400 and c.closed())

# ---- Clients that leave
c = Conn()
c.send("/big.bin")
c.stream.recv(1000)
c.stream.close()
c = Conn()
c.stream.sendall(b"GET / HTTP/1.1\r\nHo")
c.stream.close()
c = None
time.sleep(0.5)
ok("nothing is left", fds() == idle_fds, (idle_fds, fds()))

for name, process, log in (("tlsd", tlsd, tlsd_log), ("httpd", httpd, httpd_log)):
    trouble = [line for line in read(log).splitlines() if any(w in line for w in ("WARN", "ERROR", "panicked"))]
    ok(f"{name} is fine", process.poll() is None and not trouble, trouble[:5])
    process.send_signal(signal.SIGTERM)
    process.wait()
from turn import failed  # noqa: E402

sys.exit(failed)
