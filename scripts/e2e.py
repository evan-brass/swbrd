"""Everything that works on loopback, with 4 worker processes"""

import os
import signal
import socket
import struct
import time

from turn import *

server = Server(jobs=4)
peer = Peer()
ok("interfaces", sorted(interfaces()) == [f"turn{i}" for i in range(4)], sorted(interfaces()))

# ---- Each kind of client
clients = {}
for name, args in {
    "udp4": ("127.0.0.1",),
    "udp6": ("::1",),
    "tcp4": ("127.0.0.1", 3478, True),
    "tcp6": ("::1", 3478, True),
    "stateless": ("127.0.0.1", 8743),
}.items():
    c = clients[name] = Client(*args)
    stateless = name == "stateless"
    relay = c.allocate()
    me = c.socket.getsockname()[:2]
    ok(f"{name} allocate", c.mapped[1] == me[1] == relay[1], (relay, c.mapped, c.challenges))
    host = int.from_bytes(socket.inet_pton(socket.AF_INET6, relay[0])[12:])
    ok(f"{name} address range", host >> 24 == (127 if stateless else 0), hex(host))

    c.send(indication(peer.address, b"hi"))
    ok(f"{name} send", peer.receive() == (b"hi", relay))
    peer.send(b"yo", relay)
    m = c.receive()
    ok(f"{name} data", (m.typ, m.data, m.peer) == (DATA, b"yo", peer.address))

    m = c.bind(0x4001, peer.address)
    if stateless:
        ok(f"{name} channel refused", m.error == 438 and NONCE not in m.attributes)
    else:
        ok(f"{name} channel", m.typ == SUCCESS | CHANNEL_BIND, m.error)
        for data in (b"abc", b"abcd", b"x" * 1200):
            c.send(channel_data(0x4001, data))
            ok(f"{name} channel out", peer.receive() == (data, relay))
            peer.send(data, relay)
            m = c.receive()
            ok(f"{name} channel in", (m.channel, m.data) == (0x4001, data))
        other = (PEER, 9)
        ok(f"{name} rebind", c.bind(0x4001, peer.address).error is None)
        ok(f"{name} channel taken", c.bind(0x4001, other).error == 400)
        ok(f"{name} peer taken", c.bind(0x4002, peer.address).error == 400)
        refused = [c.bind(number, other) for number in (0x4100, 0x4FFF, 0x5000)]
        ok(f"{name} unsupported channels", all(m.error == 438 and NONCE not in m.attributes for m in refused))
        more = [c.bind(0x4001 + i, (PEER, i)) for i in range(1, 5)]
        ok(f"{name} channel cap", [m.error for m in more] == [None] * 3 + [438] and NONCE not in more[3].attributes)
        ok(f"{name} rebind at the cap", c.bind(0x4001, peer.address).error is None)
        ok(f"{name} allocate again", c.relay == c.allocate())

    closed = Peer()
    closed.socket.close()
    c.send(indication(closed.address, b"anyone?"))
    m = c.receive()
    ok(f"{name} icmp", m.peer == closed.address and m.attributes[ICMP][2:4] == bytes(PORT_UNREACHABLE[:2]))
    ok(f"{name} permission", c.permit(peer.address).error is None)
    ok(f"{name} refresh", c.refresh(300).attributes[LIFETIME] == struct.pack("!I", 600))

# ---- Across workers
a, b = clients["udp4"], clients["tcp6"]
a.send(indication(b.relay, b"across"))
m = b.receive()
ok("client to client", (m.data, m.peer) == (b"across", a.relay))
many = [Client("127.0.0.1") for _ in range(24)]
networks = {socket.inet_pton(socket.AF_INET6, c.allocate()[0])[:12] for c in many}
ok("workers share the load", len(networks) > 1, len(networks))
for c in many:
    c.send(indication(peer.address, b"q"))
ok("many relays", sorted(peer.receive()[1] for _ in many) == sorted(c.relay for c in many))

# ---- Without an allocation, and nonces
c = Client("127.0.0.1")
ok("refresh without allocation", c.call(REFRESH).error == 437)
c.send(indication(peer.address, b"no"))
ok("send without allocation", peer.receive(0.3) is None)
m = Client("127.0.0.1").request(ALLOCATE, nonce=c.nonce)
ok("another client's nonce", m.error == 438 and m.attributes[REALM] == b"none" and NONCE in m.attributes)


# ---- Segmentation offload
def tun_packets(column):
    return sum(int(fields[column]) for fields in interfaces().values())


datagrams = [bytes([i]) * 1000 for i in range(40)]
for name in ("udp4", "udp6"):
    c = clients[name]
    before = tun_packets(1)
    frames = b"".join(channel_data(0x4001, d) for d in datagrams)
    c.socket.sendmsg([frames], [(socket.IPPROTO_UDP, UDP_SEGMENT, struct.pack("H", 1004))])
    ok(f"{name} segmented out", [peer.receive() for _ in datagrams] == [(d, c.relay) for d in datagrams])
    ok(f"{name} coalesced out", tun_packets(1) - before < 10, f"{tun_packets(1) - before} packets")
    before = tun_packets(9)
    peer.send(b"".join(datagrams) + b"tail", c.relay, segment=1000)
    received = [c.receive() for _ in range(41)]
    ok(f"{name} segmented in", [(m.channel, m.data) for m in received] == [(0x4001, d) for d in [*datagrams, b"tail"]])
    ok(f"{name} coalesced in", tun_packets(9) - before < 10, f"{tun_packets(9) - before} packets")
c = clients["udp4"]
Peer().send(bytes(5000), c.relay, segment=1000)
received = [c.receive() for _ in range(5)]
ok("segmented data indications", [(m.typ, len(m.data)) for m in received] == [(DATA, 1000)] * 5)

# ---- Framing
# A STUN message at an odd offset of a batch
frame = channel_data(0x4001, b"o" * 97)
request = message(BIND)
c.socket.sendmsg([frame * 3 + request], [(socket.IPPROTO_UDP, UDP_SEGMENT, struct.pack("H", len(frame)))])
ok("odd length channel data", [peer.receive() for _ in range(3)] == [(b"o" * 97, c.relay)] * 3)
m = c.receive()
ok("misaligned request", m.typ == SUCCESS | BIND and m.address(XOR_MAPPED) == c.socket.getsockname())

c = clients["tcp4"]
datagrams = [bytes([65 + i]) * 5 for i in range(5)]
stream = b"".join(channel_data(0x4001, d) + bytes(3) for d in datagrams)
stream += message(BIND) + indication(peer.address, b"last")
expected = [(d, c.relay) for d in [*datagrams, b"last"]]
c.send(stream)
ok("tcp joined frames", [peer.receive() for _ in expected] == expected and c.receive().typ == SUCCESS | BIND)
for i in range(0, len(stream), 7):
    c.socket.send(stream[i : i + 7])
    time.sleep(0.002)
ok("tcp split frames", [peer.receive() for _ in expected] == expected and c.receive().typ == SUCCESS | BIND)
c.send(channel_data(0x4001, b"z" * 60000))
ok("tcp big frame", peer.receive() == (b"z" * 60000, c.relay))

c = clients["udp4"]
for garbage in (b"\xff" * 50, b"\x40", b"x", struct.pack("!HH", 0x4001, 99) + b"short", channel_data(0x4101, b"page")):
    c.send(garbage)
c.send(indication(peer.address, b"alive"))
ok("survives garbage", peer.receive() == (b"alive", c.relay))

# ---- Datagrams that don't fit the interface
sh("ip link set lo mtu 1500")
small = Peer()
small.send(b"B" * 1440 * 2 + b"small", c.relay, segment=1440)
ok("only the big ones are lost", c.receive().data == b"small")
errors = small.errors()
ok("packet too big", errors == [(2, 0, 1472, c.relay)] * 2, errors)
sh("ip link set lo mtu 65536")

# ---- Addresses that aren't allocated all look the same
ip, port = c.relay
wrong_port = (ip, port ^ 1)
unused = (ip[: ip.rindex(":")] + ":3fff", port)
scan = Peer()
for to in (wrong_port, unused):
    scan.send(b"stale", to)
    errors = scan.errors()
    ok("unallocated is refused", errors == [(*PORT_UNREACHABLE, to)], errors)
    scan.send(bytes(5000), to, segment=1000)
    errors = scan.errors()
    ok("once per segmented packet", errors == [(*PORT_UNREACHABLE, to)], errors)
ok("the client doesn't notice", c.receive(0.2) is None)
for _ in range(300):
    scan.send(b"flood", unused)
ok("refusals are limited", 0 < len(scan.errors()) <= 200)  # At most two windows of 100
time.sleep(1)

# ---- Closing
for name in ("udp4", "tcp4"):
    c = clients[name]
    old = c.relay
    m = c.refresh(0)
    ok(f"{name} delete", m.typ == SUCCESS | REFRESH and m.attributes[LIFETIME] == bytes(4))
    time.sleep(0.1)
    scan.send(b"late", old)
    errors = scan.errors()
    ok(f"{name} is gone", c.receive(0.2) in (None, CLOSED) and errors == [(*PORT_UNREACHABLE, old)], errors)
    if name == "udp4":
        ok("no allocation", c.call(REFRESH).error == 437)
        ok("allocates again", c.allocate())

# A stream that breaks just before we deliver to it: hold the server so that it sees our data first
for lost in (b"indication", b"channel"):
    c = Client("127.0.0.1", tcp=True)
    c.allocate()
    if lost == b"channel":
        c.bind(0x4001, scan.address)
    pids = servers()
    for pid in pids:
        os.kill(pid, signal.SIGSTOP)
    scan.send(lost, c.relay)
    time.sleep(0.05)
    c.socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # Reset it
    c.socket.close()
    time.sleep(0.05)
    for pid in pids:
        os.kill(pid, signal.SIGCONT)
    errors = scan.errors()
    ok(f"broken stream: {lost.decode()}", errors == [(*PORT_UNREACHABLE, c.relay)], errors)
ok("found while sending", server.log().count("Failed to deliver to stream") == 2)

server.finish()
