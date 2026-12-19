"""Path MTU discovery and dead clients, from real ICMP errors: the clients are behind a router and a 1400-byte link"""

import os
import subprocess
import time

from turn import *

MTU = 1400


def namespace():
    return subprocess.Popen(["unshare", "-n", "sleep", "60"])


# server 10.1.0.1 -- 10.1.0.2 router 10.2.0.2 -- 10.2.0.1 clients
router, clients = namespace(), namespace()
time.sleep(0.5)
in_router, in_clients = (f"nsenter -t {n.pid} -n sh -ec" for n in (router, clients))
sh(f"""
set -e
ip link add s0 type veth peer name r0 netns {router.pid}
ip addr add 10.1.0.1/24 dev s0; ip addr add fd01::1/64 dev s0 nodad; ip link set s0 up
{in_router} '
    ip link add r1 type veth peer name c0 netns {clients.pid}
    echo 1 >/proc/sys/net/ipv4/ip_forward; echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
    ip addr add 10.1.0.2/24 dev r0; ip addr add fd01::2/64 dev r0 nodad; ip link set r0 up
    ip addr add 10.2.0.2/24 dev r1; ip addr add fd02::2/64 dev r1 nodad; ip link set r1 mtu {MTU} up'
{in_clients} '
    ip addr add 10.2.0.1/24 dev c0; ip addr add fd02::1/64 dev c0 nodad; ip link set c0 mtu {MTU} up
    ip route add default via 10.2.0.2; ip -6 route add default via fd02::2'
ip route add 10.2.0.0/24 via 10.1.0.2; ip -6 route add fd02::/64 via fd01::2
""")
# IPv6 needs a moment to come up (duplicate address detection)
sh(f"{in_clients} 'for to in 10.1.0.1 fd01::1; do timeout 10 sh -c \"until ping -c1 -W1 $to; do sleep .1; done\"; done'")
server = Server()
peers = [Peer() for _ in range(3)]
# Sockets stay in the namespace they were made in: those from here on are the clients'
home = os.open("/proc/self/ns/net", os.O_RDONLY)
os.setns(os.open(f"/proc/{clients.pid}/ns/net", os.O_RDONLY), CLONE_NEWNET)

for peer, (name, ip, port, headers) in zip(
    peers,
    [("udp4", "10.1.0.1", 3478, 20 + 8), ("udp6", "fd01::1", 3478, 40 + 8), ("stateless", "10.1.0.1", 8743, 20 + 8)],
):
    stateless = name == "stateless"
    sh(f"nsenter -t {server.process.pid} -n sh -c 'ip route flush cache; ip -6 route flush cache'")  # Forget path MTUs
    c = Client(ip, port)
    c.allocate()
    framing = 48 if stateless else 4
    if not stateless:
        assert c.bind(0x4001, peer.address).error is None
    fits = (MTU - headers - framing) & ~3
    too_big = (2, 0, fits + 48, c.relay)
    big = b"B" * 1392

    peer.send(big, c.relay)
    errors = peer.errors()
    ok(f"{name} first big one", errors == ([too_big] if stateless else []), errors)
    small = [b"small%d" % i for i in range(3)]
    for data in small:
        peer.send(data, c.relay)
    received = [c.receive() for _ in small]
    ok(f"{name} loses nothing small after that", [m and m.data for m in received] == small)
    for _ in range(2):
        peer.send(big, c.relay)
    errors = peer.errors()
    ok(f"{name} more big ones", errors == [too_big] * 2, errors)
    peer.send(b"F" * fits, c.relay)
    m = c.receive()
    ok(f"{name} that size fits", m and m.data == b"F" * fits)
    datagrams = [bytes([i]) * 1000 for i in range(20)]
    peer.send(b"".join(datagrams), c.relay, segment=1000)
    ok(f"{name} segmented", [m and m.data for m in (c.receive() for _ in datagrams)] == datagrams)

    # The first datagram after the client is gone finds that out, but only :8743 gets to tell the peer about that one
    c.socket.close()
    results = []
    for _ in range(3):
        peer.send(b"anyone?", c.relay)
        results.append(peer.errors())
    refused = [(*PORT_UNREACHABLE, c.relay)]
    ok(f"{name} dead client", results == [refused if stateless else [], refused, refused], results)

ok("clients closed", server.log().count("Closing client") == 2)
os.setns(home, CLONE_NEWNET)
for n in (router, clients):
    n.kill()
server.finish()
