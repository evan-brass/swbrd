"""Waits for a tick (2 minutes): clients are probed, and those that are gone are closed"""

import os
import time

from turn import *

server = Server(jobs=2)
started = time.monotonic()
peer = Peer()
live, dead = Client("::1"), [Client("127.0.0.1") for _ in range(24)]
for c in (live, *dead):
    c.allocate()


def open_fds():
    return sum(len(os.listdir(f"/proc/{pid}/fd")) for pid in servers())


before = open_fds()
for c in dead:
    c.socket.close()
m = live.receive(125 - (time.monotonic() - started))
ok("probed", m and m.typ == BIND_INDICATION, f"after {time.monotonic() - started:.0f} s")
time.sleep(3)  # The other worker's tick, and the errors that come back
ok("probed once", live.receive(0.1) is None)
ok("dead clients are closed", before - open_fds() == len(dead), (before, open_fds()))
live.send(indication(peer.address, b"still"))
ok("live client is kept", peer.receive() == (b"still", live.relay))

server.finish()
