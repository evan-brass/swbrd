#!/usr/bin/env python3
"""Read the inet turn_stats nft counters into the RRD, then redraw the graphs.

Run every minute from cron as root (nft needs it), e.g. /etc/cron.d/turn-stats:
    * * * * * root /opt/turn-stats.py

Fresh RRD (DS names are <key>_<bytes|packets>; order doesn't matter, updates use --template).
The ICMP keys only get _packets: their bytes are mostly the quoted packet, which tells us nothing.
DERIVE with a minimum of 0 rather than COUNTER, so the reset when the nft table is reloaded drops
one sample instead of reading as a 2^64 wrap:
    rrdtool create /var/turn_stats.rrd --step 1m \\
        $(for p in stun wireguard zrtp dtls dtls13 quic rtp rtcp unknown; do
            echo DS:${p}_bytes:DERIVE:600:0:1250000000 DS:${p}_packets:DERIVE:600:0:10000000; done) \\
        $(for p in unreach ptb echo other; do echo DS:${p}_packets:DERIVE:600:0:10000000; done) \\
        RRA:AVERAGE:0.5:1m:2d RRA:AVERAGE:0.5:5m:7d RRA:AVERAGE:0.5:1h:2M
Adding a DS to an existing one: rrdtool tune /var/turn_stats.rrd DS:... (same syntax as above).
DS names are limited to 19 characters, which is why the ICMP keys drop their icmp_ prefix.
"""

import json
import math
import os
import subprocess
import sys

RRD = "/var/turn_stats.rrd"
IMG_DIR = "/var/www/img"

# (proto, legend, colour) -- nft counter is proto_<proto>; stacked in this order.
PROTOS = [
    ("stun", "STUN", "#6fa3ff"),
    ("wireguard", "WireGuard", "#ed33ce"),
    ("zrtp", "ZRTP", "#e0b050"),
    ("dtls", "DTLS", "#6df3cd"),
    ("dtls13", "DTLS 1.3", "#4cc6d9"),
    ("quic", "QUIC", "#ff7a55"),
    ("rtp", "RTP", "#a88bff"),
    ("rtcp", "RTCP", "#6269c1"),
    ("unknown", "Other UDP", "#ff0000"),
]

# ICMP crossing the turnserver interface, either direction, counted once: (key, legend, colour).
# The nft counter is icmp_<key>, the RRD DS <key>_packets (no bytes: an ICMP error's size is just
# the quoted packet, capped).  Why there is no in/out split: etc/nftables.d/40-turn-stats.md.
ICMP_TYPES = [
    ("unreach", "Dest Unreachable", "#ff4040"),
    ("ptb", "Packet Too Big", "#e0b050"),
    ("echo", "Echo", "#a88bff"),
    ("other", "Other ICMP (incl. Time Exceeded)", "#888888"),
]

# (file in IMG_DIR, start) -- packets/s, stacked.
ICMP_GRAPHS = [
    ("icmp-2day.svg", "-2d"),
]

# Plot area in pixels (legend/axes are added around it); ZOOM scales the whole image for HiDPI.
WIDTH, HEIGHT, ZOOM = 1000, 475, 1

# (file in IMG_DIR, start, "bytes" | "packets")
GRAPHS = [
    ("2day.svg", "-2d", "bytes"),
    ("2day-packets.svg", "-2d", "packets"),
    ("week.svg", "-8d", "bytes"),
    ("2month.svg", "-2M", "bytes"),
]

# Per-protocol graphs, one file per protocol per entry: <proto>-<suffix>
# Mirrored around zero: bytes/s above (solid, left axis), packets/s below (pale with an outline,
# right axis), so neither series can draw over the other's spikes.
PROTO_GRAPHS = [
    ("2day.svg", "-2d"),
]


def run(*args):
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError as e:
        raise RuntimeError(
            f"{args[0]} {args[1]} failed ({e.returncode}): {e.stderr.strip()}"
        ) from None


def collect():
    data = json.loads(
        run("nft", "-j", "list", "counters", "table", "inet", "turn_stats")
    )
    counters = {
        o["counter"]["name"]: o["counter"] for o in data["nftables"] if "counter" in o
    }
    sources = [(p, "proto_" + p, ("bytes", "packets")) for p, _, _ in PROTOS]
    sources += [(t, "icmp_" + t, ("packets",)) for t, _, _ in ICMP_TYPES]
    names, values = [], []
    for key, counter, fields in sources:
        c = counters.get(counter)
        for field in fields:
            names.append(f"{key}_{field}")
            values.append(str(c[field]) if c else "U")
    run(
        "rrdtool", "update", RRD, "--template", ":".join(names), "N:" + ":".join(values)
    )


def render(filename, start, *args):
    out = os.path.join(IMG_DIR, filename)
    tmp = out + ".tmp"
    run(
        "rrdtool",
        "graph",
        tmp,
        "--imgformat",
        "SVG" if filename.endswith(".svg") else "PNG",
        "--start",
        start,
        "--end",
        "now",
        "--width",
        str(WIDTH),
        "--height",
        str(HEIGHT),
        "--zoom",
        str(ZOOM),
        *args,
    )
    os.replace(tmp, out)  # never serve a half-written image


def graph(filename, start, field):
    args = [f"DEF:v_{p}={RRD}:{p}_{field}:AVERAGE" for p, _, _ in PROTOS]
    args += [
        f"AREA:v_{p}{colour}:{label}" + (":STACK" if i else "")
        for i, (p, label, colour) in enumerate(PROTOS)
    ]
    render(
        filename, start, "--lower-limit", "0", "--vertical-label", f"{field}/s", *args
    )


def icmp_graph(filename, start):
    args = [f"DEF:v_{t}={RRD}:{t}_packets:AVERAGE" for t, _, _ in ICMP_TYPES]
    args += [
        f"AREA:v_{t}{colour}:{label}" + (":STACK" if i else "")
        for i, (t, label, colour) in enumerate(ICMP_TYPES)
    ]
    # Outline the total so one-minute spikes stay visible at this scale.
    # total = ",".join(f"v_{t}" for t, _, _ in ICMP_TYPES) + ",ADDNAN" * (len(ICMP_TYPES) - 1)
    # args += [f"CDEF:total={total}", "LINE1:total#444"]
    render(
        filename,
        start,
        "--title",
        "ICMP through the relay",
        "--lower-limit",
        "0",
        "--vertical-label",
        "packets/s",
        *args,
    )


def nice(x):
    """Round x to the nearest 1, 2 or 5 x 10^n (on a log scale), so axis ticks come out round."""
    exp = math.floor(math.log10(x))
    return min(
        (m * 10.0**e for e in (exp, exp + 1) for m in (1, 2, 5)),
        key=lambda c: abs(math.log(c / x)),
    )


def peak_bytes_per_packet(proto, start):
    """Peak bytes/s over peak packets/s across the window, as drawn (same width, so the same
    consolidation). rrdtool can't autoscale a second axis, so packets/s is plotted multiplied by
    this; it makes the bottom half about as tall as the top half."""
    out = run(
        "rrdtool",
        "graph",
        "/dev/null",
        "--start",
        start,
        "--end",
        "now",
        "--width",
        str(WIDTH),
        f"DEF:b={RRD}:{proto}_bytes:AVERAGE",
        f"DEF:p={RRD}:{proto}_packets:AVERAGE",
        "VDEF:bmax=b,MAXIMUM",
        "VDEF:pmax=p,MAXIMUM",
        "PRINT:bmax:%le",
        "PRINT:pmax:%le",
    )
    try:
        bmax, pmax = (float(v) for v in out.splitlines()[1:3])
    except ValueError:
        return 100
    if not (bmax > 0 and pmax > 0):  # no traffic (or all NaN) in the window
        return 100
    return nice(bmax / pmax)


def proto_graph(proto, label, colour, suffix, start):
    scale = peak_bytes_per_packet(proto, start)
    render(
        f"{proto}-{suffix}",
        start,
        "--title",
        label,
        "--vertical-label",
        "bytes/s",
        # Negative scale so the right axis reads positive below the line; the half of each
        # axis on the other side of zero is meaningless.
        "--right-axis",
        f"{-1 / scale:g}:0",
        "--right-axis-label",
        "packets/s",
        f"DEF:b={RRD}:{proto}_bytes:AVERAGE",
        f"DEF:p={RRD}:{proto}_packets:AVERAGE",
        f"CDEF:ps=p,{-scale},*",
        # Outlines keep one-pixel spikes visible; packets stay paler than bytes.
        f"AREA:b{colour}:bytes/s (above)",
        # f"LINE1:b{colour}",
        f"AREA:ps{colour}55:packets/s (below)",
        # f"LINE1:ps{colour}99",
        "HRULE:0#888",
    )


def main():
    ok = True
    steps = [(collect, ())] + [(graph, g) for g in GRAPHS]
    steps += [(proto_graph, (*p, *g)) for p in PROTOS for g in PROTO_GRAPHS]
    steps += [(icmp_graph, g) for g in ICMP_GRAPHS]
    for step, args in steps:
        try:
            step(*args)
        except Exception as e:
            print(f"turn-stats: {e}", file=sys.stderr)
            ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
