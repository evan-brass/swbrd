#!/usr/bin/env python3
"""Read the inet turn_stats nft counters into the RRD, then redraw the graphs.

Run every minute from cron as root (nft needs it), e.g. /etc/cron.d/turn-stats:
    * * * * * root /opt/turn-stats.py

Fresh RRD (DS names are <proto>_<bytes|packets>; order doesn't matter, updates use --template):
    rrdtool create /var/turn_stats.rrd --step 1m \\
        $(for p in stun wireguard zrtp dtls dtls13 quic rtp rtcp unknown; do
            for f in bytes packets; do echo DS:${p}_$f:COUNTER:10m:0:U; done; done) \\
        RRA:AVERAGE:0.5:1m:2d RRA:AVERAGE:0.5:5m:7d RRA:AVERAGE:0.5:1h:2M
"""
import json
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
# Bytes/s is the shaded area (left axis), packets/s the line (right axis).
PROTO_GRAPHS = [
    ("2day.svg", "-2d"),
]

# rrdtool can't autoscale a second axis, so packets/s is drawn multiplied by a typical packet
# size for the protocol; the line then sits near the top of the area. Tune if it's off-scale.
PKT_SIZE = {
    "stun": 100, "wireguard": 200, "zrtp": 200, "dtls": 1200, "dtls13": 1200,
    "quic": 1200, "rtp": 1000, "rtcp": 100, "unknown": 500,
}


def run(*args):
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"{args[0]} {args[1]} failed ({e.returncode}): {e.stderr.strip()}") from None


def collect():
    data = json.loads(run("nft", "-j", "list", "counters", "table", "inet", "turn_stats"))
    counters = {o["counter"]["name"]: o["counter"] for o in data["nftables"] if "counter" in o}
    names, values = [], []
    for proto, _, _ in PROTOS:
        c = counters.get("proto_" + proto)
        for field in ("bytes", "packets"):
            names.append(f"{proto}_{field}")
            values.append(str(c[field]) if c else "U")
    run("rrdtool", "update", RRD, "--template", ":".join(names), "N:" + ":".join(values))


def render(filename, start, *args):
    out = os.path.join(IMG_DIR, filename)
    tmp = out + ".tmp"
    run("rrdtool", "graph", tmp,
        "--imgformat", "SVG" if filename.endswith(".svg") else "PNG",
        "--start", start, "--end", "now",
        "--width", str(WIDTH), "--height", str(HEIGHT), "--zoom", str(ZOOM),
        "--lower-limit", "0",
        *args)
    os.replace(tmp, out)  # never serve a half-written image


def graph(filename, start, field):
    args = [f"DEF:v_{p}={RRD}:{p}_{field}:AVERAGE" for p, _, _ in PROTOS]
    args += [f"AREA:v_{p}{colour}:{label}" + (":STACK" if i else "")
             for i, (p, label, colour) in enumerate(PROTOS)]
    render(filename, start, "--vertical-label", f"{field}/s", *args)


def proto_graph(proto, label, colour, suffix, start):
    scale = PKT_SIZE[proto]
    render(f"{proto}-{suffix}", start,
           "--title", label,
           "--vertical-label", "bytes/s",
           "--right-axis", f"{1 / scale}:0", "--right-axis-label", "packets/s",
           f"DEF:b={RRD}:{proto}_bytes:AVERAGE",
           f"DEF:p={RRD}:{proto}_packets:AVERAGE",
           f"CDEF:ps=p,{scale},*",
           f"AREA:b{colour}:bytes/s",
           f"LINE1:ps#000:packets/s (right axis)")


def main():
    ok = True
    steps = [(collect, ())] + [(graph, g) for g in GRAPHS]
    steps += [(proto_graph, (*p, *g)) for p in PROTOS for g in PROTO_GRAPHS]
    for step, args in steps:
        try:
            step(*args)
        except Exception as e:
            print(f"turn-stats: {e}", file=sys.stderr)
            ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
