#!/usr/bin/env python3
"""Set every stored value in a time window to NaN, in every RRA and every DS.

    blank-rrd.py RRD START END      (times as unix seconds, e.g. $(date -d '2026-12-05 19:40' +%s))

Any consolidated row whose interval overlaps [START, END] is blanked, so the coarse 5m/1h
rows that averaged the spike in go too. The RRD is rewritten in place; a copy is kept at RRD.bak.
"""
import math
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


def main(rrd, start, end):
    start, end = int(start), int(end)
    root = ET.fromstring(subprocess.run(["rrdtool", "dump", rrd],
                                        check=True, capture_output=True).stdout)
    step = int(root.findtext("step"))
    lastupdate = int(root.findtext("lastupdate"))

    blanked = 0
    for rra in root.findall("rra"):
        span = step * int(rra.findtext("pdp_per_row"))
        rows = rra.find("database").findall("row")
        last = lastupdate - lastupdate % span  # end time of the newest row
        for i, row in enumerate(rows):  # dump lists rows oldest -> newest
            t = last - (len(rows) - 1 - i) * span  # row covers (t - span, t]
            if t > start and t - span < end:
                for v in row.findall("v"):
                    v.text = "NaN"
                blanked += 1
        # The spike may also be sitting in the not-yet-written row being accumulated.
        if last + span > start and last < end:
            for ds in rra.find("cdp_prep").findall("ds"):
                for tag in ("primary_value", "secondary_value", "value"):
                    el = ds.find(tag)
                    if el is not None:
                        el.text = "NaN"

    shutil.copy2(rrd, rrd + ".bak")
    with tempfile.NamedTemporaryFile("wb", suffix=".xml", delete=False) as f:
        f.write(ET.tostring(root))
    try:
        subprocess.run(["rrdtool", "restore", "-f", f.name, rrd], check=True)
    finally:
        os.unlink(f.name)
    print(f"blanked {blanked} rows; original kept at {rrd}.bak")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
