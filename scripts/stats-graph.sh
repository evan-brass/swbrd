#!/bin/sh
# Draws /var/turn_stats.rrd (written by scripts/statistics.js) as stacked per-protocol traffic:
# traffic out to peers above the centerline, traffic in from peers below it.
#
#   stats-graph.sh <out.png|out.svg> [start, default -1d] [rrd, default /var/turn_stats.rrd]
#
# Out is the rx_* counters and in is tx_*: the names are from the `turnserver` TUN device's
# point of view, which is the reverse of the relay's (see statistics.js).
set -eu

out=$1
start=${2:--1d}
rrd=${3:-/var/turn_stats.rrd}

case $out in
*.svg) format=SVG ;;
*) format=PNG ;;
esac

# One hue per protocol, the same above and below the line: position carries direction.
STUN='#2a78d6'
DTLS='#eb6834'
SRTP='#1baf7a'
UNKNOWN='#898781'

set --
for proto in stun dtls srtp unknown; do
	set -- "$@" \
		"DEF:out_$proto=$rrd:rx_${proto}_bytes:AVERAGE" \
		"DEF:in_$proto=$rrd:tx_${proto}_bytes:AVERAGE" \
		"CDEF:o_$proto=out_$proto,8,*" \
		"CDEF:i_$proto=in_$proto,-8,*"
done

exec rrdtool graph "$out" \
	--imgformat "$format" \
	--start "$start" --end now \
	--width 800 --height 300 \
	--title 'TURN relay traffic by protocol' \
	--vertical-label 'bits/s   (↑ out · ↓ in)' \
	--base 1000 \
	--border 0 --disable-rrdtool-tag \
	--font DEFAULT:9: \
	--color BACK#fcfcfb --color CANVAS#fcfcfb --color FRAME#fcfcfb \
	--color GRID#e1e0d960 --color MGRID#c3c2b780 \
	--color FONT#52514e --color AXIS#c3c2b7 --color ARROW#c3c2b7 \
	"$@" \
	"AREA:o_stun$STUN:STUN" \
	"AREA:o_dtls$DTLS:DTLS:STACK" \
	"AREA:o_srtp$SRTP:SRTP/SRTCP:STACK" \
	"AREA:o_unknown$UNKNOWN:Other UDP:STACK" \
	"AREA:i_stun$STUN" \
	"AREA:i_dtls$DTLS::STACK" \
	"AREA:i_srtp$SRTP::STACK" \
	"AREA:i_unknown$UNKNOWN::STACK" \
	'HRULE:0#52514e'
