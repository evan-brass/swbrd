# turn-stats: ICMP counting and why it has no direction split

Notes for the traffic statistics in the switchboard package: the counters
`switchboard/etc/nftables.d/40-turn-stats.nft` (a conffile at `/etc/nftables.d/40-turn-stats.nft`),
the collector `switchboard/usr/libexec/switchboard/turn-stats` (run every minute by
`switchboard-turn-stats.timer`), and the RRD it creates, `/var/lib/switchboard/turn_stats.rrd`. The
postinst loads the counters, and `/etc/nftables.conf` (the admin's: it belongs to the nftables
package) loads them at boot by including `/etc/nftables.d/*.nft`.

## What is counted

Every ICMP/ICMPv6 packet that crosses one of turnserver's TUN interfaces (in either direction) is
counted **once**, in the `forward` hook, by type. Each worker process (`--jobs N`) has its own TUN,
`turn0`, `turn1`, ..., so the rules match `"turn*"`.

| nft counter    | RRD DS            | ICMPv6 type                                   |
|----------------|-------------------|-----------------------------------------------|
| `icmp_unreach` | `unreach_packets` | 1, Destination Unreachable (all codes)        |
| `icmp_ptb`     | `ptb_packets`     | 2, Packet Too Big                             |
| `icmp_echo`    | `echo_packets`    | 128/129, Echo Request/Reply                   |
| `icmp_other`   | `other_packets`   | everything else, incl. 3 Time Exceeded, ICMPv4 |

Only packets go into the RRD. The bytes in an ICMP error are mostly the quoted packet (capped at
the 1280 minimum MTU), so they say little. Protocol counters keep both bytes and packets. RRD DS
names are capped at 19 characters, which is why the ICMP DS names drop the `icmp_` prefix
(`icmp_unreach_packets` would be 20).

Time Exceeded is folded into `other`. Code 0 (hop limit) means a routing loop or traceroute-style
probing, and code 1 means fragment reassembly timed out. Neither is usefully different from
Destination Unreachable for spotting scans, and both should be rare.

Graph: `/var/www/img/icmp-2day.svg` (stacked packets/s with an outline on the total), shown on
`/var/www/index.html` (repo: `var/www/index.html`).

The motivation was a QUIC + "Other UDP" spike (Tue 04:00-06:00, Dec 2026). The hypothesis was
scanning rather than real QUIC-over-TURN, and scanning should correlate with ICMP. Note that
the classifier calls any UDP payload whose first byte is 0x40-0x7f QUIC, and that range includes
the ASCII letters, so text probes count as QUIC.

## Where ICMP comes from (the direction analysis)

The turnserver routes **every** relayed packet out its TUN, and only checks whether an allocation
exists when it reads a packet back off a TUN. Allocation-to-allocation traffic therefore hairpins
TUN -> kernel -> TUN (the same TUN, or another worker's). The turnserver sends ICMPv6 Port
Unreachable (type 1 code 4) for UDP to a relayed address with no allocation, and ICMPv6 errors
(Packet Too Big among them) when delivering to a client fails (`crates/turnserver/src/server.rs`). Hetzner's
routers send no-route replies for what the relay forwards out eth0 that has nowhere to go (e.g.
ICE pairing `::ffff:0:0/96` addresses).

| Situation                                        | Original UDP     | ICMP from                  | ICMP iif -> oif |
|--------------------------------------------------|------------------|----------------------------|-----------------|
| Outside host scans the relay range               | eth0 -> TUN      | turnserver, Port Unreach   | turn -> eth0    |
| An allocation scans the relay range              | TUN -> TUN       | turnserver, Port Unreach   | turn -> turn    |
| An allocation scans the public IPv6 internet     | TUN -> eth0      | remote host/router/Hetzner | eth0 -> turn    |
| Peer closed without telling the other side       | TUN -> eth0      | remote host (code 4)       | eth0 -> turn    |
| ICE pairs an unroutable (`::ffff:0:0/96`) address | TUN -> eth0      | Hetzner no-route (code 0)  | eth0 -> turn    |

Every case crosses `forward` exactly once (a hairpin is one forward), so no ICMP is double counted.
Kernel-originated ICMP would go through `output` instead of `forward` and is not counted, but the
relay forwards everything out eth0 and lets Hetzner answer, so none is expected.

## The split that was considered and deferred

If the totals ever need explaining, the table above gives the possible split (packets only):

| Counter        | Rule                                    | Meaning                                       |
|----------------|-----------------------------------------|-----------------------------------------------|
| `unreach_ext`  | unreach, iif turn, oif != turn          | outside host probing the relay range          |
| `unreach_int`  | unreach, iif turn, oif turn             | allocation probing the relay range (abuse)    |
| `unreach_port` | unreach code 4, iif != turn             | peer gone: normal end-of-connection noise     |
| `unreach_addr` | unreach other codes, iif != turn        | no route / no such address: `::ffff` pairings or an allocation sweeping the internet |

The last two are the weak spot. An allocation scanning the internet looks the same as normal noise
by direction, and the code only helps: a sweep shows up mostly as address unreachable / no route
(or silence), while a closed peer sends port unreachable. `::ffff` pairings also produce no-route
replies, so it is not a clean separation.

It was deferred so the baseline ICMP rate could be learned first. It is cheap in RRD size (about
51 KB per DS at the current RRAs), unlike the three-way protocol split (from alloc / between
allocs / to alloc) that was removed earlier.

## Operational notes

- The `.nft` file is declare-delete-define, so `nft -f` on it replaces the table. The postinst
  does that on every install and upgrade. It resets the counters, and since the DS are DERIVE
  with min 0 the reset only drops one sample.
- `icmp` is an nft keyword and cannot be used as a chain name (hence `count_icmp`).
- Add or remove DS with `rrdtool tune /var/lib/switchboard/turn_stats.rrd DS:<name>:DERIVE:600:0:<max>` /
  `DEL:<name>`. Back up the RRD first. An over-long name fails with a misleading
  "Duplicate DS name:".
- End-to-end test: send UDP from outside to an unallocated relay address in a worker's
  `<prefix>:<pid as two 16-bit groups>::/96` (`ip -6 route show dev turn0`). Each packet adds one
  to `icmp_unreach` (and to whichever protocol counter its first byte selects). A /96 of no
  running worker (old pids, scans of the /64) hits eth0.network's `Type=unreachable` route for the
  /64 instead. The kernel answers that itself with a Destination Unreachable, code 0 (no route),
  rate-limited by `net.ipv6.icmp.ratelimit`. It goes through `output`, so it isn't counted.
  (`Type=blackhole` would drop silently instead.)
- Segmentation offload: turnserver writes runs of equal-sized datagrams to the TUN as one
  `GSO_UDP_L4` packet, and NICs with `rx-udp-gro-forwarding` on pass coalesced datagrams up. The
  `forward` hook sees such a batch once, before it is split, so `*_packets` counts batches, not
  datagrams, and `*_bytes` misses the UDP/IPv6 headers of all but the first. Bytes are close;
  packets/s under-reads bulk flows (QUIC, WireGuard, RTP video) by up to the batch size.
