# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

A Linux-only TURN server (STUN/TURN over UDP and TCP on port 3478) written as a Cargo workspace (edition 2024, resolver 3) with six crates, plus the older JavaScript client, tests, site and host configuration (see "Outside the workspace"):

- `crates/stun`: `no_std`, zero-copy STUN/TURN message encoding and decoding (only the TURN extensions needed for UDP allocations).
- `crates/tlsd`: the TLS daemon. It does handshakes on :443 and :5349, has the kernel take over the encryption (kTLS), and passes each socket to an application. In `src/`:
  - `main.rs`: startup, the event loop, and accepting. `args.rs`: the arguments.
  - `handshake.rs`: rustls's unbuffered API on peeked data. `ktls.rs`: giving the keys to the kernel. `route.rs`: choosing the application and sending it the socket.
- `crates/dtlsd`: the DTLS daemon, for browsers that connect without signaling (`Conn.to_domain`, `Conn.to_deter`). It answers ICE, terminates DTLS, gives the SCTP inside to the kernel, and passes the associations with :5000 to an application. In `src/`:
  - `main.rs`: startup and the event loop. `args.rs`: the arguments. `server.rs`: the connections, and what connects them to the kernel.
  - `conn.rs`: one connection (dimpl), without I/O. `deter.rs`: the certificates of `src/deter.js`. `ice.rs`: answering Binding requests.
  - `bpf.rs`: the sk_lookup program. `netlink.rs`: routes and rules. `udp.rs`, `tun.rs`, `packet.rs`, `sctp.rs`: sockets, the TUN and packets. `handoff.rs`: sending to the application.
- `crates/httpd`: the HTTP daemon. It serves static files to the HTTPS connections that `tlsd` passes it, and redirects plain HTTP to HTTPS. In `src/`:
  - `main.rs`: startup, the event loop, accepting and receiving from `tlsd`. `args.rs`: the arguments. `handoff.rs`: receiving sockets (a copy of turnd's).
  - `request.rs`: parsing the head (httparse) and choosing the answer. `response.rs`: opening files and writing heads. `conn.rs`: a connection's reading and sending.
- `crates/swbrd`: the application behind `dtlsd`: the clients' data channels. In `src/`:
  - `main.rs`: startup, the event loop and receiving clients. `args.rs`: the arguments (none). `handoff.rs`: receiving from `dtlsd`.
  - `sctp.rs`: messages with their stream and PPID. `conn.rs`: a client's association. `signal.rs`: answering SDP offers (sdp-types).
- `crates/turnd`: the TURN server. In `src/`:
  - `main.rs`: startup, worker processes and the event loop. `args.rs`: the arguments.
  - `server.rs`: the `Server` state and its event handlers.
  - `table.rs`: per-fd client state (port, lifetime, channel budget). `channels.rs`: channel bindings. `nonce.rs`: nonces.
  - `handoff.rs`: receiving TLS clients from `tlsd`.
  - `udp.rs`: batched, segmented UDP sends, the socket error queue, and establishing a client's socket.
  - `tun.rs`: the TUN device and its segmented writes. `packet.rs`: the virtio_net_hdr and IPv6/UDP/ICMPv6 packets.

## Commands

```sh
cargo build                              # whole workspace
cargo fmt                                # .rustfmt.toml: hard_tabs = true
cargo test -p turnd                      # unit tests, including UDP sockets on loopback (no privileges needed)
cargo test -p dtlsd                      # unit tests, except the one that needs root (scripts/test.sh dtls)
cargo test -p httpd                      # unit tests, including TCP on loopback and files in the temp directory
scripts/test.sh                          # end-to-end tests of the real binary, in network namespaces (no privileges needed, 2-3 minutes)
scripts/test.sh e2e routed tls http swbrd  # only those: everything but `tick` (which waits for a 2 minute tick) and `dtls`. `tls` and `http` need `sudo modprobe tls` first, `swbrd` needs sctp
cargo test -p swbrd                      # unit tests
scripts/test.sh dtls                     # dtlsd's, with sudo: sk_lookup needs real root. In network namespaces too
./cycle.sh --jobs 4 --prefix <routed /64>  # build, then run turnd under lldb with CAP_NET_ADMIN via sudo systemd-run, RUST_LOG=trace
./cycle-tls.sh                           # build, then run tlsd on :8443 and :5349 with the certificate of local.evan-brass.net
./cycle-http.sh --root <dir> --http-port 8080 --https-port 8443  # build, then run httpd
./cycle-swbrd.sh                         # build, then run swbrd
./cycle-dtls.sh --prefix <routed /64>    # build, then run dtlsd. --sctp-address (default <prefix>::1) must be an address of this machine
scripts/deploy.sh build|deploy|rollback|site  # cross build the amd64 .deb (packaging/switchboard), install it on the VPS, or copy var/www there
```

All five programs need `/run/switchboard` to exist: the scripts have systemd create it (`RuntimeDirectory`, preserved because they share it).

Running the server needs `CAP_NET_ADMIN` (it creates TUN devices). Without sudo, it runs in a network namespace: `unshare -rn`. `--prefix` (/64 or shorter) must be routed to this machine for peers to reach it: the default `2001:db8::/64` only works locally. IPv6 forwarding must be on (`net.ipv6.conf.all.forwarding`): the package's sysctl.d, the cycle scripts and the tests see to that, and the daemons only warn. Logging uses `tracing` with `RUST_LOG`.

`.cargo/config.toml` sets `overflow-checks = true` in release builds, and a registry minimum publish age of 3 days for new dependency versions.

## Architecture

### Zero-copy pattern (stun)
`stun` uses `zerocopy`-derived dynamically sized structs laid directly over a byte buffer (`Stun`). The trailing `body` slice spans the **whole rest of the buffer**, not just the message:
- When reading, use `frame_length()` to find where the message ends.
- When writing, `clear()` resets the length, and `append()` returns a writer over the free space. The writer uses `bytes::BufMut`-style `put_*` methods (`put_typ`, `put_slice`, `put_u16`, `put_xor_address`, `put_errorcode`, `put_integrity_sha1`). The header length updates as attributes are written. Overflowing the buffer panics.
- Message types are `#[repr(u8)]` enums checked with `TryFromBytes`. For example, `stun::Class::Req(Request)` / `Res(Response)`.
- `stun/src/fixed.rs` is an experimental typed view of fixed-size attributes (`Fixed` enum keyed by the attribute type).

Messages can be read at any alignment (`Stun::id` is an `Unalign<Txid>`), so frames are parsed where they were received. A STUN message is only misaligned after ChannelData whose length isn't a multiple of 4 in the same GRO batch.

### tlsd
- **One process, one `mio` loop.** The listeners' tokens are `usize::MAX` and `usize::MAX - 1`, and a connection's is its index in the slab. New connections are accepted after the other events of a batch, so a reused index can't get a stale event.
- **No receive buffers per connection:** records are peeked into a shared buffer, and consumed (`recv(NULL, MSG_TRUNC)`) once rustls discards them. rustls is given one record at a time, because it would also decrypt application data behind the client's Finished: that has to stay in the socket for the kernel. Consequence: a ClientHello in 3 or more records that arrive separately fails.
- **Alerts:** after an error, only call rustls again until the alert is encoded (`is_alert`). Any further and it may panic, which a client could trigger.
- **Only TLS 1.3**: for 1.2 the kernel would reuse a nonce that rustls has used. Needs the kernel's `tls` module, which only processes with `CAP_NET_ADMIN` load by using it.
- **Choosing the application:** by port (only :443 serves HTTP), then ALPN, then the first 4 bytes, which are peeked through kTLS and so stay there for the application.
- **Handoff:** the socket goes to `/run/switchboard/{app-http1,app-http2,app-turn}` in an empty datagram with `SCM_RIGHTS`, and is dropped if nobody listens there. It is deregistered first, because epoll registrations belong to the open file and not to our fd. It is non-blocking and has `TCP_NODELAY`. We keep nothing: alerts and KeyUpdates are read errors (EIO) for the application.
- **Timeouts:** every 10 s, connections on which nothing arrived for 10 s are closed, going by `TCP_INFO`.

### dtlsd
- **One process, one `mio` loop.** A connection's token is the last 32 bits of the address that the client chose, `x`, which is also its key everywhere. The client chooses the port too, and its low bit picks the certificate (even: January). A second client with the same `x` is ignored for as long as the first lasts.
- **Two ranges:** `fd01::/96`, which clients aim at (through TURN), and its public mirror, `<prefix>:<pid>::/96`. Both name the same connections. The pid makes sure that the kernel has no associations left from an earlier run.
- **Routing:** the TUN (`dtls0`) has both ranges, but rules for `ipproto udp` and `ipv6-icmp` go to table 5000 first, where the ranges are `local`. So SCTP goes to the TUN, and UDP to sockets. The rules are the same for every run, stay behind harmlessly, and are repeated every 10 s because systemd-networkd removes them when it starts.
- **Steering:** an sk_lookup program (hand-assembled, no toolchain) gives datagrams for either range to the socket in a SOCKHASH at `x`, or else to the listener. It runs for ICMP errors too. It needs CAP_BPF in the initial user namespace.
- **Sockets:** one per connection, not connected, because clients move. `IPV6_FREEBIND` lets it send from any address, so each send picks its source with PKTINFO: the address that the client last used. `IPV6_ORIGDSTADDR` tells where a datagram was going. The listener can't send from the port that a client aimed at, so ICE answers are written to the TUN as packets, and forwarded.
- **ICE** is stateless, and proves nothing: it never creates, moves or prolongs a connection.
- **DTLS** is dimpl, 1.2 and 1.3, always as the server. The certificates' key is public: a handshake is only as safe as its path (TLS TURN), and we can't tell which it was, so the application isn't told anything about it either. Client certificates are required, and count once we're connected.
- **Spoofing:** dimpl's cookies aren't stateless, so at most 1024 handshakes may be incomplete, for 10 s each, and until one completes we send at most 3 times what arrived.
- **Moving:** during the handshake, we send to wherever the last datagram came from. After it, a client moves only by sending new SCTP data (authentic, and not a replay).
- **SCTP:** plaintext becomes IPv6 packets from the mirror address to `--sctp-address`, whatever the port. SCTP's checksum doesn't cover addresses. Only :5000 is ours, and paired: others can listen on other ports, or have them dstnat'ed, without knowing the certificate.
- **The listener** is bound to the TUN, so that strangers can't reach it. Accepted sockets are unbound again (CAP_NET_RAW), because the kernel doesn't match ICMP errors to associations that are bound to an interface: SCTP would never learn its MTU. Stream resets have to be negotiated, so they're enabled there.
- **Handoff:** a datagram to `/run/switchboard/app-sctp` with the association's socket (`SCM_RIGHTS`), and as data the mirror address (16 bytes), the UDP port (2 bytes, big endian), the SHA-256 of our own certificate (32 bytes) and the client's certificate (DER). Our fingerprint is there because SDP answers have to repeat it, and connections outlive the certificates' rotation. The address and port work as an ICE candidate for a direct connection.
- **What the application has to do:** set `SCTP_MAXSEG` before sending (a chunk that doesn't fit the path can't be split again, and stalls the association), and leave heartbeats on (we close connections after 120 s without data from the client).
- **Path MTU:** when the kernel refuses a datagram, SCTP gets a Packet Too Big. Neither goes below 1280.
- **Closing** a connection first accepts what's waiting, then sends the kernel an ABORT in the client's name: an association must not outlive its client's claim to the address. The reverse doesn't hold: without an association (or application), DTLS stays until it times out, since something else may use it later.

### swbrd
- **One process, one `mio` loop**, without privileges. It binds `/run/switchboard/app-sctp`, and a connection's token is its index in the slab. After 64 messages it's another client's turn (reregistering reports what's left).
- **dc0** (stream 0, `Conn.dc`) is all there is: text (PPID 51) is signaling, and binary (53, 57) is echoed, for testing. Other streams, and DCEP, are ignored.
- **Signaling:** `Conn` sends `{"description": ...}` and `{"candidate": ...}`. We answer offers and ignore the rest: `dtlsd` doesn't need clients' candidates. We never send offers.
- **The answer** accepts the data channels and refuses media (port 0). Its only candidate is the public address and port from the handoff, so clients can leave the TURN server that they had to start with. The ICE credentials are those that `src/conn.js` made up, always: Firefox refuses an answer that changes them without an ICE restart, and we can't tell whether there was one. dtlsd's fingerprint has to be repeated too.
- **Messages** are at most 64 KiB, also in the answer. Larger ones close the association. One that the kernel delivers in parts (no `MSG_EOR`) is put together per connection.
- **Backpressure:** at most one reply waits for room, and until it's sent we don't read.

### httpd
- **One process, one `mio` loop**, HTTP/1.1 only (hyper has no sans-io API, and HTTP/2 isn't worth an async runtime). `tlsd` doesn't offer `h2` for that reason. The listener's token is `usize::MAX`, the handoff socket's `usize::MAX - 1`, and a connection's is its index in the slab. Accepting and receiving go after the other events of a batch, as in `tlsd`.
- **Sources:** plain HTTP on `[::]:80` (`--http-port`), and HTTPS clients through `/run/switchboard/app-http1`, which `httpd` binds (replacing what was there). Those are already non-blocking with `TCP_NODELAY`, and the kernel does their encryption.
- **Plain HTTP** is redirected (301) to `https://<host without port>[:--https-port]<target>`, except for GET/HEAD under `/.well-known/acme-challenge/`, which is served from the root so that certbot's `--webroot` works.
- **No buffers per connection** for requests: heads are peeked into one shared 8 KiB buffer (more doesn't fit: 431), and consumed once answered with `recv(MSG_TRUNC)`. That discards on TCP and copies on kTLS, which ignores the flag. One request at a time: pipelined ones wait in the socket. Requests with a body get their answer and the connection is closed, because we don't read bodies.
- **Files** are opened with `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` relative to the root, so nothing outside it can be reached, symlinks included, and `O_NONBLOCK` so that a FIFO can't block. Only GET and HEAD, only regular files, and a trailing `/` means `index.html`. A directory without the `/` is redirected. `If-Modified-Since` gets 304s, and every file gets `Cache-Control: public, max-age=259200`. No ranges or compression.
- **Sending:** the head with `MSG_MORE`, then the file with `sendfile`, which kTLS encrypts in the kernel. A head that didn't fit is kept until the socket is writable.
- **Closing:** when we close, we `shutdown(SHUT_WR)` and discard what arrives until the client closes, for about 5 s, so that a reset can't destroy the response. Connections without progress for 60 s are closed, checked every 10 s.

### turnd
- **TLS clients** come from `tlsd` through `/run/switchboard/app-turn`. Unix sockets have no `SO_REUSEPORT`, so the first process binds it (replacing what was there) and the workers inherit it as their stdin: whichever wakes first takes the waiting sockets. They are `Kind::Tls`: streams like TCP, except that the kernel ignores `MSG_TRUNC` for kTLS, so frames are consumed by reading them over the ones just handled.
- **Processes:** `--jobs N` processes each run a single-threaded `mio` loop (tokens are raw fds). The first starts the others from its own binary and arguments plus `--is-worker`. Each has its own sockets, TUN (`turn0`, `turn1`, ...), relay network (`<prefix>:<pid as two 16-bit groups>::/96`) and nonce key. `SO_REUSEPORT` keeps each client with one process. Workers exit with the first process, which logs but doesn't restart workers that died.
- **Sockets:** unconnected UDP on 0.0.0.0:8743, 0.0.0.0:3478 and [::]:3478, a TCP listener on [::]:3478, and one socket per client. UDP sockets are set up by quinn-udp (PKTINFO, ECN, GRO). `udp::configure` then switches from its PMTU probe mode to `IP_PMTUDISC_DO`, and turns its timestamps off, because they push the ECN of coalesced IPv6 datagrams out of its control message buffer.
- **UDP allocations:** an authenticated Allocate on :3478 creates a UDP socket connected to the client, which the kernel prefers over the unconnected sockets of every process. Between its bind and its connect it gets *every* client's datagrams, so `udp::establish` discards what arrived by then. Linux 6.13 or later is recommended: older kernels search a port's connected sockets linearly. Duplicate sockets for one client are left to expire.
- **Relayed addresses:** `NET | <fd>` (within 0.0.0.0/8) for clients with a socket, with the client's source port. Any other IPv4 address is a client of :8743.
- **Table:** indexed by raw fd, each entry holds the client's port and flags (kind, refresh count, channels left). The port is a checksum: it tells whether a relayed address still belongs to the client that has this fd. Port 0 means that the fd isn't a client's. TCP streams get an entry when accepted, so they can relay without allocating (or authenticating).
- **Lifetimes:** every 120 s the refresh counts go up, clients that exceed 5 are closed, and UDP clients are sent a Binding indication. A port unreachable error (ECONNREFUSED from the next send or receive) closes a UDP client. Host unreachable isn't reported, so those clients expire. The lifetime is always 600 s.
- **Closing:** `Server::close` clears the entry immediately, but the fd is closed by `finish_closing` after the current batch of events, so that a reused fd can't get a stale event.
- **:8743 is stateless** (no lifetimes or channels), and **an open reflector**: any IPv6 host can have it send to any IPv4 address, including private ones, through `NET | <address>`. Firewall it if that matters.
- **Buffers:** frames are handled in the receive buffers. Relayed data is sent from there with iovecs (`Outbox` for sockets, `Run` for the TUN, together `Pending`), so `Pending` must be flushed before the next receive, which its lifetime enforces. Responses are built in a separate buffer of `MAX_RESPONSE` bytes, so nothing of variable length may go into them. TCP is peeked (`MSG_PEEK`), every complete frame handled, then all of them consumed at once (`recv(MSG_TRUNC)`, or for TLS a read).
- **Segmentation offload:** consecutive datagrams of equal size (the last may be shorter) with the same route share one send (`UDP_SEGMENT`) or TUN write (virtio_net_hdr `GSO_UDP_L4`). Only relayed data does. If the kernel refuses a segmented send, its datagrams are retried one by one. Traffic that is forwarded from a NIC only arrives coalesced if the NIC's `rx-udp-gro-forwarding` is on (`ethtool -K`), which we leave to the operator.
- **TUN:** Send indications and ChannelData become IPv6/UDP packets from the relayed address; UDP from peers becomes ChannelData if the peer has a channel, or else Data indications. ECN is copied both ways (RFC 8656 §14). ICMPv6 errors about relayed packets become Data indications with an ICMP attribute. Errors delivering to clients become ICMPv6 errors to the peer, quoting its packet as rebuilt from what we sent.
- **Unallocated relayed addresses** (an unused fd, or the wrong port) are answered with an ICMPv6 port unreachable: the same one, so that scans don't learn which fds are in use. Not an address unreachable, because fds are soon reused. Delivering to a broken TCP stream is refused in the same way, and closes it.
- **Delivery errors:** we never fragment. The kernel keeps the path MTU per destination and refuses datagrams that exceed it (EMSGSIZE) while they're still in our buffer to quote; `IP_MTU` gives the MTU on clients' sockets. Only :8743 uses the error queue (`IP_RECVERR`): it isn't connected, so that's where the MTU is (in local entries, with port 0), and ICMP errors there may quote enough to tell the peer. A pending ICMP error fails the next send whatever its size, EMSGSIZE included, so failed sends are tried once more.
- **Channels:** up to 4 per client, bound until the client closes. Only 0x4000 to 0x40FF are supported, so a channel is a `u8` (the second byte). Beyond either limit (and always on :8743) they are refused with a 438 without a NONCE, which makes Chrome keep using Send/Data indications: the proper error would make it prune the connection, and a NONCE would make it retry forever.
- **Auth:** long-term credentials accept any username, with password `password` and realm `none`. Nonces are an expiry time and a truncated HMAC over that and the client's address: 60 s for clients without a socket, 1 h for the others.

### Firewall
`packaging/switchboard/etc/nftables.d/30-turn-input.nft` drops what TURN clients send to our own UDP port 3478, so that TURN can't be used through TURN.

### Traffic statistics (turn-stats)
Part of the package. `packaging/switchboard/etc/nftables.d/40-turn-stats.nft` counts, in the `forward` hook, what crosses the TUNs (`turn*`): the peer side of relayed traffic for every client transport (UDP, TCP, TLS, :8743), not client-side traffic. TURN clients' traffic with `dtlsd` is local, so it isn't counted either. UDP is counted by protocol (from the payload's first bytes), ICMP by type. `switchboard-turn-stats.timer` runs `usr/libexec/switchboard/turn-stats` every minute, which reads the counters into `/var/lib/switchboard/turn_stats.rrd` and draws the graphs into `/var/www/img`. Notes: `packaging/turn-stats.md`.

## Outside the workspace

These come from before the rewrite (the old daemons are in the history before "Clear the old daemons and packaging"), and may still assume the old servers:
- `src/*.js`: the browser WebRTC client library. `scripts/gather-report.js` and `reports/` build usage reports.
- `var/www/`: the public site, which `httpd` serves from `/var/www`.
- `etc/`: the VPS's host configuration (networkd, nftables). `scripts/blank-rrd.py` blanks a window of the statistics' RRD.
