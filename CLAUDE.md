# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

A Linux-only TURN server (STUN/TURN over UDP and TCP on port 3478) written as a Cargo workspace (edition 2024, resolver 3) with three crates:

- `crates/stun`: `no_std`, zero-copy STUN/TURN message encoding and decoding (only the TURN extensions needed for UDP allocations).
- `crates/netlink`: `no_std`, zero-copy netlink message/attribute encoding and decoding. Protocol-specific types belong in wrapper modules (e.g. `netfilter.rs` for ctnetlink/conntrack). The `socket` feature adds a minimal blocking `Netlink` socket wrapper (needs std + libc).
- `crates/turnserver`: the binary. `src/main.rs` holds the `Server` state and its event handlers, `src/udp.rs` batched UDP sends (sendmmsg) and the socket error queue, `src/packet.rs` the IPv6/UDP/ICMPv6 packets read from and written to the TUN.

## Commands

```sh
cargo build                              # whole workspace
cargo test -p netlink                    # pure encode/decode tests
cargo test -p netlink --features socket  # adds the `route` tests, which talk to the real kernel over NETLINK_ROUTE
cargo test -p netlink <test_name>        # single test, e.g. decode_multiple
cargo fmt                                # .rustfmt.toml: hard_tabs = true
./cycle.sh                               # build, then run turnserver under lldb with CAP_NET_ADMIN via sudo systemd-run, RUST_LOG=trace
```

Running the server needs `CAP_NET_ADMIN` (it creates a TUN device, loads nftables rules through `/usr/sbin/nft`, and writes `/proc/sys/net/ipv6/conf/all/forwarding`). The relay IPv6 network is a /96: `NET` if set, otherwise `<a:b:c:d of the machine's outbound IPv6 /64>:<pid as two 16-bit groups>::/96`. Logging uses `tracing` with `RUST_LOG`.

Some netlink encode tests are `#[cfg(target_endian = "little")]`. The `stun` crate has no tests yet.

`.cargo/config.toml` sets `overflow-checks = true` in release builds, and a registry minimum publish age of 3 days for new dependency versions.

## Architecture

### Zero-copy pattern (stun and netlink)
Both protocol crates use `zerocopy`-derived dynamically sized structs laid directly over a byte buffer (`Stun`, `nlmsghdr<P>`). The trailing `body` slice spans the **whole rest of the buffer**, not just the message:
- When reading, use `frame_length()` to find where the message ends. In netlink, the next message in the same datagram starts at that offset.
- When writing, `clear()` resets the length, and `append()` returns a writer over the free space. The writer uses `bytes::BufMut`-style `put_*` methods (`put_typ`, `put_slice`, `put_u16`, `put_xor_address`, `put_errorcode`, `put_integrity_sha1`, and for netlink `nest()`). The header length updates as attributes are written. Overflowing the buffer panics.
- Message types are `#[repr(u8)]` enums checked with `TryFromBytes`. For example, `stun::Class::Req(Request)` / `Res(Response)`, and `netfilter::Netfilter::Ct(CtOp)`, which transmutes to and from the big-endian u16 netlink type.
- netlink's `Protocol` trait maps a message type to its family header (`Raw`, `Single<H>`, or a custom impl such as `Netfilter`). `nlmsghdr::body()` decodes to `Body::{Msg, Ack, Done, Error, Unknown}`.
- `stun/src/fixed.rs` is an experimental typed view of fixed-size attributes (`Fixed` enum keyed by the attribute type).

### turnserver event loop
- It is a single-threaded `mio` loop. Tokens are raw fds. The sockets are: UDP 0.0.0.0:8743 ("stateless", no NAT), UDP v4 and v6 on :3478, TCP listener on [::]:3478, the TUN device, and a NETLINK_NETFILTER socket. The UDP sockets are set up by quinn-udp's `UdpSocketState` (PKTINFO, ECN, GRO, PMTU probe mode, `IP_RECVERR`).
- **Relay addressing:** the relayed IPv6 address is `NET | <sender IP>` for UDP and `NET | <tcp fd>` for TCP (`relayed_addr`, reversed by `Server::resolve`). Accepted TCP fds must fall in `fd_net_hosts`, which is part of 0.0.0.0/8; the fd number is the address. TCP stream fds are leaked into the poller (`into_raw_fd`) and closed manually through `OwnedFd::from_raw_fd`. Note the EBADF-check safety comments before you change the dispose logic.
- **Frames:** every read is handled as a run of frames, each copied into `Server::work` (its response is built in place) and passed to `handle_frame`. UDP is received with quinn-udp's `recv` (recvmmsg) and split by GRO stride; TCP is peeked (`MSG_PEEK`), every complete STUN frame handled, then all of them consumed with one `recv(MSG_TRUNC)`.
- **UDP sends** are queued per socket in an `Outbox` and sent with sendmmsg after each event, with a source address (responses go out from the address the request arrived on) and ECN codepoint per datagram.
- **TUN:** Send indications become IPv6/UDP packets from the relayed address; UDP from peers becomes Data indications. ECN is copied both ways (RFC 8656 §14). ICMPv6 errors about relayed packets become Data indications with an ICMP attribute. Errors delivering Data indications to clients (error queue, or local EMSGSIZE) become ICMPv6 errors to the peer, quoting its packet as rebuilt from the Data indication. Channels are refused with a 438 without a NONCE, which keeps the server stateless.
- **NAT + conntrack:** `rules.nft` (embedded with `include_bytes!`; `build.rs` reruns the build when it changes) creates `table inet turnserver`. It marks non-Allocate/Refresh/Send STUN traffic as notrack, uses ct marks to drop Refreshed/Recv (outgoing) and Send (incoming) until an Allocate succeeds, and SNATs incoming :3478 UDP into 198.18.0.0/16 (v4) or `::6666:198.19.0.0/112` (v6). On Allocate, the server sends a ctnetlink `CT_GET` on the reply tuple to recover the client's real (pre-SNAT) address for `XOR-MAPPED-ADDRESS`.
- **Auth:** long-term credentials accept any username, with password `password` and realm `none`. The nonce is a placeholder.
