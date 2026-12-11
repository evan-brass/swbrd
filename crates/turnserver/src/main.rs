mod packet;

use std::{
	fmt,
	io::{ErrorKind, IoSlice, IoSliceMut, Write},
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
	ops::RangeInclusive,
	os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
	process::{Command, Stdio},
	ptr::null_mut,
	str::FromStr,
};

use eyre::{OptionExt, Result, eyre};
use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
use ipnet::{Ipv4Net, Ipv6Net};
use mio::{Events, Interest, Poll, Token, unix::SourceFd};
use netlink::{
	Netlink,
	netfilter::{self, CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CtOp, Netfilter, Tuple},
	nlmsghdr,
};
use nix::{
	cmsg_space,
	errno::Errno,
	libc::{in_pktinfo, in6_pktinfo},
	sys::socket::{
		ControlMessage, ControlMessageOwned, GetSockOpt, MsgFlags, RecvMsg, SetSockOpt,
		SockaddrStorage, getpeername, recvmsg, sendmsg,
		sockopt::{Ipv4PacketInfo, Ipv6RecvPacketInfo, SndBuf},
	},
};
use sha1::Sha1;
use slab::Slab;
use socket2::{Domain, Protocol, Socket, Type};
use stun::{
	Class, Request, RequestedTransport, Stun, Txid,
	bytes::BufMut,
	errcode::{
		ClientErr,
		ErrCode::{self},
	},
	known,
	zerocopy::{FromBytes, IntoBytes, TryFromBytes, network_endian::U32},
};
use tracing::{debug, error, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};

// ioctl to read how much data is unacked
nix::ioctl_read_bad!(ioctl_tiocoutq, nix::libc::TIOCOUTQ, std::ffi::c_int);

/// Where rules.nft SNATs incoming :3478 UDP: v4 clients into 198.18.0.0/16, v6 clients into ::6666:198.19.0.0/112.
/// Relayed addresses carry these (or a TCP fd) in their low 32 bits. Keep in sync with rules.nft.
const SNAT4: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 16);
const SNAT6: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 19, 0, 0), 16);
const SNAT6_PREFIX: u128 = 0x6666 << 32;

/// The relayed address of a client: NET | (the TCP stream's fd, or the client's SNAT address), with the client's port.
/// Everything a client sends through one 5-tuple (Allocate, Send) shares one SNAT mapping, so this is the same for both.
fn relayed_addr(net: Ipv6Net, tcp_fd: Option<RawFd>, sender: SocketAddr) -> SocketAddrV6 {
	let host = match (tcp_fd, sender.ip()) {
		(Some(fd), _) => fd as u32,
		(None, IpAddr::V4(v4)) => v4.to_bits(),
		(None, IpAddr::V6(v6)) => v6.to_bits() as u32,
	};
	SocketAddrV6::new(
		net.network() | Ipv6Addr::from_bits(host as u128),
		sender.port(),
		0,
		0,
	)
}

/// Relay a datagram from a client's relayed address out of the TUN
fn relay_out(
	tun: &tun_rs::SyncDevice,
	buf: &mut [u8],
	relayed: SocketAddrV6,
	peer: SocketAddrV6,
	data: &[u8],
) {
	let Some(len) = packet::write_udp6(buf, relayed, peer, data) else {
		debug!("Dropping oversized datagram for {peer}");
		return;
	};
	match tun.send(&buf[..len]) {
		Ok(_) => {}
		Err(e) if e.kind() == ErrorKind::WouldBlock => debug!("TUN full, dropping datagram"),
		Err(e) => warn!("TUN send failed: {e}"),
	}
}

/// Cap on outstanding conntrack lookups. Allocates beyond this are dropped (the client will retransmit).
const MAX_PENDING: usize = 1024;

/// The local address a UDP request arrived on (IP_PKTINFO / IPV6_PKTINFO), echoed back so the response comes from the same IP
#[derive(Clone, Copy)]
enum PktInfo {
	V4(in_pktinfo),
	V6(in6_pktinfo),
}
impl PktInfo {
	fn ip(&self) -> IpAddr {
		match self {
			Self::V4(pi) => Ipv4Addr::from_bits(u32::from_be(pi.ipi_addr.s_addr)).into(),
			Self::V6(pi) => Ipv6Addr::from_octets(pi.ipi6_addr.s6_addr).into(),
		}
	}
	fn cmsg(&self) -> ControlMessage<'_> {
		match self {
			Self::V4(pi) => ControlMessage::Ipv4PacketInfo(pi),
			Self::V6(pi) => ControlMessage::Ipv6PacketInfo(pi),
		}
	}
}

/// A UDP Allocate waiting on the conntrack lookup of its pre-SNAT source address. Keyed in the slab by the netlink seq.
struct PendingAllocate {
	fd: RawFd,
	id: Txid,
	peer: SockaddrStorage,
	pktinfo: PktInfo,
	/// The reply tuple we asked conntrack about: replies that don't match it are stale
	tuple: Tuple,
	relayed: SocketAddr,
	lifetime: u32,
	authkey: Hmac<Sha1>,
}

/// Fill in a successful Allocate response (the caller appends MESSAGE-INTEGRITY)
fn allocate_success(msg: &mut Stun, mapped: SocketAddr, relayed: SocketAddr, lifetime: u32) {
	msg.clear();
	msg.typ = Request::Allocate.success().into();
	msg.append()
		.put_typ(known::XOR_MAPPED_ADDRESS)
		.put_xor_address(mapped);
	msg.append().put_typ(known::LIFETIME).put_u32(lifetime);
	msg.append()
		.put_typ(known::XOR_RELAYED_ADDRESS)
		.put_xor_address(relayed);
}

/// Send a STUN frame to `peer`, from the local address in `pktinfo` (UDP).
/// Responses that would fill more than half the send buffer are dropped. Errors mean a stream should be closed.
fn send_response(
	fd: RawFd,
	frame: &[u8],
	pktinfo: Option<&PktInfo>,
	peer: Option<&SockaddrStorage>,
) -> Result<(), Errno> {
	let buffer_size = SndBuf.get(&unsafe { BorrowedFd::borrow_raw(fd) })?;
	let mut waiting = 0;
	assert_eq!(
		unsafe { ioctl_tiocoutq(fd, &mut waiting) }?,
		0,
		"TIOCOUTQ returned non-zero"
	);
	assert!(waiting >= 0, "Negative queue consumption?");
	if waiting as usize + frame.len() > buffer_size / 2 {
		info!("Dropping response due to send queueing");
		return Ok(());
	}

	let cmsg = pktinfo.map(PktInfo::cmsg);
	let mut start = 0;
	while start < frame.len() {
		let iov = [IoSlice::new(&frame[start..])];
		// MSG_NOSIGNAL: a closed stream returns EPIPE instead of raising SIGPIPE (which stops the process under a debugger)
		match sendmsg(fd, &iov, cmsg.as_slice(), MsgFlags::MSG_NOSIGNAL, peer) {
			Err(Errno::EINTR | Errno::EAGAIN) => continue,
			Err(e) => return Err(e),
			Ok(n) => start += n,
		}
	}
	Ok(())
}

/// Send a ctnetlink CT_GET for the conntrack entry whose reply direction is `tuple`, tagged with `seq`
fn conntrack_get(sock: &Netlink, buf: &mut [u8], seq: u32, tuple: &Tuple) -> std::io::Result<()> {
	let msg = netfilter::request(buf, CtOp::Get, tuple.family());
	tuple.put(msg.append().put_typ(CTA_TUPLE_REPLY));
	msg.seq.set(seq);
	sock.send_raw(msg)
}

/// Drain the netlink socket, finishing the Allocates whose conntrack lookups have completed
fn conntrack_replies(
	sock: &Netlink,
	nl_buffer: &mut [u8],
	buffer: &mut [u8],
	pending: &mut Slab<PendingAllocate>,
) -> Result<()> {
	loop {
		let received = match sock.recv(nl_buffer) {
			Ok(n) if n > nl_buffer.len() => {
				warn!("Netlink message with length {n} was truncated, skipping.");
				continue;
			}
			Ok(n) => n,
			Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
			Err(e) if e.raw_os_error() == Some(nix::libc::ENOBUFS) => {
				// Replies were dropped, so some lookups will never complete. Clients retransmit.
				warn!(
					"Netlink overrun: forgetting {} pending allocations",
					pending.len()
				);
				pending.clear();
				continue;
			}
			Err(e) => return Err(e.into()),
		};

		let mut offset = 0;
		while let Ok(nlmsg) = nlmsghdr::<Netfilter>::ref_from_bytes(&nl_buffer[offset..received]) {
			offset = offset.saturating_add(nlmsg.frame_length()).min(received);
			let key = nlmsg.seq.get() as usize;
			let Some(p) = pending.get(key) else {
				continue;
			};
			let mapped = match nlmsg.body() {
				netlink::Body::Msg(_, attrs) => {
					let orig = attrs.get(CTA_TUPLE_ORIG).and_then(Tuple::parse);
					let reply = attrs.get(CTA_TUPLE_REPLY).and_then(Tuple::parse);
					if reply.is_some_and(|r| r != p.tuple) {
						// The slot was reused after an overrun: this answers a forgotten lookup
						continue;
					}
					orig.map(|o| o.src)
				}
				netlink::Body::Error(e) => {
					warn!("Conntrack lookup for {:?} failed: {e:?}", p.tuple);
					None
				}
				b => {
					warn!("Unexpected netlink message matching our seq {b:?}");
					continue;
				}
			};
			let p = pending.remove(key);
			let Some(mapped) = mapped else {
				warn!(
					"Conntrack response for {:?} is missing its original tuple",
					p.tuple
				);
				continue;
			};

			// Rebuild the response header: the request is long gone from `buffer`
			buffer[..2].copy_from_slice(Class::from(Request::Allocate.success()).as_bytes());
			buffer[4..20].copy_from_slice(p.id.as_bytes());
			let msg = Stun::try_mut_from_bytes(buffer).expect("valid STUN header");
			allocate_success(msg, mapped, p.relayed, p.lifetime);
			msg.append().put_integrity_sha1(p.authkey);
			let frame_length = msg.frame_length();
			if let Err(e) = send_response(
				p.fd,
				&buffer[..frame_length],
				Some(&p.pktinfo),
				Some(&p.peer),
			) {
				info!("sendmsg error {e}");
			}
		}
	}
}

/// The relay network: `NET` if set, otherwise `a:b:c:d:pid_hi:pid_lo::/96`, where a:b:c:d is the /64 of the
/// address this machine uses to reach the IPv6 internet. Distinct processes (in one pid namespace) get distinct /96s.
fn relay_net() -> Result<Ipv6Net> {
	if let Some(net) = std::env::var_os("NET") {
		let net = Ipv6Net::from_str(net.to_str().ok_or_eyre("NET isn't UTF-8")?)?;
		if net.prefix_len() != 96 {
			return Err(eyre!("NET must be a /96"));
		}
		return Ok(net.trunc());
	}
	// Connecting a UDP socket only does a route lookup (nothing is sent): the local address is the source the kernel would pick
	let probe = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
	probe
		.connect((Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 1), 9))
		.map_err(|e| eyre!("No IPv6 route to the internet ({e}): set NET to a /96"))?;
	let IpAddr::V6(local) = probe.local_addr()?.ip() else {
		return Err(eyre!("IPv6 socket has a non-IPv6 address"));
	};
	let pid = std::process::id();
	let [a, b, c, d, ..] = local.segments();
	let net = Ipv6Net::new_assert(
		Ipv6Addr::new(a, b, c, d, (pid >> 16) as u16, pid as u16, 0, 0),
		96,
	);
	if net.contains(&local) {
		return Err(eyre!(
			"Relay network {net} would contain this machine's address {local}"
		));
	}
	info!("Relaying from {net} (the /64 of {local}, pid {pid})");
	Ok(net)
}

/// A random transaction ID (for indications, which have no request to echo)
fn random_txid() -> Result<Txid> {
	let mut id = [0u8; 12];
	let ret = unsafe { nix::libc::getrandom(id.as_mut_ptr().cast(), id.len(), 0) };
	if Errno::result(ret)? as usize != id.len() {
		return Err(eyre!("Short getrandom"));
	}
	Ok(Txid::Magic(id))
}

/// Sockets a relayed packet can be delivered through
struct Clients<'a> {
	nat4: &'a Socket,
	nat6: &'a Socket,
	fd_net_hosts: RangeInclusive<u32>,
}
impl Clients<'_> {
	/// Map the low 32 bits of a relayed address back to the client: (fd to send on, address to send to (UDP only))
	fn resolve(&self, relayed: SocketAddrV6) -> Option<(RawFd, Option<SockaddrStorage>)> {
		let host = Ipv4Addr::from_bits(relayed.ip().to_bits() as u32);
		if self.fd_net_hosts.contains(&host.to_bits()) {
			Some((host.to_bits() as RawFd, None))
		} else if SNAT4.contains(&host) {
			let client = SocketAddrV4::new(host, relayed.port());
			Some((self.nat4.as_raw_fd(), Some(client.into())))
		} else if SNAT6.contains(&host) {
			let ip = Ipv6Addr::from_bits(SNAT6_PREFIX | host.to_bits() as u128);
			let client = SocketAddrV6::new(ip, relayed.port(), 0, 0);
			Some((self.nat6.as_raw_fd(), Some(client.into())))
		} else {
			None
		}
	}
}

/// Drain the TUN device, delivering UDP datagrams addressed to relayed addresses to their clients as Data indications
fn tun_packets(
	tun: &tun_rs::SyncDevice,
	net: Ipv6Net,
	clients: &Clients,
	tun_buffer: &mut [u8],
	buffer: &mut [u8],
) -> Result<()> {
	loop {
		let received = match tun.recv(tun_buffer) {
			Ok(n) => n,
			Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
			Err(e) if e.kind() == ErrorKind::Interrupted => continue,
			Err(e) => return Err(e.into()),
		};
		let Some((peer, relayed, payload)) = packet::parse_udp6(&tun_buffer[..received]) else {
			debug!("Dropping non-UDP (or invalid) packet from the TUN");
			continue;
		};
		let Some((fd, client)) = net
			.contains(relayed.ip())
			.then(|| clients.resolve(relayed))
			.flatten()
		else {
			debug!("Dropping packet for unrelayed address {relayed}");
			continue;
		};

		buffer[..2].copy_from_slice(Class::from(Request::Recv).as_bytes());
		buffer[4..20].copy_from_slice(random_txid()?.as_bytes());
		let msg = Stun::try_mut_from_bytes(&mut *buffer).expect("valid STUN header");
		msg.clear();
		msg.append()
			.put_typ(known::XOR_PEER_ADDRESS)
			.put_xor_address(peer.into());
		msg.append().put_typ(known::DATA).put_slice(payload);
		let frame_length = msg.frame_length();
		if let Err(e) = send_response(fd, &buffer[..frame_length], None, client.as_ref()) {
			debug!("Failed to deliver relayed packet to {fd} {client:?}: {e}");
		}
	}
}

/// Discard `len` bytes that were peeked from a TCP stream
fn consume(fd: RawFd, len: usize) -> Result<(), Errno> {
	let mut remaining = len;
	while remaining > 0 {
		let ret = unsafe { nix::libc::recv(fd, null_mut(), remaining, MsgFlags::MSG_TRUNC.bits()) };
		remaining = remaining.saturating_sub(Errno::result(ret)? as usize);
	}
	Ok(())
}

fn main() -> Result<()> {
	let ts = tracing_subscriber::fmt::Subscriber::builder()
		.with_env_filter(EnvFilter::from_default_env());
	SubscriberInitExt::try_init(ts)?;

	// The subnet we assign to our vpn interface and relay from
	let net = relay_net()?;
	let router = net
		.hosts()
		.nth(1)
		.ok_or_eyre("The behavior of ipnet's Ipv6AddrRange must have changed.")?;

	// Apply our firewall rules using a child nft process
	let mut nft = Command::new("/usr/sbin/nft")
		.args(["-i"])
		.stdin(Stdio::piped())
		.stderr(Stdio::inherit())
		.stdout(Stdio::inherit())
		.spawn()?;
	let mut rules = nft.stdin.take().ok_or_eyre("Where's the nft stdin?")?;
	// TODO: Might want to move this later in the program so that we don't trample anything else running on :3478 before we bind the socket...
	rules.write_all(include_bytes!("../rules.nft"))?;

	// Enable ipv6 forwarding
	std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")?;

	// Setup async
	let mut events = Events::with_capacity(256);
	let mut poll = Poll::new()?;

	// Create our vpn interface
	let tun = tun_rs::DeviceBuilder::new()
		.ipv6(router, net.netmask())
		.build_sync()?;

	// Netlink socket to query conntrack
	let sock_netlink = Netlink::new(nix::libc::NETLINK_NETFILTER)?;
	sock_netlink.set_nonblocking(true)?;
	let mut pending = Slab::<PendingAllocate>::with_capacity(MAX_PENDING);

	// 0.0.0.0:8743/udp, 0.0.0.0:3478/udp, [::]:3478/udp?v6-only, [::]:3478/tcp
	let sock_stateless = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
	let sock_nat4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
	let sock_nat6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
	let sock_stream = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;

	// For tcp streams we map their fd into 0.0.0.0/8
	let fd_net = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 8).unwrap();
	// We need to mask out all our currently open file descriptors so that they aren't publicly reachable/writable...
	// This isn't doing that, it is just guessing that we've used all the fds from 0-sock_stream.
	let fd_net_bottom = [&sock_stateless, &sock_nat4, &sock_nat6, &sock_stream]
		.map(|s| s.as_raw_fd() as u32 + 1)
		.into_iter()
		.max()
		.unwrap();
	let fd_net_hosts = fd_net_bottom..=fd_net.hostmask().to_bits();

	sock_nat4.set_reuse_port(true)?;
	sock_nat6.set_reuse_port(true)?;
	sock_nat6.set_only_v6(true)?;
	sock_stream.set_only_v6(false)?;
	sock_stream.set_reuse_address(true)?;
	sock_stream.set_reuse_port(true)?;

	Ipv4PacketInfo.set(&sock_stateless, &true)?;
	Ipv4PacketInfo.set(&sock_nat4, &true)?;
	Ipv6RecvPacketInfo.set(&sock_nat6, &true)?; // Hopefully with dual-stack this also includes ipv4 packets?

	sock_stateless.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8743).into())?;
	sock_nat4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3478).into())?;
	sock_nat6.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3478, 0, 0).into())?;
	sock_stream.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3478, 0, 0).into())?;

	tun.set_nonblocking(true)?;
	sock_stateless.set_nonblocking(true)?;
	sock_nat4.set_nonblocking(true)?;
	sock_nat6.set_nonblocking(true)?;
	sock_stream.set_nonblocking(true)?;

	sock_stream.listen(10)?;

	fn register(poll: &Poll, fd: RawFd) -> Result<()> {
		let token = Token(fd as usize);
		poll.registry()
			.register(&mut SourceFd(&fd), token, Interest::READABLE)?;
		Ok(())
	}
	register(&poll, sock_netlink.as_raw_fd())?;
	let netlink_token = Token(sock_netlink.as_raw_fd() as usize);
	register(&poll, tun.as_raw_fd())?;
	let tun_token = Token(tun.as_raw_fd() as usize);
	register(&poll, sock_stateless.as_raw_fd())?;
	register(&poll, sock_nat4.as_raw_fd())?;
	register(&poll, sock_nat6.as_raw_fd())?;
	register(&poll, sock_stream.as_raw_fd())?;
	let accept_token = Token(sock_stream.as_raw_fd() as usize);

	let mut buffer = vec![0; 65536].into_boxed_slice();
	let mut nl_buffer = vec![0; 1024].into_boxed_slice();
	let mut tun_buffer = vec![0; 65536].into_boxed_slice();
	let clients = Clients {
		nat4: &sock_nat4,
		nat6: &sock_nat6,
		fd_net_hosts: fd_net_hosts.clone(),
	};

	loop {
		let mut do_accept = false;
		'event: for e in events.into_iter() {
			if e.token() == tun_token {
				tun_packets(&tun, net, &clients, &mut tun_buffer, &mut buffer)?;
				continue;
			}
			if e.token() == accept_token {
				do_accept = true;
				continue;
			}
			if e.token() == netlink_token {
				conntrack_replies(&sock_netlink, &mut nl_buffer, &mut buffer, &mut pending)?;
				continue;
			}
			let fd = e.token().0 as RawFd;
			let is_tcp = fd_net_hosts.contains(&(fd as u32));

			let mut do_dispose = e.is_error() || e.is_read_closed() || e.is_write_closed();
			loop {
				// SAFETY: Always perform at least one syscall to check for closed sockets (EBADF) before double closing in do_dispose
				let mut iov = [IoSliceMut::new(&mut buffer)];
				// Responses have to come from the same IP that the request was sent to
				let mut control = cmsg_space!(in6_pktinfo, in_pktinfo);
				let received_msg = match recvmsg::<SockaddrStorage>(
					fd,
					&mut iov,
					Some(&mut control),
					if is_tcp {
						MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK
					} else {
						MsgFlags::MSG_DONTWAIT
					},
				) {
					// SAFETY: Detect already closed sockets
					Err(Errno::EBADF) => continue 'event,
					Err(Errno::EWOULDBLOCK) => break,
					Err(_) => {
						if is_tcp {
							do_dispose = true;
						}
						break;
					}
					// Too short for STUN: partially received TCP -> wait, UDP -> skip/drop.
					// (Bad data left in the buffer from a previous read must not be parsed: it could close unrelated tcp streams.)
					// Breaking out of a UDP socket's loop would strand the rest of its queue (mio is edge triggered).
					Ok(RecvMsg { bytes: ..20, .. }) => {
						if is_tcp {
							break;
						} else {
							continue;
						}
					}
					Ok(v) => v,
				};
				let RecvMsg {
					bytes: available,
					address,
					flags: _, // TODO: Do I need this?
					..
				} = received_msg;

				// For UDP clients, send the response via the same local IP they used to contact us
				let is_stateless = fd == sock_stateless.as_raw_fd();
				let local_port = if is_stateless { 8743 } else { 3478 };
				let pktinfo = received_msg.cmsgs()?.find_map(|cmsg| match cmsg {
					ControlMessageOwned::Ipv4PacketInfo(pi) => Some(PktInfo::V4(pi)),
					ControlMessageOwned::Ipv6PacketInfo(pi) => Some(PktInfo::V6(pi)),
					_ => {
						warn!("Unused control message {cmsg:?}");
						None
					}
				});
				let receiver = pktinfo.map(|pi| SocketAddr::new(pi.ip(), local_port));

				// Reconstitute the peer address (nix always returns one; for TCP it is empty)
				let address = address.expect("recvmsg returns an address");
				let sender = if is_tcp {
					getpeername::<SockaddrStorage>(fd)
						.ok()
						.as_ref()
						.and_then(SockaddrStorage::as_sockaddr_in6)
						.cloned()
						.map(Into::into)
						.map(SocketAddr::V6)
				} else {
					Option::xor(
						address
							.as_sockaddr_in()
							.cloned()
							.map(Into::into)
							.map(SocketAddr::V4),
						address
							.as_sockaddr_in6()
							.cloned()
							.map(Into::into)
							.map(SocketAddr::V6),
					)
				};

				let Some(sender) = sender else {
					warn!("Failed to reconstitute sender for {fd} {address}");
					do_dispose = true;
					if is_tcp { break } else { continue }
				};
				let relayed = relayed_addr(net, is_tcp.then_some(fd), sender);

				let buffer_length = buffer.len();
				let msg = match Stun::try_mut_from_bytes(&mut buffer) {
					Err(stun::zerocopy::ConvertError::Validity(v)) => {
						info!("Stun message invalid {v}");
						do_dispose = true;
						if is_tcp { break } else { continue }
					}
					Err(e) => panic!("{e:?}"),
					Ok(v) => v,
				};

				let frame_length = msg.frame_length();
				// Frames which exceed our buffer
				if frame_length > buffer_length {
					do_dispose = true;
					if is_tcp { break } else { continue }
				}
				// Frames which are not fully received
				if frame_length > available {
					// Partially received TCP -> wait, UDP -> skip/drop
					if is_tcp { break } else { continue }
				}
				// Consume the frame
				if is_tcp {
					consume(fd, frame_length)?;
				}

				info!("STUN: {fd} {:?} {:?} {sender:?}", msg.typ, msg.id);
				let Class::Req(method) = msg.typ else {
					info!("Dropping non-request message");
					continue;
				};
				if method == Request::Recv {
					continue;
				}

				// Message handling state (updated while parsing attributes)
				let mut error: Option<(ErrCode, String)> = None;
				let mut unknown_attributes = Vec::new();
				let mut authkey: Option<Hmac<Sha1>> = None;
				let mut integrity = false;
				let mut lifetime = 240;
				let mut peer: Option<SocketAddr> = None;
				let mut data: Option<&[u8]> = None;

				for (prefix, attr) in msg.into_iter() {
					match attr.typ {
						known::REQUESTED_TRANSPORT => {
							let Ok(_) = RequestedTransport::try_read_from_bytes(&attr.value) else {
								error = Some((
									ClientErr::UnsupportedTransportProtocol.into(),
									format!(""),
								));
								continue;
							};
						}
						known::MESSAGE_INTEGRITY_SHA1 => {
							if let Some(authkey) = &authkey {
								let mut check = authkey.clone();
								prefix.reduce_over_prefix(|chunk| check.update(chunk));
								integrity = check.finalize_fixed().0 == attr.value;
							}
							break;
						}
						known::USERNAME => match str::from_utf8(&attr.value) {
							Err(e) => {
								error = Some((ClientErr::BadRequest.into(), format!("{e}")));
							}
							Ok(v) => {
								// Accepts any username as long as the credential==password and realm==none
								let mut hash = md5::Context::new();
								hash.consume(v);
								hash.consume(":none:password");
								let hash = hash.finalize();
								authkey = Some(Hmac::new_from_slice(&hash.0)?)
							}
						},
						known::XOR_PEER_ADDRESS => match attr.xor_address(&prefix.id) {
							None => {
								error = Some((ClientErr::BadRequest.into(), "Bad peer".into()));
							}
							v => peer = v,
						},
						known::DATA => data = Some(&attr.value),
						known::REALM => {}
						known::NONCE => {
							// TODO: Proper nonce handling
						}
						known::LIFETIME => match U32::read_from_bytes(&attr.value) {
							Err(e) => {
								error = Some((ClientErr::BadRequest.into(), format!("{e}")));
							}
							Ok(v) => lifetime = u32::min(lifetime, v.get()),
						},
						_ if attr.is_comprehension_required() => {
							unknown_attributes.push(attr.typ);
							warn!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value);
						}
						_ => {
							info!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value);
						}
					}
				}
				// Unknown Attributes supercede any other errors I guess
				if !unknown_attributes.is_empty() {
					error = Some((ClientErr::UnknownAttribute.into(), format!("")));
				}

				// Relay Send indications out of the TUN, from the client's relayed address
				if method == Request::Send {
					let peer = match (&error, peer, data) {
						(None, Some(SocketAddr::V6(peer)), Some(_))
							if peer.ip().to_ipv4_mapped().is_none() =>
						{
							peer
						}
						_ => {
							debug!(
								"Dropping Send: {error:?} peer {peer:?} (only IPv6 peers are relayed)"
							);
							continue;
						}
					};
					relay_out(&tun, &mut tun_buffer, relayed, peer, data.unwrap());
					continue;
				}

				// TODO: return 401/403/441 if attributes are missing
				match method {
					_ if error.is_some() => {}

					Request::Bind => {
						msg.clear();
						msg.typ = method.success().into();
						msg.append()
							.put_typ(known::XOR_MAPPED_ADDRESS)
							.put_xor_address(sender);
					}
					// No username = 401
					_ if authkey.is_none() => {
						msg.typ = method.failure().into();
						msg.clear();
						fmt::write(
							msg.append()
								.put_typ(known::ERROR_CODE)
								.put_errorcode(ClientErr::Unauthenticated),
							format_args!(""),
						)?;
						msg.append().put_typ(known::REALM).put_slice(b"none");
						msg.append().put_typ(known::NONCE).put_slice(b"none"); // TODO: Proper nonce generation
					}
					// Bad integrity = 403
					_ if !integrity => error = Some((ClientErr::Forbidden.into(), format!(""))),
					Request::Allocate => {
						let relayed = SocketAddr::V6(relayed);
						match (receiver, pktinfo) {
							// NAT'd UDP: the sender is our SNAT address, so recover the client's real one from conntrack and respond later
							(Some(receiver), Some(pktinfo)) if !is_stateless => {
								if pending.len() >= MAX_PENDING {
									warn!("Too many pending conntrack lookups, dropping Allocate");
									continue;
								}
								let entry = pending.vacant_entry();
								// Conntrack's reply direction runs from us back to the SNAT address
								let tuple = Tuple {
									proto: nix::libc::IPPROTO_UDP as u8,
									src: receiver,
									dst: sender,
								};
								let seq = entry.key() as u32;
								if let Err(e) =
									conntrack_get(&sock_netlink, &mut nl_buffer, seq, &tuple)
								{
									warn!("Conntrack lookup failed to send: {e}");
									continue;
								}
								entry.insert(PendingAllocate {
									fd,
									id: msg.id,
									peer: address,
									pktinfo,
									tuple,
									relayed,
									lifetime,
									authkey: authkey.take().expect("checked above"),
								});
								continue;
							}
							// TCP / stateless: the sender is the client
							_ => allocate_success(msg, sender, relayed, lifetime),
						}
					}
					// Stateless: allocations live as long as the client's conntrack entry, so just echo the lifetime (0 = deallocate)
					Request::Refresh => {
						msg.clear();
						msg.typ = method.success().into();
						msg.append().put_typ(known::LIFETIME).put_u32(lifetime);
					}
					// Permissions aren't enforced: just check the peer is relayable
					Request::AddPermission => match peer {
						Some(SocketAddr::V6(peer)) if peer.ip().to_ipv4_mapped().is_none() => {
							msg.clear();
							msg.typ = method.success().into();
						}
						Some(_) => {
							error =
								Some((ClientErr::PeerAddressFamilyMismatch.into(), String::new()))
						}
						None => error = Some((ClientErr::BadRequest.into(), "No peer".into())),
					},
					// Channels would need per-client state. A 438 without a NONCE can't be retried, so Chrome stops binding
					// channels and keeps using Send/Data indications (without pruning the connection).
					Request::AssignChannel => {
						error = Some((ClientErr::StaleNonce.into(), String::new()))
					}
					_ => continue,
				}

				// Report errors
				if let Some((code, reason)) = error {
					info!("Message handling returned error {code:?} {reason}");
					if method.is_indication() {
						continue;
					}
					msg.clear();
					msg.typ = method.failure().into();
					std::fmt::write(
						msg.append().put_typ(known::ERROR_CODE).put_errorcode(code),
						format_args!("{reason}"),
					)?;
					if !unknown_attributes.is_empty() {
						msg.append()
							.put_typ(known::UNKNOWN_ATTRIBUTES)
							.put_slice(unknown_attributes.as_bytes());
					}
				}

				// Append message integrity if the request also was hmac'd
				if let (Some(authkey), true) = (authkey, integrity) {
					msg.append().put_integrity_sha1(authkey);
				}

				// Send the response
				let frame_length = msg.frame_length();
				if let Err(e) = send_response(
					fd,
					&buffer[..frame_length],
					pktinfo.as_ref(),
					Some(&address),
				) {
					info!("sendmsg error {e}");
					do_dispose = true;
				}
			}

			if is_tcp && do_dispose {
				// SAFETY: We've checked that the socket is alive (not EBADF) so we just close/Drop.  If this is a problem, then just call close manually and check for errors.
				info!("Closing stream");
				poll.registry().deregister(&mut SourceFd(&fd))?;
				unsafe { OwnedFd::from_raw_fd(fd) };
			}
		}
		if do_accept {
			loop {
				let (stream, address) = match sock_stream.accept() {
					Err(e) if e.kind() == ErrorKind::Interrupted => continue,
					Err(e) if e.kind() == ErrorKind::WouldBlock => break,
					Err(e) if e.kind() == ErrorKind::ConnectionAborted => continue,
					Err(e) => {
						warn!("{e} during tcp accept");
						break;
					}
					Ok(v) => v,
				};
				let fd = stream.as_raw_fd();
				if !fd_net_hosts.contains(&(fd as u32)) {
					error!(
						"{fd} is not within our fd network! Dropping connection from {address:?}"
					);
					continue;
				}
				if let Err(e) = stream.set_tcp_nodelay(true) {
					warn!("{e} during tcp_nodelay");
					continue;
				}
				if let Err(e) = register(&poll, fd) {
					error!("{e} during stream poll registration.");
					continue;
				};
				// Leak the fd now that we've registered it
				let _ = stream.into_raw_fd();
			}
		}
		match poll.poll(&mut events, None) {
			Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
				continue;
			}
			v => v?,
		}
	}
}
