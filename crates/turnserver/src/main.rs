mod packet;
mod udp;

use std::{
	fmt,
	io::{ErrorKind, IoSliceMut, Write},
	mem::take,
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
	ops::RangeInclusive,
	os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
	process::{Command, Stdio},
	ptr::null_mut,
	str::FromStr,
	time::{Duration, Instant},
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
	errno::Errno,
	libc,
	sys::socket::{GetSockOpt, SockaddrStorage, getpeername, sockopt::SndBuf},
};
use packet::Packet;
use quinn_udp::{RecvMeta, UdpSocketState};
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
	zerocopy::{ConvertError, FromBytes, IntoBytes, TryFromBytes, network_endian::U32},
};
use tracing::{debug, error, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};
use udp::{Outbox, SockErr};

// ioctl to read how much data is unacked
nix::ioctl_read_bad!(ioctl_tiocoutq, libc::TIOCOUTQ, std::ffi::c_int);

/// Where rules.nft SNATs incoming :3478 UDP: v4 clients into 198.18.0.0/16, v6 clients into ::6666:198.19.0.0/112.
/// Relayed addresses carry these (or a TCP fd) in their low 32 bits. Keep in sync with rules.nft.
const SNAT4: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 16);
const SNAT6: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 19, 0, 0), 16);
const SNAT6_PREFIX: u128 = 0x6666 << 32;

/// Cap on outstanding conntrack lookups. Allocates beyond this are dropped (the client will retransmit).
const MAX_PENDING: usize = 1024;
/// Receive and work buffers: room for any UDP datagram, GRO batch or STUN frame
const BUFFER: usize = 65536;
/// What a Data indication adds in front of a relayed payload: STUN header, XOR-PEER-ADDRESS (IPv6), DATA header
const DATA_OVERHEAD: usize = 20 + 24 + 4;
/// What the relayed leg adds: IPv6 and UDP headers
const RELAY_OVERHEAD: usize = 40 + 8;
/// Largest payload we'll put in a Data indication
const MAX_DATA: usize = Stun::MAX_LENGTH as usize - DATA_OVERHEAD;
/// ICMPv6 errors we generate per second (RFC 4443 §2.4 requires a limit)
const ICMP_PER_SECOND: u32 = 100;

/// The UDP sockets, by index into `Server::udp`: 0.0.0.0:8743 (no NAT), 0.0.0.0:3478, [::]:3478 (v6 only)
const STATELESS: usize = 0;
const NAT4: usize = 1;
const NAT6: usize = 2;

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

/// Where a frame came from, and so where its response goes
#[derive(Debug, Clone, Copy)]
enum Via {
	/// One of the UDP sockets, received on local address `local`
	Udp {
		sock: usize,
		local: IpAddr,
	},
	Tcp(RawFd),
}

/// Where a client's relayed traffic is delivered
#[derive(Debug, Clone, Copy)]
enum Client {
	Udp { sock: usize, addr: SocketAddr },
	Tcp(RawFd),
}

/// A UDP Allocate waiting on the conntrack lookup of its pre-SNAT source address. Keyed in the slab by the netlink seq.
struct PendingAllocate {
	sock: usize,
	local: IpAddr,
	sender: SocketAddr,
	id: Txid,
	/// The reply tuple we asked conntrack about: replies that don't match it are stale
	tuple: Tuple,
	relayed: SocketAddrV6,
	lifetime: u32,
	authkey: Hmac<Sha1>,
}

struct UdpSock {
	socket: Socket,
	state: UdpSocketState,
	port: u16,
	out: Outbox,
}

/// What went wrong delivering a Data indication to a client, as reported by its socket's error queue
#[derive(Debug, Clone, Copy)]
enum ClientError {
	/// The path MTU (of the client's IP version)
	TooBig(u32),
	/// An ICMPv6 Destination Unreachable code
	Unreachable(u8),
}
impl ClientError {
	fn classify(err: &SockErr) -> Option<Self> {
		const ICMP: u8 = libc::SO_EE_ORIGIN_ICMP;
		const ICMP6: u8 = libc::SO_EE_ORIGIN_ICMP6;
		Some(match (err.origin, err.typ, err.code) {
			(ICMP, 3, 4) | (ICMP6, packet::ICMP6_PACKET_TOO_BIG, _) => Self::TooBig(err.info),
			(ICMP6, packet::ICMP6_DST_UNREACH, code) => Self::Unreachable(code),
			(ICMP, 3, 3) => Self::Unreachable(4), // Port unreachable
			(ICMP, 3, 9 | 10 | 13) => Self::Unreachable(1), // Administratively prohibited
			(ICMP, 3, _) => Self::Unreachable(3), // Address unreachable
			_ => return None,
		})
	}
}

/// Simple fixed-window rate limit
struct RateLimit {
	window: Instant,
	count: u32,
}
impl RateLimit {
	fn allow(&mut self) -> bool {
		let now = Instant::now();
		if now.duration_since(self.window) >= Duration::from_secs(1) {
			self.window = now;
			self.count = 0;
		}
		self.count += 1;
		self.count <= ICMP_PER_SECOND
	}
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

/// What a Data indication carries
enum Body<'a> {
	Data(&'a [u8]),
	/// RFC 8656 §18.13
	Icmp {
		typ: u8,
		code: u8,
		info: u32,
	},
}

/// Build a Data indication from `peer` in `buf`, returning its length
fn data_indication(buf: &mut [u8], peer: SocketAddrV6, body: Body) -> Result<usize> {
	buf[..2].copy_from_slice(Class::from(Request::Recv).as_bytes());
	buf[4..20].copy_from_slice(random_txid()?.as_bytes());
	let msg = Stun::try_mut_from_bytes(buf).expect("valid STUN header");
	msg.clear();
	msg.append()
		.put_typ(known::XOR_PEER_ADDRESS)
		.put_xor_address(peer.into());
	match body {
		Body::Data(data) => msg.append().put_typ(known::DATA).put_slice(data),
		Body::Icmp { typ, code, info } => {
			let mut attr = msg.append();
			attr.put_typ(known::ICMP).put_slice(&[0, 0, typ, code]);
			attr.put_u32(info);
		}
	}
	Ok(msg.frame_length())
}

/// Recover (peer, payload length, the payload bytes present) from a Data indication we sent, possibly truncated (as
/// quoted in an ICMP error). Relies on our layout: XOR-PEER-ADDRESS (IPv6) first, then DATA.
fn parse_data_indication(bytes: &[u8]) -> Option<(SocketAddrV6, usize, &[u8])> {
	let header = bytes.first_chunk::<DATA_OVERHEAD>()?;
	let attr = |at: usize| {
		(
			u16::from_ne_bytes([header[at], header[at + 1]]),
			u16::from_be_bytes([header[at + 2], header[at + 3]]) as usize,
		)
	};
	if header[..2] != *Class::from(Request::Recv).as_bytes()
		|| header[4..8] != 0x2112_A442_u32.to_be_bytes()
		|| attr(20) != (known::XOR_PEER_ADDRESS, 20)
		|| header[25] != 0x02
		|| attr(44).0 != known::DATA
	{
		return None;
	}
	// XOR with the magic cookie and transaction ID (header[4..20])
	let port = u16::from_be_bytes([header[26] ^ header[4], header[27] ^ header[5]]);
	let ip: [u8; 16] = std::array::from_fn(|i| header[28 + i] ^ header[4 + i]);
	let len = attr(44).1;
	let part = &bytes[DATA_OVERHEAD..bytes.len().min(DATA_OVERHEAD + len)];
	Some((
		SocketAddrV6::new(Ipv6Addr::from_octets(ip), port, 0, 0),
		len,
		part,
	))
}

/// Send a STUN frame on a TCP stream. Frames that would fill more than half the send buffer are dropped.
/// Errors mean the stream should be closed.
fn send_stream(fd: RawFd, frame: &[u8]) -> Result<(), Errno> {
	let buffer_size = SndBuf.get(&unsafe { BorrowedFd::borrow_raw(fd) })?;
	let mut waiting = 0;
	assert_eq!(
		unsafe { ioctl_tiocoutq(fd, &mut waiting) }?,
		0,
		"TIOCOUTQ returned non-zero"
	);
	assert!(waiting >= 0, "Negative queue consumption?");
	if waiting as usize + frame.len() > buffer_size / 2 {
		info!("Dropping frame due to TCP queueing");
		return Ok(());
	}
	let mut start = 0;
	while start < frame.len() {
		let rest = &frame[start..];
		// MSG_NOSIGNAL: a closed stream returns EPIPE instead of raising SIGPIPE (which stops the process under a debugger)
		let ret = unsafe {
			libc::send(
				fd,
				rest.as_ptr().cast(),
				rest.len(),
				libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
			)
		};
		match Errno::result(ret) {
			Err(Errno::EINTR | Errno::EAGAIN) => continue,
			Err(e) => return Err(e),
			Ok(n) => start += n as usize,
		}
	}
	Ok(())
}

/// Respond to a frame the way it came
fn reply(udp: &mut [UdpSock; 3], via: Via, dst: SocketAddr, frame: &[u8]) -> Result<(), Errno> {
	match via {
		Via::Udp { sock, local } => {
			udp[sock].out.push(frame, dst, Some(local), 0);
			Ok(())
		}
		Via::Tcp(fd) => send_stream(fd, frame),
	}
}

/// Send relayed traffic to a client
fn deliver(udp: &mut [UdpSock; 3], client: Client, frame: &[u8], ecn: u8) {
	match client {
		Client::Udp { sock, addr } => udp[sock].out.push(frame, addr, None, ecn),
		Client::Tcp(fd) => {
			if let Err(e) = send_stream(fd, frame) {
				debug!("Failed to deliver to stream {fd}: {e}");
			}
		}
	}
}

/// Relay a datagram from a client's relayed address out of the TUN, carrying the client's ECN codepoint
fn relay_out(
	tun: &tun_rs::SyncDevice,
	buf: &mut [u8],
	relayed: SocketAddrV6,
	peer: SocketAddrV6,
	ecn: u8,
	data: &[u8],
) {
	let Some(len) = packet::write_udp6(buf, relayed, peer, ecn & 0b11, data) else {
		debug!("Dropping oversized datagram for {peer}");
		return;
	};
	tun_send(tun, &buf[..len]);
}

fn tun_send(tun: &tun_rs::SyncDevice, packet: &[u8]) {
	match tun.send(packet) {
		Ok(_) => {}
		Err(e) if e.kind() == ErrorKind::WouldBlock => debug!("TUN full, dropping packet"),
		Err(e) => warn!("TUN send failed: {e}"),
	}
}

/// Discard `len` bytes that were peeked from a TCP stream
fn consume(fd: RawFd, len: usize) -> Result<(), Errno> {
	let mut remaining = len;
	while remaining > 0 {
		let ret = unsafe { libc::recv(fd, null_mut(), remaining, libc::MSG_TRUNC) };
		remaining = remaining.saturating_sub(Errno::result(ret)? as usize);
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
	let ret = unsafe { libc::getrandom(id.as_mut_ptr().cast(), id.len(), 0) };
	if Errno::result(ret)? as usize != id.len() {
		return Err(eyre!("Short getrandom"));
	}
	Ok(Txid::Magic(id))
}

/// Everything but the poller and the receive buffers
struct Server {
	net: Ipv6Net,
	fd_net_hosts: RangeInclusive<u32>,
	udp: [UdpSock; 3],
	tun: tun_rs::SyncDevice,
	netlink: Netlink,
	pending: Slab<PendingAllocate>,
	/// Each frame is copied here, and its response built in its place (so it can outgrow the request)
	work: Box<[u8]>,
	/// Packets written to the TUN
	tun_out: Box<[u8]>,
	/// Datagrams quoted by error queue entries
	quoted: Box<[u8]>,
	nl_buffer: Box<[u8]>,
	icmp_limit: RateLimit,
}

impl Server {
	/// Map a relayed address back to its client
	fn resolve(&self, relayed: SocketAddrV6) -> Option<Client> {
		if !self.net.contains(relayed.ip()) {
			return None;
		}
		let host = Ipv4Addr::from_bits(relayed.ip().to_bits() as u32);
		if self.fd_net_hosts.contains(&host.to_bits()) {
			Some(Client::Tcp(host.to_bits() as RawFd))
		} else if SNAT4.contains(&host) {
			let addr = SocketAddrV4::new(host, relayed.port()).into();
			Some(Client::Udp { sock: NAT4, addr })
		} else if SNAT6.contains(&host) {
			let ip = Ipv6Addr::from_bits(SNAT6_PREFIX | host.to_bits() as u128);
			let addr = SocketAddrV6::new(ip, relayed.port(), 0, 0).into();
			Some(Client::Udp { sock: NAT6, addr })
		} else {
			None
		}
	}

	/// Send everything queued on the UDP sockets
	fn flush(&mut self) -> Result<()> {
		for sock in 0..self.udp.len() {
			if self.udp[sock].out.len() == 0 {
				continue;
			}
			let fd = self.udp[sock].socket.as_raw_fd();
			let mut oversized = Vec::new();
			self.udp[sock].out.flush(fd, |frame, dst, e| match e {
				Errno::EMSGSIZE => oversized.push((frame.to_vec(), dst)),
				e => debug!("Dropping datagram to {dst}: {e}"),
			});
			if !oversized.is_empty() {
				self.drain_errors(sock, &oversized)?;
			}
		}
		Ok(())
	}

	/// Handle a UDP socket's error queue. `oversized` are datagrams that just failed with EMSGSIZE: their MTUs are
	/// in the queue's local errors, which (unlike ICMP errors) don't quote the datagram.
	fn drain_errors(&mut self, sock: usize, oversized: &[(Vec<u8>, SocketAddr)]) -> Result<()> {
		let fd = self.udp[sock].socket.as_raw_fd();
		let mut oversized = oversized.iter();
		let mut quoted = take(&mut self.quoted);
		let result = loop {
			let err = match udp::recv_err(fd, &mut quoted) {
				Ok(Some(err)) => err,
				Ok(None) => break Ok(()),
				Err(e) => break Err(e),
			};
			debug!("Error queue: {err:?}");
			if err.origin == libc::SO_EE_ORIGIN_LOCAL && err.errno == libc::EMSGSIZE as u32 {
				if let Some((frame, dst)) = oversized.next() {
					self.client_error(ClientError::TooBig(err.info), *dst, frame);
				}
			} else if let (Some(kind), Some(dst)) = (ClientError::classify(&err), err.dst) {
				self.client_error(kind, dst, &quoted[..err.len]);
			}
		};
		self.quoted = quoted;
		Ok(result?)
	}

	/// A datagram to client `dst` failed: if it was relayed traffic, tell the peer with an ICMPv6 error from the
	/// relayed address, quoting the peer's datagram as rebuilt from the Data indication
	fn client_error(&mut self, kind: ClientError, dst: SocketAddr, datagram: &[u8]) {
		let Some((peer, total, part)) = parse_data_indication(datagram) else {
			return;
		};
		let relayed = relayed_addr(self.net, None, dst);
		if !matches!(self.resolve(relayed), Some(Client::Udp { addr, .. }) if addr == dst) {
			return;
		}
		let (typ, code, info) = match kind {
			ClientError::TooBig(mtu) => {
				// The largest payload whose Data indication fits the client's path, as a relayed IPv6 packet size
				let ip_header = if dst.is_ipv4() { 20 } else { 40 };
				let payload = (mtu as usize).saturating_sub(ip_header + 8 + DATA_OVERHEAD) & !3;
				let mtu = (payload + RELAY_OVERHEAD).max(packet::IPV6_MIN_MTU);
				(packet::ICMP6_PACKET_TOO_BIG, 0, mtu as u32)
			}
			ClientError::Unreachable(code) => (packet::ICMP6_DST_UNREACH, code, 0),
		};
		if !self.icmp_limit.allow() {
			debug!("ICMP rate limit: not telling {peer} about {kind:?}");
			return;
		}
		debug!("Telling {peer} that {relayed} is {kind:?}");
		let Some(len) = packet::write_icmp6_udp_error(
			&mut self.tun_out,
			relayed.ip(),
			typ,
			code,
			info,
			peer,
			relayed,
			total,
			part,
		) else {
			return;
		};
		tun_send(&self.tun, &self.tun_out[..len]);
	}

	/// Drain a UDP socket: each recvmmsg buffer holds one datagram, or several of `stride` bytes (GRO)
	fn on_udp(&mut self, sock: usize, bufs: &mut [Box<[u8]>], meta: &mut [RecvMeta]) -> Result<()> {
		loop {
			let mut slices: Vec<_> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
			let u = &self.udp[sock];
			let count = match u.state.recv((&u.socket).into(), &mut slices, meta) {
				Ok(n) => n,
				Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
				Err(e) if e.kind() == ErrorKind::Interrupted => continue,
				// A pending ICMP error is reported (and cleared) by the next receive: the details are in the error queue
				Err(e) => {
					debug!("UDP receive error {e}");
					self.drain_errors(sock, &[])?;
					continue;
				}
			};
			drop(slices);
			for (buf, m) in bufs.iter().zip(&meta[..count]) {
				let Some(local) = m.dst_ip else {
					warn!("Datagram from {} without its destination address", m.addr);
					continue;
				};
				let via = Via::Udp { sock, local };
				let ecn = m.ecn.map_or(0, |e| e as u8);
				for datagram in buf[..m.len].chunks(m.stride.max(1)) {
					if datagram.len() < 20 {
						continue;
					}
					self.work[..datagram.len()].copy_from_slice(datagram);
					self.handle_frame(via, m.addr, ecn, datagram.len())?;
				}
			}
			self.flush()?;
		}
	}

	/// Drain a TCP stream: peek, handle every complete frame, then discard them all at once.
	/// Returns whether to close it.
	fn on_tcp(&mut self, fd: RawFd, buf: &mut [u8], hangup: bool) -> Result<bool> {
		let mut close = hangup;
		loop {
			let ret = unsafe {
				libc::recv(
					fd,
					buf.as_mut_ptr().cast(),
					buf.len(),
					libc::MSG_PEEK | libc::MSG_DONTWAIT,
				)
			};
			let available = match Errno::result(ret) {
				// SAFETY: a closed fd must not be closed again
				Err(Errno::EBADF) => return Ok(false),
				Err(Errno::EAGAIN) => break,
				Err(Errno::EINTR) => continue,
				Err(_) | Ok(0) => {
					close = true;
					break;
				}
				Ok(n) => n as usize,
			};
			let Some(sender) = getpeername::<SockaddrStorage>(fd)
				.ok()
				.as_ref()
				.and_then(SockaddrStorage::as_sockaddr_in6)
				.map(|a| SocketAddr::V6((*a).into()))
			else {
				close = true;
				break;
			};

			let mut offset = 0;
			while let Some(header) = buf[offset..available].first_chunk::<20>() {
				let length = 20 + u16::from_be_bytes([header[2], header[3]]) as usize;
				if length > self.work.len() {
					close = true;
					break;
				}
				if offset + length > available {
					break; // Wait for the rest
				}
				self.work[..length].copy_from_slice(&buf[offset..offset + length]);
				offset += length;
				if self.handle_frame(Via::Tcp(fd), sender, 0, length)? {
					close = true;
					break;
				}
			}
			if offset > 0 && consume(fd, offset).is_err() {
				close = true;
			}
			if close || offset == 0 {
				break;
			}
		}
		Ok(close)
	}

	/// Handle the STUN frame in `work[..len]`. Returns whether to close the stream it came on (TCP).
	fn handle_frame(&mut self, via: Via, sender: SocketAddr, ecn: u8, len: usize) -> Result<bool> {
		let Server {
			net,
			udp,
			tun,
			tun_out,
			netlink,
			pending,
			work,
			nl_buffer,
			..
		} = self;
		let msg = match Stun::try_mut_from_bytes(&mut work[..]) {
			Err(ConvertError::Validity(v)) => {
				info!("Invalid STUN from {sender}: {v}");
				return Ok(true);
			}
			Err(e) => panic!("{e:?}"),
			Ok(v) => v,
		};
		if msg.frame_length() > len {
			debug!("Truncated or misaligned STUN frame from {sender}");
			return Ok(true);
		}

		debug!("STUN: {via:?} {:?} {:?} {sender}", msg.typ, msg.id);
		let Class::Req(method) = msg.typ else {
			info!("Dropping non-request message");
			return Ok(false);
		};
		if method == Request::Recv {
			return Ok(false);
		}
		let tcp_fd = match via {
			Via::Tcp(fd) => Some(fd),
			Via::Udp { .. } => None,
		};
		let relayed = relayed_addr(*net, tcp_fd, sender);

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
					if RequestedTransport::try_read_from_bytes(&attr.value).is_err() {
						error = Some((
							ClientErr::UnsupportedTransportProtocol.into(),
							String::new(),
						));
					}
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
					Err(e) => error = Some((ClientErr::BadRequest.into(), format!("{e}"))),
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
					None => error = Some((ClientErr::BadRequest.into(), "Bad peer".into())),
					v => peer = v,
				},
				known::DATA => data = Some(&attr.value),
				known::REALM => {}
				known::NONCE => {
					// TODO: Proper nonce handling
				}
				known::LIFETIME => match U32::read_from_bytes(&attr.value) {
					Err(e) => error = Some((ClientErr::BadRequest.into(), format!("{e}"))),
					Ok(v) => lifetime = u32::min(lifetime, v.get()),
				},
				_ if attr.is_comprehension_required() => {
					unknown_attributes.push(attr.typ);
					warn!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value);
				}
				_ => debug!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value),
			}
		}
		// Unknown Attributes supercede any other errors I guess
		if !unknown_attributes.is_empty() {
			error = Some((ClientErr::UnknownAttribute.into(), String::new()));
		}

		// Relay Send indications out of the TUN, from the client's relayed address
		if method == Request::Send {
			match (&error, peer, data) {
				(None, Some(SocketAddr::V6(peer)), Some(data))
					if peer.ip().to_ipv4_mapped().is_none() =>
				{
					relay_out(tun, tun_out, relayed, peer, ecn, data)
				}
				_ => debug!("Dropping Send: {error:?} peer {peer:?} (only IPv6 peers are relayed)"),
			}
			return Ok(false);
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
			_ if !integrity => error = Some((ClientErr::Forbidden.into(), String::new())),
			Request::Allocate => match via {
				// NAT'd UDP: the sender is our SNAT address, so recover the client's real one from conntrack and respond later
				Via::Udp { sock, local } if sock != STATELESS => {
					if pending.len() >= MAX_PENDING {
						warn!("Too many pending conntrack lookups, dropping Allocate");
						return Ok(false);
					}
					let entry = pending.vacant_entry();
					// Conntrack's reply direction runs from us back to the SNAT address
					let tuple = Tuple {
						proto: libc::IPPROTO_UDP as u8,
						src: SocketAddr::new(local, udp[sock].port),
						dst: sender,
					};
					if let Err(e) = conntrack_get(netlink, nl_buffer, entry.key() as u32, &tuple) {
						warn!("Conntrack lookup failed to send: {e}");
						return Ok(false);
					}
					entry.insert(PendingAllocate {
						sock,
						local,
						sender,
						id: msg.id,
						tuple,
						relayed,
						lifetime,
						authkey: authkey.take().expect("checked above"),
					});
					return Ok(false);
				}
				// TCP / stateless: the sender is the client
				_ => allocate_success(msg, sender, relayed.into(), lifetime),
			},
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
					error = Some((ClientErr::PeerAddressFamilyMismatch.into(), String::new()))
				}
				None => error = Some((ClientErr::BadRequest.into(), "No peer".into())),
			},
			// Channels would need per-client state. A 438 without a NONCE can't be retried, so Chrome stops binding
			// channels and keeps using Send/Data indications (without pruning the connection).
			Request::AssignChannel => error = Some((ClientErr::StaleNonce.into(), String::new())),
			_ => return Ok(false),
		}

		// Report errors
		if let Some((code, reason)) = error {
			info!("Message handling returned error {code:?} {reason}");
			if method.is_indication() {
				return Ok(false);
			}
			msg.clear();
			msg.typ = method.failure().into();
			fmt::write(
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

		let frame_length = msg.frame_length();
		if let Err(e) = reply(udp, via, sender, &work[..frame_length]) {
			info!("Send error {e}");
			return Ok(true);
		}
		Ok(false)
	}

	/// Drain the TUN: UDP datagrams and ICMPv6 errors for relayed addresses go to their clients as Data indications
	fn on_tun(&mut self, buf: &mut [u8]) -> Result<()> {
		loop {
			let received = match self.tun.recv(buf) {
				Ok(n) => n,
				Err(e) if e.kind() == ErrorKind::WouldBlock => break,
				Err(e) if e.kind() == ErrorKind::Interrupted => continue,
				Err(e) => return Err(e.into()),
			};
			let (relayed, peer, body, ecn) = match packet::parse(&buf[..received]) {
				Some(Packet::Udp {
					src,
					dst,
					tclass,
					payload,
				}) if payload.len() <= MAX_DATA => (dst, src, Body::Data(payload), tclass),
				// An error about a datagram we relayed: it quotes relayed -> peer
				Some(Packet::IcmpError {
					typ,
					code,
					info,
					src,
					dst,
				}) => {
					let info = if typ == packet::ICMP6_PACKET_TOO_BIG {
						info
					} else {
						0
					};
					(src, dst, Body::Icmp { typ, code, info }, 0)
				}
				_ => {
					debug!("Dropping unrelayable packet from the TUN");
					continue;
				}
			};
			let Some(client) = self.resolve(relayed) else {
				debug!("Dropping packet for unrelayed address {relayed}");
				continue;
			};
			let len = data_indication(&mut self.work, peer, body)?;
			deliver(&mut self.udp, client, &self.work[..len], ecn);
		}
		self.flush()
	}

	/// Drain the netlink socket, finishing the Allocates whose conntrack lookups have completed
	fn on_netlink(&mut self) -> Result<()> {
		loop {
			let received = match self.netlink.recv(&mut self.nl_buffer) {
				Ok(n) if n > self.nl_buffer.len() => {
					warn!("Netlink message with length {n} was truncated, skipping.");
					continue;
				}
				Ok(n) => n,
				Err(e) if e.kind() == ErrorKind::WouldBlock => break,
				Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
					// Replies were dropped, so some lookups will never complete. Clients retransmit.
					warn!(
						"Netlink overrun: forgetting {} pending allocations",
						self.pending.len()
					);
					self.pending.clear();
					continue;
				}
				Err(e) => return Err(e.into()),
			};

			let mut offset = 0;
			while let Ok(nlmsg) =
				nlmsghdr::<Netfilter>::ref_from_bytes(&self.nl_buffer[offset..received])
			{
				offset = offset.saturating_add(nlmsg.frame_length()).min(received);
				let key = nlmsg.seq.get() as usize;
				let Some(p) = self.pending.get(key) else {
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
				let p = self.pending.remove(key);
				let Some(mapped) = mapped else {
					warn!(
						"Conntrack response for {:?} is missing its original tuple",
						p.tuple
					);
					continue;
				};

				// Rebuild the response header: the request is long gone
				let work = &mut self.work;
				work[..2].copy_from_slice(Class::from(Request::Allocate.success()).as_bytes());
				work[4..20].copy_from_slice(p.id.as_bytes());
				let msg = Stun::try_mut_from_bytes(&mut work[..]).expect("valid STUN header");
				allocate_success(msg, mapped, p.relayed.into(), p.lifetime);
				msg.append().put_integrity_sha1(p.authkey);
				let len = msg.frame_length();
				self.udp[p.sock]
					.out
					.push(&self.work[..len], p.sender, Some(p.local), 0);
			}
		}
		self.flush()
	}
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
	tun.set_nonblocking(true)?;

	// Netlink socket to query conntrack
	let netlink = Netlink::new(libc::NETLINK_NETFILTER)?;
	netlink.set_nonblocking(true)?;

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

	sock_stateless.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8743).into())?;
	sock_nat4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3478).into())?;
	sock_nat6.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3478, 0, 0).into())?;
	sock_stream.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3478, 0, 0).into())?;
	sock_stream.set_nonblocking(true)?;
	sock_stream.listen(10)?;

	// quinn-udp sets up destination addresses (PKTINFO), ECN (RECVTOS / RECVTCLASS), GRO and PMTU probing (DF set,
	// cached PMTU ignored): the error queue (RECVERR) reports what goes wrong
	let udp_sock = |socket: Socket, port| -> Result<UdpSock> {
		socket.set_nonblocking(true)?;
		let state = UdpSocketState::new((&socket).into())?;
		state.enable_transport_errors((&socket).into())?;
		Ok(UdpSock {
			socket,
			state,
			port,
			out: Outbox::default(),
		})
	};
	let udp = [
		udp_sock(sock_stateless, 8743)?,
		udp_sock(sock_nat4, 3478)?,
		udp_sock(sock_nat6, 3478)?,
	];

	fn register(poll: &Poll, fd: RawFd) -> Result<()> {
		let token = Token(fd as usize);
		poll.registry()
			.register(&mut SourceFd(&fd), token, Interest::READABLE)?;
		Ok(())
	}
	register(&poll, netlink.as_raw_fd())?;
	let netlink_token = Token(netlink.as_raw_fd() as usize);
	register(&poll, tun.as_raw_fd())?;
	let tun_token = Token(tun.as_raw_fd() as usize);
	let udp_tokens = udp.each_ref().map(|u| Token(u.socket.as_raw_fd() as usize));
	for token in udp_tokens {
		register(&poll, token.0 as RawFd)?;
	}
	register(&poll, sock_stream.as_raw_fd())?;
	let accept_token = Token(sock_stream.as_raw_fd() as usize);

	let buffer = || vec![0; BUFFER].into_boxed_slice();
	let mut server = Server {
		net,
		fd_net_hosts: fd_net_hosts.clone(),
		udp,
		tun,
		netlink,
		pending: Slab::with_capacity(MAX_PENDING),
		work: buffer(),
		tun_out: buffer(),
		quoted: buffer(),
		nl_buffer: vec![0; 1024].into_boxed_slice(),
		icmp_limit: RateLimit {
			window: Instant::now(),
			count: 0,
		},
	};
	let mut rx: Vec<_> = (0..quinn_udp::BATCH_SIZE).map(|_| buffer()).collect();
	let mut meta = [RecvMeta::default(); quinn_udp::BATCH_SIZE];

	loop {
		let mut do_accept = false;
		for e in events.iter() {
			let token = e.token();
			if token == tun_token {
				server.on_tun(&mut rx[0])?;
			} else if token == accept_token {
				do_accept = true;
			} else if token == netlink_token {
				server.on_netlink()?;
			} else if let Some(sock) = udp_tokens.iter().position(|t| *t == token) {
				if e.is_error() {
					server.drain_errors(sock, &[])?;
				}
				server.on_udp(sock, &mut rx, &mut meta)?;
			} else {
				let fd = token.0 as RawFd;
				let hangup = e.is_error() || e.is_read_closed() || e.is_write_closed();
				if server.on_tcp(fd, &mut rx[0], hangup)? {
					// SAFETY: on_tcp has checked that the socket is alive (not EBADF) so we just close/Drop.  If this is a problem, then just call close manually and check for errors.
					info!("Closing stream");
					poll.registry().deregister(&mut SourceFd(&fd))?;
					unsafe { OwnedFd::from_raw_fd(fd) };
				}
			}
			server.flush()?;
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

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn data_indication_roundtrip() {
		let peer: SocketAddrV6 = "[2001:db8::7]:4321".parse().unwrap();
		let payload = [0xab; 333];
		let mut buf = vec![0u8; BUFFER];
		let len = data_indication(&mut buf, peer, Body::Data(&payload)).unwrap();
		assert_eq!(len, DATA_OVERHEAD + 336, "padded to 4 bytes");
		assert_eq!(
			parse_data_indication(&buf[..len]),
			Some((peer, payload.len(), &payload[..]))
		);
		// As quoted (truncated) in an ICMP error
		assert_eq!(
			parse_data_indication(&buf[..100]),
			Some((peer, payload.len(), &payload[..100 - DATA_OVERHEAD]))
		);
		// An ICMP Data indication carries no DATA
		let len = data_indication(
			&mut buf,
			peer,
			Body::Icmp {
				typ: 1,
				code: 4,
				info: 0,
			},
		)
		.unwrap();
		assert_eq!(parse_data_indication(&buf[..len]), None);
	}

	#[test]
	fn relayed_addresses_resolve_back() {
		let net: Ipv6Net = "2001:db8:0:0:1:2::/96".parse().unwrap();
		for sender in ["198.18.3.4:10000", "[::6666:198.19.5.6]:20000"] {
			let sender: SocketAddr = sender.parse().unwrap();
			let relayed = relayed_addr(net, None, sender);
			assert!(net.contains(relayed.ip()));
			let host = Ipv4Addr::from_bits(relayed.ip().to_bits() as u32);
			let back: SocketAddr = if SNAT4.contains(&host) {
				SocketAddrV4::new(host, relayed.port()).into()
			} else {
				SocketAddrV6::new(
					Ipv6Addr::from_bits(SNAT6_PREFIX | host.to_bits() as u128),
					relayed.port(),
					0,
					0,
				)
				.into()
			};
			assert_eq!(back, sender);
		}
	}
}
