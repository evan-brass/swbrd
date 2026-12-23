//! The server's state and the handlers of its events

use std::{
	io::{self, ErrorKind, IoSlice, IoSliceMut},
	mem::{take, zeroed},
	net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
	os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
	ptr::null_mut,
	time::{Duration, Instant},
};

use eyre::{Result, eyre};
use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
use ipnet::Ipv6Net;
use mio::{Interest, Registry, Token, unix::SourceFd};
use nix::{
	errno::Errno,
	libc,
	sys::socket::{GetSockOpt, SockaddrStorage, getpeername, sockopt::SndBuf},
};
use quinn_udp::{RecvMeta, UdpSocketState};
use sha1::Sha1;
use socket2::{SockRef, Socket};
use stun::{
	Class, Request, RequestedTransport, Stun, Txid,
	bytes::BufMut,
	channel,
	errcode::{
		ClientErr,
		ErrCode::{self},
		ServerErr,
	},
	known,
	zerocopy::{ConvertError, FromBytes, IntoBytes, TryFromBytes, network_endian::U32},
};
use tracing::{debug, info, warn};

use crate::{
	channels::{Binding, Channels},
	nonce::{self, Nonces},
	packet::{self, Packet, Vnet},
	table::{Kind, LIFETIME, Table},
	tun::{Run, Tun},
	udp::{self, Coalesce, Outbox, Route, SockErr},
};

// ioctl to read how much data is unacked
nix::ioctl_read_bad!(ioctl_tiocoutq, libc::TIOCOUTQ, std::ffi::c_int);

/// Receive buffers: room for any UDP datagram, GRO batch, STUN or ChannelData frame, or TUN packet, with its headers and
/// padding
pub const BUFFER: usize = 65536 + 64;
/// Room for any response: nothing in them is of the client's choosing, except for which attributes we don't know
const MAX_RESPONSE: usize = 128;
const MAX_UNKNOWN_ATTRIBUTES: usize = 8;
/// What a Data indication adds in front of a relayed payload: STUN header, XOR-PEER-ADDRESS (IPv6), DATA header
const DATA_OVERHEAD: usize = 20 + 24 + 4;
/// Largest payload we'll put in a Data indication
const MAX_DATA: usize = Stun::MAX_LENGTH as usize - DATA_OVERHEAD;
/// ICMPv6 errors we generate per second (RFC 4443 §2.4 requires a limit)
const ICMP_PER_SECOND: u32 = 100;
const REALM: &[u8] = b"none";

pub const TURN_PORT: u16 = 3478;
pub const STATELESS_PORT: u16 = 8743;

/// The unconnected UDP sockets, by index into `Server::wild`: 0.0.0.0:8743, 0.0.0.0:3478, [::]:3478 (v6 only)
const STATELESS: usize = 0;

/// Where a frame came from, and so where its response goes
#[derive(Debug, Clone, Copy)]
enum Via {
	/// An unconnected UDP socket, received on local address `local` of interface `ifindex`
	Wild {
		sock: usize,
		local: IpAddr,
		ifindex: u32,
	},
	/// A client's own socket
	Client(Kind, RawFd),
}

/// Where a client's relayed traffic is delivered
#[derive(Debug, Clone, Copy)]
enum Client {
	/// Sent from :8743
	Stateless(SocketAddr),
	Established(Kind, RawFd),
}

/// What handling a frame means for the client's own socket
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
	Continue,
	/// Not a message: there is no telling where the next one in a stream starts
	Malformed,
	/// The client is done
	Close,
}

/// What went wrong delivering relayed data to a client, as reported by sends or by the error queue of :8743
#[derive(Debug, Clone, Copy)]
enum ClientError {
	/// The path MTU (of the client's IP version)
	TooBig(u32),
	/// An ICMPv6 Destination Unreachable code
	Unreachable(u8),
}
impl ClientError {
	const NO_ROUTE: u8 = 0;
	const PROHIBITED: u8 = 1;
	const ADDRESS: u8 = 3;
	const PORT: u8 = 4;

	fn classify(err: &SockErr) -> Option<Self> {
		const ICMP: u8 = libc::SO_EE_ORIGIN_ICMP;
		const ICMP6: u8 = libc::SO_EE_ORIGIN_ICMP6;
		Some(match (err.origin, err.typ, err.code) {
			(ICMP, 3, 4) | (ICMP6, packet::ICMP6_PACKET_TOO_BIG, _) => Self::TooBig(err.info),
			(ICMP6, packet::ICMP6_DST_UNREACH, code) => Self::Unreachable(code),
			(ICMP, 3, 3) => Self::Unreachable(Self::PORT),
			(ICMP, 3, 9 | 10 | 13) => Self::Unreachable(Self::PROHIBITED),
			(ICMP, 3, 0 | 5 | 6 | 11) => Self::Unreachable(Self::NO_ROUTE), // The network, rather than the host
			(ICMP, 3, _) => Self::Unreachable(Self::ADDRESS),
			_ => return None,
		})
	}
}

/// Simple fixed-window rate limit
pub struct RateLimit {
	window: Instant,
	count: u32,
}
impl RateLimit {
	pub fn new() -> Self {
		Self {
			window: Instant::now(),
			count: 0,
		}
	}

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

/// Traffic waiting to be sent, borrowing its data from the receive buffers: `Server::flush` it before reusing them
#[derive(Default)]
struct Pending<'a> {
	outbox: Outbox<'a>,
	run: Run<'a>,
}

/// What peers send to clients
#[derive(Debug, Clone, Copy)]
enum Body<'a> {
	Data(&'a [u8]),
	/// RFC 8656 §18.13
	Icmp {
		typ: u8,
		code: u8,
		info: u32,
	},
}

/// Start a message without attributes in `buf`
fn start_message(buf: &mut [u8], class: Class, id: Txid) -> &mut Stun {
	buf[..2].copy_from_slice(class.as_bytes());
	buf[2..4].fill(0);
	buf[4..20].copy_from_slice(id.as_bytes());
	Stun::try_mut_from_bytes(buf).expect("a valid header")
}

/// The part of a Data indication in front of `len` bytes of data (and up to 3 of padding)
fn data_header(id: Txid, peer: SocketAddrV6, len: usize) -> [u8; DATA_OVERHEAD] {
	let mut header = [0; DATA_OVERHEAD];
	start_message(&mut header, Request::Recv.into(), id)
		.append()
		.put_typ(known::XOR_PEER_ADDRESS)
		.put_xor_address(peer.into());
	let length = DATA_OVERHEAD - 20 + len.next_multiple_of(4);
	header[2..4].copy_from_slice(&(length as u16).to_be_bytes());
	header[44..46].copy_from_slice(&known::DATA.to_ne_bytes());
	header[46..48].copy_from_slice(&(len as u16).to_be_bytes());
	header
}

/// A Data indication about an ICMP error
fn icmp_indication(id: Txid, peer: SocketAddrV6, typ: u8, code: u8, info: u32) -> [u8; 56] {
	let mut buf = [0; 56];
	let msg = start_message(&mut buf, Request::Recv.into(), id);
	msg.append()
		.put_typ(known::XOR_PEER_ADDRESS)
		.put_xor_address(peer.into());
	let mut attr = msg.append();
	attr.put_typ(known::ICMP).put_slice(&[0, 0, typ, code]);
	attr.put_u32(info);
	drop(attr);
	buf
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

/// Append an ERROR-CODE
fn put_error(msg: &mut Stun, code: ErrCode, reason: &str) {
	msg.append()
		.put_typ(known::ERROR_CODE)
		.put_errorcode(code)
		.put_slice(reason.as_bytes());
}

/// Send a frame on a TCP stream: a header, data, and `padding` (at most 3) zeros. Frames that would fill more than half
/// the send buffer are dropped. Errors mean the stream should be closed.
fn send_stream(fd: RawFd, header: &[u8], data: &[u8], padding: usize) -> Result<(), Errno> {
	let length = header.len() + data.len() + padding;
	let buffer_size = SndBuf.get(&unsafe { BorrowedFd::borrow_raw(fd) })?;
	let mut waiting = 0;
	assert_eq!(
		unsafe { ioctl_tiocoutq(fd, &mut waiting) }?,
		0,
		"TIOCOUTQ returned non-zero"
	);
	assert!(waiting >= 0, "Negative queue consumption?");
	if waiting as usize + length > buffer_size / 2 {
		info!("Dropping frame due to TCP queueing");
		return Ok(());
	}
	let mut slices = [header, data, &[0; 3][..padding]].map(IoSlice::new);
	let mut slices = &mut slices[..];
	let mut sent = 0;
	while sent < length {
		let mut hdr: libc::msghdr = unsafe { zeroed() };
		hdr.msg_iov = slices.as_mut_ptr().cast(); // IoSlice has the layout of an iovec
		hdr.msg_iovlen = slices.len() as _;
		// MSG_NOSIGNAL: a closed stream returns EPIPE instead of raising SIGPIPE (which stops the process under a debugger)
		let ret = unsafe { libc::sendmsg(fd, &hdr, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
		match Errno::result(ret) {
			Err(Errno::EINTR | Errno::EAGAIN) => continue,
			Err(e) => return Err(e),
			Ok(n) => {
				sent += n as usize;
				IoSlice::advance_slices(&mut slices, n as usize);
			}
		}
	}
	Ok(())
}

/// Consume `buf.len()` bytes that were peeked from a TLS stream. The kernel ignores MSG_TRUNC for those: it always copies.
fn read_exact(fd: RawFd, buf: &mut [u8]) -> Result<(), Errno> {
	let mut read = 0;
	while read < buf.len() {
		let rest = &mut buf[read..];
		let ret = unsafe { libc::recv(fd, rest.as_mut_ptr().cast(), rest.len(), 0) };
		match Errno::result(ret) {
			Err(Errno::EINTR) => {}
			Err(e) => return Err(e),
			Ok(0) => return Err(Errno::ECONNRESET),
			Ok(n) => read += n as usize,
		}
	}
	Ok(())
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

/// Random bytes from the kernel
pub fn random<const N: usize>() -> Result<[u8; N]> {
	let mut bytes = [0u8; N];
	let ret = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), N, 0) };
	if Errno::result(ret)? as usize != N {
		return Err(eyre!("Short getrandom"));
	}
	Ok(bytes)
}

/// A random transaction ID (for indications, which have no request to echo)
fn random_txid() -> Result<Txid> {
	Ok(Txid::Magic(random()?))
}

/// The address to bind a client's socket to: where its request arrived
fn local_addr(local: IpAddr, ifindex: u32) -> SocketAddr {
	match local {
		IpAddr::V6(ip) => {
			let scope = if ip.is_unicast_link_local() {
				ifindex
			} else {
				0
			};
			SocketAddrV6::new(ip, TURN_PORT, 0, scope).into()
		}
		IpAddr::V4(ip) => SocketAddrV4::new(ip, TURN_PORT).into(),
	}
}

pub fn register(registry: &Registry, fd: RawFd) -> io::Result<()> {
	registry.register(&mut SourceFd(&fd), Token(fd as usize), Interest::READABLE)
}

/// Register a client's socket and enter it into the table, which owns the fd from then on (see `Server::close`)
fn adopt(
	registry: &Registry,
	table: &mut Table,
	socket: Socket,
	kind: Kind,
	port: u16,
) -> io::Result<RawFd> {
	let fd = socket.as_raw_fd();
	register(registry, fd)?;
	if !table.open(fd, kind, port) {
		return Err(io::Error::other("no table entry for this fd or port"));
	}
	Ok(socket.into_raw_fd())
}

pub struct Server {
	pub net: Ipv6Net,
	pub registry: Registry,
	pub wild: [Socket; 3],
	/// Only needed to call quinn-udp: not tied to a socket
	pub udp_state: UdpSocketState,
	pub tun: Tun,
	pub table: Table,
	pub channels: Channels,
	pub nonces: Nonces,
	/// Clients to close once the current events are handled
	pub closing: Vec<RawFd>,
	/// Datagrams quoted by error queue entries of :8743
	pub quoted: Box<[u8]>,
	pub icmp_limit: RateLimit,
	/// Apart from `icmp_limit`, so that a scan of our addresses can't keep peers from learning about their clients
	pub refusal_limit: RateLimit,
}

impl Server {
	/// The relayed address with these low 32 bits
	fn relayed_addr(net: Ipv6Net, host: u32, port: u16) -> SocketAddrV6 {
		let ip = net.network() | Ipv6Addr::from_bits(host as u128);
		SocketAddrV6::new(ip, port, 0, 0)
	}

	/// Map a relayed address back to its client. 0.0.0.0/8 holds fds, the rest are addresses of clients of :8743.
	fn resolve(&self, relayed: SocketAddrV6) -> Option<Client> {
		if !self.net.contains(relayed.ip()) || relayed.port() == 0 {
			return None;
		}
		let host = relayed.ip().to_bits() as u32;
		if host >> 24 == 0 {
			let fd = host as RawFd;
			let (kind, port) = self.table.get(fd)?;
			// A different port means that this fd belonged to another client when the peer learned the address
			(port == relayed.port()).then_some(Client::Established(kind, fd))
		} else {
			let addr = SocketAddrV4::new(host.into(), relayed.port());
			Some(Client::Stateless(addr.into()))
		}
	}

	/// Stop serving a client. Its fd is only closed by `finish_closing`, so that events we have yet to handle can't be
	/// mistaken for those of a new socket with the same fd.
	fn close(&mut self, fd: RawFd) {
		if self.table.close(fd) {
			info!("Closing client {fd}");
			self.channels.close(fd);
			self.closing.push(fd);
		}
	}

	/// Close the fds of closed clients. Only call this between batches of events, with nothing left to flush.
	pub fn finish_closing(&mut self) {
		for fd in self.closing.drain(..) {
			// SAFETY: `adopt` leaked this fd, and Table::close only lets `close` queue it once
			let fd = unsafe { OwnedFd::from_raw_fd(fd) };
			if let Err(e) = self.registry.deregister(&mut SourceFd(&fd.as_raw_fd())) {
				warn!("Failed to deregister {fd:?}: {e}");
			}
		}
	}

	/// Send what is pending on the UDP sockets and the TUN
	fn flush(&mut self, mut pending: Pending) {
		pending
			.outbox
			.flush(&mut |frame, route, e| self.send_failed(frame, route, e));
		self.tun.flush(&mut pending.run);
	}

	/// Tell the peer, if it was its data that couldn't be sent to a client, and close the client if it is gone
	fn send_failed(&mut self, frame: &[u8], route: Route, e: Errno) {
		debug!("Dropping datagram to {route:?}: {e}");
		let fd = route.fd;
		match (route.dst, e) {
			(Some(dst), Errno::EMSGSIZE) if fd == self.wild[STATELESS].as_raw_fd() => {
				self.drain_errors(Some((frame, dst)))
			}
			(None, Errno::EMSGSIZE | Errno::ECONNREFUSED) => {
				// SAFETY: clients' sockets stay open until `finish_closing`
				let socket = unsafe { BorrowedFd::borrow_raw(fd) };
				let client = SockRef::from(&socket).peer_addr();
				let Some(client) = client.ok().and_then(|a| a.as_socket()) else {
					return;
				};
				if e == Errno::ECONNREFUSED {
					let gone = ClientError::Unreachable(ClientError::PORT);
					self.client_error(gone, fd, client, frame);
					self.close(fd);
				} else {
					match udp::path_mtu(fd, client) {
						Ok(mtu) => self.client_error(ClientError::TooBig(mtu), fd, client, frame),
						Err(e) => debug!("No path MTU for {client}: {e}"),
					}
				}
			}
			_ => {}
		}
	}

	/// Handle the error queue of :8743. `oversized` is a datagram that just failed with EMSGSIZE, and its destination: its
	/// MTU is in one of the queue's local errors, which (unlike ICMP errors) don't quote the datagram.
	fn drain_errors(&mut self, mut oversized: Option<(&[u8], SocketAddr)>) {
		let fd = self.wild[STATELESS].as_raw_fd();
		let mut quoted = take(&mut self.quoted);
		loop {
			let err = match udp::recv_err(fd, &mut quoted) {
				Ok(Some(err)) => err,
				Ok(None) => break,
				Err(e) => {
					warn!("Failed to read the error queue: {e}");
					break;
				}
			};
			debug!("Error queue: {err:?}");
			let Some(dst) = err.dst else { continue };
			if err.origin == libc::SO_EE_ORIGIN_LOCAL && err.errno == libc::EMSGSIZE as u32 {
				// Retries leave several of these. Their port is 0.
				if let Some((frame, dst)) = oversized.take_if(|(_, to)| to.ip() == dst.ip()) {
					self.client_error(ClientError::TooBig(err.info), fd, dst, frame);
				}
			} else if let Some(kind) = ClientError::classify(&err) {
				self.client_error(kind, fd, dst, &quoted[..err.len]);
			}
		}
		self.quoted = quoted;
	}

	/// A datagram to client `dst` on socket `fd` failed: if it was relayed traffic, tell the peer with an ICMPv6 error
	/// from the relayed address, quoting the peer's datagram as rebuilt from what we sent
	fn client_error(&mut self, kind: ClientError, fd: RawFd, dst: SocketAddr, datagram: &[u8]) {
		let relayed = if let Some((_, port)) = self.table.get(fd) {
			Self::relayed_addr(self.net, fd as u32, port)
		} else if let SocketAddr::V4(dst) = dst
			&& fd == self.wild[STATELESS].as_raw_fd()
		{
			Self::relayed_addr(self.net, dst.ip().to_bits(), dst.port())
		} else {
			return;
		};
		let (peer, total, part, overhead) =
			if let Some((peer, total, part)) = parse_data_indication(datagram) {
				(peer, total, part, DATA_OVERHEAD)
			} else if let Some((channel, total, part)) = channel::parse(datagram)
				&& let Some(peer) = self.channels.peer(fd, channel)
			{
				(peer, total, part, channel::HEADER)
			} else {
				return;
			};
		let (typ, code, info) = match kind {
			ClientError::TooBig(mtu) => {
				// The largest payload that fits the client's path once framed (and padded), as a relayed IPv6 packet size
				let ip_header = if dst.is_ipv4() { 20 } else { 40 };
				let payload = (mtu as usize).saturating_sub(ip_header + 8 + overhead) & !3;
				let mtu = (payload + packet::UDP6_HDRS).max(packet::IPV6_MIN_MTU);
				(packet::ICMP6_PACKET_TOO_BIG, 0, mtu as u32)
			}
			ClientError::Unreachable(code) => (packet::ICMP6_DST_UNREACH, code, 0),
		};
		if !self.icmp_limit.allow() {
			debug!("ICMP rate limit: not telling {peer} about {kind:?}");
			return;
		}
		debug!("Telling {peer} that {relayed} is {kind:?}");
		self.send_icmp((typ, code, info), peer, relayed, total, part);
	}

	/// Answer a datagram from `peer` to `relayed` with an ICMPv6 error. `part` is what we have of its `total` bytes.
	fn send_icmp(
		&self,
		(typ, code, info): (u8, u8, u32),
		peer: SocketAddrV6,
		relayed: SocketAddrV6,
		total: usize,
		part: &[u8],
	) {
		let mut error = [0; packet::IPV6_MIN_MTU];
		let ip = relayed.ip();
		if let Some(len) = packet::write_icmp6_udp_error(
			&mut error, ip, typ, code, info, peer, relayed, total, part,
		) {
			self.tun.send(&error[..len]);
		}
	}

	/// Tell a peer that nobody has this relayed address: like a closed port, because fds (and so addresses) are soon
	/// reused. Whether the fd is unused or the port is wrong makes no difference to the answer, so that scans don't
	/// learn which fds are in use.
	fn refuse(&mut self, peer: SocketAddrV6, relayed: SocketAddrV6, data: &[u8]) {
		// Other destinations (multicast) aren't ours to answer for
		if self.net.contains(relayed.ip()) && self.refusal_limit.allow() {
			let error = (packet::ICMP6_DST_UNREACH, ClientError::PORT, 0);
			self.send_icmp(error, peer, relayed, data.len(), data);
		}
	}

	/// Handle an event of an unconnected UDP socket. Returns false if this isn't one.
	pub fn on_wild(
		&mut self,
		fd: RawFd,
		is_error: bool,
		bufs: &mut [Box<[u8]>],
		meta: &mut [RecvMeta],
	) -> Result<bool> {
		let Some(sock) = self.wild.iter().position(|s| s.as_raw_fd() == fd) else {
			return Ok(false);
		};
		if is_error && sock == STATELESS {
			self.drain_errors(None);
		}
		self.on_udp(fd, Some(sock), bufs, meta)?;
		Ok(true)
	}

	/// Handle an event of a client's own socket
	pub fn on_client(
		&mut self,
		fd: RawFd,
		event: &mio::event::Event,
		bufs: &mut [Box<[u8]>],
		meta: &mut [RecvMeta],
	) -> Result<()> {
		match self.table.get(fd) {
			None => {} // Closed while handling an earlier event
			Some((Kind::Udp, _)) => self.on_udp(fd, None, bufs, meta)?,
			Some((kind @ (Kind::Tcp | Kind::Tls), _)) => {
				let hangup = event.is_error() || event.is_read_closed() || event.is_write_closed();
				if self.on_tcp(kind, fd, &mut bufs[0])? || hangup {
					self.close(fd);
				}
			}
		}
		Ok(())
	}

	/// Drain a UDP socket (`wild` is its index, if it is unconnected): each recvmmsg buffer holds one datagram, or
	/// several of `stride` bytes (GRO)
	fn on_udp(
		&mut self,
		fd: RawFd,
		wild: Option<usize>,
		bufs: &mut [Box<[u8]>],
		meta: &mut [RecvMeta],
	) -> Result<()> {
		loop {
			let port = match (wild, self.table.get(fd)) {
				(Some(_), _) => None,
				(None, Some((_, port))) => Some(port),
				(None, None) => return Ok(()), // Closed by its last datagrams
			};
			let mut slices: Vec<_> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
			// SAFETY: neither the unconnected sockets nor a client with a table entry are closed
			let socket = unsafe { BorrowedFd::borrow_raw(fd) };
			let count = match self.udp_state.recv((&socket).into(), &mut slices, meta) {
				Ok(n) => n,
				Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
				Err(e) if e.kind() == ErrorKind::Interrupted => continue,
				// A pending ICMP error, which this cleared
				Err(e) => {
					debug!("UDP receive error {e}");
					match wild {
						Some(STATELESS) => self.drain_errors(None),
						None if e.kind() == ErrorKind::ConnectionRefused => self.close(fd),
						_ => {}
					}
					continue;
				}
			};
			drop(slices);
			let mut pending = Pending::default();
			for (buf, m) in bufs.iter_mut().zip(&meta[..count]) {
				let via = match (wild, m.dst_ip) {
					(None, _) if port == Some(m.addr.port()) => Via::Client(Kind::Udp, fd),
					(None, _) => {
						debug!("Dropping datagram from {}: not client {fd}", m.addr);
						continue;
					}
					(Some(sock), Some(local)) => Via::Wild {
						sock,
						local,
						ifindex: m.interface_index.unwrap_or(0),
					},
					(Some(_), None) => {
						warn!("Datagram from {} without its destination address", m.addr);
						continue;
					}
				};
				let ecn = m.ecn.map_or(0, |e| e as u8);
				for datagram in buf[..m.len].chunks_mut(m.stride.max(1)) {
					if self.handle_frame(&mut pending, via, m.addr, ecn, datagram)?
						== Outcome::Close
					{
						self.close(fd);
					}
				}
			}
			self.flush(pending);
		}
	}

	/// Drain a TCP or TLS stream: peek, handle every complete frame, then consume them all at once.
	/// Returns whether to close it.
	fn on_tcp(&mut self, kind: Kind, fd: RawFd, buf: &mut [u8]) -> Result<bool> {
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
				Err(Errno::EAGAIN) => return Ok(false),
				Err(Errno::EINTR) => continue,
				Err(_) | Ok(0) => return Ok(true),
				Ok(n) => n as usize,
			};
			let Some(sender) = getpeername::<SockaddrStorage>(fd)
				.ok()
				.as_ref()
				.and_then(SockaddrStorage::as_sockaddr_in6)
				.map(|a| SocketAddr::V6((*a).into()))
			else {
				return Ok(true);
			};

			let mut close = false;
			let mut offset = 0;
			let mut rest = &mut buf[..available];
			let mut pending = Pending::default();
			while let Some(length) = channel::stream_frame_length(rest) {
				if length > BUFFER {
					close = true;
					break;
				}
				let Some((frame, next)) = take(&mut rest).split_at_mut_checked(length) else {
					break; // Wait for the rest
				};
				rest = next;
				offset += length;
				let via = Via::Client(kind, fd);
				if self.handle_frame(&mut pending, via, sender, 0, frame)? != Outcome::Continue {
					close = true;
					break;
				}
			}
			self.flush(pending);
			if offset > 0 {
				let consumed = match kind {
					Kind::Tls => read_exact(fd, &mut buf[..offset]), // Over the frames we've just handled
					_ => consume(fd, offset),
				};
				close |= consumed.is_err();
			}
			if close || offset == 0 {
				return Ok(close);
			}
		}
	}

	/// Handle a frame where it was received. Relayed data stays there until `pending` is flushed.
	fn handle_frame<'a>(
		&mut self,
		pending: &mut Pending<'a>,
		via: Via,
		sender: SocketAddr,
		ecn: u8,
		frame: &'a mut [u8],
	) -> Result<Outcome> {
		let Server {
			net,
			registry,
			wild,
			tun,
			table,
			channels,
			nonces,
			..
		} = self;
		let net = *net;
		// Only clients of :3478/udp that haven't allocated yet have no relayed address
		let relayed = match (via, sender) {
			(Via::Client(_, fd), _) => Some(Self::relayed_addr(net, fd as u32, sender.port())),
			(Via::Wild { sock, .. }, SocketAddr::V4(v4)) if sock == STATELESS => {
				Some(Self::relayed_addr(net, v4.ip().to_bits(), v4.port()))
			}
			_ => None,
		};

		if frame.first().is_some_and(|b| channel::is_channel_data(*b)) {
			match (via, channel::parse(frame)) {
				(Via::Client(_, fd), Some((channel, length, data))) if data.len() == length => {
					match (channels.peer(fd, channel), relayed) {
						(Some(peer), Some(relayed)) => {
							tun.relay(&mut pending.run, relayed, peer, ecn, data)
						}
						_ => debug!("Dropping data on unbound channel {channel}"),
					}
				}
				_ => debug!("Dropping invalid ChannelData from {sender}"),
			}
			return Ok(Outcome::Continue);
		}
		let len = frame.len() & !3; // The length of any STUN message is a multiple of 4
		if len < 20 {
			return Ok(Outcome::Malformed);
		}
		let msg: &'a Stun = match Stun::try_mut_from_bytes(&mut frame[..len]) {
			Err(ConvertError::Validity(v)) => {
				info!("Invalid STUN from {sender}: {v}");
				return Ok(Outcome::Malformed);
			}
			Err(e) => panic!("{e:?}"),
			Ok(v) => v,
		};
		if msg.frame_length() > len {
			debug!("Truncated or misaligned STUN frame from {sender}");
			return Ok(Outcome::Malformed);
		}

		debug!("STUN: {via:?} {:?} {:?} {sender}", msg.typ, msg.id.get());
		let Class::Req(method) = msg.typ else {
			info!("Dropping non-request message");
			return Ok(Outcome::Continue);
		};
		if matches!(method, Request::Recv | Request::BindIndication) {
			return Ok(Outcome::Continue);
		}

		// Message handling state (updated while parsing attributes)
		let mut error: Option<(ErrCode, &str)> = None;
		let mut unknown_attributes = Vec::new();
		let mut authkey: Option<Hmac<Sha1>> = None;
		let mut integrity = false;
		let mut nonce_ok = false;
		let mut lifetime = LIFETIME;
		let mut peer: Option<SocketAddr> = None;
		let mut channel: Option<u16> = None;
		let mut data: Option<&[u8]> = None;

		for (prefix, attr) in msg.into_iter() {
			match attr.typ {
				known::REQUESTED_TRANSPORT => {
					if RequestedTransport::try_read_from_bytes(&attr.value).is_err() {
						error = Some((ClientErr::UnsupportedTransportProtocol.into(), ""));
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
					Err(_) => error = Some((ClientErr::BadRequest.into(), "Bad username")),
					Ok(v) => {
						// Accepts any username as long as the credential==password and realm==none
						let mut hash = md5::Context::new();
						hash.consume(v);
						hash.consume(":none:password");
						let hash = hash.finalize();
						authkey = Some(Hmac::new_from_slice(&hash.0)?)
					}
				},
				known::XOR_PEER_ADDRESS => match attr.xor_address(&prefix.id.get()) {
					None => error = Some((ClientErr::BadRequest.into(), "Bad peer")),
					v => peer = v,
				},
				known::CHANNEL_NUMBER => match U32::read_from_bytes(&attr.value) {
					Err(_) => error = Some((ClientErr::BadRequest.into(), "Bad channel")),
					Ok(v) => channel = Some((v.get() >> 16) as u16), // The rest is reserved
				},
				known::DATA => data = Some(&attr.value),
				known::REALM => {}
				known::NONCE => nonce_ok = nonces.check(&attr.value, sender),
				known::LIFETIME => match U32::read_from_bytes(&attr.value) {
					Err(_) => error = Some((ClientErr::BadRequest.into(), "Bad lifetime")),
					// We may grant more than was asked for, so there are only two lifetimes
					Ok(v) if v.get() == 0 => lifetime = 0,
					Ok(_) => {}
				},
				_ if attr.is_comprehension_required() => {
					if unknown_attributes.len() < MAX_UNKNOWN_ATTRIBUTES {
						unknown_attributes.push(attr.typ);
					}
					warn!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value);
				}
				_ => debug!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value),
			}
		}
		// Unknown Attributes supercede any other errors I guess
		if !unknown_attributes.is_empty() {
			error = Some((ClientErr::UnknownAttribute.into(), ""));
		}

		// Relay Send indications out of the TUN, from the client's relayed address
		if method == Request::Send {
			match (&error, relayed, peer, data) {
				(None, Some(relayed), Some(SocketAddr::V6(peer)), Some(data))
					if peer.ip().to_ipv4_mapped().is_none() =>
				{
					tun.relay(&mut pending.run, relayed, peer, ecn, data)
				}
				_ => debug!(
					"Dropping Send: {error:?} from {relayed:?} to {peer:?} (only IPv6 peers are relayed)"
				),
			}
			return Ok(Outcome::Continue);
		}

		let mut response = [0; MAX_RESPONSE];
		let msg = start_message(&mut response, method.into(), msg.id.get());
		// Where the response goes: an Allocate moves it to the client's new socket
		let mut respond = via;
		let mut outcome = Outcome::Continue;
		// The error is about the nonce or credentials, so the response isn't authenticated either
		let mut challenge = None;
		// TODO: return 401/403/441 if attributes are missing
		match method {
			_ if error.is_some() => {}

			Request::Bind => {
				msg.typ = method.success().into();
				msg.append()
					.put_typ(known::XOR_MAPPED_ADDRESS)
					.put_xor_address(sender);
			}
			// No username = 401
			_ if authkey.is_none() => challenge = Some(ClientErr::Unauthenticated),
			_ if !nonce_ok => challenge = Some(ClientErr::StaleNonce),
			// Bad integrity = 403
			_ if !integrity => error = Some((ClientErr::Forbidden.into(), "")),
			Request::Allocate => {
				let allocated = match (via, relayed) {
					// Our response may have been lost, so this isn't an error
					(Via::Client(_, fd), Some(relayed)) => {
						table.refresh(fd);
						Ok(relayed)
					}
					(_, Some(relayed)) => Ok(relayed),
					(Via::Wild { local, ifindex, .. }, None) => {
						udp::establish(local_addr(local, ifindex), sender)
							.and_then(|s| adopt(registry, table, s, Kind::Udp, sender.port()))
							.map(|fd| {
								respond = Via::Client(Kind::Udp, fd);
								Self::relayed_addr(net, fd as u32, sender.port())
							})
					}
					(Via::Client(..), None) => unreachable!("clients have relayed addresses"),
				};
				match allocated {
					Ok(relayed) => {
						msg.typ = method.success().into();
						msg.append()
							.put_typ(known::XOR_MAPPED_ADDRESS)
							.put_xor_address(sender);
						msg.append().put_typ(known::LIFETIME).put_u32(LIFETIME);
						msg.append()
							.put_typ(known::XOR_RELAYED_ADDRESS)
							.put_xor_address(relayed.into());
					}
					Err(e) => {
						warn!("Failed to establish a socket for {sender}: {e}");
						error = Some((ServerErr::InsuffiicientCapacity.into(), ""));
					}
				}
			}
			// The rest need an allocation
			_ if relayed.is_none() => error = Some((ClientErr::AllocationMismatch.into(), "")),
			// On :8743 there's no state to refresh or delete
			Request::Refresh => {
				if let Via::Client(_, fd) = via {
					table.refresh(fd);
					if lifetime == 0 {
						outcome = Outcome::Close;
					}
				}
				msg.typ = method.success().into();
				msg.append().put_typ(known::LIFETIME).put_u32(lifetime);
			}
			// Permissions aren't enforced: just check the peer is relayable
			Request::AddPermission | Request::AssignChannel => match peer {
				Some(SocketAddr::V6(peer)) if peer.ip().to_ipv4_mapped().is_none() => {
					if method == Request::AssignChannel {
						error = assign_channel(table, channels, via, channel, peer);
					}
					if error.is_none() {
						msg.typ = method.success().into();
					}
				}
				Some(_) => error = Some((ClientErr::PeerAddressFamilyMismatch.into(), "")),
				None => error = Some((ClientErr::BadRequest.into(), "No peer")),
			},
			_ => return Ok(Outcome::Continue),
		}

		// Report errors
		if let Some(code) = challenge {
			let ttl = match via {
				Via::Wild { .. } => nonce::SHORT,
				Via::Client(..) => nonce::LONG,
			};
			msg.typ = method.failure().into();
			put_error(msg, code.into(), "");
			msg.append().put_typ(known::REALM).put_slice(REALM);
			msg.append()
				.put_typ(known::NONCE)
				.put_slice(&nonces.issue(sender, ttl));
		} else if let Some((code, reason)) = error {
			info!("Message handling returned error {code:?} {reason}");
			msg.typ = method.failure().into();
			put_error(msg, code, reason);
			if !unknown_attributes.is_empty() {
				msg.append()
					.put_typ(known::UNKNOWN_ATTRIBUTES)
					.put_slice(unknown_attributes.as_bytes());
			}
		}

		// Append message integrity if the request also was hmac'd
		if let (Some(authkey), true, None) = (authkey, integrity, challenge) {
			msg.append().put_integrity_sha1(authkey);
		}

		let length = msg.frame_length();
		let frame = &response[..length];
		let route = match respond {
			Via::Client(Kind::Tcp | Kind::Tls, fd) => {
				if let Err(e) = send_stream(fd, frame, &[], 0) {
					info!("Send error {e}");
					return Ok(Outcome::Close);
				}
				return Ok(outcome);
			}
			Via::Client(Kind::Udp, fd) => Route {
				fd,
				dst: None,
				src: None,
				ecn: 0,
			},
			Via::Wild { sock, local, .. } => Route {
				fd: wild[sock].as_raw_fd(),
				dst: Some(sender),
				src: Some(local),
				ecn: 0,
			},
		};
		pending.outbox.push(frame, &[], 0, route, Coalesce::No);
		Ok(outcome)
	}

	/// Drain the TUN: UDP datagrams and ICMPv6 errors for relayed addresses go to their clients
	pub fn on_tun(&mut self, bufs: &mut [Box<[u8]>]) -> Result<()> {
		let mut lengths = Vec::with_capacity(bufs.len());
		loop {
			lengths.clear();
			for buf in bufs.iter_mut() {
				match self.tun.recv(buf)? {
					Some(length) => lengths.push(length),
					None => break,
				}
			}
			let mut pending = Pending::default();
			for (buf, length) in bufs.iter().zip(&lengths) {
				self.on_packet(&mut pending, &buf[..*length])?;
			}
			self.flush(pending);
			if lengths.len() < bufs.len() {
				return Ok(());
			}
		}
	}

	/// Handle a read from the TUN
	fn on_packet<'a>(&mut self, pending: &mut Pending<'a>, read: &'a [u8]) -> Result<()> {
		let parsed = Vnet::parse(read)
			.and_then(|(vnet, packet)| Some((vnet, packet::parse(packet, vnet.checksum_ok)?)));
		let Some((vnet, packet)) = parsed else {
			debug!("Dropping unrelayable packet from the TUN");
			return Ok(());
		};
		let relayed = match packet {
			Packet::Udp { dst, .. } => dst,
			// An error about a datagram we relayed: it quotes relayed -> peer
			Packet::IcmpError { src, .. } => src,
		};
		let Some(client) = self.resolve(relayed) else {
			debug!("Dropping packet for unrelayed address {relayed}");
			// An ICMP error is never answered with another
			if let Packet::Udp { src, payload, .. } = packet {
				let first = vnet.segment.unwrap_or(payload.len()).min(payload.len());
				self.refuse(src, relayed, &payload[..first]);
			}
			return Ok(());
		};
		match packet {
			Packet::Udp {
				src,
				tclass,
				payload,
				..
			} => match vnet.segment {
				Some(segment) if !payload.is_empty() => {
					for data in payload.chunks(segment) {
						self.deliver(pending, client, src, Body::Data(data), tclass)?;
					}
					Ok(())
				}
				_ => self.deliver(pending, client, src, Body::Data(payload), tclass),
			},
			Packet::IcmpError {
				typ,
				code,
				info,
				dst,
				..
			} => {
				let info = if typ == packet::ICMP6_PACKET_TOO_BIG {
					info
				} else {
					0
				};
				self.deliver(pending, client, dst, Body::Icmp { typ, code, info }, 0)
			}
		}
	}

	/// Send something from `peer` to a client: as ChannelData if it has a channel for data from this peer, or else as a
	/// Data indication
	fn deliver<'a>(
		&mut self,
		pending: &mut Pending<'a>,
		client: Client,
		peer: SocketAddrV6,
		body: Body<'a>,
		tclass: u8,
	) -> Result<()> {
		let (data_indication, icmp, channel_data);
		let (header, data, coalesce): (&[u8], &'a [u8], _) = match body {
			Body::Icmp { typ, code, info } => {
				icmp = icmp_indication(random_txid()?, peer, typ, code, info);
				(&icmp, &[], Coalesce::No)
			}
			Body::Data(data) => {
				let channel = match client {
					Client::Established(_, fd) => self.channels.channel(fd, peer),
					Client::Stateless(_) => None,
				};
				if let Some(channel) = channel {
					channel_data = channel::header(channel, data.len() as u16); // It came in a UDP datagram
					(&channel_data, data, Coalesce::Yes)
				} else if data.len() <= MAX_DATA {
					data_indication = data_header(random_txid()?, peer, data.len());
					(&data_indication, data, Coalesce::Yes)
				} else {
					debug!("Dropping datagram from {peer}: too big for a Data indication");
					return Ok(());
				}
			}
		};
		let padding = data.len().next_multiple_of(4) - data.len();
		let (fd, dst) = match client {
			Client::Established(Kind::Tcp | Kind::Tls, fd) => {
				if let Err(e) = send_stream(fd, header, data, padding) {
					debug!("Failed to deliver to stream {fd}: {e}");
					if let (Body::Data(data), Some((_, port))) = (body, self.table.get(fd)) {
						self.refuse(peer, Self::relayed_addr(self.net, fd as u32, port), data);
					}
					self.close(fd);
				}
				return Ok(());
			}
			Client::Established(Kind::Udp, fd) => (fd, None),
			Client::Stateless(addr) => (self.wild[STATELESS].as_raw_fd(), Some(addr)),
		};
		// Over UDP, ChannelData doesn't need padding
		let padding = if header.len() == channel::HEADER {
			0
		} else {
			padding
		};
		let route = Route {
			fd,
			dst,
			src: None,
			ecn: tclass & 0b11,
		};
		pending.outbox.push(header, data, padding, route, coalesce);
		Ok(())
	}

	/// Serve a new stream, TCP or TLS
	pub fn on_accept(&mut self, stream: Socket, kind: Kind, address: SocketAddr) -> io::Result<()> {
		stream.set_tcp_nodelay(true)?;
		adopt(
			&self.registry,
			&mut self.table,
			stream,
			kind,
			address.port(),
		)?;
		Ok(())
	}

	/// Close the clients that weren't refreshed in time, and probe the UDP clients: if one is gone, an ICMP error comes
	/// back
	pub fn on_tick(&mut self) -> Result<()> {
		let due = self.table.tick();
		debug!("Tick: {} expired, {} UDP", due.expired.len(), due.udp.len());
		for fd in due.expired {
			self.close(fd);
		}
		let mut pending = Pending::default();
		for fd in due.udp {
			let mut probe = [0; 20];
			start_message(&mut probe, Request::BindIndication.into(), random_txid()?);
			let route = Route {
				fd,
				dst: None,
				src: None,
				ecn: 0,
			};
			pending.outbox.push(&probe, &[], 0, route, Coalesce::No);
		}
		self.flush(pending);
		Ok(())
	}
}

/// Bind a client's channel, or say why not
fn assign_channel(
	table: &mut Table,
	channels: &mut Channels,
	via: Via,
	channel: Option<u16>,
	peer: SocketAddrV6,
) -> Option<(ErrCode, &'static str)> {
	// A 438 without a NONCE can't be retried, so Chrome stops binding channels and keeps using Send/Data indications.
	// (It would prune the connection on the error meant for this.)
	let refuse = Some((ClientErr::StaleNonce.into(), ""));
	let Via::Client(_, fd) = via else {
		return refuse;
	};
	let Some(number) = channel else {
		return Some((ClientErr::BadRequest.into(), "No channel"));
	};
	let Some(channel) = channel::from_number(number) else {
		return refuse;
	};
	match channels.check(fd, channel, peer) {
		Binding::Same => None,
		Binding::Conflict => Some((ClientErr::BadRequest.into(), "Already bound")),
		Binding::Free if !table.take_channel(fd) => refuse,
		Binding::Free => {
			channels.bind(fd, channel, peer);
			None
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
		let mut frame = data_header(Txid::Magic([9; 12]), peer, payload.len()).to_vec();
		frame.extend_from_slice(&payload);
		assert_eq!(
			parse_data_indication(&frame),
			Some((peer, payload.len(), &payload[..]))
		);
		// As quoted (truncated) in an ICMP error
		assert_eq!(
			parse_data_indication(&frame[..100]),
			Some((peer, payload.len(), &payload[..100 - DATA_OVERHEAD]))
		);
		// What a client sees
		frame.extend_from_slice(&[0; 3]);
		let msg = Stun::try_mut_from_bytes(&mut frame).unwrap();
		assert_eq!(msg.frame_length(), DATA_OVERHEAD + 336, "padded to 4 bytes");
		let id = msg.id.get();
		let attrs: Vec<_> = msg.into_iter().map(|(_, a)| a).collect();
		assert_eq!(attrs.len(), 2);
		assert_eq!(attrs[0].xor_address(&id), Some(peer.into()));
		assert_eq!((attrs[1].typ, &attrs[1].value), (known::DATA, &payload[..]));

		// An ICMP Data indication carries no DATA
		let mut icmp = icmp_indication(id, peer, 1, 4, 0);
		assert_eq!(parse_data_indication(&icmp), None);
		let msg = Stun::try_mut_from_bytes(&mut icmp).unwrap();
		assert_eq!(msg.frame_length(), 56);
	}

	/// The biggest response there can be fits its buffer
	#[test]
	fn max_response() {
		let mut buf = [0; MAX_RESPONSE];
		let msg = start_message(&mut buf, Request::Allocate.into(), Txid::Magic([0; 12]));
		put_error(msg, ClientErr::BadRequest.into(), "Already bound");
		msg.append()
			.put_typ(known::UNKNOWN_ATTRIBUTES)
			.put_slice(&[0; 2 * MAX_UNKNOWN_ATTRIBUTES]);
		msg.append()
			.put_integrity_sha1(Hmac::new_from_slice(b"key").unwrap());
		assert!(msg.frame_length() <= MAX_RESPONSE);
	}
}
