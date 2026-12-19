//! What quinn-udp doesn't cover: batched sends (sendmmsg) with per-datagram source address, ECN and segmentation, reading
//! the socket error queue with the quoted datagram intact, and sockets established to one client.

use std::{
	io,
	mem::{MaybeUninit, size_of, zeroed},
	net::{IpAddr, SocketAddr},
	ops::Range,
	os::fd::{AsRawFd, RawFd},
	ptr::{copy_nonoverlapping, null_mut},
};

use nix::{
	errno::Errno,
	libc,
	sys::socket::{SetSockOpt, sockopt::ReceiveTimestampns},
};
use quinn_udp::UdpSocketState;
use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, Socket, Type};
use tracing::debug;

/// Room for IP(V6)_PKTINFO, IP_TOS, IPV6_TCLASS and UDP_SEGMENT
type CmsgBuf = [u64; 16];

/// Most datagrams the kernel splits one send (or TUN write) into: 128 since Linux 6.9, 64 before
pub const MAX_SEGMENTS: usize = 64;
/// Largest payload of one send, segmented or not: the limit of IPv4
const MAX_PAYLOAD: usize = 65535 - 20 - 8;

/// Where a datagram goes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
	pub fd: RawFd,
	/// None if the socket is connected
	pub dst: Option<SocketAddr>,
	/// The local address to send from (None leaves it to the kernel)
	pub src: Option<IpAddr>,
	/// ECN codepoint
	pub ecn: u8,
}

/// Whether a datagram may share a send with its neighbours
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coalesce {
	Yes,
	No,
}

/// Bytes to send
enum Piece<'a> {
	/// In `Outbox::headers`
	Header(Range<usize>),
	/// Wherever they were received
	Data(&'a [u8]),
}
impl Piece<'_> {
	fn bytes<'b>(&'b self, headers: &'b [u8]) -> &'b [u8] {
		match self {
			Self::Header(range) => &headers[range.clone()],
			Self::Data(data) => data,
		}
	}
}

/// One send: `len` bytes, as datagrams of `segment` bytes (the last one may be shorter)
struct Item {
	/// In `Outbox::pieces`
	pieces: Range<usize>,
	len: usize,
	segment: usize,
	route: Route,
	coalesce: Coalesce,
}
impl Item {
	fn is_segmented(&self) -> bool {
		self.len > self.segment
	}

	/// Whether this error means that there's no one at the other end of a connected socket
	fn is_refused(&self, e: Errno) -> bool {
		e == Errno::ECONNREFUSED && self.route.dst.is_none()
	}
}

/// Whether `add` bytes can join a run of `total` bytes of datagrams of `segment` bytes, within `max` bytes in total
pub fn can_join(segment: usize, total: usize, add: usize, max: usize) -> bool {
	segment != 0
		&& add != 0
		&& add <= segment
		&& total.is_multiple_of(segment) // A shorter datagram ends the run
		&& total / segment < MAX_SEGMENTS
		&& total + add <= max
}

/// Datagrams queued on any number of sockets, sent in batches with sendmmsg. Relayed data isn't copied: it is borrowed from
/// the buffer it was received in.
#[derive(Default)]
pub struct Outbox<'a> {
	headers: Vec<u8>,
	pieces: Vec<Piece<'a>>,
	items: Vec<Item>,
}
impl<'a> Outbox<'a> {
	pub const BATCH: usize = 64;

	/// Queue a datagram: a header (which is copied), data, and `padding` (at most 3) zeros
	pub fn push(
		&mut self,
		header: &[u8],
		data: &'a [u8],
		padding: usize,
		route: Route,
		coalesce: Coalesce,
	) {
		let len = header.len() + data.len() + padding;
		let first = self.pieces.len();
		let start = self.headers.len();
		self.headers.extend_from_slice(header);
		self.pieces.push(Piece::Header(start..self.headers.len()));
		self.pieces.push(Piece::Data(data));
		if padding != 0 {
			self.pieces.push(Piece::Data(&[0; 3][..padding]));
		}
		if let Some(last) = self.items.last_mut()
			&& coalesce == Coalesce::Yes
			&& last.coalesce == Coalesce::Yes
			&& last.route == route
			&& can_join(last.segment, last.len, len, MAX_PAYLOAD)
		{
			last.pieces.end = self.pieces.len();
			last.len += len;
			return;
		}
		self.items.push(Item {
			pieces: first..self.pieces.len(),
			len,
			segment: len,
			route,
			coalesce,
		});
	}

	/// All the bytes of an item
	fn gather(&self, item: &Item) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(item.len);
		for piece in &self.pieces[item.pieces.clone()] {
			bytes.extend_from_slice(piece.bytes(&self.headers));
		}
		bytes
	}

	/// Send everything queued. `failed` gets each datagram that couldn't be sent (EAGAIN drops them silently).
	/// ECONNREFUSED on a connected socket is about what was sent before, but is reported with the datagram it stopped.
	pub fn flush(self, failed: &mut dyn FnMut(&[u8], Route, Errno)) {
		for same_fd in self.items.chunk_by(|a, b| a.route.fd == b.route.fd) {
			for batch in same_fd.chunks(Self::BATCH) {
				self.transmit(batch, |item, e| {
					let bytes = self.gather(item);
					if !item.is_segmented() || item.is_refused(e) {
						for datagram in bytes.chunks(item.segment) {
							failed(datagram, item.route, e);
						}
						return;
					}
					// Something about a segmented send was refused (often just its size): find out which datagrams can be sent
					let mut singles = Outbox::default();
					for datagram in bytes.chunks(item.segment) {
						singles.push(&[], datagram, 0, item.route, Coalesce::No);
					}
					singles.flush(failed);
				});
			}
		}
	}

	/// Send up to `BATCH` items that share a socket
	fn transmit(&self, batch: &[Item], mut failed: impl FnMut(&Item, Errno)) {
		const BATCH: usize = Outbox::BATCH;
		let (Some(first), Some(last)) = (batch.first(), batch.last()) else {
			return;
		};
		let fd = first.route.fd;
		// The pieces of consecutive items are consecutive too
		let offset = first.pieces.start;
		let mut iovs: Vec<libc::iovec> = self.pieces[offset..last.pieces.end]
			.iter()
			.map(|piece| {
				let bytes = piece.bytes(&self.headers);
				libc::iovec {
					iov_base: bytes.as_ptr() as *mut _,
					iov_len: bytes.len(),
				}
			})
			.collect();
		let mut names: [MaybeUninit<SockAddr>; BATCH] = [const { MaybeUninit::uninit() }; BATCH];
		let mut cmsgs: [CmsgBuf; BATCH] = [[0; 16]; BATCH];
		let mut hdrs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };

		for (i, item) in batch.iter().enumerate() {
			let hdr = &mut hdrs[i].msg_hdr;
			if let Some(dst) = item.route.dst {
				// SockAddr has no destructor to run
				let name = names[i].write(SockAddr::from(dst));
				hdr.msg_name = name.as_ptr() as *mut _;
				hdr.msg_namelen = name.len();
			}
			let iovs = &mut iovs[item.pieces.start - offset..item.pieces.end - offset];
			hdr.msg_iov = iovs.as_mut_ptr();
			hdr.msg_iovlen = iovs.len() as _;
			hdr.msg_control = cmsgs[i].as_mut_ptr().cast();
			hdr.msg_controllen = size_of::<CmsgBuf>() as _;
			unsafe { encode_cmsgs(hdr, item) };
		}

		let mut sent = 0;
		let mut retried = false;
		while sent < batch.len() {
			let ret = unsafe {
				libc::sendmmsg(
					fd,
					hdrs[sent..].as_mut_ptr(),
					(batch.len() - sent) as _,
					libc::MSG_DONTWAIT,
				)
			};
			match Errno::result(ret) {
				Ok(n) => {
					sent += n as usize;
					retried = false;
				}
				Err(Errno::EINTR) => {}
				Err(Errno::EAGAIN) => {
					debug!("Send queue full, dropping {} sends", batch.len() - sent);
					break;
				}
				// An ICMP error that arrived since our last send is reported here (and cleared), whatever we're sending
				// now. That includes EMSGSIZE, however small this datagram is. Try it once more to get its own error.
				// (Segmented sends are retried as single datagrams instead.)
				Err(e) if !retried && !batch[sent].is_segmented() && !batch[sent].is_refused(e) => {
					retried = true
				}
				Err(e) => {
					failed(&batch[sent], e);
					sent += 1;
					retried = false;
				}
			}
		}
	}
}

/// Write the control messages for an item, and shrink msg_controllen to fit
unsafe fn encode_cmsgs(hdr: &mut libc::msghdr, item: &Item) {
	struct Writer<'a> {
		hdr: &'a libc::msghdr,
		next: *mut libc::cmsghdr,
		len: usize,
	}
	impl Writer<'_> {
		unsafe fn put<T>(&mut self, level: i32, typ: i32, value: T) {
			assert!(!self.next.is_null(), "CmsgBuf is too small");
			unsafe {
				(*self.next).cmsg_level = level;
				(*self.next).cmsg_type = typ;
				(*self.next).cmsg_len = libc::CMSG_LEN(size_of::<T>() as _) as _;
				copy_nonoverlapping(&value, libc::CMSG_DATA(self.next).cast::<T>(), 1);
				self.len += libc::CMSG_SPACE(size_of::<T>() as _) as usize;
				self.next = libc::CMSG_NXTHDR(self.hdr, self.next);
			}
		}
	}
	let mut out = Writer {
		next: unsafe { libc::CMSG_FIRSTHDR(hdr) },
		hdr,
		len: 0,
	};
	unsafe {
		match item.route.src {
			None => {}
			Some(IpAddr::V4(ip)) => out.put(
				libc::IPPROTO_IP,
				libc::IP_PKTINFO,
				libc::in_pktinfo {
					ipi_ifindex: 0,
					ipi_spec_dst: libc::in_addr {
						s_addr: u32::from_ne_bytes(ip.octets()),
					},
					ipi_addr: libc::in_addr { s_addr: 0 },
				},
			),
			Some(IpAddr::V6(ip)) => out.put(
				libc::IPPROTO_IPV6,
				libc::IPV6_PKTINFO,
				libc::in6_pktinfo {
					ipi6_addr: libc::in6_addr {
						s6_addr: ip.octets(),
					},
					ipi6_ifindex: 0,
				},
			),
		}
		let ecn = (item.route.ecn & 0b11) as libc::c_int;
		if ecn != 0 {
			// A connected socket's IP version isn't at hand, but each version ignores the other's control messages
			out.put(libc::IPPROTO_IP, libc::IP_TOS, ecn);
			out.put(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, ecn);
		}
		if item.is_segmented() {
			out.put(libc::SOL_UDP, libc::UDP_SEGMENT, item.segment as u16);
		}
	}
	let len = out.len;
	hdr.msg_controllen = len as _;
	if len == 0 {
		hdr.msg_control = null_mut();
	}
}

/// Open a socket that receives everything `client` sends to `local`, ahead of the unconnected sockets of any process
/// that share its port
pub fn establish(local: SocketAddr, client: SocketAddr) -> io::Result<Socket> {
	let socket = Socket::new(
		Domain::for_address(client),
		Type::DGRAM,
		Some(Protocol::UDP),
	)?;
	socket.set_reuse_port(true)?;
	if client.is_ipv6() {
		socket.set_only_v6(true)?;
	}
	configure(&socket)?;
	socket.bind(&local.into())?;
	socket.connect(&client.into())?;
	// Between the bind and the connect this socket was the best match for every client: forget what it got
	let mut byte = [MaybeUninit::uninit()];
	while !matches!(socket.recv(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock) {}
	debug!(
		"Established {} to {client} from {local}",
		socket.as_raw_fd()
	);
	Ok(socket)
}

/// quinn-udp sets up destination addresses (PKTINFO), ECN (RECVTOS / RECVTCLASS) and GRO. The returned state isn't tied to
/// the socket.
pub fn configure(socket: &Socket) -> io::Result<UdpSocketState> {
	let state = UdpSocketState::new(socket.into())?;
	// Never fragment, and refuse (EMSGSIZE) what doesn't fit the path MTU that the kernel discovered. quinn-udp's choice
	// is to ignore that MTU.
	let (level, name, value) = if socket.domain()? == Domain::IPV6 {
		(
			libc::IPPROTO_IPV6,
			libc::IPV6_MTU_DISCOVER,
			libc::IPV6_PMTUDISC_DO,
		)
	} else {
		(
			libc::IPPROTO_IP,
			libc::IP_MTU_DISCOVER,
			libc::IP_PMTUDISC_DO,
		)
	};
	let ret = unsafe {
		libc::setsockopt(
			socket.as_raw_fd(),
			level,
			name,
			(&raw const value).cast(),
			size_of_val(&value) as _,
		)
	};
	Errno::result(ret)?;
	// It also asks for timestamps, which we don't use. They leave no room in its control message buffer for the ECN of
	// coalesced IPv6 datagrams (as of quinn-udp 0.6.3).
	ReceiveTimestampns.set(socket, &false)?;
	Ok(state)
}

/// The path MTU from a connected socket to its client
pub fn path_mtu(fd: RawFd, client: SocketAddr) -> Result<u32, Errno> {
	let (level, name) = match client {
		SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_MTU),
		SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_MTU),
	};
	let mut mtu: libc::c_int = 0;
	let mut len = size_of_val(&mtu) as libc::socklen_t;
	let ret = unsafe { libc::getsockopt(fd, level, name, (&raw mut mtu).cast(), &mut len) };
	Errno::result(ret)?;
	Ok(mtu as u32)
}

/// An entry from a UDP socket's error queue (IP_RECVERR / IPV6_RECVERR)
#[derive(Debug, Clone, Copy)]
pub struct SockErr {
	pub errno: u32,
	/// `libc::SO_EE_ORIGIN_*`
	pub origin: u8,
	/// ICMP(v6) type and code
	pub typ: u8,
	pub code: u8,
	/// The MTU for "too big" errors
	pub info: u32,
	/// Where the datagram that caused the error was going
	pub dst: Option<SocketAddr>,
	/// Bytes of that datagram's payload quoted in the error (written to the buffer)
	pub len: usize,
}

/// Read one entry from the error queue, putting the quoted payload in `buf`. None once the queue is empty.
pub fn recv_err(fd: RawFd, buf: &mut [u8]) -> Result<Option<SockErr>, Errno> {
	let mut name = SockAddrStorage::zeroed();
	let mut control: [u64; 64] = [0; 64];
	let mut iov = libc::iovec {
		iov_base: buf.as_mut_ptr().cast(),
		iov_len: buf.len(),
	};
	let mut hdr: libc::msghdr = unsafe { zeroed() };
	hdr.msg_namelen = name.size_of();
	hdr.msg_name =
		unsafe { name.view_as::<libc::sockaddr_storage>() as *mut libc::sockaddr_storage }.cast();
	hdr.msg_iov = &mut iov;
	hdr.msg_iovlen = 1;
	hdr.msg_control = control.as_mut_ptr().cast();
	hdr.msg_controllen = size_of_val(&control) as _;

	let len = loop {
		let ret = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
		match Errno::result(ret) {
			Ok(n) => break n as usize,
			Err(Errno::EINTR) => continue,
			Err(Errno::EAGAIN) => return Ok(None),
			Err(e) => return Err(e),
		}
	};
	let dst = unsafe { SockAddr::new(name, hdr.msg_namelen) }.as_socket();

	let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
	while !cmsg.is_null() {
		let c = unsafe { &*cmsg };
		if matches!(
			(c.cmsg_level, c.cmsg_type),
			(libc::IPPROTO_IP, libc::IP_RECVERR) | (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
		) {
			let ee: libc::sock_extended_err = unsafe {
				libc::CMSG_DATA(cmsg)
					.cast::<libc::sock_extended_err>()
					.read_unaligned()
			};
			return Ok(Some(SockErr {
				errno: ee.ee_errno,
				origin: ee.ee_origin,
				typ: ee.ee_type,
				code: ee.ee_code,
				info: ee.ee_info,
				dst,
				len: len.min(buf.len()),
			}));
		}
		cmsg = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg) };
	}
	debug!("Error queue entry without an extended error");
	Ok(Some(SockErr {
		errno: 0,
		origin: libc::SO_EE_ORIGIN_NONE,
		typ: 0,
		code: 0,
		info: 0,
		dst,
		len: 0,
	}))
}

#[cfg(test)]
mod tests {
	use super::*;
	use quinn_udp::{EcnCodepoint, RecvMeta};
	use std::{
		io::IoSliceMut,
		net::{Ipv4Addr, Ipv6Addr},
		thread::sleep,
		time::Duration,
	};

	fn socket(ip: IpAddr) -> (Socket, UdpSocketState) {
		let addr = SocketAddr::new(ip, 0);
		let socket =
			Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)).unwrap();
		socket.set_reuse_port(true).unwrap();
		socket.bind(&addr.into()).unwrap();
		let state = configure(&socket).unwrap();
		(socket, state)
	}

	fn addr(socket: &Socket) -> SocketAddr {
		socket.local_addr().unwrap().as_socket().unwrap()
	}

	/// Everything waiting on a socket: (datagram, ecn, source), and how many reads (GRO batches) it took
	fn drain(
		socket: &Socket,
		state: &UdpSocketState,
	) -> (Vec<(Vec<u8>, Option<EcnCodepoint>, SocketAddr)>, usize) {
		let (mut datagrams, mut reads) = (Vec::new(), 0);
		let mut bufs = vec![vec![0u8; 65536]; quinn_udp::BATCH_SIZE];
		let mut meta = [RecvMeta::default(); quinn_udp::BATCH_SIZE];
		loop {
			let mut slices: Vec<_> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
			let Ok(n) = state.recv(socket.into(), &mut slices, &mut meta) else {
				return (datagrams, reads);
			};
			reads += n;
			for (buf, m) in bufs.iter().zip(&meta[..n]) {
				for d in buf[..m.len].chunks(m.stride) {
					datagrams.push((d.to_vec(), m.ecn, m.addr));
				}
			}
		}
	}

	fn flush(out: Outbox) {
		out.flush(&mut |_, route, e| panic!("send to {route:?} failed: {e}"));
	}

	const LOCALHOSTS: [IpAddr; 2] = [
		IpAddr::V4(Ipv4Addr::LOCALHOST),
		IpAddr::V6(Ipv6Addr::LOCALHOST),
	];

	/// More datagrams than one sendmmsg, each with its own ECN, arrive intact from the requested source
	#[test]
	fn outbox_batches_with_ecn() {
		for ip in LOCALHOSTS {
			let (tx, _) = socket(ip);
			let (rx, rx_state) = socket(ip);
			let mut out = Outbox::default();
			let count = Outbox::BATCH + 3;
			let datagrams: Vec<_> = (0..count).map(|i| [i as u8; 10]).collect();
			for (i, datagram) in datagrams.iter().enumerate() {
				let route = Route {
					fd: tx.as_raw_fd(),
					dst: Some(addr(&rx)),
					src: Some(ip),
					ecn: i as u8 % 4,
				};
				out.push(&datagram[..4], &datagram[4..], 0, route, Coalesce::No);
			}
			assert_eq!(out.items.len(), count);
			flush(out);
			let (received, _) = drain(&rx, &rx_state);
			assert_eq!(received.len(), count);
			for (i, (datagram, ecn, src)) in received.iter().enumerate() {
				assert_eq!(datagram, &[i as u8; 10]);
				assert_eq!(*ecn, EcnCodepoint::from_bits(i as u8 % 4), "datagram {i}");
				assert_eq!(*src, addr(&tx));
			}
		}
	}

	/// Equal datagrams go out as one send, on an established socket, and arrive separately with their ECN
	#[test]
	fn outbox_coalesces() {
		for ip in LOCALHOSTS {
			let (rx, rx_state) = socket(ip);
			let (wild, _) = socket(ip);
			let tx = establish(addr(&wild), addr(&rx)).unwrap();
			let route = Route {
				fd: tx.as_raw_fd(),
				dst: None,
				src: None,
				ecn: 0b10,
			};
			let mut out = Outbox::default();
			let sizes = [1000, 1000, 1000, 400, 400, 1000, 1001];
			let datagrams: Vec<_> = (0..).zip(sizes).map(|(i, size)| vec![i; size]).collect();
			for datagram in &datagrams {
				let (header, data) = datagram.split_at(48);
				out.push(header, data, 0, route, Coalesce::Yes);
			}
			// A shorter datagram ends a run, and a longer one can't join
			let ends: Vec<_> = out.items.iter().map(|i| i.len).collect();
			assert_eq!(ends, [3400, 400, 1000, 1001]);
			flush(out);
			let (received, reads) = drain(&rx, &rx_state);
			assert!(reads < sizes.len(), "{reads} reads");
			for (i, (datagram, ecn, src)) in received.iter().enumerate() {
				assert_eq!(datagram, &datagrams[i]);
				assert_eq!(*ecn, EcnCodepoint::from_bits(0b10));
				assert_eq!(*src, addr(&wild), "shares the port");
			}
			assert_eq!(received.len(), sizes.len());
		}
	}

	#[test]
	fn outbox_limits() {
		let route = Route {
			fd: 1,
			dst: None,
			src: None,
			ecn: 0,
		};
		let mut out = Outbox::default();
		for _ in 0..MAX_SEGMENTS + 1 {
			out.push(&[], &[0; 100], 0, route, Coalesce::Yes);
		}
		assert_eq!(out.items.len(), 2, "too many segments");
		out.items.clear();
		for _ in 0..3 {
			out.push(&[], &[0; 30000], 0, route, Coalesce::Yes);
		}
		assert_eq!(out.items.len(), 2, "too many bytes");
		out.items.clear();
		out.push(&[], &[0; 100], 0, route, Coalesce::Yes);
		out.push(&[], &[0; 100], 0, Route { ecn: 1, ..route }, Coalesce::Yes);
		out.push(&[], &[0; 100], 0, Route { fd: 2, ..route }, Coalesce::Yes);
		out.push(&[], &[0; 100], 0, Route { fd: 2, ..route }, Coalesce::No);
		out.push(&[], &[0; 100], 0, Route { fd: 2, ..route }, Coalesce::Yes);
		assert_eq!(out.items.len(), 5, "routes and lone datagrams stay apart");
	}

	/// When a segmented send is refused, each of its datagrams gets its own chance and its own error
	#[test]
	fn rejected_segments_are_retried() {
		let (rx, rx_state) = socket(Ipv4Addr::LOCALHOST.into());
		let (tx, _) = socket(Ipv4Addr::LOCALHOST.into());
		let route = Route {
			fd: tx.as_raw_fd(),
			dst: Some(addr(&rx)),
			src: None,
			ecn: 0,
		};
		// Longer than any UDP datagram, but each segment is fine on its own
		let mut out = Outbox::default();
		let datagram = [5; 7000];
		for _ in 0..10 {
			out.push(&datagram[..1], &datagram[1..], 0, route, Coalesce::No);
		}
		let pieces = 0..out.pieces.len();
		out.items = vec![Item {
			pieces,
			len: 70000,
			segment: 7000,
			route,
			coalesce: Coalesce::Yes,
		}];
		flush(out);
		assert_eq!(drain(&rx, &rx_state).0.len(), 10);

		// Port 0 is never sendable: every datagram is reported
		let bad = Route {
			dst: Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)),
			..route
		};
		let mut out = Outbox::default();
		for i in 0..3 {
			// Padded to 100 bytes
			out.push(&[i; 99], &[], 1, bad, Coalesce::Yes);
		}
		assert_eq!(out.items.len(), 1);
		let mut failures = Vec::new();
		out.flush(&mut |datagram, route, e| failures.push((datagram.to_vec(), route, e)));
		let expected: Vec<_> = (0..3)
			.map(|i| ([&[i; 99][..], &[0]].concat(), bad, Errno::EINVAL))
			.collect();
		assert_eq!(failures, expected);
	}

	/// An established socket takes over its client's traffic from the unconnected socket, and nobody else's
	#[test]
	fn established_gets_only_its_client() {
		for ip in LOCALHOSTS {
			let (wild, state) = socket(ip);
			let clients: Vec<_> = (0..8).map(|_| socket(ip).0).collect();
			let send = |byte: u8| {
				for c in &clients {
					c.send_to(&[byte], &addr(&wild).into()).unwrap();
				}
			};
			send(1);
			let established = establish(addr(&wild), addr(&clients[0])).unwrap();
			send(2);
			let own = drain(&established, &state).0;
			assert_eq!(own, [(vec![2], None, addr(&clients[0]))]);
			let rest = drain(&wild, &state).0;
			assert_eq!(rest.iter().filter(|d| d.0 == [1]).count(), 8);
			assert_eq!(rest.iter().filter(|d| d.0 == [2]).count(), 7);
			drop(established);
			send(3);
			assert_eq!(drain(&wild, &state).0.len(), 8, "back to the wild socket");
		}
	}

	/// Retry until the kernel has handled the ICMP error
	fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> T {
		for _ in 0..100 {
			if let Some(v) = f() {
				return v;
			}
			sleep(Duration::from_millis(10));
		}
		panic!("timed out");
	}

	/// An unconnected socket with an error queue gets the port unreachable error for a closed port, quoting our datagram
	#[test]
	fn error_queue_quotes_datagram() {
		let ip = Ipv4Addr::LOCALHOST.into();
		let (wild, state) = socket(ip);
		state.enable_transport_errors((&wild).into()).unwrap();
		let (closed, _) = socket(ip);
		let dst = addr(&closed);
		drop(closed);
		let fd = wild.as_raw_fd();
		let mut out = Outbox::default();
		let route = Route {
			fd,
			dst: Some(dst),
			src: None,
			ecn: 0,
		};
		out.push(b"quote", b" me", 0, route, Coalesce::No);
		flush(out);

		let mut buf = [0u8; 256];
		let err = eventually(|| recv_err(fd, &mut buf).unwrap());
		assert_eq!(err.origin, libc::SO_EE_ORIGIN_ICMP);
		assert_eq!((err.typ, err.code), (3, 3), "port unreachable");
		assert_eq!(err.errno, libc::ECONNREFUSED as u32);
		assert_eq!(err.dst, Some(dst));
		assert_eq!(&buf[..err.len], b"quote me");
		assert!(recv_err(fd, &mut buf).unwrap().is_none());

		// The error is also pending on the socket, but has nothing to do with other destinations
		let (other, other_state) = socket(ip);
		let mut out = Outbox::default();
		let route = Route {
			dst: Some(addr(&other)),
			..route
		};
		out.push(b"fine", &[], 0, route, Coalesce::No);
		flush(out);
		assert_eq!(drain(&other, &other_state).0.len(), 1);
	}

	/// A client that is gone refuses the next send, segmented or not
	#[test]
	fn established_reports_refusal() {
		for (ip, count) in LOCALHOSTS.into_iter().flat_map(|ip| [(ip, 1), (ip, 3)]) {
			let (wild, _) = socket(ip);
			let (client, _) = socket(ip);
			let socket = establish(addr(&wild), addr(&client)).unwrap();
			assert!(path_mtu(socket.as_raw_fd(), addr(&client)).unwrap() >= 1280);
			drop(client);
			let route = Route {
				fd: socket.as_raw_fd(),
				dst: None,
				src: None,
				ecn: 0,
			};
			let mut first = Outbox::default();
			first.push(b"probe", &[], 0, route, Coalesce::No);
			flush(first);
			let failures = eventually(|| {
				let mut out = Outbox::default();
				for _ in 0..count {
					out.push(b"data", &[], 0, route, Coalesce::Yes);
				}
				let mut failures = Vec::new();
				out.flush(&mut |datagram, _, e| failures.push((datagram.to_vec(), e)));
				(!failures.is_empty()).then_some(failures)
			});
			assert_eq!(
				failures,
				vec![(b"data".to_vec(), Errno::ECONNREFUSED); count]
			);
		}
	}
}
