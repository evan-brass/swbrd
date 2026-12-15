//! What quinn-udp doesn't cover: batched sends (sendmmsg) with per-datagram source address and ECN, and reading the
//! socket error queue with the quoted datagram intact.

use std::{
	mem::{MaybeUninit, size_of, zeroed},
	net::{IpAddr, SocketAddr},
	os::fd::RawFd,
	ptr::{copy_nonoverlapping, null_mut},
};

use nix::{errno::Errno, libc};
use socket2::{SockAddr, SockAddrStorage};
use tracing::debug;

/// Room for IP(V6)_PKTINFO and IP_TOS / IPV6_TCLASS
type CmsgBuf = [u64; 16];

struct Item {
	end: usize,
	dst: SocketAddr,
	src: Option<IpAddr>,
	/// ECN codepoint
	ecn: u8,
}

/// Datagrams queued for one socket, sent in batches with sendmmsg
#[derive(Default)]
pub struct Outbox {
	bytes: Vec<u8>,
	items: Vec<Item>,
}
impl Outbox {
	pub const BATCH: usize = 64;

	pub fn len(&self) -> usize {
		self.items.len()
	}

	/// Queue a datagram to `dst`, from the local address `src` (or the kernel's choice), with ECN codepoint `ecn`
	pub fn push(&mut self, datagram: &[u8], dst: SocketAddr, src: Option<IpAddr>, ecn: u8) {
		self.bytes.extend_from_slice(datagram);
		self.items.push(Item {
			end: self.bytes.len(),
			dst,
			src,
			ecn: ecn & 0b11,
		});
	}

	/// Send everything queued. `failed` gets each datagram that couldn't be sent (EAGAIN drops the rest silently).
	pub fn flush(&mut self, fd: RawFd, mut failed: impl FnMut(&[u8], SocketAddr, Errno)) {
		let mut start = 0;
		for chunk in self.items.chunks(Self::BATCH) {
			let mut names: [MaybeUninit<SockAddr>; Self::BATCH] =
				[const { MaybeUninit::uninit() }; Self::BATCH];
			let mut iovs: [libc::iovec; Self::BATCH] = unsafe { zeroed() };
			let mut cmsgs: [CmsgBuf; Self::BATCH] = [[0; 16]; Self::BATCH];
			let mut hdrs: [libc::mmsghdr; Self::BATCH] = unsafe { zeroed() };
			let mut ranges = [(0, 0); Self::BATCH];

			for (i, item) in chunk.iter().enumerate() {
				ranges[i] = (start, item.end);
				start = item.end;
				let name = names[i].write(SockAddr::from(item.dst));
				iovs[i] = libc::iovec {
					iov_base: self.bytes[ranges[i].0..].as_ptr() as *mut _,
					iov_len: ranges[i].1 - ranges[i].0,
				};
				let hdr = &mut hdrs[i].msg_hdr;
				hdr.msg_name = name.as_ptr() as *mut _;
				hdr.msg_namelen = name.len();
				hdr.msg_iov = &mut iovs[i];
				hdr.msg_iovlen = 1;
				hdr.msg_control = cmsgs[i].as_mut_ptr().cast();
				hdr.msg_controllen = size_of::<CmsgBuf>() as _;
				unsafe { encode_cmsgs(hdr, item) };
			}

			let mut sent = 0;
			let mut retried = false;
			while sent < chunk.len() {
				let ret = unsafe {
					libc::sendmmsg(
						fd,
						hdrs[sent..].as_mut_ptr(),
						(chunk.len() - sent) as _,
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
						debug!("Send queue full, dropping {} datagrams", chunk.len() - sent);
						break;
					}
					// An ICMP error that arrived since our last send is reported here (and cleared), rather than
					// belonging to this datagram: try it once more
					Err(
						Errno::ECONNREFUSED
						| Errno::EHOSTUNREACH
						| Errno::ENETUNREACH
						| Errno::EHOSTDOWN
						| Errno::EPROTO,
					) if !retried => retried = true,
					Err(e) => {
						let (from, to) = ranges[sent];
						failed(&self.bytes[from..to], chunk[sent].dst, e);
						sent += 1;
						retried = false;
					}
				}
			}
			for name in &mut names[..chunk.len()] {
				unsafe { name.assume_init_drop() };
			}
		}
		self.bytes.clear();
		self.items.clear();
	}
}

/// Write the source address and ECN control messages, and shrink msg_controllen to fit
unsafe fn encode_cmsgs(hdr: &mut libc::msghdr, item: &Item) {
	/// Returns the space used
	unsafe fn put<T>(cmsg: *mut libc::cmsghdr, level: i32, typ: i32, value: T) -> usize {
		unsafe {
			(*cmsg).cmsg_level = level;
			(*cmsg).cmsg_type = typ;
			(*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<T>() as _) as _;
			copy_nonoverlapping(&value, libc::CMSG_DATA(cmsg).cast::<T>(), 1);
			libc::CMSG_SPACE(size_of::<T>() as _) as usize
		}
	}
	unsafe {
		let mut len = 0;
		let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
		let v4 = item.dst.is_ipv4();
		if let Some(src) = item.src {
			len += match src {
				IpAddr::V4(ip) => put(
					cmsg,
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
				IpAddr::V6(ip) => put(
					cmsg,
					libc::IPPROTO_IPV6,
					libc::IPV6_PKTINFO,
					libc::in6_pktinfo {
						ipi6_addr: libc::in6_addr {
							s6_addr: ip.octets(),
						},
						ipi6_ifindex: 0,
					},
				),
			};
			cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
		}
		if item.ecn != 0 {
			let (level, typ) = if v4 {
				(libc::IPPROTO_IP, libc::IP_TOS)
			} else {
				(libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
			};
			len += put(cmsg, level, typ, item.ecn as libc::c_int);
		}
		hdr.msg_controllen = len as _;
		if len == 0 {
			hdr.msg_control = null_mut();
		}
	}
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
	use quinn_udp::{EcnCodepoint, RecvMeta, UdpSocketState};
	use socket2::{Domain, Protocol, Socket, Type};
	use std::{io::IoSliceMut, net::Ipv4Addr, os::fd::AsRawFd, thread::sleep, time::Duration};

	fn socket() -> (Socket, UdpSocketState) {
		let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
		socket
			.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
			.unwrap();
		socket.set_nonblocking(true).unwrap();
		let state = UdpSocketState::new((&socket).into()).unwrap();
		state.enable_transport_errors((&socket).into()).unwrap();
		(socket, state)
	}

	/// A batch bigger than one sendmmsg, each datagram with its own ECN, arrives intact from the requested source
	#[test]
	fn outbox_batches_with_ecn() {
		let (tx, _) = socket();
		let (rx, rx_state) = socket();
		let dst = rx.local_addr().unwrap().as_socket().unwrap();
		let mut out = Outbox::default();
		let count = Outbox::BATCH + 3;
		for i in 0..count {
			let ecn = [0, 0b01, 0b10, 0b11][i % 4];
			out.push(&[i as u8; 10], dst, Some(Ipv4Addr::LOCALHOST.into()), ecn);
		}
		out.flush(tx.as_raw_fd(), |_, dst, e| {
			panic!("send to {dst} failed: {e}")
		});
		assert_eq!(out.len(), 0);

		let mut received = 0;
		let mut bufs = vec![[0u8; 64]; quinn_udp::BATCH_SIZE];
		let mut meta = [RecvMeta::default(); quinn_udp::BATCH_SIZE];
		while received < count {
			let mut slices: Vec<_> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
			let n = rx_state.recv((&rx).into(), &mut slices, &mut meta).unwrap();
			for (buf, m) in bufs.iter().zip(&meta[..n]) {
				// GRO may coalesce: split by stride
				for datagram in buf[..m.len].chunks(m.stride) {
					let i = datagram[0] as usize;
					assert_eq!(datagram, &[i as u8; 10]);
					assert_eq!(
						m.ecn,
						EcnCodepoint::from_bits([0, 0b01, 0b10, 0b11][i % 4]),
						"datagram {i}"
					);
					assert_eq!(m.dst_ip, Some(Ipv4Addr::LOCALHOST.into()));
					received += 1;
				}
			}
		}
		assert_eq!(received, count);
	}

	/// Sending to a closed port queues an ICMP port unreachable that quotes our datagram
	#[test]
	fn error_queue_quotes_datagram() {
		let (tx, _) = socket();
		let (closed, _) = socket();
		let dst = closed.local_addr().unwrap().as_socket().unwrap();
		drop(closed);

		let mut out = Outbox::default();
		out.push(b"quote me", dst, None, 0);
		out.flush(tx.as_raw_fd(), |_, dst, e| {
			panic!("send to {dst} failed: {e}")
		});

		let mut buf = [0u8; 256];
		let err = (0..100)
			.find_map(|_| {
				let err = recv_err(tx.as_raw_fd(), &mut buf).unwrap();
				if err.is_none() {
					sleep(Duration::from_millis(10));
				}
				err
			})
			.expect("an error queue entry");
		assert_eq!(err.origin, libc::SO_EE_ORIGIN_ICMP);
		assert_eq!((err.typ, err.code), (3, 3), "port unreachable");
		assert_eq!(err.errno, libc::ECONNREFUSED as u32);
		assert_eq!(err.dst, Some(dst));
		assert_eq!(&buf[..err.len], b"quote me");
		assert!(recv_err(tx.as_raw_fd(), &mut buf).unwrap().is_none());
	}
}
