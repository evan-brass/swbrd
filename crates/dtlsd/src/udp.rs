//! UDP sockets. They aren't connected, because clients move: each datagram says where it's from and to, and each send
//! chooses its source address.

use std::{
	io::{Error, ErrorKind, IoSlice, IoSliceMut, Result},
	mem::size_of_val,
	net::{Ipv6Addr, SocketAddrV6},
	os::fd::{AsRawFd, RawFd},
};

use nix::{
	cmsg_space,
	errno::Errno,
	libc,
	sys::socket::{
		ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn6, recvmsg, sendmsg, setsockopt,
		sockopt::{Ipv6OrigDstAddr, Ipv6RecvErr},
	},
};
use socket2::{Domain, Protocol, Socket, Type};
use tracing::debug;

fn set(socket: &Socket, name: i32, value: i32) -> Result<()> {
	// SAFETY: the pointer and length are those of the value
	let ret = unsafe {
		libc::setsockopt(
			socket.as_raw_fd(),
			libc::IPPROTO_IPV6,
			name,
			(&raw const value).cast(),
			size_of_val(&value) as _,
		)
	};
	Ok(Errno::result(ret).map(drop)?)
}

fn open(addr: SocketAddrV6) -> Result<Socket> {
	let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
	socket.set_only_v6(true)?;
	socket.set_nonblocking(true)?;
	set(&socket, libc::IPV6_FREEBIND, 1)?; // Our addresses are routed to us, but not assigned
	// Where a datagram was going (PKTINFO has no port)
	setsockopt(&socket, Ipv6OrigDstAddr, &true)?;
	socket.bind(&addr.into())?;
	Ok(socket)
}

/// The socket for everyone without a connection. It only gets what is steered to it, so its own address doesn't matter.
pub fn listener() -> Result<Socket> {
	open(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
}

/// A connection's socket, which can send from any address
pub fn connection(addr: SocketAddrV6) -> Result<Socket> {
	let socket = open(addr)?;
	// Never fragment, and refuse what doesn't fit the path MTU. The error queue is the only way to learn that MTU.
	set(&socket, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_DO)?;
	setsockopt(&socket, Ipv6RecvErr, &true)?;
	Ok(socket)
}

/// How many failed reads in a row are plausible
const MAX_ERRORS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram {
	pub len: usize,
	pub from: SocketAddrV6,
	pub to: SocketAddrV6,
}

fn address(a: libc::sockaddr_in6) -> SocketAddrV6 {
	let ip = Ipv6Addr::from_octets(a.sin6_addr.s6_addr);
	SocketAddrV6::new(ip, u16::from_be(a.sin6_port), 0, 0)
}

/// Read a datagram. None if there is nothing to read.
pub fn recv(socket: &Socket, buf: &mut [u8]) -> Result<Option<Datagram>> {
	let mut control = cmsg_space!(libc::sockaddr_in6);
	for _ in 0..MAX_ERRORS {
		let mut iov = [IoSliceMut::new(buf)];
		let flags = MsgFlags::MSG_DONTWAIT;
		let fd = socket.as_raw_fd();
		let message = match recvmsg::<SockaddrIn6>(fd, &mut iov, Some(&mut control), flags) {
			Ok(message) => message,
			Err(Errno::EAGAIN) => return Ok(None),
			// An ICMP error about something we sent, now cleared: it matters when we send again
			Err(_) => continue,
		};
		let from = message.address.map(SocketAddrV6::from);
		let to = message.cmsgs()?.find_map(|c| match c {
			ControlMessageOwned::Ipv6OrigDstAddr(a) => Some(address(a)),
			_ => None,
		});
		if let (Some(from), Some(to)) = (from, to) {
			return Ok(Some(Datagram {
				len: message.bytes,
				from: SocketAddrV6::new(*from.ip(), from.port(), 0, from.scope_id()),
				to,
			}));
		}
	}
	Err(ErrorKind::Other.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
	/// It doesn't fit the path MTU, which is this
	TooBig(u32),
	Other(Errno),
}

/// Send a datagram from an address of ours. A full send queue drops it silently.
pub fn send(
	socket: &Socket,
	to: SocketAddrV6,
	from: Ipv6Addr,
	data: &[u8],
) -> std::result::Result<(), Refused> {
	let info = libc::in6_pktinfo {
		ipi6_addr: libc::in6_addr {
			s6_addr: from.octets(),
		},
		ipi6_ifindex: 0,
	};
	let control = [ControlMessage::Ipv6PacketInfo(&info)];
	let iov = [IoSlice::new(data)];
	let mut retried = false;
	loop {
		let flags = MsgFlags::MSG_DONTWAIT;
		let fd = socket.as_raw_fd();
		match sendmsg(fd, &iov, &control, flags, Some(&SockaddrIn6::from(to))) {
			Ok(_) => return Ok(()),
			Err(Errno::EINTR) => {}
			Err(Errno::EAGAIN | Errno::ENOBUFS) => return Ok(()),
			// An ICMP error about an earlier datagram is reported now, whatever we're sending (EMSGSIZE too, however
			// small this one is). Try once more, to get this one's own error.
			Err(_) if !retried => {
				retried = true;
				refused_mtu(fd);
			}
			Err(e) => {
				return Err(match (e, refused_mtu(fd)) {
					(Errno::EMSGSIZE, Some(mtu)) => Refused::TooBig(mtu),
					_ => Refused::Other(e),
				});
			}
		}
	}
}

/// Empty the error queue. Returns the MTU that the last refused send didn't fit, if there was one.
pub fn refused_mtu(fd: RawFd) -> Option<u32> {
	let mut control = cmsg_space!([u64; 32]);
	let mut mtu = None;
	loop {
		let flags = MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT;
		let message = match recvmsg::<SockaddrIn6>(fd, &mut [], Some(&mut control), flags) {
			Ok(message) => message,
			Err(Errno::EINTR) => continue,
			Err(Errno::EAGAIN) => return mtu,
			Err(e) => {
				debug!("Reading errors: {}", Error::from(e));
				return mtu;
			}
		};
		for control in message.cmsgs().into_iter().flatten() {
			if let ControlMessageOwned::Ipv6RecvErr(e, _) = control
				&& e.ee_origin == libc::SO_EE_ORIGIN_LOCAL
				&& e.ee_errno == libc::EMSGSIZE as u32
			{
				mtu = Some(e.ee_info);
			}
		}
	}
}
