//! The SCTP listener. It is bound to the TUN, so only our own clients reach it.

use std::{
	io::{ErrorKind, Result},
	mem::size_of,
	net::{Ipv6Addr, SocketAddrV6},
	os::fd::AsRawFd,
};

use nix::{errno::Errno, libc};
use socket2::{Domain, Protocol, Socket, Type};

/// The only port whose associations are paired with their certificate
pub const PORT: u16 = 5000;

// linux/sctp.h
const SCTP_INITMSG: i32 = 2;
const SCTP_RECONFIG_SUPPORTED: i32 = 117;
const SCTP_ENABLE_STREAM_RESET: i32 = 118;
const ENABLE_RESET_STREAM_REQ: u32 = 1;
const ENABLE_RESET_ASSOC_REQ: u32 = 2;
const ENABLE_CHANGE_ASSOC_REQ: u32 = 4;

/// Streams in each direction. Chrome uses 1024, and announces 65535: those would cost megabytes per association.
const STREAMS: u16 = 1024;

#[repr(C)]
struct InitMsg {
	out_streams: u16,
	max_in_streams: u16,
	max_attempts: u16,
	max_timeout: u16,
}

#[repr(C)]
struct AssocValue {
	assoc_id: i32,
	value: u32,
}

fn set<T>(socket: &Socket, name: i32, value: T) -> Result<()> {
	// SAFETY: the pointer and length are those of the value
	let ret = unsafe {
		libc::setsockopt(
			socket.as_raw_fd(),
			libc::IPPROTO_SCTP,
			name,
			(&raw const value).cast(),
			size_of::<T>() as _,
		)
	};
	Ok(Errno::result(ret).map(drop)?)
}

/// Accepted sockets inherit all of the options, the binding to the interface included: `accept` undoes that one
pub fn listen(address: Ipv6Addr, interface: &str) -> Result<Socket> {
	let protocol = Protocol::from(libc::IPPROTO_SCTP);
	let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(protocol))?;
	socket.set_nonblocking(true)?;
	// Applications may still have sockets from before we were restarted
	socket.set_reuse_address(true)?;
	socket.bind_device(Some(interface.as_bytes()))?;
	let initmsg = InitMsg {
		out_streams: STREAMS,
		max_in_streams: STREAMS,
		max_attempts: 0, // The defaults
		max_timeout: 0,
	};
	set(&socket, SCTP_INITMSG, initmsg)?;
	// Closing a data channel resets its stream. That has to be negotiated, so the application can't enable it later.
	let resets = ENABLE_RESET_STREAM_REQ | ENABLE_RESET_ASSOC_REQ | ENABLE_CHANGE_ASSOC_REQ;
	for (name, value) in [
		(SCTP_RECONFIG_SUPPORTED, 1),
		(SCTP_ENABLE_STREAM_RESET, resets),
	] {
		set(&socket, name, AssocValue { assoc_id: 0, value })?;
	}
	socket.bind(&SocketAddrV6::new(address, PORT, 0, 0).into())?;
	socket.listen(128)?;
	Ok(socket)
}

/// The next association and its address, or None if there are no more
pub fn accept(listener: &Socket) -> Result<Option<(Socket, SocketAddrV6)>> {
	loop {
		match listener.accept() {
			Ok((socket, peer)) => {
				socket.set_nonblocking(true)?;
				// The kernel doesn't find the association of an ICMP error if its socket is bound to an interface, so it
				// would never hear of a Packet Too Big. This needs CAP_NET_RAW.
				socket.bind_device(None)?;
				let peer = peer.as_socket_ipv6().ok_or(ErrorKind::Unsupported)?;
				return Ok(Some((socket, peer)));
			}
			Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
			Err(e)
				if matches!(
					e.kind(),
					ErrorKind::Interrupted | ErrorKind::ConnectionAborted
				) => {}
			Err(e) => return Err(e),
		}
	}
}
