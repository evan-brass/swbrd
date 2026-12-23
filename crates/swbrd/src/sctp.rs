//! Messages on the kernel's SCTP sockets, with the stream and payload protocol identifier (PPID) that data channels use

use std::{
	io::Result,
	mem::{size_of, zeroed},
	os::fd::AsRawFd,
	ptr,
};

use nix::{errno::Errno, libc};
use socket2::Socket;

// linux/sctp.h
const SCTP_NODELAY: i32 = 3;
const SCTP_MAXSEG: i32 = 13;
const SCTP_RECVRCVINFO: i32 = 32;
const SCTP_SNDINFO: i32 = 2;
const SCTP_RCVINFO: i32 = 3;

/// The most data per chunk. dtlsd's packets may have to shrink to an IPv6 path of 1280 bytes, and chunks can't be split
/// again once they're queued: one that is too large would stall the association.
const MAX_SEGMENT: u32 = 1100;

#[repr(C)]
struct AssocValue {
	assoc_id: i32,
	value: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SndInfo {
	stream: u16,
	flags: u16,
	/// Big endian
	ppid: u32,
	context: u32,
	assoc_id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RcvInfo {
	stream: u16,
	ssn: u16,
	flags: u16,
	/// Big endian
	ppid: u32,
	tsn: u32,
	cumulative_tsn: u32,
	context: u32,
	assoc_id: i32,
}

/// Part of a message, or all of it
#[derive(Debug, PartialEq, Eq)]
pub struct Received {
	pub len: usize,
	pub stream: u16,
	pub ppid: u32,
	/// Whether this is where the message ends
	pub is_end: bool,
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

/// Prepare an association. Fails for sockets that aren't SCTP.
pub fn configure(socket: &Socket) -> Result<()> {
	let max_segment = AssocValue {
		assoc_id: 0,
		value: MAX_SEGMENT,
	};
	set(socket, SCTP_MAXSEG, max_segment)?;
	set(socket, SCTP_NODELAY, 1i32)?;
	set(socket, SCTP_RECVRCVINFO, 1i32)?;
	socket.set_nonblocking(true)
}

/// Aligned for a cmsghdr, and larger than either control message
type Control = [u64; 8];

/// None once the association has ended. The error is WouldBlock when there is nothing to receive.
pub fn recv(socket: &Socket, buf: &mut [u8]) -> Result<Option<Received>> {
	let mut control: Control = [0; 8];
	let mut iov = libc::iovec {
		iov_base: buf.as_mut_ptr().cast(),
		iov_len: buf.len(),
	};
	// SAFETY: all zeroes is a valid msghdr
	let mut msg: libc::msghdr = unsafe { zeroed() };
	msg.msg_iov = &mut iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.as_mut_ptr().cast();
	msg.msg_controllen = size_of::<Control>() as _;
	// SAFETY: everything that msg points to outlives the call
	let len = Errno::result(unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) })?;
	if len == 0 {
		return Ok(None); // SCTP has no empty messages
	}
	let mut received = Received {
		len: len as usize,
		stream: 0,
		ppid: 0,
		is_end: msg.msg_flags & libc::MSG_EOR != 0,
	};
	// SAFETY: the kernel filled in the control messages and their lengths, and the data may be unaligned
	unsafe {
		let mut header = libc::CMSG_FIRSTHDR(&msg);
		while let Some(h) = header.as_ref() {
			if (h.cmsg_level, h.cmsg_type) == (libc::IPPROTO_SCTP, SCTP_RCVINFO) {
				let info: RcvInfo = ptr::read_unaligned(libc::CMSG_DATA(h).cast());
				received.stream = info.stream;
				received.ppid = u32::from_be(info.ppid);
			}
			header = libc::CMSG_NXTHDR(&msg, h);
		}
	}
	Ok(Some(received))
}

/// Send a message: all of it, or nothing. The error is WouldBlock while there's no room.
pub fn send(socket: &Socket, stream: u16, ppid: u32, data: &[u8]) -> Result<()> {
	let mut control: Control = [0; 8];
	let mut iov = libc::iovec {
		iov_base: data.as_ptr().cast_mut().cast(),
		iov_len: data.len(),
	};
	let info = SndInfo {
		stream,
		flags: 0,
		ppid: ppid.to_be(),
		context: 0,
		assoc_id: 0,
	};
	const LEN: u32 = size_of::<SndInfo>() as u32;
	// SAFETY: all zeroes is a valid msghdr, the control buffer fits a SndInfo, and sendmsg only reads
	let ret = unsafe {
		let mut msg: libc::msghdr = zeroed();
		msg.msg_iov = &mut iov;
		msg.msg_iovlen = 1;
		msg.msg_control = control.as_mut_ptr().cast();
		msg.msg_controllen = libc::CMSG_SPACE(LEN) as _;
		let header = libc::CMSG_FIRSTHDR(&msg);
		(*header).cmsg_level = libc::IPPROTO_SCTP;
		(*header).cmsg_type = SCTP_SNDINFO;
		(*header).cmsg_len = libc::CMSG_LEN(LEN) as _;
		ptr::write_unaligned(libc::CMSG_DATA(header).cast(), info);
		libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
	};
	Ok(Errno::result(ret).map(drop)?)
}
