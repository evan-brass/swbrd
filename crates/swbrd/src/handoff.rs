//! Receiving clients from `dtlsd`: it terminates their DTLS, then sends us the socket of their SCTP association

use std::{
	fs,
	io::{self, ErrorKind, IoSliceMut},
	net::{Ipv6Addr, SocketAddrV6},
	os::{
		fd::{AsRawFd, FromRawFd, OwnedFd},
		unix::net::UnixDatagram,
	},
};

use eyre::{Result, WrapErr};
use nix::{
	cmsg_space,
	sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
};
use sha2::{Digest, Sha256};
use socket2::Socket;

const PATH: &str = "/run/switchboard/app-sctp";
/// The most fds that one message can carry
const SCM_MAX_FD: usize = 253;

/// Who a client is, and what it takes to renegotiate its connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
	/// Where dtlsd can be reached without TURN, for this client only
	pub public: SocketAddrV6,
	/// The SHA-256 of dtlsd's certificate
	pub server_fingerprint: [u8; 32],
	/// The SHA-256 of the client's certificate, which it proved to have the key of
	pub fingerprint: [u8; 32],
}
impl Client {
	/// The address (16 bytes), the port (2 bytes, big endian), dtlsd's fingerprint (32 bytes), then the client's
	/// certificate (DER)
	fn decode(data: &[u8]) -> Option<Self> {
		let (address, data) = data.split_first_chunk::<16>()?;
		let (port, data) = data.split_first_chunk()?;
		let (server_fingerprint, certificate) = data.split_first_chunk()?;
		let port = u16::from_be_bytes(*port);
		(!certificate.is_empty()).then(|| Self {
			public: SocketAddrV6::new(Ipv6Addr::from(*address), port, 0, 0),
			server_fingerprint: *server_fingerprint,
			fingerprint: Sha256::digest(certificate).into(),
		})
	}
}

/// Bind the socket. Unix sockets' paths outlive them, so this replaces what is there.
pub fn bind() -> Result<UnixDatagram> {
	let socket = match fs::remove_file(PATH) {
		Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
		_ => UnixDatagram::bind(PATH),
	}
	.wrap_err_with(|| format!("Failed to bind {PATH} (its directory has to exist)"))?;
	socket.set_nonblocking(true)?;
	Ok(socket)
}

/// The next client that was sent to us, if any. The error is WouldBlock once there are no more, and InvalidData for a
/// message that isn't exactly one socket and its client.
pub fn next(handoff: &UnixDatagram, buf: &mut [u8]) -> io::Result<(Socket, Client)> {
	// Room for as many as a message can have, because any that don't fit would leak
	let mut control = cmsg_space!([i32; SCM_MAX_FD]);
	let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC;
	let mut data = [IoSliceMut::new(buf)];
	let message = recvmsg::<()>(handoff.as_raw_fd(), &mut data, Some(&mut control), flags)?;
	let mut fds = Vec::new();
	for control in message.cmsgs()? {
		if let ControlMessageOwned::ScmRights(received) = control {
			// SAFETY: the kernel just opened these for us
			fds.extend(
				received
					.iter()
					.map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) }),
			);
		}
	}
	let is_whole = !message.flags.contains(MsgFlags::MSG_TRUNC);
	let len = message.bytes;
	let client = Client::decode(&buf[..len]).filter(|_| is_whole);
	match (fds.pop(), fds.is_empty(), client) {
		(Some(fd), true, Some(client)) => Ok((fd.into(), client)),
		_ => Err(ErrorKind::InvalidData.into()),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use nix::sys::socket::{ControlMessage, sendmsg};
	use std::{io::IoSlice, net::UdpSocket};

	#[test]
	fn receives_one_client_each() {
		let (tx, rx) = UnixDatagram::pair().unwrap();
		let send = |data: &[u8], fds: &[i32]| {
			let rights = [ControlMessage::ScmRights(fds)];
			let control = if fds.is_empty() { &[][..] } else { &rights };
			let data = [IoSlice::new(data)];
			sendmsg::<()>(tx.as_raw_fd(), &data, control, MsgFlags::empty(), None).unwrap()
		};
		let public: SocketAddrV6 = "[2001:db8::9:1234:5678]:4660".parse().unwrap();
		let mut data = [&public.ip().octets()[..], &[0x12, 0x34], &[7; 32]].concat();
		let socket = UdpSocket::bind("[::1]:0").unwrap();
		let fd = socket.as_raw_fd();
		send(&data, &[fd]); // No certificate
		data.extend(b"abc");
		send(&data, &[]);
		send(&data, &[fd, fd]);
		send(&data[..17], &[fd]);
		send(&[&data[..], &[0; 200]].concat(), &[fd]); // Doesn't fit
		send(&data, &[fd]);
		let mut buf = [0; 100];
		for _ in 0..5 {
			let e = next(&rx, &mut buf).unwrap_err();
			assert_eq!(e.kind(), ErrorKind::InvalidData);
		}
		let (received, client) = next(&rx, &mut buf).unwrap();
		let address = received.local_addr().unwrap().as_socket();
		assert_eq!(address, socket.local_addr().ok());
		assert_eq!(client.public, public);
		assert_eq!(client.server_fingerprint, [7; 32]);
		assert_eq!(client.fingerprint[..4], [0xba, 0x78, 0x16, 0xbf]); // FIPS 180-2's example
		assert_eq!(
			next(&rx, &mut buf).unwrap_err().kind(),
			ErrorKind::WouldBlock
		);
	}
}
