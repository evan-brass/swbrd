//! Giving an SCTP association to the application, with who it is and where it could connect directly

use std::{
	io::{IoSlice, Result},
	net::SocketAddrV6,
	os::{
		fd::{AsRawFd, BorrowedFd},
		unix::net::UnixDatagram,
	},
};

use nix::sys::socket::{ControlMessage, MsgFlags, UnixAddr, sendmsg};

const PATH: &str = "/run/switchboard/app-sctp";

/// The address (16 bytes), the port (2 bytes, big endian), our fingerprint (32 bytes), then the certificate (DER)
fn encode(public: SocketAddrV6, fingerprint: &[u8; 32], certificate: &[u8]) -> Vec<u8> {
	let port = public.port().to_be_bytes();
	[&public.ip().octets()[..], &port, fingerprint, certificate].concat()
}

/// Send an association to the application, if it's running and keeping up. `public` is where the client's DTLS connection
/// can be reached without TURN, `fingerprint` is the SHA-256 of the certificate that we used, which has to be repeated when
/// renegotiating, and `certificate` is what the client proved to have the key of.
pub fn send(
	socket: &UnixDatagram,
	association: BorrowedFd,
	public: SocketAddrV6,
	fingerprint: &[u8; 32],
	certificate: &[u8],
) -> Result<()> {
	let fds = [association.as_raw_fd()];
	sendmsg(
		socket.as_raw_fd(),
		&[IoSlice::new(&encode(public, fingerprint, certificate))],
		&[ControlMessage::ScmRights(&fds)],
		MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
		Some(&UnixAddr::new(PATH)?),
	)?;
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn encodes() {
		let public = "[2001:db8::9:1234:5678]:4660".parse().unwrap();
		let encoded = encode(public, &[7; 32], b"certificate");
		assert_eq!(encoded[..16], public.ip().octets());
		assert_eq!(encoded[16..18], [0x12, 0x34]);
		assert_eq!(encoded[18..50], [7; 32]);
		assert_eq!(&encoded[50..], b"certificate");
	}
}
