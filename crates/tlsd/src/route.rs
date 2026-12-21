//! Which application gets a connection, and giving it away

use std::{
	io,
	os::fd::{AsRawFd, BorrowedFd},
	os::unix::net::UnixDatagram,
};

use nix::sys::socket::{ControlMessage, MsgFlags, UnixAddr, sendmsg};

pub const ALPN_TURN: &[u8] = b"stun.turn";
pub const ALPN_HTTP2: &[u8] = b"h2";
pub const ALPN_HTTP1: &[u8] = b"http/1.1";

/// How many bytes of application data are enough to tell the protocols apart
pub const PEEK: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
	Http1,
	Http2,
	Turn,
}
impl App {
	/// Where the application receives its connections
	fn path(self) -> &'static str {
		match self {
			Self::Http1 => "/run/switchboard/app-http1",
			Self::Http2 => "/run/switchboard/app-http2",
			Self::Turn => "/run/switchboard/app-turn",
		}
	}

	/// Choose by port, then by the negotiated ALPN protocol. None if only the application data can tell.
	pub fn from_handshake(turn_only: bool, alpn: Option<&[u8]>) -> Option<Self> {
		match alpn {
			_ if turn_only => Some(Self::Turn),
			Some(ALPN_TURN) => Some(Self::Turn),
			Some(ALPN_HTTP2) => Some(Self::Http2),
			Some(ALPN_HTTP1) => Some(Self::Http1),
			_ => None,
		}
	}

	/// Choose by the first (up to `PEEK`) bytes of application data. None if more are needed.
	pub fn from_data(data: &[u8]) -> Option<Self> {
		match data {
			// STUN messages start with two zero bits, and HTTP with a letter. (ChannelData can't come first.)
			[0..0x40, ..] => Some(Self::Turn),
			// HTTP/2's connection preface is "PRI * HTTP/2.0..."
			[b'P', b'R', b'I', b' ', ..] => Some(Self::Http2),
			[_, _, _, _, ..] => Some(Self::Http1),
			_ => None,
		}
	}

	/// Send a connection to the application, if it's running and keeping up
	pub fn send(self, socket: &UnixDatagram, connection: BorrowedFd) -> io::Result<()> {
		let fds = [connection.as_raw_fd()];
		sendmsg(
			socket.as_raw_fd(),
			&[],
			&[ControlMessage::ScmRights(&fds)],
			MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
			Some(&UnixAddr::new(self.path())?),
		)?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn by_handshake() {
		assert_eq!(App::from_handshake(true, None), Some(App::Turn));
		assert_eq!(App::from_handshake(true, Some(ALPN_TURN)), Some(App::Turn));
		assert_eq!(App::from_handshake(false, None), None);
		for (alpn, app) in [
			(ALPN_TURN, App::Turn),
			(ALPN_HTTP2, App::Http2),
			(ALPN_HTTP1, App::Http1),
		] {
			assert_eq!(App::from_handshake(false, Some(alpn)), Some(app));
		}
	}

	#[test]
	fn by_data() {
		for (data, app) in [
			(&b""[..], None),
			(b"\x00", Some(App::Turn)),
			(b"\x00\x03\x00\x08", Some(App::Turn)),
			(b"P", None),
			(b"PRI", None),
			(b"PRI ", Some(App::Http2)),
			(b"PRIX", Some(App::Http1)),
			(b"POST", Some(App::Http1)),
			(b"GET ", Some(App::Http1)),
		] {
			assert_eq!(App::from_data(data), app, "{data:?}");
		}
	}
}
