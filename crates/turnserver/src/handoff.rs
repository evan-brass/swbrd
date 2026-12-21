//! Receiving TLS clients from `tlsd`: it does the handshake, then sends us the socket, which the kernel decrypts

use std::{
	fs,
	io::{self, ErrorKind},
	os::{
		fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
		unix::net::UnixDatagram,
	},
};

use eyre::{Result, WrapErr};
use nix::{
	cmsg_space,
	sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
};
use socket2::Socket;
use tracing::warn;

use crate::{server::Server, table::Kind};

const PATH: &str = "/run/switchboard/app-turn";
/// The most fds that one message can carry
const SCM_MAX_FD: usize = 253;

/// Bind the socket. Unix sockets have no SO_REUSEPORT, and their paths outlive them, so this replaces what is there.
pub fn bind() -> Result<UnixDatagram> {
	match fs::remove_file(PATH) {
		Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
		_ => UnixDatagram::bind(PATH),
	}
	.wrap_err_with(|| format!("Failed to bind {PATH} (its directory has to exist)"))
}

/// The socket that the first process bound: workers get it as their standard input
pub fn inherit() -> io::Result<UnixDatagram> {
	Ok(io::stdin().as_fd().try_clone_to_owned()?.into())
}

/// The next socket that was sent to us, if any. The error is WouldBlock once there are no more, and InvalidData for a
/// message without exactly one socket.
fn next(handoff: &UnixDatagram) -> io::Result<Socket> {
	// Room for as many as a message can have, because any that don't fit would leak
	let mut control = cmsg_space!([i32; SCM_MAX_FD]);
	let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC;
	let message = recvmsg::<()>(handoff.as_raw_fd(), &mut [], Some(&mut control), flags)?;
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
	match (fds.pop(), fds.is_empty()) {
		(Some(fd), true) => Ok(fd.into()),
		_ => Err(ErrorKind::InvalidData.into()),
	}
}

/// Serve every waiting TLS client
pub fn receive(handoff: &UnixDatagram, server: &mut Server) {
	loop {
		match next(handoff) {
			Err(e) if e.kind() == ErrorKind::WouldBlock => return,
			Err(e) if e.kind() == ErrorKind::Interrupted => {}
			Err(e) if e.kind() == ErrorKind::InvalidData => warn!("Received no socket"),
			Err(e) => {
				warn!("{e} during handoff");
				return;
			}
			Ok(stream) => {
				let served = stream.peer_addr().and_then(|peer| {
					let peer = peer.as_socket().ok_or(ErrorKind::Unsupported)?;
					server.on_accept(stream, Kind::Tls, peer)
				});
				if let Err(e) = served {
					warn!("Dropping TLS connection: {e}");
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use nix::sys::socket::{ControlMessage, sendmsg};
	use std::net::{TcpListener, TcpStream};

	#[test]
	fn receives_one_socket_each() {
		let (tx, rx) = UnixDatagram::pair().unwrap();
		let send = |fds: &[i32]| {
			let rights = [ControlMessage::ScmRights(fds)];
			let control = if fds.is_empty() { &[][..] } else { &rights };
			sendmsg::<()>(tx.as_raw_fd(), &[], control, MsgFlags::empty(), None).unwrap()
		};
		let listener = TcpListener::bind("[::1]:0").unwrap();
		let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
		let fd = stream.as_raw_fd();
		send(&[fd]);
		send(&[]);
		send(&[fd, fd]);
		send(&[fd]);
		let peer = stream.peer_addr().unwrap();
		let peer_of = |socket: Socket| socket.peer_addr().unwrap().as_socket().unwrap();
		assert_eq!(next(&rx).map(peer_of).unwrap(), peer);
		for _ in 0..2 {
			assert_eq!(next(&rx).unwrap_err().kind(), ErrorKind::InvalidData);
		}
		assert_eq!(next(&rx).map(peer_of).unwrap(), peer);
		assert_eq!(next(&rx).unwrap_err().kind(), ErrorKind::WouldBlock);
	}
}
