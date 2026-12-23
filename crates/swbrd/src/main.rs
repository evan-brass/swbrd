//! The application behind dtlsd: answers clients' data channels. For now, that is renegotiating their connections, so that
//! they can leave TURN, and echoing binary messages.

mod args;
mod conn;
mod handoff;
mod sctp;
mod signal;

use std::{
	env,
	io::{self, ErrorKind},
	os::{fd::AsRawFd, unix::net::UnixDatagram},
	path::Path,
};

use conn::{Connection, MAX_MESSAGE, Progress};
use eyre::{Result, ensure, eyre};
use handoff::Client;
use mio::{Events, Interest, Poll, Registry, Token, unix::SourceFd};
use slab::Slab;
use socket2::Socket;
use tracing::{debug, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};

// The tokens of connections are their indices in the slab
const HANDOFF: Token = Token(usize::MAX);
const INTEREST: Interest = Interest::READABLE.add(Interest::WRITABLE);

struct Server {
	registry: Registry,
	connections: Slab<Connection>,
	/// Fits any message
	buf: Box<[u8]>,
}

impl Server {
	/// Take every waiting client from dtlsd
	fn receive(&mut self, handoff: &UnixDatagram) {
		loop {
			match handoff::next(handoff, &mut self.buf) {
				Err(e) if e.kind() == ErrorKind::WouldBlock => return,
				Err(e) if e.kind() == ErrorKind::Interrupted => {}
				Err(e) if e.kind() == ErrorKind::InvalidData => warn!("Received no client"),
				Err(e) => {
					warn!("{e} during handoff");
					return;
				}
				Ok((socket, client)) => {
					if let Err(e) = self.open(socket, client) {
						warn!("Dropping a client: {e}");
					}
				}
			}
		}
	}

	/// Messages may be waiting already: registering reports that
	fn open(&mut self, socket: Socket, client: Client) -> io::Result<()> {
		let connection = Connection::new(socket, client)?;
		let entry = self.connections.vacant_entry();
		self.registry.register(
			&mut SourceFd(&connection.socket.as_raw_fd()),
			Token(entry.key()),
			INTEREST,
		)?;
		let Client {
			public,
			fingerprint,
			..
		} = &connection.client;
		let hex: String = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
		info!("{public}: client {hex}");
		entry.insert(connection);
		Ok(())
	}

	fn on_connection(&mut self, key: usize) {
		let Some(connection) = self.connections.get_mut(key) else {
			return;
		};
		let fd = connection.socket.as_raw_fd();
		let result = connection.advance(&mut self.buf).and_then(|progress| {
			if progress == Progress::Yielded {
				// Reports it again if there is more
				let mut source = SourceFd(&fd);
				self.registry
					.reregister(&mut source, Token(key), INTEREST)?;
			}
			Ok(progress)
		});
		let public = connection.client.public;
		match result {
			Ok(Progress::Waiting | Progress::Yielded) => return,
			Ok(Progress::Ended) => info!("{public}: closed"),
			Err(e) => info!("{public}: closing: {e}"),
		}
		// dtlsd may still have the socket's file open for a moment, and then closing it isn't enough
		if let Err(e) = self.registry.deregister(&mut SourceFd(&fd)) {
			debug!("Failed to deregister {fd}: {e}");
		}
		self.connections.remove(key);
	}
}

/// Raise the limit on open files as far as we can
fn raise_fd_limit() -> io::Result<()> {
	use nix::sys::resource::{Resource::RLIMIT_NOFILE, getrlimit, setrlimit};
	let (_, hard) = getrlimit(RLIMIT_NOFILE)?;
	Ok(setrlimit(RLIMIT_NOFILE, hard, hard)?)
}

fn main() -> Result<()> {
	let ts = tracing_subscriber::fmt::Subscriber::builder()
		.with_env_filter(EnvFilter::from_default_env());
	SubscriberInitExt::try_init(ts)?;

	let mut argv = Vec::new();
	for arg in env::args_os().skip(1) {
		argv.push(arg.into_string().map_err(|a| eyre!("{a:?} isn't UTF-8"))?);
	}
	args::parse(argv.into_iter())?;
	ensure!(
		Path::new("/run/switchboard").is_dir(),
		"/run/switchboard doesn't exist"
	);
	raise_fd_limit()?;

	let mut poll = Poll::new()?;
	let mut events = Events::with_capacity(256);
	let handoff = handoff::bind()?;
	poll.registry().register(
		&mut SourceFd(&handoff.as_raw_fd()),
		HANDOFF,
		Interest::READABLE,
	)?;
	info!("Waiting for dtlsd");

	let mut server = Server {
		registry: poll.registry().try_clone()?,
		connections: Slab::new(),
		buf: vec![0; MAX_MESSAGE].into(),
	};
	loop {
		match poll.poll(&mut events, None) {
			Err(e) if e.kind() == ErrorKind::Interrupted => continue,
			v => v?,
		}
		let mut receive = false;
		for e in events.iter() {
			match e.token() {
				HANDOFF => receive = true,
				Token(key) => server.on_connection(key),
			}
		}
		// Last, because new connections reuse the tokens of closed ones, which may have had more events
		if receive {
			server.receive(&handoff);
		}
	}
}
