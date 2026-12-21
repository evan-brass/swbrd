//! Serves static files to the HTTPS connections that tlsd hands over (their encryption is the kernel's: kTLS), and
//! redirects plain HTTP to HTTPS. HTTP/1.1 only.

mod args;
mod conn;
mod handoff;
mod request;
mod response;

use std::{
	env,
	io::{self, ErrorKind},
	net::{Ipv6Addr, SocketAddr, SocketAddrV6},
	os::{fd::AsRawFd, unix::net::UnixDatagram},
	path::Path,
	time::{Duration, Instant},
};

use args::Args;
use conn::{Connection, Context};
use eyre::{Result, WrapErr, ensure, eyre};
use mio::{Events, Interest, Poll, Registry, Token, unix::SourceFd};
use response::Files;
use slab::Slab;
use socket2::{Domain, Protocol, Socket, Type};
use tracing::{debug, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};

/// How often we look for connections to time out
const SWEEP: Duration = Duration::from_secs(10);
/// Request heads have to fit in this
const BUFFER: usize = 8192;

// The tokens of connections are their indices in the slab
const HTTP: Token = Token(usize::MAX);
const HANDOFF: Token = Token(usize::MAX - 1);

struct Server {
	registry: Registry,
	connections: Slab<Connection>,
	files: Files,
	buf: Box<[u8]>,
	https_port: u16,
}

impl Server {
	/// Accept every waiting plain HTTP connection
	fn accept(&mut self, listener: &Socket) {
		loop {
			match listener.accept() {
				Err(e)
					if matches!(
						e.kind(),
						ErrorKind::Interrupted | ErrorKind::ConnectionAborted
					) => {}
				Err(e) if e.kind() == ErrorKind::WouldBlock => return,
				Err(e) => {
					warn!("{e} during accept");
					return;
				}
				Ok((socket, _)) => {
					let opened = socket
						.set_nonblocking(true)
						.and_then(|()| socket.set_tcp_nodelay(true))
						.and_then(|()| self.open(socket, false));
					if let Err(e) = opened {
						warn!("Dropping a new connection: {e}");
					}
				}
			}
		}
	}

	/// Take every waiting HTTPS connection from tlsd. They're already non-blocking, with TCP_NODELAY.
	fn receive(&mut self, handoff: &UnixDatagram) {
		loop {
			match handoff::next(handoff) {
				Err(e) if e.kind() == ErrorKind::WouldBlock => return,
				Err(e) if e.kind() == ErrorKind::Interrupted => {}
				Err(e) if e.kind() == ErrorKind::InvalidData => warn!("Received no socket"),
				Err(e) => {
					warn!("{e} during handoff");
					return;
				}
				Ok(socket) => {
					if let Err(e) = self.open(socket, true) {
						warn!("Dropping an HTTPS connection: {e}");
					}
				}
			}
		}
	}

	/// Start serving a connection. A request may be waiting already: registering reports that.
	fn open(&mut self, socket: Socket, secure: bool) -> io::Result<()> {
		let entry = self.connections.vacant_entry();
		let key = entry.key();
		self.registry.register(
			&mut SourceFd(&socket.as_raw_fd()),
			Token(key),
			Interest::READABLE | Interest::WRITABLE,
		)?;
		debug!(
			"Connection {key}: {:?}, secure: {secure}",
			socket.peer_addr().ok().and_then(|a| a.as_socket())
		);
		entry.insert(Connection::new(socket, secure));
		Ok(())
	}

	fn on_connection(&mut self, key: usize, hangup: bool) {
		let Some(conn) = self.connections.get_mut(key) else {
			return;
		};
		let mut cx = Context {
			files: &self.files,
			buf: &mut self.buf,
			https_port: self.https_port,
		};
		match conn.advance(&mut cx, hangup) {
			Ok(true) => return,
			Ok(false) => debug!("Connection {key} closed"),
			Err(e) => debug!("Closing connection {key}: {e}"),
		}
		self.remove(key);
	}

	fn remove(&mut self, key: usize) {
		if let Some(conn) = self.connections.try_remove(key) {
			let fd = conn.socket.as_raw_fd();
			if let Err(e) = self.registry.deregister(&mut SourceFd(&fd)) {
				warn!("Failed to deregister {fd}: {e}");
			}
		}
	}

	/// Close the connections that made no progress for too long
	fn close_idle(&mut self) {
		let now = Instant::now();
		let idle: Vec<_> = self
			.connections
			.iter()
			.filter(|(_, conn)| conn.deadline <= now)
			.map(|(key, _)| key)
			.collect();
		for key in idle {
			debug!("Closing connection {key}: idle");
			self.remove(key);
		}
	}
}

/// Listen on a port, for both IPv6 and IPv4
fn listen(port: u16) -> Result<Socket> {
	let addr: SocketAddr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into();
	let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
	socket.set_only_v6(false)?;
	socket.set_reuse_address(true)?;
	socket.set_nonblocking(true)?;
	socket
		.bind(&addr.into())
		.and_then(|()| socket.listen(1024))
		.wrap_err_with(|| format!("Failed to listen on {addr}"))?;
	Ok(socket)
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
	let args = Args::parse(argv.into_iter())?;
	ensure!(
		Path::new("/run/switchboard").is_dir(),
		"/run/switchboard doesn't exist"
	);
	raise_fd_limit()?;
	let files =
		Files::new(&args.root).wrap_err_with(|| format!("Failed to open {:?}", args.root))?;

	let mut poll = Poll::new()?;
	let mut events = Events::with_capacity(256);
	let http = listen(args.http_port)?;
	let handoff = handoff::bind()?;
	poll.registry()
		.register(&mut SourceFd(&http.as_raw_fd()), HTTP, Interest::READABLE)?;
	poll.registry().register(
		&mut SourceFd(&handoff.as_raw_fd()),
		HANDOFF,
		Interest::READABLE,
	)?;
	info!(
		"Listening on port {} and for tlsd, serving {:?}",
		args.http_port, args.root
	);

	let mut server = Server {
		registry: poll.registry().try_clone()?,
		connections: Slab::new(),
		files,
		buf: vec![0; BUFFER].into_boxed_slice(),
		https_port: args.https_port,
	};
	// Whatever tlsd sent before we bound the socket was dropped, so there's nothing to receive yet
	let mut next_sweep = Instant::now() + SWEEP;
	loop {
		// Without connections there is nothing to time out
		let timeout = (!server.connections.is_empty())
			.then(|| next_sweep.saturating_duration_since(Instant::now()));
		match poll.poll(&mut events, timeout) {
			Err(e) if e.kind() == ErrorKind::Interrupted => continue,
			v => v?,
		}
		let (mut accept, mut receive) = (false, false);
		for e in events.iter() {
			match e.token() {
				HTTP => accept = true,
				HANDOFF => receive = true,
				Token(key) => server.on_connection(key, e.is_error() || e.is_read_closed()),
			}
		}
		if Instant::now() >= next_sweep {
			next_sweep = Instant::now() + SWEEP;
			server.close_idle();
		}
		// Last, because new connections reuse the tokens of closed ones, which may have had more events
		if accept {
			server.accept(&http);
		}
		if receive {
			server.receive(&handoff);
		}
	}
}
