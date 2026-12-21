//! Accepts TLS connections, does their handshake, has the kernel take over the encryption (kTLS), and passes the sockets
//! on to the applications. Those then use them as if they were plain TCP, and we forget about them.

mod args;
mod handshake;
mod ktls;
mod route;

use std::{
	env,
	io::{self, ErrorKind},
	net::{Ipv6Addr, SocketAddr, SocketAddrV6},
	os::{
		fd::{AsFd, AsRawFd},
		unix::net::UnixDatagram,
	},
	path::Path,
	sync::Arc,
	time::{Duration, Instant},
};

use args::Args;
use eyre::{Result, WrapErr, ensure, eyre};
use handshake::BUFFER;
use mio::{Events, Interest, Poll, Registry, Token, unix::SourceFd};
use nix::{errno::Errno, libc};
use route::{ALPN_HTTP1, ALPN_TURN, App, PEEK};
use rustls::{
	ServerConfig,
	pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
	server::UnbufferedServerConnection,
	version::TLS13,
};
use slab::Slab;
use socket2::{Domain, Protocol, Socket, Type};
use tracing::{debug, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};

/// How often we look for idle connections, and how long they may be
const IDLE: Duration = Duration::from_secs(10);

// The tokens of connections are their indices in the slab
const HTTPS: Token = Token(usize::MAX);
const TURNS: Token = Token(usize::MAX - 1);

/// A connection that isn't passed on yet. After the handshake there is no rustls connection any more: the kernel has the
/// keys, and we're waiting for the first application data to learn the protocol.
type Connection = (Socket, Option<UnbufferedServerConnection>);

struct Listener {
	socket: Socket,
	port: u16,
	config: Arc<ServerConfig>,
}

struct Server {
	registry: Registry,
	connections: Slab<Connection>,
	/// The only port that serves HTTP
	https_port: u16,
	/// Not bound or connected: only used to send connections to applications
	handoff: UnixDatagram,
	incoming: Box<[u8]>,
	outgoing: Box<[u8]>,
}

impl Server {
	/// Serve every waiting connection
	fn accept(&mut self, listener: &Listener) {
		loop {
			match listener.socket.accept() {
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
					if let Err(e) = self.open(socket, listener.config.clone()) {
						warn!("Dropping a new connection: {e}");
					}
				}
			}
		}
	}

	fn open(&mut self, socket: Socket, config: Arc<ServerConfig>) -> Result<()> {
		socket.set_nonblocking(true)?;
		socket.set_tcp_nodelay(true)?;
		let tls = UnbufferedServerConnection::new(config)?;
		let entry = self.connections.vacant_entry();
		self.registry.register(
			&mut SourceFd(&socket.as_raw_fd()),
			Token(entry.key()),
			Interest::READABLE,
		)?;
		entry.insert((socket, Some(tls)));
		Ok(())
	}

	/// Take a connection out of the slab, and stop its events. Those belong to the open socket rather than to our fd, so
	/// they would otherwise go on after we pass it to an application.
	fn remove(&mut self, key: usize) -> Option<Connection> {
		let connection = self.connections.try_remove(key)?;
		let fd = connection.0.as_raw_fd();
		if let Err(e) = self.registry.deregister(&mut SourceFd(&fd)) {
			warn!("Failed to deregister {fd}: {e}");
		}
		Some(connection)
	}

	/// Handle an event of a connection
	fn on_connection(&mut self, key: usize, hangup: bool) {
		match self.advance(key) {
			Ok(Some(app)) => {
				let Some((socket, _)) = self.remove(key) else {
					return;
				};
				match app.send(&self.handoff, socket.as_fd()) {
					Ok(()) => debug!("Passed connection {key} to {app:?}"),
					Err(e) => warn!("Dropping connection {key}: can't pass it to {app:?}: {e}"),
				}
			}
			Ok(None) if !hangup => {}
			Ok(None) => {
				debug!("Connection {key} closed early");
				self.remove(key);
			}
			Err(e) => {
				info!("Closing connection {key}: {e}");
				self.remove(key);
			}
		}
	}

	/// Get as far as we can with what has arrived on a connection. Returns where to send it, once that's clear.
	fn advance(&mut self, key: usize) -> Result<Option<App>> {
		let Some((socket, tls)) = self.connections.get_mut(key) else {
			return Ok(None);
		};
		if let Some(conn) = tls {
			if !handshake::advance(socket, conn, &mut self.incoming, &mut self.outgoing)? {
				return Ok(None);
			}
			let local = socket.local_addr()?.as_socket();
			let turn_only = local.is_none_or(|a| a.port() != self.https_port);
			let app = App::from_handshake(turn_only, conn.alpn_protocol());
			debug!(
				"Connection {key}: {:?}, {:?}, {app:?}",
				conn.negotiated_cipher_suite().map(|s| s.suite()),
				conn.handshake_kind()
			);
			if let Some(tls) = tls.take() {
				ktls::enable(socket, tls)?;
			}
			if app.is_some() {
				return Ok(app);
			}
		}
		let buf = &mut self.incoming[..PEEK];
		Ok(match handshake::peek(socket, buf)? {
			Some(length) => App::from_data(&buf[..length]),
			None => None,
		})
	}

	/// Close the connections that nothing has arrived on for a while
	fn close_idle(&mut self) {
		let idle: Vec<_> = self
			.connections
			.iter()
			.filter(|(_, (socket, _))| idle_for(socket).is_none_or(|t| t >= IDLE))
			.map(|(key, _)| key)
			.collect();
		for key in idle {
			info!("Closing connection {key}: idle");
			self.remove(key);
		}
	}
}

/// How long ago data last arrived, or the connection was made
fn idle_for(socket: &Socket) -> Option<Duration> {
	let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
	let mut len = size_of_val(&info) as libc::socklen_t;
	// SAFETY: the kernel writes at most `len` bytes, and any are valid
	let ret = unsafe {
		libc::getsockopt(
			socket.as_raw_fd(),
			libc::IPPROTO_TCP,
			libc::TCP_INFO,
			(&raw mut info).cast(),
			&mut len,
		)
	};
	Errno::result(ret).ok()?;
	Some(Duration::from_millis(info.tcpi_last_data_recv.into()))
}

/// Listen on a port, for both IPv6 and IPv4: the applications see every client as IPv6
fn listen(port: u16, config: ServerConfig) -> Result<Listener> {
	let addr: SocketAddr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into();
	let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
	socket.set_only_v6(false)?;
	socket.set_reuse_address(true)?;
	socket.set_nonblocking(true)?;
	socket
		.bind(&addr.into())
		.and_then(|()| socket.listen(1024))
		.wrap_err_with(|| format!("Failed to listen on {addr}"))?;
	Ok(Listener {
		socket,
		port,
		config: config.into(),
	})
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
	let credentials = env::var_os("CREDENTIALS_DIRECTORY");
	let args = Args::parse(argv.into_iter(), credentials.as_deref().map(Path::new))?;
	ensure!(
		Path::new("/run/switchboard").is_dir(),
		"/run/switchboard doesn't exist"
	);
	ktls::probe()?;
	raise_fd_limit()?;

	let chain = CertificateDer::pem_file_iter(&args.cert)
		.and_then(Iterator::collect::<Result<Vec<_>, _>>)
		.wrap_err_with(|| format!("Failed to read {:?}", args.cert))?;
	let key = PrivateKeyDer::from_pem_file(&args.key)
		.wrap_err_with(|| format!("Failed to read {:?}", args.key))?;
	// Only TLS 1.3: the kernel would start a 1.2 connection with a nonce that rustls has already used
	#[allow(deprecated)] // For its lack of post-quantum key exchange
	let provider = Arc::new(rustls::crypto::ring::default_provider());
	let mut turns_config = ServerConfig::builder_with_provider(provider)
		.with_protocol_versions(&[&TLS13])?
		.with_no_client_auth()
		.with_single_cert(chain, key)?;
	turns_config.enable_secret_extraction = true;
	turns_config.alpn_protocols = vec![ALPN_TURN.into()];
	let mut https_config = turns_config.clone();
	// Not h2: httpd only speaks HTTP/1.1. A preface without ALPN still goes to app-http2, which nobody serves.
	https_config.alpn_protocols = [ALPN_TURN, ALPN_HTTP1].map(Vec::from).into();

	let mut poll = Poll::new()?;
	let mut events = Events::with_capacity(256);
	let https = listen(args.https_port, https_config)?;
	let turns = listen(args.turns_port, turns_config)?;
	for (listener, token) in [(&https, HTTPS), (&turns, TURNS)] {
		let fd = listener.socket.as_raw_fd();
		poll.registry()
			.register(&mut SourceFd(&fd), token, Interest::READABLE)?;
		info!("Listening on port {}", listener.port);
	}

	let buffer = || vec![0; BUFFER].into_boxed_slice();
	let mut server = Server {
		registry: poll.registry().try_clone()?,
		connections: Slab::new(),
		https_port: args.https_port,
		handoff: UnixDatagram::unbound()?,
		incoming: buffer(),
		outgoing: buffer(),
	};
	let mut next_sweep = Instant::now() + IDLE;
	loop {
		// Without connections there is nothing to time out
		let timeout = (!server.connections.is_empty())
			.then(|| next_sweep.saturating_duration_since(Instant::now()));
		match poll.poll(&mut events, timeout) {
			Err(e) if e.kind() == ErrorKind::Interrupted => continue,
			v => v?,
		}
		let (mut accept_https, mut accept_turns) = (false, false);
		for e in events.iter() {
			match e.token() {
				HTTPS => accept_https = true,
				TURNS => accept_turns = true,
				Token(key) => {
					let hangup = e.is_error() || e.is_read_closed() || e.is_write_closed();
					server.on_connection(key, hangup);
				}
			}
		}
		if Instant::now() >= next_sweep {
			next_sweep = Instant::now() + IDLE;
			server.close_idle();
		}
		// Last, because new connections reuse the tokens of closed ones, which may have had more events
		if accept_https {
			server.accept(&https);
		}
		if accept_turns {
			server.accept(&turns);
		}
	}
}
