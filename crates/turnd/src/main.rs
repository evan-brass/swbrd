mod args;
mod channels;
mod handoff;
mod nonce;
mod packet;
mod server;
mod table;
mod tun;
mod udp;

use std::{
	env,
	io::{self, ErrorKind},
	net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
	os::{
		fd::{AsFd, AsRawFd, RawFd},
		unix::{net::UnixDatagram, process::CommandExt},
	},
	process::{Child, Command},
	time::Instant,
};

use args::Args;
use channels::Channels;
use eyre::{Result, WrapErr, eyre};
use mio::{Events, Poll, Token};
use nix::libc;
use nonce::Nonces;
use quinn_udp::RecvMeta;
use server::{BUFFER, RateLimit, STATELESS_PORT, Server, TURN_PORT, random, register};
use socket2::{Domain, Protocol, Socket, Type};
use table::{Kind, TICK, Table};
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};
use tun::Tun;

/// Have the kernel stop this process when its parent exits
fn exit_with_parent() -> io::Result<()> {
	match unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } {
		0 => Ok(()),
		_ => Err(io::Error::last_os_error()),
	}
}

/// Run this program again, with the same arguments, as a worker. It shares our socket for TLS clients.
fn spawn_worker(handoff: &UnixDatagram) -> Result<Child> {
	let parent = std::process::id();
	let mut command = Command::new(env::current_exe()?);
	command.args(env::args_os().skip(1)).arg(args::IS_WORKER);
	command.stdin(handoff.as_fd().try_clone_to_owned()?);
	// SAFETY: only makes system calls
	unsafe {
		command.pre_exec(move || {
			exit_with_parent()?;
			// It may have exited before we asked
			match libc::getppid() as u32 == parent {
				true => Ok(()),
				false => Err(io::ErrorKind::NotConnected.into()),
			}
		});
	}
	Ok(command.spawn()?)
}

/// Bind a socket of which every process has its own: the kernel keeps each client with one of them
fn bind(addr: SocketAddr, typ: Type, protocol: Protocol, only_v6: bool) -> Result<Socket> {
	let socket = Socket::new(Domain::for_address(addr), typ, Some(protocol))?;
	socket.set_reuse_port(true)?;
	if addr.is_ipv6() {
		socket.set_only_v6(only_v6)?;
	}
	if typ == Type::STREAM {
		socket.set_reuse_address(true)?;
	}
	socket
		.bind(&addr.into())
		.wrap_err_with(|| format!("Failed to bind {addr}"))?;
	socket.set_nonblocking(true)?;
	Ok(socket)
}

/// Serve every waiting TCP stream
fn accept(listener: &Socket, server: &mut Server) {
	loop {
		match listener.accept() {
			Err(e) if e.kind() == ErrorKind::Interrupted => {}
			Err(e) if e.kind() == ErrorKind::WouldBlock => return,
			Err(e) if e.kind() == ErrorKind::ConnectionAborted => {}
			Err(e) => {
				warn!("{e} during tcp accept");
				return;
			}
			Ok((stream, address)) => {
				let Some(address) = address.as_socket() else {
					continue;
				};
				if let Err(e) = server.on_accept(stream, Kind::Tcp, address) {
					warn!("Dropping connection from {address}: {e}");
				}
			}
		}
	}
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
	if args.is_worker {
		exit_with_parent()?; // Again, because an exec that gains capabilities forgets it
	} else if std::fs::read("/proc/sys/net/ipv6/conf/all/forwarding")?.trim_ascii() == b"0" {
		warn!(
			"IPv6 forwarding is off, so nothing will be relayed: sysctl net.ipv6.conf.all.forwarding=1"
		);
	}

	let handoff = match args.is_worker {
		true => handoff::inherit()?,
		false => handoff::bind()?,
	};

	let table = Table::new()?;
	let mut events = Events::with_capacity(256);
	let mut poll = Poll::new()?;

	// The network that we relay from
	let net = args.relay_net(std::process::id());
	let tun = Tun::new(net)?;
	info!("Relaying from {net} on {}", tun.name()?);

	// 0.0.0.0:8743/udp, 0.0.0.0:3478/udp, [::]:3478/udp?v6-only, [::]:3478/tcp
	let v4 = |port| SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
	let v6 = SocketAddr::from(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, TURN_PORT, 0, 0));
	let wild = [
		bind(v4(STATELESS_PORT), Type::DGRAM, Protocol::UDP, true)?,
		bind(v4(TURN_PORT), Type::DGRAM, Protocol::UDP, true)?,
		bind(v6, Type::DGRAM, Protocol::UDP, true)?,
	];
	let listener = bind(v6, Type::STREAM, Protocol::TCP, false)?;
	listener.listen(10)?;
	let udp_state = udp::configure(&wild[0])?;
	// Not connected to the client, so this is the only way to learn about the path to it
	udp_state.enable_transport_errors((&wild[0]).into())?;
	udp::configure(&wild[1])?;
	udp::configure(&wild[2])?;

	register(poll.registry(), tun.as_raw_fd())?;
	let tun_token = Token(tun.as_raw_fd() as usize);
	for socket in &wild {
		register(poll.registry(), socket.as_raw_fd())?;
	}
	register(poll.registry(), listener.as_raw_fd())?;
	register(poll.registry(), handoff.as_raw_fd())?;
	let handoff_token = Token(handoff.as_raw_fd() as usize);
	let accept_token = Token(listener.as_raw_fd() as usize);

	let buffer = || vec![0; BUFFER].into_boxed_slice();
	let mut server = Server {
		net,
		registry: poll.registry().try_clone()?,
		wild,
		udp_state,
		tun,
		table,
		channels: Channels::default(),
		nonces: Nonces::new(random()?)?,
		closing: Vec::new(),
		quoted: buffer(),
		icmp_limit: RateLimit::new(),
		refusal_limit: RateLimit::new(),
	};
	let mut rx: Vec<_> = (0..quinn_udp::BATCH_SIZE).map(|_| buffer()).collect();
	let mut meta = [RecvMeta::default(); quinn_udp::BATCH_SIZE];

	// Everything works here, so it should for the others too
	let mut workers = Vec::new();
	if !args.is_worker {
		for _ in 1..args.jobs {
			workers.push(spawn_worker(&handoff)?);
		}
	}

	let mut next_tick = Instant::now() + TICK;
	loop {
		let timeout = next_tick.saturating_duration_since(Instant::now());
		match poll.poll(&mut events, Some(timeout)) {
			Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
				continue;
			}
			v => v?,
		}

		let (mut do_accept, mut do_receive) = (false, false);
		for e in events.iter() {
			let token = e.token();
			let fd = token.0 as RawFd;
			if token == tun_token {
				server.on_tun(&mut rx)?;
			} else if token == accept_token {
				do_accept = true;
			} else if token == handoff_token {
				do_receive = true;
			} else if !server.on_wild(fd, e.is_error(), &mut rx, &mut meta)? {
				server.on_client(fd, e, &mut rx, &mut meta)?;
			}
		}
		if Instant::now() >= next_tick {
			next_tick = Instant::now() + TICK;
			server.on_tick()?;
			workers.retain_mut(|worker| match worker.try_wait() {
				Ok(None) => true,
				status => {
					error!("Worker {} exited: {status:?}", worker.id());
					false
				}
			});
		}
		server.finish_closing();

		if do_accept {
			accept(&listener, &mut server);
		}
		if do_receive {
			handoff::receive(&handoff, &mut server);
		}
	}
}
