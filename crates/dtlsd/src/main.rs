mod args;
mod bpf;
mod conn;
mod deter;
mod handoff;
mod ice;
mod netlink;
mod packet;
mod sctp;
mod server;
mod tun;
mod udp;

use std::{
	env,
	io::ErrorKind,
	os::fd::AsRawFd,
	time::{Duration, Instant},
};

use args::{Args, DETER_NET};
use bpf::Steering;
use eyre::{Result, WrapErr, eyre};
use mio::{Events, Interest, Poll, Token, unix::SourceFd};
use netlink::Netlink;
use server::{BUFFER, Server, is_forwarding};
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};
use tun::Tun;

/// How often to look for idle connections, outdated certificates and missing rules
const TICK: Duration = Duration::from_secs(10);

// Connections' tokens are 32 bits of their address
const LISTENER: Token = Token(usize::MAX);
const TUN: Token = Token(usize::MAX - 1);
const SCTP: Token = Token(usize::MAX - 2);

fn main() -> Result<()> {
	let ts = tracing_subscriber::fmt::Subscriber::builder()
		.with_env_filter(EnvFilter::from_default_env());
	SubscriberInitExt::try_init(ts)?;

	let mut argv = Vec::new();
	for arg in env::args_os().skip(1) {
		argv.push(arg.into_string().map_err(|a| eyre!("{a:?} isn't UTF-8"))?);
	}
	let args = Args::parse(argv.into_iter())?;
	if !is_forwarding()? {
		warn!(
			"IPv6 forwarding is off, so clients won't get an answer: sysctl net.ipv6.conf.all.forwarding=1"
		);
	}

	let nets = [DETER_NET, args.mirror_net(std::process::id())];
	let tun = Tun::new().wrap_err("Failed to create the TUN")?;
	let netlink = Netlink::new()?;
	netlink.ensure_rules().wrap_err("Failed to add rules")?;
	for net in nets {
		netlink
			.add_routes(net, tun.index()?)
			.wrap_err_with(|| format!("Failed to route {net}"))?;
	}
	let sctp = sctp::listen(args.sctp_address, tun::NAME).wrap_err_with(|| {
		format!(
			"Failed to listen on {} (it has to be an address of this machine)",
			args.sctp_address
		)
	})?;
	let listener = udp::listener()?;
	let steering = Steering::new(nets, listener.as_raw_fd())
		.wrap_err("Failed to load the sk_lookup program (it needs CAP_BPF and CAP_NET_ADMIN)")?;
	info!("Serving {} and {}", nets[0], nets[1]);

	let mut events = Events::with_capacity(256);
	let mut poll = Poll::new()?;
	for (fd, token) in [
		(listener.as_raw_fd(), LISTENER),
		(tun.as_raw_fd(), TUN),
		(sctp.as_raw_fd(), SCTP),
	] {
		poll.registry()
			.register(&mut SourceFd(&fd), token, Interest::READABLE)?;
	}
	let registry = poll.registry().try_clone()?;
	let mut server = Server::new(
		nets,
		args.sctp_address,
		registry,
		netlink,
		tun,
		listener,
		steering,
		sctp,
	)?;
	let mut buf = vec![0; BUFFER];

	let mut next_tick = Instant::now() + TICK;
	loop {
		let wake = server.next_timer().map_or(next_tick, |t| t.min(next_tick));
		let timeout = wake.saturating_duration_since(Instant::now());
		match poll.poll(&mut events, Some(timeout)) {
			Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
				continue;
			}
			v => v?,
		}
		for e in events.iter() {
			match e.token() {
				LISTENER => server.on_listener(&mut buf)?,
				TUN => server.on_tun(&mut buf)?,
				SCTP => server.on_sctp(),
				Token(x) => server.on_connection(x as u32, e.is_error(), &mut buf),
			}
		}
		server.on_timers();
		if Instant::now() >= next_tick {
			next_tick = Instant::now() + TICK;
			server.on_tick()?;
		}
	}
}
