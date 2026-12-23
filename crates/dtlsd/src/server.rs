//! The connections, and what connects them to the kernel

use std::{
	collections::{BTreeMap, BTreeSet, HashMap},
	fs,
	io::{self, Result},
	net::{Ipv6Addr, SocketAddrV6},
	os::{
		fd::{AsFd, AsRawFd},
		unix::net::UnixDatagram,
	},
	sync::Arc,
	time::{Instant, SystemTime},
};

use dimpl::Config;
use ipnet::Ipv6Net;
use mio::{Interest, Registry, Token, unix::SourceFd};
use nix::libc::{IPPROTO_FRAGMENT, IPPROTO_SCTP};
use socket2::Socket;
use tracing::{debug, info, warn};

use crate::{
	bpf::Steering,
	conn::{Connection, Ended, Event, Path, config, is_client_hello},
	deter::Certificates,
	handoff, ice,
	netlink::Netlink,
	packet::{self, Packet, UDP_HDR, sctp_header},
	sctp,
	tun::Tun,
	udp::{self, Datagram, Refused},
};

/// Handshakes that aren't complete. Beyond this, the oldest makes room.
const MAX_HANDSHAKES: usize = 1024;
/// Fits any datagram or packet
pub const BUFFER: usize = 65536;

struct Entry {
	connection: Connection,
	socket: Socket,
	/// The port that the client chose. Its address is ours for as long as the connection lasts, whatever the port.
	port: u16,
	/// When its timer is set, in `Server::timers`
	timer: Instant,
	/// In `Server::handshakes`, until it's complete
	handshake: Option<u64>,
}

pub struct Server {
	/// Clients' first address is in the first one, and the second is public
	nets: [Ipv6Net; 2],
	sctp_address: Ipv6Addr,
	registry: Registry,
	netlink: Netlink,
	tun: Tun,
	listener: Socket,
	steering: Steering,
	sctp: Socket,
	/// Sends to the application
	handoff: UnixDatagram,
	config: Arc<Config>,
	certificates: Certificates,
	/// By the last 32 bits of the address that the client chose
	connections: HashMap<u32, Entry>,
	timers: BTreeSet<(Instant, u32)>,
	/// Incomplete ones by age
	handshakes: BTreeMap<u64, u32>,
	next_handshake: u64,
	/// For DTLS's output
	out: Box<[u8]>,
}
impl Server {
	#[allow(clippy::too_many_arguments)]
	pub fn new(
		nets: [Ipv6Net; 2],
		sctp_address: Ipv6Addr,
		registry: Registry,
		netlink: Netlink,
		tun: Tun,
		listener: Socket,
		steering: Steering,
		sctp: Socket,
	) -> Result<Self> {
		Ok(Self {
			nets,
			sctp_address,
			registry,
			netlink,
			tun,
			listener,
			steering,
			sctp,
			handoff: UnixDatagram::unbound()?,
			config: config().into(),
			certificates: Certificates::new(SystemTime::now()),
			connections: HashMap::new(),
			timers: BTreeSet::new(),
			handshakes: BTreeMap::new(),
			next_handshake: 0,
			out: vec![0; BUFFER].into(),
		})
	}

	/// Datagrams for nobody in particular
	pub fn on_listener(&mut self, buf: &mut [u8]) -> Result<()> {
		while let Some(datagram) = udp::recv(&self.listener, buf)? {
			self.on_datagram(datagram, &mut buf[..datagram.len]);
		}
		Ok(())
	}

	/// Datagrams for the connection at `x`
	pub fn on_connection(&mut self, x: u32, is_error: bool, buf: &mut [u8]) {
		if is_error && let Some(entry) = self.connections.get(&x) {
			udp::refused_mtu(entry.socket.as_raw_fd()); // Only empties the queue
		}
		// It may end with any datagram
		while let Some(entry) = self.connections.get(&x) {
			match udp::recv(&entry.socket, buf) {
				Ok(Some(datagram)) => self.on_datagram(datagram, &mut buf[..datagram.len]),
				Ok(None) => return,
				Err(e) => return self.close(x, &Ended::Failed(e.to_string())),
			}
		}
	}

	fn on_datagram(&mut self, datagram: Datagram, data: &mut [u8]) {
		let Datagram { from, to, .. } = datagram;
		if from.port() == 0 || !self.nets.iter().any(|net| net.contains(to.ip())) {
			return;
		}
		match data.first() {
			// The TUN can send from the port that the client aimed at, without a socket there
			Some(0..=3) => {
				if let Some(answer) = ice::answer(data, from) {
					self.tun.send(&packet::udp(to, from, &answer));
				}
			}
			Some(20..=63) => self.on_dtls(from, to, data),
			_ => {}
		}
	}

	fn on_dtls(&mut self, from: SocketAddrV6, to: SocketAddrV6, data: &[u8]) {
		let x = to.ip().to_bits() as u32;
		let path = Path {
			client: from,
			local: *to.ip(),
		};
		if !self.connections.contains_key(&x) {
			if !is_client_hello(data) {
				return;
			}
			if let Err(e) = self.open(x, path, to) {
				return debug!("No connection for {from} at {to}: {e}");
			}
		}
		if self.connections[&x].port != to.port() {
			return debug!("{to} is taken, by another port");
		}
		self.drive(x, |connection, now, out, on| {
			let (is_connected, before) = (connection.certificate().is_some(), connection.path());
			connection.on_datagram(path, data, now, out, on)?;
			if is_connected && connection.path() != before {
				info!("{to} moved: now {from}, at {}", path.local);
			}
			Ok(())
		});
	}

	fn open(&mut self, x: u32, path: Path, to: SocketAddrV6) -> Result<()> {
		if self.handshakes.len() >= MAX_HANDSHAKES
			&& let Some((_, oldest)) = self.handshakes.first_key_value()
		{
			self.close(*oldest, &Ended::Failed("too many handshakes".into()));
		}
		let socket = udp::connection(to)?;
		let fd = socket.as_raw_fd();
		self.registry
			.register(&mut SourceFd(&fd), Token(x as usize), Interest::READABLE)?;
		self.steering.insert(x, fd)?;
		let certificate = self.certificates.for_port(to.port()).clone();
		let connection = Connection::new(self.config.clone(), certificate, path, Instant::now());
		let timer = connection.timer();
		let handshake = self.next_handshake;
		self.next_handshake += 1;
		self.handshakes.insert(handshake, x);
		self.timers.insert((timer, x));
		self.connections.insert(
			x,
			Entry {
				connection,
				socket,
				port: to.port(),
				timer,
				handshake: Some(handshake),
			},
		);
		debug!("{to}: handshake with {}", path.client);
		Ok(())
	}

	/// Have a connection do something, and do what follows from it
	fn drive(
		&mut self,
		x: u32,
		f: impl FnOnce(
			&mut Connection,
			Instant,
			&mut [u8],
			&mut dyn FnMut(Event),
		) -> std::result::Result<(), Ended>,
	) {
		let Some(entry) = self.connections.get_mut(&x) else {
			return;
		};
		let (tun, socket) = (&self.tun, &entry.socket);
		let mirror = address(self.nets[1], x);
		let sctp_address = self.sctp_address;
		let result = f(
			&mut entry.connection,
			Instant::now(),
			&mut self.out,
			&mut |event| match event {
				Event::Send(path, data) => transmit(socket, path, data),
				Event::Sctp(data) => {
					let header = sctp_header(mirror, sctp_address, data.len());
					tun.send(&[&header, data].concat());
				}
			},
		);
		if let Err(ended) = result {
			return self.close(x, &ended);
		}
		if entry.handshake.is_some() && entry.connection.certificate().is_some() {
			info!("{} connected", SocketAddrV6::new(mirror, entry.port, 0, 0));
			let handshake = entry.handshake.take().expect("just checked");
			self.handshakes.remove(&handshake);
		}
		let timer = entry.connection.timer();
		if timer != entry.timer {
			self.timers.remove(&(entry.timer, x));
			self.timers.insert((timer, x));
			entry.timer = timer;
		}
	}

	fn close(&mut self, x: u32, why: &Ended) {
		// Associations that nobody accepted yet are paired by their address, which may be someone else's from here on
		self.on_sctp();
		let Some(mut entry) = self.connections.remove(&x) else {
			return;
		};
		self.timers.remove(&(entry.timer, x));
		self.steering.remove(x);
		let mirror = address(self.nets[1], x);
		match entry.handshake {
			Some(handshake) => {
				self.handshakes.remove(&handshake);
				debug!("{mirror}: handshake failed: {why:?}");
			}
			None => info!(
				"{} closed: {why:?}",
				SocketAddrV6::new(mirror, entry.port, 0, 0)
			),
		}
		if *why != Ended::ByClient {
			let on = &mut |event: Event| {
				if let Event::Send(path, data) = event {
					transmit(&entry.socket, path, data);
				}
			};
			entry.connection.close(Instant::now(), &mut self.out, on);
		}
		// The application's association belongs to this client, so it mustn't outlive the address being his
		if let Some(abort) = entry.connection.abort() {
			let abort = abort.as_ref();
			let header = sctp_header(mirror, self.sctp_address, abort.len());
			self.tun.send(&[&header, abort].concat());
		}
	}

	/// Packets from the kernel
	pub fn on_tun(&mut self, buf: &mut [u8]) -> Result<()> {
		while let Some(len) = self.tun.recv(buf)? {
			let read = &buf[..len];
			let Some(packet) = Packet::parse(read) else {
				continue;
			};
			// The public addresses are routed to us, so strangers can send to them too
			if packet.src != self.sctp_address || !self.nets[1].contains(&packet.dst) {
				continue;
			}
			match packet.proto {
				IPPROTO_SCTP => self.on_packet(read, packet),
				IPPROTO_FRAGMENT => debug!(
					"Dropping a fragment for {}: is SCTP_MAXSEG set?",
					packet.dst
				),
				_ => {}
			}
		}
		Ok(())
	}

	/// SCTP for a client. `read` is the whole packet.
	fn on_packet(&mut self, read: &[u8], packet: Packet) {
		let x = packet.dst.to_bits() as u32;
		let Some(entry) = self.connections.get_mut(&x) else {
			return;
		};
		let mut fits = None;
		let socket = &entry.socket;
		let now = Instant::now();
		let on = &mut |event: Event| {
			if let Event::Send(path, data) = event {
				match udp::send(socket, path.client, path.local, data) {
					Err(Refused::TooBig(mtu)) => {
						// What the packet's payload grew by, and the outer headers in place of its own
						let grew = data.len().saturating_sub(packet.payload.len()) + UDP_HDR;
						fits = Some(mtu.saturating_sub(grew as u32));
					}
					Err(e) => debug!("Sending to {}: {e:?}", path.client),
					Ok(()) => {}
				}
			}
		};
		let sent = entry
			.connection
			.send(packet.payload, now, &mut self.out, on);
		if let Some(mtu) = fits {
			debug!("Packet too big for {}: {mtu} would fit", packet.dst);
			self.tun
				.send(&packet::too_big(packet.dst, packet.src, mtu, read));
		}
		self.drive(x, |_, _, _, _| sent);
	}

	/// Associations with our listener
	pub fn on_sctp(&mut self) {
		loop {
			let (association, peer) = match sctp::accept(&self.sctp) {
				Ok(Some(accepted)) => accepted,
				Ok(None) => return,
				Err(e) => return warn!("{e} during SCTP accept"),
			};
			let x = peer.ip().to_bits() as u32;
			let entry = self.connections.get(&x);
			let Some((entry, certificate)) = entry
				.filter(|_| self.nets[1].contains(peer.ip()))
				.and_then(|entry| Some((entry, entry.connection.certificate()?)))
			else {
				warn!("Dropping an association with {peer}, which isn't a client");
				continue;
			};
			let public = SocketAddrV6::new(*peer.ip(), entry.port, 0, 0);
			match handoff::send(
				&self.handoff,
				association.as_fd(),
				public,
				entry.connection.fingerprint(),
				certificate,
			) {
				Ok(()) => debug!("Handed off {public}"),
				Err(e) => warn!("Dropping the association of {public}: {e} during handoff"),
			}
		}
	}

	/// When `on_timers` is due
	pub fn next_timer(&self) -> Option<Instant> {
		self.timers.first().map(|(timer, _)| *timer)
	}

	pub fn on_timers(&mut self) {
		let now = Instant::now();
		while let Some((timer, x)) = self.timers.first().copied()
			&& timer <= now
		{
			// Set again by `drive`, unless it closes. A timer that stays the same must not run twice.
			self.timers.remove(&(timer, x));
			self.drive(x, |connection, now, out, on| {
				connection.on_timer(now, out, on)
			});
		}
	}

	pub fn on_tick(&mut self) -> Result<()> {
		self.netlink.ensure_rules()?;
		let now = Instant::now();
		let connections = self.connections.iter();
		let idle: Vec<_> = connections
			.filter(|(_, entry)| entry.connection.is_idle(now))
			.map(|(x, _)| *x)
			.collect();
		for x in idle {
			self.close(x, &Ended::Failed("silent for too long".into()));
		}
		let now = SystemTime::now();
		if self.certificates.is_outdated(now) {
			self.certificates = Certificates::new(now);
		}
		Ok(())
	}
}

/// The address in `net` that ends in `x`
fn address(net: Ipv6Net, x: u32) -> Ipv6Addr {
	Ipv6Addr::from_bits(net.network().to_bits() | x as u128)
}

fn transmit(socket: &Socket, path: Path, data: &[u8]) {
	if let Err(e) = udp::send(socket, path.client, path.local, data) {
		debug!("Sending to {}: {e:?}", path.client);
	}
}

/// Whether packets between interfaces are forwarded: the TUN can't reach clients otherwise
pub fn is_forwarding() -> io::Result<bool> {
	Ok(fs::read("/proc/sys/net/ipv6/conf/all/forwarding")?.trim_ascii() != b"0")
}
