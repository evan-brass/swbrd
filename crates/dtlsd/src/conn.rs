//! A client's DTLS connection, without its socket: what goes in, and what to do about it

use std::{
	net::{Ipv6Addr, SocketAddrV6},
	sync::Arc,
	time::{Duration, Instant},
};

use dimpl::{Config, Dtls, DtlsCertificate, Output};
use sha2::{Digest, Sha256};

use crate::{packet::Sctp, sctp};

/// How long a handshake may take
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client may be silent. The kernel's SCTP sends a heartbeat every 30 s, which clients answer.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Until the handshake is complete, anyone may have sent us datagrams in someone else's name: send at most this many times
/// what arrived (as in RFC 9000 §8.1). Not per address, because a client that moves in the middle needs what it earned.
const AMPLIFICATION: usize = 3;

/// Where a client is, and which of our addresses it uses
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path {
	pub client: SocketAddrV6,
	pub local: Ipv6Addr,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
	/// Send this datagram
	Send(Path, &'a [u8]),
	/// This packet arrived
	Sctp(&'a [u8]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
	/// The client said goodbye
	ByClient,
	Failed(String),
}
impl From<dimpl::Error> for Ended {
	fn from(e: dimpl::Error) -> Self {
		Self::Failed(e.to_string())
	}
}

pub fn config() -> Config {
	Config::builder()
		.handshake_timeout(HANDSHAKE_TIMEOUT)
		.require_client_certificate(true)
		.use_server_cookie(true)
		.build()
		.expect("a valid configuration")
}

/// Whether a datagram may be the start of a connection: a ClientHello, or a fragment of one
pub fn is_client_hello(data: &[u8]) -> bool {
	const HANDSHAKE: u8 = 22;
	const CLIENT_HELLO: u8 = 1;
	// The record's type, version, epoch (0), sequence number and length, then the message's type
	matches!(
		data,
		[
			HANDSHAKE,
			0xfe,
			_,
			0,
			0,
			_,
			_,
			_,
			_,
			_,
			_,
			_,
			_,
			CLIENT_HELLO,
			..
		]
	)
}

pub struct Connection {
	dtls: Dtls,
	/// Where we send
	path: Path,
	is_connected: bool,
	/// Set before the client has proven that it's his: only counts once we're connected
	certificate: Vec<u8>,
	/// The SHA-256 of our certificate
	fingerprint: [u8; 32],
	/// How much we may still send, until we're connected
	budget: usize,
	/// When the last authentic record arrived
	last_seen: Instant,
	/// When to call `on_timer`
	timer: Instant,
	/// The last header to our listener
	sctp: Option<Sctp>,
}
impl Connection {
	pub fn new(
		config: Arc<Config>,
		certificate: DtlsCertificate,
		path: Path,
		now: Instant,
	) -> Self {
		Self {
			fingerprint: Sha256::digest(&certificate.certificate).into(),
			dtls: Dtls::new_auto(config, certificate, now),
			path,
			is_connected: false,
			certificate: Vec::new(),
			budget: 0,
			last_seen: now,
			timer: now + HANDSHAKE_TIMEOUT,
			sctp: None,
		}
	}

	pub fn timer(&self) -> Instant {
		self.timer
	}

	/// The client's certificate, once it has proven to have its key
	pub fn certificate(&self) -> Option<&[u8]> {
		self.is_connected.then_some(&self.certificate)
	}

	pub fn fingerprint(&self) -> &[u8; 32] {
		&self.fingerprint
	}

	/// Where we send
	pub fn path(&self) -> Path {
		self.path
	}

	pub fn is_idle(&self, now: Instant) -> bool {
		now.saturating_duration_since(self.last_seen) > IDLE_TIMEOUT
	}

	/// The packet that ends the client's association with our listener, as if it came from the client
	pub fn abort(&self) -> Option<impl AsRef<[u8]> + use<>> {
		self.sctp.map(|header| header.abort())
	}

	/// A datagram arrived. `buf` is for what comes out, and must fit any datagram.
	pub fn on_datagram(
		&mut self,
		from: Path,
		data: &[u8],
		now: Instant,
		buf: &mut [u8],
		on: &mut dyn FnMut(Event),
	) -> Result<(), Ended> {
		if !self.is_connected {
			// Browsers may still change their mind about the candidate pair, and continue the handshake on another
			self.path = from;
			self.budget += data.len() * AMPLIFICATION;
		}
		self.dtls.handle_timeout(now)?;
		self.poll(None, now, buf, on)?;
		self.dtls.handle_packet(data)?;
		self.poll(Some(from), now, buf, on)
	}

	pub fn on_timer(
		&mut self,
		now: Instant,
		buf: &mut [u8],
		on: &mut dyn FnMut(Event),
	) -> Result<(), Ended> {
		self.dtls.handle_timeout(now)?;
		self.poll(None, now, buf, on)
	}

	/// Encrypt a packet for the client
	pub fn send(
		&mut self,
		data: &[u8],
		now: Instant,
		buf: &mut [u8],
		on: &mut dyn FnMut(Event),
	) -> Result<(), Ended> {
		if !self.is_connected {
			return Ok(());
		}
		self.dtls.send_application_data(data)?;
		self.poll(None, now, buf, on)
	}

	/// Say goodbye
	pub fn close(&mut self, now: Instant, buf: &mut [u8], on: &mut dyn FnMut(Event)) {
		if self.is_connected && self.dtls.close().is_ok() {
			_ = self.poll(None, now, buf, on);
		}
	}

	/// Handle everything that DTLS has for us, up to when it wants its timer
	fn poll(
		&mut self,
		from: Option<Path>,
		now: Instant,
		buf: &mut [u8],
		on: &mut dyn FnMut(Event),
	) -> Result<(), Ended> {
		loop {
			match self.dtls.poll_output(buf) {
				Output::Packet(packet) => {
					if !self.is_connected {
						match self.budget.checked_sub(packet.len()) {
							Some(left) => self.budget = left,
							None => continue, // As if it were lost
						}
					}
					on(Event::Send(self.path, packet));
				}
				Output::Timeout(timer) => {
					self.timer = timer;
					return Ok(());
				}
				Output::PeerCert(der) => self.certificate = der.to_vec(),
				Output::Connected => {
					if self.certificate.is_empty() {
						return Err(Ended::Failed("no certificate".into()));
					}
					self.is_connected = true;
					self.last_seen = now;
				}
				Output::ApplicationData(data) if self.is_connected => {
					self.last_seen = now;
					let Some(header) = Sctp::parse(data) else {
						continue;
					};
					// Authentic, not a replay, and not just any record: the client is there now
					if let Some(from) = from {
						self.path = from;
					}
					if header.dst_port == sctp::PORT && header.tag != 0 {
						self.sctp = Some(header);
					}
					on(Event::Sctp(data));
				}
				Output::CloseNotify => return Err(Ended::ByClient),
				Output::BufferTooSmall { needed } => {
					return Err(Ended::Failed(format!("{needed} bytes of output")));
				}
				_ => {}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::deter::Certificates;
	use std::time::SystemTime;

	const PACKET: &[u8] = b"\x13\x88\x13\x88\0\0\0\x07sum.chunk";

	fn path(n: u16) -> Path {
		Path {
			client: SocketAddrV6::new(Ipv6Addr::LOCALHOST, n, 0, 0),
			local: Ipv6Addr::from_bits(n as u128),
		}
	}

	/// A client, and the server's end of its connection
	struct Pair {
		client: Dtls,
		server: Connection,
		now: Instant,
		client_connected: bool,
		/// What the client got
		received: Vec<Vec<u8>>,
	}
	type Sent = Vec<(Path, Vec<u8>)>;
	impl Pair {
		fn new(client: impl Fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls, mtu: usize) -> Self {
			let certificates = Certificates::new(SystemTime::now());
			let now = Instant::now();
			let config = Config::builder().mtu(mtu).build().unwrap();
			let mut client = client(config.into(), certificates.for_port(1).clone(), now);
			client.set_active(true);
			client.handle_timeout(now).unwrap();
			let certificate = certificates.for_port(0).clone();
			Self {
				client,
				server: Connection::new(config_arc(), certificate, path(1), now),
				now,
				client_connected: false,
				received: Vec::new(),
			}
		}

		/// What the client has to send
		fn client_output(&mut self) -> Vec<Vec<u8>> {
			let mut buf = vec![0; 65536];
			let mut packets = Vec::new();
			loop {
				match self.client.poll_output(&mut buf) {
					Output::Packet(p) => packets.push(p.to_vec()),
					Output::Timeout(_) => return packets,
					Output::Connected => self.client_connected = true,
					Output::ApplicationData(d) => self.received.push(d.to_vec()),
					_ => {}
				}
			}
		}

		/// Give the server a datagram. Returns what it sends, and the SCTP it got.
		fn deliver(&mut self, from: Path, data: &[u8]) -> (Sent, Vec<Vec<u8>>) {
			let (mut sent, mut sctp) = (Vec::new(), Vec::new());
			let mut buf = vec![0; 65536];
			let result =
				self.server
					.on_datagram(from, data, self.now, &mut buf, &mut |e| match e {
						Event::Send(path, data) => sent.push((path, data.to_vec())),
						Event::Sctp(data) => sctp.push(data.to_vec()),
					});
			assert_eq!(result, Ok(()));
			(sent, sctp)
		}

		/// Exchange datagrams until there are none, with the client on `path` for each round
		fn handshake(&mut self, path: impl Fn(usize) -> Path) {
			for round in 0..20 {
				let mut packets = self.client_output();
				if self.client_connected && packets.is_empty() {
					break;
				}
				if packets.is_empty() {
					// Something was lost, or over the limit for a new address
					self.now += Duration::from_millis(1500);
					self.client.handle_timeout(self.now).unwrap();
					packets = self.client_output();
				}
				for packet in packets {
					for (to, reply) in self.deliver(path(round), &packet).0 {
						assert_eq!(to, path(round));
						self.client.handle_packet(&reply).unwrap();
					}
				}
			}
			assert!(self.client_connected);
			assert!(self.server.certificate().is_some());
		}

		fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
			self.client.send_application_data(data).unwrap();
			self.client_output().pop().unwrap()
		}
	}

	fn config_arc() -> Arc<Config> {
		config().into()
	}

	const CLIENTS: [fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls; 3] =
		[Dtls::new_12, Dtls::new_13, Dtls::new_auto];

	#[test]
	fn connects() {
		for client in CLIENTS {
			// The smaller one fragments the ClientHello
			for mtu in [1150, 150] {
				let mut pair = Pair::new(client, mtu);
				assert!(pair.server.certificate().is_none());
				pair.handshake(|_| path(1));
				let expected = Certificates::new(SystemTime::now())
					.for_port(1)
					.certificate
					.clone();
				assert_eq!(pair.server.certificate(), Some(&expected[..]));

				let record = pair.encrypt(PACKET);
				assert_eq!(pair.deliver(path(1), &record).1, [PACKET]);
				let mut sent = Vec::new();
				let on = &mut |e: Event| match e {
					Event::Send(_, data) => sent.push(data.to_vec()),
					e => panic!("{e:?}"),
				};
				pair.server
					.send(PACKET, pair.now, &mut [0; 2000], on)
					.unwrap();
				assert_eq!(sent.len(), 1);
				assert!(
					sent[0].len() <= PACKET.len() + 37,
					"the TUN's MTU assumes this"
				);
				pair.client.handle_packet(&sent[0]).unwrap();
				pair.client_output();
				assert_eq!(pair.received, [PACKET]);
			}
		}
	}

	/// The browser may change to a better candidate pair in the middle
	#[test]
	fn moves_during_handshake() {
		for client in CLIENTS {
			Pair::new(client, 1150).handshake(|round| path(1 + round.min(3) as u16));
		}
	}

	#[test]
	fn moves_with_new_sctp_only() {
		for client in CLIENTS {
			let mut pair = Pair::new(client, 1150);
			pair.handshake(|_| path(1));
			let old = pair.encrypt(PACKET);
			pair.deliver(path(1), &old);
			assert_eq!(pair.server.path, path(1));

			// A replay, garbage, a corrupt record, and an authentic one that isn't SCTP
			let mut corrupt = pair.encrypt(PACKET);
			*corrupt.last_mut().unwrap() ^= 1;
			let other = pair.encrypt(b"not sctp");
			for data in [&old[..], &[23; 100], &corrupt, &other] {
				assert_eq!(pair.deliver(path(2), data), (vec![], vec![]));
				assert_eq!(pair.server.path, path(1));
			}
			let new = pair.encrypt(PACKET);
			assert_eq!(pair.deliver(path(2), &new).1, [PACKET]);
			assert_eq!(pair.server.path, path(2));
		}
	}

	#[test]
	fn amplification_is_limited() {
		for client in CLIENTS {
			let mut pair = Pair::new(client, 1150);
			let hello = pair.client_output();
			let received: usize = hello.iter().map(Vec::len).sum();
			let mut sent = 0;
			for packet in hello {
				assert!(is_client_hello(&packet));
				let replies = pair.deliver(path(1), &packet).0;
				sent += replies.iter().map(|(_, p)| p.len()).sum::<usize>();
			}
			assert!(sent > 0);
			let mut buf = vec![0; 65536];
			let start = pair.now;
			let ended = loop {
				let now = pair.server.timer();
				let on = &mut |e: Event| {
					if let Event::Send(_, data) = e {
						sent += data.len()
					}
				};
				if pair.server.on_timer(now, &mut buf, on).is_err() {
					break now;
				}
			};
			assert!(ended - start <= HANDSHAKE_TIMEOUT);
			assert!(sent <= received * AMPLIFICATION, "{sent} for {received}");
		}
	}

	#[test]
	fn closes() {
		for client in CLIENTS {
			let mut pair = Pair::new(client, 1150);
			pair.handshake(|_| path(1));
			assert!(pair.server.abort().is_none());
			let record = pair.encrypt(PACKET);
			pair.deliver(path(1), &record);
			let abort = pair.server.abort().unwrap();
			let header = Sctp::parse(abort.as_ref()).unwrap();
			assert_eq!(
				(header.src_port, header.dst_port, header.tag),
				(5000, 5000, 7)
			);

			assert!(!pair.server.is_idle(pair.now + IDLE_TIMEOUT));
			assert!(pair.server.is_idle(pair.now + IDLE_TIMEOUT * 2));
			let mut sent = 0;
			pair.server
				.close(pair.now, &mut [0; 2000], &mut |_| sent += 1);
			assert_eq!(sent, 1);

			let mut pair = Pair::new(client, 1150);
			pair.handshake(|_| path(1));
			pair.client.close().unwrap();
			let goodbye = pair.client_output().pop().unwrap();
			let mut buf = [0; 2000];
			let result =
				pair.server
					.on_datagram(path(1), &goodbye, pair.now, &mut buf, &mut |_| {});
			assert_eq!(result, Err(Ended::ByClient));
		}
	}
}
