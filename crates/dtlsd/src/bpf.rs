//! Which socket gets a client's datagrams: an sk_lookup program, assembled by hand and loaded with bpf(2), so that there is
//! no BPF toolchain. A UDP datagram to one of our ranges, whatever its port, goes to the socket of the connection that its
//! last 32 address bits name, or else to the listener.

use std::{
	io::Result,
	os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

use ipnet::Ipv6Net;
use nix::{errno::Errno, libc};
use tracing::debug;

// linux/bpf.h
const MAP_CREATE: i32 = 0;
const MAP_UPDATE_ELEM: i32 = 2;
const MAP_DELETE_ELEM: i32 = 3;
const PROG_LOAD: i32 = 5;
const LINK_CREATE: i32 = 28;
const MAP_TYPE_SOCKMAP: u32 = 15;
const MAP_TYPE_SOCKHASH: u32 = 18;
const PROG_TYPE_SK_LOOKUP: u32 = 30;
const ATTACH_SK_LOOKUP: u32 = 36;
const FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const FUNC_SK_RELEASE: i32 = 86;
const FUNC_SK_ASSIGN: i32 = 124;
const SK_PASS: i32 = 1;

// struct bpf_sk_lookup
const FAMILY: i16 = 8;
const PROTOCOL: i16 = 12;
const LOCAL_IP6: i16 = 44;

/// The most connections there can be. The map's buckets are allocated up front.
const MAX_CONNECTIONS: u32 = 1 << 16;

/// `union bpf_attr`: only the fields that a command uses are set
#[repr(C, align(8))]
struct Attr([u8; 128]);
impl Attr {
	fn new() -> Self {
		Self([0; 128])
	}
	fn u32(mut self, offset: usize, value: u32) -> Self {
		self.0[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
		self
	}
	fn pointer<T: ?Sized>(mut self, offset: usize, value: &T) -> Self {
		let value = (&raw const *value).cast::<()>().addr() as u64;
		self.0[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
		self
	}
	/// SAFETY: what the pointers point at must be alive, and as large as the command expects
	unsafe fn call(&self, command: i32) -> Result<i32> {
		let ret = unsafe { libc::syscall(libc::SYS_bpf, command, &raw const self.0, self.0.len()) };
		Ok(Errno::result(ret)? as i32)
	}
	/// SAFETY: as for `call`, and the command must return a new fd
	unsafe fn open(&self, command: i32) -> Result<OwnedFd> {
		unsafe { Ok(OwnedFd::from_raw_fd(self.call(command)?)) }
	}
}

/// A map from u32 to sockets
struct SocketMap(OwnedFd);
impl SocketMap {
	fn new(typ: u32, entries: u32) -> Result<Self> {
		let attr = Attr::new().u32(0, typ).u32(4, 4).u32(8, 4).u32(12, entries);
		// SAFETY: no pointers
		Ok(Self(unsafe { attr.open(MAP_CREATE)? }))
	}
	fn insert(&self, key: u32, socket: RawFd) -> Result<()> {
		let attr = Attr::new()
			.u32(0, self.0.as_raw_fd() as u32)
			.pointer(8, &key)
			.pointer(16, &socket);
		// SAFETY: the key and value are alive, and 4 bytes each
		unsafe { attr.call(MAP_UPDATE_ELEM).map(drop) }
	}
	fn remove(&self, key: u32) -> Result<()> {
		let attr = Attr::new()
			.u32(0, self.0.as_raw_fd() as u32)
			.pointer(8, &key);
		// SAFETY: the key is alive, and 4 bytes
		unsafe { attr.call(MAP_DELETE_ELEM).map(drop) }
	}
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Insn {
	code: u8,
	registers: u8,
	offset: i16,
	immediate: i32,
}

/// Instructions, with jumps to labels that are resolved at the end
#[derive(Default)]
struct Program {
	code: Vec<Insn>,
	jumps: Vec<(usize, &'static str)>,
	labels: Vec<(&'static str, usize)>,
}
impl Program {
	fn insn(&mut self, code: u8, dst: u8, src: u8, offset: i16, immediate: i32) {
		self.code.push(Insn {
			code,
			registers: dst | src << 4,
			offset,
			immediate,
		});
	}
	fn label(&mut self, name: &'static str) {
		self.labels.push((name, self.code.len()));
	}
	fn jump(&mut self, code: u8, dst: u8, immediate: i32, to: &'static str) {
		self.jumps.push((self.code.len(), to));
		self.insn(code, dst, 0, 0, immediate);
	}
	/// dst = *(u32 *)(src + offset)
	fn load(&mut self, dst: u8, src: u8, offset: i16) {
		self.insn(0x61, dst, src, offset, 0);
	}
	fn copy(&mut self, dst: u8, src: u8) {
		self.insn(0xbf, dst, src, 0, 0);
	}
	fn set(&mut self, dst: u8, value: i32) {
		self.insn(0xb7, dst, 0, 0, value);
	}
	fn jump_unless_equal(&mut self, dst: u8, value: i32, to: &'static str) {
		self.jump(0x56, dst, value, to); // 32 bits
	}
	fn call(&mut self, function: i32) {
		self.insn(0x85, 0, 0, 0, function);
	}
	/// r0 = the socket for the key at the top of the stack
	fn lookup(&mut self, map: &SocketMap) {
		const PSEUDO_MAP_FD: u8 = 1;
		self.insn(0x18, 1, PSEUDO_MAP_FD, 0, map.0.as_raw_fd());
		self.insn(0, 0, 0, 0, 0);
		self.copy(2, 10);
		self.insn(0x07, 2, 0, 0, -4); // r2 += -4
		self.call(FUNC_MAP_LOOKUP_ELEM);
	}
	fn finish(mut self) -> Vec<Insn> {
		for (at, to) in self.jumps {
			let (_, target) = self.labels.iter().find(|(name, _)| *name == to).expect(to);
			self.code[at].offset = (target - at - 1) as i16;
		}
		self.code
	}
}

fn assemble(nets: [Ipv6Net; 2], connections: &SocketMap, listener: &SocketMap) -> Vec<Insn> {
	let mut p = Program::default();
	p.copy(6, 1); // The context
	p.load(2, 6, FAMILY);
	p.jump_unless_equal(2, libc::AF_INET6, "pass");
	p.load(2, 6, PROTOCOL);
	p.jump_unless_equal(2, libc::IPPROTO_UDP, "pass");
	for i in 0..3 {
		p.load(2 + i, 6, LOCAL_IP6 + 4 * i as i16);
	}
	for (net, otherwise) in nets.into_iter().zip(["second", "pass"]) {
		assert_eq!(net.prefix_len(), 96);
		let octets = net.network().octets();
		for (i, word) in (0..3).zip(octets.as_chunks::<4>().0) {
			p.jump_unless_equal(2 + i, i32::from_ne_bytes(*word), otherwise);
		}
		if otherwise == "second" {
			p.jump(0x05, 0, 0, "ours");
			p.label("second");
		}
	}
	p.label("ours");
	p.load(2, 6, LOCAL_IP6 + 12);
	p.insn(0x63, 10, 2, -4, 0); // *(u32 *)(r10 - 4) = r2
	p.lookup(connections);
	p.jump(0x55, 0, 0, "assign"); // Unless null
	p.insn(0x62, 10, 0, -4, 0); // *(u32 *)(r10 - 4) = 0
	p.lookup(listener);
	p.jump(0x15, 0, 0, "pass"); // If null
	p.label("assign");
	p.copy(7, 0);
	p.copy(1, 6);
	p.copy(2, 7);
	p.set(3, 0);
	p.call(FUNC_SK_ASSIGN);
	p.copy(1, 7);
	p.call(FUNC_SK_RELEASE);
	p.label("pass");
	p.set(0, SK_PASS);
	p.insn(0x95, 0, 0, 0, 0);
	p.finish()
}

fn load(code: &[Insn]) -> Result<OwnedFd> {
	let mut log = vec![0u8; 1 << 16];
	let license = c"GPL";
	let attr = Attr::new()
		.u32(0, PROG_TYPE_SK_LOOKUP)
		.u32(4, code.len() as u32)
		.pointer(8, code)
		.pointer(16, license)
		.u32(24, 1)
		.u32(28, log.len() as u32)
		.pointer(32, log.as_mut_slice())
		.u32(68, ATTACH_SK_LOOKUP);
	// SAFETY: everything that is pointed at is alive, with its length
	unsafe { attr.open(PROG_LOAD) }.inspect_err(|_| {
		let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
		debug!("{}", String::from_utf8_lossy(&log[..end]));
	})
}

/// Steering, for as long as this exists
pub struct Steering {
	connections: SocketMap,
	_listener: SocketMap,
	_link: OwnedFd,
}
impl Steering {
	/// Steer datagrams to `nets` (/96s) in the current network namespace. Needs CAP_BPF and CAP_NET_ADMIN.
	pub fn new(nets: [Ipv6Net; 2], listener: RawFd) -> Result<Self> {
		let connections = SocketMap::new(MAP_TYPE_SOCKHASH, MAX_CONNECTIONS)?;
		let listener_map = SocketMap::new(MAP_TYPE_SOCKMAP, 1)?;
		listener_map.insert(0, listener)?;
		let program = load(&assemble(nets, &connections, &listener_map))?;
		let namespace = std::fs::File::open("/proc/self/ns/net")?;
		let attr = Attr::new()
			.u32(0, program.as_raw_fd() as u32)
			.u32(4, namespace.as_raw_fd() as u32)
			.u32(8, ATTACH_SK_LOOKUP);
		// SAFETY: no pointers
		let link = unsafe { attr.open(LINK_CREATE)? };
		Ok(Self {
			connections,
			_listener: listener_map,
			_link: link,
		})
	}

	/// Give a (bound) socket everything for the addresses that end in `x`
	pub fn insert(&self, x: u32, socket: RawFd) -> Result<()> {
		self.connections.insert(x.to_be(), socket)
	}

	pub fn remove(&self, x: u32) {
		match self.connections.remove(x.to_be()) {
			Err(e) if e.raw_os_error() != Some(libc::ENOENT) => debug!("Steering {x:x}: {e}"),
			_ => {}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{netlink::Netlink, packet, tun::Tun, udp};
	use std::{
		net::{Ipv6Addr, SocketAddrV6, UdpSocket},
		thread::sleep,
		time::Duration,
	};

	/// Everything that depends on the kernel choosing our sockets. Run it as root in a network namespace of its own:
	/// scripts/test.sh dtls
	#[test]
	#[ignore = "needs root and a network namespace"]
	fn steers() {
		let run = |command: &str| {
			let status = std::process::Command::new("sh")
				.args(["-ec", command])
				.status();
			assert!(status.unwrap().success(), "{command}");
		};
		run("ip link set lo up; ip -6 addr add 2001:db8:ffff::9/128 dev lo");
		let nets: [Ipv6Net; 2] = ["fd01::/96", "2001:db8::9:0:0/96"].map(|n| n.parse().unwrap());
		let tun = Tun::new().unwrap();
		let netlink = Netlink::new().unwrap();
		for _ in 0..2 {
			netlink.ensure_rules().unwrap();
			for net in nets {
				netlink.add_routes(net, tun.index().unwrap()).unwrap();
			}
		}
		// Clients elsewhere
		run("ip -6 route add 2001:db8:c::/64 dev dtls0");

		let listener = udp::listener().unwrap();
		let steering = Steering::new(nets, listener.as_raw_fd()).unwrap();
		let at = |net: Ipv6Net, x: u32, port| {
			let ip = Ipv6Addr::from_bits(net.network().to_bits() | x as u128);
			SocketAddrV6::new(ip, port, 0, 0)
		};
		let client = UdpSocket::bind("[2001:db8:ffff::9]:0").unwrap();
		client
			.set_read_timeout(Some(Duration::from_secs(1)))
			.unwrap();
		let mut buf = [0; 2000];
		let mut arrives = |socket: &socket2::Socket, to: SocketAddrV6| {
			client.send_to(b"hello", to).unwrap();
			let got = udp::recv(socket, &mut buf).unwrap();
			assert_eq!(got.map(|d| (d.len, d.to)), Some((5, to)));
			assert_eq!(got.unwrap().from, addr(&client));
		};
		fn addr(socket: &UdpSocket) -> SocketAddrV6 {
			match socket.local_addr().unwrap() {
				std::net::SocketAddr::V6(a) => a,
				_ => unreachable!(),
			}
		}

		for (x, port) in [(1, 1), (0x1234_5678, 10000), (u32::MAX, 65535)] {
			for net in nets {
				arrives(&listener, at(net, x, port));
			}
		}
		// A connection takes both of its addresses, and nobody else's
		let (x, port) = (0x8765_4321, 23456);
		let socket = udp::connection(at(nets[0], x, port)).unwrap();
		arrives(&listener, at(nets[0], x, port));
		steering.insert(x, socket.as_raw_fd()).unwrap();
		for net in nets {
			arrives(&socket, at(net, x, port));
			arrives(&listener, at(net, x + 1, port));
			// ...and answers from either
			let from = at(net, x, port);
			udp::send(&socket, addr(&client), *from.ip(), b"answer").unwrap();
			let mut answer = [0; 100];
			let (len, source) = client.recv_from(&mut answer).unwrap();
			assert_eq!((&answer[..len], source), (&b"answer"[..], from.into()));
		}
		// Outside of the ranges nothing changes
		let outside = UdpSocket::bind("[2001:db8:ffff::9]:0").unwrap();
		client.send_to(b"outside", addr(&outside)).unwrap();
		assert_eq!(outside.recv(&mut [0; 10]).unwrap(), 7);

		// ICMP errors about packets from either address find the socket
		for (i, net) in nets.into_iter().enumerate() {
			let from = at(net, x, port);
			let far = SocketAddrV6::new(
				Ipv6Addr::new(0x2001, 0xdb8, 0xc, 0, 0, 0, 0, i as u16),
				9,
				0,
				0,
			);
			udp::send(&socket, far, *from.ip(), &[0; 1400]).unwrap();
			let packet = packet::udp(from, far, &[0; 1400]);
			tun.send(&packet::too_big(*far.ip(), *from.ip(), 1300, &packet));
			sleep(Duration::from_millis(50));
			assert_eq!(udp::send(&socket, far, *from.ip(), &[0; 1300 - 48]), Ok(()));
			let refused = udp::send(&socket, far, *from.ip(), &[0; 1400]);
			assert_eq!(refused, Err(udp::Refused::TooBig(1300)), "{net}");
		}

		steering.remove(x);
		steering.remove(x);
		arrives(&listener, at(nets[1], x, port));
		// Closing is enough
		steering.insert(x, socket.as_raw_fd()).unwrap();
		arrives(&socket, at(nets[1], x, port));
		drop(socket);
		arrives(&listener, at(nets[1], x, port));
		drop(steering);
		client.send_to(b"hello", at(nets[1], x, port)).unwrap();
		assert!(udp::recv(&listener, &mut [0; 10]).unwrap().is_none());
	}
}
