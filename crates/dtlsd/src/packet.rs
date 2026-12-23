//! Just enough IPv6, UDP, ICMPv6 and SCTP for what goes through the TUN

use std::net::{Ipv6Addr, SocketAddrV6};

use nix::libc::{IPPROTO_ICMPV6, IPPROTO_SCTP, IPPROTO_UDP};

pub const IPV6_HDR: usize = 40;
pub const UDP_HDR: usize = 8;
const HOP_LIMIT: u8 = 64;
/// ICMPv6 errors must fit in the IPv6 minimum MTU (RFC 4443 §2.4)
const IPV6_MIN_MTU: usize = 1280;
const ICMP6_PACKET_TOO_BIG: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub struct Packet<'a> {
	pub src: Ipv6Addr,
	pub dst: Ipv6Addr,
	pub proto: i32,
	pub payload: &'a [u8],
}
impl<'a> Packet<'a> {
	/// Split a packet. None if it isn't IPv6, or is truncated.
	pub fn parse(packet: &'a [u8]) -> Option<Self> {
		let (header, rest) = packet.split_first_chunk::<IPV6_HDR>()?;
		if header[0] >> 4 != 6 {
			return None;
		}
		let len = u16::from_be_bytes([header[4], header[5]]) as usize;
		Some(Self {
			src: Ipv6Addr::from_octets(header[8..24].try_into().unwrap()),
			dst: Ipv6Addr::from_octets(header[24..40].try_into().unwrap()),
			proto: header[6] as i32,
			payload: rest.get(..len)?,
		})
	}
}

pub fn ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, proto: i32, len: usize) -> [u8; IPV6_HDR] {
	let mut header = [0; IPV6_HDR];
	header[0] = 6 << 4;
	header[4..6].copy_from_slice(&(len as u16).to_be_bytes());
	header[6] = proto as u8;
	header[7] = HOP_LIMIT;
	header[8..24].copy_from_slice(&src.octets());
	header[24..40].copy_from_slice(&dst.octets());
	header
}

/// The Internet checksum over the pseudo-header and `parts`, all but the last of an even length
fn checksum(src: Ipv6Addr, dst: Ipv6Addr, proto: i32, parts: &[&[u8]]) -> [u8; 2] {
	let len: usize = parts.iter().map(|p| p.len()).sum();
	let mut sum = len as u64 + proto as u64;
	for part in [&src.octets()[..], &dst.octets()].iter().chain(parts) {
		let (words, rest) = part.as_chunks::<2>();
		sum += words
			.iter()
			.map(|w| u16::from_be_bytes(*w) as u64)
			.sum::<u64>();
		sum += rest.first().map_or(0, |last| (*last as u64) << 8);
	}
	while sum >> 16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16);
	}
	// A computed 0 is sent as 0xffff: 0 means "no checksum"
	match !(sum as u16) {
		0 => 0xffff_u16,
		c => c,
	}
	.to_be_bytes()
}

/// A UDP packet
pub fn udp(src: SocketAddrV6, dst: SocketAddrV6, data: &[u8]) -> Vec<u8> {
	let len = UDP_HDR + data.len();
	let mut header = [0; UDP_HDR];
	header[0..2].copy_from_slice(&src.port().to_be_bytes());
	header[2..4].copy_from_slice(&dst.port().to_be_bytes());
	header[4..6].copy_from_slice(&(len as u16).to_be_bytes());
	let sum = checksum(*src.ip(), *dst.ip(), IPPROTO_UDP, &[&header, data]);
	header[6..8].copy_from_slice(&sum);
	[
		&ipv6_header(*src.ip(), *dst.ip(), IPPROTO_UDP, len)[..],
		&header,
		data,
	]
	.concat()
}

/// An ICMPv6 Packet Too Big from `src`, which quotes the packet
pub fn too_big(src: Ipv6Addr, dst: Ipv6Addr, mtu: u32, packet: &[u8]) -> Vec<u8> {
	let mut header = [0; 8];
	header[0] = ICMP6_PACKET_TOO_BIG;
	header[4..8].copy_from_slice(&mtu.to_be_bytes());
	let quote = &packet[..packet.len().min(IPV6_MIN_MTU - IPV6_HDR - header.len())];
	let sum = checksum(src, dst, IPPROTO_ICMPV6, &[&header, quote]);
	header[2..4].copy_from_slice(&sum);
	let len = header.len() + quote.len();
	[
		&ipv6_header(src, dst, IPPROTO_ICMPV6, len)[..],
		&header,
		quote,
	]
	.concat()
}

/// The common header of an SCTP packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sctp {
	pub src_port: u16,
	pub dst_port: u16,
	/// The verification tag: what its receiver chose for the association, or 0 in an INIT
	pub tag: u32,
}
impl Sctp {
	const LEN: usize = 12;
	const ABORT: u8 = 6;

	/// None if there can't be a chunk behind it
	pub fn parse(data: &[u8]) -> Option<Self> {
		let (header, chunks) = data.split_first_chunk::<{ Self::LEN }>()?;
		(chunks.len() >= 4).then_some(Self {
			src_port: u16::from_be_bytes([header[0], header[1]]),
			dst_port: u16::from_be_bytes([header[2], header[3]]),
			tag: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
		})
	}

	/// A packet that ends the association
	pub fn abort(&self) -> [u8; Self::LEN + 4] {
		let mut packet = [0; Self::LEN + 4];
		packet[0..2].copy_from_slice(&self.src_port.to_be_bytes());
		packet[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
		packet[4..8].copy_from_slice(&self.tag.to_be_bytes());
		packet[Self::LEN] = Self::ABORT;
		packet[Self::LEN + 3] = 4; // The chunk's length
		let sum = crc32c(&packet).to_le_bytes();
		packet[8..12].copy_from_slice(&sum);
		packet
	}
}

/// SCTP's checksum. One bit at a time, because we only send tiny packets of our own.
fn crc32c(data: &[u8]) -> u32 {
	!data.iter().fold(!0, |crc, byte| {
		(0..8).fold(crc ^ *byte as u32, |crc, _| {
			(crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg())
		})
	})
}

/// The headers of a packet that carries a client's SCTP
pub fn sctp_header(src: Ipv6Addr, dst: Ipv6Addr, len: usize) -> [u8; IPV6_HDR] {
	ipv6_header(src, dst, IPPROTO_SCTP, len)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn crc() {
		assert_eq!(crc32c(b"123456789"), 0xe306_9283);
	}

	/// fe80::1.1234 > fe80::2.5678, payload "abc": checksum computed independently, as in turnserver
	#[test]
	fn udp_checksum() {
		let src = SocketAddrV6::new("fe80::1".parse().unwrap(), 1234, 0, 0);
		let dst = SocketAddrV6::new("fe80::2".parse().unwrap(), 5678, 0, 0);
		let packet = udp(src, dst, b"abc");
		assert_eq!(&packet[46..48], &0x2371_u16.to_be_bytes());
		let expected = Packet {
			src: *src.ip(),
			dst: *dst.ip(),
			proto: IPPROTO_UDP,
			payload: &packet[40..],
		};
		assert_eq!(Packet::parse(&packet), Some(expected));
		assert_eq!(
			Packet::parse(&packet[..packet.len() - 1]),
			None,
			"truncated"
		);
		assert_eq!(Packet::parse(&[0x45; 60]), None, "IPv4");
	}

	#[test]
	fn quotes() {
		let (a, b) = ("fd01::1".parse().unwrap(), "fd01::2".parse().unwrap());
		assert_eq!(too_big(a, b, 1300, &[7; 100]).len(), 148);
		let packet = too_big(a, b, 1300, &[7; 1500]);
		assert_eq!(packet.len(), IPV6_MIN_MTU);
		let parsed = Packet::parse(&packet).unwrap();
		assert_eq!(
			(parsed.src, parsed.dst, parsed.proto),
			(a, b, IPPROTO_ICMPV6)
		);
		assert_eq!(&parsed.payload[4..8], &1300_u32.to_be_bytes());
		assert_eq!(checksum(a, b, IPPROTO_ICMPV6, &[parsed.payload]), [0xff; 2]);
	}

	#[test]
	fn aborts() {
		let sctp = Sctp {
			src_port: 5000,
			dst_port: 5001,
			tag: 0x1234_5678,
		};
		let mut packet = sctp.abort();
		assert_eq!(Sctp::parse(&packet), Some(sctp));
		assert_eq!(Sctp::parse(&packet[..15]), None);
		let sum = u32::from_le_bytes(packet[8..12].try_into().unwrap());
		packet[8..12].fill(0);
		assert_eq!(crc32c(&packet), sum);
	}
}
