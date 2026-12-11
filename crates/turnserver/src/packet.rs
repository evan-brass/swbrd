//! Just enough IPv6 + UDP to read and write relayed datagrams on the TUN device (no extension headers).

use std::net::{Ipv6Addr, SocketAddrV6};

const IPV6_HDR: usize = 40;
const UDP_HDR: usize = 8;
const IPPROTO_UDP: u8 = 17;
const HOP_LIMIT: u8 = 64;

/// One's complement sum of big-endian 16 bit words (an odd trailing byte is padded with zero)
fn sum(acc: u64, bytes: &[u8]) -> u64 {
	let (words, rest) = bytes.as_chunks::<2>();
	let acc = words
		.iter()
		.fold(acc, |acc, w| acc + u16::from_be_bytes(*w) as u64);
	match rest {
		[last] => acc + ((*last as u64) << 8),
		_ => acc,
	}
}

fn fold(mut acc: u64) -> u16 {
	while acc >> 16 != 0 {
		acc = (acc & 0xffff) + (acc >> 16);
	}
	acc as u16
}

/// Folded sum of the IPv6 pseudo-header and the UDP header + payload. 0xffff when a received checksum is valid.
fn udp_sum(src: &Ipv6Addr, dst: &Ipv6Addr, udp: &[u8]) -> u16 {
	let len = udp.len() as u64;
	let acc = sum(sum(0, &src.octets()), &dst.octets()) + (len >> 16) + (len & 0xffff);
	fold(sum(acc + IPPROTO_UDP as u64, udp))
}

/// Write an IPv6 UDP datagram into `buf`. Returns its length, or None if it doesn't fit.
pub fn write_udp6(
	buf: &mut [u8],
	src: SocketAddrV6,
	dst: SocketAddrV6,
	payload: &[u8],
) -> Option<usize> {
	let udp_len = UDP_HDR + payload.len();
	let total = IPV6_HDR + udp_len;
	if udp_len > u16::MAX as usize || total > buf.len() {
		return None;
	}
	let (ip, rest) = buf.split_at_mut(IPV6_HDR);
	let udp = &mut rest[..udp_len];

	ip[0..4].copy_from_slice(&[0x60, 0, 0, 0]); // Version 6, no traffic class or flow label
	ip[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
	ip[6] = IPPROTO_UDP;
	ip[7] = HOP_LIMIT;
	ip[8..24].copy_from_slice(&src.ip().octets());
	ip[24..40].copy_from_slice(&dst.ip().octets());

	udp[0..2].copy_from_slice(&src.port().to_be_bytes());
	udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
	udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
	udp[6..8].fill(0);
	udp[UDP_HDR..].copy_from_slice(payload);
	// A computed checksum of 0 is sent as 0xffff (0 means "no checksum", which IPv6 forbids)
	let checksum = match !udp_sum(src.ip(), dst.ip(), udp) {
		0 => 0xffff,
		c => c,
	};
	udp[6..8].copy_from_slice(&checksum.to_be_bytes());
	Some(total)
}

/// Parse an IPv6 UDP datagram: (source, destination, payload).
/// Returns None for anything else (other protocols, extension headers) or if it is truncated or fails its checksum.
pub fn parse_udp6(pkt: &[u8]) -> Option<(SocketAddrV6, SocketAddrV6, &[u8])> {
	if pkt.len() < IPV6_HDR + UDP_HDR || pkt[0] >> 4 != 6 || pkt[6] != IPPROTO_UDP {
		return None;
	}
	let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
	let udp = pkt.get(IPV6_HDR..IPV6_HDR + payload_len)?;
	let udp_len = u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]) as usize;
	let udp = udp.get(..udp_len).filter(|_| udp_len >= UDP_HDR)?;

	let src = Ipv6Addr::from_octets(pkt[8..24].try_into().unwrap());
	let dst = Ipv6Addr::from_octets(pkt[24..40].try_into().unwrap());
	let checksum = u16::from_be_bytes([udp[6], udp[7]]);
	if checksum == 0 || udp_sum(&src, &dst, udp) != 0xffff {
		return None;
	}
	let port = |i: usize| u16::from_be_bytes([udp[i], udp[i + 1]]);
	Some((
		SocketAddrV6::new(src, port(0), 0, 0),
		SocketAddrV6::new(dst, port(2), 0, 0),
		&udp[UDP_HDR..],
	))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn addrs() -> (SocketAddrV6, SocketAddrV6) {
		(
			"[2001:db8::1:2:c612:3]:40000".parse().unwrap(),
			"[2001:db8:ffff::9]:5000".parse().unwrap(),
		)
	}

	#[test]
	fn roundtrip() {
		let (src, dst) = addrs();
		for payload in [&b""[..], b"x", b"hello, odd length", &[0xff; 1200]] {
			let mut buf = [0u8; 1500];
			let len = write_udp6(&mut buf, src, dst, payload).unwrap();
			assert_eq!(len, 48 + payload.len());
			assert_eq!(parse_udp6(&buf[..len]), Some((src, dst, payload)));
			// Trailing bytes past the IPv6 payload length are ignored
			assert_eq!(parse_udp6(&buf[..len + 4]), Some((src, dst, payload)));
		}
	}

	#[test]
	fn corruption_detected() {
		let (src, dst) = addrs();
		let mut buf = [0u8; 128];
		let len = write_udp6(&mut buf, src, dst, b"payload").unwrap();
		for i in [8, 30, 40, 50] {
			let mut bad = buf;
			bad[i] ^= 0x10;
			assert_eq!(parse_udp6(&bad[..len]), None, "byte {i}");
		}
		assert_eq!(parse_udp6(&buf[..len - 1]), None, "truncated");
	}

	/// fe80::1.1234 > fe80::2.5678, payload "abc": checksum computed independently (RFC 1071 sum in Python)
	#[test]
	fn known_checksum() {
		let src = SocketAddrV6::new("fe80::1".parse().unwrap(), 1234, 0, 0);
		let dst = SocketAddrV6::new("fe80::2".parse().unwrap(), 5678, 0, 0);
		let mut buf = [0u8; 64];
		let len = write_udp6(&mut buf, src, dst, b"abc").unwrap();
		assert_eq!(&buf[46..48], &EXPECTED_CHECKSUM.to_be_bytes());
		assert!(parse_udp6(&buf[..len]).is_some());
	}
	const EXPECTED_CHECKSUM: u16 = 0x2371;
}
