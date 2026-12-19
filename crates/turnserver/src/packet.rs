//! Just enough IPv6, UDP and ICMPv6 to relay datagrams through the TUN device (no extension headers), and the
//! virtio_net_hdr that describes offloads in front of each packet.

use std::net::{Ipv6Addr, SocketAddrV6};

const IPV6_HDR: usize = 40;
const UDP_HDR: usize = 8;
const ICMP_HDR: usize = 8;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const HOP_LIMIT: u8 = 64;
/// ICMPv6 errors must fit in the IPv6 minimum MTU (RFC 4443 §2.4)
pub const IPV6_MIN_MTU: usize = 1280;

pub const ICMP6_DST_UNREACH: u8 = 1;
pub const ICMP6_PACKET_TOO_BIG: u8 = 2;
pub const ICMP6_PARAM_PROB: u8 = 4;

/// The headers in front of a relayed payload
pub const UDP6_HDRS: usize = IPV6_HDR + UDP_HDR;

/// What a packet read from the TUN leaves for us to do (a subset of struct virtio_net_hdr)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vnet {
	/// The checksum is known to be good, or was never completed because the packet didn't leave this machine
	pub checksum_ok: bool,
	/// The UDP payload is several datagrams of this size (the last one may be shorter)
	pub segment: Option<usize>,
}
impl Vnet {
	pub const LEN: usize = 10;
	const F_NEEDS_CSUM: u8 = 1;
	const F_DATA_VALID: u8 = 2;
	const GSO_NONE: u8 = 0;
	const GSO_UDP_L4: u8 = 5;

	/// Split a read into this header and its packet. Returns None for segmentation types we have no use for (TCP).
	pub fn parse(read: &[u8]) -> Option<(Self, &[u8])> {
		let (header, packet) = read.split_first_chunk::<{ Self::LEN }>()?;
		let size = u16::from_ne_bytes([header[4], header[5]]) as usize;
		let segment = match header[1] {
			Self::GSO_NONE => None,
			Self::GSO_UDP_L4 if size > 0 => Some(size),
			_ => return None,
		};
		let checksum_ok = header[0] & (Self::F_NEEDS_CSUM | Self::F_DATA_VALID) != 0;
		Some((
			Self {
				checksum_ok,
				segment,
			},
			packet,
		))
	}

	/// The header for a packet from `write_udp6_headers`: the kernel completes the checksum, and splits the payload into
	/// datagrams of `segment` bytes
	pub fn udp6(segment: Option<usize>) -> [u8; Self::LEN] {
		let mut header = [0; Self::LEN];
		header[0] = Self::F_NEEDS_CSUM;
		if let Some(segment) = segment {
			header[1] = Self::GSO_UDP_L4;
			header[2..4].copy_from_slice(&(UDP6_HDRS as u16).to_ne_bytes());
			header[4..6].copy_from_slice(&(segment as u16).to_ne_bytes());
		}
		header[6..8].copy_from_slice(&(IPV6_HDR as u16).to_ne_bytes()); // Where the checksum starts
		header[8..10].copy_from_slice(&6_u16.to_ne_bytes()); // Where to put it, from there
		header
	}
}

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

fn pseudo_header_sum(src: &Ipv6Addr, dst: &Ipv6Addr, proto: u8, len: usize) -> u64 {
	let len = len as u64;
	let acc = sum(sum(0, &src.octets()), &dst.octets()) + (len >> 16) + (len & 0xffff);
	acc + proto as u64
}

/// Folded sum of the IPv6 pseudo-header and an upper-layer packet. 0xffff when a received checksum is valid.
fn l4_sum(src: &Ipv6Addr, dst: &Ipv6Addr, proto: u8, l4: &[u8]) -> u16 {
	fold(sum(pseudo_header_sum(src, dst, proto, l4.len()), l4))
}

/// The checksum to write: a computed 0 is sent as 0xffff (0 means "no checksum", which IPv6 forbids for UDP)
fn checksum(src: &Ipv6Addr, dst: &Ipv6Addr, proto: u8, l4: &[u8]) -> [u8; 2] {
	match !l4_sum(src, dst, proto, l4) {
		0 => 0xffff_u16,
		c => c,
	}
	.to_be_bytes()
}

fn write_ipv6(ip: &mut [u8], src: &Ipv6Addr, dst: &Ipv6Addr, tclass: u8, proto: u8, len: u16) {
	// Version 6, traffic class, no flow label
	ip[0..4].copy_from_slice(&(6 << 28 | (tclass as u32) << 20).to_be_bytes());
	ip[4..6].copy_from_slice(&len.to_be_bytes());
	ip[6] = proto;
	ip[7] = HOP_LIMIT;
	ip[8..24].copy_from_slice(&src.octets());
	ip[24..40].copy_from_slice(&dst.octets());
}

/// Write an IPv6 UDP datagram whose payload is `total` bytes long, of which only the first `part` bytes are written
/// (`part.len() < total` builds a truncated copy, to quote in an ICMP error: its checksum is left 0).
/// Returns the written length, or None if it doesn't fit in `buf` or a UDP length.
fn write_udp6_part(
	buf: &mut [u8],
	src: SocketAddrV6,
	dst: SocketAddrV6,
	tclass: u8,
	total: usize,
	part: &[u8],
) -> Option<usize> {
	let udp_len = u16::try_from(UDP_HDR + total).ok()?;
	let written = IPV6_HDR + UDP_HDR + part.len();
	if part.len() > total || written > buf.len() {
		return None;
	}
	let (ip, rest) = buf.split_at_mut(IPV6_HDR);
	write_ipv6(ip, src.ip(), dst.ip(), tclass, IPPROTO_UDP, udp_len);

	let udp = &mut rest[..UDP_HDR + part.len()];
	udp[0..2].copy_from_slice(&src.port().to_be_bytes());
	udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
	udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
	udp[6..8].fill(0);
	udp[UDP_HDR..].copy_from_slice(part);
	if part.len() == total {
		let sum = checksum(src.ip(), dst.ip(), IPPROTO_UDP, udp);
		udp[6..8].copy_from_slice(&sum);
	}
	Some(written)
}

/// Write the headers of an IPv6 UDP packet with `len` bytes of payload. The checksum is left for the kernel to complete
/// (see `Vnet::udp6`). `len` must fit a UDP length.
pub fn write_udp6_headers(
	buf: &mut [u8; UDP6_HDRS],
	src: SocketAddrV6,
	dst: SocketAddrV6,
	tclass: u8,
	len: usize,
) {
	write_udp6_part(buf, src, dst, tclass, len, &[]).expect("a length that fits");
	let sum = pseudo_header_sum(src.ip(), dst.ip(), IPPROTO_UDP, UDP_HDR + len);
	buf[IPV6_HDR + 6..].copy_from_slice(&fold(sum).to_be_bytes());
}

/// Write an IPv6 UDP datagram into `buf`. Returns its length, or None if it doesn't fit.
#[cfg(test)]
pub fn write_udp6(
	buf: &mut [u8],
	src: SocketAddrV6,
	dst: SocketAddrV6,
	tclass: u8,
	payload: &[u8],
) -> Option<usize> {
	write_udp6_part(buf, src, dst, tclass, payload.len(), payload)
}

/// Write an ICMPv6 error from `from` about a UDP datagram `quoted_src` -> `quoted_dst` (whose payload was `total` bytes,
/// of which `part` is known). It goes to `quoted_src`, and the quote is truncated to keep the error within 1280 bytes.
#[allow(clippy::too_many_arguments)]
pub fn write_icmp6_udp_error(
	buf: &mut [u8],
	from: &Ipv6Addr,
	typ: u8,
	code: u8,
	info: u32,
	quoted_src: SocketAddrV6,
	quoted_dst: SocketAddrV6,
	total: usize,
	part: &[u8],
) -> Option<usize> {
	let room = IPV6_MIN_MTU.min(buf.len());
	let part = &part[..part
		.len()
		.min(room.checked_sub(2 * IPV6_HDR + ICMP_HDR + UDP_HDR)?)];
	let (ip, rest) = buf.split_at_mut(IPV6_HDR);
	let (icmp, quote) = rest.split_at_mut(ICMP_HDR);
	let quoted = write_udp6_part(quote, quoted_src, quoted_dst, 0, total, part)?;
	let icmp_len = ICMP_HDR + quoted;

	let to = quoted_src.ip();
	write_ipv6(ip, from, to, 0, IPPROTO_ICMPV6, icmp_len as u16);
	icmp[0] = typ;
	icmp[1] = code;
	icmp[2..4].fill(0);
	icmp[4..8].copy_from_slice(&info.to_be_bytes());
	let sum = checksum(from, to, IPPROTO_ICMPV6, &rest[..icmp_len]);
	rest[2..4].copy_from_slice(&sum);
	Some(IPV6_HDR + icmp_len)
}

/// A packet read from the TUN
#[derive(Debug, PartialEq, Eq)]
pub enum Packet<'a> {
	Udp {
		src: SocketAddrV6,
		dst: SocketAddrV6,
		tclass: u8,
		payload: &'a [u8],
	},
	/// An ICMPv6 error about a UDP datagram `src` -> `dst` (taken from the quoted packet)
	IcmpError {
		typ: u8,
		code: u8,
		/// The 4 bytes after the checksum (the MTU of a Packet Too Big)
		info: u32,
		src: SocketAddrV6,
		dst: SocketAddrV6,
	},
}

/// The fixed IPv6 header fields: (traffic class, next header, src, dst, payload)
fn parse_ipv6(pkt: &[u8]) -> Option<(u8, u8, Ipv6Addr, Ipv6Addr, &[u8])> {
	let header = pkt.first_chunk::<IPV6_HDR>()?;
	let first = u32::from_be_bytes(*header.first_chunk()?);
	if first >> 28 != 6 {
		return None;
	}
	let payload_len = u16::from_be_bytes([header[4], header[5]]) as usize;
	let src = Ipv6Addr::from_octets(header[8..24].try_into().unwrap());
	let dst = Ipv6Addr::from_octets(header[24..40].try_into().unwrap());
	let payload = &pkt[IPV6_HDR..];
	Some((
		(first >> 20) as u8,
		header[6],
		src,
		dst,
		&payload[..payload_len.min(payload.len())],
	))
}

/// Parse a packet read from the TUN. Returns None for anything else (other protocols, extension headers, ICMPv6
/// informational messages) or if it is truncated or fails its checksum (unless `checksum_ok` says not to look).
pub fn parse(pkt: &[u8], checksum_ok: bool) -> Option<Packet<'_>> {
	let (tclass, proto, src, dst, l4) = parse_ipv6(pkt)?;
	if l4.len() + IPV6_HDR != u16::from_be_bytes([pkt[4], pkt[5]]) as usize + IPV6_HDR {
		return None; // Truncated
	}
	let port = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
	match proto {
		IPPROTO_UDP => {
			let udp_len = port(l4.get(..UDP_HDR)?, 4) as usize;
			let udp = l4.get(..udp_len).filter(|_| udp_len >= UDP_HDR)?;
			let valid = || port(udp, 6) != 0 && l4_sum(&src, &dst, IPPROTO_UDP, udp) == 0xffff;
			if !checksum_ok && !valid() {
				return None;
			}
			Some(Packet::Udp {
				src: SocketAddrV6::new(src, port(udp, 0), 0, 0),
				dst: SocketAddrV6::new(dst, port(udp, 2), 0, 0),
				tclass,
				payload: &udp[UDP_HDR..],
			})
		}
		IPPROTO_ICMPV6 => {
			let typ = *l4.first()?;
			if !(ICMP6_DST_UNREACH..=ICMP6_PARAM_PROB).contains(&typ)
				|| l4.len() < ICMP_HDR
				|| (!checksum_ok && l4_sum(&src, &dst, IPPROTO_ICMPV6, l4) != 0xffff)
			{
				return None;
			}
			// The quote may be truncated anywhere past the inner UDP ports
			let (_, inner_proto, inner_src, inner_dst, inner) = parse_ipv6(&l4[ICMP_HDR..])?;
			if inner_proto != IPPROTO_UDP || inner.len() < 4 {
				return None;
			}
			Some(Packet::IcmpError {
				typ,
				code: l4[1],
				info: u32::from_be_bytes(l4[4..8].try_into().unwrap()),
				src: SocketAddrV6::new(inner_src, port(inner, 0), 0, 0),
				dst: SocketAddrV6::new(inner_dst, port(inner, 2), 0, 0),
			})
		}
		_ => None,
	}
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
			let len = write_udp6(&mut buf, src, dst, 0b10, payload).unwrap();
			assert_eq!(len, 48 + payload.len());
			let expected = Packet::Udp {
				src,
				dst,
				tclass: 0b10,
				payload,
			};
			assert_eq!(parse(&buf[..len], false), Some(expected));
			// Trailing bytes past the IPv6 payload length are ignored
			let expected = Packet::Udp {
				src,
				dst,
				tclass: 0b10,
				payload,
			};
			assert_eq!(parse(&buf[..len + 4], false), Some(expected));
		}
	}

	#[test]
	fn corruption_detected() {
		let (src, dst) = addrs();
		let mut buf = [0u8; 128];
		let len = write_udp6(&mut buf, src, dst, 0, b"payload").unwrap();
		for i in [8, 30, 40, 50] {
			let mut bad = buf;
			bad[i] ^= 0x10;
			assert_eq!(parse(&bad[..len], false), None, "byte {i}");
		}
		assert_eq!(parse(&buf[..len - 1], false), None, "truncated");
	}

	/// fe80::1.1234 > fe80::2.5678, payload "abc": checksum computed independently (RFC 1071 sum in Python)
	#[test]
	fn known_checksum() {
		let src = SocketAddrV6::new("fe80::1".parse().unwrap(), 1234, 0, 0);
		let dst = SocketAddrV6::new("fe80::2".parse().unwrap(), 5678, 0, 0);
		let mut buf = [0u8; 64];
		let len = write_udp6(&mut buf, src, dst, 0, b"abc").unwrap();
		assert_eq!(&buf[46..48], &0x2371_u16.to_be_bytes());
		assert!(parse(&buf[..len], false).is_some());
	}

	/// An error we write parses back to the quoted addresses, whether or not the quote is truncated
	#[test]
	fn icmp_error_roundtrip() {
		let (peer, relayed) = addrs();
		for total in [100, 5000] {
			let data = vec![7u8; total];
			let mut buf = [0u8; 1500];
			let len = write_icmp6_udp_error(
				&mut buf,
				relayed.ip(),
				ICMP6_PACKET_TOO_BIG,
				0,
				1400,
				peer,
				relayed,
				total,
				&data,
			)
			.unwrap();
			assert!(len <= IPV6_MIN_MTU);
			assert_eq!(
				&buf[24..40],
				&peer.ip().octets(),
				"sent to the quoted source"
			);
			let expected = Packet::IcmpError {
				typ: ICMP6_PACKET_TOO_BIG,
				code: 0,
				info: 1400,
				src: peer,
				dst: relayed,
			};
			assert_eq!(parse(&buf[..len], false), Some(expected), "total {total}");
		}
	}

	/// What the kernel does with our headers: finishing the checksum makes a valid packet
	#[test]
	fn partial_checksum() {
		let (src, dst) = addrs();
		for payload in [&b""[..], b"odd", &[0xa5; 1000]] {
			let mut buf = vec![0; UDP6_HDRS];
			let headers = buf.first_chunk_mut().unwrap();
			write_udp6_headers(headers, src, dst, 0b01, payload.len());
			buf.extend_from_slice(payload);
			assert_eq!(parse(&buf, false), None);
			assert!(parse(&buf, true).is_some());

			let vnet = Vnet::udp6(None);
			let start = u16::from_ne_bytes([vnet[6], vnet[7]]) as usize;
			let at = start + u16::from_ne_bytes([vnet[8], vnet[9]]) as usize;
			let complete = !fold(sum(0, &buf[start..]));
			buf[at..at + 2].copy_from_slice(&complete.to_be_bytes());
			let expected = Packet::Udp {
				src,
				dst,
				tclass: 0b01,
				payload,
			};
			assert_eq!(parse(&buf, false), Some(expected));
		}
	}

	#[test]
	fn vnet_headers() {
		for segment in [None, Some(1200)] {
			let mut read = Vnet::udp6(segment).to_vec();
			read.extend_from_slice(b"packet");
			let expected = Vnet {
				checksum_ok: true,
				segment,
			};
			assert_eq!(Vnet::parse(&read), Some((expected, &b"packet"[..])));
		}
		let plain = Vnet {
			checksum_ok: false,
			segment: None,
		};
		assert_eq!(Vnet::parse(&[0; 10]), Some((plain, &b""[..])));
		assert_eq!(Vnet::parse(&[0; 9]), None);
		assert_eq!(Vnet::parse(&[0, 4, 0, 0, 1, 1, 0, 0, 0, 0]), None, "TCP");
	}
}
