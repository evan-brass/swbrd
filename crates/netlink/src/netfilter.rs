use bytes::BufMut;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use libc::{AF_INET, AF_INET6};
use zerocopy::{
	FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned, ValidityError,
	transmute, try_transmute,
};

use crate::{AttrWriter, Attrs, Protocol, known::NLM_F_REQUEST, nlattr, nlmsghdr, view};

// <linux/netfilter/nfnetlink.h>, <linux/netfilter/nfnetlink_conntrack.h>
pub const NFNL_SUBSYS_CTNETLINK: u16 = 1;
pub const IPCTNL_MSG_CT_NEW: u16 = 0;
pub const IPCTNL_MSG_CT_GET: u16 = 1;
pub const NFNETLINK_V0: u8 = 0;

pub const CTA_TUPLE_ORIG: u16 = 1;
pub const CTA_TUPLE_REPLY: u16 = 2;
pub const CTA_MARK: u16 = 8;

pub const CTA_TUPLE_IP: u16 = 1;
pub const CTA_TUPLE_PROTO: u16 = 2;

pub const CTA_IP_V4_SRC: u16 = 1;
pub const CTA_IP_V4_DST: u16 = 2;
pub const CTA_IP_V6_SRC: u16 = 3;
pub const CTA_IP_V6_DST: u16 = 4;

pub const CTA_PROTO_NUM: u16 = 1;
pub const CTA_PROTO_SRC_PORT: u16 = 2;
pub const CTA_PROTO_DST_PORT: u16 = 3;

#[repr(u8)]
#[derive(Debug, Clone, Copy, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes)]
pub enum Netfilter {
	Ct(CtOp) = 1,
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes)]
pub enum CtOp {
	New = 0,
	Get = 1,
}
impl From<Netfilter> for u16 {
	fn from(value: Netfilter) -> Self {
		u16::from_be_bytes(transmute!(value))
	}
}
impl TryFrom<u16> for Netfilter {
	type Error = ValidityError<[u8; 2], Self>;
	fn try_from(value: u16) -> Result<Self, Self::Error> {
		try_transmute!(value.to_be_bytes())
	}
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes)]
pub enum Family {
	IPv4 = AF_INET as u8,
	IPv6 = AF_INET6 as u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes)]
pub struct nfgenmsg {
	pub family: Family,
	pub ver: u8,
	pub pad1: [u8; 2],
}

impl Protocol for Netfilter {
	type Header<'a> = &'a nfgenmsg;
	fn header<'a>(typ: u16, payload: &'a [u8]) -> Option<(Self::Header<'a>, usize)> {
		let _ = Self::try_from(typ).ok()?;
		view(payload)
	}
}

impl Family {
	pub fn of(ip: IpAddr) -> Self {
		match ip {
			IpAddr::V4(_) => Self::IPv4,
			IpAddr::V6(_) => Self::IPv6,
		}
	}
}

/// Start a ctnetlink request in `buf` (NLM_F_REQUEST, nfgenmsg for `family`, seq and pid zeroed).
/// Append attributes to the returned message, then send it.
pub fn request(buf: &mut [u8], op: CtOp, family: Family) -> &mut nlmsghdr<Netfilter> {
	let msg = nlmsghdr::<Netfilter>::mut_from_bytes(buf).unwrap();
	msg.clear();
	msg.typ.set(Netfilter::Ct(op).into());
	msg.flags.set(NLM_F_REQUEST);
	msg.seq.set(0);
	msg.pid.set(0);
	msg.put_header(&nfgenmsg {
		family,
		ver: NFNETLINK_V0,
		pad1: [0, 0],
	});
	msg
}

/// A conntrack tuple (the value of CTA_TUPLE_ORIG / CTA_TUPLE_REPLY): L4 protocol, source and destination.
/// Both addresses must be of the same family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuple {
	/// IPPROTO_*
	pub proto: u8,
	pub src: SocketAddr,
	pub dst: SocketAddr,
}
impl Tuple {
	pub fn family(&self) -> Family {
		Family::of(self.src.ip())
	}

	/// Write the tuple as the nested value of `attr`, e.g. `tuple.put(msg.append().put_typ(CTA_TUPLE_REPLY))`
	pub fn put(&self, attr: &mut AttrWriter<'_>) {
		{
			let mut ip = attr.nest();
			ip.put_typ(CTA_TUPLE_IP);
			match (self.src.ip(), self.dst.ip()) {
				(IpAddr::V4(src), IpAddr::V4(dst)) => {
					ip.nest().put_typ(CTA_IP_V4_SRC).put_slice(&src.octets());
					ip.nest().put_typ(CTA_IP_V4_DST).put_slice(&dst.octets());
				}
				(IpAddr::V6(src), IpAddr::V6(dst)) => {
					ip.nest().put_typ(CTA_IP_V6_SRC).put_slice(&src.octets());
					ip.nest().put_typ(CTA_IP_V6_DST).put_slice(&dst.octets());
				}
				_ => panic!("Corruption: tuple addresses have mismatched families"),
			}
		}
		let mut proto = attr.nest();
		proto.put_typ(CTA_TUPLE_PROTO);
		proto.nest().put_typ(CTA_PROTO_NUM).put_u8(self.proto);
		proto
			.nest()
			.put_typ(CTA_PROTO_SRC_PORT)
			.put_u16(self.src.port());
		proto
			.nest()
			.put_typ(CTA_PROTO_DST_PORT)
			.put_u16(self.dst.port());
	}

	/// Decode a CTA_TUPLE_ORIG / CTA_TUPLE_REPLY attribute. Returns None if anything is missing or malformed.
	pub fn parse(attr: &nlattr) -> Option<Self> {
		fn value<const N: usize>(attrs: &Attrs<'_>, typ: u16) -> Option<[u8; N]> {
			attrs.get(typ)?.value.try_into().ok()
		}
		let ip = attr.nested().get(CTA_TUPLE_IP)?.nested();
		let proto = attr.nested().get(CTA_TUPLE_PROTO)?.nested();
		let (src, dst): (IpAddr, IpAddr) = match value::<4>(&ip, CTA_IP_V4_SRC) {
			Some(src) => (
				Ipv4Addr::from(src).into(),
				Ipv4Addr::from(value::<4>(&ip, CTA_IP_V4_DST)?).into(),
			),
			None => (
				Ipv6Addr::from(value::<16>(&ip, CTA_IP_V6_SRC)?).into(),
				Ipv6Addr::from(value::<16>(&ip, CTA_IP_V6_DST)?).into(),
			),
		};
		Some(Self {
			proto: value::<1>(&proto, CTA_PROTO_NUM)?[0],
			src: SocketAddr::new(src, u16::from_be_bytes(value(&proto, CTA_PROTO_SRC_PORT)?)),
			dst: SocketAddr::new(dst, u16::from_be_bytes(value(&proto, CTA_PROTO_DST_PORT)?)),
		})
	}
}
