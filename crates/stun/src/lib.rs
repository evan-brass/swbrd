#![no_std]
#![doc = include_str!("../README.md")]
#![allow(unused)]

pub use bytes;
use bytes::BufMut;
use core::{
	cell::Cell,
	convert::Infallible,
	fmt::Write,
	net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};
use hmac::{Hmac, Mac, digest::FixedOutput};
use sha1::Sha1;
pub use zerocopy;
use zerocopy::{
	AlignedTryCastError, ConvertError, FromBytes, Immutable, IntoBytes, KnownLayout, SplitAt,
	TryFromBytes, Unalign, Unaligned, network_endian::U16, try_transmute,
};

pub mod addr;
pub mod channel;
pub mod errcode;
pub mod fixed;
pub mod known;

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Class {
	Req(Request) = 0x00,
	Res(Response) = 0x01,
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Request {
	Bind = 0x01,
	/// A keepalive: never answered
	BindIndication = 0x11,
	Allocate = 0x03,
	Refresh = 0x04,
	Send = 0x16,
	Recv = 0x17,
	AddPermission = 0x08,
	AssignChannel = 0x09,
}
impl From<Request> for Class {
	fn from(value: Request) -> Self {
		Self::Req(value)
	}
}
impl Request {
	#[inline]
	pub fn is_indication(&self) -> bool {
		(*self as u8 & 0x10) != 0
	}
	pub fn success(self) -> Response {
		assert!(!self.is_indication(), "Indications have no response.");
		try_transmute!(self as u8).unwrap()
	}
	pub fn failure(self) -> Response {
		assert!(!self.is_indication(), "Indications have no response.");
		try_transmute!(self as u8 | 0x10).unwrap()
	}
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Response {
	Bound = 0x01,
	NotBound = 0x11,
	Allocated = 0x03,
	NotAllocated = 0x13,
	Refreshed = 0x04,
	NotRefreshed = 0x14,
	PermissionAdded = 0x08,
	PermissionNotAdded = 0x18,
	ChannelAssigned = 0x09,
	ChannelNotAssigned = 0x19,
}
impl From<Response> for Class {
	fn from(value: Response) -> Self {
		Self::Res(value)
	}
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, TryFromBytes, IntoBytes)]
pub enum Txid {
	Magic([u8; 12]) = u32::to_be(0x2112_A442),
}

#[repr(C)]
#[derive(KnownLayout, Unaligned, TryFromBytes, IntoBytes, SplitAt)]
pub struct Stun {
	pub typ: Class,
	length: Cell<U16>,
	/// Unaligned, because a message can follow ChannelData of any length in a batch of datagrams (UDP GRO)
	pub id: Unalign<Txid>,
	body: [[u8; 4]],
}
impl Stun {
	pub const MAX_LENGTH: u16 = 0xffe0; // (((0xffff & ~0b11) - 20) - 8)
	#[inline]
	pub fn clear(&self) {
		self.length.set(U16::new(0));
	}
	pub fn reduce_over_prefix<F: FnMut(&[u8])>(&self, mut f: F) {
		f(self.typ.as_bytes());
		f(self.length.get().as_bytes());
		f(self.id.as_bytes());
		f(self.body.as_flattened());
	}
}

#[repr(C, packed)]
#[derive(KnownLayout, Immutable, Unaligned, FromBytes, SplitAt, IntoBytes)]
pub struct Attr {
	pub typ: u16,
	length: U16,
	pub value: [u8], // While writing: value is a buffer as big as the value could be (given u16 length requirements and buffer length inherited from Stun)
}
impl Attr {
	pub const MAX_LENGTH: u16 = Stun::MAX_LENGTH - 4;
	#[inline]
	pub fn padded_length(&self) -> u16 {
		let length = self.length.get();
		assert!(length <= Self::MAX_LENGTH, "Attribute length too large");
		(length + 3) & !3
	}
	#[inline]
	pub fn is_comprehension_required(&self) -> bool {
		self.typ & 0x8000 != 0
	}
	/// Decode the value as an XOR'd address (XOR-PEER-ADDRESS, XOR-MAPPED-ADDRESS, ...) of the message with transaction `id`
	pub fn xor_address(&self, id: &Txid) -> Option<SocketAddr> {
		if let Ok(v4) = addr::Addr::<addr::Xor, [u8; 4]>::try_read_from_bytes(&self.value) {
			return Some(SocketAddrV4::from(v4.xor(id)).into());
		}
		let v6 = addr::Addr::<addr::Xor, [u8; 16]>::try_read_from_bytes(&self.value).ok()?;
		Some(SocketAddrV6::from(v6.xor(id)).into())
	}
}

pub struct AttrReader<'i> {
	target: &'i Stun,
}
pub struct AttrWriter<'i> {
	prefix: &'i Stun,
	target: &'i mut Attr,
}

impl Stun {
	pub fn frame_length(&self) -> usize {
		let length = self.length.get().get();
		if !length.is_multiple_of(4) {
			return usize::MAX;
		}
		20 + length as usize
	}
}
impl<'i> IntoIterator for &'i Stun {
	type Item = (&'i Stun, &'i Attr);
	type IntoIter = AttrReader<'i>;
	fn into_iter(self) -> Self::IntoIter {
		let length = self.length.get().get();
		let offset = if length.is_multiple_of(4) {
			usize::min(length as usize >> 2, self.body.len())
		} else {
			0
		};
		let (target, _) = self.split_at(offset).unwrap().via_into_bytes();
		target.clear(); // Zero the length since it is also our iterator offset.
		Self::IntoIter { target }
	}
}
impl<'i> Iterator for AttrReader<'i> {
	type Item = (&'i Stun, &'i Attr);
	fn next(&mut self) -> Option<Self::Item> {
		let length = self.target.length.get().get();
		if !length.is_multiple_of(4) {
			panic!("Corruption: Unaligned length");
		}
		let (prefix, rest) = self.target.split_at(length as usize >> 2)?.via_into_bytes();
		let max_attr_len = Attr::MAX_LENGTH.checked_sub(length)?;
		let attr = match Attr::ref_from_bytes(rest.as_flattened())
			.map_err(ConvertError::<Infallible, _, Infallible>::from)
		{
			Err(ConvertError::Validity(v)) => match v {},
			Err(ConvertError::Alignment(a)) => match a {},
			Err(ConvertError::Size(s)) => return None,
			Ok(v) => v,
		};
		let attr_length = attr.length.get();
		if attr_length > max_attr_len {
			return None;
		}
		let (attr, _) =
			Attr::ref_from_prefix_with_elems(rest.as_flattened(), attr_length as usize).ok()?;

		// Increment the Stun length past this attribute
		prefix.length.update(|l| l + 4 + attr.padded_length());

		Some((prefix, attr))
	}
}

impl Stun {
	pub fn append(&mut self) -> AttrWriter<'_> {
		let length = self.length.get().get();
		if !length.is_multiple_of(4) {
			panic!("Corruption: Unaligned length");
		}
		let offset = length as usize >> 2;
		let Some((prefix, free_space)) = self.split_at_mut(offset).map(|s| s.via_into_bytes())
		else {
			panic!("Corruption: Length exceeds body");
		};
		let Some(proto_max_length) = Attr::MAX_LENGTH.checked_sub(length) else {
			panic!("Can't append any more attributes: max length reached");
		};
		let free_space = free_space.as_flattened_mut();
		let Some(buffer_max_length) = free_space.len().checked_sub(4) else {
			panic!("Can't append any more attributes: buffer exhausted");
		};
		let (target, _) = Attr::mut_from_prefix_with_elems(
			free_space,
			usize::min(proto_max_length as usize, buffer_max_length),
		)
		.unwrap();
		target.length.set(0);

		AttrWriter { prefix, target }
	}
}
impl Drop for AttrWriter<'_> {
	fn drop(&mut self) {
		let length = self.target.length.get();
		let padded_length = (length + 3) & !3;

		// Zero the padding bytes
		self.target.value[length as usize..padded_length as usize].fill(0);

		// Advance the Stun message's length
		let new_length = size_of_val(&self.prefix.body) as u16 + 4 + padded_length;
		self.prefix.length.set(U16::new(new_length));
	}
}
impl AttrWriter<'_> {
	pub(crate) fn available(&mut self) -> &mut [u8] {
		// There should be no overflow checks
		let length = self.target.length.get() as usize;
		&mut self.target.value[length..]
	}
}
unsafe impl BufMut for AttrWriter<'_> {
	fn remaining_mut(&self) -> usize {
		let length = self.target.length.get() as usize;
		self.target.value.len() - length
	}
	unsafe fn advance_mut(&mut self, cnt: usize) {
		self.target.length += cnt as u16;
	}
	fn chunk_mut(&mut self) -> &mut bytes::buf::UninitSlice {
		bytes::buf::UninitSlice::new(self.available())
	}
}
impl Write for AttrWriter<'_> {
	fn write_str(&mut self, s: &str) -> core::fmt::Result {
		if s.len() > self.remaining_mut() {
			return Err(core::fmt::Error);
		}
		self.put_slice(s.as_bytes());
		Ok(())
	}
}
impl AttrWriter<'_> {
	pub fn put_typ(&mut self, typ: u16) -> &mut Self {
		self.target.typ = typ;
		self
	}
	pub fn put_errorcode<C: Into<errcode::ErrCode>>(&mut self, code: C) -> &mut Self {
		self.put_slice(errcode::ErrorCode::from(code.into()).as_bytes());
		self
	}
	// BufMut extensions for STUN specific stuff
	pub fn put_integrity_sha1(&mut self, mut authkey: Hmac<Sha1>) {
		self.put_typ(known::MESSAGE_INTEGRITY_SHA1);
		self.target.length.set(0);

		// We need to pre-increment the Stun length so that reduce_over_prefix matches what it would by when decoding
		self.prefix.length.update(|v| v + 24);
		self.prefix
			.reduce_over_prefix(|chunk| authkey.update(chunk));
		self.put_slice(&authkey.finalize_fixed().0);
	}
	/// Must be the last attribute
	pub fn put_fingerprint(&mut self) {
		self.put_typ(known::FINGERPRINT);
		self.target.length.set(0);

		// As for the integrity, the length has to include this attribute
		self.prefix.length.update(|v| v + 8);
		let mut crc = !0;
		self.prefix
			.reduce_over_prefix(|chunk| crc = crc32(crc, chunk));
		self.put_u32(!crc ^ 0x5354_554e);
	}
	pub fn put_address(&mut self, addr: SocketAddr) -> &mut Self {
		match addr {
			SocketAddr::V4(v4) => self.put_slice(addr::Addr::from(v4).as_bytes()),
			SocketAddr::V6(v6) => self.put_slice(addr::Addr::from(v6).as_bytes()),
		}
		self
	}
	pub fn put_xor_address(&mut self, addr: SocketAddr) -> &mut Self {
		match addr {
			SocketAddr::V4(v4) => {
				self.put_slice(addr::Addr::from(v4).xor(&self.prefix.id.get()).as_bytes())
			}
			SocketAddr::V6(v6) => {
				self.put_slice(addr::Addr::from(v6).xor(&self.prefix.id.get()).as_bytes())
			}
		}
		self
	}
}

/// Continue a CRC-32 (ISO-HDLC), without the inversions at its start and end
fn crc32(crc: u32, data: &[u8]) -> u32 {
	const TABLE: [u32; 256] = {
		let mut table = [0; 256];
		let mut i = 0;
		while i < table.len() {
			let mut crc = i as u32;
			let mut bit = 0;
			while bit < 8 {
				crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
				bit += 1;
			}
			table[i] = crc;
			i += 1;
		}
		table
	};
	data.iter().fold(crc, |crc, byte| {
		(crc >> 8) ^ TABLE[(crc as u8 ^ byte) as usize]
	})
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Transport {
	Udp = 17,
}
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, TryFromBytes, IntoBytes)]
pub struct RequestedTransport {
	pub proto: Transport,
	pad1: [u8; 3],
}
impl From<Transport> for RequestedTransport {
	fn from(proto: Transport) -> Self {
		Self {
			proto,
			pad1: [0; 3],
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The response of RFC 5769 §2.2, whose FINGERPRINT covers everything before it
	#[test]
	fn fingerprint() {
		assert_eq!(!crc32(!0, b"123456789"), 0xcbf4_3926);
		let mut expected = [0; 80];
		let attributes = [
			&[0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42][..],
			&[
				0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
			],
			&[0x80, 0x22, 0x00, 0x0b],
			b"test vector ",
			&[
				0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
			],
			&[0x00, 0x08, 0x00, 0x14],
			&[0x2b, 0x91, 0xf5, 0x99, 0xfd, 0x9e, 0x90, 0xc3, 0x8c, 0x74],
			&[0x89, 0xf9, 0x2a, 0xf9, 0xba, 0x53, 0xf0, 0x6b, 0xe7, 0xd7],
			&[0x80, 0x28, 0x00, 0x04, 0xc0, 0x7d, 0x4c, 0x96],
		];
		let mut at = 0;
		for part in attributes {
			expected[at..at + part.len()].copy_from_slice(part);
			at += part.len();
		}
		assert_eq!(at, expected.len());

		let mut buf = expected;
		buf[72..].fill(0);
		let msg = Stun::try_mut_from_bytes(&mut buf).unwrap();
		msg.length.set(U16::new(52));
		msg.append().put_fingerprint();
		assert_eq!(buf, expected);
	}

	#[test]
	fn any_alignment() {
		let request = [
			0x00, 0x01, 0, 8, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
			12, // Header
			0x00, 0x0D, 0, 4, 0, 0, 2, 88, // LIFETIME
		];
		for offset in 0..4 {
			let mut buf = [0xff; 32];
			let frame = &mut buf[offset..offset + request.len()];
			frame.copy_from_slice(&request);
			let msg = Stun::try_mut_from_bytes(frame).unwrap();
			assert_eq!(msg.typ, Request::Bind.into());
			assert_eq!(
				msg.id.get(),
				Txid::Magic([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
			);
			assert_eq!(msg.frame_length(), request.len());
			let (_, attr) = msg.into_iter().next().unwrap();
			assert_eq!(
				(attr.typ, &attr.value),
				(known::LIFETIME, &[0, 0, 2, 88][..])
			);
		}
		let mut bad = request;
		bad[6] = 0;
		assert!(Stun::try_mut_from_bytes(&mut bad).is_err(), "wrong cookie");
	}
}
