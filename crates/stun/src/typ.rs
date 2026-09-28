use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned, try_transmute};

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum ReqMethod {
	Bind = 0x01, // Technically the spec has 0x11 as a bind indication, but there's no handling required for those packets so treating them as a parse error is fine I think.
	Allocate = 0x03,
	Refresh = 0x04,
	Send = 0x16,
	Recv = 0x17,
	AddExpectation = 0x08,
	AssignChannel = 0x09,
}
#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum ResMethod {
	Bound = 0x01,
	NotBound = 0x11,
	Allocated = 0x03,
	NotAllocated = 0x13,
	Refreshed = 0x04,
	NotRefreshed = 0x14,
	ExpectationAdded = 0x08,
	ExpectationNotAdded = 0x18,
	ChannelAssigned = 0x09,
	ChannelNotAssigned = 0x19,
}
impl ReqMethod {
	pub fn to_ok(self) -> ResMethod {
		match self {
			ReqMethod::Send | ReqMethod::Recv => {
				panic!("Indication type methods have no response.")
			}
			_ => try_transmute!(self).unwrap(),
		}
	}
	pub fn to_err(self) -> ResMethod {
		match self {
			ReqMethod::Send | ReqMethod::Recv => {
				panic!("Indication type methods have no response.")
			}
			_ => try_transmute!(self as u8 | 0x10).unwrap(),
		}
	}
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Typ {
	Request(ReqMethod) = 0x00,
	Response(ResMethod) = 0x01,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, TryFromBytes, IntoBytes)]
pub enum Txid {
	Magic { id: [u8; 12] } = u32::to_be(0x2112_A442),
}
impl Default for Txid {
	fn default() -> Self {
		Self::new()
	}
}

impl Txid {
	pub fn new() -> Self {
		#[cfg(feature = "rand")]
		let id = {
			use core::array::from_fn;
			use rand::{RngExt, distr::Alphanumeric, rng};
			from_fn(|_| rng().sample(Alphanumeric))
		};
		#[cfg(not(feature = "rand"))]
		let id = [0x99; 12];

		Self::Magic { id }
	}
}
