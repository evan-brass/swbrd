use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned, try_transmute};

/// STUN has a message type that originally was a flat table of request/success/error codes.
/// Later specs upgraded this into a bitfield for Request/Indication/Success/Error via
/// 0b00_MMMMM_C_MMM_C_MMMM which by their own admission is ugly as hell.  If you add in
/// the 0x100-0xFFFF reservation for DTLS/SRTP multiplexing and factor out the so called
/// "expert" range 0x080-0x0FF then you get 0b00_0000_E_C_MMM_C_MMMM.  I refuse to call
/// anyone associated with WebRTC an expert: WebRTC melts your brain into moron.  This
/// leaves two bytes 0b00_0000_0_C and 0bMMM_C_MMMM.  I've chosen to represent this as a
/// repr u8 enum with two repr u8 sub enums.
#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Class {
	Req(Request) = 0x00,
	Res(Response) = 0x01,
}
impl Default for Class {
	fn default() -> Self {
		Self::Req(Request::Bind)
	}
}

/// The first enum contains requests and indications.  As a server I recommend first handling
/// your server's indications (which have no authentication), then dropping all indications,
/// before finally checking authentication and returning auth errors for the remaining requests.
#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Request {
	Bind = 0x01,
	Allocate = 0x03,
	Refresh = 0x04,
	Send = 0x16,
	Recv = 0x17,
	AddExpectation = 0x08,
	AssignChannel = 0x09,
}
impl Request {
	pub fn is_indication(&self) -> bool {
		(*self as u8) & 0x10 != 0
	}
}
impl From<Request> for Class {
	fn from(value: Request) -> Self {
		Self::Req(value)
	}
}

/// Responses (success or error) which you can get from a Request via .success or .error assuming you've already
/// filtered out the indication methods.  These shouldn't even have ever existed.  There should have just been
/// one success and one failure response code.  I can figure out what method it's for based off the txid in the
/// response!  I hate STUN and WebRTC so much.
#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Response {
	Bound = 0x01,
	Allocated = 0x03,
	NotAllocated = 0x13,
	Refreshed = 0x04,
	NotRefreshed = 0x14,
	ExpectationAdded = 0x08,
	ExpectationNotAdded = 0x18,
	ChannelAssigned = 0x09,
	ChannelNotAssigned = 0x19,
}
impl Request {
	pub fn success(self) -> Response {
		assert!(!self.is_indication(), "Indications have no response");
		try_transmute!(self as u8).unwrap()
	}
	pub fn error(self) -> Response {
		assert!(!self.is_indication(), "Indications have no response");
		try_transmute!(self as u8 | 0x10).unwrap()
	}
}
impl From<Response> for Class {
	fn from(value: Response) -> Self {
		Self::Res(value)
	}
}

/// STUN doesn't have a version number so they co-opted 4 of the txid bytes to serve as a
/// magic cookie.  This still wasn't enough, so when they created the next version they added
/// a second magic prefix to the nonce attribute.  That was stupid.  They should have incremented
/// the txid magic instead, so this code assumes and hopes that in some future version that's what
/// the spec does.  An even better scenario would be deprecating this piece of shit and exiling
/// the people who worked on it.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, TryFromBytes, IntoBytes)]
pub enum Txid {
	Magic([u8; 12]) = u32::to_be(0x2112_A442),
}
impl Default for Txid {
	fn default() -> Self {
		#[cfg(feature = "rand")]
		let id = {
			use core::array::from_fn;
			use rand::{RngExt, distr::Alphanumeric, rng};
			from_fn(|_| rng().sample(Alphanumeric))
		};
		#[cfg(not(feature = "rand"))]
		let id = [0x67; 12];

		Self::Magic(id)
	}
}
