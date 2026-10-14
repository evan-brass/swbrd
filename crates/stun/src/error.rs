use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned};

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum Code {
	Redirect(RedirectErr) = 3,
	Client(ClientErr) = 4,
	Server(ServerErr) = 5,
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum RedirectErr {
	TryAlternate = 00,
}
impl From<RedirectErr> for Code {
	fn from(value: RedirectErr) -> Self {
		Self::Redirect(value)
	}
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum ClientErr {
	BadRequest = 00,
	Unauthenticated = 01,
	Forbidden = 03,
	UnknownAttribute = 20,
	AllocationMismatch = 37,
	StaleNonce = 38,
	AddressFamilyNotSupported = 40,
	WrongCredentials = 41,
	UnsupportedTransportProtocol = 42,
	PeerAddressFamilyMismatch = 43,
	AllocationQuotaReached = 86,
	RoleConflict = 87,
}
impl From<ClientErr> for Code {
	fn from(value: ClientErr) -> Self {
		Self::Client(value)
	}
}

#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
pub enum ServerErr {
	Failure = 00,
	InsufficientCapacity = 08,
}
impl From<ServerErr> for Code {
	fn from(value: ServerErr) -> Self {
		Self::Server(value)
	}
}

#[repr(C)]
#[derive(Debug, Clone, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes)]
pub struct ErrorCode<R: ?Sized> {
	pad1: [u8; 2],
	pub code: Code,
	pub reason: R,
}
impl<R> ErrorCode<R> {
	pub fn new(code: Code, reason: R) -> Self {
		Self {
			pad1: [0, 0],
			code,
			reason,
		}
	}
}
