//! Answering ICE's connectivity checks. This is stateless: everyone uses the credentials that src/conn.js puts in its
//! synthetic offer, so checking a request's integrity would prove nothing, and what a request says isn't trusted.

use std::net::SocketAddrV6;

use hmac::{Hmac, KeyInit};
use stun::{Class, Request, Stun, known, zerocopy::TryFromBytes};

const PASSWORD: &[u8] = b"the/ice/password/constant";
/// The header, XOR-MAPPED-ADDRESS (IPv6), MESSAGE-INTEGRITY and FINGERPRINT
const LEN: usize = 20 + 24 + 24 + 8;

/// The answer to a Binding request. None for everything else, indications included.
pub fn answer(request: &mut [u8], client: SocketAddrV6) -> Option<[u8; LEN]> {
	let len = request.len();
	let msg = Stun::try_mut_from_bytes(request).ok()?;
	if msg.typ != Class::Req(Request::Bind) || msg.frame_length() != len {
		return None;
	}
	let mut answer = [0; LEN];
	answer[..20].copy_from_slice(&request[..20]);
	let msg = Stun::try_mut_from_bytes(&mut answer).expect("a valid header");
	msg.typ = Request::Bind.success().into();
	msg.clear();
	msg.append()
		.put_typ(known::XOR_MAPPED_ADDRESS)
		.put_xor_address(client.into());
	msg.append()
		.put_integrity_sha1(Hmac::new_from_slice(PASSWORD).expect("any length works"));
	msg.append().put_fingerprint();
	Some(answer)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn answers() {
		let client = "[2001:db8::7:0:11]:4000".parse().unwrap();
		let mut request = [0; 32];
		request[..8].copy_from_slice(&[0, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42]);
		request[20..24].copy_from_slice(&[0, 6, 0, 8]); // USERNAME. The transaction id is 0, as Firefox's may be
		let mut answered = answer(&mut request, client).unwrap();
		assert_eq!(answered[..4], [1, 1, 0, LEN as u8 - 20]);
		assert_eq!(answered[4..20], request[4..20]);
		let msg = Stun::try_mut_from_bytes(&mut answered).unwrap();
		let mapped = msg
			.into_iter()
			.find(|(_, a)| a.typ == known::XOR_MAPPED_ADDRESS)
			.and_then(|(_, a)| a.xor_address(&msg.id.get()));
		assert_eq!(mapped, Some(client.into()));

		for typ in [0x11, 0x03] {
			let mut other = request;
			other[1] = typ;
			assert!(answer(&mut other, client).is_none(), "{typ:#x}");
		}
		for len in 0..request.len() {
			assert!(answer(&mut request[..len], client).is_none(), "{len}");
		}
		assert!(answer(&mut answered, client).is_none(), "a response");
	}
}
