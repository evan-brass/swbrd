//! Stateless nonces: 8 hex digits of expiry time (seconds since this process started), then 8 hex digits of an HMAC over
//! that and the client's address. Each process has its own key, so a nonce is only good for the process that issued it.

use std::{
	net::{IpAddr, SocketAddr},
	time::{Duration, Instant},
};

use eyre::Result;
use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
use sha1::Sha1;

/// For clients without a socket of their own: just long enough to allocate one
pub const SHORT: Duration = Duration::from_secs(60);
/// For TCP streams and established UDP sockets
pub const LONG: Duration = Duration::from_secs(3600);

pub struct Nonces {
	start: Instant,
	key: Hmac<Sha1>,
}
impl Nonces {
	pub fn new(key: [u8; 20]) -> Result<Self> {
		Ok(Self {
			start: Instant::now(),
			key: Hmac::new_from_slice(&key)?,
		})
	}

	/// Seconds since the process started
	fn now(&self) -> u32 {
		self.start.elapsed().as_secs() as u32
	}

	fn encode(&self, expiry: u32, client: SocketAddr) -> [u8; 16] {
		let mut mac = self.key.clone();
		mac.update(&expiry.to_be_bytes());
		mac.update(&client.port().to_be_bytes());
		match client.ip() {
			IpAddr::V4(ip) => mac.update(&ip.octets()),
			IpAddr::V6(ip) => mac.update(&ip.octets()),
		}
		let mac = mac.finalize_fixed().0;
		let mut value = [0; 8];
		value[..4].copy_from_slice(&expiry.to_be_bytes());
		value[4..].copy_from_slice(&mac[..4]);
		let mut hex = [0; 16];
		for (i, digit) in hex.iter_mut().enumerate() {
			let nibble = value[i / 2] >> (4 * (1 - i % 2)) & 0xf;
			*digit = b"0123456789abcdef"[nibble as usize];
		}
		hex
	}

	pub fn issue(&self, client: SocketAddr, ttl: Duration) -> [u8; 16] {
		self.encode(self.now() + ttl.as_secs() as u32, client)
	}

	/// Whether we issued this nonce to this client and it hasn't expired
	pub fn check(&self, nonce: &[u8], client: SocketAddr) -> bool {
		self.check_at(self.now(), nonce, client)
	}

	fn check_at(&self, now: u32, nonce: &[u8], client: SocketAddr) -> bool {
		let Ok(nonce) = <&[u8; 16]>::try_from(nonce) else {
			return false;
		};
		let Some(expiry) = str::from_utf8(&nonce[..8])
			.ok()
			.and_then(|hex| u32::from_str_radix(hex, 16).ok())
		else {
			return false;
		};
		// Compare every byte, so that the timing doesn't tell how many were right
		let expected = self.encode(expiry, client);
		let difference = nonce.iter().zip(expected).fold(0, |d, (a, b)| d | (a ^ b));
		difference == 0 && now < expiry
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn checks() {
		let nonces = Nonces::new([7; 20]).unwrap();
		for client in ["192.0.2.1:1000", "[2001:db8::1]:1000"] {
			let client: SocketAddr = client.parse().unwrap();
			let nonce = nonces.issue(client, SHORT);
			assert!(nonces.check(&nonce, client));
			assert!(nonces.check_at(59, &nonce, client));
			assert!(!nonces.check_at(61, &nonce, client), "expired");

			let mut other = client;
			other.set_port(1001);
			assert!(!nonces.check(&nonce, other), "wrong port");
			let other = SocketAddr::new("192.0.2.2".parse().unwrap(), 1000);
			assert!(!nonces.check(&nonce, other), "wrong address");
			assert!(!Nonces::new([8; 20]).unwrap().check(&nonce, client));

			for i in 0..nonce.len() {
				let mut bad = nonce;
				bad[i] = if bad[i] == b'0' { b'1' } else { b'0' };
				assert!(!nonces.check(&bad, client), "tampered digit {i}");
			}
			assert!(!nonces.check(&nonce[..15], client));
			assert!(!nonces.check(b"", client));
			assert!(!nonces.check(b"+000000100000000", client));
			assert!(!nonces.check(&[0xff; 16], client));
		}
	}
}
