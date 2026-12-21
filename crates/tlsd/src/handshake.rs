//! The TLS handshake, straight from the socket's receive queue: records are peeked, and only consumed once rustls is done
//! with them. So application data is never taken out of the socket, and there are no receive buffers per connection.

use std::{
	io::{self, ErrorKind},
	os::fd::AsRawFd,
	ptr::null_mut,
};

use eyre::{Result, eyre};
use nix::{errno::Errno, libc};
use rustls::{
	server::UnbufferedServerConnection,
	unbuffered::{ConnectionState, UnbufferedStatus},
};
use socket2::Socket;

/// Size of the buffers: room for the biggest handshake message that rustls accepts, and the records it comes in
pub const BUFFER: usize = 65536 + 1024;
/// Header of a TLS record: type, version (2 bytes), length (2 bytes)
const HEADER: usize = 5;
/// Largest length a record may have (RFC 8446 §5.2)
const MAX_RECORD: usize = 16384 + 256;

/// Look at what has arrived, without consuming it. None if there is nothing.
pub fn peek(socket: &Socket, buf: &mut [u8]) -> io::Result<Option<usize>> {
	loop {
		let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
		let ret = unsafe {
			libc::recv(
				socket.as_raw_fd(),
				buf.as_mut_ptr().cast(),
				buf.len(),
				flags,
			)
		};
		return match Errno::result(ret) {
			Err(Errno::EINTR) => continue,
			Err(Errno::EAGAIN) => Ok(None),
			Err(e) => Err(e.into()),
			Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
			Ok(n) => Ok(Some(n as usize)),
		};
	}
}

/// Discard `len` bytes that were peeked. Only works before kTLS, which ignores MSG_TRUNC.
fn consume(socket: &Socket, mut len: usize) -> io::Result<()> {
	while len > 0 {
		let flags = libc::MSG_TRUNC | libc::MSG_DONTWAIT;
		let ret = unsafe { libc::recv(socket.as_raw_fd(), null_mut(), len, flags) };
		match Errno::result(ret) {
			Err(Errno::EINTR) => {}
			Err(e) => return Err(e.into()),
			Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
			Ok(n) => len -= n as usize,
		}
	}
	Ok(())
}

/// Send handshake data. It easily fits the send buffer of a new connection, so we don't wait for room.
fn send(socket: &Socket, data: &[u8]) -> Result<()> {
	let sent = socket.send_with_flags(data, libc::MSG_NOSIGNAL)?;
	if sent != data.len() {
		return Err(eyre!("The send buffer is full"));
	}
	Ok(())
}

/// The length of the record at the start of `data`, if all of it is there. For anything that isn't a record this is the
/// length of `data`, so that rustls gets to refuse it.
fn record(data: &[u8]) -> Option<usize> {
	let header = data.first_chunk::<HEADER>();
	let valid_type = matches!(data.first()?, 20..=23);
	let length = header.map(|h| u16::from_be_bytes([h[3], h[4]]) as usize);
	if !valid_type || length.is_some_and(|l| l > MAX_RECORD) {
		return Some(data.len());
	}
	Some(HEADER + length?).filter(|end| *end <= data.len())
}

/// Whether a TLS 1.3 record is an alert. Encrypted records don't say, but only an alert is this short: its 2 bytes, the
/// real type, and the tag.
fn is_alert(record: &[u8]) -> bool {
	matches!(record, [21, ..] | [23, _, _, 0, 19, ..])
}

/// Have rustls process the records in `incoming`. Returns how much of it to discard.
fn process(
	socket: &Socket,
	tls: &mut UnbufferedServerConnection,
	incoming: &mut [u8],
	outgoing: &mut [u8],
) -> Result<usize> {
	let (mut start, mut encoded) = (0, 0);
	loop {
		let UnbufferedStatus { discard, state } = tls.process_tls_records(&mut incoming[start..]);
		let more = match state {
			Ok(ConnectionState::EncodeTlsData(mut data)) => {
				encoded += data.encode(&mut outgoing[encoded..])?;
				true
			}
			Ok(ConnectionState::TransmitTlsData(data)) => {
				send(socket, &outgoing[..encoded])?;
				encoded = 0;
				data.done();
				true
			}
			// WriteTraffic already comes before the client has finished
			Ok(ConnectionState::BlockedHandshake | ConnectionState::WriteTraffic(_)) => false,
			Ok(state) => return Err(eyre!("Unexpected {state:?} during the handshake")),
			Err(e) => {
				start += discard;
				// Send what is queued, up to the alert (if there is one). No further: rustls would then process the same
				// records again, and it panics if that makes it send a second alert.
				while let Ok(ConnectionState::EncodeTlsData(mut data)) =
					tls.process_tls_records(&mut incoming[start..]).state
				{
					let length = data.encode(&mut outgoing[encoded..])?;
					let last = is_alert(&outgoing[encoded..][..length]);
					encoded += length;
					if last {
						break;
					}
				}
				send(socket, &outgoing[..encoded])?;
				return Err(e.into());
			}
		};
		start += discard;
		if !more {
			return Ok(start);
		}
	}
}

/// Continue a handshake with what has arrived. Returns whether it is complete: then only application data is left in the
/// socket. Otherwise there is nothing to do until more arrives.
///
/// A handshake message that is split over several records stays in the socket until all of it is there. rustls joins the
/// parts inside the buffer, which peeking again undoes, so it fails if there are more than two that arrive separately.
pub fn advance(
	socket: &Socket,
	tls: &mut UnbufferedServerConnection,
	incoming: &mut [u8],
	outgoing: &mut [u8],
) -> Result<bool> {
	loop {
		let Some(available) = peek(socket, incoming)? else {
			return Ok(false);
		};
		// One record at a time, because rustls would also decrypt the application data behind the last one
		let (mut start, mut end) = (0, 0);
		while tls.is_handshaking()
			&& let Some(length) = record(&incoming[end..available])
		{
			end += length;
			match process(socket, tls, &mut incoming[start..end], outgoing) {
				Ok(discard) => start += discard,
				Err(e) => {
					// Closing with unread data resets the connection, and the client may not see the alert
					let _ = consume(socket, available);
					return Err(e);
				}
			}
		}
		consume(socket, start)?;
		if !tls.is_handshaking() {
			return Ok(true);
		}
		if start == 0 {
			return match available == incoming.len() {
				true => Err(eyre!("Handshake message too big")),
				false => Ok(false),
			};
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use rustls::{ServerConfig, server::ResolvesServerCertUsingSni, version::TLS13};
	use socket2::{Domain, Type};
	use std::sync::Arc;

	/// Nothing that a client sends may panic, because that would end every other connection too
	#[test]
	fn survives_garbage() {
		#[allow(deprecated)]
		let provider = rustls::crypto::ring::default_provider();
		let config = ServerConfig::builder_with_provider(provider.into())
			.with_protocol_versions(&[&TLS13])
			.unwrap()
			.with_no_client_auth()
			.with_cert_resolver(Arc::new(ResolvesServerCertUsingSni::new()));
		let config = Arc::new(config);
		let (mut incoming, mut outgoing) = (vec![0; BUFFER], vec![0; BUFFER]);
		let mut seed = 1u32;
		let mut random = move || {
			seed ^= seed << 13;
			seed ^= seed >> 17;
			seed ^= seed << 5;
			seed as u8
		};
		for i in 0..20_000 {
			let (ours, theirs) = Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
			let mut tls = UnbufferedServerConnection::new(config.clone()).unwrap();
			// Records of every type, with bodies that are random or look like (parts of) handshake messages
			let mut data = Vec::new();
			for _ in 0..=random() % 4 {
				let body: Vec<u8> = (0..random() % 40).map(|_| random()).collect();
				let typ = if i % 8 == 0 {
					random()
				} else {
					20 + random() % 4
				};
				data.extend([typ, 3, random() % 4, 0, body.len() as u8]);
				let at = data.len();
				data.extend(body);
				if random() % 2 == 0 && data.len() >= at + 4 {
					data[at..at + 4].copy_from_slice(&[random() % 25, 0, 0, random() % 60]);
				}
			}
			theirs.send(&data).unwrap();
			let result = advance(&ours, &mut tls, &mut incoming, &mut outgoing);
			assert!(!matches!(result, Ok(true)), "{data:?}");
		}
	}

	#[test]
	fn records() {
		assert_eq!(record(b""), None);
		assert_eq!(record(&[22, 3, 1, 0]), None);
		assert_eq!(record(&[22, 3, 1, 0, 2, 9]), None);
		assert_eq!(record(&[22, 3, 1, 0, 2, 9, 9]), Some(7));
		assert_eq!(record(&[20, 3, 3, 0, 1, 1, 23, 3]), Some(6));
		assert_eq!(record(b"GET / HTTP/1.1"), Some(14));
		assert_eq!(record(&[22, 3, 1, 0xff, 0xff, 1]), Some(6), "too long");
	}
}
