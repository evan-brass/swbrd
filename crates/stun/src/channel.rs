//! ChannelData messages (RFC 8656 §12.4): a channel number and a length in front of the data

use zerocopy::{
	Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned, network_endian::U16, transmute,
};

/// The first byte of every channel number we support: 0x4000 to 0x40FF, of the RFC's 0x4000 to 0x4FFF. Browsers count up
/// from 0x4000, so elsewhere a channel is just its second byte.
#[repr(u8)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
enum Page {
	Tag = 0x40,
}

#[repr(C)]
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, KnownLayout, Immutable, Unaligned, TryFromBytes, IntoBytes,
)]
struct Header {
	page: Page,
	channel: u8,
	length: U16,
}

/// Size of the channel number and length
pub const HEADER: usize = size_of::<Header>();

/// Whether a message starting with this byte is ChannelData, on a channel that we support (STUN starts with two zero bits)
#[inline]
pub fn is_channel_data(first: u8) -> bool {
	first == Page::Tag as u8
}

/// The channel with this number, if we support it
pub fn from_number(number: u16) -> Option<u8> {
	let [page, channel] = number.to_be_bytes();
	is_channel_data(page).then_some(channel)
}

/// Split a ChannelData message into its channel, the length of its data, and the data present: less than that length if
/// the message was truncated, and excluding any padding.
pub fn parse(message: &[u8]) -> Option<(u8, usize, &[u8])> {
	let (header, rest) = Header::try_ref_from_prefix(message).ok()?;
	let length = header.length.get() as usize;
	Some((header.channel, length, &rest[..length.min(rest.len())]))
}

/// The header of a ChannelData message. Over TCP, zeros must follow the data up to a multiple of 4 bytes (which the length
/// doesn't count).
pub fn header(channel: u8, length: u16) -> [u8; HEADER] {
	transmute!(Header {
		page: Page::Tag,
		channel,
		length: U16::new(length),
	})
}

/// The length of the message (STUN, or ChannelData and its padding) at the start of a TCP stream, once its first 4 bytes
/// have arrived. Data on an unsupported channel is measured as STUN, and then fails to parse as that.
pub fn stream_frame_length(stream: &[u8]) -> Option<usize> {
	let header = stream.first_chunk::<4>()?;
	let length = u16::from_be_bytes([header[2], header[3]]) as usize;
	Some(if is_channel_data(header[0]) {
		HEADER + length.next_multiple_of(4)
	} else {
		20 + length
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn roundtrip() {
		for (data, padded) in [(&b""[..], 4), (b"a", 8), (b"abcd", 8), (b"abcde", 12)] {
			let mut buf = [0; 64];
			let end = HEADER + data.len();
			buf[..HEADER].copy_from_slice(&header(1, data.len() as u16));
			assert_eq!(buf[..2], [0x40, 0x01]);
			buf[HEADER..end].copy_from_slice(data);
			assert_eq!(parse(&buf[..end]), Some((1, data.len(), data)));
			assert_eq!(parse(&buf[..padded]), Some((1, data.len(), data)));
			assert_eq!(stream_frame_length(&buf), Some(padded));
		}
	}

	#[test]
	fn truncated() {
		let buf = [0x40, 0xFF, 0, 6, b'a', b'b', b'c'];
		assert_eq!(parse(&buf), Some((0xFF, 6, &b"abc"[..])));
		assert_eq!(parse(&buf[..3]), None);
		assert_eq!(stream_frame_length(&buf[..3]), None);
		// A STUN Binding request with 8 bytes of attributes
		assert_eq!(parse(&[0, 1, 0, 8, 0]), None);
		assert_eq!(stream_frame_length(&[0, 1, 0, 8]), Some(28));
	}

	#[test]
	fn supported() {
		assert_eq!(from_number(0x4000), Some(0));
		assert_eq!(from_number(0x40FF), Some(0xFF));
		for number in [0x3FFF, 0x4100, 0x4FFF, 0x7FFF] {
			assert_eq!(from_number(number), None);
			let [c0, c1] = number.to_be_bytes();
			assert_eq!(parse(&[c0, c1, 0, 0]), None);
		}
	}
}
