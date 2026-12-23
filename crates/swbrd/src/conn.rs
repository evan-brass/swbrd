//! A client's association: its data channels

use std::{
	io::{self, ErrorKind},
	mem::take,
	time::Instant,
};

use eyre::{Result, bail};
use socket2::Socket;
use tracing::{debug, info, warn};

use crate::{handoff::Client, sctp, signal};

/// The largest message, in both directions. This is what browsers assume if they aren't told.
pub const MAX_MESSAGE: usize = 65536;
/// How many messages to handle before it's another client's turn
const TURN: usize = 64;

/// The stream of the data channel that src/conn.js opens without asking (`Conn.dc`)
const DC0: u16 = 0;
// PPIDs (RFC 8831 §8)
const TEXT: u32 = 51;
const BINARY: u32 = 53;
/// A message can't be empty in SCTP, so these have one byte that doesn't count
const BINARY_EMPTY: u32 = 57;

#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
	/// Until there's another event
	Waiting,
	/// There may be more to do
	Yielded,
	Ended,
}

pub struct Connection {
	pub socket: Socket,
	pub client: Client,
	/// The start of a message that arrives in parts. The kernel finishes one before it starts on another.
	partial: Vec<u8>,
	/// A reply on dc0 (its PPID and data) that didn't fit. Until it does, we don't read.
	pending: Option<(u32, Vec<u8>)>,
	/// How many offers we answered
	answers: u64,
}
impl Connection {
	pub fn new(socket: Socket, client: Client) -> io::Result<Self> {
		sctp::configure(&socket)?;
		Ok(Self {
			socket,
			client,
			partial: Vec::new(),
			pending: None,
			answers: 0,
		})
	}

	/// Send and receive what's possible
	pub fn advance(&mut self, buf: &mut [u8]) -> Result<Progress> {
		if let Some((ppid, data)) = self.pending.take()
			&& !self.reply(ppid, &data)?
		{
			return Ok(Progress::Waiting);
		}
		for _ in 0..TURN {
			let part = match sctp::recv(&self.socket, buf) {
				Ok(Some(part)) => part,
				Ok(None) => return Ok(Progress::Ended),
				Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Progress::Waiting),
				Err(e) if e.kind() == ErrorKind::Interrupted => continue,
				Err(e) => return Err(e.into()),
			};
			let data = &buf[..part.len];
			if self.partial.len() + data.len() > MAX_MESSAGE {
				bail!("a message of more than {MAX_MESSAGE} bytes");
			}
			let could_reply = if part.is_end && self.partial.is_empty() {
				self.on_message(part.stream, part.ppid, data)?
			} else {
				self.partial.extend(data);
				if !part.is_end {
					continue;
				}
				let message = take(&mut self.partial);
				self.on_message(part.stream, part.ppid, &message)?
			};
			if !could_reply {
				return Ok(Progress::Waiting);
			}
		}
		Ok(Progress::Yielded)
	}

	/// Returns whether there's room for more replies
	fn on_message(&mut self, stream: u16, ppid: u32, data: &[u8]) -> io::Result<bool> {
		match (stream, ppid) {
			(DC0, TEXT) => self.on_signal(data),
			(DC0, BINARY | BINARY_EMPTY) => self.reply(ppid, data),
			_ => {
				let len = data.len();
				debug!(
					"{}: ignoring {len} bytes on stream {stream}, PPID {ppid}",
					self.client.public
				);
				Ok(true)
			}
		}
	}

	fn on_signal(&mut self, data: &[u8]) -> io::Result<bool> {
		let public = self.client.public;
		let start = Instant::now();
		match signal::answer(data, &self.client, self.answers + 1) {
			Ok(Some(answer)) => {
				self.answers += 1;
				info!("{public}: answered an offer in {:?}", start.elapsed());
				self.reply(TEXT, answer.as_bytes())
			}
			Ok(None) => {
				debug!("{public}: ignoring {} bytes of text", data.len());
				Ok(true)
			}
			Err(e) => {
				warn!("{public}: can't answer an offer: {e:#}");
				Ok(true)
			}
		}
	}

	/// Send on dc0, now or once there's room. Returns whether it was now.
	fn reply(&mut self, ppid: u32, data: &[u8]) -> io::Result<bool> {
		match sctp::send(&self.socket, DC0, ppid, data) {
			Ok(()) => Ok(true),
			Err(e) if e.kind() == ErrorKind::WouldBlock => {
				self.pending = Some((ppid, data.to_vec()));
				Ok(false)
			}
			Err(e) => Err(e),
		}
	}
}
