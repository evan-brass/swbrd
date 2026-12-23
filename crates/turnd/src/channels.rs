//! The channels bound by each client. There are at most `table::CHANNELS` per client, so a short list per fd serves
//! lookups by number and by peer, and closing a client is a single removal.

use std::{collections::HashMap, net::SocketAddrV6, os::fd::RawFd};

#[derive(Debug, PartialEq, Eq)]
pub enum Binding {
	/// This channel is already bound to this peer
	Same,
	/// Neither the channel nor the peer is bound
	Free,
	/// The channel is bound to another peer, or the peer to another channel
	Conflict,
}

#[derive(Default)]
pub struct Channels(HashMap<RawFd, Vec<(u8, SocketAddrV6)>>);
impl Channels {
	fn of(&self, fd: RawFd) -> &[(u8, SocketAddrV6)] {
		self.0.get(&fd).map_or(&[], Vec::as_slice)
	}

	pub fn check(&self, fd: RawFd, channel: u8, peer: SocketAddrV6) -> Binding {
		match self
			.of(fd)
			.iter()
			.find(|(c, p)| *c == channel || *p == peer)
		{
			None => Binding::Free,
			Some(bound) if *bound == (channel, peer) => Binding::Same,
			Some(_) => Binding::Conflict,
		}
	}

	/// Bind a channel that `check` found to be free
	pub fn bind(&mut self, fd: RawFd, channel: u8, peer: SocketAddrV6) {
		self.0.entry(fd).or_default().push((channel, peer));
	}

	pub fn peer(&self, fd: RawFd, channel: u8) -> Option<SocketAddrV6> {
		let mut bound = self.of(fd).iter();
		bound.find(|(c, _)| *c == channel).map(|(_, p)| *p)
	}

	pub fn channel(&self, fd: RawFd, peer: SocketAddrV6) -> Option<u8> {
		let mut bound = self.of(fd).iter();
		bound.find(|(_, p)| *p == peer).map(|(c, _)| *c)
	}

	/// Forget a client's channels
	pub fn close(&mut self, fd: RawFd) {
		self.0.remove(&fd);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn bindings() {
		let a: SocketAddrV6 = "[2001:db8::a]:1".parse().unwrap();
		let b: SocketAddrV6 = "[2001:db8::a]:2".parse().unwrap();
		let mut c = Channels::default();
		assert_eq!(c.check(5, 0, a), Binding::Free);
		c.bind(5, 0, a);
		assert_eq!(c.check(5, 0, a), Binding::Same);
		assert_eq!(c.check(5, 0, b), Binding::Conflict);
		assert_eq!(c.check(5, 1, a), Binding::Conflict);
		assert_eq!(c.check(5, 1, b), Binding::Free);
		c.bind(5, 1, b);
		assert_eq!(c.check(5, 1, a), Binding::Conflict, "both are bound");
		assert_eq!((c.peer(5, 1), c.channel(5, a)), (Some(b), Some(0)));

		assert_eq!(c.check(6, 0, b), Binding::Free, "per client");
		c.bind(6, 0, b);
		c.close(5);
		assert_eq!((c.peer(5, 0), c.channel(5, b)), (None, None));
		assert_eq!(c.peer(6, 0), Some(b));
	}
}
