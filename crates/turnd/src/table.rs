//! Per-client state, indexed by the raw fd of the client's TCP stream or established UDP socket.
//!
//! A relayed address is `NET | fd` with the client's source port, so the stored port works as a checksum: it tells
//! whether a relayed address still belongs to the client that has this fd now. Port 0 marks an fd that isn't a client's.

use std::{os::fd::RawFd, time::Duration};

use nix::{
	errno::Errno,
	sys::resource::{Resource, getrlimit, setrlimit},
};

/// How often the refresh counts are incremented
pub const TICK: Duration = Duration::from_secs(120);
/// A client is closed when its count exceeds this: on the tick between `LIFETIME` and `LIFETIME + TICK` after its refresh
const MAX_COUNT: u16 = 5;
/// The lifetime of every allocation, in seconds (the default of RFC 8656)
pub const LIFETIME: u32 = MAX_COUNT as u32 * TICK.as_secs() as u32;
/// How many channels each client can bind
pub const CHANNELS: u16 = 4;

/// Bound on the table's size, whatever the fd limit is
const MAX_FDS: u64 = 1 << 20;

// The layout of `Entry::flags`
const KIND_MASK: u16 = 0b11;
const COUNT_SHIFT: u32 = 2;
const COUNT_MASK: u16 = 0b1111 << COUNT_SHIFT;
const CHANNELS_SHIFT: u32 = 6;
const CHANNELS_MASK: u16 = 0b111 << CHANNELS_SHIFT;
const _: () = assert!(MAX_COUNT < 0b1111 && CHANNELS <= 0b111);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
	Tcp,
	Udp,
	/// A TCP stream that the kernel encrypts (kTLS). The same to us, except that it ignores MSG_TRUNC.
	Tls,
}
impl Kind {
	fn from_flags(flags: u16) -> Self {
		match flags & KIND_MASK {
			0 => Self::Tcp,
			1 => Self::Udp,
			2 => Self::Tls,
			_ => unreachable!("only `Table::open` sets the kind"),
		}
	}
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
	port: u16,
	flags: u16,
}

/// What a tick found
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Due {
	/// Not refreshed in time
	pub expired: Vec<RawFd>,
	/// The remaining UDP clients
	pub udp: Vec<RawFd>,
}

pub struct Table(Box<[Entry]>);
impl Table {
	/// Raise the fd limit as far as we can, and make room for that many
	pub fn new() -> Result<Self, Errno> {
		let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
		let limit = hard.min(MAX_FDS).max(soft.min(MAX_FDS));
		setrlimit(Resource::RLIMIT_NOFILE, limit, hard)?;
		Ok(Self::with_len(limit as usize))
	}

	fn with_len(len: usize) -> Self {
		Self(vec![Entry::default(); len].into())
	}

	fn entry(&mut self, fd: RawFd) -> Option<&mut Entry> {
		self.0.get_mut(fd as usize).filter(|e| e.port != 0)
	}

	/// Start an entry for a client with source port `port`. Returns whether it could be.
	pub fn open(&mut self, fd: RawFd, kind: Kind, port: u16) -> bool {
		let Some(entry) = self.0.get_mut(fd as usize).filter(|_| port != 0) else {
			return false;
		};
		*entry = Entry {
			port,
			flags: kind as u16 | CHANNELS << CHANNELS_SHIFT,
		};
		true
	}

	/// Clear an entry. Returns whether there was one.
	pub fn close(&mut self, fd: RawFd) -> bool {
		self.entry(fd).map(|e| *e = Entry::default()).is_some()
	}

	/// The client with this fd: its kind and source port
	pub fn get(&self, fd: RawFd) -> Option<(Kind, u16)> {
		let entry = self.0.get(fd as usize).filter(|e| e.port != 0)?;
		Some((Kind::from_flags(entry.flags), entry.port))
	}

	/// Restart a client's lifetime
	pub fn refresh(&mut self, fd: RawFd) {
		if let Some(entry) = self.entry(fd) {
			entry.flags &= !COUNT_MASK;
		}
	}

	/// Use up one of a client's channels. Returns false if there are none left.
	pub fn take_channel(&mut self, fd: RawFd) -> bool {
		match self.entry(fd) {
			Some(entry) if entry.flags & CHANNELS_MASK != 0 => {
				entry.flags -= 1 << CHANNELS_SHIFT;
				true
			}
			_ => false,
		}
	}

	/// Age every client by one tick. Expired clients keep their entry until they are closed.
	pub fn tick(&mut self) -> Due {
		let mut due = Due::default();
		for (fd, entry) in self.0.iter_mut().enumerate() {
			if entry.port == 0 {
				continue;
			}
			if (entry.flags & COUNT_MASK) >> COUNT_SHIFT >= MAX_COUNT {
				due.expired.push(fd as RawFd);
				continue;
			}
			entry.flags += 1 << COUNT_SHIFT;
			if Kind::from_flags(entry.flags) == Kind::Udp {
				due.udp.push(fd as RawFd);
			}
		}
		due
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn lifecycle() {
		let mut t = Table::with_len(10);
		assert_eq!(t.get(3), None, "port 0 is not a client");
		assert!(t.open(3, Kind::Udp, 4000));
		assert!(t.open(4, Kind::Tcp, 5000));
		assert_eq!(t.get(3), Some((Kind::Udp, 4000)));
		assert_eq!(t.get(4), Some((Kind::Tcp, 5000)));
		assert!(t.close(3));
		assert!(!t.close(3), "only closes once");
		assert_eq!(t.get(3), None);
		assert!(t.open(3, Kind::Tcp, 4001), "the fd is reused");
		assert_eq!(t.get(3), Some((Kind::Tcp, 4001)));

		assert!(!t.open(5, Kind::Udp, 0));
		assert!(!t.open(10, Kind::Udp, 1));
		assert_eq!(t.get(-1), None);
		assert_eq!(t.get(10), None);
	}

	#[test]
	fn expires_on_sixth_tick() {
		assert_eq!(LIFETIME, 600);
		let mut t = Table::with_len(10);
		t.open(3, Kind::Udp, 1);
		t.open(4, Kind::Tls, 2);
		for _ in 0..5 {
			let due = t.tick();
			assert_eq!((due.expired, due.udp), (vec![], vec![3]));
		}
		assert_eq!(
			t.get(4),
			Some((Kind::Tls, 2)),
			"the count leaves the kind alone"
		);
		t.refresh(4);
		let due = t.tick();
		assert_eq!((due.expired, due.udp), (vec![3], vec![]));
		assert!(t.close(3));
		for _ in 0..4 {
			assert_eq!(t.tick(), Due::default());
		}
		assert_eq!(t.tick().expired, [4]);
	}

	#[test]
	fn channels_run_out() {
		let mut t = Table::with_len(10);
		t.open(3, Kind::Udp, 1);
		t.tick();
		for _ in 0..CHANNELS {
			assert!(t.take_channel(3));
		}
		assert!(!t.take_channel(3));
		assert!(!t.take_channel(4), "not a client");
		assert_eq!(t.get(3), Some((Kind::Udp, 1)), "other fields are untouched");
		t.close(3);
		t.open(3, Kind::Tcp, 1);
		assert!(t.take_channel(3), "a new client starts over");
	}
}
