//! The TUN device: the clients' SCTP goes in and out of the kernel here

use std::io::{ErrorKind, Result};
use std::os::fd::{AsRawFd, RawFd};

use tracing::{debug, warn};
use tun_rs::{DeviceBuilder, SyncDevice};

pub const NAME: &str = "dtls0";
/// What fits 1500 bytes with the headers of IPv6, UDP and DTLS 1.2 (AES-GCM) in place of IPv6's
const MTU: u16 = 1500 - 48 - 37 + 40;

pub struct Tun(SyncDevice);
impl Tun {
	pub fn new() -> Result<Self> {
		let device = DeviceBuilder::new().name(NAME).mtu(MTU).build_sync()?;
		device.set_nonblocking(true)?;
		Ok(Self(device))
	}

	pub fn index(&self) -> Result<u32> {
		self.0.if_index()
	}

	/// Read a packet. None if there is nothing to read.
	pub fn recv(&self, buf: &mut [u8]) -> Result<Option<usize>> {
		loop {
			match self.0.recv(buf) {
				Ok(n) => return Ok(Some(n)),
				Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
				Err(e) if e.kind() == ErrorKind::Interrupted => {}
				Err(e) => return Err(e),
			}
		}
	}

	/// Give the kernel a packet
	pub fn send(&self, packet: &[u8]) {
		match self.0.send(packet) {
			Ok(_) => {}
			Err(e) if e.kind() == ErrorKind::WouldBlock => debug!("TUN full, dropping packet"),
			Err(e) => warn!("TUN send failed: {e}"),
		}
	}
}
impl AsRawFd for Tun {
	fn as_raw_fd(&self) -> RawFd {
		self.0.as_raw_fd()
	}
}
