//! The TUN device, with UDP segmentation offload in both directions: one write carries a run of equal datagrams, whose
//! data is borrowed from wherever it was received.

use std::{
	io::{ErrorKind, IoSlice, Result},
	mem::take,
	net::SocketAddrV6,
	os::fd::{AsRawFd, RawFd},
};

use ipnet::Ipv6Net;
use tracing::{debug, warn};
use tun_rs::{DeviceBuilder, SyncDevice};

use crate::{
	packet::{UDP6_HDRS, Vnet, write_udp6_headers},
	udp::can_join,
};

const HEADERS: usize = Vnet::LEN + UDP6_HDRS;
/// Keeps the whole packet, headers included, within 65535 bytes
const MAX_PAYLOAD: usize = 65535 - UDP6_HDRS;

/// What datagrams must have in common to share a write
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flow {
	relayed: SocketAddrV6,
	peer: SocketAddrV6,
	ecn: u8,
}

/// The pending write: datagrams of one flow, of `segment` bytes each (the last one may be shorter)
#[derive(Default)]
pub struct Run<'a> {
	/// None if nothing is pending
	flow: Option<Flow>,
	segment: usize,
	total: usize,
	/// Starts with a placeholder for the headers
	slices: Vec<IoSlice<'a>>,
}
impl<'a> Run<'a> {
	/// Add a datagram, if it fits this run
	fn join(&mut self, flow: Flow, data: &'a [u8]) -> bool {
		let joins =
			self.flow == Some(flow) && can_join(self.segment, self.total, data.len(), MAX_PAYLOAD);
		if joins {
			self.total += data.len();
			self.slices.push(IoSlice::new(data));
		}
		joins
	}

	/// Start over with a datagram. The last run must have been finished.
	fn start(&mut self, flow: Flow, data: &'a [u8]) {
		assert!(self.flow.is_none());
		*self = Self {
			flow: Some(flow),
			segment: data.len(),
			total: data.len(),
			slices: vec![IoSlice::new(&[]), IoSlice::new(data)],
		};
	}

	/// End the run, if there is one: the headers, and the slices to write once the first is pointed at them
	fn finish(&mut self) -> Option<([u8; HEADERS], Vec<IoSlice<'a>>)> {
		let flow = self.flow.take()?;
		let mut headers = [0; HEADERS];
		let (vnet, packet) = headers.split_first_chunk_mut().expect("long enough");
		*vnet = Vnet::udp6((self.total > self.segment).then_some(self.segment));
		let packet = packet.first_chunk_mut().expect("long enough");
		write_udp6_headers(packet, flow.relayed, flow.peer, flow.ecn, self.total);
		Some((headers, take(&mut self.slices)))
	}
}

pub struct Tun {
	device: SyncDevice,
	/// Whether the kernel takes segmented UDP (Linux 6.2)
	segmentation: bool,
}
impl Tun {
	/// Create an interface with the first free name of turn0, turn1, ... that routes `net` to us
	pub fn new(net: Ipv6Net) -> Result<Self> {
		let router = net.hosts().nth(1).expect("more than one address");
		let device = DeviceBuilder::new()
			.name("turn%d")
			.ipv6(router, net.netmask())
			.offload(true)
			.build_sync()?;
		device.set_nonblocking(true)?;
		let segmentation = device.udp_gso();
		if !segmentation {
			warn!("The kernel has no UDP segmentation offload for TUN devices");
		}
		Ok(Self {
			device,
			segmentation,
		})
	}

	pub fn name(&self) -> Result<String> {
		self.device.name()
	}

	/// Read a virtio_net_hdr and packet (see `Vnet::parse`). None if there is nothing to read.
	pub fn recv(&self, buf: &mut [u8]) -> Result<Option<usize>> {
		loop {
			match self.device.recv(buf) {
				Ok(n) => return Ok(Some(n)),
				Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
				Err(e) if e.kind() == ErrorKind::Interrupted => {}
				Err(e) => return Err(e),
			}
		}
	}

	/// Queue a datagram from a client's relayed address, carrying the client's ECN codepoint
	pub fn relay<'a>(
		&self,
		run: &mut Run<'a>,
		relayed: SocketAddrV6,
		peer: SocketAddrV6,
		ecn: u8,
		data: &'a [u8],
	) {
		if data.len() > MAX_PAYLOAD {
			debug!("Dropping oversized datagram for {peer}");
			return;
		}
		let flow = Flow {
			relayed,
			peer,
			ecn: ecn & 0b11,
		};
		if self.segmentation && run.join(flow, data) {
			return;
		}
		self.flush(run);
		run.start(flow, data);
	}

	/// Write what is queued
	pub fn flush(&self, run: &mut Run) {
		if let Some((headers, slices)) = run.finish() {
			let mut slices: Vec<IoSlice> = slices; // With a shorter lifetime
			slices[0] = IoSlice::new(&headers);
			self.write(&slices);
		}
	}

	/// Send a complete packet
	pub fn send(&self, packet: &[u8]) {
		let no_offloads = [0; Vnet::LEN];
		self.write(&[IoSlice::new(&no_offloads), IoSlice::new(packet)]);
	}

	fn write(&self, slices: &[IoSlice]) {
		match self.device.send_vectored(slices) {
			Ok(_) => {}
			Err(e) if e.kind() == ErrorKind::WouldBlock => debug!("TUN full, dropping packet"),
			Err(e) => warn!("TUN send failed: {e}"),
		}
	}
}
impl AsRawFd for Tun {
	fn as_raw_fd(&self) -> RawFd {
		self.device.as_raw_fd()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::packet::{Packet, parse};

	/// What a run would write
	fn finish(run: &mut Run) -> Option<Vec<u8>> {
		let (headers, slices) = run.finish()?;
		Some(slices.iter().fold(headers.to_vec(), |mut all, s| {
			all.extend_from_slice(s);
			all
		}))
	}

	#[test]
	fn runs() {
		let flow = Flow {
			relayed: "[2001:db8::1:0:11]:4000".parse().unwrap(),
			peer: "[2001:db8::2:0:12]:5000".parse().unwrap(),
			ecn: 1,
		};
		let mut run = Run::default();
		assert!(finish(&mut run).is_none());
		assert!(!run.join(flow, &[0; 100]), "nothing to join");
		run.start(flow, &[0; 100]);
		assert!(run.join(flow, &[1; 100]));
		assert!(!run.join(flow, &[2; 101]));
		assert!(!run.join(Flow { ecn: 2, ..flow }, &[2; 100]));
		assert!(run.join(flow, &[2; 50]));
		assert!(!run.join(flow, &[3; 50]), "ended by the short one");

		let bytes = finish(&mut run).unwrap();
		let (vnet, packet) = Vnet::parse(&bytes).unwrap();
		assert_eq!(vnet.segment, Some(100));
		let payload = [&[0; 100][..], &[1; 100], &[2; 50]].concat();
		let expected = Packet::Udp {
			src: flow.relayed,
			dst: flow.peer,
			tclass: 1,
			payload: &payload,
		};
		assert_eq!(parse(packet, vnet.checksum_ok), Some(expected));

		// Lone and empty datagrams aren't segmented
		for data in [&b"lone"[..], b""] {
			run.start(flow, data);
			assert!(!run.join(flow, b""));
			let bytes = finish(&mut run).unwrap();
			let (vnet, packet) = Vnet::parse(&bytes).unwrap();
			assert_eq!(vnet.segment, None);
			assert!(
				matches!(parse(packet, true), Some(Packet::Udp { payload, .. }) if payload == data)
			);
		}
		assert!(finish(&mut run).is_none());
	}
}
