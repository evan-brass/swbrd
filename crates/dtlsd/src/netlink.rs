//! Routes and rules, through rtnetlink. Both of our ranges are split by next header: UDP and ICMPv6 are delivered to this
//! machine, and everything else (SCTP) goes to the TUN.

use std::{
	io::{Error, ErrorKind, Result},
	os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use ipnet::Ipv6Net;
use nix::{errno::Errno, libc};

/// The table with the `local` routes
const TABLE: u32 = 5000;
const PRIORITY: u32 = 100;

// linux/fib_rules.h
const FR_ACT_TO_TBL: u8 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_IP_PROTO: u16 = 22;

const NLMSG_HDR: usize = 16;

/// A request: a header, a fixed part, then attributes
struct Message(Vec<u8>);
impl Message {
	fn new(typ: u16, flags: i32, fixed: [u8; 12]) -> Self {
		let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK | flags) as u16;
		let mut bytes = vec![0; 4]; // The length
		bytes.extend(typ.to_ne_bytes());
		bytes.extend(flags.to_ne_bytes());
		bytes.extend([0; 8]); // Sequence number and port
		bytes.extend(fixed);
		Self(bytes)
	}

	fn attribute(mut self, typ: u16, value: &[u8]) -> Self {
		self.0.extend((4 + value.len() as u16).to_ne_bytes());
		self.0.extend(typ.to_ne_bytes());
		self.0.extend(value);
		self.0.resize(self.0.len().next_multiple_of(4), 0);
		self
	}
}

pub struct Netlink(OwnedFd);
impl Netlink {
	pub fn new() -> Result<Self> {
		let typ = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
		// SAFETY: only makes a system call, and the fd is new
		unsafe {
			let fd = Errno::result(libc::socket(libc::AF_NETLINK, typ, libc::NETLINK_ROUTE))?;
			Ok(Self(OwnedFd::from_raw_fd(fd)))
		}
	}

	fn request(&self, Message(mut bytes): Message) -> Result<()> {
		let len = bytes.len() as u32;
		bytes[..4].copy_from_slice(&len.to_ne_bytes());
		let mut reply = [0u8; 4096];
		// SAFETY: the pointers and lengths are those of the buffers
		let len = unsafe {
			let fd = self.0.as_raw_fd();
			Errno::result(libc::send(fd, bytes.as_ptr().cast(), bytes.len(), 0))?;
			Errno::result(libc::recv(fd, reply.as_mut_ptr().cast(), reply.len(), 0))?
		} as usize;
		// The acknowledgement is an error message whose error may be 0
		let typ = u16::from_ne_bytes([reply[4], reply[5]]);
		if len < NLMSG_HDR + 4 || typ != libc::NLMSG_ERROR as u16 {
			return Err(ErrorKind::InvalidData.into());
		}
		let error = i32::from_ne_bytes(reply[NLMSG_HDR..][..4].try_into().unwrap());
		match error {
			0 => Ok(()),
			e => Err(Error::from_raw_os_error(-e)),
		}
	}

	/// Send UDP and ICMPv6 through our table first. The rules name no addresses, so they're the same every time, and do
	/// nothing once the routes are gone. systemd-networkd removes rules that it doesn't know when it starts, so this has to
	/// be repeated.
	pub fn ensure_rules(&self) -> Result<()> {
		for proto in [libc::IPPROTO_UDP, libc::IPPROTO_ICMPV6] {
			// struct fib_rule_hdr
			let mut fixed = [0; 12];
			fixed[0] = libc::AF_INET6 as u8;
			fixed[7] = FR_ACT_TO_TBL;
			let flags = libc::NLM_F_CREATE | libc::NLM_F_EXCL;
			let message = Message::new(libc::RTM_NEWRULE, flags, fixed)
				.attribute(FRA_PRIORITY, &PRIORITY.to_ne_bytes())
				.attribute(FRA_TABLE, &TABLE.to_ne_bytes())
				.attribute(FRA_IP_PROTO, &[proto as u8]);
			match self.request(message) {
				Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
				v => v?,
			}
		}
		Ok(())
	}

	/// Route `net` to the interface, and to this machine for what the rules select. Both go away with the interface.
	pub fn add_routes(&self, net: Ipv6Net, ifindex: u32) -> Result<()> {
		for (table, typ) in [
			(libc::RT_TABLE_MAIN as u32, libc::RTN_UNICAST),
			(TABLE, libc::RTN_LOCAL),
		] {
			// struct rtmsg
			let mut fixed = [0; 12];
			fixed[0] = libc::AF_INET6 as u8;
			fixed[1] = net.prefix_len();
			fixed[5] = libc::RTPROT_STATIC;
			fixed[6] = libc::RT_SCOPE_UNIVERSE;
			fixed[7] = typ;
			let flags = libc::NLM_F_CREATE | libc::NLM_F_REPLACE;
			let message = Message::new(libc::RTM_NEWROUTE, flags, fixed)
				.attribute(libc::RTA_DST, &net.network().octets())
				.attribute(libc::RTA_OIF, &ifindex.to_ne_bytes())
				.attribute(libc::RTA_TABLE, &table.to_ne_bytes());
			self.request(message)?;
		}
		Ok(())
	}
}
