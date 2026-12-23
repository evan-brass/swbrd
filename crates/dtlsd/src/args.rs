//! Command line arguments

use std::net::Ipv6Addr;

use eyre::{OptionExt, Result, eyre};
use ipnet::Ipv6Net;

pub const USAGE: &str = "\
Usage: dtlsd [--prefix NET] [--sctp-address ADDR]
  --prefix NET         IPv6 network, /64 or shorter, that the public /96 is taken from (default 2001:db8::/64)
  --sctp-address ADDR  Address of this machine that clients' SCTP is delivered to (default: the prefix's ::1)";

/// What clients aim at to begin with: `base` in src/deter.js
pub const DETER_NET: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 0), 96);

#[derive(Debug, PartialEq, Eq)]
pub struct Args {
	pub prefix: Ipv6Net,
	pub sctp_address: Ipv6Addr,
}
impl Args {
	pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
		let mut prefix = Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 64);
		let mut sctp_address = None;
		while let Some(arg) = args.next() {
			let mut value = || args.next().ok_or_eyre(format!("{arg} needs a value"));
			match arg.as_str() {
				"--prefix" => prefix = value()?.parse::<Ipv6Net>()?.trunc(),
				"--sctp-address" => sctp_address = Some(value()?.parse()?),
				_ => return Err(eyre!("Unknown argument {arg}\n{USAGE}")),
			}
		}
		if prefix.prefix_len() > 64 {
			return Err(eyre!("--prefix must be a /64 or shorter"));
		}
		let first = Ipv6Addr::from_bits(prefix.network().to_bits() | 1);
		Ok(Self {
			prefix,
			sctp_address: sctp_address.unwrap_or(first),
		})
	}

	/// The public counterpart of `DETER_NET`: the prefix, our pid, then 32 bits for the connection
	pub fn mirror_net(&self, pid: u32) -> Ipv6Net {
		let bits = self.prefix.network().to_bits() | (pid as u128) << 32;
		Ipv6Net::new_assert(Ipv6Addr::from_bits(bits), 96)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn parse(args: &str) -> Result<Args> {
		Args::parse(args.split_whitespace().map(String::from))
	}

	#[test]
	fn parses() {
		let args = parse("").unwrap();
		assert_eq!(args.prefix, "2001:db8::/64".parse().unwrap());
		assert_eq!(
			args.sctp_address,
			"2001:db8::1".parse::<Ipv6Addr>().unwrap()
		);

		let args = parse("--prefix 2001:db8:1:2::5/64").unwrap();
		assert_eq!(
			args.sctp_address,
			"2001:db8:1:2::1".parse::<Ipv6Addr>().unwrap()
		);
		let expected = "2001:db8:1:2:12:3456::/96".parse().unwrap();
		assert_eq!(args.mirror_net(0x12_3456), expected);
		let args = parse("--sctp-address fd00::7").unwrap();
		assert_eq!(args.sctp_address, "fd00::7".parse::<Ipv6Addr>().unwrap());

		for bad in [
			"--prefix",
			"--prefix 2001:db8::/96",
			"--sctp-address x",
			"--what",
		] {
			assert!(parse(bad).is_err(), "{bad}");
		}
	}
}
