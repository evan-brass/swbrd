//! Command line arguments

use std::net::Ipv6Addr;

use eyre::{OptionExt, Result, eyre};
use ipnet::Ipv6Net;

pub const USAGE: &str = "\
Usage: turnserver [--jobs N] [--prefix NET]
  --jobs N      Total number of processes to run (default 1)
  --prefix NET  IPv6 network, /64 or shorter, that each process takes its relay /96 from (default 2001:db8::/64)
  --is-worker   Used by the first process to start the others";

pub const IS_WORKER: &str = "--is-worker";

#[derive(Debug, PartialEq, Eq)]
pub struct Args {
	pub jobs: usize,
	pub prefix: Ipv6Net,
	pub is_worker: bool,
}
impl Args {
	pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
		let mut parsed = Self {
			jobs: 1,
			prefix: Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 64),
			is_worker: false,
		};
		while let Some(arg) = args.next() {
			let mut value = || args.next().ok_or_eyre(format!("{arg} needs a value"));
			match arg.as_str() {
				"--jobs" => parsed.jobs = value()?.parse()?,
				"--prefix" => parsed.prefix = value()?.parse::<Ipv6Net>()?.trunc(),
				IS_WORKER => parsed.is_worker = true,
				_ => return Err(eyre!("Unknown argument {arg}\n{USAGE}")),
			}
		}
		if parsed.jobs == 0 {
			return Err(eyre!("--jobs must be at least 1"));
		}
		if parsed.prefix.prefix_len() > 64 {
			return Err(eyre!("--prefix must be a /64 or shorter"));
		}
		Ok(parsed)
	}

	/// The network a process relays from: the prefix, its pid, then 32 bits for the client
	pub fn relay_net(&self, pid: u32) -> Ipv6Net {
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
		assert_eq!((args.jobs, args.is_worker), (1, false));
		assert_eq!(args.prefix, "2001:db8::/64".parse().unwrap());

		let args = parse("--prefix 2001:db8:1:2::5/64 --jobs 4 --is-worker").unwrap();
		assert_eq!((args.jobs, args.is_worker), (4, true));
		let expected = "2001:db8:1:2:12:3456::/96".parse().unwrap();
		assert_eq!(args.relay_net(0x12_3456), expected);

		for bad in ["--jobs", "--jobs 0", "--prefix 2001:db8::/96", "--what"] {
			assert!(parse(bad).is_err(), "{bad}");
		}
	}
}
