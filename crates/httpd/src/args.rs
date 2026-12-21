//! Command line arguments

use std::path::PathBuf;

use eyre::{OptionExt, Result, eyre};

pub const USAGE: &str = "\
Usage: httpd --root DIR [--http-port PORT] [--https-port PORT]
  --root DIR         Where the files are
  --http-port PORT   Plain HTTP, redirected to HTTPS (default 80)
  --https-port PORT  Where tlsd serves HTTPS, for the redirects (default 443)";

#[derive(Debug, PartialEq, Eq)]
pub struct Args {
	pub root: PathBuf,
	pub http_port: u16,
	pub https_port: u16,
}
impl Args {
	pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
		let (mut http_port, mut https_port) = (80, 443);
		let mut root = None;
		while let Some(arg) = args.next() {
			let mut value = || args.next().ok_or_eyre(format!("{arg} needs a value"));
			match arg.as_str() {
				"--root" => root = Some(PathBuf::from(value()?)),
				"--http-port" => http_port = value()?.parse()?,
				"--https-port" => https_port = value()?.parse()?,
				_ => return Err(eyre!("Unknown argument {arg}\n{USAGE}")),
			}
		}
		Ok(Self {
			root: root.ok_or_eyre(format!("--root is needed\n{USAGE}"))?,
			http_port,
			https_port,
		})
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
		let args = parse("--root /srv").unwrap();
		assert_eq!(args.root, PathBuf::from("/srv"));
		assert_eq!((args.http_port, args.https_port), (80, 443));

		let args = parse("--http-port 8080 --root . --https-port 8443").unwrap();
		assert_eq!(args.root, PathBuf::from("."));
		assert_eq!((args.http_port, args.https_port), (8080, 8443));

		for bad in [
			"",
			"--http-port 80",
			"--root",
			"--root a --https-port 65536",
			"-x",
		] {
			assert!(parse(bad).is_err(), "{bad}");
		}
	}
}
