//! Command line arguments

use std::path::{Path, PathBuf};

use eyre::{OptionExt, Result, eyre};

pub const USAGE: &str = "\
Usage: tlsd [--https-port PORT] [--turns-port PORT] [--cert PEM] [--key PEM]
  --https-port PORT  Serves HTTP and TURN (default 443)
  --turns-port PORT  Serves only TURN (default 5349)
  --cert PEM         Certificate chain (default $CREDENTIALS_DIRECTORY/fullchain.pem)
  --key PEM          Its private key (default $CREDENTIALS_DIRECTORY/privkey.pem)";

#[derive(Debug, PartialEq, Eq)]
pub struct Args {
	pub https_port: u16,
	pub turns_port: u16,
	pub cert: PathBuf,
	pub key: PathBuf,
}
impl Args {
	/// `credentials` is where systemd put our credentials, if it did
	pub fn parse(
		mut args: impl Iterator<Item = String>,
		credentials: Option<&Path>,
	) -> Result<Self> {
		let (mut https_port, mut turns_port) = (443, 5349);
		let (mut cert, mut key) = (None, None);
		while let Some(arg) = args.next() {
			let mut value = || args.next().ok_or_eyre(format!("{arg} needs a value"));
			match arg.as_str() {
				"--https-port" => https_port = value()?.parse()?,
				"--turns-port" => turns_port = value()?.parse()?,
				"--cert" => cert = Some(PathBuf::from(value()?)),
				"--key" => key = Some(PathBuf::from(value()?)),
				_ => return Err(eyre!("Unknown argument {arg}\n{USAGE}")),
			}
		}
		let credential = |name| credentials.map(|dir| dir.join(name));
		Ok(Self {
			https_port,
			turns_port,
			cert: cert
				.or_else(|| credential("fullchain.pem"))
				.ok_or_eyre("--cert is needed without $CREDENTIALS_DIRECTORY")?,
			key: key
				.or_else(|| credential("privkey.pem"))
				.ok_or_eyre("--key is needed without $CREDENTIALS_DIRECTORY")?,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn parse(args: &str, credentials: Option<&str>) -> Result<Args> {
		Args::parse(
			args.split_whitespace().map(String::from),
			credentials.map(Path::new),
		)
	}

	#[test]
	fn parses() {
		let args = parse("", Some("/creds")).unwrap();
		assert_eq!((args.https_port, args.turns_port), (443, 5349));
		assert_eq!(args.cert, Path::new("/creds/fullchain.pem"));
		assert_eq!(args.key, Path::new("/creds/privkey.pem"));

		let args = parse("--https-port 8443 --cert a --key b", None).unwrap();
		assert_eq!((args.https_port, args.turns_port), (8443, 5349));
		assert_eq!(
			(args.cert, args.key),
			(PathBuf::from("a"), PathBuf::from("b"))
		);

		for bad in ["", "--cert a", "--https-port", "--turns-port 65536", "-x"] {
			assert!(parse(bad, None).is_err(), "{bad}");
		}
	}
}
