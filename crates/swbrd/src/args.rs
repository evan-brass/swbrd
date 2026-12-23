//! Command line arguments: none yet

use eyre::{Result, eyre};

pub const USAGE: &str = "Usage: swbrd";

pub fn parse(mut args: impl Iterator<Item = String>) -> Result<()> {
	match args.next() {
		None => Ok(()),
		Some(arg) => Err(eyre!("Unknown argument {arg}\n{USAGE}")),
	}
}
