//! The certificates that src/deter.js expects, byte for byte: two a year, for a year each from January and July. Anyone can
//! compute them and their key, so they authenticate nothing. They only make a handshake possible without signaling.

use std::time::{Duration, SystemTime};

use dimpl::DtlsCertificate;
use p256::{
	FieldBytes, Scalar, SecretKey,
	elliptic_curve::{PrimeField, ops::Reduce, scalar::IsHigh},
};
use sha2::{Digest, Sha256};

/// The certificate, except for its dates and the signature's s
#[rustfmt::skip]
const TEMPLATE: [u8; 237] = [
	0x30, 0x81, 0xea, 0x30, 0x81, 0x92, 0x02, 0x01, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
	0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x00, 0x30, 0x22, 0x18, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x00, 0x30, 0x59, 0x30,
	0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
	0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x61, 0x4a, 0x88, 0x52, 0xde, 0x57, 0xe4, 0x5e,
	0x1f, 0xc0, 0x2d, 0xb4, 0xac, 0xf7, 0x31, 0xcd, 0xdf, 0x34, 0xf6, 0x42, 0xc1, 0x66, 0x70, 0xc1,
	0xa8, 0x98, 0x65, 0x73, 0x6d, 0x02, 0x3d, 0xfb, 0x9f, 0xda, 0xe4, 0xd1, 0x0d, 0x8a, 0xc9, 0x24,
	0x0c, 0xc8, 0xcb, 0x4e, 0x37, 0x60, 0xfb, 0x62, 0x1b, 0x78, 0xe6, 0xd5, 0xf7, 0x49, 0x19, 0xbd,
	0x81, 0x71, 0x85, 0x35, 0x3e, 0xa7, 0xc0, 0xb3, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
	0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x67, 0x80, 0xc5, 0xfc, 0x70,
	0x27, 0x5e, 0x2c, 0x70, 0x61, 0xa0, 0xe7, 0x87, 0x7b, 0xb1, 0x74, 0xde, 0xad, 0xeb, 0x98, 0x87,
	0x02, 0x7f, 0x3f, 0xa8, 0x36, 0x54, 0x15, 0x8b, 0xa7, 0xf5, 0x0c, 0x02, 0x20, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const NOT_BEFORE: usize = 27;
const NOT_AFTER: usize = 44;
const TBS: std::ops::Range<usize> = 3..152;
const R: std::ops::Range<usize> = 171..203;
const S: std::ops::Range<usize> = 205..237;

// Every signature uses the same nonce k, so s = 1/k * (hash + r * key) = hash * FACTOR + OFFSET
const FACTOR: [u8; 32] = [
	0x8c, 0x30, 0xc3, 0x0b, 0xa4, 0x92, 0x49, 0x25, 0x1e, 0x79, 0xe7, 0x9e, 0x79, 0xe7, 0x9e, 0x79,
	0xc2, 0xe0, 0x03, 0x2e, 0x55, 0x68, 0x5c, 0xe7, 0x48, 0x84, 0x38, 0x2d, 0xd3, 0x5a, 0xdd, 0x94,
];
const OFFSET: [u8; 32] = [
	0xac, 0x3a, 0xe1, 0x39, 0x66, 0x98, 0x59, 0x07, 0xdf, 0x3e, 0x45, 0x71, 0x06, 0xca, 0xd5, 0xb0,
	0x20, 0x19, 0x59, 0xac, 0x97, 0x7c, 0x53, 0xd8, 0x43, 0x27, 0x88, 0x91, 0x3a, 0x29, 0x6a, 0x3b,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Month {
	January = 1,
	July = 7,
}

fn reduce(bytes: &[u8]) -> Scalar {
	Scalar::reduce(&FieldBytes::try_from(bytes).expect("32 bytes"))
}

fn certificate(year: u64, month: Month) -> [u8; TEMPLATE.len()] {
	let mut der = TEMPLATE;
	for (at, year) in [(NOT_BEFORE, year), (NOT_AFTER, year + 1)] {
		let date = format!("{year:04}{:02}", month as u8);
		der[at..at + 6].copy_from_slice(date.as_bytes());
	}
	let s = reduce(&Sha256::digest(&der[TBS])) * reduce(&FACTOR) + reduce(&OFFSET);
	let s = if s.is_high().into() { -s } else { s };
	der[S].copy_from_slice(&s.to_repr());
	der
}

fn private_key() -> Vec<u8> {
	let factor = reduce(&FACTOR) * reduce(&TEMPLATE[R]);
	let key = reduce(&OFFSET) * factor.invert().expect("not 0");
	SecretKey::from_bytes(&key.to_repr())
		.expect("not 0")
		.to_sec1_der()
		.expect("encodes")
		.to_vec()
}

/// The year and month (from 1) of a time, in UTC
fn year_month(time: SystemTime) -> (u64, u64) {
	let since = time.duration_since(SystemTime::UNIX_EPOCH);
	let days = since.unwrap_or(Duration::ZERO).as_secs() / 86400;
	// Days and years since 0000-03-01, so that leap days come last (Howard Hinnant's civil_from_days)
	let days = days + 719_468;
	let (era, day) = (days / 146_097, days % 146_097);
	let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
	let day = day - (365 * year + year / 4 - year / 100);
	let month = (5 * day + 2) / 153;
	let month = if month < 10 { month + 3 } else { month - 9 };
	(era * 400 + year + (month <= 2) as u64, month)
}

/// The years whose January and July certificates to use. Clients use January's in the first half of the year, and July's in
/// the second, going by yesterday's date on their clock: we change each one two months before it's needed.
fn years(time: SystemTime) -> (u64, u64) {
	let (year, month) = year_month(time);
	(year + (month >= 11) as u64, year - (month < 5) as u64)
}

pub struct Certificates {
	years: (u64, u64),
	january: DtlsCertificate,
	july: DtlsCertificate,
}
impl Certificates {
	pub fn new(now: SystemTime) -> Self {
		let private_key = private_key();
		let certificate = |year, month| DtlsCertificate {
			certificate: certificate(year, month).to_vec(),
			private_key: private_key.clone(),
		};
		let years = years(now);
		Self {
			years,
			january: certificate(years.0, Month::January),
			july: certificate(years.1, Month::July),
		}
	}

	/// Whether it's time to make new ones
	pub fn is_outdated(&self, now: SystemTime) -> bool {
		self.years != years(now)
	}

	/// The certificate that a client who aims at this port expects
	pub fn for_port(&self, port: u16) -> &DtlsCertificate {
		match port & 1 {
			0 => &self.january,
			_ => &self.july,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use p256::elliptic_curve::sec1::ToSec1Point;

	/// Hashes from an independent port of deter.js, whose certificates openssl verifies
	#[test]
	fn same_as_the_clients() {
		for (year, month, hash) in [
			(
				2026,
				Month::January,
				"216288a1849adbb57ff99b44a1aa745bec1c4eb9b4564ff9ec1f1f5beffc13a2",
			),
			(
				2026,
				Month::July,
				"f1a789965f772ce13414e10024ade821cd58c2c5272aba6fa48d4a95e7aa9aac",
			),
			(
				2027,
				Month::January,
				"2823317956faea5c664c65dfb6e62a978c27f16ba374655144bad57fbef01a22",
			),
			(
				2027,
				Month::July,
				"a5194520bc795477a3da898820727fa2f4e3d304f195a5cbaa8994202a8103a1",
			),
		] {
			let digest = Sha256::digest(certificate(year, month));
			let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
			assert_eq!(digest, hash, "{year} {month:?}");
		}
	}

	#[test]
	fn key_fits() {
		let key = SecretKey::from_sec1_der(&private_key()).unwrap();
		let public = key.public_key().to_sec1_point(false);
		assert!(TEMPLATE.windows(65).any(|w| w == public.as_bytes()));
	}

	#[test]
	fn rotates() {
		let day = |days: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(days * 86400 + 86399);
		// 2026-01-01 is day 20454, and 2028 is a leap year
		for (days, date, expected) in [
			(0, (1970, 1), (1970, 1969)),
			(20453, (2025, 12), (2026, 2025)),
			(20454, (2026, 1), (2026, 2025)),
			(20454 + 119, (2026, 4), (2026, 2025)),
			(20454 + 120, (2026, 5), (2026, 2026)),
			(20454 + 303, (2026, 10), (2026, 2026)),
			(20454 + 304, (2026, 11), (2027, 2026)),
			(21184 + 59, (2028, 2), (2028, 2027)),
			(21184 + 60, (2028, 3), (2028, 2027)),
		] {
			assert_eq!(year_month(day(days)), date, "{days}");
			assert_eq!(years(day(days)), expected, "{days}");
		}
		let certificates = Certificates::new(day(20454));
		assert!(!certificates.is_outdated(day(20454 + 100)));
		assert!(certificates.is_outdated(day(20454 + 120)));
		assert_ne!(
			certificates.for_port(10000).certificate,
			certificates.for_port(10001).certificate
		);
	}
}
