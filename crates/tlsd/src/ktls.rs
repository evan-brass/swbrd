//! Moving a connection's keys into the kernel

use eyre::{Result, WrapErr, eyre};
use nix::{
	errno::Errno,
	libc,
	sys::socket::{
		setsockopt,
		sockopt::{TcpTlsRx, TcpTlsTx, TcpUlp, TlsCryptoInfo},
	},
};
use rustls::{ConnectionTrafficSecrets, server::UnbufferedServerConnection};
use socket2::{Domain, Socket, Type};

/// Check that the kernel's TLS support is loaded: only processes with CAP_NET_ADMIN load it by using it
pub fn probe() -> Result<()> {
	let socket = Socket::new(Domain::IPV6, Type::STREAM, None)?;
	match setsockopt(&socket, TcpUlp::default(), b"tls") {
		// It is there, but the socket isn't connected
		Ok(()) | Err(Errno::ENOTCONN) => Ok(()),
		Err(Errno::ENOENT) => Err(eyre!(
			"The kernel's tls module isn't loaded: run `modprobe tls`"
		)),
		Err(e) => Err(e).wrap_err("Kernel TLS is unavailable"),
	}
}

/// The kernel's form of the keys for one direction, of which `sequence` records were already used
fn crypto_info((sequence, secrets): (u64, ConnectionTrafficSecrets)) -> Result<TlsCryptoInfo> {
	let rec_seq = sequence.to_be_bytes();
	let info = |cipher_type| libc::tls_crypto_info {
		version: libc::TLS_1_3_VERSION,
		cipher_type,
	};
	// The kernel calls the first 4 bytes of a GCM nonce its salt
	Ok(match secrets {
		ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
			TlsCryptoInfo::Aes128Gcm(libc::tls12_crypto_info_aes_gcm_128 {
				info: info(libc::TLS_CIPHER_AES_GCM_128),
				iv: iv.as_ref()[4..].try_into()?,
				key: key.as_ref().try_into()?,
				salt: iv.as_ref()[..4].try_into()?,
				rec_seq,
			})
		}
		ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
			TlsCryptoInfo::Aes256Gcm(libc::tls12_crypto_info_aes_gcm_256 {
				info: info(libc::TLS_CIPHER_AES_GCM_256),
				iv: iv.as_ref()[4..].try_into()?,
				key: key.as_ref().try_into()?,
				salt: iv.as_ref()[..4].try_into()?,
				rec_seq,
			})
		}
		ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
			TlsCryptoInfo::Chacha20Poly1305(libc::tls12_crypto_info_chacha20_poly1305 {
				info: info(libc::TLS_CIPHER_CHACHA20_POLY1305),
				iv: iv.as_ref().try_into()?,
				key: key.as_ref().try_into()?,
				salt: [],
				rec_seq,
			})
		}
		_ => return Err(eyre!("The kernel doesn't support this cipher")),
	})
}

/// Have the kernel encrypt and decrypt from here on. The handshake must be complete, with everything that rustls
/// processed consumed from the socket, and nothing else.
pub fn enable(socket: &Socket, tls: UnbufferedServerConnection) -> Result<()> {
	let (secrets, _) = tls.dangerous_into_kernel_connection()?;
	setsockopt(socket, TcpUlp::default(), b"tls")?;
	setsockopt(socket, TcpTlsTx, &crypto_info(secrets.tx)?)?;
	setsockopt(socket, TcpTlsRx, &crypto_info(secrets.rx)?)?;
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use rustls::crypto::cipher::{AeadKey, Iv};

	#[test]
	fn maps_keys() {
		let key = || AeadKey::from(std::array::from_fn::<u8, 32, _>(|i| i as u8));
		let iv = || Iv::from(std::array::from_fn::<u8, 12, _>(|i| 100 + i as u8));
		let secrets = ConnectionTrafficSecrets::Aes256Gcm {
			key: key(),
			iv: iv(),
		};
		let Ok(TlsCryptoInfo::Aes256Gcm(info)) = crypto_info((0x102, secrets)) else {
			panic!();
		};
		assert_eq!(info.salt, [100, 101, 102, 103]);
		assert_eq!(info.iv, [104, 105, 106, 107, 108, 109, 110, 111]);
		assert_eq!(info.key[31], 31);
		assert_eq!(info.rec_seq, [0, 0, 0, 0, 0, 0, 1, 2]);

		let secrets = ConnectionTrafficSecrets::Chacha20Poly1305 {
			key: key(),
			iv: iv(),
		};
		let Ok(TlsCryptoInfo::Chacha20Poly1305(info)) = crypto_info((0, secrets)) else {
			panic!();
		};
		assert_eq!((info.iv[0], info.iv[11]), (100, 111));
	}
}
