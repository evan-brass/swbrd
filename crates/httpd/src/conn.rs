//! A client's connection: one request at a time, read where it is (peeked), and answered with sendfile

use std::{
	io::{self, ErrorKind},
	net::Shutdown,
	os::fd::AsRawFd,
	time::{Duration, Instant},
};

use nix::{
	errno::Errno,
	sys::{
		sendfile::sendfile64,
		socket::{MsgFlags, recv, send},
	},
};
use socket2::Socket;

use crate::{
	request::{self, Parsed},
	response::{self, Body, Files, Status},
};

/// How long a connection may go without progress
pub const IDLE: Duration = Duration::from_secs(60);
/// How long we wait for a client to close after we did
const LINGER: Duration = Duration::from_secs(5);
/// The most that one sendfile sends
const CHUNK: i64 = 1 << 30;

/// What the connections share
pub struct Context<'a> {
	pub files: &'a Files,
	/// Request heads have to fit in here
	pub buf: &'a mut [u8],
	pub https_port: u16,
}

pub struct Connection {
	pub socket: Socket,
	/// Whether it came from tlsd. The kernel does its encryption.
	secure: bool,
	/// When it's closed, if nothing happens before
	pub deadline: Instant,
	/// The head of the response, and how much of it is sent
	out: Vec<u8>,
	sent: usize,
	body: Option<Body>,
	/// Whether to close it once the response is sent
	close_after: bool,
	/// Whether we closed our side, and only wait for the client to close theirs
	closing: bool,
}

impl Connection {
	pub fn new(socket: Socket, secure: bool) -> Self {
		Self {
			socket,
			secure,
			deadline: Instant::now() + IDLE,
			out: Vec::new(),
			sent: 0,
			body: None,
			close_after: false,
			closing: false,
		}
	}

	/// Get as far as we can. Returns whether it stays open. `hangup` is whether the client won't send any more.
	pub fn advance(&mut self, cx: &mut Context, hangup: bool) -> io::Result<bool> {
		loop {
			if self.closing {
				return self.drain(cx.buf);
			}
			if !self.flush()? {
				return Ok(true);
			}
			if self.close_after {
				// Rather than close it right away: a reset could destroy the response before the client reads it
				self.socket.shutdown(Shutdown::Write)?;
				self.closing = true;
				self.deadline = Instant::now() + LINGER;
				continue;
			}
			let available = match recv(self.socket.as_raw_fd(), cx.buf, MsgFlags::MSG_PEEK) {
				Ok(0) => return Ok(false),
				Ok(n) => n,
				Err(Errno::EAGAIN) => return Ok(true),
				Err(Errno::EINTR) => continue,
				Err(e) => return Err(e.into()),
			};
			let consumed = match request::parse(&cx.buf[..available]) {
				Parsed::Partial if available < cx.buf.len() => return Ok(!hangup),
				Parsed::Partial | Parsed::TooManyHeaders => self.fail(Status::HeaderFieldsTooLarge),
				Parsed::Invalid => self.fail(Status::BadRequest),
				Parsed::Complete(len, request) => {
					let route = request::route(&request, self.secure, cx.https_port);
					self.close_after = !request.keep_alive || request.body;
					let close = self.close_after;
					self.body = response::respond(&mut self.out, cx.files, &request, &route, close);
					len
				}
			};
			consume(&self.socket, &mut cx.buf[..consumed])?;
			self.sent = 0;
			self.deadline = Instant::now() + IDLE;
		}
	}

	/// Answer with an error, and close. Returns how much to consume: nothing, because nothing more is read.
	fn fail(&mut self, status: Status) -> usize {
		response::error(&mut self.out, status, false, true);
		self.body = None;
		self.close_after = true;
		0
	}

	/// Send what's left of the response. Returns whether all of it is sent.
	fn flush(&mut self) -> io::Result<bool> {
		let fd = self.socket.as_raw_fd();
		while self.sent < self.out.len() {
			// So that the head shares a packet, or a TLS record, with the start of the file
			let more = match self.body {
				Some(_) => MsgFlags::from_bits_retain(nix::libc::MSG_MORE),
				None => MsgFlags::empty(),
			};
			match send(fd, &self.out[self.sent..], more | MsgFlags::MSG_NOSIGNAL) {
				Ok(n) => self.sent += n,
				Err(Errno::EAGAIN) => return Ok(false),
				Err(Errno::EINTR) => {}
				Err(e) => return Err(e.into()),
			}
			self.deadline = Instant::now() + IDLE;
		}
		if let Some(body) = &mut self.body {
			while body.offset < body.end {
				let count = (body.end - body.offset).min(CHUNK) as usize;
				match sendfile64(&self.socket, &body.file, Some(&mut body.offset), count) {
					Ok(0) => {
						return Err(io::Error::new(ErrorKind::UnexpectedEof, "the file shrank"));
					}
					Ok(_) => self.deadline = Instant::now() + IDLE,
					Err(Errno::EAGAIN) => return Ok(false),
					Err(Errno::EINTR) => {}
					Err(e) => return Err(e.into()),
				}
			}
			self.body = None;
		}
		Ok(true)
	}

	/// Discard what arrives until the client closes. Returns whether it stays open.
	fn drain(&mut self, buf: &mut [u8]) -> io::Result<bool> {
		loop {
			match recv(self.socket.as_raw_fd(), buf, MsgFlags::MSG_TRUNC) {
				Ok(0) => return Ok(false),
				Ok(_) | Err(Errno::EINTR) => {}
				Err(Errno::EAGAIN) => return Ok(true),
				Err(e) => return Err(e.into()),
			}
		}
	}
}

/// Remove `buf.len()` bytes that were peeked. TCP discards them, and kTLS copies them into `buf` (it ignores MSG_TRUNC),
/// over what was peeked there.
fn consume(socket: &Socket, buf: &mut [u8]) -> io::Result<()> {
	let mut consumed = 0;
	while consumed < buf.len() {
		match recv(
			socket.as_raw_fd(),
			&mut buf[consumed..],
			MsgFlags::MSG_TRUNC,
		) {
			Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
			Ok(n) => consumed += n,
			Err(Errno::EINTR) => {}
			Err(e) => return Err(e.into()),
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::{
		fs,
		io::{Read, Write},
		net::{TcpListener, TcpStream},
		path::PathBuf,
	};

	struct Setup {
		dir: PathBuf,
		files: Files,
		buf: Vec<u8>,
	}
	impl Setup {
		fn new(name: &str) -> Self {
			let dir =
				std::env::temp_dir().join(format!("httpd-conn-{name}-{}", std::process::id()));
			let _ = fs::remove_dir_all(&dir);
			fs::create_dir_all(&dir).unwrap();
			fs::write(dir.join("index.html"), "hello").unwrap();
			let big: Vec<u8> = (0..4 << 20).map(|i: u32| (i * 7 % 251) as u8).collect();
			fs::write(dir.join("big.bin"), &big).unwrap();
			let files = Files::new(&dir).unwrap();
			Self {
				dir,
				files,
				buf: vec![0; 8192],
			}
		}
		fn cx(&mut self) -> Context<'_> {
			Context {
				files: &self.files,
				buf: &mut self.buf,
				https_port: 443,
			}
		}
	}
	impl Drop for Setup {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.dir);
		}
	}

	/// A connection, as accepted, and the client's end
	fn pair(secure: bool) -> (Connection, TcpStream) {
		let listener = TcpListener::bind("[::1]:0").unwrap();
		let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
		let (server, _) = listener.accept().unwrap();
		server.set_nonblocking(true).unwrap();
		(Connection::new(Socket::from(server), secure), client)
	}

	/// Advance until what the client read is `done`, or the connection closes
	fn exchange(
		conn: &mut Connection,
		setup: &mut Setup,
		client: &mut TcpStream,
		done: impl Fn(&[u8]) -> bool,
	) -> (Vec<u8>, bool) {
		client.set_nonblocking(true).unwrap();
		let mut received = Vec::new();
		let mut open = true;
		let mut chunk = vec![0; 1 << 16];
		while !done(&received) {
			if open {
				open = conn.advance(&mut setup.cx(), false).unwrap();
			}
			match client.read(&mut chunk) {
				Ok(0) => break,
				Ok(n) => received.extend_from_slice(&chunk[..n]),
				Err(e) if e.kind() == ErrorKind::WouldBlock => {}
				Err(e) => panic!("{e}"),
			}
		}
		(received, open)
	}

	fn split(response: &[u8]) -> (String, &[u8]) {
		let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
		(
			String::from_utf8(response[..end].to_vec()).unwrap(),
			&response[end..],
		)
	}

	#[test]
	fn pipelined_and_large() {
		let mut setup = Setup::new("pipelined");
		let (mut conn, mut client) = pair(true);
		client
			.write_all(
				b"GET / HTTP/1.1\r\n\r\nGET /big.bin HTTP/1.1\r\n\r\nHEAD / HTTP/1.1\r\n\r\n",
			)
			.unwrap();
		let big = fs::read(setup.dir.join("big.bin")).unwrap();
		let heads = |r: &[u8]| r.windows(4).filter(|w| w == b"\r\n\r\n").count();
		// The last head ends the response, but the file could have some of those too
		let done = |r: &[u8]| r.len() > big.len() && heads(r) >= 3 && r.ends_with(b"\r\n\r\n");
		let (received, open) = exchange(&mut conn, &mut setup, &mut client, done);
		assert!(open);
		let (head, rest) = split(&received);
		assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && rest.starts_with(b"hello"));
		let (head, rest) = split(&rest[5..]);
		assert!(head.contains("Content-Length: 4194304\r\n"), "{head}");
		assert!(rest.len() >= big.len() && rest[..big.len()] == big[..]);
		let (head, rest) = split(&rest[big.len()..]);
		assert!(
			head.contains("Content-Length: 5\r\n") && rest.is_empty(),
			"{head}"
		);
	}

	#[test]
	fn partial_then_complete() {
		let mut setup = Setup::new("partial");
		let (mut conn, mut client) = pair(true);
		client.write_all(b"GET / HTTP/1.1\r\nHo").unwrap();
		assert!(conn.advance(&mut setup.cx(), false).unwrap());
		client.write_all(b"st: a\r\n\r\n").unwrap();
		let (received, _) = exchange(&mut conn, &mut setup, &mut client, |r| {
			r.ends_with(b"hello")
		});
		assert!(received.starts_with(b"HTTP/1.1 200 OK\r\n"));
	}

	#[test]
	fn closes() {
		let mut setup = Setup::new("closes");
		for (request, status) in [
			(&b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n"[..], "200"),
			(b"GET / HTTP/1.0\r\n\r\n", "200"),
			(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody", "405"),
			(b"\x16\x03\x01\x00\x10", "400"),
			(&[b'G'; 9000], "431"),
		] {
			let (mut conn, mut client) = pair(true);
			client.write_all(request).unwrap();
			let (received, _) = exchange(&mut conn, &mut setup, &mut client, |_| false);
			let (head, _) = split(&received);
			assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
			assert!(head.contains("Connection: close\r\n"), "{head}");
			// The client saw our FIN, and once it closes, so do we
			drop(client);
			std::thread::sleep(Duration::from_millis(20));
			assert!(!conn.advance(&mut setup.cx(), true).unwrap());
		}
	}

	#[test]
	fn redirects_plain() {
		let mut setup = Setup::new("plain");
		let (mut conn, mut client) = pair(false);
		client
			.write_all(b"GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n")
			.unwrap();
		let (received, open) = exchange(&mut conn, &mut setup, &mut client, |r| {
			r.ends_with(b"\r\n\r\n")
		});
		let (head, _) = split(&received);
		assert!(
			head.contains("\r\nLocation: https://a.example/x\r\n") && open,
			"{head}"
		);
	}
}
