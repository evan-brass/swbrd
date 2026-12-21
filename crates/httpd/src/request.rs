//! Reading a request's head, and deciding how to answer it

use std::time::SystemTime;

use crate::response::Status;

/// The most headers that a request may have
const MAX_HEADERS: usize = 64;
/// Served over plain HTTP too, so that certbot can renew the certificate (`--webroot`)
const ACME: &str = "/.well-known/acme-challenge/";

#[derive(Debug, PartialEq, Eq)]
pub struct Request<'a> {
	pub method: &'a str,
	/// As it was sent: the path, then maybe a query
	pub target: &'a str,
	pub host: Option<&'a str>,
	pub keep_alive: bool,
	/// Whether a body follows. We don't read those, so the connection is closed after the response.
	pub body: bool,
	pub if_modified_since: Option<SystemTime>,
}
impl Request<'_> {
	pub fn head(&self) -> bool {
		self.method == "HEAD"
	}
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed<'a> {
	/// The head isn't complete yet
	Partial,
	Invalid,
	/// More headers than we take
	TooManyHeaders,
	/// The request, and how long its head is
	Complete(usize, Request<'a>),
}

pub fn parse(buf: &[u8]) -> Parsed<'_> {
	let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
	let mut parsed = httparse::Request::new(&mut headers);
	let len = match parsed.parse(buf) {
		Ok(httparse::Status::Complete(len)) => len,
		Ok(httparse::Status::Partial) => return Parsed::Partial,
		Err(httparse::Error::TooManyHeaders) => return Parsed::TooManyHeaders,
		Err(_) => return Parsed::Invalid,
	};
	let (Some(method), Some(target), Some(version)) = (parsed.method, parsed.path, parsed.version)
	else {
		return Parsed::Invalid;
	};
	let mut request = Request {
		method,
		target,
		host: None,
		// HTTP/1.0 clients may ask for it, but we don't bother
		keep_alive: version == 1,
		body: false,
		if_modified_since: None,
	};
	for header in parsed.headers.iter() {
		let Ok(value) = str::from_utf8(header.value) else {
			continue;
		};
		let name = header.name;
		if name.eq_ignore_ascii_case("host") {
			if request.host.replace(value.trim()).is_some() {
				return Parsed::Invalid;
			}
		} else if name.eq_ignore_ascii_case("connection") {
			let close = value
				.split(',')
				.any(|token| token.trim().eq_ignore_ascii_case("close"));
			request.keep_alive &= !close;
		} else if name.eq_ignore_ascii_case("content-length") {
			match value.trim().parse::<u64>() {
				Ok(length) => request.body |= length > 0,
				Err(_) => return Parsed::Invalid,
			}
		} else if name.eq_ignore_ascii_case("transfer-encoding") {
			request.body = true;
		} else if name.eq_ignore_ascii_case("if-modified-since") {
			request.if_modified_since = httpdate::parse_http_date(value.trim()).ok();
		}
	}
	Parsed::Complete(len, request)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Route<'a> {
	/// A file under the root
	File {
		/// Relative to the root, decoded
		path: Vec<u8>,
		/// As it was sent, without the query
		target: &'a str,
		/// Empty, or starting with "?"
		query: &'a str,
	},
	Redirect(String),
	Error(Status),
}

/// Decide how to answer. `secure` is whether it came over TLS.
pub fn route<'a>(request: &Request<'a>, secure: bool, https_port: u16) -> Route<'a> {
	let target = request.target;
	let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
	if !path.starts_with('/') {
		return Route::Error(Status::BadRequest);
	}
	let readable = matches!(request.method, "GET" | "HEAD");
	if !secure && !(readable && path.starts_with(ACME)) {
		let Some(host) = request.host.and_then(hostname) else {
			return Route::Error(Status::BadRequest);
		};
		let port = match https_port {
			443 => String::new(),
			port => format!(":{port}"),
		};
		return Route::Redirect(format!("https://{host}{port}{target}"));
	}
	if !readable {
		return Route::Error(Status::MethodNotAllowed);
	}
	match decode(path) {
		Ok(decoded) => Route::File {
			path: decoded,
			target: path,
			query,
		},
		Err(status) => Route::Error(status),
	}
}

/// The host without its port, if it looks like a domain or an IP address
fn hostname(host: &str) -> Option<&str> {
	let name = match host.strip_prefix('[') {
		Some(rest) => &host[..rest.find(']')? + 2],
		None => host.split(':').next()?,
	};
	let valid = |b: u8| b.is_ascii_alphanumeric() || b"-.[]:".contains(&b);
	(!name.is_empty() && name.bytes().all(valid)).then_some(name)
}

/// Turn a request's path into one relative to the root. Directories mean their index.html.
fn decode(path: &str) -> Result<Vec<u8>, Status> {
	let mut decoded = Vec::with_capacity(path.len() + "index.html".len());
	let mut bytes = path.trim_start_matches('/').bytes();
	while let Some(b) = bytes.next() {
		decoded.push(match b {
			b'%' => {
				let hex = [bytes.next(), bytes.next()];
				let hex = hex.map(|d| d.and_then(|d| (d as char).to_digit(16)));
				let [Some(high), Some(low)] = hex else {
					return Err(Status::BadRequest);
				};
				(high * 16 + low) as u8
			}
			b => b,
		});
	}
	if decoded.contains(&0) {
		return Err(Status::BadRequest);
	}
	// openat2 would refuse to leave the root anyway
	if decoded
		.split(|&b| b == b'/')
		.any(|segment| segment == b"..")
	{
		return Err(Status::NotFound);
	}
	if decoded.is_empty() || decoded.ends_with(b"/") {
		decoded.extend_from_slice(b"index.html");
	}
	Ok(decoded)
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::time::{Duration, UNIX_EPOCH};

	fn complete(raw: &str) -> Request<'_> {
		match parse(raw.as_bytes()) {
			Parsed::Complete(len, request) => {
				assert_eq!(len, raw.len());
				request
			}
			other => panic!("{raw:?}: {other:?}"),
		}
	}

	#[test]
	fn parses() {
		let r = complete("GET /a?b HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assert_eq!(
			(r.method, r.target, r.host),
			("GET", "/a?b", Some("example.com"))
		);
		assert!(r.keep_alive && !r.body && r.if_modified_since.is_none());

		let r = complete("GET / HTTP/1.1\r\nConnection: keep-alive, Close\r\n\r\n");
		assert!(!r.keep_alive);
		assert!(!complete("GET / HTTP/1.0\r\n\r\n").keep_alive);
		assert!(complete("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n").body);
		assert!(!complete("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n").body);
		assert!(complete("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").body);

		let r =
			complete("GET / HTTP/1.1\r\nIf-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n");
		let since = UNIX_EPOCH + Duration::from_secs(784111777);
		assert_eq!(r.if_modified_since, Some(since));

		// Pipelined: only the first counts
		let raw = b"GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\n";
		assert!(matches!(
			parse(raw),
			Parsed::Complete(19, Request { target: "/1", .. })
		));

		assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: a\r\n"), Parsed::Partial);
		let many = format!(
			"GET / HTTP/1.1\r\n{}\r\n",
			"X: y\r\n".repeat(MAX_HEADERS + 1)
		);
		assert_eq!(parse(many.as_bytes()), Parsed::TooManyHeaders);
		assert_eq!(parse(b""), Parsed::Partial);
		for bad in [
			"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
			"GET / HTTP/1.1\r\nContent-Length: x\r\n\r\n",
			"GET /\x01 HTTP/1.1\r\n\r\n",
			"\x16\x03\x01\x02\x00",
		] {
			assert_eq!(parse(bad.as_bytes()), Parsed::Invalid, "{bad:?}");
		}
	}

	fn route_of(raw: &str, secure: bool, https_port: u16) -> Route<'_> {
		route(&complete(raw), secure, https_port)
	}

	#[test]
	fn redirects_plain() {
		for (host, https_port, location) in [
			("a.example", 443, "https://a.example/x?y"),
			("a.example:80", 443, "https://a.example/x?y"),
			("a.example:8080", 8443, "https://a.example:8443/x?y"),
			("[::1]:8080", 443, "https://[::1]/x?y"),
			("[::1]", 8443, "https://[::1]:8443/x?y"),
		] {
			let raw = format!("GET /x?y HTTP/1.1\r\nHost: {host}\r\n\r\n");
			let expected = Route::Redirect(location.into());
			assert_eq!(route_of(&raw, false, https_port), expected, "{host}");
		}
		let raw = "POST /x?y HTTP/1.1\r\nHost: a\r\n\r\n";
		assert_eq!(
			route_of(raw, false, 443),
			Route::Redirect("https://a/x?y".into())
		);
		for host in ["", "a/b", "a b", "[::1", "a\"b"] {
			let raw = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
			assert_eq!(
				route_of(&raw, false, 443),
				Route::Error(Status::BadRequest),
				"{host}"
			);
		}
		let raw = "GET / HTTP/1.1\r\n\r\n";
		assert_eq!(route_of(raw, false, 443), Route::Error(Status::BadRequest));
	}

	#[test]
	fn serves_acme_plain() {
		let raw = "GET /.well-known/acme-challenge/abc HTTP/1.1\r\n\r\n";
		let Route::File { path, .. } = route_of(raw, false, 443) else {
			panic!()
		};
		assert_eq!(path, b".well-known/acme-challenge/abc");
		let raw = "POST /.well-known/acme-challenge/abc HTTP/1.1\r\nHost: a\r\n\r\n";
		assert!(matches!(route_of(raw, false, 443), Route::Redirect(_)));
	}

	#[test]
	fn routes_secure() {
		for (target, expected, query) in [
			("/", "index.html", ""),
			("/?q", "index.html", "?q"),
			("/a/b.css", "a/b.css", ""),
			("/a/", "a/index.html", ""),
			("//a", "a", ""),
			("/a%20b%2fc?x=%00", "a b/c", "?x=%00"),
			("/./a", "./a", ""),
			("/a..b", "a..b", ""),
		] {
			let raw = format!("GET {target} HTTP/1.1\r\n\r\n");
			let request = complete(&raw);
			let Route::File { path, query: q, .. } = route(&request, true, 443) else {
				panic!("{target}")
			};
			assert_eq!((&path[..], q), (expected.as_bytes(), query), "{target}");
		}
		for (target, status) in [
			("/../etc/passwd", Status::NotFound),
			("/a/..", Status::NotFound),
			("/a/%2e%2e/%2E%2E/b", Status::NotFound),
			("/a%2f..%2fb", Status::NotFound),
			("/a%00", Status::BadRequest),
			("/a%2", Status::BadRequest),
			("/a%zz", Status::BadRequest),
			("*", Status::BadRequest),
			("http://a/b", Status::BadRequest),
		] {
			let raw = format!("GET {target} HTTP/1.1\r\n\r\n");
			assert_eq!(route_of(&raw, true, 443), Route::Error(status), "{target}");
		}
		let raw = "POST / HTTP/1.1\r\n\r\n";
		assert_eq!(
			route_of(raw, true, 443),
			Route::Error(Status::MethodNotAllowed)
		);
		let raw = "HEAD / HTTP/1.1\r\n\r\n";
		assert!(matches!(route_of(raw, true, 443), Route::File { .. }));
	}
}
