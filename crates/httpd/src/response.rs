//! Finding the file, and writing the head of the response

use std::{
	ffi::OsStr,
	fs::{File, Metadata},
	io::{self, Write},
	os::unix::ffi::OsStrExt,
	path::Path,
	time::{SystemTime, UNIX_EPOCH},
};

use nix::{
	errno::Errno,
	fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2},
	sys::stat::Mode,
};
use std::os::fd::OwnedFd;
use tracing::warn;

use crate::request::{Request, Route};

/// nginx's `expires 3d`
const CACHE_CONTROL: &str = "public, max-age=259200";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
	Ok,
	MovedPermanently,
	NotModified,
	BadRequest,
	NotFound,
	MethodNotAllowed,
	HeaderFieldsTooLarge,
	InternalServerError,
}
impl Status {
	fn line(self) -> &'static str {
		match self {
			Self::Ok => "200 OK",
			Self::MovedPermanently => "301 Moved Permanently",
			Self::NotModified => "304 Not Modified",
			Self::BadRequest => "400 Bad Request",
			Self::NotFound => "404 Not Found",
			Self::MethodNotAllowed => "405 Method Not Allowed",
			Self::HeaderFieldsTooLarge => "431 Request Header Fields Too Large",
			Self::InternalServerError => "500 Internal Server Error",
		}
	}
}

/// What follows the head: part of a file
#[derive(Debug)]
pub struct Body {
	pub file: File,
	pub offset: i64,
	pub end: i64,
}

#[derive(Debug)]
enum Found {
	File(File, Metadata),
	Directory,
	/// Anything else, such as a device or a FIFO
	Other,
}

/// The files we serve: nothing outside the root can be opened, whatever the path or the symlinks in it
pub struct Files {
	root: OwnedFd,
}
impl Files {
	pub fn new(root: &Path) -> io::Result<Self> {
		let flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
		Ok(Self {
			root: open(root, flags, Mode::empty())?,
		})
	}

	fn find(&self, path: &[u8]) -> Result<Found, Status> {
		// Non-blocking, because opening a FIFO would wait for a writer
		let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOCTTY | OFlag::O_NONBLOCK;
		let resolve = ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_MAGICLINKS;
		let how = OpenHow::new().flags(flags).resolve(resolve);
		let file = match openat2(&self.root, OsStr::from_bytes(path), how) {
			Ok(fd) => File::from(fd),
			Err(
				Errno::ENOENT
				| Errno::ENOTDIR
				| Errno::EXDEV
				| Errno::ELOOP
				| Errno::EACCES
				| Errno::EPERM
				| Errno::ENAMETOOLONG
				| Errno::ENXIO,
			) => return Err(Status::NotFound),
			Err(e) => {
				warn!("Failed to open {:?}: {e}", OsStr::from_bytes(path));
				return Err(Status::InternalServerError);
			}
		};
		let metadata = file.metadata().map_err(|e| {
			warn!("Failed to stat {:?}: {e}", OsStr::from_bytes(path));
			Status::InternalServerError
		})?;
		Ok(if metadata.is_file() {
			Found::File(file, metadata)
		} else if metadata.is_dir() {
			Found::Directory
		} else {
			Found::Other
		})
	}
}

/// Write the head of the response into `out`, and return the file that follows it, if any. `close` is whether the
/// connection is closed after it.
pub fn respond(
	out: &mut Vec<u8>,
	files: &Files,
	request: &Request,
	route: &Route,
	close: bool,
) -> Option<Body> {
	out.clear();
	let head = request.head();
	let (path, target, query) = match route {
		Route::Redirect(location) => {
			redirect(out, location, close);
			return None;
		}
		Route::Error(status) => {
			error(out, *status, head, close);
			return None;
		}
		Route::File {
			path,
			target,
			query,
		} => (path, target, query),
	};
	let (file, metadata) = match files.find(path) {
		Ok(Found::File(file, metadata)) => (file, metadata),
		Ok(Found::Directory) if !target.ends_with('/') => {
			redirect(out, &format!("{target}/{query}"), close);
			return None;
		}
		Ok(Found::Directory | Found::Other) => {
			error(out, Status::NotFound, head, close);
			return None;
		}
		Err(status) => {
			error(out, status, head, close);
			return None;
		}
	};
	let modified = metadata.modified().ok();
	// HTTP dates are in whole seconds
	let unchanged = match (modified, request.if_modified_since) {
		(Some(modified), Some(since)) => seconds(modified) <= seconds(since),
		_ => false,
	};
	let status = if unchanged {
		Status::NotModified
	} else {
		Status::Ok
	};
	start(out, status, close);
	if let Some(modified) = modified {
		let _ = write!(
			out,
			"Last-Modified: {}\r\n",
			httpdate::fmt_http_date(modified)
		);
	}
	let _ = write!(out, "Cache-Control: {CACHE_CONTROL}\r\n");
	if unchanged {
		out.extend_from_slice(b"\r\n");
		return None;
	}
	let length = metadata.len();
	let _ = write!(
		out,
		"Content-Type: {}\r\nContent-Length: {length}\r\n\r\n",
		content_type(path)
	);
	(!head && length > 0).then(|| Body {
		file,
		offset: 0,
		end: length as i64,
	})
}

/// An error, with a short explanation for people
pub fn error(out: &mut Vec<u8>, status: Status, head: bool, close: bool) {
	out.clear();
	start(out, status, close);
	if status == Status::MethodNotAllowed {
		out.extend_from_slice(b"Allow: GET, HEAD\r\n");
	}
	let body = status.line();
	let _ = write!(
		out,
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
		body.len() + 1
	);
	if !head {
		let _ = writeln!(out, "{body}");
	}
}

fn redirect(out: &mut Vec<u8>, location: &str, close: bool) {
	start(out, Status::MovedPermanently, close);
	let _ = write!(out, "Location: {location}\r\nContent-Length: 0\r\n\r\n");
}

/// The status line, and the headers that every response has
fn start(out: &mut Vec<u8>, status: Status, close: bool) {
	let date = httpdate::fmt_http_date(SystemTime::now());
	let _ = write!(out, "HTTP/1.1 {}\r\nDate: {date}\r\n", status.line());
	if close {
		out.extend_from_slice(b"Connection: close\r\n");
	}
}

fn seconds(time: SystemTime) -> u64 {
	time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn content_type(path: &[u8]) -> &'static str {
	let extension = path
		.rsplit(|&b| b == b'.')
		.next()
		.filter(|e| e.len() < path.len());
	let extension = extension.map(|e| e.to_ascii_lowercase());
	match extension.as_deref() {
		Some(b"html" | b"htm") => "text/html; charset=utf-8",
		Some(b"css") => "text/css; charset=utf-8",
		Some(b"js" | b"mjs") => "text/javascript; charset=utf-8",
		Some(b"json" | b"map") => "application/json",
		Some(b"txt") => "text/plain; charset=utf-8",
		Some(b"xml") => "application/xml",
		Some(b"svg") => "image/svg+xml",
		Some(b"png") => "image/png",
		Some(b"jpg" | b"jpeg") => "image/jpeg",
		Some(b"gif") => "image/gif",
		Some(b"webp") => "image/webp",
		Some(b"avif") => "image/avif",
		Some(b"ico") => "image/x-icon",
		Some(b"woff2") => "font/woff2",
		Some(b"wasm") => "application/wasm",
		Some(b"pdf") => "application/pdf",
		_ => "application/octet-stream",
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::request::{Parsed, parse, route};
	use std::{fs, os::unix::fs::symlink, path::PathBuf, time::Duration};

	/// A root with some files in it, removed afterwards
	struct Root(PathBuf);
	impl Root {
		fn new(name: &str) -> Self {
			let dir =
				std::env::temp_dir().join(format!("httpd-test-{name}-{}", std::process::id()));
			let _ = fs::remove_dir_all(&dir);
			fs::create_dir_all(dir.join("www/sub")).unwrap();
			fs::write(dir.join("secret"), "secret").unwrap();
			fs::write(dir.join("www/index.html"), "<p>hi").unwrap();
			fs::write(dir.join("www/sub/a.css"), "p{}").unwrap();
			fs::write(dir.join("www/empty.txt"), "").unwrap();
			symlink("index.html", dir.join("www/inside")).unwrap();
			symlink("../secret", dir.join("www/outside")).unwrap();
			symlink("/etc/passwd", dir.join("www/absolute")).unwrap();
			Self(dir)
		}
	}
	impl Drop for Root {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.0);
		}
	}

	/// The head and the body that a request gets
	fn get(files: &Files, raw: &str) -> (String, Option<Body>) {
		let Parsed::Complete(_, request) = parse(raw.as_bytes()) else {
			panic!("{raw}")
		};
		let route = route(&request, true, 443);
		let mut out = Vec::new();
		let body = respond(&mut out, files, &request, &route, !request.keep_alive);
		(String::from_utf8(out).unwrap(), body)
	}

	fn status(files: &Files, target: &str) -> String {
		let (head, _) = get(files, &format!("GET {target} HTTP/1.1\r\n\r\n"));
		head.lines().next().unwrap().to_owned()
	}

	#[test]
	fn finds_files() {
		let root = Root::new("finds");
		let files = Files::new(&root.0.join("www")).unwrap();
		let (head, body) = get(&files, "GET / HTTP/1.1\r\n\r\n");
		assert!(head.starts_with("HTTP/1.1 200 OK\r\nDate: "), "{head}");
		assert!(
			head.contains("\r\nContent-Type: text/html; charset=utf-8\r\n"),
			"{head}"
		);
		assert!(head.contains("\r\nContent-Length: 5\r\n"), "{head}");
		assert!(head.contains("\r\nLast-Modified: "), "{head}");
		assert!(!head.contains("Connection: close"), "{head}");
		assert!(head.ends_with("\r\n\r\n"));
		let body = body.unwrap();
		assert_eq!((body.offset, body.end), (0, 5));

		let (head, body) = get(
			&files,
			"HEAD /sub/a.css HTTP/1.1\r\nConnection: close\r\n\r\n",
		);
		assert!(head.contains("Content-Type: text/css") && head.contains("Content-Length: 3\r\n"));
		assert!(head.contains("\r\nConnection: close\r\n") && body.is_none());

		let (head, body) = get(&files, "GET /empty.txt HTTP/1.1\r\n\r\n");
		assert!(head.contains("Content-Length: 0\r\n") && body.is_none());

		assert_eq!(status(&files, "/inside"), "HTTP/1.1 200 OK");
		for missing in [
			"/nothing",
			"/sub/",
			"/outside",
			"/absolute",
			"/index.html/x",
			"/../secret",
		] {
			assert_eq!(
				status(&files, missing),
				"HTTP/1.1 404 Not Found",
				"{missing}"
			);
		}
	}

	#[test]
	fn redirects_directories() {
		let root = Root::new("dirs");
		let files = Files::new(&root.0.join("www")).unwrap();
		let (head, body) = get(&files, "GET /sub?x HTTP/1.1\r\n\r\n");
		assert!(
			head.starts_with("HTTP/1.1 301 Moved Permanently\r\n"),
			"{head}"
		);
		assert!(
			head.contains("\r\nLocation: /sub/?x\r\nContent-Length: 0\r\n\r\n"),
			"{head}"
		);
		assert!(body.is_none());
	}

	#[test]
	fn not_modified() {
		let root = Root::new("ims");
		let files = Files::new(&root.0.join("www")).unwrap();
		let modified = fs::metadata(root.0.join("www/index.html"))
			.unwrap()
			.modified()
			.unwrap();
		for (since, expected) in [
			(modified, "304"),
			(modified + Duration::from_secs(60), "304"),
			(modified - Duration::from_secs(1), "200"),
		] {
			let date = httpdate::fmt_http_date(since);
			let (head, body) = get(
				&files,
				&format!("GET / HTTP/1.1\r\nIf-Modified-Since: {date}\r\n\r\n"),
			);
			assert!(head.starts_with(&format!("HTTP/1.1 {expected} ")), "{head}");
			assert_eq!(body.is_some(), expected == "200");
			assert_eq!(head.contains("Content-Length"), expected == "200");
		}
	}

	#[test]
	fn errors() {
		let mut out = Vec::new();
		error(&mut out, Status::MethodNotAllowed, false, true);
		let text = String::from_utf8(out.clone()).unwrap();
		assert!(text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
		assert!(text.contains("\r\nConnection: close\r\nAllow: GET, HEAD\r\n"));
		assert!(
			text.ends_with("\r\nContent-Length: 23\r\n\r\n405 Method Not Allowed\n"),
			"{text}"
		);
		error(&mut out, Status::NotFound, true, false);
		assert!(
			String::from_utf8(out)
				.unwrap()
				.ends_with("Content-Length: 14\r\n\r\n")
		);
	}

	#[test]
	fn content_types() {
		assert_eq!(content_type(b"a/b.HTML"), "text/html; charset=utf-8");
		assert_eq!(content_type(b"x.tar.gz"), "application/octet-stream");
		assert_eq!(content_type(b"png"), "application/octet-stream");
		assert_eq!(content_type(b"a.wasm"), "application/wasm");
	}
}
