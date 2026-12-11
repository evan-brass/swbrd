use std::{
	fmt,
	io::{ErrorKind, IoSlice, IoSliceMut, Write},
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
	os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
	process::{Command, Stdio},
	ptr::null_mut,
	str::FromStr,
};

use eyre::{OptionExt, Result, eyre};
use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
use ipnet::{Ipv4Net, Ipv6Net};
use mio::{Events, Interest, Poll, Token, unix::SourceFd};
use netlink::{
	Netlink,
	netfilter::{self, CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CtOp, Netfilter, Tuple},
	nlmsghdr,
};
use nix::{
	cmsg_space,
	errno::Errno,
	libc::{in_pktinfo, in6_pktinfo},
	sys::socket::{
		ControlMessage, ControlMessageOwned, GetSockOpt, MsgFlags, RecvMsg, SetSockOpt,
		SockaddrStorage, getpeername, recvmsg, sendmsg,
		sockopt::{Ipv4PacketInfo, Ipv6RecvPacketInfo, SndBuf},
	},
};
use sha1::Sha1;
use slab::Slab;
use socket2::{Domain, Protocol, Socket, Type};
use stun::{
	Class, Request, RequestedTransport, Stun, Txid,
	bytes::BufMut,
	errcode::{
		ClientErr,
		ErrCode::{self},
	},
	known,
	zerocopy::{FromBytes, IntoBytes, TryFromBytes, network_endian::U32, transmute},
};
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, util::SubscriberInitExt};

// ioctl to read how much data is unacked
nix::ioctl_read_bad!(ioctl_tiocoutq, nix::libc::TIOCOUTQ, std::ffi::c_int);

/// Cap on outstanding conntrack lookups. Allocates beyond this are dropped (the client will retransmit).
const MAX_PENDING: usize = 1024;

/// The local address a UDP request arrived on (IP_PKTINFO / IPV6_PKTINFO), echoed back so the response comes from the same IP
#[derive(Clone, Copy)]
enum PktInfo {
	V4(in_pktinfo),
	V6(in6_pktinfo),
}
impl PktInfo {
	fn ip(&self) -> IpAddr {
		match self {
			Self::V4(pi) => Ipv4Addr::from_bits(u32::from_be(pi.ipi_addr.s_addr)).into(),
			Self::V6(pi) => Ipv6Addr::from_octets(pi.ipi6_addr.s6_addr).into(),
		}
	}
	fn cmsg(&self) -> ControlMessage<'_> {
		match self {
			Self::V4(pi) => ControlMessage::Ipv4PacketInfo(pi),
			Self::V6(pi) => ControlMessage::Ipv6PacketInfo(pi),
		}
	}
}

/// A UDP Allocate waiting on the conntrack lookup of its pre-SNAT source address. Keyed in the slab by the netlink seq.
struct PendingAllocate {
	fd: RawFd,
	id: Txid,
	peer: SockaddrStorage,
	pktinfo: PktInfo,
	/// The reply tuple we asked conntrack about: replies that don't match it are stale
	tuple: Tuple,
	relayed: SocketAddr,
	lifetime: u32,
	authkey: Hmac<Sha1>,
}

/// Fill in a successful Allocate response (the caller appends MESSAGE-INTEGRITY)
fn allocate_success(msg: &mut Stun, mapped: SocketAddr, relayed: SocketAddr, lifetime: u32) {
	msg.clear();
	msg.typ = Request::Allocate.success().into();
	msg.append()
		.put_typ(known::XOR_MAPPED_ADDRESS)
		.put_xor_address(mapped);
	msg.append().put_typ(known::LIFETIME).put_u32(lifetime);
	msg.append()
		.put_typ(known::XOR_RELAYED_ADDRESS)
		.put_xor_address(relayed);
}

/// Send a STUN frame to `peer`, from the local address in `pktinfo` (UDP).
/// Responses that would fill more than half the send buffer are dropped. Errors mean a stream should be closed.
fn send_response(
	fd: RawFd,
	frame: &[u8],
	pktinfo: Option<&PktInfo>,
	peer: &SockaddrStorage,
) -> Result<(), Errno> {
	let buffer_size = SndBuf.get(&unsafe { BorrowedFd::borrow_raw(fd) })?;
	let mut waiting = 0;
	assert_eq!(
		unsafe { ioctl_tiocoutq(fd, &mut waiting) }?,
		0,
		"TIOCOUTQ returned non-zero"
	);
	assert!(waiting >= 0, "Negative queue consumption?");
	if waiting as usize + frame.len() > buffer_size / 2 {
		info!("Dropping response due to send queueing");
		return Ok(());
	}

	let cmsg = pktinfo.map(PktInfo::cmsg);
	let mut start = 0;
	while start < frame.len() {
		let iov = [IoSlice::new(&frame[start..])];
		match sendmsg(fd, &iov, cmsg.as_slice(), MsgFlags::empty(), Some(peer)) {
			Err(Errno::EINTR | Errno::EAGAIN) => continue,
			Err(e) => return Err(e),
			Ok(n) => start += n,
		}
	}
	Ok(())
}

/// Send a ctnetlink CT_GET for the conntrack entry whose reply direction is `tuple`, tagged with `seq`
fn conntrack_get(sock: &Netlink, buf: &mut [u8], seq: u32, tuple: &Tuple) -> std::io::Result<()> {
	let msg = netfilter::request(buf, CtOp::Get, tuple.family());
	tuple.put(msg.append().put_typ(CTA_TUPLE_REPLY));
	msg.seq.set(seq);
	sock.send_raw(msg)
}

/// Drain the netlink socket, finishing the Allocates whose conntrack lookups have completed
fn conntrack_replies(
	sock: &Netlink,
	nl_buffer: &mut [u8],
	buffer: &mut [u8],
	pending: &mut Slab<PendingAllocate>,
) -> Result<()> {
	loop {
		let received = match sock.recv(nl_buffer) {
			Ok(n) if n > nl_buffer.len() => {
				warn!("Netlink message with length {n} was truncated, skipping.");
				continue;
			}
			Ok(n) => n,
			Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
			Err(e) if e.raw_os_error() == Some(nix::libc::ENOBUFS) => {
				// Replies were dropped, so some lookups will never complete. Clients retransmit.
				warn!(
					"Netlink overrun: forgetting {} pending allocations",
					pending.len()
				);
				pending.clear();
				continue;
			}
			Err(e) => return Err(e.into()),
		};

		let mut offset = 0;
		while let Ok(nlmsg) = nlmsghdr::<Netfilter>::ref_from_bytes(&nl_buffer[offset..received]) {
			offset = offset.saturating_add(nlmsg.frame_length()).min(received);
			let key = nlmsg.seq.get() as usize;
			let Some(p) = pending.get(key) else {
				continue;
			};
			let mapped = match nlmsg.body() {
				netlink::Body::Msg(_, attrs) => {
					let orig = attrs.get(CTA_TUPLE_ORIG).and_then(Tuple::parse);
					let reply = attrs.get(CTA_TUPLE_REPLY).and_then(Tuple::parse);
					if reply.is_some_and(|r| r != p.tuple) {
						// The slot was reused after an overrun: this answers a forgotten lookup
						continue;
					}
					orig.map(|o| o.src)
				}
				netlink::Body::Error(e) => {
					warn!("Conntrack lookup for {:?} failed: {e:?}", p.tuple);
					None
				}
				b => {
					warn!("Unexpected netlink message matching our seq {b:?}");
					continue;
				}
			};
			let p = pending.remove(key);
			let Some(mapped) = mapped else {
				warn!(
					"Conntrack response for {:?} is missing its original tuple",
					p.tuple
				);
				continue;
			};

			// Rebuild the response header: the request is long gone from `buffer`
			buffer[..2].copy_from_slice(Class::from(Request::Allocate.success()).as_bytes());
			buffer[4..20].copy_from_slice(p.id.as_bytes());
			let msg = Stun::try_mut_from_bytes(buffer).expect("valid STUN header");
			allocate_success(msg, mapped, p.relayed, p.lifetime);
			msg.append().put_integrity_sha1(p.authkey);
			let frame_length = msg.frame_length();
			if let Err(e) = send_response(p.fd, &buffer[..frame_length], Some(&p.pktinfo), &p.peer)
			{
				info!("sendmsg error {e}");
			}
		}
	}
}

fn main() -> Result<()> {
	let ts = tracing_subscriber::fmt::Subscriber::builder()
		.with_env_filter(EnvFilter::from_default_env());
	SubscriberInitExt::try_init(ts)?;

	// Figure out what subnet we're supposed to assign to our vpn interface
	let net = match std::env::var("NET") {
		Err(std::env::VarError::NotPresent) => "2001:db8::3478:0:0/96".into(),
		v => v?,
	};
	let net = Ipv6Net::from_str(&net)?;
	if net.prefix_len() != 96 {
		return Err(eyre!("Your network must be a /96"));
	}
	let router = net
		.hosts()
		.nth(1)
		.ok_or_eyre("The behavior of ipnet's Ipv6AddrRange must have changed.")?;

	// Apply our firewall rules using a child nft process
	let mut nft = Command::new("/usr/sbin/nft")
		.args(["-i"])
		.stdin(Stdio::piped())
		.stderr(Stdio::inherit())
		.stdout(Stdio::inherit())
		.spawn()?;
	let mut rules = nft.stdin.take().ok_or_eyre("Where's the nft stdin?")?;
	// TODO: Might want to move this later in the program so that we don't trample anything else running on :3478 before we bind the socket...
	rules.write_all(include_bytes!("../rules.nft"))?;

	// Enable ipv6 forwarding
	std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")?;

	// Setup async
	let mut events = Events::with_capacity(256);
	let mut poll = Poll::new()?;

	// Create our vpn interface
	let tun = tun_rs::DeviceBuilder::new()
		.ipv6(router, net.netmask())
		.enable(false)
		.build_sync()?;

	// Netlink socket to query conntrack
	let sock_netlink = Netlink::new(nix::libc::NETLINK_NETFILTER)?;
	sock_netlink.set_nonblocking(true)?;
	let mut pending = Slab::<PendingAllocate>::with_capacity(MAX_PENDING);

	// 0.0.0.0:8743/udp, 0.0.0.0:3478/udp, [::]:3478/udp?v6-only, [::]:3478/tcp
	let sock_stateless = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
	let sock_nat4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
	let sock_nat6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
	let sock_stream = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;

	// For tcp streams we map their fd into 0.0.0.0/8
	let fd_net = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 8).unwrap();
	// We need to mask out all our currently open file descriptors so that they aren't publicly reachable/writable...
	// This isn't doing that, it is just guessing that we've used all the fds from 0-sock_stream.
	let fd_net_bottom = [&sock_stateless, &sock_nat4, &sock_nat6, &sock_stream]
		.map(|s| s.as_raw_fd() as u32 + 1)
		.into_iter()
		.max()
		.unwrap();
	let fd_net_hosts = fd_net_bottom..=fd_net.hostmask().to_bits();

	sock_nat4.set_reuse_port(true)?;
	sock_nat6.set_reuse_port(true)?;
	sock_nat6.set_only_v6(true)?;
	sock_stream.set_only_v6(false)?;
	sock_stream.set_reuse_address(true)?;
	sock_stream.set_reuse_port(true)?;

	Ipv4PacketInfo.set(&sock_stateless, &true)?;
	Ipv4PacketInfo.set(&sock_nat4, &true)?;
	Ipv6RecvPacketInfo.set(&sock_nat6, &true)?; // Hopefully with dual-stack this also includes ipv4 packets?

	sock_stateless.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8743).into())?;
	sock_nat4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3478).into())?;
	sock_nat6.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3478, 0, 0).into())?;
	sock_stream.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 3478, 0, 0).into())?;

	tun.set_nonblocking(true)?;
	sock_stateless.set_nonblocking(true)?;
	sock_nat4.set_nonblocking(true)?;
	sock_nat6.set_nonblocking(true)?;
	sock_stream.set_nonblocking(true)?;

	sock_stream.listen(10)?;

	fn register(poll: &Poll, fd: RawFd) -> Result<()> {
		let token = Token(fd as usize);
		poll.registry()
			.register(&mut SourceFd(&fd), token, Interest::READABLE)?;
		Ok(())
	}
	register(&poll, sock_netlink.as_raw_fd())?;
	let netlink_token = Token(sock_netlink.as_raw_fd() as usize);
	register(&poll, tun.as_raw_fd())?;
	let tun_token = Token(tun.as_raw_fd() as usize);
	register(&poll, sock_stateless.as_raw_fd())?;
	register(&poll, sock_nat4.as_raw_fd())?;
	register(&poll, sock_nat6.as_raw_fd())?;
	register(&poll, sock_stream.as_raw_fd())?;
	let accept_token = Token(sock_stream.as_raw_fd() as usize);

	let mut buffer = vec![0; 65536].into_boxed_slice();
	let mut nl_buffer = vec![0; 1024].into_boxed_slice();

	loop {
		let mut do_accept = false;
		'event: for e in events.into_iter() {
			if e.token() == tun_token {
				todo!("{e:?}")
			}
			if e.token() == accept_token {
				do_accept = true;
				continue;
			}
			if e.token() == netlink_token {
				conntrack_replies(&sock_netlink, &mut nl_buffer, &mut buffer, &mut pending)?;
				continue;
			}
			let fd = e.token().0 as RawFd;
			let is_tcp = fd_net_hosts.contains(&(fd as u32));

			let mut do_dispose = e.is_error() || e.is_read_closed() || e.is_write_closed();
			loop {
				// SAFETY: Always perform at least one syscall to check for closed sockets (EBADF) before double closing in do_dispose
				let mut iov = [IoSliceMut::new(&mut buffer)];
				// Responses have to come from the same IP that the request was sent to
				let mut control = cmsg_space!(in6_pktinfo, in_pktinfo);
				let received_msg = match recvmsg::<SockaddrStorage>(
					fd,
					&mut iov,
					Some(&mut control),
					if is_tcp {
						MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK
					} else {
						MsgFlags::MSG_DONTWAIT
					},
				) {
					// SAFETY: Detect already closed sockets
					Err(Errno::EBADF) => continue 'event,
					Err(Errno::EWOULDBLOCK) => break,
					Err(_) => {
						if is_tcp {
							do_dispose = true;
						}
						break;
					}
					// If there's less than 20 bytes read don't even try to read it as STUN
					// Otherwise, bad data in the buffer from a previous read could close unrelated tcp streams.
					// This isn't a problem for UDP since those are always complete/error
					// TODO: I don't really know in what situation address would be None...
					Ok(RecvMsg { bytes: ..20, .. }) | Ok(RecvMsg { address: None, .. }) => {
						// Partially received TCP -> wait, UDP -> skip/drop
						if is_tcp && !do_dispose {
							continue;
						} else {
							break;
						}
					}
					Ok(v) => v,
				};
				let RecvMsg {
					bytes: available,
					address,
					flags: _, // TODO: Do I need this?
					..
				} = received_msg;

				// For UDP clients, send the response via the same local IP they used to contact us
				let is_stateless = fd == sock_stateless.as_raw_fd();
				let local_port = if is_stateless { 8743 } else { 3478 };
				let pktinfo = received_msg.cmsgs()?.find_map(|cmsg| match cmsg {
					ControlMessageOwned::Ipv4PacketInfo(pi) => Some(PktInfo::V4(pi)),
					ControlMessageOwned::Ipv6PacketInfo(pi) => Some(PktInfo::V6(pi)),
					_ => {
						warn!("Unused control message {cmsg:?}");
						None
					}
				});
				let receiver = pktinfo.map(|pi| SocketAddr::new(pi.ip(), local_port));

				// Reconstitute the peer address
				let address = address.unwrap();
				let sender = if is_tcp {
					getpeername::<SockaddrStorage>(fd)
						.ok()
						.as_ref()
						.and_then(SockaddrStorage::as_sockaddr_in6)
						.cloned()
						.map(Into::into)
						.map(SocketAddr::V6)
				} else {
					Option::xor(
						address
							.as_sockaddr_in()
							.cloned()
							.map(Into::into)
							.map(SocketAddr::V4),
						address
							.as_sockaddr_in6()
							.cloned()
							.map(Into::into)
							.map(SocketAddr::V6),
					)
				};

				let buffer_length = buffer.len();
				let msg = match Stun::try_mut_from_bytes(&mut buffer) {
					Err(stun::zerocopy::ConvertError::Validity(v)) => {
						info!("Stun message invalid {v} closing");
						do_dispose = true;
						break;
					}
					Err(e) => panic!("{e:?}"),
					Ok(v) => v,
				};

				let frame_length = msg.frame_length();
				// Frames which exceed our buffer
				if frame_length > buffer_length {
					do_dispose = true;
					if is_tcp { break } else { continue }
				}
				// Frames which are not fully received
				if frame_length > available {
					// Partially received TCP -> wait, UDP -> skip/drop
					if is_tcp { break } else { continue }
				}
				// Consume the frame
				if is_tcp {
					let mut remaining = frame_length;
					while remaining > 0 {
						let ret = unsafe {
							nix::libc::recv(fd, null_mut(), remaining, MsgFlags::MSG_TRUNC.bits())
						};
						remaining =
							remaining.saturating_sub(Errno::result(ret).map(|r| r as usize)?);
					}
				}

				info!("STUN: {fd} {:?} {:?} {sender:?}", msg.typ, msg.id);
				let Class::Req(method) = msg.typ else {
					info!("Dropping non-request message");
					continue;
				};
				if method == Request::Recv {
					continue;
				}

				let Some(sender) = sender else {
					warn!("Failed to reconstitute sender for {fd} {address}");
					continue;
				};
				let relayed_ip = net.network()
					| if is_tcp {
						Ipv6Addr::from_octets(transmute!([
							[0; 4],
							[0; 4],
							[0; 4],
							u32::to_be_bytes(fd as u32)
						]))
					} else {
						net.hostmask()
							& match sender.ip() {
								IpAddr::V4(v4) => v4.to_ipv6_mapped(),
								IpAddr::V6(v6) => v6,
							}
					};

				// Message handling state (updated while parsing attributes)
				let mut error: Option<(ErrCode, String)> = None;
				let mut unknown_attributes = Vec::new();
				let mut authkey: Option<Hmac<Sha1>> = None;
				let mut integrity = false;
				let mut lifetime = 240;

				for (prefix, attr) in msg.into_iter() {
					match attr.typ {
						known::REQUESTED_TRANSPORT => {
							let Ok(_) = RequestedTransport::try_read_from_bytes(&attr.value) else {
								error = Some((
									ClientErr::UnsupportedTransportProtocol.into(),
									format!(""),
								));
								continue;
							};
						}
						known::MESSAGE_INTEGRITY_SHA1 => {
							if let Some(authkey) = &authkey {
								let mut check = authkey.clone();
								prefix.reduce_over_prefix(|chunk| check.update(chunk));
								integrity = check.finalize_fixed().0 == attr.value;
							}
							break;
						}
						known::USERNAME => match str::from_utf8(&attr.value) {
							Err(e) => {
								error = Some((ClientErr::BadRequest.into(), format!("{e}")));
							}
							Ok(v) => {
								// Accepts any username as long as the credential==password and realm==none
								let mut hash = md5::Context::new();
								hash.consume(v);
								hash.consume(":none:password");
								let hash = hash.finalize();
								authkey = Some(Hmac::new_from_slice(&hash.0)?)
							}
						},
						known::REALM => {}
						known::NONCE => {
							// TODO: Proper nonce handling
						}
						known::LIFETIME => match U32::read_from_bytes(&attr.value) {
							Err(e) => {
								error = Some((ClientErr::BadRequest.into(), format!("{e}")));
							}
							Ok(v) => lifetime = u32::min(lifetime, v.get()),
						},
						_ if attr.is_comprehension_required() => {
							unknown_attributes.push(attr.typ);
							warn!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value);
						}
						_ => {
							info!(" - {:04X} {:?}", u16::from_be(attr.typ), &attr.value);
						}
					}
				}
				// Unknown Attributes supercede any other errors I guess
				if !unknown_attributes.is_empty() {
					error = Some((ClientErr::UnknownAttribute.into(), format!("")));
				}

				// TESTING:

				// TODO: return 401/403/441 if attributes are missing
				match method {
					_ if error.is_some() => {}

					Request::Bind => {
						msg.clear();
						msg.typ = method.success().into();
						msg.append()
							.put_typ(known::XOR_MAPPED_ADDRESS)
							.put_xor_address(sender);
					}
					Request::Send => {}
					// No username = 401
					_ if authkey.is_none() => {
						msg.typ = method.failure().into();
						msg.clear();
						fmt::write(
							msg.append()
								.put_typ(known::ERROR_CODE)
								.put_errorcode(ClientErr::Unauthenticated),
							format_args!(""),
						)?;
						msg.append().put_typ(known::REALM).put_slice(b"none");
						msg.append().put_typ(known::NONCE).put_slice(b"none"); // TODO: Proper nonce generation
					}
					// Bad integrity = 403
					_ if !integrity => error = Some((ClientErr::Forbidden.into(), format!(""))),
					Request::Allocate => {
						let relayed = SocketAddr::new(relayed_ip.into(), sender.port());
						match (receiver, pktinfo) {
							// NAT'd UDP: the sender is our SNAT address, so recover the client's real one from conntrack and respond later
							(Some(receiver), Some(pktinfo)) if !is_stateless => {
								if pending.len() >= MAX_PENDING {
									warn!("Too many pending conntrack lookups, dropping Allocate");
									continue;
								}
								let entry = pending.vacant_entry();
								// Conntrack's reply direction runs from us back to the SNAT address
								let tuple = Tuple {
									proto: nix::libc::IPPROTO_UDP as u8,
									src: receiver,
									dst: sender,
								};
								let seq = entry.key() as u32;
								if let Err(e) =
									conntrack_get(&sock_netlink, &mut nl_buffer, seq, &tuple)
								{
									warn!("Conntrack lookup failed to send: {e}");
									continue;
								}
								entry.insert(PendingAllocate {
									fd,
									id: msg.id,
									peer: address,
									pktinfo,
									tuple,
									relayed,
									lifetime,
									authkey: authkey.take().expect("checked above"),
								});
								continue;
							}
							// TCP / stateless: the sender is the client
							_ => allocate_success(msg, sender, relayed, lifetime),
						}
					}
					_ => continue,
				}

				// Report errors
				if let Some((code, reason)) = error {
					info!("Message handling returned error {code:?} {reason}");
					if method.is_indication() {
						continue;
					}
					msg.clear();
					msg.typ = method.failure().into();
					std::fmt::write(
						msg.append().put_typ(known::ERROR_CODE).put_errorcode(code),
						format_args!("{reason}"),
					)?;
					if !unknown_attributes.is_empty() {
						msg.append()
							.put_typ(known::UNKNOWN_ATTRIBUTES)
							.put_slice(unknown_attributes.as_bytes());
					}
				}

				// Append message integrity if the request also was hmac'd
				if let (Some(authkey), true) = (authkey, integrity) {
					msg.append().put_integrity_sha1(authkey);
				}

				// Send the response
				let frame_length = msg.frame_length();
				if let Err(e) =
					send_response(fd, &buffer[..frame_length], pktinfo.as_ref(), &address)
				{
					info!("sendmsg error {e}");
					do_dispose = true;
				}
			}

			if is_tcp && do_dispose {
				// SAFETY: We've checked that the socket is alive (not EBADF) so we just close/Drop.  If this is a problem, then just call close manually and check for errors.
				info!("Closing stream");
				poll.registry().deregister(&mut SourceFd(&fd))?;
				unsafe { OwnedFd::from_raw_fd(fd) };
			}
		}
		if do_accept {
			loop {
				let (stream, address) = match sock_stream.accept() {
					Err(e) if e.kind() == ErrorKind::Interrupted => continue,
					Err(e) if e.kind() == ErrorKind::WouldBlock => break,
					Err(e) if e.kind() == ErrorKind::ConnectionAborted => continue,
					Err(e) => {
						warn!("{e} during tcp accept");
						break;
					}
					Ok(v) => v,
				};
				let fd = stream.as_raw_fd();
				if !fd_net_hosts.contains(&(fd as u32)) {
					error!(
						"{fd} is not within our fd network! Dropping connection from {address:?}"
					);
					continue;
				}
				if let Err(e) = stream.set_tcp_nodelay(true) {
					warn!("{e} during tcp_nodelay");
					continue;
				}
				if let Err(e) = register(&poll, fd) {
					error!("{e} during stream poll registration.");
					continue;
				};
				// Leak the fd now that we've registered it
				let _ = stream.into_raw_fd();
			}
		}
		match poll.poll(&mut events, None) {
			Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
				continue;
			}
			v => v?,
		}
	}
}
