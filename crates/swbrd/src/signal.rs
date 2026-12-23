//! Renegotiation with src/conn.js, which sends its descriptions and candidates as JSON on dc0. We only answer: we never
//! have something to offer.

use std::net::{IpAddr, Ipv4Addr};

use eyre::{OptionExt, Result, WrapErr, ensure};
use sdp_types::{
	Candidate, CandidateAddress, CandidateType, Connection, Direction, EndOfCandidates,
	Fingerprint, Group, GroupSemantics, HashFunc, IceLite, IcePwd, IceUfrag, MaxMessageSize, Media,
	Mid, Origin, SctpPort, Session, Setup,
};
use serde::Deserialize;
use serde_json::json;

use crate::{conn::MAX_MESSAGE, handoff::Client};

// What src/conn.js put in the offer that it made up in our name. dtlsd ignores the ufrag, and always uses this password.
// They stay the same even after an ICE restart, because Firefox refuses an answer that changes them without one, and we
// can't tell whether there was one.
const ICE_UFRAG: &str = "dissolve";
const ICE_PWD: &str = "the/ice/password/constant";
const SCTP_PORT: u16 = 5000;

#[derive(Deserialize)]
struct Message {
	description: Option<Description>,
}
#[derive(Deserialize)]
struct Description {
	r#type: String,
	sdp: String,
}

/// The answer to a message, or None if it isn't an offer. We don't need the client's candidates: dtlsd answers anyone, and
/// sends to where the client's data comes from.
pub fn answer(message: &[u8], client: &Client, version: u64) -> Result<Option<String>> {
	let description = match serde_json::from_slice(message) {
		Ok(Message {
			description: Some(description),
		}) if description.r#type == "offer" => description,
		_ => return Ok(None),
	};
	let offer = Session::parse(description.sdp.as_bytes()).wrap_err("parsing the SDP")?;
	let mut sdp = Vec::new();
	answer_session(&offer, client, version)?.write(&mut sdp)?;
	let sdp = String::from_utf8(sdp)?;
	Ok(Some(
		json!({ "description": { "type": "answer", "sdp": sdp } }).to_string(),
	))
}

fn answer_session(offer: &Session, client: &Client, version: u64) -> Result<Session> {
	let unspecified = IpAddr::from(Ipv4Addr::UNSPECIFIED);
	let mut medias = Vec::new();
	let mut accepted = None;
	for offered in &offer.medias {
		let mid = offered
			.get_first_attribute_typed::<Mid>()
			.ok_or_eyre("a section without a mid")??;
		// Port 0 means disabled, unless it's only waiting to be bundled
		let is_enabled = offered.port != 0 || offered.has_attribute("bundle-only");
		let is_data = offered.media == "application"
			&& offered.proto == "UDP/DTLS/SCTP"
			&& offered.fmt == "webrtc-datachannel";
		let accept = accepted.is_none() && is_data && is_enabled;
		let media = Media {
			media: offered.media.clone(),
			port: if accept { 9 } else { 0 }, // 9: see the candidate
			num_ports: None,
			proto: offered.proto.clone(),
			fmt: offered.fmt.clone(),
			media_title: None,
			connections: vec![Connection::from_ip_addr(unspecified)],
			bandwidths: Vec::new(),
			key: None,
			attributes: vec![mid.clone().into()],
		};
		medias.push(if accept {
			accepted = Some(mid);
			with_data(media, client)
		} else {
			// Nothing to relay it to yet
			with_attribute(media, Direction::Inactive)
		});
	}
	let Mid(accepted) = accepted.ok_or_eyre("no data channels")?;
	let is_bundled = offer.attributes_typed::<Group>().flatten().any(|group| {
		group.semantics == GroupSemantics::Bundle && group.mid_tags.contains(&accepted)
	});
	ensure!(is_bundled, "the data channels aren't bundled");

	let mut origin = Origin::with_ip_addr("42", version, unspecified);
	origin.set_username("swbrd");
	Ok(Session::builder(origin, "-")
		.attribute(Group {
			semantics: GroupSemantics::Bundle,
			mid_tags: vec![accepted],
		})
		.attribute(Fingerprint {
			hash_func: HashFunc::Sha256,
			fingerprint: client.server_fingerprint.to_vec(),
		})
		.attribute(IceUfrag(ICE_UFRAG.into()))
		.attribute(IcePwd(ICE_PWD.into()))
		.attribute(IceLite)
		.attribute(Setup::Passive) // dtlsd is always the server
		.medias(medias)
		.build())
}

fn with_attribute(mut media: Media, attribute: impl Into<sdp_types::Attribute>) -> Media {
	media.add_attribute(attribute);
	media
}

fn with_data(mut media: Media, client: &Client) -> Media {
	media.add_attribute(SctpPort(SCTP_PORT));
	media.add_attribute(MaxMessageSize(MAX_MESSAGE as u64));
	media.add_attribute(Candidate {
		foundation: "1".into(),
		component_id: 1,
		transport: "udp".into(),
		priority: (126 << 24) | (65535 << 8) | 255, // RFC 8445 §5.1.2.1, for a host's only address
		address: CandidateAddress::IpAddr((*client.public.ip()).into()),
		port: client.public.port(),
		typ: CandidateType::Host,
		rel_addr: None,
		rel_port: None,
		extensions: Vec::new(),
	});
	media.add_attribute(EndOfCandidates);
	media
}

#[cfg(test)]
mod tests {
	use super::*;

	/// As Chrome writes them, after `Conn` has replaced `actpass`
	const CHROME: &str = "v=0\r\no=- 4611731400430051336 3 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
		a=group:BUNDLE dc audio\r\na=extmap-allow-mixed\r\na=msid-semantic: WMS\r\n\
		m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
		a=ice-ufrag:Zk3+\r\na=ice-pwd:0123456789abcdefghijklmn\r\na=ice-options:trickle\r\n\
		a=fingerprint:sha-256 00:01\r\na=setup:active\r\na=mid:dc\r\na=sctp-port:5000\r\n\
		a=max-message-size:262144\r\n\
		m=audio 9 UDP/TLS/RTP/SAVPF 100 101\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n\
		a=mid:audio\r\na=sendrecv\r\na=msid:- 1234\r\na=rtcp-mux\r\na=rtpmap:100 opus/48000/2\r\n\
		a=fmtp:100 minptime=10;useinbandfec=1\r\na=rtpmap:101 telephone-event/8000\r\n\
		a=ssrc:1 cname:x\r\n";
	/// As Firefox writes them
	const FIREFOX: &str = "v=0\r\no=mozilla...THIS_IS_SDPARTA-99.0 123 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n\
		a=fingerprint:sha-256 00:01\r\na=group:BUNDLE dc\r\na=ice-options:trickle\r\na=msid-semantic:WMS *\r\n\
		m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=sendrecv\r\n\
		a=ice-pwd:0123456789abcdef0123456789abcdef\r\na=ice-ufrag:01234567\r\na=mid:dc\r\n\
		a=setup:active\r\na=sctp-port:5000\r\na=max-message-size:1073741823\r\n";

	const SESSION: &str = "v=0\r\no=swbrd 42 7 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE dc\r\n\
		a=fingerprint:sha-256 AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB\r\n\
		a=ice-ufrag:dissolve\r\na=ice-pwd:the/ice/password/constant\r\na=ice-lite\r\na=setup:passive\r\n";
	const DATA: &str = "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:dc\r\n\
		a=sctp-port:5000\r\na=max-message-size:65536\r\n\
		a=candidate:1 1 udp 2130706431 2001:db8::9:1234:5678 4660 typ host\r\na=end-of-candidates\r\n";
	const REFUSED: &str =
		"m=audio 0 UDP/TLS/RTP/SAVPF 100 101\r\nc=IN IP4 0.0.0.0\r\na=mid:audio\r\na=inactive\r\n";

	fn answer_to(sdp: &str) -> Result<String> {
		let client = Client {
			public: "[2001:db8::9:1234:5678]:4660".parse().unwrap(),
			server_fingerprint: [0xab; 32],
			fingerprint: [0; 32],
		};
		let message = json!({ "description": { "type": "offer", "sdp": sdp } }).to_string();
		let answer = answer(message.as_bytes(), &client, 7)?.expect("it's an offer");
		let answer: serde_json::Value = serde_json::from_str(&answer)?;
		assert_eq!(answer["description"]["type"], "answer");
		Ok(answer["description"]["sdp"].as_str().unwrap().into())
	}

	#[test]
	fn answers() {
		assert_eq!(answer_to(FIREFOX).unwrap(), [SESSION, DATA].concat());
		assert_eq!(
			answer_to(CHROME).unwrap(),
			[SESSION, DATA, REFUSED].concat()
		);
		// Sections keep their order, and one that waits to be bundled isn't disabled
		let (head, sections) = CHROME.split_at(CHROME.find("m=").unwrap());
		let (data, audio) = sections.split_at(sections.find("m=audio").unwrap());
		assert_eq!(
			answer_to(&[head, audio, data].concat()).unwrap(),
			[SESSION, REFUSED, DATA].concat()
		);
		let waiting = FIREFOX.replace("n 9 UDP", "n 0 UDP") + "a=bundle-only\r\n";
		assert_eq!(answer_to(&waiting).unwrap(), [SESSION, DATA].concat());
	}

	#[test]
	fn refuses() {
		for (from, to) in [
			("a=mid:dc\r\n", ""),
			("BUNDLE dc", "BUNDLE other"),
			("a=group:BUNDLE dc\r\n", ""),
			("n 9 UDP", "n 0 UDP"),
			("UDP/DTLS/SCTP webrtc-datachannel", "DTLS/SCTP 5000"),
			("v=0", "nonsense"),
		] {
			let offer = FIREFOX.replacen(from, to, 1);
			assert_ne!(offer, FIREFOX);
			assert!(answer_to(&offer).is_err(), "{to}");
		}
		assert!(answer_to("").is_err());
	}
}
