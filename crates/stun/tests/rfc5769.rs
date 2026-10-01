use std::net::Ipv4Addr;

use stun::{
	addr::{Addr4, Family, Xor},
	*,
};
use zerocopy::{
	TryFromBytes,
	network_endian::{U16, U32, U64},
};

/// A buffer holding `frame` behind the headroom that `Stun` keeps its key in
fn with_headroom(frame: &[u8]) -> Vec<u8> {
	let mut buffer = vec![0; Stun::HEADROOM];
	buffer.extend_from_slice(frame);
	buffer
}

/// 2.1.  Sample Request
///    This request uses the following parameters:
///    Software name:  "STUN test client" (without quotes)
///    Username:  "evtj:h6vY" (without quotes)
///    Password:  "VOkJxbRl1RmTxUk/WvJxBt" (without quotes)
pub const VECTOR_2_1: &[u8] = &[
	0x00, 0x01, 0x00, 0x58, //    Request type and message length
	0x21, 0x12, 0xa4, 0x42, //    Magic cookie
	0xb7, 0xe7, 0xa7, 0x01, // }
	0xbc, 0x34, 0xd6, 0x86, // }  Transaction ID
	0xfa, 0x87, 0xdf, 0xae, // }
	0x80, 0x22, 0x00, 0x10, //    SOFTWARE attribute header
	0x53, 0x54, 0x55, 0x4e, // }
	0x20, 0x74, 0x65, 0x73, // }  User-agent...
	0x74, 0x20, 0x63, 0x6c, // }  ...name
	0x69, 0x65, 0x6e, 0x74, // }
	0x00, 0x24, 0x00, 0x04, //    PRIORITY attribute header
	0x6e, 0x00, 0x01, 0xff, //    ICE priority value
	0x80, 0x29, 0x00, 0x08, //    ICE-CONTROLLED attribute header
	0x93, 0x2f, 0xf9, 0xb1, // }  Pseudo-random tie breaker...
	0x51, 0x26, 0x3b, 0x36, // }   ...for ICE control
	0x00, 0x06, 0x00, 0x09, //    USERNAME attribute header
	0x65, 0x76, 0x74, 0x6a, // }
	0x3a, 0x68, 0x36, 0x76, // }  Username (9 bytes) and padding (3 bytes)
	0x59, 0x20, 0x20, 0x20, // }
	0x00, 0x08, 0x00, 0x14, //    MESSAGE-INTEGRITY attribute header
	0x9a, 0xea, 0xa7, 0x0c, // }
	0xbf, 0xd8, 0xcb, 0x56, // }
	0x78, 0x1e, 0xf2, 0xb5, // }  HMAC-SHA1 fingerprint
	0xb2, 0xd3, 0xf2, 0x49, // }
	0xc1, 0xb5, 0x71, 0xa2, // }
	0x80, 0x28, 0x00, 0x04, //    FINGERPRINT attribute header
	0xe5, 0x7a, 0x3b, 0xcf, //    CRC32 fingerprint
];

#[test]
fn vector_2_1_decode() {
	let mut buffer = with_headroom(VECTOR_2_1);

	let msg = Stun::try_mut_from_bytes(&mut buffer).unwrap();
	assert_eq!(msg.typ, Typ::Request(ReqMethod::Bind));

	msg.set_key(b"VOkJxbRl1RmTxUk/WvJxBt");
	msg.length.set(U16::new(0));

	let mut software = Parsed::NotPresent;
	let mut priority = Parsed::NotPresent;
	let mut ice_controlled = Parsed::NotPresent;
	let mut ice_controlling = Parsed::NotPresent;
	let mut username = Parsed::NotPresent;

	let mut attrs = msg
		.parse::<{ known::SOFTWARE }, str>(&mut software)
		.parse::<{ known::PRIORITY }, U32>(&mut priority)
		.parse::<{ known::ICE_CONTROLLED }, U64>(&mut ice_controlled)
		.parse::<{ known::ICE_CONTROLLING }, U64>(&mut ice_controlling)
		.parse::<{ known::USERNAME }, str>(&mut username);
	while let Some((prefix, attr)) = attrs.next() {
		match attr.typ {
			known::MESSAGE_INTEGRITY => {
				assert_eq!(prefix.expected_message_integrity(), attr.value);
				break;
			}
			_ => panic!("Unexpected attribute"),
		}
	}

	assert_eq!(software, Parsed::Valid("STUN test client"));
	assert_eq!(priority, Parsed::Valid(&U32::new(0x6e0001ff)));
	assert_eq!(ice_controlled, Parsed::Valid(&U64::new(0x932ff9b151263b36)));
	assert_eq!(ice_controlling, Parsed::NotPresent);
	assert_eq!(username, Parsed::Valid("evtj:h6vY"));
}

#[test]
fn vector_2_1_encode() {
	let mut buffer = vec![0x20; Stun::HEADROOM + size_of_val(VECTOR_2_1)];
	let msg = Stun::new(Typ::Request(ReqMethod::Bind), &mut buffer).unwrap();
	msg.txid = Txid::Magic {
		id: [
			0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
		],
	};

	msg.set_key(b"VOkJxbRl1RmTxUk/WvJxBt");
	msg.append_val(known::SOFTWARE, "STUN test client");
	msg.append_val(known::PRIORITY, &U32::new(0x6e0001ff));
	msg.append_val(known::ICE_CONTROLLED, &U64::new(0x932ff9b151263b36));
	msg.append_val(known::USERNAME, "evtj:h6vY");
	msg.append_val(
		known::MESSAGE_INTEGRITY,
		&msg.trim().expected_message_integrity(),
	);
	msg.append_val(known::FINGERPRINT, &msg.trim().expected_fingerprint());

	assert_eq!(&buffer[Stun::HEADROOM..], VECTOR_2_1);
}

/// 2.2.  Sample IPv4 Response
///    This response uses the following parameter:
///    Password:  "VOkJxbRl1RmTxUk/WvJxBt" (without quotes)
///    Software name:  "test vector" (without quotes)
///    Mapped address:  192.0.2.1 port 32853
pub const VECTOR_2_2: &[u8] = &[
	0x01, 0x01, 0x00, 0x3c, //    Response type and message length
	0x21, 0x12, 0xa4, 0x42, //    Magic cookie
	0xb7, 0xe7, 0xa7, 0x01, // }
	0xbc, 0x34, 0xd6, 0x86, // }  Transaction ID
	0xfa, 0x87, 0xdf, 0xae, // }
	0x80, 0x22, 0x00, 0x0b, //    SOFTWARE attribute header
	0x74, 0x65, 0x73, 0x74, // }
	0x20, 0x76, 0x65, 0x63, // }  UTF-8 server name
	0x74, 0x6f, 0x72, 0x20, // }
	0x00, 0x20, 0x00, 0x08, //    XOR-MAPPED-ADDRESS attribute header
	0x00, 0x01, 0xa1, 0x47, //    Address family (IPv4) and xor'd mapped port number
	0xe1, 0x12, 0xa6, 0x43, //    Xor'd mapped IPv4 address
	0x00, 0x08, 0x00, 0x14, //    MESSAGE-INTEGRITY attribute header
	0x2b, 0x91, 0xf5, 0x99, // }
	0xfd, 0x9e, 0x90, 0xc3, // }
	0x8c, 0x74, 0x89, 0xf9, // }  HMAC-SHA1 fingerprint
	0x2a, 0xf9, 0xba, 0x53, // }
	0xf0, 0x6b, 0xe7, 0xd7, // }
	0x80, 0x28, 0x00, 0x04, //    FINGERPRINT attribute header
	0xc0, 0x7d, 0x4c, 0x96, //    CRC32 fingerprint
];

#[test]
fn vector_2_2_decode() {
	let mut buffer = with_headroom(VECTOR_2_2);

	let msg = Stun::try_mut_from_bytes(&mut buffer).unwrap();
	assert_eq!(msg.typ, Typ::Response(ResMethod::Bound));

	msg.set_key(b"VOkJxbRl1RmTxUk/WvJxBt");
	msg.length.set(U16::new(0));

	let mut software = Parsed::NotPresent;
	let mut mapped = Parsed::NotPresent;

	let mut attrs = msg
		.parse::<{ known::SOFTWARE }, str>(&mut software)
		.parse::<{ known::XOR_MAPPED_ADDRESS }, Addr4<Xor>>(&mut mapped);
	while let Some((prefix, attr)) = attrs.next() {
		match attr.typ {
			known::MESSAGE_INTEGRITY => {
				assert_eq!(prefix.expected_message_integrity(), attr.value);
				break;
			}
			_ => panic!("Unexpected attribute"),
		}
	}

	assert_eq!(software, Parsed::Valid("test vector"));
	let Parsed::Valid(mapped) = mapped else {
		panic!("Failed to pull the mapped")
	};
	let mapped = mapped.xor(&msg.txid);
	assert_eq!(mapped.family, Family::IPv4);
	assert_eq!(mapped.ip(), Ipv4Addr::new(192, 0, 2, 1));
	assert_eq!(mapped.port(), 32853);
}

#[test]
fn vector_2_2_encode() {
	let mut buffer = vec![0x20; Stun::HEADROOM + size_of_val(VECTOR_2_2)];
	let msg = Stun::new(Typ::Response(ResMethod::Bound), &mut buffer).unwrap();
	msg.txid = Txid::Magic {
		id: [
			0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
		],
	};

	msg.set_key(b"VOkJxbRl1RmTxUk/WvJxBt");
	msg.append_val(known::SOFTWARE, "test vector");
	msg.append_val(
		known::XOR_MAPPED_ADDRESS,
		&Addr4::new(Ipv4Addr::new(192, 0, 2, 1), 32853).xor(&msg.txid),
	);
	msg.append_val(
		known::MESSAGE_INTEGRITY,
		&msg.trim().expected_message_integrity(),
	);
	msg.append_val(known::FINGERPRINT, &msg.trim().expected_fingerprint());

	assert_eq!(&buffer[Stun::HEADROOM..], VECTOR_2_2);
}

/// 2.3.  Sample IPv6 Response
///    This response uses the following parameter:
///    Password:  "VOkJxbRl1RmTxUk/WvJxBt" (without quotes)
///    Software name:  "test vector" (without quotes)
///    Mapped address:  2001:db8:1234:5678:11:2233:4455:6677 port 32853
pub const VECTOR_2_3: &[u8] = &[
	0x01, 0x01, 0x00, 0x48, //    Response type and message length
	0x21, 0x12, 0xa4, 0x42, //    Magic cookie
	0xb7, 0xe7, 0xa7, 0x01, // }
	0xbc, 0x34, 0xd6, 0x86, // }  Transaction ID
	0xfa, 0x87, 0xdf, 0xae, // }
	0x80, 0x22, 0x00, 0x0b, //    SOFTWARE attribute header
	0x74, 0x65, 0x73, 0x74, // }
	0x20, 0x76, 0x65, 0x63, // }  UTF-8 server name
	0x74, 0x6f, 0x72, 0x20, // }
	0x00, 0x20, 0x00, 0x14, //    XOR-MAPPED-ADDRESS attribute header
	0x00, 0x02, 0xa1, 0x47, //    Address family (IPv6) and xor'd mapped port number
	0x01, 0x13, 0xa9, 0xfa, // }
	0xa5, 0xd3, 0xf1, 0x79, // }  Xor'd mapped IPv6 address
	0xbc, 0x25, 0xf4, 0xb5, // }
	0xbe, 0xd2, 0xb9, 0xd9, // }
	0x00, 0x08, 0x00, 0x14, //    MESSAGE-INTEGRITY attribute header
	0xa3, 0x82, 0x95, 0x4e, // }
	0x4b, 0xe6, 0x7b, 0xf1, // }
	0x17, 0x84, 0xc9, 0x7c, // }  HMAC-SHA1 fingerprint
	0x82, 0x92, 0xc2, 0x75, // }
	0xbf, 0xe3, 0xed, 0x41, // }
	0x80, 0x28, 0x00, 0x04, //    FINGERPRINT attribute header
	0xc8, 0xfb, 0x0b, 0x4c, //    CRC32 fingerprint
];

/// Regression test: an attribute whose declared length claims more bytes than
/// are actually present in the datagram used to panic the whole process
/// (crates/stun/src/parse.rs, `Result::unwrap()` on a `Size` error) instead of
/// just failing to parse. A malformed/truncated packet like this must not
/// crash the server.
#[test]
fn truncated_attribute_does_not_panic() {
	let mut buffer = with_headroom(&[
		0x00, 0x01, 0x00, 0x00, //    Request type and message length (unused by the parser)
		0x21, 0x12, 0xa4, 0x42, //    Magic cookie
		0xb7, 0xe7, 0xa7, 0x01, // }
		0xbc, 0x34, 0xd6, 0x86, // }  Transaction ID
		0xfa, 0x87, 0xdf, 0xae, // }
		0x00, 0x06, 0x00, 0x64, //    USERNAME attribute header claiming a 100 byte value
		//                            (well within the protocol max, but...)
		0x65, 0x76, 0x74, 0x6a, //    ...only 4 bytes actually follow
	]);

	let msg = Stun::try_mut_from_bytes(&mut buffer).unwrap();
	msg.length.set(U16::new(0));

	let mut username = Parsed::NotPresent;
	let mut attrs = msg.parse::<{ known::USERNAME }, str>(&mut username);

	// Must terminate the iteration cleanly rather than panicking.
	assert!(attrs.next().is_none());
	assert_eq!(username, Parsed::NotPresent);
}

/// 2.4.  Sample Request with Long-Term Authentication
///    This request uses the following parameters:
///    Username:  "<U+30DE><U+30C8><U+30EA><U+30C3><U+30AF><U+30B9>"
///       (without quotes) unaffected by SASLprep [RFC4013] processing
///    Password:  "The<U+00AD>M<U+00AA>tr<U+2168>" and "TheMatrIX" (without
///       quotes) respectively before and after SASLprep processing
///    Nonce:  "f//499k954d6OL34oL9FSTvy64sA" (without quotes)
///    Realm:  "example.org" (without quotes)
pub const VECTOR_2_4: &[u8] = &[
	0x00, 0x01, 0x00, 0x60, //    Request type and message length
	0x21, 0x12, 0xa4, 0x42, //    Magic cookie
	0x78, 0xad, 0x34, 0x33, // }
	0xc6, 0xad, 0x72, 0xc0, // }  Transaction ID
	0x29, 0xda, 0x41, 0x2e, // }
	0x00, 0x06, 0x00, 0x12, //    USERNAME attribute header
	0xe3, 0x83, 0x9e, 0xe3, // }
	0x83, 0x88, 0xe3, 0x83, // }
	0xaa, 0xe3, 0x83, 0x83, // }  Username value (18 bytes) and padding (2 bytes)
	0xe3, 0x82, 0xaf, 0xe3, // }
	0x82, 0xb9, 0x00, 0x00, // }
	0x00, 0x15, 0x00, 0x1c, //    NONCE attribute header
	0x66, 0x2f, 0x2f, 0x34, // }
	0x39, 0x39, 0x6b, 0x39, // }
	0x35, 0x34, 0x64, 0x36, // }
	0x4f, 0x4c, 0x33, 0x34, // }  Nonce value
	0x6f, 0x4c, 0x39, 0x46, // }
	0x53, 0x54, 0x76, 0x79, // }
	0x36, 0x34, 0x73, 0x41, // }
	0x00, 0x14, 0x00, 0x0b, //    REALM attribute header
	0x65, 0x78, 0x61, 0x6d, // }
	0x70, 0x6c, 0x65, 0x2e, // }  Realm value (11 bytes) and padding (1 byte)
	0x6f, 0x72, 0x67, 0x00, // }
	0x00, 0x08, 0x00, 0x14, //    MESSAGE-INTEGRITY attribute header
	0xf6, 0x70, 0x24, 0x65, // }
	0x6d, 0xd6, 0x4a, 0x3e, // }
	0x02, 0xb8, 0xe0, 0x71, // }  HMAC-SHA1 fingerprint
	0x2e, 0x85, 0xc9, 0xa2, // }
	0x8c, 0xa8, 0x96, 0x66, // }
];
