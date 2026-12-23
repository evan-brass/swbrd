"""Data channel messages on the kernel's SCTP sockets: with a stream and a PPID"""

import socket
import struct

IPPROTO_SCTP = 132
SCTP_SNDINFO, SCTP_RCVINFO, SCTP_RECVRCVINFO = 2, 3, 32
TEXT, BINARY, BINARY_EMPTY = 51, 53, 57


def enable(s):
    s.setsockopt(IPPROTO_SCTP, SCTP_RECVRCVINFO, 1)


def send(s, data, ppid, stream=0):
    info = struct.pack("=HH", stream, 0) + struct.pack("!I", ppid) + bytes(8)
    s.sendmsg([data], [(IPPROTO_SCTP, SCTP_SNDINFO, info)])


def receive(s):
    """A message, its PPID and stream. None once the association has ended."""
    message = b""
    while True:
        data, control, flags, _ = s.recvmsg(65536, 1000)
        if not data:
            return None
        message += data
        if flags & socket.MSG_EOR:
            ((_, _, info),) = control
            return message, struct.unpack("!I", info[8:12])[0], struct.unpack("=H", info[:2])[0]


def offer(*sections, bundle=("dc",)):
    head = ["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", f"a=group:BUNDLE {' '.join(bundle)}"]
    return "\r\n".join([*head, *sections, ""])


DATA = ["m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0", "a=mid:dc", "a=setup:active", "a=sctp-port:5000"]
AUDIO = ["m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0", "a=mid:audio", "a=rtpmap:111 opus/48000/2"]
