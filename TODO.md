# TODO

## tlsd

- **Switch rustls from `ring` to `aws-lc-rs`**, for post-quantum key exchange (X25519MLKEM768). rustls marks `ring` deprecated for lacking it, and `tlsd` silences that warning with `#[allow(deprecated)]`. Classical key exchange is fine for the first deployment: WebRTC's DTLS runs inside TURN with its own keys, and the HTTP is entirely static. The cost is a heavier C build (aws-lc) on the pi.
