# Run swbrd, which takes SCTP associations from dtlsd (./cycle-dtls.sh). It needs no privileges: sudo is for /run/switchboard.
set -ex
cargo b
sudo systemd-run --pty --same-dir --uid="$USER" -p RuntimeDirectory=switchboard -p RuntimeDirectoryPreserve=yes -E RUST_BACKTRACE=full -E RUST_LOG=debug "target/debug/swbrd" "$@"
