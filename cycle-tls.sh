# Run tlsd with the real certificate, which only root can read: systemd passes it on.
# Arguments are passed on to tlsd. Port 443 is nginx's.
set -ex
cargo b --release
# Only privileged processes load it by using it. To have it loaded at boot: echo tls | sudo tee /etc/modules-load.d/tls.conf
sudo modprobe tls
certificate=/etc/letsencrypt/live/local.evan-brass.net
sudo systemd-run --pty --same-dir --uid="$USER" -p RuntimeDirectory=switchboard -p RuntimeDirectoryPreserve=yes -p LoadCredential=fullchain.pem:$certificate/fullchain.pem -p LoadCredential=privkey.pem:$certificate/privkey.pem -E RUST_BACKTRACE=full -E RUST_LOG=debug "target/release/tlsd" --https-port 8443 "$@"
