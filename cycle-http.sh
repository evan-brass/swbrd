# Run httpd, which takes HTTPS connections from tlsd (./cycle-tls.sh) and serves plain HTTP. Binding port 80 needs
# CAP_NET_BIND_SERVICE. Arguments are passed on to httpd, e.g. --root . --http-port 8080 --https-port 8443
set -ex
cargo b --release
sudo systemd-run --pty --same-dir --uid="$USER" -p AmbientCapabilities=CAP_NET_BIND_SERVICE -p RuntimeDirectory=switchboard -p RuntimeDirectoryPreserve=yes -E RUST_BACKTRACE=full -E RUST_LOG=debug "target/release/httpd" "$@"
