# Creating the TUN interface and enabling forwarding require NET_ADMIN
# Arguments are passed on to turnserver
set -ex
cargo b
sudo systemd-run --pty --same-dir --uid="$USER" -p AmbientCapabilities=CAP_NET_ADMIN -p RuntimeDirectory=switchboard -p RuntimeDirectoryPreserve=yes -E RUST_BACKTRACE=full -E RUST_LOG=trace "lldb" -- "target/debug/turnserver" "$@"
