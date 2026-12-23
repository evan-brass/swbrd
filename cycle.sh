# Creating the TUN interface requires NET_ADMIN
# Arguments are passed on to turnserver
set -ex
cargo b
# While this is on, router advertisements are ignored, unless accept_ra is 2
sudo sysctl net.ipv6.conf.all.forwarding=1
sudo systemd-run --pty --same-dir --uid="$USER" -p AmbientCapabilities=CAP_NET_ADMIN -p RuntimeDirectory=switchboard -p RuntimeDirectoryPreserve=yes -E RUST_BACKTRACE=full -E RUST_LOG=trace "lldb" -- "target/debug/turnserver" "$@"
