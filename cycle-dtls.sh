# Run dtlsd. Creating the TUN interface, routing to it and steering sockets require NET_ADMIN and BPF,
# and unbinding associations from it NET_RAW.
# Arguments are passed on to dtlsd, e.g. --prefix <routed /64> --sctp-address <an address of this machine>
set -ex
cargo b
# While this is on, router advertisements are ignored, unless accept_ra is 2
sudo sysctl net.ipv6.conf.all.forwarding=1
sudo modprobe sctp
sudo systemd-run --pty --same-dir --uid="$USER" -p AmbientCapabilities="CAP_NET_ADMIN CAP_BPF CAP_NET_RAW" -p RuntimeDirectory=switchboard -p RuntimeDirectoryPreserve=yes -E RUST_BACKTRACE=full -E RUST_LOG=debug "target/debug/dtlsd" "$@"
