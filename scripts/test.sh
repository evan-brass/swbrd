#!/bin/bash
# Build turnserver, then run the end-to-end tests (all of them, or those named) at the same time, each in network
# namespaces of its own. Needs no privileges, and doesn't touch the host's network.
set -e
cd "$(dirname "$0")/.."
cargo build
logs=target/test-logs
mkdir -p "$logs"
# A copy, so that a build in the meantime doesn't matter
cp target/debug/turnserver "$logs/turnserver"

tests=("$@")
[ $# -gt 0 ] || tests=(e2e routed tick)
pids=()
for t in "${tests[@]}"; do
	timeout 240 unshare -rnpf --mount-proc python3 -B "scripts/$t.py" "$logs/turnserver" "$logs/$t.server.log" >"$logs/$t.log" 2>&1 &
	pids+=($!)
done
status=0
for i in "${!tests[@]}"; do
	t=${tests[$i]}
	if wait "${pids[$i]}"; then result=passed; else result=FAILED status=1; fi
	echo "$t $result: $(grep -c ^PASS "$logs/$t.log" || true) checks passed (see $logs/$t.log)"
	grep -v ^PASS "$logs/$t.log" || true
done
exit $status
