#!/bin/bash
# Build the daemons, then run the end-to-end tests (all but `dtls`, or those named) at the same time, each in network
# namespaces of its own. They need no privileges, and don't touch the host's network. The `tls` and `http` tests need the
# kernel's tls module, which can't be loaded from there: `sudo modprobe tls` first, and `swbrd` needs `sudo modprobe sctp`. `dtls` uses sudo, because loading a BPF
# program needs real root.
set -e
cd "$(dirname "$0")/.."
cargo build
logs=target/test-logs
mkdir -p "$logs"
# A copy, so that a build in the meantime doesn't matter
cp --remove-destination target/debug/turnd target/debug/tlsd target/debug/httpd target/debug/dtlsd target/debug/swbrd "$logs/"

tests=("$@")
[ $# -gt 0 ] || tests=(e2e routed tick tls http swbrd)
if [[ " ${tests[*]} " == *" dtls "* ]]; then
	unit=$(cargo test -p dtlsd --no-run 2>&1 | sed -n 's/.*(\(.*\/dtlsd-[0-9a-f]*\)).*/\1/p')
	cp --remove-destination "$unit" "$logs/dtlsd-unit"
	sudo true # Ask for the password now, if it takes one
fi

run() {
	case $1 in
	dtls)
		sudo timeout 30 unshare -n "$logs/dtlsd-unit" --ignored &&
			sudo timeout -k 5 100 unshare --kill-child -nmpf --mount-proc python3 -B scripts/dtls.py "$logs/turnd" "$logs/dtls.server.log"
		;;
	*) timeout -k 5 240 unshare --kill-child -rnpf --mount-proc python3 -B "scripts/$1.py" "$logs/turnd" "$logs/$1.server.log" ;;
	esac
}
pids=()
for t in "${tests[@]}"; do
	: >"$logs/$t.server.log"
	run "$t" >"$logs/$t.log" 2>&1 &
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
