#!/bin/sh
# Build the switchboard .deb for the VPS, and deploy it or the site.
#
#   scripts/deploy.sh build      # cross build and package: target/deb/switchboard_<version>_amd64.deb
#   scripts/deploy.sh deploy     # build, install on the VPS, check the units, and roll back if they fail
#   scripts/deploy.sh rollback   # install the newest .deb older than the installed one
#   scripts/deploy.sh site       # copy var/www/ to the VPS's /var/www/
#
# Cross building needs `apt install crossbuild-essential-amd64` and `rustup target add x86_64-unknown-linux-gnu`.
set -eu

VPS=${SWBRD_VPS:-root@turn.evan-brass.net}
TARGET=x86_64-unknown-linux-gnu
ARCH=amd64
POOL=/var/cache/switchboard-debs  # on the VPS: the installed .debs, for rollback
KEEP=5
UNITS='switchboard-turnd switchboard-dtlsd switchboard-swbrd switchboard-httpd switchboard-tlsd switchboard-turn-stats.timer'

cd "$(dirname "$0")/.."

build() {
	cargo build --release --target $TARGET -p turnd -p tlsd -p dtlsd -p swbrd -p httpd
	version=$(git log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S)+g$(git rev-parse --short HEAD)
	git diff --quiet HEAD -- || version=$version.dirty$(date -u +%Y%m%d%H%M%S)

	stage=target/deb/stage
	rm -rf $stage
	mkdir -p $stage
	cp -r packaging/switchboard/. $stage/
	for bin in turnd tlsd dtlsd swbrd httpd; do
		install -D -m 0755 target/$TARGET/release/$bin $stage/usr/libexec/switchboard/$bin
	done
	# Whatever the umask was at checkout
	find $stage -type d -exec chmod 0755 {} +
	find $stage -type f -exec chmod go-w,a+r {} +

	size=$(du -sk --exclude=DEBIAN $stage | cut -f1)
	sed -i -e "s|@VERSION@|$version|" -e "s|@ARCH@|$ARCH|" -e "s|@INSTALLED_SIZE@|$size|" $stage/DEBIAN/control
	deb=target/deb/switchboard_${version}_$ARCH.deb
	dpkg-deb --root-owner-group --build $stage $deb >/dev/null
	echo "$deb"
}

# Installs the pool's .deb named $1 on the VPS, and checks that the units run
install_remote() {
	ssh "$VPS" "set -e
		DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --allow-downgrades $POOL/$1 >/dev/null
		sleep 2
		systemctl is-active $UNITS"
}

case ${1:-} in
build)
	build
	;;
deploy)
	deb=$(build | tail -n 1)
	name=$(basename "$deb")
	previous=$(ssh "$VPS" "mkdir -p $POOL && dpkg-query -W -f '\${Version}' switchboard 2>/dev/null || true")
	scp -q "$deb" "$VPS:$POOL/$name"
	if install_remote "$name"; then
		echo "Deployed $name"
		ssh "$VPS" "export LC_ALL=C; cd $POOL && ls switchboard_*.deb | sort | head -n -$KEEP | xargs -r rm --"
	else
		echo "$name failed: rolling back to ${previous:-nothing}" >&2
		ssh "$VPS" "journalctl -n 30 --no-pager -u 'switchboard-*'" >&2 || true
		[ -n "$previous" ] && install_remote "switchboard_${previous}_$ARCH.deb"
		exit 1
	fi
	;;
rollback)
	# Versions start with the commit's time, so names sort by age: the newest one older than what's installed
	previous=$(ssh "$VPS" "export LC_ALL=C; cd $POOL && current=switchboard_\$(dpkg-query -W -f '\${Version}' switchboard)_$ARCH.deb &&
		ls switchboard_*.deb | sort | awk -v c=\"\$current\" '\$0 < c' | tail -n 1")
	[ -n "$previous" ] || { echo "Nothing to roll back to in $POOL" >&2; exit 1; }
	install_remote "$previous"
	echo "Rolled back to $previous"
	;;
site)
	# Not .well-known: certbot's challenges go there. Not img: turn-stats draws its graphs there.
	rsync -rlt --delete --chmod=D0755,F0644 --exclude=/.well-known --exclude=/img var/www/ "$VPS:/var/www/"
	;;
*)
	sed -n '2,9p' "$0" >&2
	exit 1
	;;
esac
