#!/bin/sh
# Build and test miniupnpd, miniupnpc and minissdpd on Alpine (musl libc) in Docker.
# Usage: alpine-build.sh [--shell | --native] [--libbsd] [miniupnpd configure options...]
#   default configure options: --ipv6 --igd2 --strict --portinuse --firewall=nftables
#   --shell   open a shell in the image
#   --native  run the same build on the host, to compare with its libc
#   --libbsd  take the BSD functions musl lacks (arc4random_uniform) from libbsd
# Output: <worktree>/.tmp/build/{alpine-musl[-libbsd],native}/; exits 1 when a build or test fails.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(git rev-parse --show-toplevel)
mode= libbsd=
while :; do
	case ${1-} in
	--shell|--native) mode=$1; shift ;;
	--libbsd) libbsd=1; shift ;;
	*) break ;;
	esac
done
[ $# -gt 0 ] || set -- --ipv6 --igd2 --strict --portinuse --firewall=nftables

if [ "$mode" = --native ]; then
	exec "$here/build.sh" "$root" "$root/.tmp/build/native" "$@"
fi

out=$root/.tmp/build/alpine-musl${libbsd:+-libbsd}
image=miniupnp-alpine-musl
mkdir -p "$out" "$HOME/.cache/ccache-alpine"
docker build -q -t "$image" "$here" >/dev/null
run() {
	docker run --rm ${mode:+-it} -u "$(id -u):$(id -g)" \
		-v "$root:/src:ro" -v "$out:/out" -v "$here/build.sh:/build.sh:ro" \
		-v "$HOME/.cache/ccache-alpine:/ccache" -e CCACHE_DIR=/ccache -e HOME=/tmp \
		${libbsd:+-e CPPFLAGS="-isystem /usr/include/bsd -DLIBBSD_OVERLAY" -e LDLIBS=-lbsd} "$image" "$@"
}
if [ "$mode" = --shell ]; then
	run sh
else
	run /build.sh /src /out "$@"
fi
