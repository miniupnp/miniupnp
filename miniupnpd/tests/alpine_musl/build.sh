#!/bin/sh
# Build and test miniupnpd, miniupnpc and minissdpd as the local CI level 3 does.
# Usage: build.sh SRC OUT [miniupnpd configure options...]
# Runs in the Alpine image (alpine-build.sh) or on the host (alpine-build.sh --native).
set -u
src=$1 out=$2
shift 2
j=$(nproc) rc=0
fail() { echo "FAIL $1"; rc=1; }
mkdir -p "$out/miniupnpd" && cd "$out"

(cd miniupnpd && { "$src/miniupnpd/configure" "$@" >configure.log 2>&1 || { cat configure.log; exit 1; }; } &&
	make -j"$j" CC="ccache gcc" all check) || fail miniupnpd
(cmake -S "$src/miniupnpc" -B miniupnpc-cmake -DCMAKE_C_COMPILER_LAUNCHER=ccache >/dev/null &&
	cmake --build miniupnpc-cmake -j"$j" && cd miniupnpc-cmake && ctest --output-on-failure -j"$j") ||
	fail "miniupnpc cmake"
for c in miniupnpc minissdpd; do
	(rsync -aL --delete --exclude="*.o" "$src/$c/" "$c/" && make -C "$c" -j1 CC="ccache gcc" all check) ||
		fail "$c make"
done
exit $rc
