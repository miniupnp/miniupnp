#!/bin/sh
# Append a size table for built files to the GitHub job summary.
# Usage: build-size-and-warnings-summary.sh miniupnpd|miniupnpc|minissdpd
# Each row is LABEL FILE LOG; LOG is the build output (the compiler ran in
# its directory), or - for none. A missing FILE is a failed build: its errors
# from LOG go below the table and become error annotations on the source lines.
title=$1
# Label a miniupnpd build folder "FIREWALL OPTIONS" from the options configure
# wrote into its config.h. Without config.h, configure failed: use the folder name.
label() {
	o=$(sed -n 's/^ \* using command line options \(.*\) \*\/$/\1/p' "$1/config.h" 2>/dev/null)
	fw=$(echo "$o" | sed -n 's/.*--firewall=\([^ ]*\).*/\1/p')
	o=$(echo "$o" | sed 's/ *--firewall=[^ ]*//; s/^ *//')
	echo "${fw:-${1##*/}}${o:+ $o}"
}
case $1 in
miniupnpd)
	set --
	for d in miniupnpd/build-*/; do
		d=${d%/}
		[ -d "$d" ] || continue
		set -- "$@" "$(label "$d")" "$d/miniupnpd" "$d/build.log"
	done ;;
miniupnpc) set -- make miniupnpc/build/upnpc-static miniupnpc/make.log make miniupnpc/build/libminiupnpc.so - \
	cmake miniupnpc/cmake-build/upnpc-static miniupnpc/cmake.log cmake miniupnpc/cmake-build/libminiupnpc.so - ;;
minissdpd) set -- make minissdpd/minissdpd minissdpd/build.log ;;
*) echo "unknown component: $1" >&2; exit 2 ;;
esac
notes=$(mktemp) rows=$(mktemp) ann=$(mktemp)
failed=0 total=0
# shellcheck disable=SC1091
. /etc/os-release

# GCC "path:line:col: error: text" -> annotation, path relative to the workspace.
annotate() {
	dir=$(dirname "$1")
	grep -E '^[^ :]+:[0-9]+:[0-9]+: (fatal )?error: ' "$1" | head -n 10 |
	while IFS=: read -r path line col msg; do
		case $path in /*) ;; *) path=$dir/$path ;; esac
		path=$(realpath -m "$path")
		path=${path#"$PWD"/}
		echo "::error file=$path,line=$line,col=$col::${msg# }"
	done
}

# shellcheck disable=SC2016 # backticks are Markdown fences
while [ $# -ge 3 ]; do
	label=$1 f=$2 log=$3
	shift 3
	total=$((total + 1))
	[ "$log" = - ] || [ -f "$log" ] || log=
	if [ ! -f "$f" ]; then
		failed=$((failed + 1))
		echo "| ⛔ failed | $label | $f | | | | | | |" >>"$rows"
		if [ -z "$log" ]; then
			printf '\n#### Errors: %s %s\n\nNo build log: the build step did not run.\n' "$label" "$f" >>"$notes"
		elif [ "$log" != - ]; then
			e=$(grep -E 'error:|undefined reference|\*\*\*' "$log" | sort -u | head -n 20)
			printf '\n#### Errors: %s %s\n\n```\n%s\n```\n' "$label" "$f" "${e:-no error line found, see the step log}" >>"$notes"
			annotate "$log" >>"$ann"
		fi
		continue
	fi
	status="☑ ok"
	if [ -n "$log" ] && [ "$log" != - ]; then
		w=$(grep 'warning:' "$log" | sort -u)
		[ -z "$w" ] || printf '\n#### Warnings: %s %s (%s)\n\n```\n%s\n```\n' "$label" "$f" "$(echo "$w" | wc -l)" "$w" >>"$notes"
		[ -z "$w" ] || status="⚠️ warnings"
	fi
	strip -o "$f.stripped" "$f"
	sizes=$(size "$f" | awk 'NR==2 { print $1 " | " $2 " | " $3 }')
	libs=$(readelf -d "$f" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' | awk 'NR > 1 { printf "<br>" } { printf "%s", $0 }')
	echo "| $status | $label | $f | $(stat -L -c %s "$f") | $(stat -c %s "$f.stripped") | $sizes | $libs |" >>"$rows"
	rm -f "$f.stripped"
done

{
	echo "### $title: $PRETTY_NAME, $(ldd --version 2>&1 | head -n1), $(gcc --version | head -n1)"
	echo
	[ $failed -eq 0 ] || { echo "**$failed of $total builds failed.**"; echo; }
	echo "| status | build | file | size | stripped | text | data | bss | needed libraries |"
	echo "|---|---|---|---:|---:|---:|---:|---:|---|"
	cat "$rows" "$notes"
} >>"$GITHUB_STEP_SUMMARY"
awk '!seen[$0]++' "$ann"
rm -f "$notes" "$rows" "$ann"
