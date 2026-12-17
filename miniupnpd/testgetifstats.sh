#!/bin/sh

set -eu
OS=`uname -s`
case $OS in
	*BSD | Darwin | SunOS)
		ifname=$(netstat -r -f inet | grep 'default' | awk '{ print $NF }')
	;;
	*) # linux
		# Prefer an external interface so the Linux test exercises the link speed
		# lookup. Loopback does not expose a readable speed.
		addresses=$(LC_ALL=C ip -o -4 addr show scope global)
		ifname=$(printf '%s\n' "$addresses" | awk '$3 == "inet" { print $2; exit }')
		ifname=${ifname%%@*}
	;;
esac

output=$(./testgetifstats "${ifname:-lo}")
printf '%s\n' "$output"
if ! printf '%s\n' "$output" | grep -Fxq 'getifstats() returned 0'; then
	echo "testgetifstats test FAILED: interface statistics lookup failed" >&2
	exit 1
fi
if ! printf '%s\n' "$output" | awk '
	/^bitrate = [0-9]+$/ { in_range = $3 <= 4294967295 }
	END { exit !in_range }
'; then
	echo "testgetifstats test FAILED: expected a bitrate in the ui4 range" >&2
	exit 1
fi
