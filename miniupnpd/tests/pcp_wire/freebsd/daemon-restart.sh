#!/bin/sh
# Runs inside the FreeBSD or OpenBSD VM as root, from the repository root, after setup.sh.
#
# Cold-starts miniupnpd while capturing on the switch port of the host of each network, and
# leaves lan-0.pcap, lan-1.pcap (the LANs) and wan-0.pcap (the WAN) in
# /tmp/pcp-restart for the host runner to judge. No host sends to port 5350, so the
# captures hold what miniupnpd sent.
set -eu

WORK=/tmp/pcp-fixture
. "$WORK/topology.env"
# OpenBSD's tcpdump has no -U: the capture is whole once it is stopped
unbuffered=-U; [ "$PLATFORM" = openbsd ] && unbuffered=
OUT=/tmp/pcp-restart
rm -rf "$OUT"
mkdir -p "$OUT"
: >"$OUT/tcpdump.pids"

capture() { # interface file
	tcpdump -i "$1" -n $unbuffered -w "$OUT/$2" "udp and dst port 5350" \
		>"$OUT/$2.err" 2>&1 &
	echo $! >>"$OUT/tcpdump.pids"
}
capture "$CLIENT_PORT" lan-0.pcap
capture "$LAN1_PORT" lan-1.pcap
capture "$WAN_PORT" wan-0.pcap
sleep 1

miniupnpd/miniupnpd -d -f "$WORK/miniupnpd.conf" >"$OUT/miniupnpd.log" 2>&1 &
daemon=$!
sleep 8
kill "$daemon" 2>/dev/null || true
kill $(cat "$OUT/tcpdump.pids") 2>/dev/null || true
sleep 1
