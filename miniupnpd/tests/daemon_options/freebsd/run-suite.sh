#!/bin/sh
# Runs inside the FreeBSD or OpenBSD VM as root, from the daemon tree: the daemon_options corpus on pf.
#
#   run-suite.sh RESULTS_DIR
#
# The topology, with hosts that share the root filesystem (bsd_host in common/guest_lib.sh: vnet
# jails on FreeBSD, as pcp_wire/freebsd, routing domains on OpenBSD):
#   LAN 172.28.41.1: host client (.2), host neighbour (.3, an HTTP server)
#   WAN 198.51.100.1: host wan (.3, the runner; .5, the STUN server)
# The runner cannot run on the router: the daemon ignores a sender it routes through lo0.
# OpenBSD translates in its filter rules: its main ruleset has no rdr-anchor and no nat-anchor.
set -eu

[ "$#" -eq 1 ] || { echo "usage: $0 RESULTS_DIR" >&2; exit 2; }
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
RESULTS=$(CDPATH='' cd -- "$1" && pwd)
RUNNER=$HERE/run_daemon_options_cases.py
WORK=/tmp/daemon-options
LOG=$WORK/miniupnpd.log
CALLS=$WORK/calls
LAN4=172.28.41 LAN6=2001:db8:1:: WAN4=198.51.100 WAN6=2001:db8:9000::
LEASES="/var/tmp/miniupnpd.leases /var/tmp/miniupnpd.leases6 /var/tmp/other.leases /var/tmp/pinholes.leases"
STATUS=0
OS=$(uname)
PLATFORM=$(echo "$OS" | tr '[:upper:]' '[:lower:]')
rm -rf "$WORK"
mkdir -p "$CALLS"
. "$HERE/../common/guest_lib.sh"
. "$HERE/../common/e2e_lib.sh"

# the build of run-docker.sh, as pcp_e2e builds it: PCP PEER only where pf supports it, and no
# PF_ENABLE_FILTER_RULES (pf/obsdrdr.c does not compile with it, so queue, quickrules and the
# STUN filter test fail)
peer=$(freebsd_peer_option)     # reads miniupnpd/pcpserver.c, so before the cd
(cd miniupnpd && ./configure --firewall=pf --ipv6 --leasefile $peer --igd2 --vendorcfg --https --disable-tests >/dev/null \
	&& freebsd_link_pfctl \
	&& { grep -q lssl bsdmake.inc || echo 'LIBS += -lssl -lcrypto' >> bsdmake.inc; } \
	&& make -f Makefile.bsd >"$WORK/build.log" 2>&1) || {
	tail -40 "$WORK/build.log" >&2
	echo "FAIL: build" >&2
	exit 1
}
mkdir -p /etc/miniupnpd
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=router -days 2 \
	-keyout /etc/miniupnpd/private-key.pem -out /etc/miniupnpd/certificate.pem 2>/dev/null

CALL_LOOP=
cleanup() {
	result=$?
	trap - EXIT INT TERM
	[ -z "$CALL_LOOP" ] || kill "$CALL_LOOP" 2>/dev/null || true
	pkill -x miniupnpd 2>/dev/null || true
	for name in client neighbour wan; do bsd_remove "$name"; done
	exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[ "$OS" = OpenBSD ] || kldload -n if_epair if_bridge pf || true
bsd_switch lan "$LAN4.1" "${LAN6}1"
LAN_IF=$SWITCH_IF
bsd_switch wan "$WAN4.1" "${WAN6}1"
WAN_IF=$SWITCH_IF
sysctl net.inet.ip.forwarding=1 >/dev/null
sysctl net.inet6.ip6.forwarding=1 >/dev/null
# pf sees the bridge, where the rules of the daemon are, not its members (OpenBSD: the vport)
[ "$OS" = OpenBSD ] || sysctl net.link.bridge.pfil_member=0 net.link.bridge.pfil_bridge=1 >/dev/null
bsd_host client lan "$LAN4.2" "${LAN6}2" "$LAN4.1" "${LAN6}1"
bsd_host neighbour lan "$LAN4.3" "${LAN6}3" "$LAN4.1" "${LAN6}1"
bsd_host wan wan "$WAN4.3" "${WAN6}3" "$WAN4.1" "${WAN6}1"
bsd_exec wan ifconfig "$HOST_IF" inet "$WAN4.5/32" alias
sleep 3 # let IPv6 DAD finish

# the VM's own default routes would win over the WAN; SSH keeps the connected route
freebsd_clear_default_routes
route -n add -net default "$WAN4.3" >/dev/null
route -n add -inet6 default "${WAN6}3" >/dev/null

mkdir -p "$WORK/srv"
echo neighbour-served >"$WORK/srv/index.html"
# not http.server: HTTPServer looks up the name of its address before listen(), and a jail has no DNS
bsd_exec neighbour sh -c "cd $WORK/srv && exec python3 -c \"
import http.server, socketserver
socketserver.TCPServer(('$LAN4.3', 45300), http.server.SimpleHTTPRequestHandler).serve_forever()\"" >/dev/null 2>&1 &
bsd_exec wan python3 "$HERE/stun_server.py" >/dev/null 2>&1 &
attempt=0
until bsd_exec client sh -c ". '$HERE/../common/guest_lib.sh' && bsd_fetch http://$LAN4.3:45300/"; do
	attempt=$((attempt + 1))
	[ "$attempt" -lt 100 ] || { echo "FAIL: the neighbour's HTTP server did not start" >&2; exit 1; }
	sleep 0.1
done

{
	if [ "$OS" != OpenBSD ]; then
		echo 'nat-anchor "miniupnpd"'
		echo 'rdr-anchor "miniupnpd"'
	fi
	cat <<PF
block in on $WAN_IF all
pass in quick on $WAN_IF inet6 proto icmp6 icmp6-type { neighbrsol, neighbradv }
anchor "miniupnpd"
pass in on $LAN_IF all keep state
pass out all keep state
PF
} >"$WORK/pf.conf"
pfctl -F all >/dev/null 2>&1 || true
pfctl -e >/dev/null 2>&1 || true
pfctl -f "$WORK/pf.conf"

cat >"$WORK/base.conf" <<CONF
ext_ifname=$WAN_IF
ext_allow_private_ipv4=yes
listening_ip=$LAN_IF
enable_upnp=no
enable_pcp_pmp=yes
lease_file=/var/tmp/miniupnpd.leases
max_lifetime=600
secure_mode=yes
allow 1024-65535 0.0.0.0/0 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
CONF
known_option log_level=info >>"$WORK/base.conf"

listening() { grep -Ec 'Listening for|HTTP listening' "$LOG" || true; }

# start_process: the daemon of $WORK/opt.conf; ready at a listening line it wrote after this call.
# The rules go, as after a reboot, and the lease file stays. A daemon which exits fails; one which
# runs without a listening line stops the whole run (the main shell, $$, also from the router
# call loop): the harness cannot tell whether it works, so it writes no case results.
start_process() {
	pkill -x miniupnpd 2>/dev/null || true
	sleep 0.3
	for anchor in miniupnpd optanchor; do pfctl -a "$anchor" -F all >/dev/null 2>&1 || true; done
	before=$(listening)
	miniupnpd/miniupnpd -d -f "$WORK/opt.conf" >>"$LOG" 2>&1 &
	process=$!
	attempt=0
	while [ "$attempt" -lt 150 ]; do
		kill -0 "$process" 2>/dev/null || return 1
		if [ "$(listening)" -gt "$before" ]; then sleep 0.5; return 0; fi
		attempt=$((attempt + 1))
		sleep 0.1
	done
	kill -0 "$process" 2>/dev/null || return 1
	echo "ERROR: the daemon runs but logged no listening line; stopping the run" >&2
	kill -TERM $$
	return 1
}

# the router's LAN address .1, with lan4-secondary-router (lan_addresses below)
lan_has_router_address() {
	ifconfig "$LAN_IF" | grep -qF "inet $LAN4.1 "
}
# on FreeBSD the CARP address is on the LAN interface, with a vhid; on OpenBSD on carp1, whose
# carpdev is the LAN interface
lan_router_address_is_carp() {
	if [ "$OS" = OpenBSD ]; then
		ifconfig carp1 2>/dev/null | grep -qF "inet $LAN4.1 "
	else
		ifconfig "$LAN_IF" | grep -F "inet $LAN4.1 " | grep -q vhid
	fi
}
lan_carp_interface() {
	if [ "$OS" = OpenBSD ]; then echo carp1; else echo "$LAN_IF"; fi
}
# lan_carp_state STATE: the CARP address .1 of vhid 1 in STATE; with advbase 254 a backup, which
# hears no master, keeps its state for 762 seconds
lan_carp_state() {
	if ! lan_router_address_is_carp; then
		! lan_has_router_address || ifconfig "$LAN_IF" inet "$LAN4.1" delete || return
		if [ "$OS" = OpenBSD ]; then
			ifconfig carp1 create && ifconfig carp1 carpdev "$LAN_IF" vhid 1 advbase 254 &&
				ifconfig carp1 inet "$LAN4.1/32" up || return
		else
			kldload -n carp && ifconfig "$LAN_IF" inet vhid 1 advbase 254 "$LAN4.1/32" alias || return
		fi
	fi
	ifconfig "$(lan_carp_interface)" vhid 1 state "$1" &&
		ifconfig "$(lan_carp_interface)" | sed -n 's/.*carp: \([A-Z]*\).*/carp: \1/p'
}
# lan_carp_remove: no CARP address .1 any more
lan_carp_remove() {
	if [ "$OS" = OpenBSD ]; then
		! ifconfig carp1 >/dev/null 2>&1 || ifconfig carp1 destroy
	else
		! lan_router_address_is_carp || ifconfig "$LAN_IF" inet "$LAN4.1" delete
	fi
}

router_call() {
	case $1 in
		# OpenBSD has no separate nat ruleset to show
		ruleset) [ "$OS" = OpenBSD ] || pfctl -a 'miniupnpd/*' -sn; pfctl -a 'miniupnpd/*' -sr ;;
		ruleset:*) [ "$OS" = OpenBSD ] || pfctl -a "${1#ruleset:}" -sn; pfctl -a "${1#ruleset:}" -sr ;;
		log) cat "$LOG" ;;
		cat:*) cat "$(printf '%s' "${1#cat:}" | sed 's#/var/lib/miniupnpd#/var/tmp#')" ;;
		restart) start_process && echo restarted ;;
		# a reload of the firewall: the rules are gone, and the daemon is not told
		# (the rules are in the anchor itself, or in child anchors of it)
		firewall-flush)
			for child in $(pfctl -a miniupnpd -sA); do pfctl -a "$child" -F all; done >/dev/null 2>&1
			pfctl -a miniupnpd -F all >/dev/null 2>&1
			echo flushed ;;
		wan-reserved) echo changed ;;	# the WAN of this fixture is reserved already
		# with lan4-secondary-router: the secondary LAN address goes, as a VRRP address does on a
		# backup router (lan_addresses puts it back for the next daemon)
		lan4-secondary-drop) ifconfig "$LAN_IF" inet "$LAN4.1" delete && echo dropped ;;
		# with lan4-secondary-router: .1 becomes the CARP address of vhid 1, in STATE (backup or master),
		# as on a CARP router, which keeps the address in either state
		lan4-secondary-carp:*) lan_carp_state "${1#lan4-secondary-carp:}" ;;
		wan-probe:*) bsd_exec wan python3 -c "
import urllib.request
try:
    print(urllib.request.urlopen('http://$WAN4.1:${1#wan-probe:}/', timeout=5).read().decode())
except OSError as error:
    print('no connection', error)" ;;
		*) echo "unknown router command: $1" ;;
	esac
}

(
	while :; do
		e2e_serve_router_calls "$CALLS" || sleep 0.05
	done
) &
CALL_LOOP=$!

# start_daemon MACHINE CONFIG-WORD...: this router setup (fixtures separated by commas, or -) and the
# base configuration with these lines in place of its own
start_daemon() {
	lan_addresses "$1"
	lan6_addresses "$1"
	shift
	anchor=miniupnpd
	pkill -x miniupnpd 2>/dev/null || true
	# a daemon with PCP lease records keeps them in FILE.pcp beside each lease file
	for lease in $LEASES; do rm -f "$lease" "$lease.pcp"; done
	: >"$LOG"
	: >"$WORK/extra.conf"
	for word in "$@"; do
		line=$(printf '%s' "$word" | tr + ' ' | sed -e "s/@WAN4@/$WAN4/g" -e "s/@LAN4@/$LAN4/g" -e "s/@LAN6@/$LAN6/g" \
			-e "s/eth0/$LAN_IF/g" -e 's#/var/lib/miniupnpd#/var/tmp#g')
		[ "${line%%=*}" != anchor ] || anchor=${line#*=}
		printf '%s\n' "$line" >>"$WORK/extra.conf"
	done
	# the lines replace the base lines of the same option, as PCP_TEST_CONF_REPLACE does on Docker
	awk -f "$HERE/../common/docker/conf_replace.awk" "$WORK/extra.conf" "$WORK/base.conf" >"$WORK/opt.conf"
	grep -v '=@OFF@$' "$WORK/extra.conf" >>"$WORK/opt.conf" || true
	# the main ruleset calls the anchor of this configuration
	sed -E "s/anchor \"[^\"]*\"/anchor \"$anchor\"/" "$WORK/pf.conf" >"$WORK/pf.conf.new"
	mv "$WORK/pf.conf.new" "$WORK/pf.conf"
	pfctl -f "$WORK/pf.conf"
	start_process
}

# lan_addresses MACHINE: with lan4-secondary-router, the router's LAN address becomes a secondary
# address, after .253 of its subnet, as a CARP or VRRP address is; the next setup without it gets the
# LAN address alone again. Other setups change nothing. The router call lan4-secondary-drop may have
# removed .1, and lan4-secondary-carp made it a CARP address: it is put back as a plain one.
LAN_SECONDARY=
lan_addresses() {
	if case ",$1," in *,lan4-secondary-router,*) true ;; *) false ;; esac; then
		if [ -z "$LAN_SECONDARY" ]; then
			ifconfig "$LAN_IF" inet "$LAN4.1" delete
			ifconfig "$LAN_IF" inet "$LAN4.253/24" alias
			LAN_SECONDARY=1
		fi
		lan_carp_remove
		lan_has_router_address || ifconfig "$LAN_IF" inet "$LAN4.1/32" alias
	elif [ -n "$LAN_SECONDARY" ]; then
		lan_carp_remove
		! lan_has_router_address || ifconfig "$LAN_IF" inet "$LAN4.1" delete
		ifconfig "$LAN_IF" inet "$LAN4.253" delete
		ifconfig "$LAN_IF" inet "$LAN4.1/24" alias
		LAN_SECONDARY=
	fi
}

# lan6_addresses MACHINE: with lan6-secondary-router, the router's LAN gets ::fd of its prefix too and
# its LAN address is deprecated (pltime 0), so that the kernel picks ::fd as a source address, as it
# may for a CARP or VRRP address; the next setup without it gets the LAN address alone again. Both
# wait for duplicate address detection.
LAN6_SECONDARY=
lan6_addresses() {
	if case ",$1," in *,lan6-secondary-router,*) true ;; *) false ;; esac; then
		[ -z "$LAN6_SECONDARY" ] || return 0
		ifconfig "$LAN_IF" inet6 "${LAN6}1" delete
		ifconfig "$LAN_IF" inet6 "${LAN6}fd" prefixlen 64 alias
		ifconfig "$LAN_IF" inet6 "${LAN6}1" prefixlen 64 alias pltime 0
		LAN6_SECONDARY=1
	elif [ -n "$LAN6_SECONDARY" ]; then
		ifconfig "$LAN_IF" inet6 "${LAN6}fd" delete
		ifconfig "$LAN_IF" inet6 "${LAN6}1" delete
		ifconfig "$LAN_IF" inet6 "${LAN6}1" prefixlen 64 alias
		LAN6_SECONDARY=
	else
		return 0
	fi
	# duplicate address detection takes about a second; 20 tries of 0.5 s
	tries=0
	while ifconfig "$LAN_IF" | grep -q tentative && [ "$tries" -lt 20 ]; do
		sleep 0.5
		tries=$((tries + 1))
	done
	ifconfig "$LAN_IF" | grep inet6
}

case_args=
for selected in ${DAEMON_OPTIONS_CASES:-}; do case_args="$case_args --case $selected"; done
# shellcheck disable=SC2086
runs=$(python3 "$RUNNER" --list-runs --platform "$PLATFORM" $case_args)
active=-
while read -r side family machine config; do
	[ -n "$side" ] || continue
	if [ "$machine $config" != "$active" ]; then
		active="$machine $config"
		label=${config:-fixture defaults}
		[ "$machine" = - ] || label="$label; router: $machine"
		echo "=== daemon: $label"
		down=
		# shellcheck disable=SC2086
		start_daemon "$machine" $config || down=--daemon-down
	fi
	if [ "$side" = lan ]; then jail=client host4=$LAN4.1 host6=${LAN6}1
	else jail=wan host4=$WAN4.1 host6=${WAN6}1; fi
	host=$host4
	[ "$family" = ipv4 ] || host=$host6
	set --
	for word in $config; do set -- "$@" --config "$word"; done
	for fixture in $(printf '%s' "$machine" | tr , ' '); do
		[ "$fixture" = - ] || set -- "$@" --machine "$fixture"
	done
	# shellcheck disable=SC2086
	bsd_exec "$jail" env PYTHONDONTWRITEBYTECODE=1 python3 "$RUNNER" --router-call-dir "$CALLS" $down $case_args \
		--host "$host" --family "$family" --side "$side" --platform "$PLATFORM" \
		--status-file "$RESULTS/status.md" --status-data-file "$RESULTS/status-data.json" \
		--run-info "daemon=${DAEMON_OPTIONS_DAEMON:-unknown}" --run-info "router=$OS pf" "$@" </dev/null || STATUS=1
done <<EOF
$runs
EOF
cp "$LOG" "$RESULTS/miniupnpd-last.log" 2>/dev/null || true
exit "$STATUS"
