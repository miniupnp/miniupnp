#!/bin/sh
# Runs inside the FreeBSD or OpenBSD VM as root, from the repository root.
#
# Builds miniupnpd with pf, the PCP lease file and PCP PEER (as the Docker
# image) and creates a router topology of bsd_switch networks (WAN + two LANs,
# default route out of the WAN), with a bsd_host on each: the client of the
# runner on LAN1, and hosts whose switch ports daemon-restart.sh captures on.
# The interfaces go to topology.env for the other scripts.
set -eu

WORK=/tmp/pcp-fixture
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck disable=SC2034 # read by e2e_address_plan
ROOT=$(CDPATH='' cd -- "$HERE/../../.." && pwd)
. "$HERE/../common/guest_lib.sh"
. "$HERE/../common/e2e_lib.sh"
e2e_address_plan "${PCP_TEST_SLOT:-}"
rm -rf "$WORK"
mkdir -p "$WORK"

# gmake, pkgconf and (on FreeBSD 15) a static libpfctl plus its header come
# from the prepared VM image.
PEER_OPTION=$(freebsd_peer_option)
(cd miniupnpd && ./configure --firewall=pf --ipv6 --leasefile $PEER_OPTION --disable-tests >/dev/null \
	&& freebsd_link_pfctl \
	&& CPPFLAGS="-DPCP_ANNOUNCE_COUNT=5" make -f Makefile.bsd >"$WORK/build.log" 2>&1) || {
	tail -40 "$WORK/build.log" >&2
	echo "FAIL: build" >&2
	exit 1
}

OS=$(uname)
[ "$OS" = OpenBSD ] || { kldload -n if_epair if_bridge pf || true; }
# lan = LAN1, lan1 = LAN2, wan = WAN; a host on each, to be captured on (daemon-restart.sh)
bsd_switch lan "$LAN4.1" "${LAN6}1"
LAN_IF=$SWITCH_IF
bsd_switch lan1 "$SECOND_LAN4.1" "${SECOND_LAN6}1"
LAN1_IF=$SWITCH_IF
bsd_switch wan "$WAN4.1" "${WAN6}1"
WAN_IF=$SWITCH_IF
[ "$OS" = OpenBSD ] || sysctl net.link.bridge.pfil_member=0 net.link.bridge.pfil_bridge=1 >/dev/null
bsd_host client lan "$LAN4.2" "${LAN6}2"
CLIENT_IF=$HOST_IF CLIENT_PORT=$HOST_PORT
bsd_host lan1 lan1 "$SECOND_LAN4.2" "${SECOND_LAN6}2"
LAN1_PORT=$HOST_PORT
bsd_host wan wan "$WAN4.2" "${WAN6}2"
WAN_PORT=$HOST_PORT
sleep 3 # let IPv6 DAD finish
cat >"$WORK/topology.env" <<ENV
LAN_IF=$LAN_IF
WAN_IF=$WAN_IF
CLIENT_IF=$CLIENT_IF
CLIENT_PORT=$CLIENT_PORT
LAN1_PORT=$LAN1_PORT
WAN_PORT=$WAN_PORT
PLATFORM=$(echo "$OS" | tr '[:upper:]' '[:lower:]')
ENV

freebsd_clear_default_routes

# Like a real router, send the default route out of the WAN so multicast
# without an explicit output interface would leave through it.
route -n add -net default "$WAN4.2" >/dev/null 2>&1 \
	|| route -n change -net default "$WAN4.2"
route -n add -inet6 default "${WAN6}2" >/dev/null 2>&1 \
	|| route -n change -inet6 default "${WAN6}2"

# nat-anchor: the NAT rules of the PCP PEER mappings are in the anchor. OpenBSD has no
# nat-anchor: it translates in the filter rules.
{
	[ "$OS" = OpenBSD ] || printf 'nat-anchor "miniupnpd"\nrdr-anchor "miniupnpd"\n'
	printf 'anchor "miniupnpd"\npass all\n'
} >"$WORK/pf.conf"
pfctl -F all >/dev/null 2>&1 || true
pfctl -e >/dev/null 2>&1 || true
pfctl -f "$WORK/pf.conf"

cat >"$WORK/miniupnpd.conf" <<CONF
ext_ifname=$WAN_IF
ext_allow_private_ipv4=yes
listening_ip=$LAN_IF
listening_ip=$LAN1_IF
enable_upnp=no
enable_pcp_pmp=yes
max_lifetime=600
secure_mode=yes
allow 1024-65535 0.0.0.0/0 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
CONF
known_option log_level=info >>"$WORK/miniupnpd.conf"

echo "$OS fixture ready"
