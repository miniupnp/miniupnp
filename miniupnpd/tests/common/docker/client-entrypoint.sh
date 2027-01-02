#!/bin/sh
set -eu
# Return WAN traffic through the disposable router rather than Docker's host.
if [ -n "${PCP_TEST_ROUTER4:-}" ]; then
	ip route replace "$PCP_TEST_WAN4.0/24" via "$PCP_TEST_ROUTER4" dev eth0
	ip -6 route replace "$PCP_TEST_WAN6_PREFIX::/64" via "$PCP_TEST_ROUTER6" dev eth0
fi
if [ -n "${CLIENT_ROUTE:-}" ]; then
	ip route replace "$CLIENT_ROUTE" via "$CLIENT_GATEWAY" dev eth0
fi
case "${PCP_TEST_SECOND_CLIENT_CIDR:-}" in
"") ;;
*:*)
	if [ -n "${CLIENT_ROUTE:-}" ]; then
		ip -6 address replace "$PCP_TEST_SECOND_CLIENT_CIDR" dev eth0 nodad
	elif [ -n "${CLIENT_GATEWAY:-}" ]; then
		ip -6 address add "$PCP_TEST_SECOND_CLIENT_CIDR" dev eth0 nodad preferred_lft 0
	else
		ip -6 address add "$PCP_TEST_SECOND_CLIENT_CIDR" dev eth0 nodad
	fi ;;
*) ip address add "$PCP_TEST_SECOND_CLIENT_CIDR" dev eth0 ;;
esac
exec python3 "$@"
