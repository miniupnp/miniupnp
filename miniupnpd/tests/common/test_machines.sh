#!/bin/sh
set -eu
HERE=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=/dev/null
. "$HERE/machines.sh"
# shellcheck disable=SC2034 # fixture values for machines.sh
LAN4=192.0.2 LAN6=2001:db8:1:: WAN4=198.51.100 WAN6=2001:db8:2::
# shellcheck disable=SC2034 # fixture values for machines.sh
DOCKER=fake RUNNER_LAN=client CLIENT_IF=c LAN_IF=l WAN_IF=w
fake() { echo "$*"; }
ifconfig() { echo "$*"; }
bsd_exec() { echo "$*"; }
sleep() { :; }
base=caller:lan:LAN.2,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
plan=$base,router:lan:LAN.7,router:wan:WAN.8,caller:lan:LAN.9
if machine_extras "$base,endpoint:wan:WAN.4"; then exit 1; fi
docker_machines "$plan" >/dev/null
[ "$PCP_TEST_ROUTER_ALIASES" = " eth0=192.0.2.7/24 eth0=2001:db8:1::7/64 wan0=198.51.100.8/24 wan0=2001:db8:2::8/64" ]
[ "$(docker_machines "$base")" = "exec client ip address del 192.0.2.9/24 dev eth0
exec client ip address del 2001:db8:1::9/64 dev eth0" ]
[ "$(bsd_machines "$plan" && bsd_machines "$base")" = "l inet 192.0.2.7/32 alias
l inet6 2001:db8:1::7/64 alias
w inet 198.51.100.8/32 alias
w inet6 2001:db8:2::8/64 alias
client ifconfig c inet 192.0.2.9/32 alias
client ifconfig c inet6 2001:db8:1::9/64 alias
l inet 192.0.2.7 -alias
l inet6 2001:db8:1::7 -alias
w inet 198.51.100.8 -alias
w inet6 2001:db8:2::8 -alias
client ifconfig c inet 192.0.2.9 -alias
client ifconfig c inet6 2001:db8:1::9 -alias" ]
