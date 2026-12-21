#!/bin/sh
set -eu
HERE=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=/dev/null
. "$HERE/../common/e2e_lib.sh"
# shellcheck source=/dev/null
. "$HERE/docker-machines.sh"
# shellcheck disable=SC2034 # fixture values for machine_extras and docker_machines
LAN4=192.0.2 LAN6=2001:db8:1:: WAN4=198.51.100 WAN6=2001:db8:2:: DOCKER=fake RUNNER_LAN=client
fake() { echo "$*"; }
base=caller:lan:LAN.2,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
plan=$base,router:lan:LAN.7,router:wan:WAN.8,caller:lan:LAN.9
docker_machines "$plan" >/dev/null
[ "$PCP_TEST_ROUTER_ALIASES" = " eth0=192.0.2.7/24 eth0=2001:db8:1::7/64 wan0=198.51.100.8/24 wan0=2001:db8:2::8/64" ]
[ "$(docker_machines "$base")" = "exec client ip address del 192.0.2.9/24 dev eth0
exec client ip address del 2001:db8:1::9/64 dev eth0" ]
