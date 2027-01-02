#!/bin/sh
set -eu
HERE=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=/dev/null
. "$HERE/../common/e2e_lib.sh"
# shellcheck source=/dev/null
. "$HERE/docker-machines.sh"
fixture_plan=$(python3 "$HERE/../common/address_plan.py" self-test) || exit 2
eval "$fixture_plan"
# shellcheck disable=SC2034 # fixture values for docker_machines
DOCKER=fake RUNNER_LAN=client
fake() { echo "$*"; }
base=caller:lan:LAN.2,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
plan=$base,router:lan:LAN.7,router:wan:WAN.8,caller:lan:LAN.9
docker_machines "$plan" >/dev/null
[ "$PCP_TEST_ROUTER_ALIASES" = " eth0=$LAN4.7/24 eth0=${LAN6}7/64 wan0=$WAN4.8/24 wan0=${WAN6}8/64" ]
[ "$(docker_machines "$base")" = "exec client ip address del $LAN4.9/24 dev eth0
exec client ip address del ${LAN6}9/64 dev eth0" ]
# shellcheck disable=SC2034 # read by docker_machines
if (fake() { return 1; }; caller_aliases=; docker_machines "$plan" >/dev/null; true); then exit 1; fi
first=caller:lan:LAN.2,router:lan:LAN.253,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
# shellcheck disable=SC2034 # read by docker_machines
caller_aliases=
docker_machines "$first"
[ "$PCP_TEST_LAN4_FIRST" = "$LAN4.253" ]
[ "$PCP_TEST_ROUTER_ALIASES" = " eth0=${LAN6}253/64" ]
docker_machines "$base"
[ -z "$PCP_TEST_LAN4_FIRST" ]
[ -z "$PCP_TEST_ROUTER_ALIASES" ]
