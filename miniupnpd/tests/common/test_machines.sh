#!/bin/sh
set -eu
HERE=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=/dev/null
. "$HERE/e2e_lib.sh"
# shellcheck source=/dev/null
. "$HERE/guest_lib.sh"
fixture_plan=$(python3 "$HERE/address_plan.py" self-test) || exit 2
eval "$fixture_plan"
# shellcheck disable=SC2034 # fixture values for bsd_machines
CLIENT_IF=c LAN_IF=l WAN_IF=w
ifconfig() { echo "$*"; }
bsd_exec() { echo "$*"; }
sleep() { :; }
base=caller:lan:LAN.2,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
plan=$base,router:lan:LAN.7,router:wan:WAN.8,caller:lan:LAN.9
if machine_extras "$base,endpoint:wan:WAN.4"; then exit 1; fi
if machine_extras "$base" endpoint:wan:WAN.130; then exit 1; fi
[ -z "$(machine_extras "$base,endpoint:wan:WAN.130" endpoint:wan:WAN.130)" ]
wire_machines "$base" && [ -z "$second" ]
wire_machines "$base,caller:lan:LAN.3" && [ "$second" = 3 ]
if wire_machines "$plan"; then exit 1; fi
if wire_machines "$base,caller:lan:LAN.3,caller:lan:LAN.4"; then exit 1; fi
[ "$(bsd_machines "$plan" && bsd_machines "$base")" = "l inet $LAN4.7/32 alias
l inet6 ${LAN6}7/64 alias
w inet $WAN4.8/32 alias
w inet6 ${WAN6}8/64 alias
client ifconfig c inet $LAN4.9/32 alias
client ifconfig c inet6 ${LAN6}9/64 alias
l inet $LAN4.7 -alias
l inet6 ${LAN6}7 -alias
w inet $WAN4.8 -alias
w inet6 ${WAN6}8 -alias
client ifconfig c inet $LAN4.9 -alias
client ifconfig c inet6 ${LAN6}9 -alias" ]
if (ifconfig() { return 1; }; bsd_machines "$plan" >/dev/null; true); then exit 1; fi
first=caller:lan:LAN.2,router:lan:LAN.253,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
[ "$(machine_extras "$first")" = "router:lan-first $LAN4.253 ${LAN6}253" ]
if machine_extras "caller:lan:LAN.2,router:lan:LAN.7,router:lan:LAN.8,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2" >/dev/null; then
  exit 1
fi
if wire_machines "$first"; then exit 1; fi
[ "$(bsd_machines "$first" && bsd_machines "$base")" = "l inet $LAN4.1 -alias
l inet $LAN4.253/24 alias
l inet $LAN4.1/32 alias
l inet6 ${LAN6}253/64 alias
l inet $LAN4.253 -alias
l inet $LAN4.1 -alias
l inet $LAN4.1/24 alias
l inet6 ${LAN6}253 -alias" ]
runner() {
  case "$*" in
    *--list-machines*) printf '%s\n' "default $base" "two-clients $base,caller:lan:LAN.3" ;;
    *) cat >/dev/null; echo "RUN $*" ;;
  esac
}
[ "$(vm_runs --family ipv4 </dev/null | grep '^RUN')" = "RUN --machines default --family ipv4
RUN --machines two-clients --second-client $LAN4.3 --family ipv4" ]
