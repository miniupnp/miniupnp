#!/bin/sh
set -eu
HERE=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=/dev/null
. "$HERE/../common/e2e_lib.sh"
# shellcheck source=/dev/null
. "$HERE/../common/guest_lib.sh"
fixture_plan=$(python3 "$HERE/../common/address_plan.py" self-test) || exit 2
eval "$fixture_plan"
# shellcheck disable=SC2034 # fixture values for bsd_machines
CLIENT_IF=c LAN_IF=l WAN_IF=w
ifconfig() { :; }
bsd_exec() { :; }
base=caller:lan:LAN.2,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
# shellcheck source=/dev/null
. "$HERE/vm-machines.sh"
runner() {
  case "$*" in
    *--list-machines*) printf '%s\n' "default $base" "two-clients $base,caller:lan:LAN.3" ;;
    *) cat >/dev/null; echo "RUN $*" ;;
  esac
}
[ "$(vm_runs --family ipv4 </dev/null | grep '^RUN')" = "RUN --machines default --family ipv4
RUN --machines two-clients --second-client $LAN4.3 --family ipv4" ]
