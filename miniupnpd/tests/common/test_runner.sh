#!/bin/sh
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
unset E2E_RUNNER
ROOT=$(CDPATH='' cd -- "$HERE/../../.." && pwd) # e2e_lib.sh
# shellcheck source=/dev/null
. "$HERE/e2e_lib.sh"
for action in e2e_start_family e2e_run_family e2e_run_families e2e_write_report; do
  rc=0
  message=$("$action" 2>&1) || rc=$?
  [ "$rc" = 2 ] && [ "$message" = "The driver must set E2E_RUNNER" ] || {
    echo "$action without E2E_RUNNER returned $rc: $message" >&2
    exit 1
  }
done

e2e_address_plan 1
# shellcheck disable=SC2034 # e2e_start_family
E2E_RUNNER=runner.py
# shellcheck disable=SC2034 # e2e_start_family
DIR=/suite ROOT=/root RUNNER=caller IMAGE=image LAN=lan SELECTED_CASES=
RUN_DIR=$(mktemp -d)
trap 'rm -rf "$RUN_DIR"' EXIT
# shellcheck disable=SC2034 # e2e_start_family
DOCKER=record
record() { echo "$*" >"$RUN_DIR/command"; }
E2E_CLIENT6=fd42:1::2 E2E_ROUTE=1 e2e_start_family ipv6 ""
grep -q "CLIENT_ROUTE=${WAN6}/64 .*CLIENT_GATEWAY=${LAN6}1 .*PCP_TEST_SECOND_CLIENT_CIDR=fd42:1::2/64" "$RUN_DIR/command"
wire_machines caller:lan:LAN.2,caller:lan:LAN.3,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
e2e_start_family ipv4 ""
grep -q "PCP_TEST_SECOND_CLIENT_CIDR=$LAN4.3/24 .*--second-client $LAN4.3" "$RUN_DIR/command"
wire_machines caller:lan:LAN.2,router:lan:LAN.1,router:wan:WAN.1,endpoint:wan:WAN.2
e2e_start_family ipv6 ""
grep -q 'PCP_TEST_SECOND_CLIENT_CIDR= ' "$RUN_DIR/command"
