# shellcheck shell=sh disable=SC2034 # sourced by pcp_e2e/run-freebsd.sh, which uses these variables
# The suite hooks of upnp_wire/run-freebsd.sh and run-openbsd.sh: pcp_e2e/run-freebsd.sh sources this
# file after its own functions, so these replace them. Uses the variables of that script. The whole
# corpus of one family runs in one LAN container, both families at once (e2e_run_families); the cases of
# the lease file SKIP (the file is in the VM).
DIR=$ROOT/miniupnpd/tests/upnp_wire
E2E_RUNNER=run_upnp_wire_cases.py
E2E_RUNNER_ARGS="--build igd2"
E2E_PLATFORM=freebsd-igd2; [ "$ROUTER" = openbsd-pf ] && E2E_PLATFORM=openbsd-igd2
E2E_UPNP=    # the driver sets it for the pcp_e2e runner

restart_daemon() { vm sh $ROUTER_SCRIPT restart; }

run_families() {
  e2e_run_families
  $SSH "$PRIV cat /tmp/pcp-e2e/miniupnpd.log" >"$RUN_DIR/daemon.log" 2>&1 || true
}
