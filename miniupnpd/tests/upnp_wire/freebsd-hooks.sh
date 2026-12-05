# shellcheck shell=sh disable=SC2034 # sourced by pcp_e2e/run-freebsd.sh, which uses these variables
# The suite hooks of upnp_wire/run-freebsd.sh and run-openbsd.sh: pcp_e2e/run-freebsd.sh sources this
# file after its own functions, so these replace them. Uses the variables of that script. The whole
# corpus of one family runs in one LAN container, both families at once (e2e_run_families); the cases of
# the lease file SKIP (the file is in the VM).
DIR=$ROOT/miniupnpd/tests/upnp_wire
E2E_RUNNER=run_upnp_wire_cases.py
E2E_UPNP=    # the driver sets it for the pcp_e2e runner

# The phases of run-docker.sh: every case of each build, then the strict-path cases on
# the same built with --strict (UPNP_WIRE_PHASES, from run-freebsd.sh, may keep fewer); upnp_run gives the
# build and configuration of each, enter_phase of pcp_e2e/run-freebsd.sh starts them. The configure stamp
# makes a change of build a full build (about 5 s), and the next run's first one too.
E2E_PHASES=$UPNP_WIRE_PHASES
phase_settings() {
  upnp_run "$1"
  E2E_RUNNER_ARGS=$UPNP_RUN_ARGS
  E2E_CONFIGURE_OPTIONS=$UPNP_RUN_CONFIGURE
  E2E_EXTRA_CONF="$UPNP_WIRE_CONF${UPNP_RUN_CONF:+,$UPNP_RUN_CONF}"
}

restart_daemon() { vm sh $ROUTER_SCRIPT restart; }

run_families() {
  e2e_run_families
  $SSH "$PRIV cat /tmp/pcp-e2e/miniupnpd.log" >"$RUN_DIR/daemon.log" 2>&1 || true
}
