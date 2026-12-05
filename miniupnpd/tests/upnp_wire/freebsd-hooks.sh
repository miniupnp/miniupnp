# shellcheck shell=sh disable=SC2034 # sourced by pcp_e2e/run-freebsd.sh, which uses these variables
# The suite hooks of upnp_wire/run-freebsd.sh and run-openbsd.sh: pcp_e2e/run-freebsd.sh sources this
# file after its own functions, so these replace them. Uses the variables of that script. The whole
# corpus of one family runs in one LAN container, both families at once (e2e_run_families); the runner
# reads the lease files in the VM through the driver (--lease-file-call, read_lease_files).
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
  E2E_RUNNER_ARGS="$UPNP_RUN_ARGS $UPNP_WIRE_ALL_CASES"
  E2E_CONFIGURE_OPTIONS=$UPNP_RUN_CONFIGURE
  E2E_EXTRA_CONF="$UPNP_WIRE_CONF${UPNP_RUN_CONF:+,$UPNP_RUN_CONF}"
}

restart_daemon() { vm sh $ROUTER_SCRIPT restart; }

# the lease_file and lease_file6 of pf-router.sh; a file the daemon did not write yet has no lines
read_lease_files() { vm "cat /var/tmp/miniupnpd.leases /var/tmp/miniupnpd.leases6 2>/dev/null; true"; }

run_families() {
  e2e_run_families --lease-file-call
  $SSH "$PRIV cat /tmp/pcp-e2e/miniupnpd.log" >"$RUN_DIR/daemon.log" 2>&1 || true
}
