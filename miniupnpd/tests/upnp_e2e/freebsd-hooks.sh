# shellcheck shell=sh disable=SC2034 # sourced by pcp_e2e/run-freebsd.sh, which uses these variables
# The suite hooks of upnp_e2e/run-freebsd.sh and run-openbsd.sh: pcp_e2e/run-freebsd.sh sources this
# file after its own functions, so these replace them. Uses the variables of that script. A restart
# case asks for the restart itself (router_call restart, after its first request).
DIR=$ROOT/miniupnpd/tests/upnp_e2e
E2E_RUNNER=run_upnp_e2e_cases.py
E2E_UPNP=    # the driver sets it for the pcp_e2e runner
E2E_NAT66=   # the same

# The runs of run-docker.sh (UPNP_E2E_PHASES, from run-freebsd.sh); upnp_run gives the build and configuration
# of each, enter_phase of pcp_e2e/run-freebsd.sh starts them.
E2E_PHASES=$UPNP_E2E_PHASES
phase_settings() {
  upnp_run "$1"
  E2E_RUNNER_ARGS=$UPNP_RUN_ARGS
  E2E_CONFIGURE_OPTIONS=$UPNP_RUN_CONFIGURE
  E2E_EXTRA_CONF=$UPNP_RUN_CONF
}

restart_daemon() { vm sh $ROUTER_SCRIPT restart; }
