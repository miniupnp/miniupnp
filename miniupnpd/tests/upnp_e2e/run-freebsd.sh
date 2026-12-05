#!/bin/sh
# upnp_e2e with a FreeBSD pf router in QEMU: the fixture of pcp_e2e/run-freebsd.sh (its slots, --reuse,
# up, down, ssh), and the hooks below in place of the PCP runner. It runs the cases as run-docker.sh does,
# a run per build (the VM builds again when the configure options change). The results go into the freebsd-<run> columns of status.md. Options and environment: see
# pcp_e2e/run-freebsd.sh.
#
#   run-freebsd.sh [--slot N] [--case NAME]... [--output DIR]
#
# UPNP_E2E_BUILDS="igd2 igd1" selects the runs (default igd2 igd1-light).
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../common/e2e_lib.sh"   # upnp_runs, upnp_run
upnp_list_runs "$HERE/run_upnp_e2e_cases.py"
export UPNP_RUNS
export PCP_E2E_SUITE_HOOKS="$HERE/freebsd-hooks.sh"
export PCP_E2E_RESTART=0    # the lease check of pcp_e2e; the restart cases of this corpus replace it
export PCP_E2E_ARTIFACT_DIR="${PCP_E2E_ARTIFACT_DIR:-$HERE/../../../.tmp/tests/upnp_e2e/freebsd}"
export E2E_STATUS_FILE="${UPNP_E2E_STATUS_FILE:-$HERE/status.md}"
export E2E_STATUS_DATA_FILE="${UPNP_E2E_STATUS_DATA_FILE:-$HERE/../../../.tmp/tests/upnp_e2e/status-data.json}"
UPNP_E2E_PHASES=$(upnp_runs base "${UPNP_E2E_BUILDS:-$(upnp_default_builds)}")
export UPNP_E2E_PHASES="${UPNP_E2E_PHASES% }"
# the build and the configuration of the first phase, which the fixture starts (phase_settings of
# freebsd-hooks.sh gives the same)
upnp_run "${UPNP_E2E_PHASES%% *}"
export E2E_CONFIGURE_OPTIONS="$UPNP_RUN_CONFIGURE" E2E_EXTRA_CONF="$UPNP_RUN_CONF"
export E2E_SCRIPT="${E2E_SCRIPT:-$0}"   # the usage and --help of e2e_parse_args
exec sh "$HERE/../pcp_e2e/run-freebsd.sh" "$@"
