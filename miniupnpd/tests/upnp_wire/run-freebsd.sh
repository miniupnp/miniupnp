#!/bin/sh
# upnp_wire with a FreeBSD pf router in QEMU: the fixture of pcp_e2e/run-freebsd.sh (its slots, --reuse,
# up, down, ssh), and a runner in a LAN container. One call runs the runs of run-docker.sh, with its options
# and UPNP_WIRE_BUILDS: every case of each build, then the strict-path cases on the same built with --strict
# (the VM builds again when the configure options change). The results go into the freebsd-<run> columns of status.md. Options and
# environment: see pcp_e2e/run-freebsd.sh.
#
#   run-freebsd.sh [--base|--strict] [--igd1|--igd2|--igd1-light|--igd2-desc-v1]... [--all-cases] [--slot N] [--case NAME]... [--output DIR]
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../common/e2e_lib.sh"   # upnp_runs, upnp_run
upnp_list_runs "$HERE/run_upnp_wire_cases.py"
export UPNP_RUNS
builds='' versions='' UPNP_WIRE_ALL_CASES=''
args=$#
while [ "$args" -gt 0 ]; do
  argument=$1; shift; args=$((args - 1))
  case "$argument" in
    --base) builds="$builds base" ;;
    --strict) builds="$builds strict" ;;
    --all-cases) UPNP_WIRE_ALL_CASES=--all-cases ;;
    --*) if upnp_is_build "${argument#--}"; then versions="$versions ${argument#--}"; else set -- "$@" "$argument"; fi ;;
    *) set -- "$@" "$argument" ;;
  esac
done
UPNP_WIRE_PHASES=$(upnp_runs "${builds:-base strict}" "${versions:-${UPNP_WIRE_BUILDS:-$(upnp_default_builds)}}")
export UPNP_WIRE_PHASES="${UPNP_WIRE_PHASES% }"
# the miniupnpd.conf lines of every run; upnp_run adds those of a run (freebsd-hooks.sh)
UPNP_WIRE_CONF="uuid=$(sed -n 's/^uuid: //p' "$HERE/upnp-wire-cases.yaml"),notify_interval=10"
export UPNP_WIRE_CONF UPNP_WIRE_ALL_CASES
# the build and the configuration of the first phase, which the fixture starts (phase_settings of
# freebsd-hooks.sh gives the same)
upnp_run "${UPNP_WIRE_PHASES%% *}"
export E2E_CONFIGURE_OPTIONS="$UPNP_RUN_CONFIGURE"
export E2E_EXTRA_CONF="$UPNP_WIRE_CONF${UPNP_RUN_CONF:+,$UPNP_RUN_CONF}"
export PCP_E2E_SUITE_HOOKS="$HERE/freebsd-hooks.sh"
export PCP_E2E_RESTART=0
export PCP_E2E_ARTIFACT_DIR="${PCP_E2E_ARTIFACT_DIR:-$HERE/../../../.tmp/tests/upnp_wire/freebsd}"
export E2E_STATUS_FILE="${UPNP_WIRE_STATUS_FILE:-$HERE/status.md}"
export E2E_STATUS_DATA_FILE="${UPNP_WIRE_STATUS_DATA_FILE:-$HERE/../../../.tmp/tests/upnp_wire/status-data.json}"
export E2E_SCRIPT="${E2E_SCRIPT:-$0}"   # the usage and --help of e2e_parse_args
exec sh "$HERE/../pcp_e2e/run-freebsd.sh" "$@"
