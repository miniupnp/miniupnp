#!/bin/sh
# upnp_e2e with an OpenBSD pf router in QEMU: run-freebsd.sh with the router of pcp_e2e/run-openbsd.sh
# (the same fixture, slots, options and runs). The results go into the openbsd-<run> columns of
# status.md.
#
#   run-openbsd.sh [--slot N] [--case NAME]... [--output DIR]
#
# PCP_TEST_OPENBSD_VERSION picks the release (default 8.0).
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PCP_E2E_ROUTER=openbsd-pf
PCP_E2E_ARTIFACT_DIR="${PCP_E2E_ARTIFACT_DIR:-$HERE/../../../.tmp/tests/upnp_e2e/openbsd}"
export PCP_E2E_ROUTER PCP_E2E_ARTIFACT_DIR
export E2E_SCRIPT="${E2E_SCRIPT:-$0}"   # the usage and --help of e2e_parse_args
exec sh "$HERE/run-freebsd.sh" "$@"
