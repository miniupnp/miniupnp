#!/bin/sh
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
unset E2E_RUNNER
# shellcheck source=/dev/null
. "$HERE/e2e_lib.sh"
for action in e2e_start_family e2e_write_report; do
  rc=0
  message=$("$action" 2>&1) || rc=$?
  [ "$rc" = 2 ] && [ "$message" = "The driver must set E2E_RUNNER" ] || {
    echo "$action without E2E_RUNNER returned $rc: $message" >&2
    exit 1
  }
done
