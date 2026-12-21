#!/bin/sh
# Run the self-tests of the harness, then every test suite against the daemon of this tree.
#
#   run-all.sh [--serial] [PLATFORM]...     docker, freebsd, openbsd, debian-iptables (default: all)
#
# PLATFORM names the drivers to run: each SUITE/run-PLATFORM.sh. The suites run at the same time, each on its
# own fixture slot; --serial runs one suite at a time. The platforms of one suite always run one after the
# other: common/freebsd_vm.sh takes a copy of status-data.json into the VM and writes it back at the end, so
# two of them would lose results. Each driver updates its column of SUITE/status.md; its output goes to
# .tmp/tests/run-all/TIME/. Exits 1 when a self-test or a suite failed.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../../../.." && pwd)
tests=$root/miniupnpd/tests
serial=0
if [ "${1:-}" = --serial ]; then serial=1; shift; fi
[ "$#" -gt 0 ] || set -- docker freebsd openbsd debian-iptables
for platform in "$@"; do
  case "$platform" in
    docker|freebsd|openbsd|debian-iptables) ;;
    *) echo "unknown platform: $platform (docker, freebsd, openbsd, debian-iptables)" >&2; exit 2 ;;
  esac
done

nice -n 19 sh "$tests/common/run_self_tests.sh"
export PCP_TEST_SELF_TEST=0    # the drivers need not run them again

logs=$root/.tmp/tests/run-all/$(date -u +%Y-%m-%dT%H-%M-%SZ)
mkdir -p "$logs"
echo "Logs: $logs"
failed=0
running=
# Each suite has its own process group, so that stop() reaches all that its drivers started. It gets INT, as
# from a Ctrl-C on the driver alone: a container whose first process is Python ignores TERM.
stop() {
  trap - HUP INT TERM
  echo "Stopping the drivers, which remove their fixtures (Ctrl-C again: do not wait)" >&2
  for job in $running; do kill -INT "-$job" 2>/dev/null || true; done
  for job in $running; do
    while kill -0 "-$job" 2>/dev/null; do sleep 1; done
  done
  exit "$1"
}
trap 'stop 129' HUP
trap 'stop 130' INT
trap 'stop 143' TERM

# finish: wait for the suites of `running` (PIDs)
finish() {
  for job in $running; do wait "$job" || failed=1; done
  running=
}

# run_suite SUITE LOGS PLATFORM...: the drivers of one suite, with the result of each
# shellcheck disable=SC2016
run_suite='
  suite=$1; logs=$2; shift 2
  failed=0
  for platform in "$@"; do
    driver=$suite/run-$platform.sh
    [ -f "$driver" ] || continue
    name=${suite##*/}-$platform
    result=0
    sh "$driver" >"$logs/$name.log" 2>&1 || result=$?
    if [ "$result" = 0 ]; then
      echo "PASS $name"
    else
      echo "FAIL $name (exit $result): $logs/$name.log"
      failed=1
    fi
  done
  exit "$failed"'

for driver in "$tests"/*/run-docker.sh; do
  # sh starts a background job with INT ignored: env restores it
  setsid env --default-signal=INT nice -n 19 sh -c "$run_suite" run_suite "${driver%/*}" "$logs" "$@" &
  running="$running $!"
  [ "$serial" = 0 ] || finish
done
finish
exit "$failed"
