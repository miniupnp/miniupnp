# Shared steps of the Docker and QEMU drivers of the test suites.
# Source this file after setting ROOT, DIR and DOCKER; set RUN_DIR, RUNNER, LAN and STATUS_FILE, and
# IMAGE and DAEMON_DIR with e2e_image and e2e_build_daemon.  The helpers read and set the drivers' variables on purpose: the
# drivers differ in how they start the daemon, take snapshots and capture packets,
# not in how a case is run and reported.

# Python writes no bytecode caches into the source tree.
export PYTHONDONTWRITEBYTECODE=1

# e2e_timestamp_output "$@": when stdout is a terminal, re-run the calling script
# with every output line prefixed by the time (HH:MM:SS) and exit with its status.
# PCP_E2E_TIMESTAMPS=0 disables it. Call first, before any other output.
e2e_timestamp_output() {
  [ -t 1 ] && [ "${PCP_E2E_TIMESTAMPS:-1}" != 0 ] || return 0
  ts_status=$(mktemp)
  { sh "$0" "$@" 2>&1; echo $? >"$ts_status"; } |
    while IFS= read -r ts_line; do printf '%s %s\n' "$(date +%H:%M:%S)" "$ts_line"; done
  ts_rc=$(cat "$ts_status"); rm -f "$ts_status"
  exit "${ts_rc:-1}"
}

# e2e_address_plan SLOT: the addresses of one fixture, so fixtures run side by side (Docker refuses
# networks whose subnets overlap: bridges share the routing table of the host). Slots 1-128; the plan is
# the slot entry of common/address-plan.yaml. Reads ROOT.
# Sets LAN4 / WAN4 (the first three octets of the /24s), LAN6 / WAN6 (the /64 prefixes, ending in
# "::"), LAN6_PREFIX / WAN6_PREFIX (the same without it), RESERVED_WAN4 (a reserved WAN address) and
# SLOT_SSH_PORT. A host is "$LAN4.12" or "${LAN6}12"; the router is .1 / ::1 on both sides.
e2e_address_plan() {
  case "$1" in
    ''|*[!0-9]*) echo "unknown fixture slot: $1 (1-128)" >&2; exit 2 ;;
  esac
  if [ "$1" -lt 1 ] || [ "$1" -gt 128 ]; then
    echo "unknown fixture slot: $1 (1-128)" >&2; exit 2
  fi
  # the slot plan of address-plan.yaml, read once: reserve_slot tries one slot after the other
  [ -n "${SLOT_PLAN:-}" ] || SLOT_PLAN=$(python3 "$ROOT/miniupnpd/tests/common/address_plan.py" slot) || exit 2
  eval "$SLOT_PLAN"
  LAN4=${LAN4%%\{slot\}*}$1${LAN4#*\{slot\}}; WAN4=${WAN4%%\{slot\}*}$1${WAN4#*\{slot\}}
  LAN6=${LAN6%%\{slot\}*}$1${LAN6#*\{slot\}}; WAN6=${WAN6%%\{slot\}*}$1${WAN6#*\{slot\}}
  SECOND_LAN4=${SECOND_LAN4%%\{slot\}*}$1${SECOND_LAN4#*\{slot\}}
  SECOND_LAN6=${SECOND_LAN6%%\{slot\}*}$1${SECOND_LAN6#*\{slot\}}
  LAN6_PREFIX=${LAN6%::}; WAN6_PREFIX=${WAN6%::}
  SLOT_SSH_PORT=$((2230 + $1))
}

# reserve_slot PLAN WANT [nocheck]: take slot WANT, or the first free one of 1-128, into SLOT, for every
# driver that uses Docker or QEMU. All of them share one pool, and no slot is set aside for any of them:
# a slot is held by flock on PCP_E2E_LOCK_DIR/slot-N.lock (default /tmp/pcp-e2e-slots) until this
# process ends, also when it is killed; child processes keep it. PLAN SLOT sets the slot's resources:
# LAN4 and WAN4 of a slot with Docker networks (a slot with one of those subnets is not free: a kept
# fixture or a crashed run), or SLOT_BUSY with a reason. "nocheck" skips the subnet check, for a driver
# reusing its kept fixture.
reserve_slot() {
  reserve_plan=$1; reserve_want=$2; reserve_check=${3:-check}
  reserve_dir=${PCP_E2E_LOCK_DIR:-/tmp/pcp-e2e-slots}
  mkdir -p "$reserve_dir"
  chmod 1777 "$reserve_dir" 2>/dev/null || true
  for reserve_slot in ${reserve_want:-$(seq 1 128)}; do
    LAN4=; WAN4=; SLOT_BUSY=
    "$reserve_plan" "$reserve_slot"
    exec 7>>"$reserve_dir/slot-$reserve_slot.lock"
    chmod 666 "$reserve_dir/slot-$reserve_slot.lock" 2>/dev/null || true
    if ! flock -n 7; then
      reserve_why="another run holds it"
    else
      if [ -z "$SLOT_BUSY" ] && [ -n "$WAN4" ] && [ "$reserve_check" = check ]; then
        reserve_subnets=$("${DOCKER:-docker}" network ls -q | xargs -r "${DOCKER:-docker}" network inspect \
          -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n')
        for reserve_subnet in "$LAN4.0/24" "$WAN4.0/24"; do
          if printf '%s\n' "$reserve_subnets" | grep -Fxq "$reserve_subnet"; then
            SLOT_BUSY="the subnet $reserve_subnet exists (a kept fixture or a crashed run)"
          fi
        done
      fi
      if [ -z "$SLOT_BUSY" ]; then
        SLOT=$reserve_slot
        return 0
      fi
      flock -u 7
      reserve_why=$SLOT_BUSY
    fi
    [ -z "$reserve_want" ] || { echo "slot $reserve_want is not free: $reserve_why" >&2; exit 1; }
    echo "slot $reserve_slot skipped: $reserve_why" >&2
  done
  echo "no free slot in 1-128" >&2
  exit 1
}

# e2e_image REPOSITORY DOCKERFILE [EXTRA_PACKAGES]: set IMAGE to REPOSITORY:HASH, built on the first use.
# The hash covers the directory of DOCKERFILE, which is the build context, so runs side by side share
# one image and no source goes in: the lock is what stops two first runs building one tag together.
e2e_image() {
  image_context=$(dirname "$2")
  image_hash=$( { find "$image_context" -maxdepth 1 -type f | LC_ALL=C sort | xargs cat
    printf '%s' "${3:-}"; } | sha256sum | cut -c1-12)
  IMAGE=$1:$image_hash
  image_locks=${PCP_E2E_LOCK_DIR:-/tmp/pcp-e2e-slots}
  mkdir -p "$image_locks"
  (
    flock 8
    "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 ||
      "$DOCKER" build --quiet --build-arg "EXTRA_PACKAGES=${3:-}" -f "$2" -t "$IMAGE" "$image_context" >/dev/null
  ) 8>>"$image_locks/image-${1##*/}-$image_hash.lock"
}

# e2e_tools_image [EXTRA_PACKAGES]: e2e_image of common/docker/Dockerfile.
e2e_tools_image() {
  e2e_image miniupnpd-test-tools "$ROOT/miniupnpd/tests/common/docker/Dockerfile" "${1:-}"
}

# The recipe of e2e_build_daemon, run in IMAGE: the source comes on stdin, the output goes to /out.
E2E_DAEMON_BUILD='mkdir /tmp/src && cd /tmp/src && tar -xmf - && cd miniupnpd \
  && ./configure --firewall=nftables --pcp-peer --ipv6 --leasefile --disable-tests $1 \
  && CPPFLAGS="-DPCP_ANNOUNCE_COUNT=5" make -j2 \
  && install -m 0755 miniupnpd /out/miniupnpd && mkdir /out/scripts \
  && install -m 0755 netfilter_nft/scripts/nft_init.sh /out/scripts/nft_init.sh \
  && install -m 0644 netfilter_nft/scripts/miniupnpd_functions.sh /out/scripts/miniupnpd_functions.sh'

# e2e_build_daemon [CONFIGURE_FLAGS]: set DAEMON_DIR to the daemon of this tree, for the router to mount
# at /opt/miniupnpd. It is compiled in IMAGE from a copy, so the build leaves nothing in the tree. The
# directory is named by a hash of the source, the image and the flags: a run with the same ones reuses
# it, a run with others cannot get it. Directories not used for 7 days are removed.
e2e_build_daemon() {
  daemon_flags=${1---igd2}
  daemon_cache=$ROOT/.tmp/tests/daemon
  mkdir -p "$daemon_cache"
  find "$daemon_cache" -mindepth 1 -maxdepth 1 -mtime +7 -exec rm -rf {} +
  daemon_source=$(mktemp "$daemon_cache/source.XXXXXX")
  tar -C "$ROOT" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --exclude=miniupnpd/tests --exclude=miniupnpd/miniupnpd --exclude='*.o' --exclude='*.a' \
    -cf "$daemon_source" miniupnpd
  DAEMON_DIR=$daemon_cache/$( { sha256sum <"$daemon_source"
    printf '%s\n' "$IMAGE" "$daemon_flags" "$E2E_DAEMON_BUILD"; } | sha256sum | cut -c1-16)
  (
    flock 8
    if [ ! -x "$DAEMON_DIR/miniupnpd" ]; then
      rm -rf "$DAEMON_DIR.new"
      mkdir "$DAEMON_DIR.new"
      echo "Building the daemon: $DAEMON_DIR" >&2
      "$DOCKER" run --rm -i --user "$(id -u):$(id -g)" --volume "$DAEMON_DIR.new:/out" --entrypoint sh \
        "$IMAGE" -c "$E2E_DAEMON_BUILD" sh "$daemon_flags" <"$daemon_source" >"$DAEMON_DIR.log" 2>&1 ||
        { tail -n 40 "$DAEMON_DIR.log" >&2; rm -f "$daemon_source"; exit 1; }
      mv "$DAEMON_DIR.new" "$DAEMON_DIR"
    fi
  ) 8>>"$DAEMON_DIR.lock"
  rm -f "$daemon_source"
  touch "$DAEMON_DIR" "$DAEMON_DIR.lock"
}

# The runs of the UPnP suites come from the corpus: UPNP_RUNS is the --list-runs of the suite's runner
# (upnp_list_runs), a line per run in run order: run, configure options, miniupnpd.conf lines, runner
# arguments, separated by tabs.
upnp_list_runs() {
  UPNP_RUNS=$(python3 "$1" --list-runs) || { echo "$1 --list-runs failed" >&2; exit 2; }
}

# upnp_run RUN: sets UPNP_RUN_CONFIGURE (the configure options), UPNP_RUN_CONF (miniupnpd.conf lines,
# comma separated) and UPNP_RUN_ARGS (the runner's --build and --strict) of RUN.
upnp_run() {
  upnp_line=$(printf '%s\n' "$UPNP_RUNS" | awk -F '\t' -v run="$1" '$1 == run')
  [ -n "$upnp_line" ] || { echo "Unknown run: $1" >&2; exit 2; }
  UPNP_RUN_CONFIGURE=$(printf '%s\n' "$upnp_line" | cut -f2)
  UPNP_RUN_CONF=$(printf '%s\n' "$upnp_line" | cut -f3)
  UPNP_RUN_ARGS=$(printf '%s\n' "$upnp_line" | cut -f4)
}

# upnp_builds: the builds of UPNP_RUNS (the runs without --strict).
upnp_builds() { printf '%s\n' "$UPNP_RUNS" | cut -f1 | grep -v -- '-strict$' | tr '\n' ' '; }

# upnp_default_builds: the builds a driver runs when it is not asked for others: those without extra:.
upnp_default_builds() { printf '%s\n' "$UPNP_RUNS" | awk -F '\t' '$5 == "" && $1 !~ /-strict$/ { print $1 }' | tr '\n' ' '; }

# upnp_is_build NAME: NAME is a build of UPNP_RUNS (a driver option --NAME picks its runs).
upnp_is_build() { case " $(upnp_builds) " in *" $1 "*) return 0 ;; esac; return 1; }

# upnp_runs PHASES BUILDS: the runs of PHASES (base, strict) and BUILDS, in run order.
upnp_runs() {
  printf '%s\n' "$UPNP_RUNS" | cut -f1 | while read -r upnp_name; do
    upnp_phase=base; case "$upnp_name" in *-strict) upnp_phase=strict ;; esac
    case " $1 " in *" $upnp_phase "*) ;; *) continue ;; esac
    case " $2 " in *" ${upnp_name%-strict} "*) printf '%s ' "$upnp_name" ;; esac
  done
}

# e2e_result STATUS [STATUS_FILE PLATFORM]: the last lines of a run of several parts, each with its own
# Summary: the result, and with a status report the total, the column PLATFORM of it. Pass the report
# only when it holds this run alone: a run of a few cases leaves the other results of the column.
e2e_result() {
  if [ "$#" -ge 3 ]; then
    sed -n "s/^- \*\*$3\*\*: //p" "$2" | sed 's/ (updated.*//; s/\*\*//g; s/^/Total: /'
  fi
  if [ "$1" = 0 ]; then echo "Result: passed"; else echo "Result: FAILED"; fi
}

# pcp_qemu_plan SLOT: the host resource of one VM of the FreeBSD suite run-freebsd.sh, its SSH port.
pcp_qemu_plan() {
  SSH_PORT=$((2400 + $1))
  if command -v ss >/dev/null 2>&1 && ss -ltn "sport = :$SSH_PORT" 2>/dev/null | grep -q LISTEN; then
    SLOT_BUSY="host port $SSH_PORT is in use (a VM kept by another run?)"
  fi
}

# e2e_self_test: the self-tests of the harness (common/run_self_tests.sh, the file the GitHub
# workflows run too) before a run; a failure stops the run. PCP_TEST_SELF_TEST=0 skips them.
e2e_self_test() {
  [ "${PCP_TEST_SELF_TEST:-1}" != 0 ] || return 0
  self_test_log=$(mktemp)
  if sh "$ROOT/miniupnpd/tests/common/run_self_tests.sh" >"$self_test_log" 2>&1; then
    echo "Self-tests of the harness: $(grep -c '^PASS ' "$self_test_log") passed (PCP_TEST_SELF_TEST=0 skips them)"
    rm -f "$self_test_log"
  else
    grep -v '^PASS ' "$self_test_log" >&2
    rm -f "$self_test_log"
    echo "The self-tests of the harness failed; not running the cases." >&2
    exit 1
  fi
}

# e2e_usage [all]: the usage lines of the script the user called (E2E_SCRIPT, which a wrapper exports
# before it hands its options on; default $0), or with "all" its whole header comment.
e2e_usage() {
  if [ "${1:-}" = all ]; then
    sed -n '2,/^[^#]/s/^# \{0,1\}//p' "${E2E_SCRIPT:-$0}"
  else
    sed -n '2,/^[^#]/s/^#   \([^ ]*run-[a-z-]*\.sh\)/usage: \1/p' "${E2E_SCRIPT:-$0}"
  fi
}

# e2e_parse_args "$@": --case NAME (repeatable) selects cases into SELECTED_CASES; --freebsd-version
# RELEASE sets PCP_TEST_FREEBSD_VERSION for the VM drivers; --output DIR sets E2E_OUTPUT_DIR (see
# e2e_output); --help prints the header of the script.
e2e_parse_args() {
  SELECTED_CASES=
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --case)
        [ "$#" -ge 2 ] || { echo "--case requires a name" >&2; exit 2; }
        case "$2" in *[!A-Za-z0-9_.-]*|'') echo "invalid case name: $2" >&2; exit 2 ;; esac
        SELECTED_CASES="$SELECTED_CASES $2"
        shift 2
        ;;
      # the FreeBSD release of the VM drivers (default: PCP_TEST_FREEBSD_VERSION, else the newest)
      --freebsd-version)
        [ "$#" -ge 2 ] || { echo "--freebsd-version requires a release (for example 14.5)" >&2; exit 2; }
        case "$2" in *[!0-9.]*|'') echo "invalid FreeBSD release: $2" >&2; exit 2 ;; esac
        PCP_TEST_FREEBSD_VERSION=$2
        export PCP_TEST_FREEBSD_VERSION
        shift 2
        ;;
      --output)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "--output requires a directory" >&2; exit 2; }
        E2E_OUTPUT_DIR=$2
        shift 2
        ;;
      -h|--help) e2e_usage all; exit 0 ;;
      *)
        echo "unsupported option: $1" >&2
        { e2e_usage; echo "(--help for more)"; } >&2
        exit 2
        ;;
    esac
  done
}

# e2e_output LOGS: where the run writes. Without --output and --case: STATUS_FILE and
# E2E_STATUS_DATA_FILE as the script set them, the logs in LOGS. --output DIR, or a --case run that
# would write a committed status.md (in LOGS/cases-<time>, so a partial run leaves it alone): the
# report, its data and the logs (E2E_OUTPUT_DIR) all in that directory. The report and the data start
# as copies of the script's. E2E_CASES_TO_REPORT=1 (compare_daemon_branches.py, which reads the report
# of a scratch tree) keeps a --case run on the script's files.
e2e_output() {
  if [ -z "${E2E_OUTPUT_DIR:-}" ] && [ -n "${SELECTED_CASES:-}" ] && [ "${E2E_CASES_TO_REPORT:-0}" != 1 ]; then
    case "$STATUS_FILE" in
      */miniupnpd/tests/*/status.md) E2E_OUTPUT_DIR=$1/cases-$(date -u +%Y-%m-%dT%H-%M-%SZ) ;;
    esac
  fi
  [ -n "${E2E_OUTPUT_DIR:-}" ] || return 0
  mkdir -p "$E2E_OUTPUT_DIR"
  E2E_OUTPUT_DIR=$(CDPATH='' cd -- "$E2E_OUTPUT_DIR" && pwd)
  [ -e "$E2E_OUTPUT_DIR/status.md" ] || [ ! -f "$STATUS_FILE" ] || cp "$STATUS_FILE" "$E2E_OUTPUT_DIR/status.md"
  [ -e "$E2E_OUTPUT_DIR/status-data.json" ] || [ ! -f "${E2E_STATUS_DATA_FILE:-}" ] \
    || cp "$E2E_STATUS_DATA_FILE" "$E2E_OUTPUT_DIR/status-data.json"
  STATUS_FILE=$E2E_OUTPUT_DIR/status.md
  E2E_STATUS_DATA_FILE=$E2E_OUTPUT_DIR/status-data.json
  export E2E_OUTPUT_DIR E2E_STATUS_DATA_FILE
  echo "Output: $E2E_OUTPUT_DIR (status.md, status-data.json, logs)"
}

# The driver sets E2E_RUNNER to the runner in DIR and may set E2E_RUNNER_ARGS.
e2e_require_runner() {
  [ -n "${E2E_RUNNER:-}" ] || { echo "The driver must set E2E_RUNNER" >&2; exit 2; }
}

# e2e_compose ARGS: docker compose on common/compose.yaml, with the variables of the fixture. The
# traffic agents have the profile "agents": a suite with peers sets COMPOSE_PROFILES=agents.
e2e_compose() {
  export ROOT SLOT IMAGE DAEMON_DIR RUN_DIR LAN4 LAN6 WAN4 WAN6
  "$DOCKER" compose -f "$ROOT/miniupnpd/tests/common/compose.yaml" "$@"
}

# e2e_wait_agent CONTAINER: until the traffic agent answers.
e2e_wait_agent() {
  for _attempt in 1 2 3 4 5 6 7 8 9 10; do
    if "$DOCKER" exec "$1" python3 -c \
      'import urllib.request; urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=1)' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "Traffic agent failed to start" >&2
  exit 1
}

# e2e_wait_upnp CONTAINER ADDRESS: until the daemon in CONTAINER serves its description on ADDRESS.
e2e_wait_upnp() {
  for _attempt in $(seq 1 40); do
    if "$DOCKER" exec "$1" python3 -c \
        "import urllib.request; urllib.request.urlopen('http://$2:5000/rootDesc.xml', timeout=1)" \
        >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "miniupnpd did not answer on $2:5000" >&2
  return 1
}

# e2e_wait_pcp CONTAINER [SINCE]: until the daemon in CONTAINER, started after the unix time SINCE,
# listens for PCP and NAT-PMP; it restores its lease file before that.
e2e_wait_pcp() {
  for _attempt in $(seq 1 40); do
    if "$DOCKER" logs --since "${2:-0}" "$1" 2>&1 | grep -q 'Listening for NAT-PMP/PCP traffic'; then
      return 0
    fi
    sleep 0.5
  done
  echo "miniupnpd did not listen for PCP in $1" >&2
  return 1
}

# e2e_router_policy CONTAINER: a normal gateway's LAN-to-WAN policy (inbound WAN traffic stays blocked
# until a mapping rule lets it in) and outbound IPv4 NAT, so PEER can adopt a mapping made by traffic.
# Again after a restart of the container: its entrypoint rebuilds the ruleset.
e2e_router_policy() {
  "$DOCKER" exec "$1" nft insert rule inet filter forward iifname eth0 oifname wan0 accept
  "$DOCKER" exec "$1" nft add rule inet filter postrouting meta nfproto ipv4 oifname wan0 masquerade
}

# router_call COMMAND: what a runner asks of the driver (lib_test.router_call); the output is the answer.
# A driver replaces it to add commands. case-start:SECTION<TAB>CASE<TAB>FLAG, before a case of an e2e
# runner (lib_test.run_e2e_cases), sets section_name, case_name, case_flag (pcp_e2e: the section has NAT66)
# and case_dir (made here) and calls the driver's e2e_case_start; case-end, after it, its e2e_case_end.
# snapshot:N, after request N of a case, needs snapshot_daemon_state.
# lose-rules needs lose_rules, which removes the rules of the daemon and prints their number before and after.
# restart needs restart_daemon, which restarts the daemon with its state (the lease file) and returns once
# it answers again.
# admin-forward:FAMILY:PROTO:EXTERNAL:INTERNAL needs admin_forward, which adds a static mapping (a port
# forward of the administrator, outside the rules of the daemon) and prints "ok"; admin-clear needs
# admin_clear, which removes them. daemon-chain-forward:FAMILY:PROTO:EXTERNAL:INTERNAL needs
# daemon_chain_forward, which adds a port forward without a comment inside the NAT chain of the daemon
# and prints "ok"; admin_clear removes it too.
# lease-file needs read_lease_files, which prints the daemon's lease files (a router in a VM).
router_call() {
  case $1 in
    case-start:*)
      IFS="$(printf '\t')" read -r section_name case_name case_flag <<EOF
${1#case-start:}
EOF
      case_dir=$RUN_DIR/$family/$section_name/$case_name
      mkdir -p "$case_dir"
      e2e_case_start ;;
    case-end) e2e_case_end ;;
    snapshot:*) snapshot_daemon_state "$case_dir/daemon-expect-${1#snapshot:}.txt" ;;
    lose-rules) lose_rules ;;
    restart)
      echo "restarting the daemon for the runner" >&2
      restart_daemon >/dev/null && echo restarted ;;
    admin-forward:*) admin_forward "${1#admin-forward:}" ;;
    daemon-chain-forward:*) daemon_chain_forward "${1#daemon-chain-forward:}" ;;
    admin-clear) admin_clear ;;
    lease-file) read_lease_files ;;
    *) echo "unknown router command: $1"; return 1 ;;
  esac
}

# e2e_serve_router_calls DIRECTORY: answer the requests waiting there; false when there were none. The
# answer of a command that failed is NAME.fail, so the runner does not take its error text as output.
e2e_serve_router_calls() {
  calls_served=1
  for request in "$1"/*.req; do
    [ -e "$request" ] || continue
    router_command=$(cat "$request")
    rm -f "$request"
    if router_call "$router_command" > "${request%.req}.part" 2>&1; then
      mv "${request%.req}.part" "${request%.req}.resp"
    else
      mv "${request%.req}.part" "${request%.req}.fail"
    fi
    calls_served=0
  done
  return "$calls_served"
}

# e2e_serve_runner DIRECTORY [CONTAINER ...]: answer the router calls of the runner containers (default
# RUNNER) while one of them runs.
e2e_serve_runner() {
  calls=$1; shift
  [ "$#" -gt 0 ] || set -- "$RUNNER"
  while "$DOCKER" inspect -f '{{.State.Running}}' "$@" 2>/dev/null | grep -q true; do
    e2e_serve_router_calls "$calls" || sleep 0.05
  done
}

# e2e_serve_process PID DIRECTORY: answer the router calls in DIRECTORY while the runner in the background,
# process PID of this shell, runs; then its exit status.
e2e_serve_process() {
  while kill -0 "$1" 2>/dev/null; do
    e2e_serve_router_calls "$2" || sleep 0.05
  done
  wait "$1"
}

# e2e_collect_runner LOG [CONTAINER]: the end of the runner container (default RUNNER): its exit status in
# runner_exit, its log in LOG.
e2e_collect_runner() {
  container=${2:-$RUNNER}
  runner_exit=$("$DOCKER" wait "$container")
  "$DOCKER" logs "$container" > "$1" 2>&1 || true
  "$DOCKER" rm "$container" >/dev/null
}

# machine_extras PLAN [ENTRY ...]: the addresses that PLAN needs beyond the fixture, one "LINK IPV4 IPV6"
# line each; false for a plan the fixture cannot build. The fixture has the caller LAN.2, the router LAN.1
# and WAN.1, the endpoint WAN.2 and each ENTRY; PLAN must have them all. A router LAN address before LAN.1
# is the first IPv4 address of the interface, so that LAN.1 is a secondary one: its link is
# router:lan-first, and only one can come first. Reads LAN4, LAN6, WAN4, WAN6.
machine_extras() {
  machine_plan=$1; shift
  set -- caller:lan:LAN.2 router:lan:LAN.1 router:wan:WAN.1 endpoint:wan:WAN.2 "$@"
  for fixture in "$@"; do
    case ",$machine_plan," in *,"$fixture",*) ;; *) return 1 ;; esac
  done
  lan_first=yes
  for word in $(printf '%s' "$machine_plan" | tr , ' '); do
    [ "$word" != router:lan:LAN.1 ] || lan_first=
    case " $* " in *" $word "*) continue ;; esac
    host=${word##*.}
    case "$word:$lan_first" in
      router:lan:LAN.*:yes) echo "router:lan-first $LAN4.$host ${LAN6}$host"; lan_first=no ;;
      router:lan:LAN.*:no) return 1 ;;
      caller:lan:LAN.*|router:lan:LAN.*) echo "${word%:*} $LAN4.$host ${LAN6}$host" ;;
      router:wan:WAN.*) echo "router:wan $WAN4.$host ${WAN6}$host" ;;
      *) return 1 ;;
    esac
  done
  return 0
}

# wire_machines PLAN: true for a plan of the wire fixtures, which add at most one caller; sets second to
# its host number (empty for none). Reads what machine_extras reads.
wire_machines() {
  second=
  extras=$(machine_extras "$1") || return 1
  case "$extras" in
    '') ;;
    *"
"*) return 1 ;;
    "caller:lan "*)
      second=${extras#caller:lan }
      second=${second%% *}
      second=${second##*.} ;;
    *) return 1 ;;
  esac
}

# e2e_start_family FAMILY PART [RUNNER OPTION ...]: start the runner of FAMILY in the LAN container
# RUNNER-FAMILY. It takes the selected cases of FAMILY, as the client .2 (::2); the container's address of
# the other family is .4 (::4), so the runners of both families can run at once. Its log goes to
# RUN_DIR/runner-FAMILYPART.log and its rows to results-FAMILYPART.tsv (e2e_end_family). Uses DIR,
# E2E_RUNNER, E2E_RUNNER_ARGS, LAN, LAN4, LAN6, RUNNER, SELECTED_CASES; RUN_DIR is /out in the container.
# E2E_ROUTE routes the caller to WAN4 / WAN6 (with E2E_CLIENT6, its NAT66 address); else second (from
# wire_machines, empty for none) adds the second caller.
e2e_start_family() {
  e2e_require_runner
  family=$1 part=$2; shift 2
  if [ "$family" = ipv4 ]; then router=$LAN4.1 client=$LAN4.2 ip4=$LAN4.2 ip6=${LAN6}4
  else router=${LAN6}1 client=${LAN6}2 ip4=$LAN4.4 ip6=${LAN6}2; fi
  route=""; extra=
  if [ -n "${E2E_ROUTE:-}" ]; then
    if [ "$family" = ipv4 ]; then route=$WAN4.0/24
    else route=${WAN6}/64 extra=${E2E_CLIENT6:+$E2E_CLIENT6/64}; fi
  elif [ -n "${second:-}" ]; then
    if [ "$family" = ipv4 ]; then extra=$LAN4.$second/24
    else extra=$LAN6$second/64; fi
    set -- "$@" --second-client "${extra%/*}"
  fi
  mkdir -p "$RUN_DIR/calls"
  chmod 777 "$RUN_DIR" "$RUN_DIR/calls"   # the runner may be another user
  for selected in $SELECTED_CASES; do set -- "$@" --case "$selected"; done
  # shellcheck disable=SC2086 # E2E_RUNNER_ARGS is a list of options
  "$DOCKER" run -d --name "$RUNNER-$family" --network "$LAN" --ip "$ip4" --ip6 "$ip6" --cap-add NET_ADMIN \
    --volume "$ROOT/miniupnpd/tests:/pcp-tests:ro" --volume "$RUN_DIR:/out" --env "CLIENT_ROUTE=$route" \
    --env "CLIENT_GATEWAY=$router" --env "PCP_TEST_SECOND_CLIENT_CIDR=$extra" \
    --entrypoint sh "$IMAGE" /pcp-tests/common/docker/client-entrypoint.sh \
    "/pcp-tests/${DIR##*/}/$E2E_RUNNER" ${E2E_RUNNER_ARGS:-} --family "$family" --router "$router" \
    --client-address "$client" --router-call-dir /out/calls --results "/out/results-$family$part.tsv" \
    "$@" >/dev/null
}

# e2e_end_family FAMILY PART: wait for the runner of e2e_start_family FAMILY PART, keep its log and put its
# rows into RESULTS_FILE.
e2e_end_family() {
  family=$1 part=$2
  e2e_collect_runner "$RUN_DIR/runner-$family$part.log" "$RUNNER-$family"
  grep -E '^(PASS|XFAIL|FAIL|SKIP|Summary)' "$RUN_DIR/runner-$family$part.log" || true
  [ "$runner_exit" = 0 ] || STATUS=1
  if [ -f "$RUN_DIR/results-$family$part.tsv" ]; then
    EXECUTED=$((EXECUTED + 1))
    cat "$RUN_DIR/results-$family$part.tsv" >> "$RESULTS_FILE"
  else
    echo "The runner wrote no results ($family$part); see $RUN_DIR/runner-$family$part.log" >&2
    STATUS=1
  fi
}

# e2e_each_group PLANS FUNCTION [ARGUMENT ...]: FUNCTION MACHINES PLAN [ARGUMENT ...] for each machine
# group of PLANS, the "MACHINES PLAN" lines of a runner's --list-machines. A FUNCTION records its own
# failures: called in a condition, it would run without set -e.
e2e_each_group() {
  each_plans=$1 each_function=$2; shift 2
  while read -r each_machines each_plan <&3; do  # fd 3: a command of FUNCTION, as ssh, may read stdin
    [ -n "$each_machines" ] || continue
    "$each_function" "$each_machines" "$each_plan" "$@"
  done 3<<EOF
$each_plans
EOF
}

# e2e_run_family FAMILY [RUNNER OPTION ...]: the selected cases of FAMILY of an e2e corpus (pcp_e2e,
# upnp_e2e) in one runner, with its router calls answered: the router's external address, the traffic
# agents and the peer addresses come from the driver's external, unowned_ip, lanip, *_url and *_ip. The
# driver's e2e_case_start and e2e_case_end take its steps around each case (router_call).
e2e_run_family() {
  e2e_require_runner
  family=$1; shift
  # shellcheck disable=SC2086
  plans=$(python3 "$DIR/$E2E_RUNNER" --list-machines --family "$family" ${E2E_RUNNER_ARGS:-} ${E2E_UPNP:+--enable-upnp})
  e2e_each_group "$plans" e2e_family_group "$@"
}

# e2e_family_group MACHINES PLAN [RUNNER OPTION ...]: one machine group of e2e_run_family.
e2e_family_group() {
  machines=$1 plan=$2; shift 2
  skip=
  # the traffic fixtures add the WAN peers .130 and .200 (e2e_traffic), and no machine
  extras=$(machine_extras "$plan" endpoint:wan:WAN.130 endpoint:wan:WAN.200) && [ -z "$extras" ] || skip=--skip-machines
  E2E_ROUTE=1 e2e_start_family "$family" "-$machines" --machines "$machines" ${skip:+"$skip"} ${E2E_UPNP:+--enable-upnp} \
    --external-address "$external" \
    --agent "allowed-peer=$allow_url" --agent "denied-peer=$deny_url" --agent "third-peer=$third_url" \
    --peer-address "allowed-peer=$allow_ip" --peer-address "denied-peer=$deny_ip" \
    --peer-address "third-peer=$third_ip" --peer-address "client=$lanip" \
    --peer-address "router-wan=$external" --peer-address "unowned-wan=$unowned_ip" "$@"
  e2e_serve_runner "$RUN_DIR/calls" "$RUNNER-$family"
  e2e_end_family "$family" "-$machines"
}

# e2e_run_families [RUNNER OPTION ...]: the selected cases of both families, with their router calls
# answered. A case that restarts the daemon (requires: [restart]) would break the case the other family
# runs at that moment, so these run first, one family after the other (--restart-cases only); then the
# other cases of both families at once (--restart-cases skip).
e2e_run_families() {
  e2e_require_runner
  # shellcheck disable=SC2086
  plans=$(python3 "$DIR/$E2E_RUNNER" --list-machines ${E2E_RUNNER_ARGS:-})
  e2e_each_group "$plans" e2e_families_group "$@"
}

# e2e_families_group MACHINES PLAN [RUNNER OPTION ...]: one machine group of e2e_run_families.
e2e_families_group() {
  machines=$1 plan=$2; shift 2
  skip=
  wire_machines "$plan" || skip=--skip-machines
  e2e_wire_group --machines "$machines" ${skip:+"$skip"} --interface eth0 --lan4 "$LAN4" --lan6 "$LAN6" "$@"
}

# vm_runs RUNNER_OPTION ...: the wire runner (the driver's runner function) of a VM driver for each machine group. Only a
# caller in a jail (CLIENT_IF, FreeBSD) gets the second caller of a plan (bsd_machines); the OpenBSD runner
# runs on the host, which cannot change the host bridge, so these groups are SKIP.
vm_runs() {
	group_status=0
	plans=$(runner --list-machines "$@") || return 1
	e2e_each_group "$plans" vm_group "$@"
	return "$group_status"
}

# vm_group MACHINES PLAN RUNNER_OPTION ...: one machine group of vm_runs; a failed runner sets group_status.
vm_group() {
	machines=$1 plan=$2; shift 2
	if ! wire_machines "$plan" || { [ -n "$second" ] && [ -z "${CLIENT_IF:-}" ]; }; then
		runner --machines "$machines" --skip-machines "$@" || group_status=1
		return 0
	fi
	[ -z "${CLIENT_IF:-}" ] || bsd_machines "$plan" || exit 1
	runner --machines "$machines" ${second:+--second-client "$LAN4.$second"} "$@" || group_status=1
}

# e2e_wire_group RUNNER OPTION ...: the runners of one machine group of the wire suites, named by
# machines: the cases that restart the daemon one family after the other, then the others of both families
# at once. Uses what e2e_start_family uses.
e2e_wire_group() {
  for family in ipv4 ipv6; do
    e2e_start_family "$family" "-$machines-restart" --restart-cases only "$@"
    e2e_serve_runner "$RUN_DIR/calls" "$RUNNER-$family"
    e2e_end_family "$family" "-$machines-restart"
  done
  e2e_start_family ipv4 "-$machines" --restart-cases skip "$@"
  e2e_start_family ipv6 "-$machines" --restart-cases skip "$@"
  e2e_serve_runner "$RUN_DIR/calls" "$RUNNER-ipv4" "$RUNNER-ipv6"
  e2e_end_family ipv4 "-$machines"
  e2e_end_family ipv6 "-$machines"
}

# e2e_check_selection RESULTS: a run that ran no case, or not a selected one, failed.
e2e_check_selection() {
  if [ "$EXECUTED" -eq 0 ]; then
    echo "No E2E cases matched the requested selection." >&2
    STATUS=1
  fi
  # a --case which ran nowhere is a typo or a case of another platform, not a pass
  for selected in $SELECTED_CASES; do
    if ! awk -F '\t' -v name="$selected" '$3 == name { found = 1 } END { exit !found }' "$1"; then
      echo "Selected case did not run: $selected" >&2
      STATUS=1
    fi
  done
}

# e2e_write_report ARTIFACTS_NOTE [KEY=VALUE ...]: merge RESULTS_FILE into STATUS_FILE, the report all
# the PCP tests share (one column per platform: E2E_PLATFORM), and print the summary.  The KEY=VALUEs
# are added to what the report says about the run.  Needs python3 with PyYAML on the host.
e2e_write_report() {
  e2e_require_runner
  artifacts=$1; shift
  PASS_TOTAL=$(awk -F '\t' '$4 == "PASS" { n++ } END { print n+0 }' "$RESULTS_FILE")
  FAIL_TOTAL=$(awk -F '\t' '$4 == "FAIL" { n++ } END { print n+0 }' "$RESULTS_FILE")
  RESULT_TOTAL=$(awk -F '\t' 'NF >= 4 { n++ } END { print n+0 }' "$RESULTS_FILE")
  SCENARIO_SELECTION=${SELECTED_CASES# }
  [ -n "$SCENARIO_SELECTION" ] || SCENARIO_SELECTION=all
  branch=$(git -C "$ROOT" branch --show-current 2>/dev/null || echo unknown)
  # the KEY=VALUEs become --run-info options (a value may hold spaces), after the three of every run
  count=$#
  set -- "$@" --run-info "branch=$branch" --run-info "selection=$SCENARIO_SELECTION" --run-info "artifacts=$artifacts"
  while [ "$count" -gt 0 ]; do
    item=$1; shift; count=$((count - 1))
    set -- "$@" --run-info "$item"
  done
  if ! python3 "$DIR/$E2E_RUNNER" --write-status "$RESULTS_FILE" --status-file "$STATUS_FILE" \
      --platform "${E2E_PLATFORM:-linux}" ${E2E_STATUS_DATA_FILE:+--status-data-file "$E2E_STATUS_DATA_FILE"} "$@"; then
    echo "Could not write the status report (python3 with PyYAML is needed on the host)." >&2
    STATUS=1
  fi
  echo "Summary: $PASS_TOTAL passed, $FAIL_TOTAL failed ($RESULT_TOTAL family runs)"
}

# e2e_write_status ARTIFACTS_NOTE [KEY=VALUE ...]: the end of a run with one results file.
e2e_write_status() {
  e2e_check_selection "$RESULTS_FILE"
  e2e_write_report "$@"
}
