# shellcheck shell=sh
# docker_machines PLAN: give the runner container RUNNER_LAN the extra caller addresses of PLAN
# (machine_extras in common/e2e_lib.sh), after it removes those of the plan before, in caller_aliases; the
# router's go to PCP_TEST_ROUTER_ALIASES, which common/docker/entrypoint.sh adds when Compose recreates the
# router, and its first LAN address to PCP_TEST_LAN4_FIRST. False for a plan the fixture cannot build.
docker_machines() {
  extras=$(machine_extras "$1") || return 1
  for addr in ${caller_aliases:-}; do
    "$DOCKER" exec "$RUNNER_LAN" ip address del "$addr" dev eth0 || exit 1
  done
  caller_aliases=
  PCP_TEST_ROUTER_ALIASES=
  PCP_TEST_LAN4_FIRST=
  export PCP_TEST_ROUTER_ALIASES PCP_TEST_LAN4_FIRST
  while read -r link v4 v6; do
    case "$link" in
      caller:lan)
        "$DOCKER" exec "$RUNNER_LAN" ip address add "$v4/24" dev eth0 || exit 1
        caller_aliases="$caller_aliases $v4/24"
        "$DOCKER" exec "$RUNNER_LAN" ip address add "$v6/64" dev eth0 nodad preferred_lft 0 || exit 1
        caller_aliases="$caller_aliases $v6/64" ;;
      router:lan-first)
        PCP_TEST_LAN4_FIRST=$v4
        PCP_TEST_ROUTER_ALIASES="$PCP_TEST_ROUTER_ALIASES eth0=$v6/64" ;;
      router:*)
        if [ "$link" = router:lan ]; then dev=eth0; else dev=wan0; fi
        PCP_TEST_ROUTER_ALIASES="$PCP_TEST_ROUTER_ALIASES $dev=$v4/24 $dev=$v6/64" ;;
    esac
  done <<END
$extras
END
}
