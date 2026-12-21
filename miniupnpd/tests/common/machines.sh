# The fixture supplies the primary addresses. Emit the extra addresses in pairs.
machine_extras() {
  case ",$1," in *,caller:lan:LAN.2,*) ;; *) return 1 ;; esac
  case ",$1," in *,router:lan:LAN.1,*) ;; *) return 1 ;; esac
  case ",$1," in *,router:wan:WAN.1,*) ;; *) return 1 ;; esac
  case ",$1," in *,endpoint:wan:WAN.2,*) ;; *) return 1 ;; esac
  for word in $(printf '%s' "$1" | tr , ' '); do
    host=${word##*.}
    case "$word" in
      caller:lan:LAN.2|router:lan:LAN.1|router:wan:WAN.1|endpoint:wan:WAN.2) continue ;;
      caller:lan:LAN.*|router:lan:LAN.*) echo "${word%:*} $LAN4.$host ${LAN6}$host" ;;
      router:wan:WAN.*) echo "router:wan $WAN4.$host ${WAN6}$host" ;;
      *) return 1 ;;
    esac
  done
}

# Compose recreates the router. The LAN runner stays up.
docker_machines() {
  extras=$(machine_extras "$1") || return 1
  for addr in ${caller_aliases:-}; do
    "$DOCKER" exec "$RUNNER_LAN" ip address del "$addr" dev eth0 || exit 1
  done
  caller_aliases=
  PCP_TEST_ROUTER_ALIASES=
  export PCP_TEST_ROUTER_ALIASES
  while read -r link v4 v6; do
    case "$link" in
      caller:lan)
        "$DOCKER" exec "$RUNNER_LAN" ip address add "$v4/24" dev eth0 || return 1
        caller_aliases="$caller_aliases $v4/24"
        "$DOCKER" exec "$RUNNER_LAN" ip address add "$v6/64" dev eth0 nodad preferred_lft 0 || return 1
        caller_aliases="$caller_aliases $v6/64" ;;
      router:*)
        if [ "$link" = router:lan ]; then dev=eth0; else dev=wan0; fi
        PCP_TEST_ROUTER_ALIASES="$PCP_TEST_ROUTER_ALIASES $dev=$v4/24 $dev=$v6/64" ;;
    esac
  done <<END
$extras
END
}

bsd_machines() {
  extras=$(machine_extras "$1") || return 1
  for alias in ${machine_aliases:-}; do
    set -- "${alias%%,*}" "${alias#*,}"
    set -- "$1" "${2%,*}" "${2#*,}"
    if [ "$1" = "$CLIENT_IF" ]; then set -- bsd_exec client ifconfig "$@"
    else set -- ifconfig "$@"; fi
    "$@" -alias || exit 1
  done
  machine_aliases=
  while read -r link v4 v6; do
    case "$link" in
      caller:lan) dev=$CLIENT_IF; set -- bsd_exec client ifconfig ;;
      router:lan) dev=$LAN_IF; set -- ifconfig ;;
      router:wan) dev=$WAN_IF; set -- ifconfig ;;
      '') continue ;;
    esac
    "$@" "$dev" inet "$v4/32" alias || return 1
    machine_aliases="$machine_aliases $dev,inet,$v4"
    "$@" "$dev" inet6 "$v6/64" alias || return 1
    machine_aliases="$machine_aliases $dev,inet6,$v6"
  done <<END
$extras
END
  if [ -n "$machine_aliases" ]; then sleep 3; fi # IPv6 DAD
}
