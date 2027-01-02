# Shared steps of the scripts that run inside a test VM (pcp_wire/freebsd, pcp_e2e/freebsd,
# pcp_e2e/debian, daemon_options/freebsd). They run as root from a daemon tree, which need not hold
# these tests (ci.sh runs master's): source this file by the path of the script, not from the working
# directory. The freebsd_* functions are for FreeBSD, the bsd_* functions for FreeBSD and OpenBSD; the
# others work on every guest.

# freebsd_link_pfctl: run in miniupnpd/ after configure. On FreeBSD 14 libpfctl is a private base
# library in /usr/lib/private, not on the default linker path; pfctl_dir stays set for the caller.
freebsd_link_pfctl() {
	pfctl_dir=$(dirname "$(ls /usr/lib/private/libpfctl.* 2>/dev/null | head -n 1)")
	grep -q lpfctl bsdmake.inc || return 0
	if [ "$pfctl_dir" != . ]; then
		echo "LDFLAGS += -L$pfctl_dir -Wl,-rpath,$pfctl_dir" >> bsdmake.inc
	fi
	echo "LIBS += -lnv" >> bsdmake.inc
}

# freebsd_make_jail NAME INTERFACE ADDRESS4 ADDRESS6 [ROUTER4 ROUTER6]: a vnet jail that shares the root
# filesystem, with the end INTERFACE of an epair(4), its addresses and default routes.
freebsd_make_jail() {
	jail -c name="$1" path=/ host.hostname="$1" persist vnet vnet.interface="$2"
	jexec "$1" ifconfig lo0 127.0.0.1/8 up
	jexec "$1" ifconfig "$2" up
	jexec "$1" ifconfig "$2" inet "$3/24"
	jexec "$1" ifconfig "$2" inet6 "$4/64"
	[ "$#" -lt 5 ] || jexec "$1" route -q -n add -net default "$5" >/dev/null
	[ "$#" -lt 6 ] || jexec "$1" route -q -n add -inet6 default "$6" >/dev/null
}

# freebsd_clear_default_routes: the VM's own QEMU NIC (vtnet0) has default routes, which would win over
# those of the fixture; SSH keeps working over the connected route.
freebsd_clear_default_routes() {
	while route -n delete -inet default >/dev/null 2>&1; do :; done
	while route -n delete -inet6 default >/dev/null 2>&1; do :; done
}

# The hosts of an in-VM topology. A host is a vnet jail on FreeBSD and a routing domain (rdomain(4))
# on OpenBSD, which has no vnet jail; either way it shares the root filesystem with the router.
#
#   bsd_switch NAME ADDRESS4 ADDRESS6   a network of the router, with its addresses: a bridge(4) on
#                                       FreeBSD, a veb(4) with a vport(4) on OpenBSD. Sets SWITCH_IF,
#                                       the interface of the router on it (where pf and miniupnpd are).
#   bsd_host NAME SWITCH ADDRESS4 ADDRESS6 [ROUTER4 ROUTER6]
#                                       a host on the network SWITCH (a NAME of bsd_switch), with its
#                                       addresses and default routes. Sets HOST_IF, its interface,
#                                       and HOST_PORT, its port on the switch (in the router's stack:
#                                       a capture there sees what the host sends and receives).
#   bsd_exec NAME COMMAND...            run COMMAND in the host NAME
#   bsd_remove NAME                     remove the host NAME and stop its processes
#   bsd_reset                           remove every host and switch
BSD_HOSTS=/tmp/bsd-hosts
bsd_switch() {
	mkdir -p "$BSD_HOSTS"
	if [ "$(uname)" = OpenBSD ]; then
		n=$(ls "$BSD_HOSTS" | grep -c '^switch-' || true)
		ifconfig "veb$n" create
		ifconfig "vport$n" create
		ifconfig "veb$n" add "vport$n" up
		SWITCH_IF=vport$n
		echo "veb$n" >"$BSD_HOSTS/switch-$1"
	else
		SWITCH_IF=$(ifconfig bridge create)
		echo "$SWITCH_IF" >"$BSD_HOSTS/switch-$1"
	fi
	ifconfig "$SWITCH_IF" inet "$2/24" up
	ifconfig "$SWITCH_IF" inet6 "$3/64" alias
}
bsd_host() {
	switch=$(cat "$BSD_HOSTS/switch-$2")
	if [ "$(uname)" = OpenBSD ]; then
		# rdomain k, on the pair(4) interfaces 2k (the switch side) and 2k+1 (the host)
		k=$(($(ls "$BSD_HOSTS" | grep -c '^host-' || true) + 1))
		outer=pair$((2 * k)); HOST_IF=pair$((2 * k + 1))
		ifconfig "$outer" create
		ifconfig "$HOST_IF" create
		ifconfig "$HOST_IF" rdomain "$k"
		ifconfig "$HOST_IF" patch "$outer"
		ifconfig "$switch" add "$outer"
		ifconfig "$outer" up
		ifconfig "lo$k" create rdomain "$k" 2>/dev/null || ifconfig "lo$k" rdomain "$k"
		ifconfig "lo$k" inet 127.0.0.1/8 up
		ifconfig "$HOST_IF" inet "$3/24" up
		ifconfig "$HOST_IF" inet6 "$4/64" alias
		[ "$#" -lt 5 ] || route -T "$k" -qn add -inet default "$5" >/dev/null
		[ "$#" -lt 6 ] || route -T "$k" -qn add -inet6 default "$6" >/dev/null
		echo "$k $outer $HOST_IF" >"$BSD_HOSTS/host-$1"
	else
		outer=$(ifconfig epair create)
		HOST_IF=${outer%a}b
		ifconfig "$switch" addm "$outer"
		ifconfig "$outer" up
		name=$1; shift 2
		freebsd_make_jail "$name" "$HOST_IF" "$@"
		echo "jail $outer $HOST_IF" >"$BSD_HOSTS/host-$name"
	fi
	HOST_PORT=$outer
}
bsd_exec() {
	name=$1
	shift
	if [ "$(uname)" = OpenBSD ]; then
		route -T "$(cut -d' ' -f1 "$BSD_HOSTS/host-$name")" exec "$@"
	else
		jexec "$name" "$@"
	fi
}
bsd_remove() {
	[ -f "$BSD_HOSTS/host-$1" ] || return 0
	if [ "$(uname)" = OpenBSD ]; then
		read -r k outer inner <"$BSD_HOSTS/host-$1"
		# as jail -r does: the processes of the host go too. A server left running there keeps
		# the SSH session of the driver open, and the run never ends.
		pkill -T "$k" 2>/dev/null || true
		ifconfig "$inner" destroy 2>/dev/null || true
		ifconfig "$outer" destroy 2>/dev/null || true
	else
		read -r _ outer _ <"$BSD_HOSTS/host-$1"
		jail -r "$1" >/dev/null 2>&1 || true
		ifconfig "$outer" destroy 2>/dev/null || true
	fi
	rm -f "$BSD_HOSTS/host-$1"
}

# bsd_reset: remove the hosts and switches an earlier topology left in this VM (the GitHub job runs
# pcp_wire/freebsd/ci.sh once per daemon tree in one VM)
bsd_reset() {
	for reset_file in "$BSD_HOSTS"/host-*; do
		[ -e "$reset_file" ] && bsd_remove "${reset_file##*/host-}"
	done
	for reset_file in "$BSD_HOSTS"/switch-*; do
		[ -e "$reset_file" ] || continue
		reset_switch=$(cat "$reset_file")
		ifconfig "$reset_switch" destroy 2>/dev/null || true
		case $reset_switch in veb*) ifconfig "vport${reset_switch#veb}" destroy 2>/dev/null || true ;; esac
		rm -f "$reset_file"
	done
}

# bsd_router GATEWAY: the router of an in-VM topology. The switches lan and wan with host 1 of the
# address plan (LAN_IF, WAN_IF), pf loaded, and the default routes out of the WAN, to its host
# GATEWAY ("$WAN4.GATEWAY"). The VM's own default routes would win over the WAN; SSH keeps the
# connected route.
bsd_router() {
	[ "$(uname)" = OpenBSD ] || { kldload -n if_epair if_bridge pf || true; }
	bsd_switch lan "$LAN4.1" "${LAN6}1"
	LAN_IF=$SWITCH_IF
	bsd_switch wan "$WAN4.1" "${WAN6}1"
	WAN_IF=$SWITCH_IF
	# pf sees the bridge, where the rules of the daemon are, not its members (OpenBSD: the vport)
	[ "$(uname)" = OpenBSD ] || sysctl net.link.bridge.pfil_member=0 net.link.bridge.pfil_bridge=1 >/dev/null
	freebsd_clear_default_routes
	route -n add -net default "$WAN4.$1" >/dev/null
	route -n add -inet6 default "${WAN6}$1" >/dev/null
}

# bsd_pf FILE: write the pf ruleset of standard input to FILE, after the translation anchors of
# miniupnpd, and load it. OpenBSD translates in its filter rules: it has no nat-anchor and no
# rdr-anchor.
bsd_pf() {
	{
		[ "$(uname)" = OpenBSD ] || printf 'nat-anchor "miniupnpd"\nrdr-anchor "miniupnpd"\n'
		cat
	} >"$1"
	pfctl -F all >/dev/null 2>&1 || true
	pfctl -e >/dev/null 2>&1 || true
	pfctl -f "$1"
}

# bsd_build LOG CONFIGURE_OPTION...: build miniupnpd with pf, IPv6, the lease file, PCP PEER when the
# daemon has it on pf (freebsd_peer_option) and CONFIGURE_OPTIONs, into LOG; BSD_CPPFLAGS goes to
# make. Run from the root of the tree. bsdmake.inc of --https has no TLS libraries.
bsd_build() {
	build_log=$1
	shift
	build_peer=$(freebsd_peer_option)
	(cd miniupnpd && ./configure --firewall=pf --ipv6 --leasefile $build_peer "$@" --disable-tests >/dev/null \
		&& freebsd_link_pfctl \
		&& case " $* " in
			*" --https "*) grep -q lssl bsdmake.inc || echo 'LIBS += -lssl -lcrypto' >>bsdmake.inc ;;
		esac \
		&& CPPFLAGS="${BSD_CPPFLAGS:-}" make -f Makefile.bsd >"$build_log" 2>&1) || {
		tail -40 "$build_log" >&2
		echo "FAIL: build" >&2
		exit 1
	}
}

# bsd_fetch URL: exit 0 when an HTTP GET of URL succeeds within a second
bsd_fetch() {
	if [ "$(uname)" = OpenBSD ]; then ftp -M -V -w 1 -o /dev/null "$1" >/dev/null 2>&1
	else fetch -q -T 1 -o /dev/null "$1" 2>/dev/null; fi
}

# freebsd_peer_option: --pcp-peer when the daemon has PCP PEER on pf. Run from the root of the tree; the
# daemon of master has PEER only on netfilter and stops at an #error with it.
freebsd_peer_option() {
	grep -q 'only supported with NETFILTER' miniupnpd/pcpserver.c || echo --pcp-peer
}

# known_option NAME=VALUE: print the configuration line when the daemon has the option NAME (a daemon
# refuses to start with an option it lacks). Run from the root of the tree.
known_option() {
	if grep -q "\"${1%%=*}\"" miniupnpd/options.c; then echo "$1"; fi
}

# bsd_machines PLAN: add the extra addresses of PLAN (machine_extras in e2e_lib.sh) to the client host
# (CLIENT_IF) and the router (LAN_IF, WAN_IF), after it removes those of the plan before, in
# machine_aliases; false for a plan the fixture cannot build. A first router LAN address goes before
# LAN4.1, which becomes an alias; machine_lan_first keeps it until the next plan puts LAN4.1 back.
bsd_machines() {
  extras=$(machine_extras "$1") || return 1
  if [ -n "${machine_lan_first:-}" ]; then
    ifconfig "$LAN_IF" inet "$machine_lan_first" -alias || exit 1
    ifconfig "$LAN_IF" inet "$LAN4.1" -alias || exit 1
    ifconfig "$LAN_IF" inet "$LAN4.1/24" alias || exit 1
    machine_lan_first=
  fi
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
      router:lan-first)
        ifconfig "$LAN_IF" inet "$LAN4.1" -alias || exit 1
        ifconfig "$LAN_IF" inet "$v4/24" alias || exit 1
        ifconfig "$LAN_IF" inet "$LAN4.1/32" alias || exit 1
        machine_lan_first=$v4
        ifconfig "$LAN_IF" inet6 "$v6/64" alias || exit 1
        machine_aliases="$machine_aliases $LAN_IF,inet6,$v6"
        continue ;;
      router:lan) dev=$LAN_IF; set -- ifconfig ;;
      router:wan) dev=$WAN_IF; set -- ifconfig ;;
      '') continue ;;
    esac
    "$@" "$dev" inet "$v4/32" alias || exit 1
    machine_aliases="$machine_aliases $dev,inet,$v4"
    "$@" "$dev" inet6 "$v6/64" alias || exit 1
    machine_aliases="$machine_aliases $dev,inet6,$v6"
  done <<END
$extras
END
  if [ -n "$machine_aliases" ]; then sleep 3; fi # IPv6 DAD
}
