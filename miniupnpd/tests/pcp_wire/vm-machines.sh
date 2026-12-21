# The host runner cannot change the host bridge. The FreeBSD caller has a private jail.
vm_runs() {
	group_status=0
	plans=$(runner --list-machines "$@") || return 1
	while read -r machines plan; do
		[ -n "$machines" ] || continue
		if ! wire_machines "$plan" || { [ -n "$second" ] && [ -z "${JAIL:-}" ]; }; then
			runner --machines "$machines" --skip-machines "$@" || group_status=1
		elif [ -n "$second" ]; then
			jexec "$JAIL" ifconfig epair0b inet "192.168.1.$second/32" alias || exit 1
			jexec "$JAIL" ifconfig epair0b inet6 "fd42:1::$second/64" alias || exit 1
			sleep 3 # IPv6 DAD
			runner --machines "$machines" --second-client "192.168.1.$second" "$@" || group_status=1
			jexec "$JAIL" ifconfig epair0b inet6 "fd42:1::$second" -alias || exit 1
			jexec "$JAIL" ifconfig epair0b inet "192.168.1.$second" -alias || exit 1
		else
			runner --machines "$machines" "$@" || group_status=1
		fi
	done <<END
$plans
END
	return "$group_status"
}
