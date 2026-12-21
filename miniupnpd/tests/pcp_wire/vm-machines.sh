# shellcheck shell=sh
# vm_runs RUNNER_OPTION ...: the runner (the driver's runner function) for each machine group. Only a
# caller in a jail (CLIENT_IF, FreeBSD) gets the second caller of a plan (bsd_machines); the OpenBSD runner
# runs on the host, which cannot change the host bridge, so these groups are SKIP.
vm_runs() {
	group_status=0
	plans=$(runner --list-machines "$@") || return 1
	while read -r machines plan <&3; do  # fd 3: a command in the loop, as ssh, may read stdin
		[ -n "$machines" ] || continue
		if ! wire_machines "$plan" || { [ -n "$second" ] && [ -z "${CLIENT_IF:-}" ]; }; then
			runner --machines "$machines" --skip-machines "$@" || group_status=1
			continue
		fi
		[ -z "${CLIENT_IF:-}" ] || bsd_machines "$plan" || exit 1
		runner --machines "$machines" ${second:+--second-client "$LAN4.$second"} "$@" || group_status=1
	done 3<<END
$plans
END
	return "$group_status"
}
