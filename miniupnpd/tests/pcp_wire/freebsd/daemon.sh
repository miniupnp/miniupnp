# The daemon start of run-suite.sh and lease-suite.sh, sourced after common/guest_lib.sh, with HERE,
# WORK and the address plan set.
#
# wire_start CONF LOG: start miniupnpd with CONF, its output appended to LOG, its pid in daemon, and
# wait until it answers NAT-PMP from the client host of setup.sh; false, with the end of LOG, when it
# does not.
wire_start() {
	miniupnpd/miniupnpd -d -f "$1" >>"$2" 2>&1 &
	daemon=$!
	attempt=0
	while [ "$attempt" -lt 20 ]; do
		if bsd_exec client python3 "$HERE/run_pcp_wire_cases.py" --port 5351 --host "$LAN4.1" \
		    --protocol natpmp --case public-address --status-file "$WORK/readiness.md" >/dev/null 2>&1; then
			return 0
		fi
		kill -0 "$daemon" 2>/dev/null || break
		attempt=$((attempt + 1))
		sleep 1
	done
	echo "FAIL: miniupnpd did not answer on $LAN4.1:5351" >&2
	tail -20 "$2" >&2
	return 1
}
