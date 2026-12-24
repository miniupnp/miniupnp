# daemon_options: miniupnpd under different configurations

The protocol suites (`pcp_wire`, `pcp_e2e`) test the daemon in one fixed configuration, with a few
profiles. This suite tests **changing** options: the same PCP, NAT-PMP or UPnP request sent to
daemons that run with different `miniupnpd.conf` lines.

| File | What it is |
|---|---|
| `daemon-options-cases.yaml` | the cases; each declares its daemon configuration (`config:`) |
| `run_daemon_options_cases.py` | the runner: one run of one configuration, side and address family |
| `run-docker.sh` | the Linux (Docker) driver: a fresh daemon per configuration |
| `run-freebsd.sh` | the FreeBSD driver: the suite in a throwaway VM (`freebsd/run-suite.sh`) |
| `run-openbsd.sh` | the OpenBSD driver: the same suite and script in an OpenBSD VM |
| `status.md` | the results (`lib_test.write_status`, a `linux` and a `freebsd` column) |
| `compare.py` | the suite in `common/tools/compare_daemon_branches.py` (`test_compare.py` tests it) |

## Running

```sh
miniupnpd/tests/daemon_options/run-docker.sh                 # every case
miniupnpd/tests/daemon_options/run-docker.sh --case NAME     # some cases (repeatable)
miniupnpd/tests/daemon_options/run-freebsd.sh               # the same in a FreeBSD VM (pf)
miniupnpd/tests/daemon_options/run-openbsd.sh               # the same in an OpenBSD VM (pf)
python3 miniupnpd/tests/daemon_options/run_daemon_options_cases.py --self-test
```

`run-freebsd.sh` boots a throwaway VM, runs `freebsd/run-suite.sh` there (epair and vnet jails) and
copies the results out. `run-openbsd.sh` runs the same script in an OpenBSD VM, with pair(4)
interfaces in routing domains for the hosts, as OpenBSD has no vnet jail (`bsd_host` in
`../common/guest_lib.sh`); a case may list several platforms (`platform: [freebsd, openbsd]`). The `platform: linux` cases stay out. It builds the daemon of the tree with
pf as pcp_e2e does: PCP PEER only where pf supports it, and no `PF_ENABLE_FILTER_RULES`.

In CI, the `options-linux`, `options-freebsd` and `options-openbsd` jobs of
`.github/workflows/regression-testing.yml` run the drivers with master's daemon and the pull
request's (`common/tools/compare_daemon_branches.py --suite daemon_options`, FreeBSD 14.5 and 15.1,
OpenBSD 8.0). A case that passes with master's daemon and fails with the pull request's fails the
job.

The driver runs `common/run_self_tests.sh` first (`PCP_TEST_SELF_TEST=0` skips it), compiles the
daemon in the tools image (`e2e_tools_image`, with OpenSSL; `e2e_build_daemon`) and writes:

- `status.md` beside the runner;
- the raw results behind it in `<repo>/.tmp/tests/daemon_options/status-data.json`;
- each daemon's log and configuration file in `<repo>/.tmp/daemon-options/<run>/`.

A `--case` run writes all three into `<repo>/.tmp/tests/daemon_options/cases-<time>/` instead, and leaves
`status.md` alone; `--output DIR` puts them in DIR. `--help` lists the options.

`DAEMON_OPTIONS_KEEP=1` keeps the containers and networks. The fixture is `common/compose.yaml` without
its traffic agents, on a slot of `e2e_address_plan` (`common/e2e_lib.sh`): `PCP_TEST_SLOT=N`, by default
the first free one, so it runs beside the other suites.

## How a run works

1. `run_daemon_options_cases.py --list-runs` prints the runs: `SIDE FAMILY CONFIG-LINE...`, one
   line per configuration, side and family that has cases, the configurations in corpus order.
2. For each configuration, the driver starts a fresh router container on a LAN and a WAN bridge
   (`PCP_TEST_REAL_WAN=1`), with the configuration lines in `PCP_TEST_EXTRA_CONF` and
   `PCP_TEST_CONF_REPLACE=1`. It is ready when miniupnpd listens on a socket (UPnP TCP or the
   PCP/NAT-PMP port) and its log then stays quiet for 0.2 s (the other sockets open right after).
3. For each side and family of that configuration, it runs the runner (`docker exec`) in one of
   two containers that stay for the whole run: the LAN client (`.2` of the slot's LAN), which
   sends to the router's LAN address, or a host on the WAN link (`.2` of its WAN), which sends
   to the router's WAN address. They forget the router's old MAC address after each start. The runner selects the
   cases whose `config:` is exactly the `--config` lines and whose `from:` is `--side`, runs them
   and merges their results into `status.md`; the cases of other runs keep their results.

## Cases

A case is a case of the `pcp_wire` corpus (the same expander, request and expect kinds, and step
engine: `run_case`), plus:

- `config: [key=value, ...]`: the daemon's configuration lines, in order. `--self-test` checks
  each key against the option table of `miniupnpd/options.c`. Each line replaces the fixture's
  default line of the same option (see below). `allow` / `deny` lines may be listed too; they
  replace all the default ones, and `--list-runs` and `--config` carry them with `+` for blanks.
- `from: lan | wan` (default `lan`).
- `requires:` may name a router setup (`lib_test.MACHINE_REQUIRES`), which the driver makes before
  the daemon starts; cases with the same configuration and another setup get a daemon of their own.
  `lan4-secondary-router` makes the router's LAN address a secondary address of its interface, after
  another address of its subnet, as a CARP or VRRP address is. `lan6-secondary-router` gives the
  interface another address of the LAN prefix and deprecates the LAN address, so that the kernel
  picks the other one as a source address, as it may for a CARP or VRRP address.
- request kind `upnp`: one SOAP `AddPortMapping` or `DeletePortMapping` to port 5000 (IPv4 only),
  with `expect: {kind: upnp, result: [...]}`, of `SUCCESS`, `UPNP_<errorCode>`, `NO_LISTENER`
  (the TCP connection is refused) or `NO_REPLY` (closed or timed out without an HTTP response).
  Its config has to set `http_port=5000`, also when UPnP is off. A mapping it makes is deleted.
  `internal_client: neighbour` asks for the next address on the client's LAN instead of its own.

- request kind `option_steps`: a list of steps (`natpmp_address`, `natpmp_map`, `pcp_map`,
  `upnp_add`, `upnp_get`, `http_get`, `soap`, `router`, `sleep`, `ssdp`, `msearch`), with `expect: {kind: steps}`.
  `ssdp` counts the NOTIFYs on the client's LAN in `seconds` (`min`, `max`); `msearch` sends a unicast
  M-SEARCH to the router (with `target: multicast` one to the SSDP group on the client's interface;
  with `target: broadcast`, IPv4, one to the broadcast address of the client's subnet, from which no
  answer may come) and counts the answers. Both take `location_host` and `source` (`'@ROUTER_LAN4@'`,
  or `'@ROUTER_LAN6@'` for IPv6): each message names the router's address in LOCATION / comes from it;
  `source: '!@ROUTER_LAN4@'` (or `'!@ROUTER_LAN6@'`): none comes from it.
  A `router` step asks the driver for `ruleset`, `log`, `cat:PATH`, `restart`, `firewall-flush`,
  `wan-probe:PORT`, `wan-reserved` or `lan4-secondary-drop`; on FreeBSD also `ruleset:ANCHOR`, the rules of one pf anchor; on FreeBSD and OpenBSD also `lan4-secondary-carp:STATE`. `firewall-flush` removes the rules behind the daemon's back, as
  a reload does. `wan-reserved` gives the WAN a reserved address and sends the daemon SIGUSR1 (the
  FreeBSD fixture's WAN is reserved already). `wan-probe:PORT` fetches `http://WAN:PORT/` from the
  WAN host. `lan4-secondary-drop`, in a case that requires `lan4-secondary-router`, removes the router's
  secondary LAN address while the daemon runs, as a VRRP backup router does.
  `lan4-secondary-carp:STATE` (`backup` or `master`) makes that address the CARP address of vhid 1 in
  that state (on OpenBSD, on the interface carp1); with advbase 254 a backup keeps its state for 762
  seconds.
  With `expect: {kind: daemon_exits}` the daemon must refuse to start; a `router` log step checks why.
- `@WAN4@`, `@LAN4@`, `@LAN6@` in a config line are the addresses of the slot; `key=@OFF@` leaves the
  default line of that option out.

The fixture adds a STUN server on the WAN (`stun_server.py`), a second LAN host, and a build with
`--igd2 --vendorcfg --https`.

A case states the correct behaviour. A broken feature is a FAIL, kept for a later fix in a
separate branch; this branch does not change the daemon. `known_failure:` (an XFAIL) is only for
a feature that is not implemented.

## Configuration lines and the fixture's defaults

`common/docker/entrypoint.sh` writes a default `miniupnpd.conf` (`enable_upnp=no`,
`enable_pcp_pmp=yes`, `secure_mode=yes`, ...) and appends `PCP_TEST_EXTRA_CONF`. An appended line
does **not** override an earlier one for miniupnpd's flags (checked 2026-11-03, `miniupnpd.c`):

- `enable_upnp` only clears the flag (anything but `yes`): `enable_upnp=yes` after
  `enable_upnp=no` leaves UPnP off;
- `enable_natpmp` / `enable_pcp_pmp` only set it (`yes` or a number): `enable_pcp_pmp=no` after
  `enable_pcp_pmp=yes` leaves PCP and NAT-PMP on;
- `secure_mode` only clears it: `secure_mode=yes` after `secure_mode=no` leaves it off.

So the driver sets `PCP_TEST_CONF_REPLACE=1`: each `key=value` line of `PCP_TEST_EXTRA_CONF` then
replaces the default line of the same option, where `enable_natpmp` / `enable_pcp_pmp` and
`port` / `http_port` count as one option. Without it (the default) the entrypoint appends, as
before.

## Coverage

`run_daemon_options_cases.py --self-test` prints which options of `options.c` the cases vary.

- `enable_pcp_pmp`, `enable_natpmp`, `enable_upnp` on and off: a protocol that is off gives no
  reply, the others still answer. `enable_natpmp` and `enable_pcp_pmp` are one option
  (`options.c`: both NAT-PMP and PCP); there is no switch for one of the two alone.
- WAN side: PCP and NAT-PMP to `router-wan:5351` and UPnP to `router-wan:5000` get no reply.
- `max_lifetime`, `min_lifetime`: the exact PCP lifetime granted under each value, the startup
  limits 120 and 86400, and NAT-PMP not being capped.
- `allow` / `deny` lines by port, by client address and without a match, for PCP, NAT-PMP and
  UPnP.
- `secure_mode` on and off for a UPnP mapping to another LAN address.
- `pcp_allow_thirdparty` on and off, with `secure_mode` both ways, and from the WAN side.
  `thirdparty-traffic-reaches-neighbour` maps for the second LAN host and fetches from it over the
  WAN (`wan-probe`).

Not covered yet:

- Forwarding-only / no-NAT mode: miniupnpd has no such option (`options.c`).
