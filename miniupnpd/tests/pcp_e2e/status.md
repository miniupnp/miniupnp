# PCP end-to-end Test Status

One column per platform; a run updates only its own platform's column (raw results: `.tmp/tests/pcp_e2e/status-data.json`).

## Platforms

- **linux**: **46 PASS**, **0 XFAIL**, **61 FAIL**, **0 SKIP** (updated 2026-12-21T21:30:06+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/pcp_e2e-docker/2026-12-21T20-27-39Z-slot2 (daemon startup/final logs and per-case snapshots)`, router `Linux nftables`, cases `68`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/pcp_e2e-docker/2026-12-21T20-27-39Z-slot2 (daemon startup/final logs and per-case snapshots)`, router `Linux nftables`, cases `39`)
- **freebsd**: **36 PASS**, **0 XFAIL**, **71 FAIL**, **0 SKIP** (updated 2026-12-21T21:32:54+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/pcp_e2e-freebsd/freebsd-2026-12-21T20-27-39Z-slot1`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `68`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/pcp_e2e-freebsd/freebsd-2026-12-21T20-27-39Z-slot1`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `39`)
- **openbsd**: **36 PASS**, **0 XFAIL**, **71 FAIL**, **0 SKIP** (updated 2026-12-21T21:50:58+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/pcp_e2e-openbsd/openbsd-2026-12-21T20-48-00Z-slot1`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `68`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/pcp_e2e-openbsd/openbsd-2026-12-21T20-48-00Z-slot1`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `39`)

## Results by section

### MAP

PCP MAP mapping lifecycle and protocol scenarios.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| map-single-udp-only | pcp | ipv4 | PASS | PASS | PASS | A UDP mapping forwards UDP traffic and does not create a TCP mapping. |
| map-single-udp-only | pcp | ipv6 | PASS | PASS | PASS | A UDP mapping forwards UDP traffic and does not create a TCP mapping. |
| lease-restart | pcp | ipv4 | PASS | PASS | PASS | The daemon restores the UDP mapping and forwards traffic after a restart. |
| lease-restart | pcp | ipv6 | PASS | PASS | PASS | The daemon restores the UDP mapping and forwards traffic after a restart. |
| map-single-tcp-only | pcp | ipv4 | PASS | PASS | PASS | A TCP mapping forwards TCP traffic and does not create a UDP mapping. |
| map-single-tcp-only | pcp | ipv6 | PASS | PASS | PASS | A TCP mapping forwards TCP traffic and does not create a UDP mapping. |
| map-udp-and-tcp-same-port | pcp | ipv4 | PASS | PASS | PASS | UDP and TCP mappings can coexist on the same external and internal port. |
| map-udp-and-tcp-same-port | pcp | ipv6 | PASS | PASS | PASS | UDP and TCP mappings can coexist on the same external and internal port. |
| map-same-protocol-and-port-conflicts | pcp | ipv4 | PASS | PASS | PASS | A second mapping cannot steal an occupied external protocol and port tuple. |
| map-same-protocol-and-port-conflicts | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; freebsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; openbsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS |
| map-ipv6-prefer-failure-preserves-mapping | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; freebsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got NO_RESOURCES; openbsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got NO_RESOURCES |
| map-renewal-keeps-forwarding | pcp | ipv4 | PASS | PASS | PASS | Renewing a mapping keeps its forwarding behavior active. |
| map-renewal-keeps-forwarding | pcp | ipv6 | PASS | FAIL | FAIL | freebsd: PCP response expected SUCCESS, got NO_RESOURCES; openbsd: PCP response expected SUCCESS, got NO_RESOURCES |
| map-renewal-adds-lost-rule | pcp | ipv4 | PASS | PASS | PASS | The firewall lost the rules of a mapping, and a renewal makes the mapping pass traffic again. |
| map-renewal-adds-lost-rule | pcp | ipv6 | FAIL | PASS | PASS | linux: PCP response expected SUCCESS, got NO_RESOURCES |
| map-delete-stops-forwarding | pcp | ipv4 | PASS | PASS | PASS | Deleting a mapping removes the forwarding path for new flows. |
| map-delete-stops-forwarding | pcp | ipv6 | PASS | PASS | PASS | Deleting a mapping removes the forwarding path for new flows. |
| map-unfiltered-allows-independent-peers | pcp | ipv4 | PASS | PASS | PASS | An unrestricted PCP MAP accepts traffic from either WAN peer. |
| map-unfiltered-allows-independent-peers | pcp | ipv6 | PASS | PASS | PASS | An unrestricted PCP MAP accepts traffic from either WAN peer. |
| map-repeated-renewals-then-delete-stops-forwarding | pcp | ipv4 | PASS | PASS | PASS | Create a mapping, renew it three times, delete it once, and check that no rule is left to forward. |
| map-repeated-renewals-then-delete-stops-forwarding | pcp | ipv6 | PASS | FAIL | FAIL | freebsd: PCP response expected SUCCESS, got NO_RESOURCES; openbsd: PCP response expected SUCCESS, got NO_RESOURCES |
| map-tcp-repeated-renewals-then-delete-stops-forwarding | pcp | ipv4 | PASS | PASS | PASS | The TCP form of the repeated-renewal case. |
| map-tcp-repeated-renewals-then-delete-stops-forwarding | pcp | ipv6 | PASS | FAIL | FAIL | freebsd: PCP response expected SUCCESS, got NO_RESOURCES; openbsd: PCP response expected SUCCESS, got NO_RESOURCES |
| static-map-match-gets-static-port | pcp | ipv4 | FAIL | FAIL | FAIL | linux: external port expected 41300, got 41309; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| static-map-match-prefer-failure-other-port-refused | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| static-map-delete-refused | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP response expected NOT_AUTHORIZED, got SUCCESS; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| static-map-other-client-port-gets-other-port | pcp | ipv4 | FAIL | FAIL | FAIL | linux: external port 41303 is the port of a static mapping; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| static-map-other-client-port-prefer-failure-refused | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| static-map-kept-after-other-mapping-deleted | pcp | ipv4 | PASS | FAIL | FAIL | freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |

### FILTER

PCP MAP FILTER peer and source-port policy scenarios.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| map-filter-exact-peer-and-port | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41002: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41002: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41002: expected blocked; got {'delivered': True} |
| map-filter-exact-peer-and-port | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41002: expected blocked; got {'delivered': True}; freebsd: udp 2001:db8:1:1::2:41002: expected blocked; got {'delivered': True}; openbsd: udp 2001:db8:1:1::2:41002: expected blocked; got {'delivered': True} |
| map-filter-restricts-remote-port | pcp | ipv4 | FAIL | FAIL | FAIL | linux: tcp 6.18.2.1:41003: expected blocked; got {'delivered': True}; freebsd: tcp 6.18.1.1:41003: expected blocked; got {'delivered': True}; openbsd: tcp 6.18.1.1:41003: expected blocked; got {'delivered': True} |
| map-filter-restricts-remote-port | pcp | ipv6 | FAIL | FAIL | FAIL | linux: tcp 2001:db8:1:2::2:41003: expected blocked; got {'delivered': True}; freebsd: tcp 2001:db8:1:1::2:41003: expected blocked; got {'delivered': True}; openbsd: tcp 2001:db8:1:1::2:41003: expected blocked; got {'delivered': True} |
| map-filter-prefix-allows-subnet | pcp | ipv4 | PASS | PASS | PASS | A /24 IPv4 or /64 IPv6 prefix permits peers in the same subnet. |
| map-filter-prefix-allows-subnet | pcp | ipv6 | PASS | PASS | PASS | A /24 IPv4 or /64 IPv6 prefix permits peers in the same subnet. |
| map-filter-narrow-prefix-rejects-outside-subnet | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41005: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41005: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41005: expected blocked; got {'delivered': True} |
| map-filter-narrow-prefix-rejects-outside-subnet | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41005: expected blocked; got {'delivered': True}; freebsd: udp 2001:db8:1:1::2:41005: expected blocked; got {'delivered': True}; openbsd: udp 2001:db8:1:1::2:41005: expected blocked; got {'delivered': True} |
| map-filter-multiple-options-add-peers | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41006: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41006: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41006: expected blocked; got {'delivered': True} |
| map-filter-multiple-options-add-peers | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41006: expected blocked; got {'delivered': True}; freebsd: udp 2001:db8:1:1::2:41006: expected blocked; got {'delivered': True}; openbsd: udp 2001:db8:1:1::2:41006: expected blocked; got {'delivered': True} |
| map-filter-options-at-message-limit | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41017: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41017: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41017: expected blocked; got {'delivered': True} |
| map-filter-options-at-message-limit | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41017: expected blocked; got {'delivered': True}; freebsd: udp 2001:db8:1:1::2:41017: expected blocked; got {'delivered': True}; openbsd: udp 2001:db8:1:1::2:41017: expected blocked; got {'delivered': True} |
| map-filter-refresh-adds-peer | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41007: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41007: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41007: expected blocked; got {'delivered': True} |
| map-filter-refresh-adds-peer | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41007: expected blocked; got {'delivered': True}; freebsd: PCP response expected SUCCESS, got NO_RESOURCES; openbsd: PCP response expected SUCCESS, got NO_RESOURCES |
| map-filter-refresh-replaces-peer-set | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41008: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41008: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41008: expected blocked; got {'delivered': True} |
| map-filter-refresh-replaces-peer-set | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41008: expected blocked; got {'delivered': True}; freebsd: PCP response expected SUCCESS, got NO_RESOURCES; openbsd: PCP response expected SUCCESS, got NO_RESOURCES |
| map-filter-prefix-zero-removes-all | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41009: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41009: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41009: expected blocked; got {'delivered': True} |
| map-filter-prefix-zero-removes-all | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41009: expected blocked; got {'delivered': True}; freebsd: udp 2001:db8:1:1::2:41009: expected blocked; got {'delivered': True}; openbsd: udp 2001:db8:1:1::2:41009: expected blocked; got {'delivered': True} |
| map-filter-refresh-without-options-preserves-policy | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41019: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41019: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41019: expected blocked; got {'delivered': True} |
| map-filter-refresh-without-options-preserves-policy | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41019: expected blocked; got {'delivered': True}; freebsd: PCP response expected SUCCESS, got NO_RESOURCES; openbsd: PCP response expected SUCCESS, got NO_RESOURCES |
| map-filter-delete-and-recreate-clears-policy | pcp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.2.1:41022: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:41022: expected blocked; got {'delivered': True}; openbsd: udp 6.18.1.1:41022: expected blocked; got {'delivered': True} |
| map-filter-delete-and-recreate-clears-policy | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp 2001:db8:1:2::2:41022: expected blocked; got {'delivered': True}; freebsd: udp 2001:db8:1:1::2:41022: expected blocked; got {'delivered': True}; openbsd: udp 2001:db8:1:1::2:41022: expected blocked; got {'delivered': True} |

### PEER

PCP PEER mappings restricted to a remote endpoint.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| peer-create-before-first-packet-udp | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP PEER udp expected WAN tuple 6.18.2.1:43020; got {'token_hex': 'a2f07aa6349f98296cd73773fe5de2bd', 'source': '6.18.2.1', 'source_port': 41020}; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-create-before-first-packet-udp | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-create-before-first-packet-tcp | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP PEER tcp expected WAN tuple 6.18.2.1:43021; got {'token_hex': '10635ef595cc6f379beae7d2a5fe8ab0', 'source': '6.18.2.1', 'source_port': 41021}; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-create-before-first-packet-tcp | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-processes-options-at-message-limit | pcp | ipv4 | PASS | FAIL | FAIL | freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-processes-options-at-message-limit | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-adopts-existing-udp-mapping | pcp | ipv4 | PASS | FAIL | FAIL | freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-adopts-existing-udp-mapping | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-adopts-existing-tcp-mapping | pcp | ipv4 | PASS | FAIL | FAIL | freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-adopts-existing-tcp-mapping | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-recreates-remembered-tcp-mapping | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP PEER tcp expected WAN tuple 6.18.2.1:43040; got {'token_hex': '1642f19ae5c26ecdfc79433b48ce6d31', 'source': '6.18.2.1', 'source_port': 41040}; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-recreates-remembered-tcp-mapping | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-rejects-unavailable-external-address | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP PEER response did not honor the suggested external address; freebsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE; openbsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE |
| peer-rejects-mismatched-port-on-renewal | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-rejects-mismatched-port-on-renewal | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-rejects-prefer-failure | pcp | ipv4 | PASS | FAIL | FAIL | freebsd: PCP response expected MALFORMED_REQUEST, got UNSUPP_OPCODE; openbsd: PCP response expected MALFORMED_REQUEST, got UNSUPP_OPCODE |
| peer-rejects-prefer-failure | pcp | ipv6 | PASS | FAIL | FAIL | freebsd: PCP response expected MALFORMED_REQUEST, got UNSUPP_OPCODE; openbsd: PCP response expected MALFORMED_REQUEST, got UNSUPP_OPCODE |
| peer-ipv6-udp-restricts-remote-endpoint | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-ipv6-tcp-restricts-remote-endpoint | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| peer-ipv6-rejects-unavailable-external-port | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE; freebsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE; openbsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE |
| peer-ipv6-rejects-unavailable-external-address | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE; freebsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE; openbsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE |
| peer-ipv6-coexists-with-filtered-map | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |

### NAT

NAT-PMP IPv4 address discovery and IPv6 PCP mapping with NAT66.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| natpmp-public-address | natpmp | ipv4 | PASS | PASS | PASS | Request and verify the gateway's external IPv4 address. |
| ipv6-pcp-map-reachability | pcp | ipv6 | PASS | PASS | PASS | With the client using the NAT66-only ULA, PCP MAP preserves that address and opens its firewall rule. |
| ipv6-nat66-pcp-peer-reachability | pcp | ipv6 | FAIL | FAIL | FAIL | linux: PCP response expected SUCCESS, got UNSUPP_OPCODE; freebsd: PCP response expected SUCCESS, got UNSUPP_OPCODE; openbsd: PCP response expected SUCCESS, got UNSUPP_OPCODE |
| ipv6-nat66-pcp-map-filter | pcp | ipv6 | FAIL | FAIL | FAIL | linux: udp fd42:1::2:41105: expected blocked; got {'delivered': True}; freebsd: udp fd42:1::2:41105: expected blocked; got {'delivered': True}; openbsd: udp fd42:1::2:41105: expected blocked; got {'delivered': True} |

### PMP

NAT-PMP UDP and TCP mapping creation, renewal, and deletion.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| natpmp-single-udp-lifecycle | natpmp | ipv4 | PASS | PASS | PASS | Create, renew, and delete a UDP mapping, checking forwarding before deletion and blocking after. |
| natpmp-single-tcp-lifecycle | natpmp | ipv4 | PASS | PASS | PASS | Create and delete a TCP mapping and verify its forwarding path is removed. |
| natpmp-udp-and-tcp-same-port | natpmp | ipv4 | PASS | PASS | PASS | UDP and TCP NAT-PMP mappings can share the same private and public port numbers. |
| natpmp-renewal-adds-lost-rule | natpmp | ipv4 | PASS | PASS | PASS | The firewall lost the rules of a mapping, and a renewal makes the mapping pass traffic again. |
| natpmp-repeated-renewals-then-delete-stops-forwarding | natpmp | ipv4 | PASS | PASS | PASS | Create a UDP mapping, renew it three times, delete it once, and check forwarding stops. |
| natpmp-delete-finds-mapping-by-private-port | natpmp | ipv4 | PASS | PASS | PASS | Two crossed mappings (41253->41254 and 41254->41253); deleting the first leaves the second. |
| natpmp-static-match-gets-static-port | natpmp | ipv4 | FAIL | FAIL | FAIL | linux: external port expected 41307, got 41317; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| natpmp-static-delete-refused | natpmp | ipv4 | FAIL | FAIL | FAIL | linux: NAT-PMP response expected NOT_AUTHORIZED, got SUCCESS; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| natpmp-static-other-client-port-gets-other-port | natpmp | ipv4 | FAIL | FAIL | FAIL | linux: external port 41311 is the port of a static mapping; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |

### UPnP

UPnP IGD port mappings (SOAP AddPortMapping / DeletePortMapping), which share the firewall rule code with PCP. Needs a daemon with enable_upnp=yes, so the section only runs with --enable-upnp.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-udp-lifecycle | upnp | ipv4 | PASS | PASS | PASS | Add a permanent UDP mapping, check forwarding, delete it, and check forwarding stops. |
| upnp-tcp-lifecycle | upnp | ipv4 | PASS | PASS | PASS | Add a permanent TCP mapping, check forwarding, delete it, and check forwarding stops. |
| upnp-renewal-adds-lost-rule | upnp | ipv4 | PASS | PASS | PASS | The firewall lost the rules of a mapping, and a renewal makes the mapping pass traffic again. |
| upnp-udp-lease-expiry | upnp | ipv4 | PASS | PASS | PASS | A mapping with a short lease forwards traffic and is removed by the daemon when the lease ends. |
| upnp-udp-and-tcp-same-port | upnp | ipv4 | PASS | PASS | PASS | UDP and TCP mappings share a port number, and deleting the UDP one leaves the TCP one in place. |
| upnp-delete-unknown-mapping | upnp | ipv4 | FAIL | PASS | PASS | linux: UPnP response expected UPNP_714, got SUCCESS |
| upnp-update-internal-port-then-delete | upnp | ipv4 | PASS | FAIL | FAIL | freebsd: cleanup of UPnP udp/41255 returned UPNP_714; openbsd: cleanup of UPnP udp/41255 returned UPNP_714 |
| upnp-repeated-renewals-then-delete-stops-forwarding | upnp | ipv4 | PASS | PASS | PASS | Add a UDP mapping, renew its lease three times, delete it once, and check forwarding stops. |
| owner-upnp-second-eport-on-pcp-filter-refused | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_729, got SUCCESS; freebsd: UPnP response expected UPNP_729, got SUCCESS; openbsd: UPnP response expected UPNP_729, got SUCCESS |
| owner-upnp-same-eport-other-iport-refused | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_729, got SUCCESS; freebsd: UPnP response expected UPNP_729, got SUCCESS; openbsd: UPnP response expected UPNP_729, got SUCCESS |
| owner-upnp-same-tuple-refused | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_729, got SUCCESS; freebsd: UPnP response expected UPNP_729, got SUCCESS; openbsd: UPnP response expected UPNP_729, got SUCCESS |
| owner-upnp-delete-of-pcp-refused | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_606, got SUCCESS; freebsd: UPnP response expected UPNP_606, got SUCCESS; openbsd: UPnP response expected UPNP_606, got SUCCESS |
| owner-upnp-two-eports-allowed | upnp | ipv4 | PASS | PASS | PASS | One owner keeps several external ports to one internal port. |
| owner-pcp-on-upnp-internal-refused | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: PCP response expected NOT_AUTHORIZED, got SUCCESS; freebsd: PCP response expected NOT_AUTHORIZED, got SUCCESS; openbsd: PCP response expected NOT_AUTHORIZED, got SUCCESS |
| owner-upnp-on-natpmp-internal-refused | natpmp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_729, got SUCCESS; freebsd: UPnP response expected UPNP_729, got SUCCESS; openbsd: UPnP response expected UPNP_729, got SUCCESS |
| owner-natpmp-renewal-finds-own-mapping-first | natpmp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_729, got SUCCESS; freebsd: UPnP response expected UPNP_729, got SUCCESS; openbsd: UPnP response expected UPNP_729, got SUCCESS |
| owner-pcp-renewal-finds-own-rule-after-foreign | pcp | ipv4 | PASS | FAIL | FAIL | freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| owner-natpmp-renewal-finds-own-rule-after-foreign | natpmp | ipv4 | FAIL | FAIL | FAIL | linux: NAT-PMP response changed the requested public port; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| owner-peer-on-eport-of-other-internal-port-refused | pcp | ipv4 | FAIL | FAIL | FAIL | linux: PCP response expected CANNOT_PROVIDE_EXTERNAL, got SUCCESS; freebsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE; openbsd: PCP response expected CANNOT_PROVIDE_EXTERNAL, got UNSUPP_OPCODE |
| upnp-static-match-succeeds | upnp | ipv4 | PASS | FAIL | FAIL | freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
| upnp-static-other-client-port-conflict | upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_718, got SUCCESS; freebsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n'; openbsd: the driver command 'admin-clear' failed: 'miniupnpd/tests/pcp_e2e/run-freebsd.sh: 380: admin_clear: not found\n' |
