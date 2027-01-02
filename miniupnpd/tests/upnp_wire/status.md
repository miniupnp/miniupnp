# UPnP wire Test Status

One part per run, one column per platform in it; a run updates only its own platform's column (raw results: `.tmp/tests/upnp_wire/status-data.json`).

## Platforms

- **linux-igd2**: **381 PASS**, **1 XFAIL**, **125 FAIL**, **26 SKIP** (updated 2026-12-21T21:32:48+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd2`, router `Linux nftables`, cases `370`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd2`, router `Linux nftables`, cases `163`)
- **freebsd-igd2**: **381 PASS**, **1 XFAIL**, **122 FAIL**, **29 SKIP** (updated 2026-12-21T21:39:04+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd2`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `370`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd2`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `163`)
- **openbsd-igd2**: **376 PASS**, **1 XFAIL**, **127 FAIL**, **29 SKIP** (updated 2026-12-21T21:55:00+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd2`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `370`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd2`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `163`)
- **linux-igd1-light**: **27 PASS**, **0 XFAIL**, **8 FAIL**, **4 SKIP** (updated 2026-12-21T21:33:04+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd1-light`, router `Linux nftables`, cases `26`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd1-light`, router `Linux nftables`, cases `13`)
- **freebsd-igd1-light**: **25 PASS**, **0 XFAIL**, **10 FAIL**, **4 SKIP** (updated 2026-12-21T21:39:26+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd1-light`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `26`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd1-light`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `13`)
- **openbsd-igd1-light**: **25 PASS**, **0 XFAIL**, **10 FAIL**, **4 SKIP** (updated 2026-12-21T21:55:41+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd1-light`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `26`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd1-light`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `13`)
- **linux-igd2-strict**: **120 PASS**, **0 XFAIL**, **12 FAIL**, **0 SKIP** (updated 2026-12-21T21:35:56+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd2-strict`, router `Linux nftables`, cases `91`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd2-strict`, router `Linux nftables`, cases `41`)
- **freebsd-igd2-strict**: **119 PASS**, **0 XFAIL**, **13 FAIL**, **0 SKIP** (updated 2026-12-21T21:42:37+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd2-strict`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `91`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd2-strict`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `41`)
- **openbsd-igd2-strict**: **121 PASS**, **0 XFAIL**, **11 FAIL**, **0 SKIP** (updated 2026-12-21T21:58:54+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd2-strict`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `91`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd2-strict`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `41`)
- **linux-igd1-light-strict**: **9 PASS**, **0 XFAIL**, **0 FAIL**, **0 SKIP** (updated 2026-12-21T21:36:21+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd1-light-strict`, router `Linux nftables`, cases `5`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-docker/igd1-light-strict`, router `Linux nftables`, cases `4`)
- **freebsd-igd1-light-strict**: **9 PASS**, **0 XFAIL**, **0 FAIL**, **0 SKIP** (updated 2026-12-21T21:42:59+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd1-light-strict`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `5`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-freebsd/freebsd-2026-12-21T20-32-56Z-slot1/igd1-light-strict`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `4`)
- **openbsd-igd1-light-strict**: **9 PASS**, **0 XFAIL**, **0 FAIL**, **0 SKIP** (updated 2026-12-21T21:59:17+01:00; ipv4: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd1-light-strict`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `5`; ipv6: branch `test/miniupnpd-tests-cleanup`, selection `all`, artifacts `.tmp/out/miniupnpd-tests/2026-12-21-test-cleanup-status/upnp_wire-openbsd/openbsd-2026-12-21T20-51-00Z-slot1/igd1-light-strict`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `4`)

## igd2

### SSDP

Discovery (UDA-1.1 §1). M-SEARCH for each search target of the build, malformed searches (which a device discards silently), the response headers, and the NOTIFY messages around a restart.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-1.2.2-must-alive-headers | upnp | ipv4 | PASS | PASS | PASS | The ssdp:alive messages after a start have HOST of the group, CACHE-CONTROL, LOCATION, NT, NTS, SERVER, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.2.2) |
| uda11-1.2.2-must-alive-headers | upnp | ipv6 | PASS | PASS | PASS | The ssdp:alive messages after a start have HOST of the group, CACHE-CONTROL, LOCATION, NT, NTS, SERVER, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.2.2) |
| uda11-1.2.2-must-bootid-increases-on-restart | upnp | ipv4 | PASS | PASS | PASS | BOOTID.UPNP.ORG is increased each time the device rejoins the network. (UDA-1.1 §1.2.2) |
| uda11-1.2.2-must-bootid-increases-on-restart | upnp | ipv6 | PASS | PASS | PASS | BOOTID.UPNP.ORG is increased each time the device rejoins the network. (UDA-1.1 §1.2.2) |
| uda11-1.2.2-must-alive-repeats | upnp | ipv4 | PASS | PASS | PASS | The device repeats ssdp:alive within its advertisement interval (notify_interval=10). (UDA-1.1 §1.2.2) |
| uda11-1.2.3-should-notify-on-restart | upnp | ipv4 | PASS | PASS | PASS | A daemon restart sends ssdp:byebye when it stops and ssdp:alive when it starts. (UDA-1.1 §1.2.3) |
| uda11-1.2.3-should-notify-on-restart | upnp | ipv6 | PASS | PASS | PASS | A daemon restart sends ssdp:byebye when it stops and ssdp:alive when it starts. (UDA-1.1 §1.2.3) |
| uda11-1.3.2-must-unicast-search | upnp | ipv4 | PASS | PASS | PASS | A unicast M-SEARCH to the device's address and port 1900 is answered (within 1 second). (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-unicast-search | upnp | ipv6 | PASS | PASS | PASS | A unicast M-SEARCH to the device's address and port 1900 is answered (within 1 second). (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-igd-v1-to-igdv2 | upnp | ipv4 | PASS | PASS | PASS | An IGDv2 answers a search for InternetGatewayDevice:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-igd-v1-to-igdv2 | upnp | ipv6 | PASS | PASS | PASS | An IGDv2 answers a search for InternetGatewayDevice:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-wanipconnection-v1-to-igdv2 | upnp | ipv4 | PASS | PASS | PASS | An IGDv2 answers a search for WANIPConnection:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-wanipconnection-v1-to-igdv2 | upnp | ipv6 | PASS | PASS | PASS | An IGDv2 answers a search for WANIPConnection:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.3-must-missing-man | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-missing-man | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-bad-man | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-bad-man | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-zero | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-zero | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-not-a-number | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-not-a-number | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-missing-st | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH without the REQUIRED ST is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-missing-st | upnp | ipv6 | PASS | PASS | PASS | An M-SEARCH without the REQUIRED ST is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv4 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv6 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-fc6 | upnp | ipv4 | PASS | PASS | PASS | ssdp:all includes WANIPv6FirewallControl:1 on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-fc6 | upnp | ipv6 | PASS | PASS | PASS | ssdp:all includes WANIPv6FirewallControl:1 on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:device:WANConnectionDevice:2', 'urn:schemas-upnp-org:device:WANDevice:2', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:2', 'urn:schemas-upnp-org:service:WANIPv6FirewallControl:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; freebsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:device:WANConnectionDevice:2', 'urn:schemas-upnp-org:device:WANDevice:2', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:2', 'urn:schemas-upnp-org:service:WANIPv6FirewallControl:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; openbsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:device:WANConnectionDevice:2', 'urn:schemas-upnp-org:device:WANDevice:2', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:2', 'urn:schemas-upnp-org:service:WANIPv6FirewallControl:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1' |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:device:WANConnectionDevice:2', 'urn:schemas-upnp-org:device:WANDevice:2', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:2', 'urn:schemas-upnp-org:service:WANIPv6FirewallControl:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; freebsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:device:WANConnectionDevice:2', 'urn:schemas-upnp-org:device:WANDevice:2', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:2', 'urn:schemas-upnp-org:service:WANIPv6FirewallControl:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; openbsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'urn:schemas-upnp-org:device:WANConnectionDevice:2', 'urn:schemas-upnp-org:device:WANDevice:2', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:2', 'urn:schemas-upnp-org:service:WANIPv6FirewallControl:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1' |
| uda11-1.3.3-must-rootdevice | upnp | ipv4 | PASS | PASS | PASS | upnp:rootdevice is answered once, with ST upnp:rootdevice and USN uuid:<udn>::upnp:rootdevice. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-rootdevice | upnp | ipv6 | PASS | PASS | PASS | upnp:rootdevice is answered once, with ST upnp:rootdevice and USN uuid:<udn>::upnp:rootdevice. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-root-uuid | upnp | ipv4 | PASS | PASS | PASS | The root device's uuid is answered once, with ST and USN equal to it. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-root-uuid | upnp | ipv6 | PASS | PASS | PASS | The root device's uuid is answered once, with ST and USN equal to it. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-uuid | upnp | ipv4 | PASS | PASS | PASS | A uuid that is not the device's gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-uuid | upnp | ipv6 | PASS | PASS | PASS | A uuid that is not the device's gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-igd-device-type | upnp | ipv4 | PASS | PASS | PASS | The InternetGatewayDevice type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-igd-device-type | upnp | ipv6 | PASS | PASS | PASS | The InternetGatewayDevice type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wandevice-type | upnp | ipv4 | PASS | PASS | PASS | The embedded WANDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wandevice-type | upnp | ipv6 | PASS | PASS | PASS | The embedded WANDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanconnectiondevice-type | upnp | ipv4 | PASS | PASS | PASS | The embedded WANConnectionDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanconnectiondevice-type | upnp | ipv6 | PASS | PASS | PASS | The embedded WANConnectionDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipconnection-type | upnp | ipv4 | PASS | PASS | PASS | The WANIPConnection service type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipconnection-type | upnp | ipv6 | PASS | PASS | PASS | The WANIPConnection service type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wancommoninterfaceconfig-type | upnp | ipv4 | PASS | PASS | PASS | WANCommonInterfaceConfig:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wancommoninterfaceconfig-type | upnp | ipv6 | PASS | PASS | PASS | WANCommonInterfaceConfig:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-layer3forwarding-type | upnp | ipv4 | PASS | PASS | PASS | Layer3Forwarding:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-layer3forwarding-type | upnp | ipv6 | PASS | PASS | PASS | Layer3Forwarding:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipv6firewallcontrol-type | upnp | ipv4 | PASS | PASS | PASS | WANIPv6FirewallControl:1 is answered once on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipv6firewallcontrol-type | upnp | ipv6 | PASS | PASS | PASS | WANIPv6FirewallControl:1 is answered once on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-type | upnp | ipv4 | PASS | PASS | PASS | A service type the device does not have gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-type | upnp | ipv6 | PASS | PASS | PASS | A service type the device does not have gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-missing-mx | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-missing-mx | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-should-mx-over-five | upnp | ipv4 | PASS | PASS | PASS | An MX over 5 is taken as 5 or less, so the answer comes within 5 seconds. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-should-mx-over-five | upnp | ipv6 | PASS | PASS | PASS | An MX over 5 is taken as 5 or less, so the answer comes within 5 seconds. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-response-headers | upnp | ipv4 | PASS | PASS | PASS | The response has CACHE-CONTROL max-age, EXT, LOCATION of the description, SERVER with UPnP/1.1, ST, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-response-headers | upnp | ipv6 | PASS | PASS | PASS | The response has CACHE-CONTROL max-age, EXT, LOCATION of the description, SERVER with UPnP/1.1, ST, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-every-response-well-formed | upnp | ipv4 | PASS | PASS | PASS | Every answer to ssdp:all has a USN starting with the device's UUID prefix and the LOCATION of the description. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-every-response-well-formed | upnp | ipv6 | PASS | PASS | PASS | Every answer to ssdp:all has a USN starting with the device's UUID prefix and the LOCATION of the description. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-1 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 1 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-4 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 4 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-8 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 8 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-16 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 16 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-24 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 24 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-32 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 32 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-48 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 48 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-64 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 64 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-76 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 76 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-search-no-blank-line | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-garbage-datagram | upnp | ipv4 | PASS | PASS | PASS | A datagram of random text is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-nul-in-st | upnp | ipv4 | PASS | PASS | PASS | An ST with a NUL byte is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-oversized-datagram | upnp | ipv4 | FAIL | PASS | PASS | linux: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-response-as-request | upnp | ipv4 | PASS | PASS | PASS | A search response sent to the device gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-notify-as-request | upnp | ipv4 | PASS | PASS | PASS | A NOTIFY sent to the device gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wrong-request-uri | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-method-lower-case | upnp | ipv4 | PASS | PASS | PASS | m-search in lower case is not M-SEARCH. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-empty | upnp | ipv4 | PASS | PASS | PASS | An empty ST gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-4096-bytes | upnp | ipv4 | PASS | PASS | PASS | A 4096-byte ST gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-uuid-prefix-only | upnp | ipv4 | PASS | PASS | PASS | An ST of uuid: with no value gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-urn-no-version | upnp | ipv4 | PASS | PASS | PASS | A device URN without a version gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-value-1 | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-value-1-5 | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-value-0x1 | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-mx-value-99999999999999999999 | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-man-value-ssdp-discover | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-man-value-ssdp-other | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-man-value-empty | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |

### HTTP

The HTTP server that serves the description and the control and event URLs (UDA-1.1 §2.1, RFC 9112), with well-formed and malformed requests.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-2.1-must-unknown-path | upnp | ipv4 | PASS | PASS | PASS | GET of a path the device does not serve returns 404. (UDA-1.1 §2.1) |
| uda11-2.1-must-unknown-path | upnp | ipv6 | PASS | PASS | PASS | GET of a path the device does not serve returns 404. (UDA-1.1 §2.1) |
| uda11-2.1-must-unsupported-method-4xx | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status 501 exceeds 499; freebsd: step 1 (http): status 501 exceeds 499; openbsd: step 1 (http): status 501 exceeds 499 |
| uda11-2.1-must-unsupported-method-4xx | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (http): status 501 exceeds 499; freebsd: step 1 (http): status 501 exceeds 499; openbsd: step 1 (http): status 501 exceeds 499 |
| uda11-2.1-should-unsupported-method-405 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 501, expected 405; freebsd: step 1 (http): status was 501, expected 405; openbsd: step 1 (http): status was 501, expected 405 |
| uda11-2.1-should-unsupported-method-405 | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 501, expected 405; freebsd: step 1 (http): status was 501, expected 405; openbsd: step 1 (http): status was 501, expected 405 |
| uda11-2.1-impl-oversized-header | upnp | ipv4 | PASS | PASS | PASS | A request with a 20000-byte header line is answered (200), or refused with a 4xx when it is larger than the server wishes to process, and the server keeps serving. (UDA-1.1 §2.1) |
| uda11-2.1-impl-oversized-header | upnp | ipv6 | PASS | PASS | PASS | A request with a 20000-byte header line is answered (200), or refused with a 4xx when it is larger than the server wishes to process, and the server keeps serving. (UDA-1.1 §2.1) |
| uda11-2.1-impl-path-traversal-dotdot | upnp | ipv4 | PASS | PASS | PASS | The target /../../../etc/passwd serves no file. (UDA-1.1 §2.1) |
| uda11-2.1-impl-path-traversal-encoded | upnp | ipv4 | PASS | PASS | PASS | The target /%2e%2e/%2e%2e/etc/passwd serves no file. (UDA-1.1 §2.1) |
| uda11-2.1-impl-path-traversal-double-slash | upnp | ipv4 | PASS | PASS | PASS | The target //etc/passwd serves no file. (UDA-1.1 §2.1) |
| uda11-2.1-impl-path-traversal-backslash | upnp | ipv4 | PASS | PASS | PASS | The target /..\..\etc\passwd serves no file. (UDA-1.1 §2.1) |
| uda11-2.1-must-http10-closes | upnp | ipv4 | PASS | PASS | PASS | An HTTP/1.0 request without KeepAlive gets its answer and a close. (UDA-1.1 §2.1) |
| uda11-2.1-must-http10-status-line | upnp | ipv4 | PASS | PASS | PASS | A response to HTTP/1.0 is compatible with it. (UDA-1.1 §2.1) |
| uda11-2.11-must-get-description | upnp | ipv4 | PASS | PASS | PASS | GET of the description returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-description | upnp | ipv6 | PASS | PASS | PASS | GET of the description returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-may-description-headers | upnp | ipv4 | PASS | PASS | PASS | The description response has CONTENT-LENGTH and a SERVER with UPnP/1.1. (UDA-1.1 §2.11) |
| uda11-2.11-may-description-headers | upnp | ipv6 | PASS | PASS | PASS | The description response has CONTENT-LENGTH and a SERVER with UPnP/1.1. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wanipconnection | upnp | ipv4 | PASS | PASS | PASS | GET of the WANIPConnection SCPD returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wanipconnection | upnp | ipv6 | PASS | PASS | PASS | GET of the WANIPConnection SCPD returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wancommoninterfaceconfig | upnp | ipv4 | PASS | PASS | PASS | GET of the WANCommonInterfaceConfig SCPD returns 200. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wancommoninterfaceconfig | upnp | ipv6 | PASS | PASS | PASS | GET of the WANCommonInterfaceConfig SCPD returns 200. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-layer3forwarding | upnp | ipv4 | PASS | PASS | PASS | GET of the Layer3Forwarding SCPD returns 200. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-layer3forwarding | upnp | ipv6 | PASS | PASS | PASS | GET of the Layer3Forwarding SCPD returns 200. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wanipv6firewallcontrol | upnp | ipv4 | PASS | PASS | PASS | GET of the WANIPv6FirewallControl SCPD returns 200. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wanipv6firewallcontrol | upnp | ipv6 | PASS | PASS | PASS | GET of the WANIPv6FirewallControl SCPD returns 200. (UDA-1.1 §2.11) |
| rfc9112-2.2-impl-lf-only-line-ends | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was None, expected one of [200, 400]; freebsd: step 1 (http): status was None, expected one of [200, 400]; openbsd: step 1 (http): status was None, expected one of [200, 400] |
| rfc9112-2.2-must-bare-cr-in-field | upnp | ipv4 | PASS | PASS | PASS | A bare CR in a field is refused or replaced. (RFC9112 §2.2) |
| rfc9112-2.2-must-whitespace-after-request-line | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-2.2-impl-nul-in-target | upnp | ipv4 | PASS | PASS | PASS | A NUL in the target gets no document. (RFC9112 §2.2) |
| rfc9112-2.3-must-unknown-major-version | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 505; freebsd: step 1 (http): status was 200, expected 505; openbsd: step 1 (http): status was 200, expected 505 |
| rfc9112-3-must-long-target-414 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): malformed HTTP status line b'aaaaaaaaaaaaaaa 404 Not Found\r\n'; freebsd: step 1 (http): malformed HTTP status line b'aaaaaaaaaaaaaaa 404 Not Found\r\n'; openbsd: step 1 (http): malformed HTTP status line b'aaaaaaaaaaaaaaa 404 Not Found\r\n' |
| rfc9112-3-impl-long-method | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): malformed HTTP status line b'AAAAAAAAAAAAAAA 501 Not Implemented\r\n'; freebsd: step 1 (http): malformed HTTP status line b'AAAAAAAAAAAAAAA 501 Not Implemented\r\n'; openbsd: step 1 (http): malformed HTTP status line b'AAAAAAAAAAAAAAA 501 Not Implemented\r\n' |
| rfc9112-3.1-must-method-case-sensitive | upnp | ipv4 | PASS | PASS | PASS | The method is case sensitive: get is not GET. (RFC9112 §3.1) |
| rfc9112-3.2-should-malformed-request-line | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): malformed HTTP status line b' 501 Not Implemented\r\n'; freebsd: step 1 (http): malformed HTTP status line b' 501 Not Implemented\r\n'; openbsd: step 1 (http): malformed HTTP status line b' 501 Not Implemented\r\n' |
| rfc9112-3.2-should-malformed-request-line | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (http): malformed HTTP status line b' 501 Not Implemented\r\n'; freebsd: step 1 (http): malformed HTTP status line b' 501 Not Implemented\r\n'; openbsd: step 1 (http): malformed HTTP status line b' 501 Not Implemented\r\n' |
| rfc9112-3.2-must-missing-host | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-3.2-must-missing-host | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-3.2-must-two-host-lines | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 404, expected 400; freebsd: step 1 (http): status was 404, expected 400; openbsd: step 1 (http): status was 404, expected 400 |
| rfc9112-3.2-must-invalid-host-value | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 404, expected 400; freebsd: step 1 (http): status was 404, expected 400; openbsd: step 1 (http): status was 404, expected 400 |
| rfc9112-3.2.2-must-absolute-form | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 404, expected 200; freebsd: step 1 (http): status was 404, expected 200; openbsd: step 1 (http): status was 404, expected 200 |
| rfc9112-5-must-field-name-case | upnp | ipv4 | PASS | PASS | PASS | Field names are matched without regard to case. (RFC9112 §5) |
| rfc9112-5-impl-thousand-headers | upnp | ipv4 | PASS | PASS | PASS | A request with 1000 fields does not stop the server. (RFC9112 §5) |
| rfc9112-5.1-must-whitespace-before-colon | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-5.2-must-obs-fold | upnp | ipv4 | PASS | PASS | PASS | An obs-fold gets 400, or is replaced by SP. (RFC9112 §5.2) |
| rfc9112-6.1-must-cl-and-te-close | upnp | ipv4 | PASS | PASS | PASS | A request with Content-Length and Transfer-Encoding is followed by a close. (RFC9112 §6.1) |
| rfc9112-6.3-must-short-body | upnp | ipv4 | PASS | PASS | PASS | A POST whose body is shorter than its Content-Length is incomplete and is not executed, and the server keeps serving. (RFC9112 §6.3) |
| rfc9112-6.3-must-short-body | upnp | ipv6 | PASS | PASS | PASS | A POST whose body is shorter than its Content-Length is incomplete and is not executed, and the server keeps serving. (RFC9112 §6.3) |
| rfc9112-6.3-must-invalid-content-length | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-6.3-must-differing-content-lengths | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-6.3-must-te-not-final-chunked | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-6.3-must-head-no-body | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): body_length was 149, expected 0; freebsd: step 1 (http): body_length was 149, expected 0; openbsd: step 1 (http): body_length was 149, expected 0 |
| rfc9112-6.3-impl-truncated-request-1 | upnp | ipv4 | PASS | PASS | PASS | A request cut after 1 bytes never stops the server. (RFC9112 §6.3) |
| rfc9112-6.3-impl-truncated-request-3 | upnp | ipv4 | PASS | PASS | PASS | A request cut after 3 bytes never stops the server. (RFC9112 §6.3) |
| rfc9112-6.3-impl-truncated-request-4 | upnp | ipv4 | PASS | PASS | PASS | A request cut after 4 bytes never stops the server. (RFC9112 §6.3) |
| rfc9112-6.3-impl-truncated-request-12 | upnp | ipv4 | PASS | PASS | PASS | A request cut after 12 bytes never stops the server. (RFC9112 §6.3) |
| rfc9112-6.3-impl-truncated-request-20 | upnp | ipv4 | PASS | PASS | PASS | A request cut after 20 bytes never stops the server. (RFC9112 §6.3) |
| rfc9112-6.3-impl-truncated-request-28 | upnp | ipv4 | PASS | PASS | PASS | A request cut after 28 bytes never stops the server. (RFC9112 §6.3) |
| rfc9112-6.3-must-content-length-1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was None, expected 400; freebsd: step 1 (http): status was None, expected 400; openbsd: step 1 (http): status was None, expected 400 |
| rfc9112-6.3-must-content-length-4294967296 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 413, expected 400; freebsd: step 1 (http): status was 413, expected 400; openbsd: step 1 (http): status was 413, expected 400 |
| rfc9112-6.3-must-content-length-99999999999999999999 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 413, expected 400; freebsd: step 1 (http): status was 413, expected 400; openbsd: step 1 (http): status was 413, expected 400 |
| rfc9112-6.3-must-content-length-0x10 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was 200, expected 400; freebsd: step 1 (http): status was 200, expected 400; openbsd: step 1 (http): status was 200, expected 400 |
| rfc9112-6.3-must-content-length-1-2 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status was None, expected 400; freebsd: step 1 (http): status was None, expected 400; openbsd: step 1 (http): status was None, expected 400 |
| rfc9112-7.1-must-chunked-soap-request | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): body '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' does not contain '<errorCode>713</errorCode>'; freebsd: step 1 (http): body '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' does not contain '<errorCode>713</errorCode>'; openbsd: step 1 (http): body '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' does not contain '<errorCode>713</errorCode>' |
| rfc9112-7.1-must-chunked-soap-request | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (http): body '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' does not contain '<errorCode>713</errorCode>'; freebsd: step 1 (http): body '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' does not contain '<errorCode>713</errorCode>'; openbsd: step 1 (http): body '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' does not contain '<errorCode>713</errorCode>' |
| rfc9112-7.1-must-huge-chunk-size | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status unexpectedly equals 200; freebsd: step 1 (http): status unexpectedly equals 200; openbsd: step 1 (http): status unexpectedly equals 200 |
| rfc9112-7.1-must-bad-chunk-size | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): status unexpectedly equals 200; freebsd: step 1 (http): status unexpectedly equals 200; openbsd: step 1 (http): status unexpectedly equals 200 |
| rfc9112-9.3-must-two-requests-one-connection | upnp | ipv4 | PASS | PASS | PASS | A server that does not keep the connection sends Connection close, and closes it. (RFC9112 §9.3) |
| rfc9112-9.3-must-two-requests-one-connection | upnp | ipv6 | PASS | PASS | PASS | A server that does not keep the connection sends Connection close, and closes it. (RFC9112 §9.3) |
| rfc9112-9.6-must-close-after-request-close | upnp | ipv4 | PASS | PASS | PASS | After a request with Connection close the server closes. (RFC9112 §9.6) |
| rfc9112-9.6-must-no-request-after-received-close | upnp | ipv4 | PASS | PASS | PASS | A request after one with Connection close is not processed. (RFC9112 §9.6) |

### Description

The device and service descriptions (UDA-1.1 §2.3, §2.5) against the IGD device specification of the build, and the SCPD action lists against the actions miniupnpd implements.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-2.3-must-spec-version | upnp | ipv4 | PASS | PASS | PASS | specVersion is 1.1, the UDA version of the build (--uda-version default). (UDA-1.1 §2.3) |
| uda11-2.3-must-spec-version | upnp | ipv6 | PASS | PASS | PASS | specVersion is 1.1, the UDA version of the build (--uda-version default). (UDA-1.1 §2.3) |
| uda11-2.3-must-udn | upnp | ipv4 | PASS | PASS | PASS | The UDN of the root device is uuid:<the configured uuid>. (UDA-1.1 §2.3) |
| uda11-2.3-must-udn | upnp | ipv6 | PASS | PASS | PASS | The UDN of the root device is uuid:<the configured uuid>. (UDA-1.1 §2.3) |
| uda11-2.3-must-urls-resolve | upnp | ipv4 | PASS | PASS | PASS | Every service has an SCPD, control and event URL, and every SCPD URL can be fetched. (UDA-1.1 §2.3) |
| uda11-2.3-must-urls-resolve | upnp | ipv6 | PASS | PASS | PASS | Every service has an SCPD, control and event URL, and every SCPD URL can be fetched. (UDA-1.1 §2.3) |
| uda11-2.3-must-friendly-name | upnp | ipv4 | PASS | PASS | PASS | The root device has a friendlyName (REQUIRED). (UDA-1.1 §2.3) |
| uda11-2.3-must-friendly-name | upnp | ipv6 | PASS | PASS | PASS | The root device has a friendlyName (REQUIRED). (UDA-1.1 §2.3) |
| uda11-2.3-must-config-id | upnp | ipv4 | PASS | PASS | PASS | The root element has configId. (UDA-1.1 §2.3) |
| uda11-2.3-must-config-id | upnp | ipv6 | PASS | PASS | PASS | The root element has configId. (UDA-1.1 §2.3) |
| uda11-2.3-must-device-identity | upnp | ipv4 | PASS | PASS | PASS | Every device has manufacturer, modelName and friendlyName. (UDA-1.1 §2.3) |
| uda11-2.3-must-device-identity | upnp | ipv6 | PASS | PASS | PASS | Every device has manufacturer, modelName and friendlyName. (UDA-1.1 §2.3) |
| uda11-2.3-must-no-urlbase | upnp | ipv4 | PASS | PASS | PASS | UDA 1.1 descriptions have no URLBase. (UDA-1.1 §2.3) |
| uda11-2.3-must-no-urlbase | upnp | ipv6 | PASS | PASS | PASS | UDA 1.1 descriptions have no URLBase. (UDA-1.1 §2.3) |
| uda11-2.5-must-scpd-config-id | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (http): scpd.config_id None does not match '^[0-9]+$'; freebsd: step 1 (http): scpd.config_id None does not match '^[0-9]+$'; openbsd: step 1 (http): scpd.config_id None does not match '^[0-9]+$' |
| uda11-2.5-must-scpd-config-id | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (http): scpd.config_id None does not match '^[0-9]+$'; freebsd: step 1 (http): scpd.config_id None does not match '^[0-9]+$'; openbsd: step 1 (http): scpd.config_id None does not match '^[0-9]+$' |
| igd1-2.2-must-device-tree | upnp | ipv4 | PASS | PASS | PASS | The root device is the InternetGatewayDevice of the build, with an embedded WANDevice and WANConnectionDevice. (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-device-tree | upnp | ipv6 | PASS | PASS | PASS | The root device is the InternetGatewayDevice of the build, with an embedded WANDevice and WANConnectionDevice. (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-service-types | upnp | ipv4 | PASS | PASS | PASS | The services are Layer3Forwarding, WANCommonInterfaceConfig and WANIPConnection of the build (and WANIPv6FirewallControl on IGDv2 and with force_igd_desc_v1). (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-service-types | upnp | ipv6 | PASS | PASS | PASS | The services are Layer3Forwarding, WANCommonInterfaceConfig and WANIPConnection of the build (and WANIPv6FirewallControl on IGDv2 and with force_igd_desc_v1). (IGD1 §2.2; IGD2 §2.2) |
| igd2-2.2-may-no-deviceprotection | upnp | ipv4 | PASS | PASS | PASS | DeviceProtection:1 is not offered (configure never defines ENABLE_DP_SERVICE), so its actions are not covered. (IGD2 §2.2) |
| igd2-2.2-may-no-deviceprotection | upnp | ipv6 | PASS | PASS | PASS | DeviceProtection:1 is not offered (configure never defines ENABLE_DP_SERVICE), so its actions are not covered. (IGD2 §2.2) |
| wandev1-2.2-must-device-placement | upnp | ipv4 | PASS | PASS | PASS | WANConnectionDevice sits in WANDevice. (WANDEV1 §2.2) |
| wandev1-2.2-must-device-placement | upnp | ipv6 | PASS | PASS | PASS | WANConnectionDevice sits in WANDevice. (WANDEV1 §2.2) |
| wancd1-2.2-must-service-placement | upnp | ipv4 | PASS | PASS | PASS | WANIPConnection sits in WANConnectionDevice. (WANCD1 §2.2) |
| wancd1-2.2-must-service-placement | upnp | ipv6 | PASS | PASS | PASS | WANIPConnection sits in WANConnectionDevice. (WANCD1 §2.2) |
| wanipc1-2.3-must-scpd-wanipconnection-evented | upnp | ipv4 | PASS | PASS | PASS | The evented state variables of WANIPConnection (and SystemUpdateID on v2). (WANIPC1 §2.3; WANIPC2 §2.4) |
| wanipc1-2.3-must-scpd-wanipconnection-evented | upnp | ipv6 | PASS | PASS | PASS | The evented state variables of WANIPConnection (and SystemUpdateID on v2). (WANIPC1 §2.3; WANIPC2 §2.4) |
| wanipc1-2.4-must-scpd-wanipconnection-actions | upnp | ipv4 | PASS | PASS | PASS | The WANIPConnection SCPD lists the REQUIRED actions of the service version. (WANIPC1 §2.4; WANIPC2 §2.5) |
| wanipc1-2.4-must-scpd-wanipconnection-actions | upnp | ipv6 | PASS | PASS | PASS | The WANIPConnection SCPD lists the REQUIRED actions of the service version. (WANIPC1 §2.4; WANIPC2 §2.5) |
| wanipc2-2.5.17-must-scpd-addanyportmapping-arguments | upnp | ipv4 | PASS | PASS | PASS | AddAnyPortMapping has the AddPortMapping arguments and the OUT argument NewReservedPort. (WANIPC2 §2.5.17) |
| wanipc2-2.5.17-must-scpd-addanyportmapping-arguments | upnp | ipv6 | PASS | PASS | PASS | AddAnyPortMapping has the AddPortMapping arguments and the OUT argument NewReservedPort. (WANIPC2 §2.5.17) |
| wancic1-2.4-must-scpd-wancommoninterfaceconfig-actions | upnp | ipv4 | PASS | PASS | PASS | The WANCommonInterfaceConfig SCPD lists GetCommonLinkProperties and the GetTotal* counters. (WANCIC1 §2.4) |
| wancic1-2.4-must-scpd-wancommoninterfaceconfig-actions | upnp | ipv6 | PASS | PASS | PASS | The WANCommonInterfaceConfig SCPD lists GetCommonLinkProperties and the GetTotal* counters. (WANCIC1 §2.4) |
| l3f1-2.2-must-scpd-state-variables | upnp | ipv4 | PASS | PASS | PASS | DefaultConnectionService is a string. (L3F1 §2.2) |
| l3f1-2.2-must-scpd-state-variables | upnp | ipv6 | PASS | PASS | PASS | DefaultConnectionService is a string. (L3F1 §2.2) |
| l3f1-2.4-must-scpd-layer3forwarding-actions | upnp | ipv4 | PASS | PASS | PASS | The Layer3Forwarding SCPD lists Get/SetDefaultConnectionService; DefaultConnectionService is evented. (L3F1 §2.4) |
| l3f1-2.4-must-scpd-layer3forwarding-actions | upnp | ipv6 | PASS | PASS | PASS | The Layer3Forwarding SCPD lists Get/SetDefaultConnectionService; DefaultConnectionService is evented. (L3F1 §2.4) |
| 6fc1-2.4-must-scpd-state-variables | upnp | ipv4 | PASS | PASS | PASS | The SCPD has the required variables with their types. (6FC1 §2.4) |
| 6fc1-2.4-must-scpd-state-variables | upnp | ipv6 | PASS | PASS | PASS | The SCPD has the required variables with their types. (6FC1 §2.4) |
| 6fc1-2.6-must-scpd-wanipv6firewallcontrol-actions | upnp | ipv4 | PASS | PASS | PASS | The WANIPv6FirewallControl SCPD lists its seven actions; FirewallEnabled and InboundPinholeAllowed are evented. (6FC1 §2.6) |
| 6fc1-2.6-must-scpd-wanipv6firewallcontrol-actions | upnp | ipv6 | PASS | PASS | PASS | The WANIPv6FirewallControl SCPD lists its seven actions; FirewallEnabled and InboundPinholeAllowed are evented. (6FC1 §2.6) |

### WANIPConnection

SOAP control of WANIPConnection (WANIPC1 / WANIPC2, UDA-1.1 §3) from this client over IPv4, the port mapping actions and their faults, secure mode and the permission rules (allow 1024-65535), and malformed control requests.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda10-3.3-may-querystatevariable | upnp | ipv4 | PASS | PASS | PASS | QueryStateVariable (UDA 1.0, deprecated in 1.1) returns the value of ConnectionStatus. (UDA-1.0 §3.3) |
| uda10-3.3-may-querystatevariable-unknown | upnp | ipv4 | PASS | PASS | PASS | QueryStateVariable of a variable the service does not have gets 404 Invalid Var. (UDA-1.0 §3.3) |
| uda11-2.1-must-not-well-formed-xml | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status 200 is below 400; freebsd: step 1 (soap): status 200 is below 400; openbsd: step 1 (soap): status 200 is below 400 |
| uda11-2.1-impl-oversized-body | upnp | ipv4 | PASS | PASS | PASS | A 200 kB control request is refused, and the daemon keeps serving. (UDA-1.1 §2.1) |
| uda11-2.1-must-get-on-control-url | upnp | ipv4 | PASS | PASS | PASS | GET of a control URL is not a control request and gets a 4xx status. (UDA-1.1 §2.1) |
| uda11-2.1-must-get-on-control-url | upnp | ipv6 | PASS | PASS | PASS | GET of a control URL is not a control request and gets a 4xx status. (UDA-1.1 §2.1) |
| uda11-2.1-impl-nesting-5000-deep | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| uda11-2.1-impl-long-action-name | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| uda11-2.1-must-unterminated-attribute | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| uda11-2.5.5-must-v1-service-type-on-v2 | upnp | ipv4 | PASS | PASS | PASS | WANIPConnection:2 accepts a request for WANIPConnection:1 (a later version is backward compatible). (UDA-1.1 §2.5.5) |
| uda11-3.1.1-must-unknown-header-ignored | upnp | ipv4 | PASS | PASS | PASS | An unknown Header entry without mustUnderstand does not stop the action. (UDA-1.1 §3.1.1) |
| uda11-3.1.1-must-no-encodingstyle | upnp | ipv4 | PASS | PASS | PASS | A request without encodingStyle is accepted. (UDA-1.1 §3.1.1) |
| uda11-3.2.1-must-missing-soapaction | upnp | ipv4 | PASS | PASS | PASS | A control request without the REQUIRED SOAPACTION header is not executed. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-may-ipv6-transport | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: step 1 (soap): out.NewExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 1 (soap): out.NewExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |
| uda11-3.2.1-must-wrong-envelope-namespace | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| uda11-3.2.1-must-other-namespace-prefixes | upnp | ipv4 | PASS | PASS | PASS | Other legal namespace prefixes are accepted. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-comments-ignored | upnp | ipv4 | PASS | PASS | PASS | XML comments in a request are ignored. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-unknown-elements-ignored | upnp | ipv4 | PASS | PASS | PASS | Unknown elements in a request are ignored. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-unsupported-content-type-415 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 415; freebsd: step 1 (soap): status was 200, expected 415; openbsd: step 1 (soap): status was 200, expected 415 |
| uda11-3.2.1-must-action-name-case | upnp | ipv4 | PASS | PASS | PASS | Element names are case sensitive: another case is not that action. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-soapaction-no-hash | upnp | ipv4 | PASS | PASS | PASS | A malformed SOAPACTION is not executed. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-soapaction-unquoted | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| uda11-3.2.1-must-soapaction-empty | upnp | ipv4 | PASS | PASS | PASS | A malformed SOAPACTION is not executed. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-soapaction-hash-only | upnp | ipv4 | PASS | PASS | PASS | A malformed SOAPACTION is not executed. (UDA-1.1 §3.2.1) |
| uda11-3.2.1-must-soapaction-long | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| uda11-3.2.2-must-response-headers | upnp | ipv4 | PASS | PASS | PASS | An action response has CONTENT-TYPE text/xml; charset="utf-8", EXT and SERVER. (UDA-1.1 §3.2.2) |
| uda11-3.2.2-must-http10-version | upnp | ipv4 | PASS | PASS | PASS | A control response follows the HTTP version of the request. (UDA-1.1 §3.2.2) |
| uda11-3.2.5-must-soapaction-other-service | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| uda11-3.2.5-must-unknown-action | upnp | ipv4 | PASS | PASS | PASS | An action the service does not have gets 401 Invalid Action. (UDA-1.1 §3.2.5) |
| uda11-3.2.5-must-unknown-action | upnp | ipv6 | PASS | PASS | PASS | An action the service does not have gets 401 Invalid Action. (UDA-1.1 §3.2.5) |
| uda11-3.2.5-must-action-of-another-service | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| uda11-3.2.5-must-missing-argument | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 501, expected 402; freebsd: step 1 (soap): fault was 501, expected 402; openbsd: step 1 (soap): fault was 501, expected 402 |
| uda11-3.2.5-must-getspecific-missing-remote-host | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): status was 200, expected 500; freebsd: step 2 (soap): status was 200, expected 500; openbsd: step 2 (soap): status was 200, expected 500 |
| uda11-3.2.5-must-delete-missing-remote-host | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): status was 200, expected 500; freebsd: step 2 (soap): status was 200, expected 500; openbsd: step 2 (soap): status was 200, expected 500 |
| uda11-3.2.5-must-bad-port-number | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 716, expected 402; freebsd: step 1 (soap): fault was 716, expected 402; openbsd: step 1 (soap): fault was 716, expected 402 |
| uda11-3.2.5-must-fault-format | upnp | ipv4 | PASS | PASS | PASS | A fault is HTTP 500 with faultcode Client, faultstring UPnPError and a UPnPError detail. (UDA-1.1 §3.2.5) |
| uda11-3.2.5-must-duplicate-argument | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 713, expected 402; freebsd: step 1 (soap): fault was 713, expected 402; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.2.18-must-bad-protocol | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 601; freebsd: step 1 (soap): fault was 402, expected 601; openbsd: step 1 (soap): fault was 402, expected 601 |
| wanipc1-2.4.16-impl-addportmapping-other-client | upnp | ipv4 | PASS | PASS | PASS | In secure mode a mapping for another InternalClient than the sender is refused (606 Action not authorized on WANIPConnection:2; WANIPConnection:1 has no 606, miniupnpd answers 718). (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-addportmapping-denied-port | upnp | ipv4 | PASS | PASS | PASS | A mapping the permission rules deny (internal port 80; allow covers 1024-65535) is refused (606 on v2, 718 on v1). (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-may-addportmapping-remote-host | upnp | ipv4 | PASS | PASS | PASS | A specific NewRemoteHost is accepted (a must on v2), or on v1 refused with 726 RemoteHostOnlySupportsWildcard. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-addportmapping-from-ipv6-client | upnp | ipv6 | PASS | PASS | PASS | A client on IPv6 cannot map an IPv4 port for an IPv4 InternalClient in secure mode (606 on v2, 718 on v1), since the daemon cannot check the sender. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-reserved-description | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc2-2.3.16-must-addportmapping-lease-zero-v2-one-week | upnp | ipv4 | PASS | PASS | PASS | On WANIPConnection:2 NewLeaseDuration 0 MUST be taken as 604800 seconds (no static mappings). (WANIPC2 §2.3.16) |
| wanipc2-2.3.19-must-scpd-internal-port-range | upnp | ipv4 | PASS | PASS | PASS | InternalPort has the range 1 to 65535. (WANIPC2 §2.3.19) |
| wanipc2-2.3.19-must-scpd-internal-port-range | upnp | ipv6 | PASS | PASS | PASS | InternalPort has the range 1 to 65535. (WANIPC2 §2.3.19) |
| wanipc2-2.3.23-must-system-update-id-increases | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 5 (notify-wait): prop.SystemUpdateID unexpectedly equals 1; freebsd: step 5 (notify-wait): prop.SystemUpdateID unexpectedly equals 1; openbsd: step 5 (notify-wait): prop.SystemUpdateID unexpectedly equals 1 |
| wanipc2-2.5.1-must-setconnectiontype-connected | upnp | ipv4 | PASS | PASS | PASS | SetConnectionType while Connected gets 731. (WANIPC2 §2.5.1) |
| wanipc2-2.5.15-must-bad-protocol | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 714, expected 601; freebsd: step 1 (soap): fault was 714, expected 601; openbsd: step 1 (soap): fault was 714, expected 601 |
| wanipc2-2.5.16-must-addportmapping-wildcard-internal-port | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected 732; freebsd: step 1 (soap): fault was 606, expected 732; openbsd: step 1 (soap): fault was 606, expected 732 |
| wanipc2-2.5.16-must-addportmapping-lease-over-one-week | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc2-2.5.16-must-empty-internal-client | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 501, expected 715; freebsd: step 1 (soap): fault was 501, expected 715; openbsd: step 1 (soap): fault was 501, expected 715 |
| wanipc2-2.5.17-must-addanyportmapping-free-port | upnp | ipv4 | PASS | PASS | PASS | AddAnyPortMapping on a free port reserves that port. (WANIPC2 §2.5.17) |
| wanipc2-2.5.17-must-addanyportmapping-same-client-updates | upnp | ipv4 | PASS | PASS | PASS | AddAnyPortMapping with the InternalClient, external port and protocol of an existing mapping updates that mapping (here its internal port) and reserves the same port. (WANIPC2 §2.5.17) |
| wanipc2-2.5.17-must-bad-protocol | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 601; freebsd: step 1 (soap): fault was 402, expected 601; openbsd: step 1 (soap): fault was 402, expected 601 |
| wanipc2-2.5.17-must-wildcard-internal-port | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 732; freebsd: step 1 (soap): fault was 402, expected 732; openbsd: step 1 (soap): fault was 402, expected 732 |
| wanipc2-2.5.17-must-empty-internal-client | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 715; freebsd: step 1 (soap): fault was 402, expected 715; openbsd: step 1 (soap): fault was 402, expected 715 |
| wanipc2-2.5.17-must-lease-over-one-week | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc2-2.5.17-impl-remote-host-bad | upnp | ipv4 | PASS | PASS | PASS | A malformed NewRemoteHost is refused. (WANIPC2 §2.5.17) |
| wanipc2-2.5.17-impl-remote-host-missing | upnp | ipv4 | PASS | PASS | PASS | AddAnyPortMapping without NewRemoteHost is a mapping for any remote host. (WANIPC2 §2.5.17) |
| wanipc2-2.5.16-may-addportmapping-remote-host-name | upnp | ipv4 | PASS | SKIP | SKIP | freebsd: requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name); openbsd: requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name) |
| wanipc2-2.5.17-may-addanyportmapping-remote-host | upnp | ipv4 | PASS | PASS | PASS | A specific NewRemoteHost address is accepted and stored (WANIPC2 §2.3.17). (WANIPC2 §2.5.17) |
| wanipc2-2.5.17-may-addanyportmapping-remote-host-name | upnp | ipv4 | PASS | SKIP | SKIP | freebsd: requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name); openbsd: requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name) |
| wanipc2-2.5.18-must-606-keeps-mapping | upnp | ipv4 | PASS | PASS | PASS | A delete of a mapping of another client gets 606 and the mapping stays. (WANIPC2 §2.5.18) |
| wanipc2-2.5.18-must-bad-protocol | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 714, expected 601; freebsd: step 1 (soap): fault was 714, expected 601; openbsd: step 1 (soap): fault was 714, expected 601 |
| wanipc2-2.5.19-must-deleteportmappingrange | upnp | ipv4 | PASS | PASS | PASS | DeletePortMappingRange removes this client's mappings in the range. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-impl-range-skips-other-client | upnp | ipv4 | PASS | PASS | PASS | In secure mode a range deletes the sender's mappings and keeps those of another client. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-impl-range-of-other-client-refused | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): fault was 730, expected 606; freebsd: step 2 (soap): fault was 730, expected 606; openbsd: step 2 (soap): fault was 730, expected 606 |
| wanipc2-2.5.19-must-deleteportmappingrange-empty | upnp | ipv4 | PASS | PASS | PASS | A range without mappings gets 730 PortMappingNotFound. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-must-deleteportmappingrange-inconsistent | upnp | ipv4 | PASS | PASS | PASS | A start port above the end port gets 733 InconsistentParameters. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-must-manage-0-own-only | upnp | ipv4 | PASS | PASS | PASS | NewManage 0 leaves the mappings of another client. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-must-bad-protocol | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 730, expected 601; freebsd: step 1 (soap): fault was 730, expected 601; openbsd: step 1 (soap): fault was 730, expected 601 |
| wanipc2-2.5.19-must-other-protocol-kept | upnp | ipv4 | PASS | PASS | PASS | Only mappings of NewProtocol are removed. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-must-scpd-deleteportmappingrange | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives DeletePortMappingRange its arguments, in order. (WANIPC2 §2.5.19) |
| wanipc2-2.5.19-must-scpd-deleteportmappingrange | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives DeletePortMappingRange its arguments, in order. (WANIPC2 §2.5.19) |
| wanipc2-2.5.21-must-getlistofportmappings | upnp | ipv4 | PASS | PASS | PASS | GetListOfPortMappings returns a PortMappingList document (§2.3.25) with the mapping in the range. (WANIPC2 §2.5.21) |
| wanipc2-2.5.21-must-getlistofportmappings-empty | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc2-2.5.21-must-getlistofportmappings-inconsistent | upnp | ipv4 | PASS | PASS | PASS | A start port above the end port gets 733 InconsistentParameters. (WANIPC2 §2.5.21) |
| wanipc2-2.5.21-must-manage-0-own-only | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 3 (soap): out.NewPortListing '<p:PortMappingList xmlns:p="urn:schemas-upnp-org:gw:WANIPConnection" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:schemas-upnp-org:gw:WANIPConnection http://www.upnp.org/schemas/gw/WANIPConnection-v2.xsd"><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>43104</p:NewExternalPort><p:NewProtocol>UDP</p:NewProtocol><p:NewInternalPort>43104</p:NewInternalPort><p:NewInternalClient>172.28.2.2</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>upnp-wire</p:NewDescription><p:NewLeaseTime>3600</p:NewLeaseTime></p:PortMappingEntry><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>43103</p:NewExternalPort><p:NewProtocol>UDP</p:NewProtocol><p:NewInternalPort>43103</p:NewInternalPort><p:NewInternalClient>172.28.2.3</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>upnp-wire</p:NewDescription><p:NewLeaseTime>3600</p:NewLeaseTime></p:PortMappingEntry></p:PortMappingList>' contains '43103'; freebsd: step 3 (soap): out.NewPortListing '<p:PortMappingList xmlns:p="urn:schemas-upnp-org:gw:WANIPConnection" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:schemas-upnp-org:gw:WANIPConnection http://www.upnp.org/schemas/gw/WANIPConnection-v2.xsd"><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>43103</p:NewExternalPort><p:NewProtocol>UDP</p:NewProtocol><p:NewInternalPort>43103</p:NewInternalPort><p:NewInternalClient>172.28.1.3</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>upnp-wire</p:NewDescription><p:NewLeaseTime>3600</p:NewLeaseTime></p:PortMappingEntry><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>43104</p:NewExternalPort><p:NewProtocol>UDP</p:NewProtocol><p:NewInternalPort>43104</p:NewInternalPort><p:NewInternalClient>172.28.1.2</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>upnp-wire</p:NewDescription><p:NewLeaseTime>3600</p:NewLeaseTime></p:PortMappingEntry></p:PortMappingList>' contains '43103'; openbsd: step 3 (soap): out.NewPortListing '<p:PortMappingList xmlns:p="urn:schemas-upnp-org:gw:WANIPConnection" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:schemas-upnp-org:gw:WANIPConnection http://www.upnp.org/schemas/gw/WANIPConnection-v2.xsd"><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>43103</p:NewExternalPort><p:NewProtocol>UDP</p:NewProtocol><p:NewInternalPort>43103</p:NewInternalPort><p:NewInternalClient>172.28.1.3</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>upnp-wire</p:NewDescription><p:NewLeaseTime>3600</p:NewLeaseTime></p:PortMappingEntry><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost><p:NewExternalPort>43104</p:NewExternalPort><p:NewProtocol>UDP</p:NewProtocol><p:NewInternalPort>43104</p:NewInternalPort><p:NewInternalClient>172.28.1.2</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>upnp-wire</p:NewDescription><p:NewLeaseTime>3600</p:NewLeaseTime></p:PortMappingEntry></p:PortMappingList>' contains '43103' |
| wanipc2-2.5.21-must-bad-protocol | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 601; freebsd: step 1 (soap): fault was 402, expected 601; openbsd: step 1 (soap): fault was 402, expected 601 |
| wanipc2-2.5.21-must-number-of-ports-zero | upnp | ipv4 | PASS | PASS | PASS | NewNumberOfPorts 0 returns all mappings of the range. (WANIPC2 §2.5.21) |
| wanipc2-2.5.21-must-scpd-getlistofportmappings | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetListOfPortMappings its arguments, in order. (WANIPC2 §2.5.21) |
| wanipc2-2.5.21-must-scpd-getlistofportmappings | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetListOfPortMappings its arguments, in order. (WANIPC2 §2.5.21) |
| soap11-3-must-wrong-body-namespace | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-3-must-other-envelope-prefix | upnp | ipv4 | PASS | PASS | PASS | The SOAP namespace is honoured by URI, not by prefix. (SOAP11 §3) |
| soap11-3-must-billion-laughs | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-3-must-external-entity | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4-must-no-envelope | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4-must-empty-body | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4-must-no-body | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4-must-nested-body | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4-must-header-after-body | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4-must-body-only-whitespace | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status unexpectedly equals 200; freebsd: step 1 (soap): status unexpectedly equals 200; openbsd: step 1 (soap): status unexpectedly equals 200 |
| soap11-4.2.2-must-other-actor-not-targeted | upnp | ipv4 | PASS | PASS | PASS | A mandatory header for another actor does not stop the action. (SOAP11 §4.2.2) |
| soap11-4.2.3-must-unknown-mandatory-header | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |

### Common to IGDv1 and IGDv2

Cases that act the same on IGDv1 and IGDv2 and cite both specs (ref per build) - the WANIPConnection state variables, actions, eventing and lease-file lines, and the service ids of the description.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| wanipc1-2.4.14-must-scpd-getgenericportmappingentry-arguments | upnp | ipv4 | PASS | PASS | PASS | GetGenericPortMappingEntry has NewPortMappingIndex then the eight entry arguments. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.14-must-scpd-getgenericportmappingentry-arguments | upnp | ipv6 | PASS | PASS | PASS | GetGenericPortMappingEntry has NewPortMappingIndex then the eight entry arguments. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.16-must-scpd-addportmapping-arguments | upnp | ipv4 | PASS | PASS | PASS | AddPortMapping has its eight IN arguments in the order of the spec. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-must-scpd-addportmapping-arguments | upnp | ipv6 | PASS | PASS | PASS | AddPortMapping has its eight IN arguments in the order of the spec. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.2.20-must-addportmapping-same-client-updates | upnp | ipv4 | FAIL | PASS | PASS | linux: step 3 (soap): out.NewPortMappingDescription was upnp-wire, expected updated |
| wanipc1-2.4.2-must-getconnectiontypeinfo | upnp | ipv4 | PASS | PASS | PASS | GetConnectionTypeInfo returns IP_Routed. (WANIPC1 §2.4.2; WANIPC2 §2.5.2) |
| wanipc1-2.4.9-must-getstatusinfo | upnp | ipv4 | PASS | PASS | PASS | GetStatusInfo returns ConnectionStatus Connected, a LastConnectionError and an Uptime. (WANIPC1 §2.4.9; WANIPC2 §2.5.9) |
| wanipc1-2.4.13-must-getnatrsipstatus | upnp | ipv4 | PASS | PASS | PASS | GetNATRSIPStatus returns RSIPAvailable 0 and NATEnabled 1. (WANIPC1 §2.4.13; WANIPC2 §2.5.13) |
| wanipc1-2.4.14-must-getgenericportmappingentry | upnp | ipv4 | PASS | PASS | FAIL | openbsd: step 2 (soap): out.NewExternalPort was 65535, expected 43002 |
| wanipc1-2.4.14-must-getgenericportmappingentry-past-end | upnp | ipv4 | PASS | PASS | FAIL | openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.15-must-getspecificportmappingentry-unknown | upnp | ipv4 | PASS | PASS | PASS | A mapping that does not exist gets 714 NoSuchEntryInArray. (WANIPC1 §2.4.15; WANIPC2 §2.5.15) |
| wanipc1-2.4.16-must-portmapping-lifecycle | upnp | ipv4 | PASS | PASS | PASS | AddPortMapping succeeds, GetSpecificPortMappingEntry returns the entry, DeletePortMapping removes it and a second GetSpecificPortMappingEntry gets 714. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-may-addportmapping-wildcard-external-port | upnp | ipv4 | PASS | PASS | PASS | NewExternalPort 0 (a wildcard) gets 716 WildCardNotPermittedInExtPort. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.17-must-deleteportmapping-unknown | upnp | ipv4 | FAIL | PASS | PASS | linux: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.18-must-getexternalipaddress | upnp | ipv4 | PASS | FAIL | FAIL | freebsd: step 1 (soap): out.NewExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 1 (soap): out.NewExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |
| wanipc1-2.4.18-must-getexternalipaddress | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: step 1 (soap): out.NewExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 1 (soap): out.NewExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |
| wanipc1-2.3-must-event-on-mapping-change | upnp | ipv4 | PASS | PASS | PASS | Adding a port mapping sends a NOTIFY with SEQ 1 and the new PortMappingNumberOfEntries. (WANIPC1 §2.3; WANIPC2 §2.4) |
| wanipc1-2.2.14-impl-lease-restored-after-restart | upnp | ipv4 | PASS | PASS | PASS | A mapping with a lease is restored from the lease_file after a daemon restart, with at most its remaining lease. (WANIPC1 §2.2.14; WANIPC2 §2.3.16) |
| wanipc1-2.4.16-impl-lease-line-written | upnp | ipv4 | PASS | PASS | PASS | An AddPortMapping writes one lease_file line with its protocol, ports, client and description. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.17-impl-lease-line-removed | upnp | ipv4 | PASS | PASS | PASS | DeletePortMapping removes the mapping's lease_file line. (WANIPC1 §2.4.17; WANIPC2 §2.5.18) |
| igd1-2.2-must-service-ids | upnp | ipv4 | PASS | PASS | PASS | The service ids are the ones of the device tables. (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-service-ids | upnp | ipv6 | PASS | PASS | PASS | The service ids are the ones of the device tables. (IGD1 §2.2; IGD2 §2.2) |
| wanipc1-2.2-must-scpd-state-variables | upnp | ipv4 | PASS | PASS | PASS | The SCPD has the required state variables with their types. (WANIPC1 §2.2; WANIPC2 §2.3) |
| wanipc1-2.2-must-scpd-state-variables | upnp | ipv6 | PASS | PASS | PASS | The SCPD has the required state variables with their types. (WANIPC1 §2.2; WANIPC2 §2.3) |
| wanipc1-2.2-must-scpd-protocol-values | upnp | ipv4 | PASS | PASS | PASS | PortMappingProtocol allows TCP and UDP. (WANIPC1 §2.2; WANIPC2 §2.3) |
| wanipc1-2.2-must-scpd-protocol-values | upnp | ipv6 | PASS | PASS | PASS | PortMappingProtocol allows TCP and UDP. (WANIPC1 §2.2; WANIPC2 §2.3) |
| wanipc1-2.2.13-must-enabled-read-back | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): out.NewEnabled was 1, expected 0; freebsd: step 2 (soap): out.NewEnabled was 1, expected 0; openbsd: step 2 (soap): out.NewEnabled was 1, expected 0 |
| wanipc1-2.2.14-must-lease-counts-down | upnp | ipv4 | PASS | PASS | PASS | The lease read back counts down. (WANIPC1 §2.2.14; WANIPC2 §2.3.16) |
| wanipc1-2.2.14-must-lease-expired-gone | upnp | ipv4 | PASS | PASS | PASS | An expired mapping is gone (714). (WANIPC1 §2.2.14; WANIPC2 §2.3.16) |
| wanipc1-2.2.18-must-protocol-lower-case | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.2.18-must-protocol-empty | upnp | ipv4 | PASS | PASS | PASS | A NewProtocol of empty is refused. (WANIPC1 §2.2.18; WANIPC2 §2.3.20) |
| wanipc1-2.2.18-must-protocol-mixed | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.2.18-must-protocol-long | upnp | ipv4 | PASS | PASS | PASS | A NewProtocol of long is refused. (WANIPC1 §2.2.18; WANIPC2 §2.3.20) |
| wanipc1-2.4.1-must-scpd-setconnectiontype | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives SetConnectionType its arguments, in order. (WANIPC1 §2.4.1; WANIPC2 §2.5.1) |
| wanipc1-2.4.1-must-scpd-setconnectiontype | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives SetConnectionType its arguments, in order. (WANIPC1 §2.4.1; WANIPC2 §2.5.1) |
| wanipc1-2.4.2-must-scpd-getconnectiontypeinfo | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetConnectionTypeInfo its arguments, in order. (WANIPC1 §2.4.2; WANIPC2 §2.5.2) |
| wanipc1-2.4.2-must-scpd-getconnectiontypeinfo | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetConnectionTypeInfo its arguments, in order. (WANIPC1 §2.4.2; WANIPC2 §2.5.2) |
| wanipc1-2.4.9-must-scpd-getstatusinfo | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetStatusInfo its arguments, in order. (WANIPC1 §2.4.9; WANIPC2 §2.5.9) |
| wanipc1-2.4.9-must-scpd-getstatusinfo | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetStatusInfo its arguments, in order. (WANIPC1 §2.4.9; WANIPC2 §2.5.9) |
| wanipc1-2.4.13-must-scpd-getnatrsipstatus | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetNATRSIPStatus its arguments, in order. (WANIPC1 §2.4.13; WANIPC2 §2.5.13) |
| wanipc1-2.4.13-must-scpd-getnatrsipstatus | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetNATRSIPStatus its arguments, in order. (WANIPC1 §2.4.13; WANIPC2 §2.5.13) |
| wanipc1-2.4.14-must-array-walk | upnp | ipv4 | PASS | PASS | FAIL | openbsd: step 5 (soap): status was 200, expected 500 |
| wanipc1-2.4.14-must-index-value-1 | upnp | ipv4 | PASS | PASS | PASS | NewPortMappingIndex '-1' is refused. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.14-must-index-value-65536 | upnp | ipv4 | PASS | PASS | PASS | NewPortMappingIndex '65536' is refused. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.14-must-index-value-abc | upnp | ipv4 | PASS | PASS | PASS | NewPortMappingIndex 'abc' is refused. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.14-must-index-value-4294967296 | upnp | ipv4 | PASS | PASS | FAIL | openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.14-must-index-value-empty | upnp | ipv4 | PASS | PASS | PASS | NewPortMappingIndex '' is refused. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.14-impl-bulk-100-mappings | upnp | ipv4 | PASS | PASS | PASS | A hundred mappings stay listed, and go again. (WANIPC1 §2.4.14; WANIPC2 §2.5.14) |
| wanipc1-2.4.15-must-scpd-getspecificportmappingentry | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetSpecificPortMappingEntry its arguments, in order. (WANIPC1 §2.4.15; WANIPC2 §2.5.15) |
| wanipc1-2.4.15-must-scpd-getspecificportmappingentry | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetSpecificPortMappingEntry its arguments, in order. (WANIPC1 §2.4.15; WANIPC2 §2.5.15) |
| wanipc1-2.4.16-must-conflict-other-client | upnp | ipv4 | PASS | PASS | PASS | A port another client holds gets 718. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-must-same-port-other-protocol | upnp | ipv4 | PASS | PASS | PASS | The other protocol on a port in use succeeds. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-companion-port-other-client | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): status was 200, expected 500; freebsd: step 2 (soap): status was 200, expected 500; openbsd: step 2 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-externalport-value-1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-externalport-value-65536 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 716, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 716, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 716, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-externalport-value-99999 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-externalport-value-4294967296 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 716, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 716, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 716, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-externalport-value-empty | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 716, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 716, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 716, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-externalport-value-1-5 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 606, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 606, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-externalport-value-80 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 606, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 606, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-externalport-value-0x50 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 716, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 716, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 716, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-internalport-value-1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-internalport-value-65536 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 606, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 606, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-internalport-value-4294967296 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 606, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 606, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-internalport-value-abc | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 606, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 606, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-internalport-value-1-5 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 606, expected one of [402, 600, 601]; freebsd: step 1 (soap): fault was 606, expected one of [402, 600, 601]; openbsd: step 1 (soap): fault was 606, expected one of [402, 600, 601] |
| wanipc1-2.4.16-must-leaseduration-value-1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-leaseduration-value-4294967296 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-leaseduration-value-abc | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-leaseduration-value-1-5 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-enabled-value-2 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-enabled-value-1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-enabled-value-maybe | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-enabled-value-empty | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-impl-internal-client-bad-octet | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of 999.1.1.1 is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-text | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of not-an-address is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-loopback | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of 127.0.0.1 is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-multicast | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of 224.0.0.1 is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-zero | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of 0.0.0.0 is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-broadcast-all | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of 255.255.255.255 is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-ipv6 | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of fd42:61::2 is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-internal-client-router | upnp | ipv4 | PASS | PASS | PASS | An InternalClient of $router is not this client, so it is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-remote-host-bad | upnp | ipv4 | PASS | PASS | PASS | A malformed NewRemoteHost is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-remote-host-missing | upnp | ipv4 | PASS | PASS | PASS | AddPortMapping without NewRemoteHost is a mapping for any remote host. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-remote-host-long | upnp | ipv4 | PASS | PASS | PASS | A malformed NewRemoteHost is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-description-4096-bytes | upnp | ipv4 | PASS | PASS | PASS | A 4096-byte description does not stop the daemon. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-description-markup | upnp | ipv4 | PASS | PASS | PASS | A description with markup does not stop the daemon. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.17-must-scpd-deleteportmapping | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives DeletePortMapping its arguments, in order. (WANIPC1 §2.4.17; WANIPC2 §2.5.18) |
| wanipc1-2.4.17-must-scpd-deleteportmapping | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives DeletePortMapping its arguments, in order. (WANIPC1 §2.4.17; WANIPC2 §2.5.18) |
| wanipc1-2.4.18-must-scpd-getexternalipaddress | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetExternalIPAddress its arguments, in order. (WANIPC1 §2.4.18; WANIPC2 §2.5.20) |
| wanipc1-2.4.18-must-scpd-getexternalipaddress | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetExternalIPAddress its arguments, in order. (WANIPC1 §2.4.18; WANIPC2 §2.5.20) |

### WANCommonInterfaceConfig and Layer3Forwarding

The read-only WAN interface service (WANCIC1) and the default connection service (L3F1).

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-3.2.5-must-wancic-unknown-action | upnp | ipv4 | PASS | PASS | PASS | An action WANCommonInterfaceConfig does not have gets 401. (UDA-1.1 §3.2.5) |
| wancic1-2.2-must-scpd-state-variables | upnp | ipv4 | PASS | PASS | PASS | The SCPD has the required variables with their types. (WANCIC1 §2.2) |
| wancic1-2.2-must-scpd-state-variables | upnp | ipv6 | PASS | PASS | PASS | The SCPD has the required variables with their types. (WANCIC1 §2.2) |
| wancic1-2.4.3-must-getcommonlinkproperties | upnp | ipv4 | PASS | PASS | PASS | GetCommonLinkProperties returns the access type, the link rates and PhysicalLinkStatus. (WANCIC1 §2.4.3) |
| wancic1-2.4.3-must-getcommonlinkproperties | upnp | ipv6 | PASS | PASS | PASS | GetCommonLinkProperties returns the access type, the link rates and PhysicalLinkStatus. (WANCIC1 §2.4.3) |
| wancic1-2.4.3-must-stray-argument | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wancic1-2.4.3-must-scpd-getcommonlinkproperties | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetCommonLinkProperties its arguments, in order. (WANCIC1 §2.4.3) |
| wancic1-2.4.3-must-scpd-getcommonlinkproperties | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetCommonLinkProperties its arguments, in order. (WANCIC1 §2.4.3) |
| wancic1-2.4.6-may-gettotalbytessent | upnp | ipv4 | PASS | PASS | PASS | GetTotalBytesSent returns a ui4 counter. (WANCIC1 §2.4.6) |
| wancic1-2.4.7-may-gettotalbytesreceived | upnp | ipv4 | PASS | PASS | PASS | GetTotalBytesReceived returns a ui4 counter. (WANCIC1 §2.4.7) |
| wancic1-2.4.8-may-gettotalpacketssent | upnp | ipv4 | PASS | PASS | PASS | GetTotalPacketsSent returns a ui4 counter. (WANCIC1 §2.4.8) |
| wancic1-2.4.9-may-gettotalpacketsreceived | upnp | ipv4 | PASS | PASS | PASS | GetTotalPacketsReceived returns a ui4 counter. (WANCIC1 §2.4.9) |
| l3f1-2.4.1-must-setdefaultconnectionservice-unknown-device | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| l3f1-2.4.1-must-set-then-get | upnp | ipv4 | PASS | PASS | PASS | A Set with the current value succeeds and Get returns it. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-missing-argument | upnp | ipv4 | PASS | PASS | PASS | A Set without an argument gets 402. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-wrong-argument-name | upnp | ipv4 | PASS | PASS | PASS | A Set with another argument name gets 402. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-too-many-arguments | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): status was 200, expected 500; freebsd: step 2 (soap): status was 200, expected 500; openbsd: step 2 (soap): status was 200, expected 500 |
| l3f1-2.4.1-must-scpd-setdefaultconnectionservice | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives SetDefaultConnectionService its arguments, in order. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-scpd-setdefaultconnectionservice | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives SetDefaultConnectionService its arguments, in order. (L3F1 §2.4.1) |
| l3f1-2.4.2-must-getdefaultconnectionservice | upnp | ipv4 | PASS | PASS | PASS | GetDefaultConnectionService names the WANIPConnection service of the WANConnectionDevice. (L3F1 §2.4.2) |
| l3f1-2.4.2-must-getdefaultconnectionservice | upnp | ipv6 | PASS | PASS | PASS | GetDefaultConnectionService names the WANIPConnection service of the WANConnectionDevice. (L3F1 §2.4.2) |
| l3f1-2.4.2-must-get-extra-argument | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| l3f1-2.4.2-must-scpd-getdefaultconnectionservice | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetDefaultConnectionService its arguments, in order. (L3F1 §2.4.2) |
| l3f1-2.4.2-must-scpd-getdefaultconnectionservice | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetDefaultConnectionService its arguments, in order. (L3F1 §2.4.2) |

### WANIPv6FirewallControl

IPv6 pinholes over SOAP (6FC1, IGDv2 built with IPv6) from this client, their faults and the secure-mode check of InternalClient.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-3.2.5-must-addpinhole-bad-protocol | upnp | ipv6 | FAIL | PASS | FAIL | linux: step 1 (soap): fault was 705, expected 402; openbsd: step 1 (soap): fault was 705, expected 402 |
| 6fc1-2.4.8-must-addpinhole-lease-zero | upnp | ipv6 | PASS | PASS | PASS | LeaseTime 0 is below the allowed range 1-86400 and is refused (402 / 601). (6FC1 §2.4.8) |
| 6fc1-2.4.8-must-addpinhole-lease-over-max | upnp | ipv6 | PASS | PASS | PASS | LeaseTime 86401 is above the allowed range and is refused (402 / 601). (6FC1 §2.4.8) |
| 6fc1-2.4.8-must-lease-boundaries | upnp | ipv6 | PASS | PASS | PASS | LeaseTime 1 and 86400 are accepted. (6FC1 §2.4.8) |
| 6fc1-2.4.8-must-updatepinhole-lease-range | upnp | ipv6 | PASS | PASS | PASS | UpdatePinhole refuses a NewLeaseTime outside 1 to 86400. (6FC1 §2.4.8) |
| 6fc1-2.4.8-must-scpd-lease-range | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives LeaseTime the range 1 to 86400. (6FC1 §2.4.8) |
| 6fc1-2.4.8-must-scpd-lease-range | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives LeaseTime the range 1 to 86400. (6FC1 §2.4.8) |
| 6fc1-2.4.9-must-uniqueid-distinct | upnp | ipv6 | PASS | PASS | PASS | Different pinholes get different UniqueIDs. (6FC1 §2.4.9) |
| 6fc1-2.6.1-must-getfirewallstatus | upnp | ipv4 | PASS | PASS | PASS | GetFirewallStatus returns FirewallEnabled and InboundPinholeAllowed 1. (6FC1 §2.6.1) |
| 6fc1-2.6.1-must-getfirewallstatus | upnp | ipv6 | PASS | PASS | PASS | GetFirewallStatus returns FirewallEnabled and InboundPinholeAllowed 1. (6FC1 §2.6.1) |
| 6fc1-2.6.1-must-scpd-getfirewallstatus | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetFirewallStatus its arguments, in order. (6FC1 §2.6.1) |
| 6fc1-2.6.1-must-scpd-getfirewallstatus | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetFirewallStatus its arguments, in order. (6FC1 §2.6.1) |
| 6fc1-2.6.2-may-getoutboundpinholetimeout | upnp | ipv6 | XFAIL | XFAIL | XFAIL | linux: step 1 (soap): fault was 501, expected one of [None, 602]; expected: not implemented: the handler in upnpsoap.c is a stub (r = -1), an optional action of 6FC1; freebsd: step 1 (soap): fault was 501, expected one of [None, 602]; expected: not implemented: the handler in upnpsoap.c is a stub (r = -1), an optional action of 6FC1; openbsd: step 1 (soap): fault was 501, expected one of [None, 602]; expected: not implemented: the handler in upnpsoap.c is a stub (r = -1), an optional action of 6FC1 |
| 6fc1-2.6.3-should-addpinhole-well-known-port | upnp | ipv6 | PASS | PASS | PASS | IGD2 RECOMMENDS that an unauthenticated control point only opens InternalPort 1024 and up (606 for port 80). (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-pinhole-lifecycle | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: step 3 (soap): status was 500, expected 200; openbsd: step 3 (soap): status was 500, expected 200 |
| 6fc1-2.6.3-must-addpinhole-again-same-id | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: step 2 (soap): status was 500, expected 200; openbsd: step 2 (soap): status was 500, expected 200 |
| 6fc1-2.6.3-should-addpinhole-other-client | upnp | ipv6 | PASS | PASS | PASS | A pinhole for another InternalClient than the sender is refused with 606. (6FC1 §2.6.3) |
| 6fc1-2.6.3-impl-addpinhole-from-ipv4 | upnp | ipv4 | PASS | PASS | PASS | A pinhole requested over IPv4 for this client's IPv6 address cannot be authorized (606). (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-addpinhole-empty-internal-client | upnp | ipv6 | PASS | PASS | PASS | An empty InternalClient (a wildcard) gets 708 WildCardNotPermittedInSrcIP. (6FC1 §2.6.3) |
| 6fc1-2.6.3-impl-addpinhole-remote-host-bad | upnp | ipv6 | PASS | PASS | PASS | A RemoteHost that is no IPv6 address or name is refused (402). (6FC1 §2.6.3) |
| 6fc1-2.6.3-impl-addpinhole-remote-host-ipv4 | upnp | ipv6 | PASS | PASS | PASS | An IPv4 RemoteHost is refused (402), as a pinhole is IPv6. (6FC1 §2.6.3) |
| 6fc1-2.6.3-impl-addpinhole-remote-host-name | upnp | ipv6 | PASS | SKIP | SKIP | freebsd: requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name); openbsd: requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name) |
| 6fc1-2.6.3-must-gateway-client | upnp | ipv6 | PASS | PASS | PASS | InternalClient cannot be an address of the gateway. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-port-wildcard | upnp | ipv6 | PASS | PASS | PASS | A refused InternalPort wildcard gets 706. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-protocol-not-supported | upnp | ipv6 | PASS | PASS | PASS | An unsupported protocol gets 705. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-port-value-1 | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| 6fc1-2.6.3-must-remote-port-value-1 | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| 6fc1-2.6.3-must-internal-port-value-65536 | upnp | ipv6 | PASS | PASS | PASS | InternalPort '65536' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-remote-port-value-65536 | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| 6fc1-2.6.3-must-internal-port-value-abc | upnp | ipv6 | PASS | PASS | PASS | InternalPort 'abc' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-remote-port-value-abc | upnp | ipv6 | FAIL | PASS | PASS | linux: step 1 (soap): status was 200, expected 500 |
| 6fc1-2.6.3-must-internal-port-value-empty | upnp | ipv6 | PASS | PASS | PASS | InternalPort '' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-remote-port-value-empty | upnp | ipv6 | FAIL | PASS | PASS | linux: step 1 (soap): status was 200, expected 500 |
| 6fc1-2.6.3-must-protocol-value-1 | upnp | ipv6 | PASS | PASS | PASS | Protocol '-1' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-protocol-value-65536 | upnp | ipv6 | PASS | PASS | PASS | Protocol '65536' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-protocol-value-abc | upnp | ipv6 | PASS | PASS | PASS | Protocol 'abc' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-lease-value-1 | upnp | ipv6 | PASS | PASS | PASS | LeaseTime '-1' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-lease-value-4294967296 | upnp | ipv6 | PASS | PASS | PASS | LeaseTime '4294967296' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-lease-value-abc | upnp | ipv6 | PASS | PASS | PASS | LeaseTime 'abc' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-client-text | upnp | ipv6 | PASS | PASS | PASS | An InternalClient of not-an-address is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-client-ipv4 | upnp | ipv6 | PASS | PASS | PASS | An InternalClient of 172.28.61.2 is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-client-multicast | upnp | ipv6 | PASS | PASS | PASS | An InternalClient of ff02::1 is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-client-loopback | upnp | ipv6 | PASS | PASS | PASS | An InternalClient of ::1 is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-client-link-local | upnp | ipv6 | PASS | PASS | PASS | An InternalClient of fe80::1 is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-internal-client-unspecified | upnp | ipv6 | PASS | PASS | PASS | An InternalClient of :: is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-scpd-addpinhole | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives AddPinhole its arguments, in order. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-scpd-addpinhole | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives AddPinhole its arguments, in order. (6FC1 §2.6.3) |
| 6fc1-2.6.4-must-updatepinhole-unknown | upnp | ipv6 | FAIL | PASS | PASS | linux: step 1 (soap): fault was 501, expected 704 |
| 6fc1-2.6.4-must-scpd-updatepinhole | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives UpdatePinhole its arguments, in order. (6FC1 §2.6.4) |
| 6fc1-2.6.4-must-scpd-updatepinhole | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives UpdatePinhole its arguments, in order. (6FC1 §2.6.4) |
| 6fc1-2.6.5-must-deletepinhole-twice | upnp | ipv6 | FAIL | PASS | PASS | linux: step 3 (soap): fault was 501, expected 704 |
| 6fc1-2.6.5-must-deletepinhole-unknown | upnp | ipv6 | FAIL | PASS | PASS | linux: step 1 (soap): fault was 501, expected 704 |
| 6fc1-2.6.5-must-uniqueid-value-1 | upnp | ipv6 | PASS | PASS | PASS | A UniqueID of '-1' is refused. (6FC1 §2.6.5) |
| 6fc1-2.6.5-must-uniqueid-value-65536 | upnp | ipv6 | PASS | PASS | PASS | A UniqueID of '65536' is refused. (6FC1 §2.6.5) |
| 6fc1-2.6.5-must-uniqueid-value-abc | upnp | ipv6 | PASS | PASS | PASS | A UniqueID of 'abc' is refused. (6FC1 §2.6.5) |
| 6fc1-2.6.5-must-uniqueid-value-empty | upnp | ipv6 | PASS | PASS | PASS | A UniqueID of '' is refused. (6FC1 §2.6.5) |
| 6fc1-2.6.5-must-scpd-deletepinhole | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives DeletePinhole its arguments, in order. (6FC1 §2.6.5) |
| 6fc1-2.6.5-must-scpd-deletepinhole | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives DeletePinhole its arguments, in order. (6FC1 §2.6.5) |
| 6fc1-2.6.6-must-getpinholepackets-unknown | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 501, expected 704; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| 6fc1-2.6.6-must-scpd-getpinholepackets | upnp | ipv4 | PASS | PASS | PASS | The SCPD gives GetPinholePackets its arguments, in order. (6FC1 §2.6.6) |
| 6fc1-2.6.6-must-scpd-getpinholepackets | upnp | ipv6 | PASS | PASS | PASS | The SCPD gives GetPinholePackets its arguments, in order. (6FC1 §2.6.6) |
| 6fc1-2.6.7-may-checkpinholeworking | upnp | ipv6 | PASS | PASS | PASS | CheckPinholeWorking of a new pinhole answers 1, or 709 NoTrafficReceived (or 602, optional). (6FC1 §2.6.7) |
| 6fc1-2.6.7-may-checkpinholeworking-unknown | upnp | ipv6 | FAIL | PASS | PASS | linux: step 1 (soap): fault was 501, expected 704 |

### GENA

Eventing (UDA-1.1 §4.1, §4.3) of the services, SUBSCRIBE, renewal, UNSUBSCRIBE, the malformed requests and their status codes, and the events a mapping change sends.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-4.1.1-must-unique-sid | upnp | ipv4 | PASS | PASS | PASS | Two subscriptions have different SIDs. (UDA-1.1 §4.1.1) |
| uda11-4.1.1-must-infinite-ignored | upnp | ipv4 | PASS | PASS | PASS | The keyword infinite is ignored and never returned. (UDA-1.1 §4.1.1) |
| uda11-4.1.2-must-subscribe | upnp | ipv4 | PASS | PASS | PASS | SUBSCRIBE to WANIPConnection returns 200 with a SID uuid:... and TIMEOUT Second-N. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-subscribe | upnp | ipv6 | PASS | PASS | PASS | SUBSCRIBE to WANIPConnection returns 200 with a SID uuid:... and TIMEOUT Second-N. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-missing-callback | upnp | ipv4 | PASS | PASS | PASS | A SUBSCRIBE with NT but no CALLBACK gets 412 Precondition Failed. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-missing-callback | upnp | ipv6 | PASS | PASS | PASS | A SUBSCRIBE with NT but no CALLBACK gets 412 Precondition Failed. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-bad-nt | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.2-must-bad-nt | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.2-must-bad-callback | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK that is not an HTTP URL gets 412 Precondition Failed. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-bad-callback | upnp | ipv6 | PASS | PASS | PASS | A CALLBACK that is not an HTTP URL gets 412 Precondition Failed. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-impl-unknown-event-url | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (subscribe): status unexpectedly equals 200; freebsd: step 1 (subscribe): status unexpectedly equals 200; openbsd: step 1 (subscribe): status unexpectedly equals 200 |
| uda11-4.1.2-impl-unknown-event-url | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (subscribe): status unexpectedly equals 200; freebsd: step 1 (subscribe): status unexpectedly equals 200; openbsd: step 1 (subscribe): status unexpectedly equals 200 |
| uda11-4.1.2-should-granted-duration | upnp | ipv4 | PASS | PASS | PASS | The actual duration in TIMEOUT SHOULD be 1800 seconds or more, also when the request asks for 2 (so the expiry of a subscription cannot be checked in a short run). (UDA-1.1 §4.1.2) |
| uda11-4.1.2-should-granted-duration | upnp | ipv6 | PASS | PASS | PASS | The actual duration in TIMEOUT SHOULD be 1800 seconds or more, also when the request asks for 2 (so the expiry of a subscription cannot be checked in a short run). (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-missing-nt | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.2-impl-timeout-value-second-0 | upnp | ipv4 | PASS | PASS | PASS | A TIMEOUT of 'Second-0' gets a valid duration, or a refusal. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-impl-timeout-value-second-1 | upnp | ipv4 | PASS | PASS | PASS | A TIMEOUT of 'Second--1' gets a valid duration, or a refusal. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-impl-timeout-value-second-abc | upnp | ipv4 | PASS | PASS | PASS | A TIMEOUT of 'Second-abc' gets a valid duration, or a refusal. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-impl-timeout-value-second-99999999999999999999 | upnp | ipv4 | PASS | PASS | PASS | A TIMEOUT of 'Second-99999999999999999999' gets a valid duration, or a refusal. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-impl-timeout-value-minute-5 | upnp | ipv4 | PASS | PASS | PASS | A TIMEOUT of 'Minute-5' gets a valid duration, or a refusal. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-impl-timeout-value-empty | upnp | ipv4 | PASS | PASS | PASS | A TIMEOUT of '' gets a valid duration, or a refusal. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-no-brackets | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of 'http://172.28.61.2:1/' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-empty | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of '' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-empty-brackets | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of '<>' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-no-host | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of '<http://>' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-no-scheme | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of '<172.28.61.2:1/>' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-https | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of '<https://172.28.61.2/>' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-open-bracket | upnp | ipv4 | PASS | PASS | PASS | A CALLBACK of '<http://172.28.61.2/' gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-callback-9000-bytes | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (subscribe): status was 200, expected one of [412, 500, 503]; freebsd: step 1 (subscribe): status was 200, expected one of [412, 500, 503]; openbsd: step 1 (subscribe): status was 200, expected one of [412, 500, 503] |
| uda11-4.1.2-impl-subscribe-flood | upnp | ipv4 | PASS | PASS | PASS | Thirty subscriptions at once do not stop the daemon. (UDA-1.1 §4.1.2) |
| uda11-4.1.3-must-renew | upnp | ipv4 | PASS | PASS | PASS | SUBSCRIBE with the SID renews the subscription (200, the same SID). (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-renew | upnp | ipv6 | PASS | PASS | PASS | SUBSCRIBE with the SID renews the subscription (200, the same SID). (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-renew-unknown-sid | upnp | ipv4 | PASS | PASS | PASS | Renewing a SID that is not a known subscription gets 412 Precondition Failed. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-renew-unknown-sid | upnp | ipv6 | PASS | PASS | PASS | Renewing a SID that is not a known subscription gets 412 Precondition Failed. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-and-nt | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.3-must-sid-and-nt | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.3-must-sid-and-callback | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.3-must-sid-and-callback | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.3-must-renew-empty-sid | upnp | ipv4 | PASS | PASS | PASS | A renewal with an empty SID gets 412. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-no-prefix | upnp | ipv4 | PASS | PASS | PASS | A malformed SID gets 412. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-empty-uuid | upnp | ipv4 | PASS | PASS | PASS | A malformed SID gets 412. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-long | upnp | ipv4 | PASS | PASS | PASS | A malformed SID gets 412. (UDA-1.1 §4.1.3) |
| uda11-4.1.4-must-unsubscribe | upnp | ipv4 | PASS | PASS | PASS | UNSUBSCRIBE ends the subscription; renewing it afterwards gets 412. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe | upnp | ipv6 | PASS | PASS | PASS | UNSUBSCRIBE ends the subscription; renewing it afterwards gets 412. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-unknown-sid | upnp | ipv4 | PASS | PASS | PASS | UNSUBSCRIBE of an unknown SID gets 412 Precondition Failed. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-unknown-sid | upnp | ipv6 | PASS | PASS | PASS | UNSUBSCRIBE of an unknown SID gets 412 Precondition Failed. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-with-nt | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.4-must-unsubscribe-with-nt | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.4-must-unsubscribe-with-callback | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-4.1.4-must-unsubscribe-missing-sid | upnp | ipv4 | PASS | PASS | PASS | UNSUBSCRIBE without a SID gets 412. (UDA-1.1 §4.1.4) |
| uda11-4.3-must-per-subscription-event-key | upnp | ipv4 | PASS | PASS | PASS | A new subscription starts at SEQ 0 whatever another one has reached. (UDA-1.1 §4.3) |
| uda11-4.3-must-event-to-all-subscribers | upnp | ipv4 | PASS | PASS | PASS | Every subscriber gets the event. (UDA-1.1 §4.3) |
| uda11-4.3.2-must-initial-event-wanipconnection | upnp | ipv4 | PASS | FAIL | FAIL | freebsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |
| uda11-4.3.2-must-initial-event-wanipconnection | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |
| uda11-4.3.2-must-initial-event-wancommoninterfaceconfig | upnp | ipv4 | PASS | PASS | PASS | The initial NOTIFY of WANCommonInterfaceConfig has PhysicalLinkStatus. (UDA-1.1 §4.3.2) |
| uda11-4.3.2-must-initial-event-wancommoninterfaceconfig | upnp | ipv6 | PASS | PASS | PASS | The initial NOTIFY of WANCommonInterfaceConfig has PhysicalLinkStatus. (UDA-1.1 §4.3.2) |
| uda11-4.3.2-must-initial-event-layer3forwarding | upnp | ipv4 | PASS | PASS | PASS | The initial NOTIFY of Layer3Forwarding has DefaultConnectionService. (UDA-1.1 §4.3.2) |
| uda11-4.3.2-must-initial-event-layer3forwarding | upnp | ipv6 | PASS | PASS | PASS | The initial NOTIFY of Layer3Forwarding has DefaultConnectionService. (UDA-1.1 §4.3.2) |
| uda11-4.3.2-must-initial-event-wanipv6firewallcontrol | upnp | ipv4 | PASS | PASS | PASS | The initial NOTIFY of WANIPv6FirewallControl has FirewallEnabled and InboundPinholeAllowed. (UDA-1.1 §4.3.2) |
| uda11-4.3.2-must-initial-event-wanipv6firewallcontrol | upnp | ipv6 | PASS | PASS | PASS | The initial NOTIFY of WANIPv6FirewallControl has FirewallEnabled and InboundPinholeAllowed. (UDA-1.1 §4.3.2) |


## igd1-light

### SSDP

Discovery (UDA-1.1 §1). M-SEARCH for each search target of the build, malformed searches (which a device discards silently), the response headers, and the NOTIFY messages around a restart.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-1.3.3-must-igd-v2-to-igdv1 | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-igd-v2-to-igdv1 | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-wanipconnection-v2-to-igdv1 | upnp | ipv4 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-wanipconnection-v2-to-igdv1 | upnp | ipv6 | SKIP | SKIP | SKIP | linux: requires a build with UPNP_STRICT (configure --strict); freebsd: requires a build with UPNP_STRICT (configure --strict); openbsd: requires a build with UPNP_STRICT (configure --strict) |
| uda11-1.3.3-must-all-every-type | upnp | ipv4 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv6 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:WANConnectionDevice:1', 'urn:schemas-upnp-org:device:WANDevice:1', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; freebsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:WANConnectionDevice:1', 'urn:schemas-upnp-org:device:WANDevice:1', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; openbsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:WANConnectionDevice:1', 'urn:schemas-upnp-org:device:WANDevice:1', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1' |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:WANConnectionDevice:1', 'urn:schemas-upnp-org:device:WANDevice:1', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; freebsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:WANConnectionDevice:1', 'urn:schemas-upnp-org:device:WANDevice:1', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1'; openbsd: step 1 (ssdp): sts ['upnp:rootdevice', 'urn:schemas-upnp-org:device:InternetGatewayDevice:1', 'urn:schemas-upnp-org:device:WANConnectionDevice:1', 'urn:schemas-upnp-org:device:WANDevice:1', 'urn:schemas-upnp-org:service:Layer3Forwarding:1', 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1', 'urn:schemas-upnp-org:service:WANIPConnection:1', 'urn:schemas-upnp-org:service:WANPPPConnection:1', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07b', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07c', 'uuid:3d3cec3a-8cf0-11e0-98ee-001a6bd2d07d'] contains 'urn:schemas-upnp-org:service:WANPPPConnection:1' |

### Description

The device and service descriptions (UDA-1.1 §2.3, §2.5) against the IGD device specification of the build, and the SCPD action lists against the actions miniupnpd implements.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| igd1-2.2-must-device-tree | upnp | ipv4 | PASS | PASS | PASS | The root device is the InternetGatewayDevice of the build, with an embedded WANDevice and WANConnectionDevice. (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-device-tree | upnp | ipv6 | PASS | PASS | PASS | The root device is the InternetGatewayDevice of the build, with an embedded WANDevice and WANConnectionDevice. (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-service-types | upnp | ipv4 | PASS | PASS | PASS | The services are Layer3Forwarding, WANCommonInterfaceConfig and WANIPConnection of the build (and WANIPv6FirewallControl on IGDv2 and with force_igd_desc_v1). (IGD1 §2.2; IGD2 §2.2) |
| igd1-2.2-must-service-types | upnp | ipv6 | PASS | PASS | PASS | The services are Layer3Forwarding, WANCommonInterfaceConfig and WANIPConnection of the build (and WANIPv6FirewallControl on IGDv2 and with force_igd_desc_v1). (IGD1 §2.2; IGD2 §2.2) |
| wandev1-2.2-must-device-placement | upnp | ipv4 | PASS | PASS | PASS | WANConnectionDevice sits in WANDevice. (WANDEV1 §2.2) |
| wandev1-2.2-must-device-placement | upnp | ipv6 | PASS | PASS | PASS | WANConnectionDevice sits in WANDevice. (WANDEV1 §2.2) |
| wancd1-2.2-must-service-placement | upnp | ipv4 | PASS | PASS | PASS | WANIPConnection sits in WANConnectionDevice. (WANCD1 §2.2) |
| wancd1-2.2-must-service-placement | upnp | ipv6 | PASS | PASS | PASS | WANIPConnection sits in WANConnectionDevice. (WANCD1 §2.2) |
| wanipc1-2.3-must-scpd-wanipconnection-evented | upnp | ipv4 | PASS | PASS | PASS | The evented state variables of WANIPConnection (and SystemUpdateID on v2). (WANIPC1 §2.3; WANIPC2 §2.4) |
| wanipc1-2.3-must-scpd-wanipconnection-evented | upnp | ipv6 | PASS | PASS | PASS | The evented state variables of WANIPConnection (and SystemUpdateID on v2). (WANIPC1 §2.3; WANIPC2 §2.4) |
| wanipc1-2.4-must-scpd-wanipconnection-actions | upnp | ipv4 | PASS | PASS | PASS | The WANIPConnection SCPD lists the REQUIRED actions of the service version. (WANIPC1 §2.4; WANIPC2 §2.5) |
| wanipc1-2.4-must-scpd-wanipconnection-actions | upnp | ipv6 | PASS | PASS | PASS | The WANIPConnection SCPD lists the REQUIRED actions of the service version. (WANIPC1 §2.4; WANIPC2 §2.5) |
| wanipc1-2.4-must-scpd-wanipconnection-v1-has-no-v2-actions | upnp | ipv4 | PASS | PASS | PASS | The WANIPConnection:1 SCPD does not list the actions WANIPConnection:2 added. (WANIPC1 §2.4) |
| wanipc1-2.4-must-scpd-wanipconnection-v1-has-no-v2-actions | upnp | ipv6 | PASS | PASS | PASS | The WANIPConnection:1 SCPD does not list the actions WANIPConnection:2 added. (WANIPC1 §2.4) |

### WANIPConnection

SOAP control of WANIPConnection (WANIPC1 / WANIPC2, UDA-1.1 §3) from this client over IPv4, the port mapping actions and their faults, secure mode and the permission rules (allow 1024-65535), and malformed control requests.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-3.2.5-must-v2-service-type-on-v1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| uda11-3.2.5-must-v2-action-on-igdv1 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.2.14-must-addportmapping-lease-zero-v1-permanent | upnp | ipv4 | PASS | PASS | PASS | On WANIPConnection:1 NewLeaseDuration 0 makes a permanent mapping (lease 0 is kept). (WANIPC1 §2.2.14) |
| wanipc1-2.2.18-must-bad-protocol | upnp | ipv4 | PASS | PASS | PASS | A NewProtocol other than TCP or UDP gets 402 Invalid Args on v1, 601 on v2. (WANIPC1 §2.2.18; WANIPC2 §2.3.20) |
| wanipc1-2.2.19-must-empty-internal-client | upnp | ipv4 | PASS | PASS | PASS | An empty NewInternalClient is refused. (WANIPC1 §2.2.19) |
| wanipc1-2.4.1-must-setconnectiontype-connected | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 731, expected 703; freebsd: step 1 (soap): fault was 731, expected 703; openbsd: step 1 (soap): fault was 731, expected 703 |
| wanipc1-2.4.3-must-requestconnection | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 500, expected 200; freebsd: step 1 (soap): status was 500, expected 200; openbsd: step 1 (soap): status was 500, expected 200 |
| wanipc1-2.4.5-must-forcetermination-listed-error | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault unexpectedly equals 606; freebsd: step 1 (soap): fault unexpectedly equals 606; openbsd: step 1 (soap): fault unexpectedly equals 606 |
| wanipc1-2.4.16-impl-addportmapping-other-client | upnp | ipv4 | PASS | PASS | PASS | In secure mode a mapping for another InternalClient than the sender is refused (606 Action not authorized on WANIPConnection:2; WANIPConnection:1 has no 606, miniupnpd answers 718). (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-addportmapping-denied-port | upnp | ipv4 | PASS | PASS | PASS | A mapping the permission rules deny (internal port 80; allow covers 1024-65535) is refused (606 on v2, 718 on v1). (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-may-addportmapping-remote-host | upnp | ipv4 | PASS | PASS | PASS | A specific NewRemoteHost is accepted (a must on v2), or on v1 refused with 726 RemoteHostOnlySupportsWildcard. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-addportmapping-from-ipv6-client | upnp | ipv6 | PASS | PASS | PASS | A client on IPv6 cannot map an IPv4 port for an IPv4 InternalClient in secure mode (606 on v2, 718 on v1), since the daemon cannot check the sender. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-reserved-description | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): status was 200, expected 500; freebsd: step 1 (soap): status was 200, expected 500; openbsd: step 1 (soap): status was 200, expected 500 |
| wanipc1-2.4.16-must-internal-port-zero | upnp | ipv4 | PASS | PASS | PASS | NewInternalPort 0 is refused. (WANIPC1 §2.4.16) |

### GENA

Eventing (UDA-1.1 §4.1, §4.3) of the services, SUBSCRIBE, renewal, UNSUBSCRIBE, the malformed requests and their status codes, and the events a mapping change sends.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-4.3.2-must-initial-event-wanipconnection | upnp | ipv4 | PASS | FAIL | FAIL | freebsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |
| uda11-4.3.2-must-initial-event-wanipconnection | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1; openbsd: step 2 (notify-wait): prop.ExternalIPAddress was 6.18.1.1, expected 198.51.100.1 |

### Lease file and restart

The UPnP lease_file (PROTO:eport:remote host:iaddr:iport:expiry:description lines, the remote host field of a build with SUPPORT_REMOTEHOST) and the mappings the daemon restores from it after a restart.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| wanipc1-2.2.14-impl-lease-permanent-restored-after-restart | upnp | ipv4 | PASS | PASS | PASS | A permanent mapping (lease 0, IGDv1) is restored after a daemon restart. (WANIPC1 §2.2.14) |


## igd2-strict

### SSDP

Discovery (UDA-1.1 §1). M-SEARCH for each search target of the build, malformed searches (which a device discards silently), the response headers, and the NOTIFY messages around a restart.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-1.2.2-must-alive-headers | upnp | ipv4 | PASS | PASS | PASS | The ssdp:alive messages after a start have HOST of the group, CACHE-CONTROL, LOCATION, NT, NTS, SERVER, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.2.2) |
| uda11-1.2.2-must-alive-headers | upnp | ipv6 | PASS | PASS | PASS | The ssdp:alive messages after a start have HOST of the group, CACHE-CONTROL, LOCATION, NT, NTS, SERVER, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.2.2) |
| uda11-1.2.3-should-notify-on-restart | upnp | ipv4 | PASS | PASS | PASS | A daemon restart sends ssdp:byebye when it stops and ssdp:alive when it starts. (UDA-1.1 §1.2.3) |
| uda11-1.2.3-should-notify-on-restart | upnp | ipv6 | PASS | PASS | PASS | A daemon restart sends ssdp:byebye when it stops and ssdp:alive when it starts. (UDA-1.1 §1.2.3) |
| uda11-1.3.2-must-unicast-search | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 0, expected 1; freebsd: step 1 (ssdp): count was 0, expected 1; openbsd: step 1 (ssdp): count was 0, expected 1 |
| uda11-1.3.2-must-unicast-search | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 0, expected 1; freebsd: step 1 (ssdp): count was 0, expected 1; openbsd: step 1 (ssdp): count was 0, expected 1 |
| uda11-1.3.2-must-igd-v1-to-igdv2 | upnp | ipv4 | PASS | PASS | PASS | An IGDv2 answers a search for InternetGatewayDevice:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-igd-v1-to-igdv2 | upnp | ipv6 | PASS | PASS | PASS | An IGDv2 answers a search for InternetGatewayDevice:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-wanipconnection-v1-to-igdv2 | upnp | ipv4 | PASS | PASS | PASS | An IGDv2 answers a search for WANIPConnection:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.2-must-wanipconnection-v1-to-igdv2 | upnp | ipv6 | PASS | PASS | PASS | An IGDv2 answers a search for WANIPConnection:1, with the version of the request in ST. (UDA-1.1 §1.3.2) |
| uda11-1.3.3-must-missing-man | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-missing-man | upnp | ipv6 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-bad-man | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH with a MAN other than "ssdp:discover" is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-bad-man | upnp | ipv6 | PASS | PASS | PASS | An M-SEARCH with a MAN other than "ssdp:discover" is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-zero | upnp | ipv4 | PASS | PASS | PASS | MX MUST be at least 1; an M-SEARCH with MX 0 is malformed and is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-zero | upnp | ipv6 | PASS | PASS | PASS | MX MUST be at least 1; an M-SEARCH with MX 0 is malformed and is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-not-a-number | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH whose MX is not an integer is malformed and is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-not-a-number | upnp | ipv6 | PASS | PASS | PASS | An M-SEARCH whose MX is not an integer is malformed and is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-missing-st | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH without the REQUIRED ST is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-missing-st | upnp | ipv6 | PASS | PASS | PASS | An M-SEARCH without the REQUIRED ST is discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv4 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv6 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-fc6 | upnp | ipv4 | PASS | PASS | PASS | ssdp:all includes WANIPv6FirewallControl:1 on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-fc6 | upnp | ipv6 | PASS | PASS | PASS | ssdp:all includes WANIPv6FirewallControl:1 on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv4 | PASS | PASS | PASS | ssdp:all is answered 3+2d+k times (d embedded devices, k service types), and only for types the description has. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv6 | PASS | PASS | PASS | ssdp:all is answered 3+2d+k times (d embedded devices, k service types), and only for types the description has. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-rootdevice | upnp | ipv4 | PASS | PASS | PASS | upnp:rootdevice is answered once, with ST upnp:rootdevice and USN uuid:<udn>::upnp:rootdevice. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-rootdevice | upnp | ipv6 | PASS | PASS | PASS | upnp:rootdevice is answered once, with ST upnp:rootdevice and USN uuid:<udn>::upnp:rootdevice. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-root-uuid | upnp | ipv4 | PASS | PASS | PASS | The root device's uuid is answered once, with ST and USN equal to it. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-root-uuid | upnp | ipv6 | PASS | PASS | PASS | The root device's uuid is answered once, with ST and USN equal to it. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-uuid | upnp | ipv4 | PASS | PASS | PASS | A uuid that is not the device's gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-uuid | upnp | ipv6 | PASS | PASS | PASS | A uuid that is not the device's gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-igd-device-type | upnp | ipv4 | PASS | PASS | PASS | The InternetGatewayDevice type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-igd-device-type | upnp | ipv6 | PASS | PASS | PASS | The InternetGatewayDevice type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wandevice-type | upnp | ipv4 | PASS | PASS | PASS | The embedded WANDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wandevice-type | upnp | ipv6 | PASS | PASS | PASS | The embedded WANDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanconnectiondevice-type | upnp | ipv4 | PASS | PASS | PASS | The embedded WANConnectionDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanconnectiondevice-type | upnp | ipv6 | PASS | PASS | PASS | The embedded WANConnectionDevice type is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipconnection-type | upnp | ipv4 | PASS | PASS | PASS | The WANIPConnection service type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipconnection-type | upnp | ipv6 | PASS | PASS | PASS | The WANIPConnection service type of the build is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wancommoninterfaceconfig-type | upnp | ipv4 | PASS | PASS | PASS | WANCommonInterfaceConfig:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wancommoninterfaceconfig-type | upnp | ipv6 | PASS | PASS | PASS | WANCommonInterfaceConfig:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-layer3forwarding-type | upnp | ipv4 | PASS | PASS | PASS | Layer3Forwarding:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-layer3forwarding-type | upnp | ipv6 | PASS | PASS | PASS | Layer3Forwarding:1 is answered once. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipv6firewallcontrol-type | upnp | ipv4 | PASS | PASS | PASS | WANIPv6FirewallControl:1 is answered once on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipv6firewallcontrol-type | upnp | ipv6 | PASS | PASS | PASS | WANIPv6FirewallControl:1 is answered once on an IGDv2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-type | upnp | ipv4 | PASS | PASS | PASS | A service type the device does not have gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-unknown-type | upnp | ipv6 | PASS | PASS | PASS | A service type the device does not have gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-missing-mx | upnp | ipv4 | PASS | PASS | PASS | A multicast M-SEARCH without MX MUST be discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-missing-mx | upnp | ipv6 | PASS | PASS | PASS | A multicast M-SEARCH without MX MUST be discarded silently. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-should-mx-over-five | upnp | ipv4 | PASS | PASS | PASS | An MX over 5 is taken as 5 or less, so the answer comes within 5 seconds. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-should-mx-over-five | upnp | ipv6 | PASS | PASS | PASS | An MX over 5 is taken as 5 or less, so the answer comes within 5 seconds. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-response-headers | upnp | ipv4 | PASS | PASS | PASS | The response has CACHE-CONTROL max-age, EXT, LOCATION of the description, SERVER with UPnP/1.1, ST, USN and BOOTID.UPNP.ORG. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-response-headers | upnp | ipv6 | PASS | FAIL | PASS | freebsd: step 1 (ssdp): header.location was http://[fe80::5054:ff:fe41:1]:5000/rootDesc.xml, expected http://[2001:db8:1:1::1]:5000/rootDesc.xml |
| uda11-1.3.3-must-every-response-well-formed | upnp | ipv4 | PASS | PASS | PASS | Every answer to ssdp:all has a USN starting with the device's UUID prefix and the LOCATION of the description. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-every-response-well-formed | upnp | ipv6 | PASS | FAIL | PASS | freebsd: step 1 (ssdp): message 1 (upnp:rootdevice): header.location was http://[fe80::5054:ff:fe41:1]:5000/rootDesc.xml, expected http://[2001:db8:1:1::1]:5000/rootDesc.xml |
| uda11-1.3.3-must-truncated-search-1 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 1 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-4 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 4 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-8 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 8 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-16 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 16 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-24 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 24 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-32 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 32 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-48 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 48 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-64 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 64 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-truncated-search-76 | upnp | ipv4 | PASS | PASS | PASS | An M-SEARCH cut after 76 bytes is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-search-no-blank-line | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-garbage-datagram | upnp | ipv4 | PASS | PASS | PASS | A datagram of random text is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-nul-in-st | upnp | ipv4 | PASS | PASS | PASS | An ST with a NUL byte is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-oversized-datagram | upnp | ipv4 | FAIL | PASS | PASS | linux: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-response-as-request | upnp | ipv4 | PASS | PASS | PASS | A search response sent to the device gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-notify-as-request | upnp | ipv4 | PASS | PASS | PASS | A NOTIFY sent to the device gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wrong-request-uri | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-method-lower-case | upnp | ipv4 | PASS | PASS | PASS | m-search in lower case is not M-SEARCH. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-empty | upnp | ipv4 | PASS | PASS | PASS | An empty ST gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-4096-bytes | upnp | ipv4 | PASS | PASS | PASS | A 4096-byte ST gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-uuid-prefix-only | upnp | ipv4 | PASS | PASS | PASS | An ST of uuid: with no value gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-st-urn-no-version | upnp | ipv4 | PASS | PASS | PASS | A device URN without a version gets no answer. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-value-1 | upnp | ipv4 | PASS | PASS | PASS | An MX of -1 is malformed and discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-value-1-5 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-mx-value-0x1 | upnp | ipv4 | PASS | PASS | PASS | An MX of 0x1 is malformed and discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-mx-value-99999999999999999999 | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (ssdp): count was 1, expected 0; freebsd: step 1 (ssdp): count was 1, expected 0; openbsd: step 1 (ssdp): count was 1, expected 0 |
| uda11-1.3.3-must-man-value-ssdp-discover | upnp | ipv4 | PASS | PASS | PASS | A MAN of 'ssdp:discover' is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-man-value-ssdp-other | upnp | ipv4 | PASS | PASS | PASS | A MAN of '"ssdp:other"' is discarded. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-man-value-empty | upnp | ipv4 | PASS | PASS | PASS | A MAN of '' is discarded. (UDA-1.1 §1.3.3) |

### HTTP

The HTTP server that serves the description and the control and event URLs (UDA-1.1 §2.1, RFC 9112), with well-formed and malformed requests.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-2.11-must-get-description | upnp | ipv4 | PASS | PASS | PASS | GET of the description returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-description | upnp | ipv6 | PASS | PASS | PASS | GET of the description returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-may-description-headers | upnp | ipv4 | PASS | PASS | PASS | The description response has CONTENT-LENGTH and a SERVER with UPnP/1.1. (UDA-1.1 §2.11) |
| uda11-2.11-may-description-headers | upnp | ipv6 | PASS | PASS | PASS | The description response has CONTENT-LENGTH and a SERVER with UPnP/1.1. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wanipconnection | upnp | ipv4 | PASS | PASS | PASS | GET of the WANIPConnection SCPD returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| uda11-2.11-must-get-scpd-wanipconnection | upnp | ipv6 | PASS | PASS | PASS | GET of the WANIPConnection SCPD returns 200 with a text/xml body. (UDA-1.1 §2.11) |
| rfc9112-9.3-must-two-requests-one-connection | upnp | ipv4 | PASS | PASS | PASS | A server that does not keep the connection sends Connection close, and closes it. (RFC9112 §9.3) |
| rfc9112-9.3-must-two-requests-one-connection | upnp | ipv6 | PASS | PASS | PASS | A server that does not keep the connection sends Connection close, and closes it. (RFC9112 §9.3) |

### WANIPConnection

SOAP control of WANIPConnection (WANIPC1 / WANIPC2, UDA-1.1 §3) from this client over IPv4, the port mapping actions and their faults, secure mode and the permission rules (allow 1024-65535), and malformed control requests.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-3.2.2-must-response-headers | upnp | ipv4 | PASS | PASS | PASS | An action response has CONTENT-TYPE text/xml; charset="utf-8", EXT and SERVER. (UDA-1.1 §3.2.2) |
| uda11-3.2.5-must-missing-argument | upnp | ipv4 | PASS | PASS | PASS | AddPortMapping without NewInternalClient gets 402 Invalid Args. (UDA-1.1 §3.2.5) |
| uda11-3.2.5-must-getspecific-missing-remote-host | upnp | ipv4 | PASS | PASS | PASS | GetSpecificPortMappingEntry without NewRemoteHost gets 402 Invalid Args, also for a mapping that exists. (UDA-1.1 §3.2.5) |
| uda11-3.2.5-must-delete-missing-remote-host | upnp | ipv4 | PASS | PASS | PASS | DeletePortMapping without NewRemoteHost gets 402 Invalid Args, and the mapping stays. (UDA-1.1 §3.2.5) |
| uda11-3.2.5-must-fault-format | upnp | ipv4 | PASS | PASS | PASS | A fault is HTTP 500 with faultcode Client, faultstring UPnPError and a UPnPError detail. (UDA-1.1 §3.2.5) |
| wanipc1-2.4.16-may-addportmapping-remote-host | upnp | ipv4 | PASS | PASS | PASS | A specific NewRemoteHost is accepted (a must on v2), or on v1 refused with 726 RemoteHostOnlySupportsWildcard. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc2-2.5.1-must-setconnectiontype-connected | upnp | ipv4 | PASS | PASS | PASS | SetConnectionType while Connected gets 731. (WANIPC2 §2.5.1) |
| wanipc2-2.5.16-must-empty-internal-client | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 715; freebsd: step 1 (soap): fault was 402, expected 715; openbsd: step 1 (soap): fault was 402, expected 715 |
| wanipc2-2.5.17-must-empty-internal-client | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 1 (soap): fault was 402, expected 715; freebsd: step 1 (soap): fault was 402, expected 715; openbsd: step 1 (soap): fault was 402, expected 715 |

### Common to IGDv1 and IGDv2

Cases that act the same on IGDv1 and IGDv2 and cite both specs (ref per build) - the WANIPConnection state variables, actions, eventing and lease-file lines, and the service ids of the description.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| wanipc1-2.4.16-impl-remote-host-bad | upnp | ipv4 | PASS | PASS | PASS | A malformed NewRemoteHost is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
| wanipc1-2.4.16-impl-remote-host-long | upnp | ipv4 | PASS | PASS | PASS | A malformed NewRemoteHost is refused. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |

### WANCommonInterfaceConfig and Layer3Forwarding

The read-only WAN interface service (WANCIC1) and the default connection service (L3F1).

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| wancic1-2.4.6-may-gettotalbytessent | upnp | ipv4 | PASS | PASS | PASS | GetTotalBytesSent returns a ui4 counter. (WANCIC1 §2.4.6) |
| wancic1-2.4.7-may-gettotalbytesreceived | upnp | ipv4 | PASS | PASS | PASS | GetTotalBytesReceived returns a ui4 counter. (WANCIC1 §2.4.7) |
| wancic1-2.4.8-may-gettotalpacketssent | upnp | ipv4 | PASS | PASS | PASS | GetTotalPacketsSent returns a ui4 counter. (WANCIC1 §2.4.8) |
| wancic1-2.4.9-may-gettotalpacketsreceived | upnp | ipv4 | PASS | PASS | PASS | GetTotalPacketsReceived returns a ui4 counter. (WANCIC1 §2.4.9) |
| l3f1-2.4.1-must-setdefaultconnectionservice-unknown-device | upnp | ipv4 | PASS | PASS | PASS | SetDefaultConnectionService with a device UUID the gateway does not have gets 720 InvalidDeviceUUID. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-then-get | upnp | ipv4 | PASS | PASS | PASS | A Set with the current value succeeds and Get returns it. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-missing-argument | upnp | ipv4 | PASS | PASS | PASS | A Set without an argument gets 402. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-wrong-argument-name | upnp | ipv4 | PASS | PASS | PASS | A Set with another argument name gets 402. (L3F1 §2.4.1) |
| l3f1-2.4.1-must-set-too-many-arguments | upnp | ipv4 | FAIL | FAIL | FAIL | linux: step 2 (soap): status was 200, expected 500; freebsd: step 2 (soap): status was 200, expected 500; openbsd: step 2 (soap): status was 200, expected 500 |

### WANIPv6FirewallControl

IPv6 pinholes over SOAP (6FC1, IGDv2 built with IPv6) from this client, their faults and the secure-mode check of InternalClient.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| 6fc1-2.6.3-must-internal-port-value-empty | upnp | ipv6 | PASS | PASS | PASS | InternalPort '' is refused. (6FC1 §2.6.3) |
| 6fc1-2.6.3-must-remote-port-value-empty | upnp | ipv6 | PASS | PASS | PASS | RemotePort '' is refused. (6FC1 §2.6.3) |

### GENA

Eventing (UDA-1.1 §4.1, §4.3) of the services, SUBSCRIBE, renewal, UNSUBSCRIBE, the malformed requests and their status codes, and the events a mapping change sends.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-4.1.2-must-subscribe | upnp | ipv4 | PASS | PASS | PASS | SUBSCRIBE to WANIPConnection returns 200 with a SID uuid:... and TIMEOUT Second-N. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-subscribe | upnp | ipv6 | PASS | PASS | PASS | SUBSCRIBE to WANIPConnection returns 200 with a SID uuid:... and TIMEOUT Second-N. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-bad-nt | upnp | ipv4 | PASS | PASS | PASS | A SUBSCRIBE whose NT is not upnp:event gets 412 Precondition Failed. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-bad-nt | upnp | ipv6 | PASS | PASS | PASS | A SUBSCRIBE whose NT is not upnp:event gets 412 Precondition Failed. (UDA-1.1 §4.1.2) |
| uda11-4.1.2-must-missing-nt | upnp | ipv4 | PASS | PASS | PASS | A SUBSCRIBE without NT gets 412. (UDA-1.1 §4.1.2) |
| uda11-4.1.3-must-renew | upnp | ipv4 | PASS | PASS | PASS | SUBSCRIBE with the SID renews the subscription (200, the same SID). (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-renew | upnp | ipv6 | PASS | PASS | PASS | SUBSCRIBE with the SID renews the subscription (200, the same SID). (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-and-nt | upnp | ipv4 | PASS | PASS | PASS | A SUBSCRIBE with SID and NT gets 400 Incompatible header. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-and-nt | upnp | ipv6 | PASS | PASS | PASS | A SUBSCRIBE with SID and NT gets 400 Incompatible header. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-and-callback | upnp | ipv4 | PASS | PASS | PASS | A SUBSCRIBE with SID and CALLBACK gets 400 Incompatible header. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-sid-and-callback | upnp | ipv6 | PASS | PASS | PASS | A SUBSCRIBE with SID and CALLBACK gets 400 Incompatible header. (UDA-1.1 §4.1.3) |
| uda11-4.1.3-must-renew-empty-sid | upnp | ipv4 | PASS | PASS | PASS | A renewal with an empty SID gets 412. (UDA-1.1 §4.1.3) |
| uda11-4.1.4-must-unsubscribe | upnp | ipv4 | PASS | PASS | PASS | UNSUBSCRIBE ends the subscription; renewing it afterwards gets 412. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe | upnp | ipv6 | PASS | PASS | PASS | UNSUBSCRIBE ends the subscription; renewing it afterwards gets 412. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-with-nt | upnp | ipv4 | PASS | PASS | PASS | An UNSUBSCRIBE with SID and NT gets 400 Incompatible header. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-with-nt | upnp | ipv6 | PASS | PASS | PASS | An UNSUBSCRIBE with SID and NT gets 400 Incompatible header. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-with-callback | upnp | ipv4 | PASS | PASS | PASS | UNSUBSCRIBE with SID and CALLBACK gets 400. (UDA-1.1 §4.1.4) |
| uda11-4.1.4-must-unsubscribe-missing-sid | upnp | ipv4 | PASS | PASS | PASS | UNSUBSCRIBE without a SID gets 412. (UDA-1.1 §4.1.4) |


## igd1-light-strict

### SSDP

Discovery (UDA-1.1 §1). M-SEARCH for each search target of the build, malformed searches (which a device discards silently), the response headers, and the NOTIFY messages around a restart.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| uda11-1.3.3-must-igd-v2-to-igdv1 | upnp | ipv4 | PASS | PASS | PASS | An IGDv1 does not answer a search for InternetGatewayDevice:2, a version it does not have. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-igd-v2-to-igdv1 | upnp | ipv6 | PASS | PASS | PASS | An IGDv1 does not answer a search for InternetGatewayDevice:2, a version it does not have. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipconnection-v2-to-igdv1 | upnp | ipv4 | PASS | PASS | PASS | An IGDv1 does not answer a search for WANIPConnection:2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-wanipconnection-v2-to-igdv1 | upnp | ipv6 | PASS | PASS | PASS | An IGDv1 does not answer a search for WANIPConnection:2. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv4 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-every-type | upnp | ipv6 | PASS | PASS | PASS | ssdp:all is answered for the root device, every device and service type and every UUID. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv4 | PASS | PASS | PASS | ssdp:all is answered 3+2d+k times (d embedded devices, k service types), and only for types the description has. (UDA-1.1 §1.3.3) |
| uda11-1.3.3-must-all-only-described-types | upnp | ipv6 | PASS | PASS | PASS | ssdp:all is answered 3+2d+k times (d embedded devices, k service types), and only for types the description has. (UDA-1.1 §1.3.3) |

### WANIPConnection

SOAP control of WANIPConnection (WANIPC1 / WANIPC2, UDA-1.1 §3) from this client over IPv4, the port mapping actions and their faults, secure mode and the permission rules (allow 1024-65535), and malformed control requests.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| wanipc1-2.4.16-may-addportmapping-remote-host | upnp | ipv4 | PASS | PASS | PASS | A specific NewRemoteHost is accepted (a must on v2), or on v1 refused with 726 RemoteHostOnlySupportsWildcard. (WANIPC1 §2.4.16; WANIPC2 §2.5.16) |
