# UPnP end-to-end Test Status

One part per run, one column per platform in it; a run updates only its own platform's column (raw results: `.tmp/tests/upnp_e2e/status-data.json`).

## Platforms

- **linux-igd2**: **23 PASS**, **1 XFAIL**, **6 FAIL**, **0 SKIP** (updated 2026-12-12T13:35:47+01:00; ipv4: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `.tmp/tests/upnp_e2e/runs/2026-12-12T12-34-14Z/igd2`, router `Linux nftables`, cases `20`; ipv6: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `.tmp/tests/upnp_e2e/runs/2026-12-12T12-34-14Z/igd2`, router `Linux nftables`, cases `10`)
- **freebsd-igd2**: **22 PASS**, **1 XFAIL**, **7 FAIL**, **0 SKIP** (updated 2026-12-12T13:48:34+01:00; ipv4: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `miniupnpd/tests/upnp_e2e/../../../.tmp/tests/upnp_e2e/freebsd/freebsd-2026-12-12T12-44-08Z-slot1/igd2`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `20`; ipv6: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `miniupnpd/tests/upnp_e2e/../../../.tmp/tests/upnp_e2e/freebsd/freebsd-2026-12-12T12-44-08Z-slot1/igd2`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `10`)
- **openbsd-igd2**: **22 PASS**, **1 XFAIL**, **7 FAIL**, **0 SKIP** (updated 2026-12-12T13:50:55+01:00; ipv4: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `miniupnpd/tests/upnp_e2e/../../../.tmp/tests/upnp_e2e/openbsd/openbsd-2026-12-12T12-44-13Z-slot2/igd2`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `20`; ipv6: branch `pr/upnp-tests-igd2-default`, selection `upnp-e2e-pinhole-expiry`, artifacts `miniupnpd/tests/upnp_e2e/../../../.tmp/tests/upnp_e2e/openbsd/openbsd-2026-12-12T12-49-30Z-slot1/igd2`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `1`)
- **linux-igd1-light**: **3 PASS**, **0 XFAIL**, **1 FAIL**, **0 SKIP** (updated 2026-12-12T13:35:59+01:00; ipv4: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `.tmp/tests/upnp_e2e/runs/2026-12-12T12-34-14Z/igd1-light`, router `Linux nftables`, cases `4`)
- **freebsd-igd1-light**: **3 PASS**, **0 XFAIL**, **1 FAIL**, **0 SKIP** (updated 2026-12-12T13:48:50+01:00; ipv4: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `miniupnpd/tests/upnp_e2e/../../../.tmp/tests/upnp_e2e/freebsd/freebsd-2026-12-12T12-44-08Z-slot1/igd1-light`, router `FreeBSD 15.2 pf`, peers `Linux Docker`, cases `4`)
- **openbsd-igd1-light**: **3 PASS**, **0 XFAIL**, **1 FAIL**, **0 SKIP** (updated 2026-12-12T13:46:47+01:00; ipv4: branch `pr/upnp-tests-igd2-default`, selection `all`, artifacts `miniupnpd/tests/upnp_e2e/../../../.tmp/tests/upnp_e2e/openbsd/openbsd-2026-12-12T12-44-13Z-slot2/igd1-light`, router `OpenBSD 8.0 pf`, peers `Linux Docker`, cases `4`)

## igd2

### PortMapping

IPv4 port mappings made with AddPortMapping / AddAnyPortMapping (WANIPC1 §2.4.16, WANIPC2 §2.5.16-§2.5.19), checked with traffic from the WAN peers.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-e2e-udp-lifecycle | upnp | ipv4 | PASS | PASS | PASS | A UDP mapping forwards UDP (and not TCP); after DeletePortMapping it forwards nothing. |
| upnp-e2e-tcp-lifecycle | upnp | ipv4 | PASS | PASS | PASS | A TCP mapping forwards TCP from every peer; after DeletePortMapping it forwards nothing. |
| upnp-e2e-port-translation | upnp | ipv4 | PASS | PASS | PASS | External port 45010 is translated to internal port 45011. |
| upnp-e2e-lease-expiry | upnp | ipv4 | PASS | PASS | PASS | A 4-second lease forwards traffic, and the daemon removes the mapping when it ends. |
| upnp-e2e-remote-host | upnp | ipv4 | PASS | PASS | PASS | A mapping for NewRemoteHost allowed-peer forwards the allowed peer's traffic and not the denied peer's. |
| upnp-e2e-wanipc2-2.3.17-may-remote-host-name | upnp | ipv4 | XFAIL | XFAIL | XFAIL | linux: udp 6.18.4.1:45029: expected delivered; got {'delivered': False, 'error': '[Errno 111] Connection refused'}; expected: not implemented: NewRemoteHost is not resolved, so the rule has no usable address; freebsd: udp 6.18.1.1:45029: expected delivered; got {'delivered': False, 'error': 'timed out'}; expected: not implemented: NewRemoteHost is not resolved, so the rule has no usable address; openbsd: udp 6.18.2.1:45029: expected delivered; got {'delivered': False, 'error': 'timed out'}; expected: not implemented: NewRemoteHost is not resolved, so the rule has no usable address |
| upnp-e2e-disabled-mapping | upnp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.4.1:45021: expected blocked; got {'delivered': True}; freebsd: udp 6.18.1.1:45021: expected blocked; got {'delivered': True}; openbsd: udp 6.18.2.1:45021: expected blocked; got {'delivered': True} |
| upnp-e2e-delete-range | upnp | ipv4 | PASS | PASS | PASS | DeletePortMappingRange removes both mappings of the range, and both ports stop forwarding. |
| upnp-e2e-addany-free-port | upnp | ipv4 | PASS | PASS | PASS | AddAnyPortMapping on a free port reserves it, and it forwards traffic. |
| upnp-e2e-lease-zero-igd2 | upnp | ipv4 | PASS | PASS | PASS | NewLeaseDuration 0 on WANIPConnection:2 (taken as 604800 seconds) forwards traffic. |

### Pinholes

IPv6 pinholes made with WANIPv6FirewallControl (6FC1 §2.6.3-§2.6.5, IGDv2) for this client's GUA, checked with traffic from the WAN peers.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-e2e-pinhole-wildcard | upnp | ipv6 | PASS | PASS | PASS | A pinhole with a wildcard RemoteHost lets every peer's UDP in. |
| upnp-e2e-pinhole-remote-host | upnp | ipv6 | PASS | PASS | PASS | A pinhole for RemoteHost allowed-peer lets the allowed peer in and not the denied peer. |
| upnp-e2e-pinhole-remote-host-name | upnp | ipv6 | PASS | PASS | PASS | A pinhole for a RemoteHost which is a host name of the allowed peer lets that peer in and not the denied peer. The name resolves on the router. |
| upnp-e2e-pinhole-tcp | upnp | ipv6 | PASS | PASS | PASS | A TCP pinhole lets TCP in. |
| upnp-e2e-pinhole-delete | upnp | ipv6 | PASS | PASS | PASS | After DeletePinhole the pinhole lets nothing in. |
| upnp-e2e-pinhole-update | upnp | ipv6 | PASS | FAIL | FAIL | freebsd: UPnP response expected SUCCESS, got UPNP_501; openbsd: UPnP response expected SUCCESS, got UPNP_501 |
| upnp-e2e-pinhole-expiry | upnp | ipv6 | PASS | PASS | PASS | A 4-second pinhole lets traffic in, and lets nothing in once it expired. |

### PCP interplay

UPnP and PCP mappings of one daemon, which no spec covers in one box; a port one mechanism holds is not given to the other, and their rules work side by side.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-then-pcp-same-port | pcp+upnp | ipv4 | PASS | PASS | PASS | After a UPnP mapping of 45200, a PCP MAP suggesting 45200 gets another external port; both mappings forward traffic. |
| pcp-then-upnp-same-port | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_729, got SUCCESS; freebsd: UPnP response expected UPNP_729, got SUCCESS; openbsd: UPnP response expected UPNP_729, got SUCCESS |
| pcp-then-upnp-addany | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.4.1:45220: expected delivered; got {'delivered': False, 'error': '[Errno 111] Connection refused'}; freebsd: udp 6.18.1.1:45220: expected delivered; got {'delivered': False, 'error': '[Errno 111] Connection refused'}; openbsd: udp 6.18.2.1:45220: expected delivered; got {'delivered': False, 'error': '[Errno 111] Connection refused'} |
| pcp-then-upnp-range-keeps-pcp | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: udp 6.18.4.1:45230: expected delivered; got {'delivered': False, 'error': '[Errno 111] Connection refused'}; freebsd: udp 6.18.1.1:45230: expected delivered; got {'delivered': False, 'error': 'timed out'}; openbsd: udp 6.18.2.1:45230: expected delivered; got {'delivered': False, 'error': 'timed out'} |
| pcp-only-range-refused | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_606, got SUCCESS; freebsd: UPnP response expected UPNP_606, got SUCCESS; openbsd: UPnP response expected UPNP_606, got SUCCESS |
| pcp-pinhole-then-upnp-addpinhole-refused | pcp+upnp | ipv6 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_606, got SUCCESS; freebsd: UPnP response expected UPNP_606, got UPNP_501; openbsd: UPnP response expected UPNP_606, got UPNP_501 |
| upnp-and-pcp-different-ports | pcp+upnp | ipv4 | PASS | PASS | PASS | A UPnP mapping and a PCP mapping on different ports both forward, and deleting the UPnP one leaves the PCP one. |

### Persistence

A mapping restored from the lease_file after a daemon restart still forwards traffic.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-e2e-mapping-survives-restart | upnp | ipv4 | PASS | PASS | PASS | A UDP mapping (lease 3600) forwards traffic after the daemon restarted. |

### WAN exposure

The daemon's UPnP side is for the LAN only (IGD2 §2.3.2); a WAN peer sending to the router's WAN address gets no SSDP answer, no HTTP connection and so no SOAP control.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| wan-ssdp-msearch-unanswered | upnp | ipv4 | PASS | PASS | PASS | A unicast M-SEARCH from a WAN peer to the router's WAN address, port 1900, gets no answer. |
| wan-ssdp-msearch-unanswered | upnp | ipv6 | PASS | PASS | PASS | A unicast M-SEARCH from a WAN peer to the router's WAN address, port 1900, gets no answer. |
| wan-http-not-reachable | upnp | ipv4 | PASS | PASS | PASS | A WAN peer cannot connect to the router's WAN address, port 5000 (description and SOAP). |
| wan-http-not-reachable | upnp | ipv6 | PASS | PASS | PASS | A WAN peer cannot connect to the router's WAN address, port 5000 (description and SOAP). |
| wan-soap-not-reachable | upnp | ipv4 | PASS | PASS | PASS | A SOAP request (GetExternalIPAddress) from a WAN peer to port 5000 gets no answer. |


## igd1-light

### PortMapping

IPv4 port mappings made with AddPortMapping / AddAnyPortMapping (WANIPC1 §2.4.16, WANIPC2 §2.5.16-§2.5.19), checked with traffic from the WAN peers.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-e2e-udp-lifecycle | upnp | ipv4 | PASS | PASS | PASS | A UDP mapping forwards UDP (and not TCP); after DeletePortMapping it forwards nothing. |
| upnp-e2e-tcp-lifecycle | upnp | ipv4 | PASS | PASS | PASS | A TCP mapping forwards TCP from every peer; after DeletePortMapping it forwards nothing. |

### PCP interplay

UPnP and PCP mappings of one daemon, which no spec covers in one box; a port one mechanism holds is not given to the other, and their rules work side by side.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| pcp-then-upnp-same-port | pcp+upnp | ipv4 | FAIL | FAIL | FAIL | linux: UPnP response expected UPNP_718, got SUCCESS; freebsd: UPnP response expected UPNP_718, got SUCCESS; openbsd: UPnP response expected UPNP_718, got SUCCESS |

### Persistence

A mapping restored from the lease_file after a daemon restart still forwards traffic.

| Case | Protocol | Family | linux | freebsd | openbsd | Result / note |
|---|---|---|---|---|---|---|
| upnp-e2e-permanent-mapping-survives-restart | upnp | ipv4 | PASS | PASS | PASS | A permanent TCP mapping (lease 0, IGDv1) forwards traffic after the daemon restarted. |
