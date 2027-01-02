# Architecture of the miniupnpd tests

This file tells you which part of the harness owns which job, and where a change belongs. [CODING_STANDARD.md](CODING_STANDARD.md) has the rules for the code. The `README.md` of each suite has its options and its case format.

## Purpose

The harness sends PCP, NAT-PMP and UPnP IGD requests to a real miniupnpd and checks the result. It runs the same cases on different firewalls and operating systems. It also compares two versions of the daemon with one version of the harness.

## Terms

| Term | Meaning |
|---|---|
| Suite | A directory with one corpus, one runner, its drivers, `compare.py` and `status.md`. |
| Corpus | The `*-cases.yaml` file. It holds the requests and the expected results. |
| Case | One entry of the corpus. It runs once for each address family that it lists. |
| Runner | `run_*_cases.py`. It selects cases, sends requests and checks the answers. |
| Driver | `run-*.sh`. It makes the fixture, starts the daemon and the runner, and removes the fixture. |
| Fixture | The router, the LAN client, the WAN peers and their networks. |
| Slot | A set of addresses (1-128) that one run holds, so that runs can work side by side. |
| Build | A set of configure options and configuration lines of the daemon (`builds:`, UPnP suites). |
| Router call | A request from the runner to the driver, for example `restart`. |
| Platform | One column of `status.md`, for example `linux`, `freebsd` or `linux-igd2`. |

## Test types

Each directory holds one type of test. Choose the type by the thing that you want to prove. A new subject, for example CGNAT, gets a new directory of an existing type.

| Type | What it proves | Directories |
|---|---|---|
| wire | The bytes of an answer | `pcp_wire`, `upnp_wire` |
| e2e | Traffic that the router passes or blocks | `pcp_e2e`, `upnp_e2e` |
| options | The effect of a `miniupnpd.conf` option | `daemon_options` |
| fuzz | The memory safety of a request parser | `fuzz` |
| build | The components build and pass `make check` on a platform | `alpine_musl` |

The wire, e2e and options directories are suites. The fuzz and build directories have no corpus, no runner and no `compare.py`.

## Suites

| Directory | `--suite` name | What it checks |
|---|---|---|
| `pcp_wire` | `wire` | PCP and NAT-PMP requests and responses |
| `upnp_wire` | `upnp-wire` | SSDP, HTTP, descriptions, SOAP and GENA, as a LAN control point sees them |
| `pcp_e2e` | `end2end` | Traffic through PCP and NAT-PMP mappings |
| `upnp_e2e` | `upnp-e2e` | Traffic through UPnP mappings and IPv6 pinholes |
| `daemon_options` | `daemon_options` | The same requests with different `miniupnpd.conf` lines |

## Structure

```
miniupnpd/tests/
|-- common/                 shared code, knows no case names
|   |-- lib_test.py         Python code of the runners
|   |-- e2e_lib.sh          shell code of the drivers
|   `-- tools/              comparison of two daemon versions
|-- SUITE/                  named ${SUBJECT}_${TYPE}, for example pcp_e2e
|   |-- *-cases.yaml        corpus
|   |-- run_*_cases.py      runner
|   |-- run-*.sh            drivers, one for each platform
|   |-- compare.py          how the comparison runs this suite
|   `-- status.md           report
|-- fuzz/                   type fuzz: fuzz targets
`-- alpine_musl/            type build: build with musl
```

A run calls down this chain:

```
compare_daemon_branches.py          only to compare two versions
`-- SUITE/compare.py
    `-- SUITE/run-*.sh              driver, uses e2e_lib.sh
        `-- SUITE/run_*_cases.py    runner, reads the corpus
            `-- common/lib_test.py
```

A lower part returns a result, and its caller decides what to do next. The router call is the one request that goes up. The runner writes a file, and the driver answers it (`lib_test.router_call`, `e2e_serve_router_calls`).

## Who owns what

| Job | Owner |
|---|---|
| Requests, expected results, builds, required fixtures | The corpus |
| Short forms of packets and steps | `common/pcp_corpus_expander.py` |
| PCP and NAT-PMP names, encoding and decoding, without I/O | `common/pcp_packet_encoding.py` |
| pcap files | `common/pcap_reader.py` |
| Machine configuration inheritance and address lists | `common/lib_test.py` (`machine_plans`) |
| Corpus checks, case selection, steps, result lines, the report | `common/lib_test.py` |
| Traffic from a WAN peer | `common/traffic_agent.py` |
| Command line of a suite, and checks that only this suite has | The runner |
| Slots, addresses, images, daemon build cache, start of the runner | `common/e2e_lib.sh` |
| VM images, boot and copy | `common/vm_lib.sh`, `common/openbsd_image.sh` |
| A complete run in one disposable VM | `common/freebsd_vm.sh` |
| Steps inside a VM | `common/guest_lib.sh` |
| Containers and networks of a fixture | `common/compose.yaml` |
| How to run a suite for a comparison and read its results | `SUITE/compare.py` |
| The comparison, and what counts as a regression | `common/tools/compare_daemon_branches.py` |
| The list of self-tests | `common/run_self_tests.sh` |

`common/` does not know the name of a case. If a case needs new behavior, add a step kind, an `expect` rule or a `requires` value. Then use it from the corpus.

## A run

1. Most drivers run the self-tests first. `PCP_TEST_SELF_TEST=0` skips them.
2. `reserve_slot` takes a free slot and holds its lock until the driver ends.
3. `e2e_tools_image` and `e2e_build_daemon` supply the image and the daemon. The cache key is a hash of the source, the image and the options.
4. The driver starts the fixture and waits until the daemon answers.
5. The runner reads and expands the corpus. It checks the corpus, selects the cases and runs them.
6. The runner merges the results into `status-data.json` and writes `status.md` from it. A run changes only the column of its own platform.
7. The driver removes the fixture, also after an error or a signal.

Each runner groups cases by machine name. The daemon_options runner then groups them by daemon configuration.
The protocol drivers use `--list-machines` to get the names and plans. Each group runs with `--machines`.
The wire drivers give the second caller address to the runner with `--second-client`.
The driver prepares the router before daemon startup and the caller before runner startup. It reports `SKIP` for unsupported setups.
The endpoint slot `WAN.2` maps to WAN host 2 on Docker and WAN host 3 in the BSD guests.

The VM drivers do steps 2 to 4 with a QEMU VM as the router. Some of them run the complete suite inside the VM.

## Results

| Status | Meaning |
|---|---|
| `PASS` | The daemon did what the case states. |
| `FAIL` | It did not. A difference from the specification stays a `FAIL`. |
| `XFAIL` | The case failed and has `known_failure`: the daemon does not implement the feature. |
| `SKIP` | The run did not include the case, a fixture is missing, or a prerequisite did not pass. |

A runner exits with 0 when no case failed, with 1 when a case failed, and with 2 for a usage error.

A corpus can have `FAIL` results on master. For this reason, CI compares master and the pull request. Both daemons run with the harness of the pull request. Only a regression fails the job.

## Places where behavior can change

- **Suite:** `compare_daemon_branches.py` finds each `*/compare.py`. The docstring of `common/tools/suite_compare.py` is the interface.
- **Router:** `pcp_e2e/run-freebsd.sh` drives FreeBSD, OpenBSD and Debian. `PCP_E2E_ROUTER` selects one.
- **Suite on that router:** `PCP_E2E_SUITE_HOOKS` names a file that replaces functions of that driver. `upnp_wire` and `upnp_e2e` use it.
- **Router calls:** a driver defines the functions that `router_call` names, for example `restart_daemon`.
- **Builds:** `builds:` of a UPnP corpus gives the runs. The drivers read them with `--list-runs`.

## Files that a run writes

| Path | Content | In git |
|---|---|---|
| `SUITE/status.md` | The report. Do not edit it. | Yes |
| `.tmp/tests/SUITE/status-data.json` | The results behind the report | No |
| `.tmp/tests/daemon/` | The daemon build cache | No |
| `.tmp/` (other directories) | Logs, captures and daemon state. See the README of the suite. | No |
| `/tmp/pcp-e2e-slots/` | The slot locks | No |

## Where to make a change

| Change | Place |
|---|---|
| A new case | The corpus of the suite |
| A new request, step or check | `common/lib_test.py`, with a test in `common/test_lib_test.py` |
| A new short form in a PCP corpus | `common/pcp_corpus_expander.py` |
| A new machine setup, for example a second router address | The corpus describes it, and the driver of each platform builds it. See "Machine setup" in `CODING_STANDARD.md` |
| A new driver request | `router_call` in `common/e2e_lib.sh`, and a function in each driver that supports it |
| A new daemon build for UPnP | `builds:` in the corpus |
| A new self-test | `common/run_self_tests.sh`, if its patterns do not find the file |

The skills `add-case` and `add-suite` in `.agents/skills/` have the steps.
