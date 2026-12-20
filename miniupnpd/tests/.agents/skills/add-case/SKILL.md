---
name: miniupnpd-tests-add-case
description: Add or change a test case in a miniupnpd/tests corpus (*-cases.yaml). Use when a daemon fix or feature needs a test, when a bug needs a reproducer, or when asked for a new PCP, NAT-PMP, UPnP or daemon option case.
---

# Add a case

The rules for a case are in `miniupnpd/tests/CODING_STANDARD.md`, sections "Cases" and "Shared code in `common/`". Read them first. `SUITE` below is the directory of the suite.

1. **Choose the suite** by the thing to prove: the bytes of an answer (`pcp_wire`, `upnp_wire`), traffic that passes or is blocked (`pcp_e2e`, `upnp_e2e`), or the effect of a `miniupnpd.conf` option (`daemon_options`).
2. **Search the corpus** for the specification section, the opcode or action, and the option. Done when you can name the nearest case, or know that none exists. Extend a case only if it proves the same thing.
3. **Write the case** beside its neighbors, in their form. The comment at the top of the corpus and the suite's `README.md` give the keys. Take the expected result from the specification, not from the daemon's answer. Give the case its own ports, so that it does not meet the mappings of another case.
4. **Check the corpus:** `python3 miniupnpd/tests/SUITE/run_SUITE_cases.py --self-test`. Done when it exits with 0.
5. **Run the case:** `sh miniupnpd/tests/SUITE/run-docker.sh --case NAME`. Done when the case has a result for each address family and build that it lists. A `SKIP` is not a result: supply what `requires` names.
6. **Prove that the case can fail.** For a fix, run it on the daemon without the fix. Otherwise, make one expected value wrong, see the `FAIL`, and restore the value.
7. **Explain a `FAIL`** with the daemon's source:
   - The case is wrong: correct the case.
   - The daemon differs from the specification: keep the `FAIL`.
   - The daemon does not have the feature: add `known_failure` with a note.
8. **Run the complete suite** without `--case`. Done when no other case changed its result.

Each run rewrites `SUITE/status.md`, and a run with `--case` can reduce it to that case when `.tmp/tests/SUITE/status-data.json` is missing. Keep the new `status.md` only after a complete run that has all its platform columns.

If the corpus cannot express the case, add a step kind, an `expect` rule or a `requires` value to `common/lib_test.py`, with a test in `common/test_lib_test.py`.

Some `pcp_wire` cases need a different command in step 5:

| Case | Command and result |
|---|---|
| `profiles:` has only `port-set` or `port-set-limited` | `run-docker.sh --profile PROFILE --case NAME` |
| `profiles:` has only `short-lifetime`, `min-lifetime-only` or `udplite` | `run-docker.sh` without `--case`. The driver starts the daemon for these profiles with a fixed list of cases, so add a new case to its `run_profile` line. |
| `requires: [lease-restart]` | `run-docker.sh` without `--case` |
| `families: [ipv6]` | `run-docker.sh --case NAME`. The driver exits with 1, because the IPv4 pass finds no case. Read the result line of the case, not the exit code. |
