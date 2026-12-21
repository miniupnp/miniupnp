---
name: miniupnpd-tests-add-suite
description: Add a new test suite directory to miniupnpd/tests, with its corpus, runner, drivers, comparison and CI job. Use when no existing suite can prove the behavior. For a new case in an existing suite, use miniupnpd-tests-add-case.
---

# Add a suite

Read `miniupnpd/tests/ARCHITECTURE.md` and `CODING_STANDARD.md` first. `upnp_e2e` is the smallest complete suite. Use it as the model.

1. **Confirm the need.** Name the behavior that no suite in `ARCHITECTURE.md` can prove. If a new step kind in an existing suite is sufficient, do that instead.
2. **Corpus:** `SUITE/*-cases.yaml`. A comment at the top describes its keys.
3. **Runner:** `SUITE/run_SUITE_cases.py`, with `run_driver_suite` of `common/lib_test.py`. Done when `--self-test` checks the corpus and the report.
4. **Driver:** `SUITE/run-docker.sh`, with `common/e2e_lib.sh` and `common/compose.yaml`. `run-all.sh` finds each `SUITE/run-PLATFORM.sh` by its name. Done when two runs at the same time both end correctly.
5. **Comparison:** `SUITE/compare.py`, with the interface in the docstring of `common/tools/suite_compare.py`. Done when `compare_daemon_branches.py --help` lists the suite.
6. **Self-test:** add the `--self-test` of the runner to `common/run_self_tests.sh`.
7. **CI:** add a job to `.github/workflows/regression-testing.yml`, in the form of `upnp-e2e-linux`.
8. **Documents:** write `SUITE/README.md`, and add the suite to the table in `ARCHITECTURE.md`.
9. **Run everything:** `sh miniupnpd/tests/.agents/skills/local-ci/run-all.sh docker`. Done when the new suite ran and no other suite changed its results.
