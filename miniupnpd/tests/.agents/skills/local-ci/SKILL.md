---
name: miniupnpd-tests-local-ci
description: Run every miniupnpd test suite (PCP, NAT-PMP, UPnP, daemon options) against the daemon of this tree, with Docker and in FreeBSD, OpenBSD and Debian VMs. Use when changing miniupnpd/ or miniupnpd/tests/, or when asked to run the tests or local CI.
---

# miniupnpd tests local CI

From any directory in the repository:

    sh miniupnpd/tests/.agents/skills/local-ci/run-all.sh         # every suite on every platform
    sh miniupnpd/tests/.agents/skills/local-ci/run-all.sh docker  # only the named platforms
    sh miniupnpd/tests/.agents/skills/local-ci/run-all.sh --serial  # one suite at a time

The script runs `common/run_self_tests.sh` and stops if it fails. Then it runs each `SUITE/run-PLATFORM.sh`:

- `pcp_wire`
- `upnp_wire`
- `pcp_e2e`
- `upnp_e2e`
- `daemon_options`

The platforms are:

- `docker`
- `freebsd`
- `openbsd`
- `debian-iptables`

Run it in the background: Docker takes about 6 minutes, and all platforms take about 21 minutes (with 16 threads). The suites run at the same time, and the platforms of one suite run one after the other. Up to 5 VMs run together, with 2 GB of memory each. On a smaller computer, use `--serial`.

- Docker needs Compose. The VM platforms need QEMU and KVM, and the first run downloads or installs an image.
- It prints `PASS` or `FAIL` for each suite, with the log of a failed one. The logs are in `.tmp/tests/run-all/TIME/`.
- The corpora have known FAILs, so a suite can fail on master too.
- Each driver rewrites `status.md` from `.tmp/tests/SUITE/status-data.json`. If that file lacks a platform, its column is lost. Look at `git diff` before you commit a `status.md`.

For one case, run the driver of its suite with `--case NAME`.

## Find a regression

A `FAIL` is a regression only if the case gives a better result with master's daemon. Compare both daemons with the same harness:

    python3 miniupnpd/tests/common/tools/compare_daemon_branches.py --suite SUITE_NAME --platform linux \
      --master-source MASTER_CHECKOUT --candidate-source . --output .tmp/compare/SUITE_NAME

- `--help` lists the suite names. They differ from the directory names, for example `end2end` for `pcp_e2e`.
- `MASTER_CHECKOUT` is a checkout of master, for example a git worktree.
- The tool tests the daemon of `HEAD` in each checkout. Commit the daemon change first.
- Add `--case NAME` to compare one case. `--output` must be a new directory.
- `summary.md` in the output lists the changed cases.

Run a case again alone before you report it: some cases fail at times when the computer is busy.
