# miniupnpd tests

- Run all suites: `sh miniupnpd/tests/.agents/skills/local-ci/run-all.sh` (Docker, and FreeBSD, OpenBSD and Debian VMs; name platforms to run fewer, for example `docker`).
- Run one case: `sh miniupnpd/tests/SUITE/run-docker.sh --case NAME`.
- Check the harness only: `sh miniupnpd/tests/common/run_self_tests.sh`.
- Some cases FAIL on master. Compare with master before you report a regression (skill `local-ci`).
- Add a case or a suite: follow the skill `add-case` or `add-suite` in `.agents/skills/`.
- Runs rewrite `status.md` and can drop platform columns. Check `git diff` before you commit it. Do not edit it by hand.
- Keep cases and expected results in `*-cases.yaml`, not in the runners or `common/`.
- Do not edit `pcp_wire/rfcs/`.
- Read the suite's `README.md`, `ARCHITECTURE.md` and `CODING_STANDARD.md` before you change code.
