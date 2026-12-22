# Coding standard of the miniupnpd tests

These rules apply to all files under `miniupnpd/tests/`. [ARCHITECTURE.md](ARCHITECTURE.md) tells you which part owns which job.

## Primary goal

Write code that fits into the existing architecture. Code that only works in isolation is not sufficient. Consistency, reuse and maintainability are more important than defensive code.

## Before you write code

1. Read the call paths and the code around the change.
2. Find existing code that does a similar job.
3. Find the part that owns the job.
4. Find which inputs, invariants and errors the callers or callees already check.
5. Use the pattern of this project before a general best practice.

## Design and code

The size of a change has a different rule in each phase:

- **Design:** plan the change that the architecture needs, also if it is large. Do not choose a weaker design to get a small diff. Before you add a state, hook, list or worker, check that the design still holds.
- **Code:** make the smallest diff that completes the agreed design. Do not add refactoring, renames or features that the design does not include.

Divide a large design into small steps. Each step works and passes the tests on its own. If you find during coding that the design does not hold, stop. Change the design first, and do not work around it in the code.

## Implementation

- Reuse existing functions and tools.
- Do not rename an existing variable without approval from the user.
- Do not check again what a contract or a trust boundary already guarantees.
- Keep the checks at trust boundaries, and where no contract guarantees safety.
- Do not add checks for states that the internal invariants make impossible.
- Add an abstraction only if it removes real duplication or serves a clear requirement.
- Follow the existing error handling and log format.
- Do not implement again what another part owns.

In this harness, the trust boundaries are the corpus, the command line, the environment, the answers of the daemon and the result files.

## Architecture

- Each job has one owner.
- Trust the internal contracts unless evidence shows that they are not sufficient.
- Correct a problem in the part that owns it.
- Do not put a special case in a protocol adapter if the behavior belongs in shared code.
- Each piece of state has one place. Extend the existing state before you add a flag, list or field.
- A feature enters the host code through few hooks, one for each host event. Put new behavior behind an existing hook.
- Calls go down only. A lower part returns a result, and its caller decides to start work. See "Who can call whom".

## Who can call whom

"Call" includes import, source, execute, and use of a file of the other part.

| From | Can call | Cannot call |
|---|---|---|
| Suite | `common/`, its own files | Another suite |
| Driver | Its runner, `common/*.sh` | The runner or driver of another suite |
| Runner | `common/*.py` | A driver, except through a router call |
| `common/` | `common/` | A suite |
| `common/tools/`, `common/run_self_tests.sh`, `run-all.sh` | `common/`, and each suite through its fixed entry points | The internal files of a suite |

- The fixed entry points of a suite are `compare.py`, `run-*.sh`, and `--self-test` and the unit tests.
- If two suites need the same code, move it to `common/`.
- If `common/` needs something from a suite, the suite supplies it as an argument or as a function that the shared code calls, for example `restart_daemon`.

Some existing code breaks these rules. Do not add more.

## Shared code in `common/`

Shared code gets its values from the caller, as an argument or a documented setting. Do not put these items in `common/`:

- IP addresses, subnets and prefixes
- Port numbers of a case, a mapping or a fixture
- Variables of one suite, for example `UPNP_WIRE_*` or `DAEMON_OPTIONS_*`
- Names of cases, sections, suites or builds
- Expected results, lifetimes and nonces of a case
- Configuration lines or configure options that only one suite needs
- Container, network and interface names of one suite
- Paths of one suite, for example its corpus, report or logs
- Code that only one suite uses

These values are permitted, each in one place:

- The addresses of the fixtures, in `common/address-plan.yaml`
- Values that a protocol defines, as named constants, for example `SSDP_PORT`
- Loopback and wildcard addresses

Some existing code does not obey this list, for example `E2E_EXTERNAL4` and `RUN_ORDER` in `lib_test.py`. Do not add more. Correct it when you change that code.

## Cases

- Put requests, operations and expected results in the corpus. Do not put them in Python or shell.
- Do not test for the name of a case in a runner or in `common/`.
- State the correct behavior. Do not change an expected result to agree with the daemon.
- Leave a difference from the specification as a `FAIL`. In `upnp_wire`, give the cause in a `# spec gap:` comment.
- Use `known_failure` only for a feature that the daemon does not implement.
- Give the specification and section in the `ref` or the description.
- Name a missing capability with `requires`, so that the case becomes a `SKIP`.
- Remove each mapping that the case makes, also when a check fails.
- Follow the name format that the README or the corpus header of the suite gives.

### Machine setup

The machines are the caller, the router and the endpoints.

- The corpus describes the machines that a case needs. The driver builds them before the daemon starts.
- Do not put machine setup in the daemon configuration, also not as a comment line.
- Do not write real addresses or interface names in the description. The driver supplies them from its slot.
- Use a router call only for a change while the daemon runs.
- If a platform cannot build the machines of a case, the result is `SKIP`.

Use a top-level `machines:` mapping. A case selects a name with `machines:` and uses `default` if omitted.
Use `extends:` to inherit a configuration. Replace the complete address list of each changed interface.
Use `LAN.2` or `WAN.2` for host 2 on both address families. Host numbers range from 1 to 254.
The router's LAN addresses are in interface order. Put one before `LAN.1` to make `LAN.1` a secondary address.
Use a caller address list for a second client. Use `requires:` for other fixture capabilities.

## Python

- Use only the standard library and PyYAML. Import PyYAML only through `load_yaml`, so that the tools that read no corpus run without it.
- Check a case with `assert` and a message that gives the actual value. `lib_test.py` refuses to run with `python3 -O`, because `-O` removes the asserts.
- Raise `CorpusError` for an incorrect corpus or selection. The runner reports it as a usage error.
- Catch only the exceptions that mean a failed case. Let the others stop the run.
- Give each wait a time limit.
- Keep `common/pcp_packet_encoding.py` free of I/O.
- Give a function a docstring if its name and parameters do not tell the full contract.
- Keep the quote style of the file.

## Shell

- Write for `sh`, not for bash. The scripts also run on FreeBSD, OpenBSD and Alpine.
- Start an executed script with `set -eu`. If a script must continue after an error, omit `-e` and collect the status. `common/run_self_tests.sh` is an example. A sourced file does not set options.
- Quote variables. If a variable is a list of options, add a `shellcheck disable` comment with the reason.
- Get a slot with `reserve_slot`. Do not write a subnet or port number in a driver that runs on the host.
- Remove the fixture in an `EXIT` trap. Handle `INT` and `TERM`.
- Write errors to stderr. Exit with 2 for a usage error and with 1 for a failed run.
- Write above each shared function which variables it reads and which it sets.
- Do not change or remove files of the tree during a run. The exception is `status.md`.

## Style

- Keep the indentation of the file. Some shell files use tabs and some use two spaces.
- Keep code lines at 120 characters or less. Do not wrap lines in Markdown files.
- Do not reformat lines that your change does not need.

## Maintainer checks

Use these checks when you write code and when you review it.

- Keep comments to a minimum. A comment gives the reason, not a description of the code.
- A reader of the function can see why each assert holds. If the caller keeps the invariant, add a comment or write code that is safe without it. This rule is for internal invariants, not for the checks of a case.
- Each error path reads the correct error source, and only after a real error. Examples are `errno`, a socket error, a return value and an exit status.
- Magic numbers have an explanation.
- Log lines and error numbers have the format of the existing code.
- Read each `#ifdef` branch as if it were the only build. Do the same for each platform branch of a script.
- Tests check the result of each system call and each command. If a failure is acceptable, make that visible, for example with `|| true`.
- Prefer a fallback to the old code over emulation.

## Tests of the harness

- Test new shared Python code in `common/test_*.py`. Use simulated answers or loopback sockets.
- Test new shared shell code in `common/test_*.sh`. Add the file to `common/run_self_tests.sh`.
- Run the self-tests before each commit. They check the harness, not the daemon:

  ```sh
  sh miniupnpd/tests/common/run_self_tests.sh
  ```

- Run the suites for each change to the daemon or to shared code. They are the primary use of this directory. `.agents/skills/local-ci/run-all.sh` runs all of them, and needs Docker and QEMU.
- A suite can have known `FAIL` results. Compare with the results of master to find a regression.
- Do not edit `status.md` by hand. Do not edit the RFC texts in `pcp_wire/rfcs/`.

## Before you finish

Look for these problems in your change, and remove what is not necessary:

1. Duplicated logic or checks
2. Abstractions or wrappers that are not necessary
3. A job in the wrong part
4. An existing function that you did not reuse
5. Code or complexity that is not necessary

In the description of the change, tell the reader:

- Which existing parts you reused
- Which ownership limits you kept
- Why a new check or abstraction was necessary

## Commits

Use `miniupnpd/tests: <imperative summary>` as the subject.
