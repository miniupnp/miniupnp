#!/usr/bin/env python3
"""The UPnP IGD protocol suite: SSDP, HTTP, description, SOAP and GENA cases (upnp-wire-cases.yaml) run
from a LAN client against a running miniupnpd (enable_upnp=yes, http_port=5000, the corpus's uuid).

Each case cites the spec section it checks (ref:) and runs on the builds (igd1, igd2, igd1-light, igd2-desc-v1) and
address families it lists. run-docker.sh builds the daemon, runs this file in a LAN container for each build and
family, and merges the results into status.md (--write-status)."""

import argparse
import os
import re
import socket
import subprocess
import sys

# python3 -I leaves the directory of the script off sys.path: add common/ beside it
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "common"))

from lib_test import (  # noqa: E402
    ROUTER_CALL_TIMEOUT,
    LeaseSource,
    UPNP_HTTP_PORT,
    add_corpus_arguments,
    add_status_arguments,
    case_builds,
    case_families,
    check_report_columns,
    fill_placeholders,
    flatten_cases,
    host_literal,
    load_yaml,
    print_build_runs,
    resolve_build,
    resolve_variant,
    run_cases,
    run_driver_suite,
    upnp_runs,
    run_protocol_sequence,
    select_build_cases,
    status_sections,
    write_driver_status,
    write_results_tsv,
)

CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "upnp-wire-cases.yaml")
SUITE, TITLE = "upnp_wire", "UPnP wire"


# The LAN of a run without a fixture; the corpus names its addresses with @LAN4@, @LAN4_RE@ and @LAN6@
DEFAULT_LAN4, DEFAULT_LAN6 = "172.28.61", "fd42:61::"


def read_corpus(path=CORPUS, lan4=DEFAULT_LAN4, lan6=DEFAULT_LAN6):
    return fill_placeholders(load_yaml(path), {"@LAN4_RE@": re.escape(lan4), "@LAN4@": lan4, "@LAN6@": lan6})


def load(args):
    args.platform = args.platform or f"linux-{args.build}{'-strict' if args.strict else ''}"
    return read_corpus(args.cases, args.lan4, args.lan6)


def case_refs(case, corpus):
    """The refs of a case on each of its builds (a ref may be {igd1: .., igd2: ..})."""
    builds = corpus.get("builds", {})
    return sorted({resolve_build(case.get("ref", ""), corpus, build) for build in case_builds(case, builds)})


def report_sections(corpus):
    """The sections of the report: every case is UPnP, and its description cites its refs."""
    return status_sections(corpus, lambda _case: "upnp",
                           lambda case: f"{case.get('description', '')} ({'; '.join(case_refs(case, corpus))})")


CASE_NAME = re.compile(r"[a-z0-9]+-\d+(\.\d+)*-(must|should|may|impl)-[a-z0-9-]+")


def validate(corpus):
    """The corpus shape: unique names, a ref whose spec id is in `specs`, valid builds, families and steps."""
    specs = set(corpus.get("specs", []))
    builds = corpus.get("builds", {})
    cases = flatten_cases(corpus)
    names = [case.get("name") for case in cases]
    assert cases and all(names) and len(names) == len(set(names)), "case names must be present and unique"
    for case in cases:
        where = case["name"]
        assert CASE_NAME.fullmatch(where), f"{where}: not <doc>-<section>-<level>-<what>"
        assert set(case_builds(case, builds)) <= set(builds), f"{where}: unknown build"
        for ref in case_refs(case, corpus):
            assert isinstance(ref, str) and ref.split(" ", 1)[0] in specs, (
                f"{where}: ref {ref!r} cites no spec of the corpus's specs list")
            assert " §" in ref, f"{where}: ref {ref!r} names no section"
        case_families(case)
        assert case.get("steps"), f"{where}: no steps"
        for step in case["steps"] + case.get("cleanup", []):
            assert step.get("kind") in ("ssdp", "ssdp-listen", "http", "soap", "subscribe", "notify-wait",
                                        "restart", "upnp-lease", "wait"), f"{where}: unknown step kind {step.get('kind')}"
        assert set(case.get("requires", [])) <= {"restart", "lease-file", "strict", "second-client",
                                                 "remote-host-name"}, f"{where}: unknown requires"
        assert case.get("strict_path", True) is True, f"{where}: strict_path is true or absent"
        assert not ("strict_path" in case and "strict" in case.get("requires", [])), (
            f"{where}: requires: [strict] already runs on the strict build")
        # ssdp_wait cuts a count: 0 step to SSDP_QUIET without --strict: only the strict build waits in full
        assert on_strict_build(case) or not any(
            step.get("kind") == "ssdp" and step.get("expect", {}).get("count") == 0 for step in case["steps"]), (
            f"{where}: an ssdp step that expects no reply needs strict_path")
    return len(cases)


def on_strict_build(case):
    """A case of the --strict run: a check of UPNP_STRICT only, or a request on a path UPNP_STRICT changes."""
    return "strict" in case.get("requires", []) or case.get("strict_path", False)


def build_variables(corpus, args):
    build = corpus["builds"][args.build]
    uuid = corpus["uuid"]
    variables = {"router": args.router, "client": args.client_address, "family": args.family, "build": args.build,
                 "strict": args.strict,
                 "http_port": UPNP_HTTP_PORT, "uuid": uuid, "udn": f"uuid:{uuid}", "services": build["services"],
                 "router_call_dir": args.router_call_dir,
                 "location": f"http://{host_literal(args.router)}:{UPNP_HTTP_PORT}/rootDesc.xml"}
    variables.update(build.get("variables", {}))
    if args.second_client:
        variables["client2"] = args.second_client
    if args.remote_host_name:
        variables["remote_host_name"] = args.remote_host_name
    if args.interface:
        variables["ifindex"] = socket.if_nametoindex(args.interface)
    return variables


def run_case(case, variables, lease):
    resources = []
    try:
        run_protocol_sequence(None, None, {"name": case["name"], "variables": dict(variables, _resources=resources),
                                           "request": {"steps": case["steps"], "cleanup": case.get("cleanup", [])}},
                              lease=lease)
    finally:
        for resource in resources:
            resource.close()


def selected_cases(corpus, args):
    """The cases of this build and family (resolved for them), in corpus order. A --strict run has only the
    cases UPNP_STRICT can change: the others give the same result as the run without it. --restart-cases
    keeps the cases that restart the daemon (only) or the others (skip)."""
    def resolve(case):
        resolved = resolve_build(resolve_variant(case, ("ipv4", "ipv6"), args.family), corpus, args.build)
        return dict(resolved, protocol="upnp")
    cases = select_build_cases(corpus, args, resolve)
    if args.strict and not args.all_cases:
        cases = [case for case in cases if on_strict_build(case)]
    if args.restart_cases:
        restarts = args.restart_cases == "only"
        cases = [case for case in cases if ("restart" in case.get("requires", [])) == restarts]
    return cases


def missing_requirement(args):
    def reason(case, _outcomes):
        if "second-client" in case.get("requires", []) and not args.second_client:
            return "requires a second LAN address (--second-client)"
        if "strict" in case.get("requires", []) and not args.strict:
            return "requires a build with UPNP_STRICT (configure --strict)"
        if "restart" in case.get("requires", []) and not args.router_call_dir:
            return "requires the driver's daemon restart (--router-call-dir)"
        if "lease-file" in case.get("requires", []) and not (args.lease_file or args.lease_file_call):
            return "requires the daemon's lease file (--lease-file or --lease-file-call)"
        if "remote-host-name" in case.get("requires", []) and not args.remote_host_name:
            return "requires a host name the router resolves to 198.51.100.2 and 2001:db8::2 (--remote-host-name)"
        return None
    return reason


def write_report(corpus, results_path, args):
    """The -strict columns have only the cases of the strict build: a result an older run left for
    another case is dropped."""
    strict = ({f"upnp/{case['name']}" for case in flatten_cases(corpus) if on_strict_build(case)}
              if (args.platform or "").endswith("-strict") and not args.all_cases else None)  # no --platform with --render-status
    write_driver_status(results_path, args, TITLE, SUITE, report_sections(corpus), platform_cases=strict,
                        runs=[run[0] for run in upnp_runs(corpus, strict=True)])


def self_test(corpus):
    count = validate(corpus)
    print_build_runs(corpus, count)
    strict = [case for case in flatten_cases(corpus) if on_strict_build(case)]
    assert strict, "no case runs on the strict build"
    print(f"PASS the strict build runs {len(strict)} of {count} cases (requires: [strict] or strict_path)")
    bad = {"specs": ["UDA-1.1"], "builds": {"igd1": {}}, "sections": [{"name": "S", "cases": [
        {"name": "igd9-1-must-x", "ref": "IGD9 §1", "steps": [{"kind": "http"}]}]}]}
    try:
        validate(bad)
        raise AssertionError("a ref to a spec outside `specs` must be rejected")
    except AssertionError as error:
        assert "cites no spec" in str(error), error
    bad["sections"][0]["cases"][0]["name"] = "x"
    try:
        validate(bad)
        raise AssertionError("a case name without doc, section and level must be rejected")
    except AssertionError as error:
        assert "not <doc>" in str(error), error
    bad["sections"][0]["cases"][0].update(name="uda11-1-must-x", ref="UDA-1.1 §1",
                                          steps=[{"kind": "ssdp", "expect": {"count": 0}}])
    try:
        validate(bad)
        raise AssertionError("an ssdp step that expects no reply without strict_path must be rejected")
    except AssertionError as error:
        assert "needs strict_path" in str(error), error
    check_report_columns(lambda path, args: write_report(corpus, path, args), flatten_cases(corpus)[0], "upnp",
                         ("linux-igd2", "freebsd-igd2"))
    moved = str(read_corpus(lan4="172.28.9", lan6="2001:db8:1:9::"))
    assert "@LAN" not in moved and DEFAULT_LAN4 not in moved and DEFAULT_LAN6 not in moved, "a corpus address is not filled"
    assert re.escape("172.28.9").replace("\\", "\\\\") in moved, "the addresses in regular expressions are not filled"
    print("PASS the addresses of a fixture slot fill the corpus")


def run_selected(corpus, args, cases):
    variables = build_variables(corpus, args)
    lease = LeaseSource(files=args.lease_file, call_dir=args.router_call_dir if args.lease_file_call else None)
    if args.second_client:
        prefix = "/64" if ":" in args.second_client else "/24"
        subprocess.run(["ip", "address", "add", args.second_client + prefix, "dev", args.interface,
                        # deprecated: only a step that binds it uses it, not the default source of the runner
                        *(["nodad", "preferred_lft", "0"] if ":" in args.second_client else [])],
                       check=True, timeout=ROUTER_CALL_TIMEOUT)
    outcomes = run_cases(cases, lambda case: run_case(case, variables, lease), skip=missing_requirement(args),
                         failures=(Exception,), timestamps=True)
    if args.results:
        write_results_tsv(args.results, args.family, cases, outcomes)
    return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_corpus_arguments(parser, CORPUS, "print the cases of --build and --family")
    parser.add_argument("--router", default="172.28.61.1", help="the daemon's LAN address of --family")
    parser.add_argument("--client-address", default="172.28.61.2", help="this client's LAN address of --family")
    parser.add_argument("--second-client", help="a second LAN address of --interface, added by this runner")
    parser.add_argument("--interface", help="the LAN interface (the IPv6 multicast scope)")
    parser.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4")
    parser.add_argument("--build", default="igd2", help="the daemon build: igd1, igd2, igd1-light or igd2-desc-v1")
    parser.add_argument("--strict", action="store_true", help="the daemon was built with configure --strict")
    parser.add_argument("--all-cases", action="store_true",
                        help="with --strict, run every case, not only the strict-path ones: a result that differs "
                             "from the run without --strict shows a case that misses strict_path")
    parser.add_argument("--lan4", default=DEFAULT_LAN4, help="the first three octets of the LAN of this fixture")
    parser.add_argument("--lan6", default=DEFAULT_LAN6, help='the LAN /64 of this fixture, ending in "::"')
    parser.add_argument("--case", action="append")
    parser.add_argument("--router-call-dir", help="the directory the driver watches, for a daemon restart")
    parser.add_argument("--restart-cases", choices=("only", "skip"),
                        help="only the cases that restart the daemon (requires: [restart]), or only the others: "
                             "the driver runs the others of both families at once")
    parser.add_argument("--lease-file", help="the daemon's lease_file, shared by the driver")
    parser.add_argument("--lease-file-call", action="store_true",
                        help="ask the driver for the daemon's lease files (router_call lease-file; a VM router)")
    parser.add_argument("--remote-host-name", help="a host name the router resolves to 198.51.100.2 and 2001:db8::2")
    parser.add_argument("--results", help="write the outcomes of the run to this file, for --write-status")
    add_status_arguments(parser, os.path.dirname(os.path.abspath(__file__)), SUITE, platform=None)
    parser.add_argument("--list-runs", action="store_true",
                        help="print the runs of the drivers: run, configure options, conf lines, runner arguments")
    return run_driver_suite(parser, load, write_report, self_test, selected_cases, validate, run_selected,
                            empty_case_ok=True, runs=lambda corpus: upnp_runs(corpus, strict=True))


if __name__ == "__main__":
    raise SystemExit(main())
