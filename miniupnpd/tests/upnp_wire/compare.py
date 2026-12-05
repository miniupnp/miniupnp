"""upnp-wire: the UPnP IGD protocol suite on Docker (run-docker.sh), the runs of
UPNP_WIRE_BUILDS (default igd2 and igd1-light), each also built with --strict, for
../common/tools/compare_daemon_branches.py (the interface is in ../common/tools/suite_compare.py)."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'common' / 'tools'))

from suite_compare import run_build_driver  # noqa: E402

SUITE = 'upnp-wire'
TITLE = 'UPnP wire'
CORPUS = 'upnp-wire-cases.yaml'
PLATFORMS = ('linux',)


def run(label, tree, output, args):
    return run_build_driver(HERE, label, tree, output, args, 'run-docker.sh', CORPUS, 'UPNP_WIRE')
