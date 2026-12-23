#!/usr/bin/env python3
"""address_plan.py NAME: the addresses of fixture NAME in address-plan.yaml as shell assignments, for
eval (LAN4=... LAN6=... WAN4=... WAN6=...). The values of the slot plan keep "{slot}"."""
import os
import sys

from lib_test import load_yaml

VARIABLES = {"lan4": "LAN4", "lan6": "LAN6", "wan4": "WAN4", "wan6": "WAN6", "reserved_wan4": "RESERVED_WAN4",
             "second_lan4": "SECOND_LAN4", "second_lan6": "SECOND_LAN6"}


def main(name):
    plan = load_yaml(os.path.join(os.path.dirname(os.path.abspath(__file__)), "address-plan.yaml"))[name]
    print(" ".join(f"{VARIABLES[key]}={value}" for key, value in plan.items()))


if __name__ == "__main__":
    main(*sys.argv[1:])
