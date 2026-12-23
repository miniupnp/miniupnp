import unittest

from lib_test import CorpusError, machine_groups, machine_plans, resolve_machines


class MachineTest(unittest.TestCase):
    def setUp(self):
        self.default = {
            "caller": {"interfaces": {"lan": {"addresses": ["LAN.2"]}}},
            "router": {"interfaces": {"wan": {"addresses": ["WAN.1"]}, "lan": {"addresses": ["LAN.1"]}}},
            "endpoint": {"interfaces": {"wan": {"addresses": ["WAN.2"]}}},
        }

    def test_groups_keep_case_order(self):
        cases = [{}, {"machines": "other"}, {}]
        resolve_machines({"machines": {"default": self.default, "other": {"extends": "default"}}}, cases)
        groups = list(machine_groups(cases))
        self.assertEqual([name for name, plan, group in groups], ["default", "other"])
        self.assertEqual(groups[0][2], [cases[0], cases[2]])
        self.assertEqual(groups[1][1], ",".join(cases[1]["machine_plan"]))

    def test_a_step_from_another_caller_needs_two_callers(self):
        two = {"extends": "default", "caller": {"interfaces": {"lan": {"addresses": ["LAN.2", "LAN.3"]}}}}
        corpus = {"machines": {"default": self.default, "two": two}}
        resolve_machines(corpus, [{"machines": "two", "request": {"steps": [{"from": "second-client"}]}}])
        for case in ({"request": {"steps": [{"from": "second-client"}]}}, {"cleanup": [{"from": "second-client"}]}):
            with self.subTest(case=case), self.assertRaisesRegex(CorpusError, "another caller"):
                resolve_machines(corpus, [case])

    def test_replace_one_link(self):
        addresses = ["LAN.253", "LAN.1"]
        child = {"extends": "base", "router": {"interfaces": {"lan": {"addresses": addresses}}}}
        plans = machine_plans({"child": child, "base": {"extends": "default"}, "default": self.default})
        self.assertEqual(plans["child"], ["caller:lan:LAN.2", "router:lan:LAN.253",
                                          "router:lan:LAN.1", "router:wan:WAN.1", "endpoint:wan:WAN.2"])
        self.assertEqual(plans["default"][1], "router:lan:LAN.1")

    def test_invalid_configuration(self):
        for spec in ({}, {"extends": "missing"}, {"extends": "bad"}, {"extends": "default", "extra": {}},
                     {"extends": "default", "router": {"interfaces": {"eth0": {}}}}):
            with self.subTest(spec=spec), self.assertRaises(CorpusError):
                machine_plans({"default": self.default, "bad": spec})

    def test_invalid_addresses(self):
        for addresses in ([], "LAN.1", ["192.0.2.1"], ["WAN.1"], ["LAN.255"],
                          [{"address": "LAN.1"}]):
            self.default["router"]["interfaces"]["lan"]["addresses"] = addresses
            with self.subTest(addresses=addresses), self.assertRaises(CorpusError):
                machine_plans({"default": self.default})
