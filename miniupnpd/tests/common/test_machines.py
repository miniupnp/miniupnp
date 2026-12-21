import unittest

from lib_test import CorpusError, machine_plans


class MachineTest(unittest.TestCase):
    def setUp(self):
        self.default = {
            "caller": {"interfaces": {"lan": {"addresses": ["LAN.2"]}}},
            "router": {"interfaces": {"wan": {"addresses": ["WAN.1"]}, "lan": {"addresses": ["LAN.1"]}}},
            "endpoint": {"interfaces": {"wan": {"addresses": ["WAN.2"]}}},
        }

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
