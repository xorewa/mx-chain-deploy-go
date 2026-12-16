"""Admitted A1 reserve equality and sibling sweep."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a1_tariff_check", HERE / "a1-tariff-check.py")
tariffs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tariffs)


class TariffCheck(unittest.TestCase):
    def inputs(self):
        return ((HERE / "templates/lifecycle.toml").read_bytes(),
                (HERE / "testdata/op01-a1/selected-profile.json").read_bytes())

    def test_admitted_config_and_profile(self):
        self.assertTrue(tariffs.check(*self.inputs()))

    def test_a1_and_sibling_mutants_refuse(self):
        config, profile = self.inputs()
        for old, new in ((b"IssuerAdmissionGas = 185000000", b"IssuerAdmissionGas = 159765600"),
                         (b"IntentGas = 351000000", b"IntentGas = 104173600"),
                         (b"AuthorityInstallationGas = 194936000", b"AuthorityInstallationGas = 1"),
                         (b"AdmissionWithdrawalGas = 161289600", b"AdmissionWithdrawalGas = 1")):
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "reserve differs"):
                tariffs.check(config.replace(old, new), profile)
        changed = json.loads(profile)
        changed["lifecycle"]["gasReserveByStep"]["admit"] = "159765600"
        with self.assertRaisesRegex(ValueError, "profile reserve differs"):
            tariffs.check(config, json.dumps(changed).encode())


if __name__ == "__main__":
    unittest.main()
