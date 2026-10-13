import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from trustrift.analyzer import analyze, load_inventory


def fixture():
    p = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_inventory.json"
    return json.loads(p.read_text(encoding="utf-8"))


class BoundaryGraphTests(unittest.TestCase):
    def test_fixture_schema(self):
        self.assertEqual(fixture()["schema"], "trustrift.inventory.v1")

    def test_com_to_service_linkage_is_real_but_not_a_vulnerability(self):
        report = analyze(fixture())
        self.assertEqual(report["total_candidates"], 2)
        candidate = report["candidates"][0]
        self.assertEqual(candidate["service_name"], "DemoPrivilegeService")
        self.assertEqual(candidate["declared_identity_class"], "LOCAL_SYSTEM")
        self.assertTrue(candidate["service_registration_resolved"])
        self.assertFalse(candidate["observed_authorization_bypass"])
        self.assertFalse(candidate["observed_privilege_escalation"])
        self.assertFalse(candidate["four_stage_attack_chain_proven"])
        self.assertFalse(report["any_attack_chain_proven"])

    def test_only_known_clsid_appid_edges(self):
        data = fixture()
        data["classes"][0]["appid"] = "{UNLINKED}"
        a = analyze(data)
        self.assertEqual(a["candidates"][0]["clsid_count"], 1)

    def test_service_account_is_not_inferred_from_appid_runas(self):
        data = fixture()
        data["appids"][0]["run_as"] = "NT AUTHORITY\\SYSTEM"
        data["services"][0]["account"] = "NT AUTHORITY\\LocalService"
        a = analyze(data)
        self.assertEqual(a["candidates"][0]["declared_identity_class"], "LOCAL_SERVICE")

    def test_missing_service_is_not_asserted_as_system(self):
        data = fixture()
        data["services"] = []
        a = analyze(data)
        service_candidate = next(x for x in a["candidates"] if x["service_name"])
        self.assertEqual(service_candidate["declared_identity_class"],
                         "UNKNOWN_OR_INTERACTIVE")
        self.assertFalse(service_candidate["service_registration_resolved"])

    def test_analyzer_does_not_activate_com_or_access_network(self):
        data = fixture()
        a = analyze(data)
        self.assertEqual(a["source_type"], "windows_registry_and_service_metadata")
        self.assertFalse(a["any_cve_reproduced"])

    def test_report_limit(self):
        self.assertEqual(len(analyze(fixture(), limit=1)["candidates"]), 1)
        self.assertTrue(analyze(fixture(), limit=1)["candidate_results_truncated"])

    def test_limit_rejects_nonsense(self):
        with self.assertRaises(ValueError):
            analyze(fixture(), limit=0)
        with self.assertRaises(ValueError):
            analyze(fixture(), limit=201)

    def test_loading_valid_fixture(self):
        p = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_inventory.json"
        self.assertEqual(load_inventory(p)["schema"], "trustrift.inventory.v1")

    def test_invalid_inventory_rejected(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "bad.json"
            p.write_text('{"schema":"wrong","classes":[],"appids":[],"services":[]}',
                         encoding="utf-8")
            with self.assertRaises(ValueError):
                load_inventory(p)

    def test_untrusted_large_input_rejected(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "huge.json"
            with p.open("wb") as fh:
                fh.truncate(12 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                load_inventory(p)

    def test_malformed_item_rejected(self):
        data = fixture()
        data["classes"].append(123)
        with self.assertRaises(ValueError):
            analyze(data)


if __name__ == "__main__":
    unittest.main()
