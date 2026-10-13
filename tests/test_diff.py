import copy
from pathlib import Path
import json
import unittest
from trustrift.diff import compare


def source():
    p = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_inventory.json"
    return json.loads(p.read_text(encoding="utf-8"))


class DiffTests(unittest.TestCase):
    def test_identical_snapshots_differ_not(self):
        a = source()
        result = compare(a, copy.deepcopy(a))
        self.assertEqual(result["differences_count"], 0)
        self.assertFalse(result["exploit_proven"])

    def test_service_account_delta_is_observed_not_exploitation(self):
        a = source()
        b = copy.deepcopy(a)
        b["services"][0]["account"] = "NT AUTHORITY\\LocalService"
        result = compare(a, b)
        self.assertEqual(result["differences_count"], 1)
        self.assertEqual(result["differences"][0]["section"], "services")
        self.assertFalse(result["patch_proven"])

    def test_removed_com_class(self):
        a = source()
        b = copy.deepcopy(a)
        b["classes"].pop()
        result = compare(a, b)
        self.assertTrue(any(x["section"] == "clsids" for x in result["differences"]))

    def test_truncated_source_does_not_overclaim(self):
        a = source()
        b = copy.deepcopy(a)
        b["truncated"] = True
        result = compare(a, b)
        self.assertTrue(result["source_incomplete"])
        self.assertFalse(result["patch_proven"])


if __name__ == "__main__":
    unittest.main()
