import unittest
from tools.windows_build_audit import assess, from_evidence


class WindowsCveBuildBaselineTests(unittest.TestCase):
    def test_old_19045_revision(self):
        x = assess(10, 0, 19045, 7724)
        self.assertEqual(x["classification"], "BELOW_PUBLISHED_FIXED_BASELINE")
        self.assertFalse(x["actual_kernel_exploit_executed"])

    def test_at_fixed_baseline(self):
        x = assess(10, 0, 19045, 7725)
        self.assertEqual(x["classification"], "AT_OR_ABOVE_PUBLISHED_FIXED_BASELINE")

    def test_above_fixed_baseline(self):
        x = assess(10, 0, 19045, 7726)
        self.assertEqual(x["classification"], "AT_OR_ABOVE_PUBLISHED_FIXED_BASELINE")

    def test_server_2019_boundary(self):
        self.assertEqual(
            assess(10, 0, 17763, 9245)["classification"],
            "AT_OR_ABOVE_PUBLISHED_FIXED_BASELINE",
        )

    def test_server_2012_r2_boundary(self):
        self.assertEqual(
            assess(6, 3, 9600, 23398)["classification"],
            "AT_OR_ABOVE_PUBLISHED_FIXED_BASELINE",
        )

    def test_actor_targeted_but_unmapped_windows11(self):
        result = assess(10, 0, 22000, 1000)
        self.assertEqual(result["classification"], "UNMAPPED_BUILD")
        self.assertIsNone(result["baseline"])

    def test_cannot_claim_actual_elevation(self):
        x = assess(10, 0, 19044, 1)
        self.assertFalse(x["actual_privilege_escalation_observed"])

    def test_json_evidence_parse(self):
        result = from_evidence({"os_version": {
            "major": 10, "minor": 0, "build": 20348, "ubr": 5622,
        }})
        self.assertEqual(result["classification"], "AT_OR_ABOVE_PUBLISHED_FIXED_BASELINE")

    def test_missing_ubr_is_inconclusive_input(self):
        with self.assertRaises(ValueError):
            from_evidence({"os_version": {
                "major": 10, "minor": 0, "build": 20348, "ubr": None,
            }})

    def test_negative_build_rejected(self):
        with self.assertRaises(ValueError):
            assess(10, 0, -19045, 7)


if __name__ == "__main__":
    unittest.main()
