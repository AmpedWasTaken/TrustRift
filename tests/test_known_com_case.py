import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from trustrift.known_com_case import (
    analyze, FIXED_UBR, EXPECTED_CLSID, SCHEMA, CVE,
)


def evidence(build=26200, ubr=9168, missing=False, under_programdata=True):
    return {
        "schema": SCHEMA,
        "cve": CVE,
        "os": {"major": 10, "minor": 0, "build": build, "ubr": ubr},
        "registration": {
            "native_registry_view": "64",
            "clsid": EXPECTED_CLSID,
            "clsid_registered": True,
            "inproc_server_registered": True,
            "server_path_specified": True,
            "registered_dll_missing": missing,
            "registered_path_under_programdata": under_programdata,
        },
    }


class KnownComCveTests(unittest.TestCase):
    def test_vendor_release_baselines_are_explicit(self):
        self.assertEqual(FIXED_UBR[(10, 0, 19045)], 7663)
        self.assertEqual(FIXED_UBR[(10, 0, 26100)], 9168)
        self.assertEqual(FIXED_UBR[(10, 0, 26200)], 9168)
        self.assertEqual(FIXED_UBR[(10, 0, 28000)], 2704)

    def test_published_fixed_build(self):
        actual = analyze(evidence())
        self.assertEqual(actual["version_evidence"],
                         "AT_OR_ABOVE_VENDOR_PUBLISHED_FIXED_VERSION")
        self.assertFalse(actual["privilege_escalation_proven"])
        self.assertFalse(actual["new_cve_discovered"])

    def test_historical_pattern_requires_both_features(self):
        result = analyze(evidence(ubr=8894, missing=True))
        self.assertEqual(result["registry_evidence"],
                         "REPORTED_STATIC_PATTERN_OBSERVED")
        self.assertEqual(result["investigation_priority"],
                         "VERIFY_MICROSOFT_UPDATE_STATUS")
        self.assertFalse(result["affected_host_proven"])

    def test_no_path_under_programdata_no_pattern(self):
        result = analyze(evidence(ubr=8894, missing=True, under_programdata=False))
        self.assertEqual(result["registry_evidence"],
                         "REPORTED_STATIC_PATTERN_NOT_OBSERVED")
        self.assertFalse(result["four_step_chain_proven"])

    def test_mapped_but_missing_update_revision(self):
        result = analyze(evidence(ubr=None))
        self.assertEqual(result["version_evidence"], "BUILD_REVISION_MISSING")

    def test_unknown_windows_release_unmapped(self):
        result = analyze(evidence(build=22000, ubr=100))
        self.assertEqual(result["version_evidence"], "RELEASE_NOT_MAPPED")
        self.assertIsNone(result["fixed_version_reference"])

    def test_unregistered_class(self):
        sample = evidence()
        sample["registration"]["clsid_registered"] = False
        self.assertEqual(analyze(sample)["registry_evidence"],
                         "REGISTRATION_NOT_PRESENT")

    def test_missing_path_status_insufficient(self):
        sample = evidence()
        sample["registration"]["registered_dll_missing"] = None
        self.assertEqual(analyze(sample)["registry_evidence"],
                         "INSUFFICIENT_REGISTRY_EVIDENCE")

    def test_false_literal_string_cannot_look_like_boolean(self):
        sample = evidence()
        sample["registration"]["registered_dll_missing"] = "false"
        with self.assertRaises(ValueError):
            analyze(sample)

    def test_incorrect_identifier_rejected(self):
        sample = evidence()
        sample["registration"]["clsid"] = "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
        with self.assertRaises(ValueError):
            analyze(sample)

    def test_wrong_cve_rejected(self):
        sample = evidence()
        sample["cve"] = "CVE-2026-00000"
        with self.assertRaises(ValueError):
            analyze(sample)

    def test_invalid_ubr_rejected(self):
        sample = evidence(ubr=-1)
        with self.assertRaises(ValueError):
            analyze(sample)

    def test_fully_synthetic_record_never_proves_exploit(self):
        sample = evidence(ubr=1, missing=True)
        sample["exploit_executed"] = True
        sample["privilege_escalation_observed"] = True
        result = analyze(sample)
        self.assertFalse(result["exploit_run"])
        self.assertFalse(result["privilege_escalation_proven"])

    def test_fixture_is_synthetic_only(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_crossdevice_case.json"
        data = json.loads(fixture.read_text(encoding="utf-8"))
        self.assertTrue(data["synthetic_fixture"])
        self.assertEqual(analyze(data)["case_id"], CVE)

    def test_bad_registration_type_rejected(self):
        sample = evidence()
        sample["registration"] = []
        with self.assertRaises(ValueError):
            analyze(sample)


if __name__ == "__main__":
    unittest.main()
