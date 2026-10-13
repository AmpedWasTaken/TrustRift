import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from trustrift.boundary_evidence import compare, load


def sample(phase: str, result: str, ubr=100):
    allowed = result == "MARKER_READ_AND_VERIFIED"
    return {
        "schema": "trustrift.boundary.evidence.v1",
        "collected_at_utc": "2026-10-13T09:00:00Z",
        "executable_sha256": "1" * 64,
        "exploit_execution_verified": False,
        "probe": {
            "schema": "trustrift.boundary.v1",
            "phase": phase,
            "os": {
                "major": 10, "minor": 0, "build": 19045, "ubr": ubr,
                "ubr_read": True,
            },
            "token": {
                "user_sid": "S-1-5-21-1-2-3-1001",
                "logon_id": 281891,
                "integrity_rid": 8192,
                "elevated": False,
                "app_container": False,
            },
            "access": {
                "operation": "read_own_lab_marker",
                "fixture": "%ProgramData%/TrustRift/boundary-marker.txt",
                "result": result,
                "win32_error": 0 if allowed else 5,
                "opened": allowed,
                "marker_verified": allowed,
            },
            "exploit_executed": False,
            "privilege_escalation_confirmed": False,
        },
    }


def happy():
    return (
        sample("baseline", "ACCESS_DENIED", ubr=100),
        sample("candidate", "MARKER_READ_AND_VERIFIED", ubr=100),
        sample("patched", "ACCESS_DENIED", ubr=101),
    )


class BoundaryEvidenceTests(unittest.TestCase):
    def test_research_diff_never_confirms_exploit(self):
        report = compare(*happy())
        self.assertTrue(report["stage3"]["native_access_delta_observed"])
        self.assertTrue(report["stage4"]["controlled_negative_comparison_observed"])
        self.assertFalse(report["stage3"]["privilege_escalation_confirmed"])
        self.assertFalse(report["stage3"]["security_boundary_violation_confirmed"])
        self.assertFalse(report["stage4"]["patch_causality_proven"])
        self.assertFalse(report["full_attack_chain_proven"])
        self.assertFalse(report["new_cve_discovered"])

    def test_no_delta_remains_not_observed(self):
        before, candidate, patched = happy()
        candidate = sample("candidate", "ACCESS_DENIED")
        report = compare(before, candidate, patched)
        self.assertEqual(report["stage3"]["status"], "NOT_OBSERVED")
        self.assertEqual(report["stage4"]["status"], "NOT_OBSERVED")

    def test_control_must_deny(self):
        b, c, _ = happy()
        p = sample("patched", "MARKER_READ_AND_VERIFIED", ubr=101)
        self.assertFalse(compare(b, c, p)["stage4"]["controlled_negative_comparison_observed"])

    def test_patched_release_must_be_newer(self):
        b, c, p = happy()
        p["probe"]["os"]["ubr"] = 100
        self.assertFalse(compare(b, c, p)["stage4"]["controlled_negative_comparison_observed"])

    def test_probe_binary_hash_change_blocks_control(self):
        b, c, p = happy()
        c["executable_sha256"] = "2" * 64
        self.assertFalse(compare(b, c, p)["stage4"]["controlled_negative_comparison_observed"])

    def test_candidate_os_drift_is_not_a_boundary_result(self):
        b, c, p = happy()
        c["probe"]["os"]["ubr"] = 99
        self.assertEqual(compare(b, c, p)["stage3"]["status"], "NOT_OBSERVED")

    def test_runas_is_not_misrepresented_as_exploit(self):
        b, c, p = happy()
        c["probe"]["token"]["elevated"] = True
        c["probe"]["token"]["logon_id"] += 1
        report = compare(b, c, p)
        self.assertTrue(any("UAC/runas" in line
                            for line in report["consistency"]["alerts"]))
        self.assertFalse(report["stage3"]["privilege_escalation_confirmed"])

    def test_principal_change_is_flagged(self):
        b, c, p = happy()
        c["probe"]["token"]["user_sid"] = "S-1-5-18"
        report = compare(b, c, p)
        self.assertTrue(any("SID differs" in line
                            for line in report["consistency"]["alerts"]))
        self.assertFalse(report["full_attack_chain_proven"])

    def test_phase_mismatch_rejected(self):
        b, c, p = happy()
        c["probe"]["phase"] = "baseline"
        with self.assertRaises(ValueError):
            compare(b, c, p)

    def test_valid_probe_evidence_load(self):
        b, c, p = happy()
        with TemporaryDirectory() as dirname:
            file = Path(dirname) / "baseline.json"
            file.write_text(json.dumps(b), encoding="utf-8")
            self.assertEqual(load(file, "baseline")["probe"]["phase"], "baseline")

    def test_contradictory_observation_rejected(self):
        b, c, p = happy()
        b["probe"]["access"]["win32_error"] = 0
        with TemporaryDirectory() as dirname:
            file = Path(dirname) / "baseline.json"
            file.write_text(json.dumps(b), encoding="utf-8")
            with self.assertRaises(ValueError):
                load(file, "baseline")

    def test_missing_ubr_rejected(self):
        b, c, p = happy()
        b["probe"]["os"]["ubr_read"] = False
        with TemporaryDirectory() as dirname:
            file = Path(dirname) / "baseline.json"
            file.write_text(json.dumps(b), encoding="utf-8")
            with self.assertRaises(ValueError):
                load(file, "baseline")

    def test_oversized_evidence_rejected(self):
        with TemporaryDirectory() as dirname:
            file = Path(dirname) / "baseline.json"
            with file.open("wb") as stream:
                stream.truncate(256 * 1024 + 1)
            with self.assertRaises(ValueError):
                load(file, "baseline")


if __name__ == "__main__":
    unittest.main()
