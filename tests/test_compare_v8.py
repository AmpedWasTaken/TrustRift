import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
from unittest.mock import patch
import unittest

from tools.compare_v8 import compare, run_d8


class CompareTests(unittest.TestCase):
    def test_expected_difference(self):
        self.assertEqual(compare({"observation": "INVARIANT_VIOLATED"},
                                 {"observation": "INVARIANT_HELD"}),
                         "EXPECTED_VULNERABLE_VS_PATCHED_DIFFERENCE_OBSERVED")

    def test_same_result_no_claim(self):
        self.assertEqual(compare({"observation": "INVARIANT_HELD"},
                                 {"observation": "INVARIANT_HELD"}), "NOT_CONFIRMED")

    def test_timeout_no_claim(self):
        self.assertEqual(compare({"observation": "TIMEOUT"},
                                 {"observation": "INVARIANT_HELD"}), "NOT_CONFIRMED")

    def test_missing_executable(self):
        with self.assertRaises(ValueError):
            run_d8("/nonexistent/attack-chain2/d8")

    @patch("tools.compare_v8.subprocess.run")
    def test_real_process_output_classified(self, mock):
        mock.return_value = subprocess.CompletedProcess(
            ["d8"], 0, "ATTACK_CHAIN2_V8_RESULT=INVARIANT_VIOLATED\n", "")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "d8.exe"
            path.write_bytes(b"test stand-in; process mocked")
            result = run_d8(str(path))
            self.assertEqual(result["observation"], "INVARIANT_VIOLATED")
            self.assertEqual(result["sha256"],
                             hashlib.sha256(path.read_bytes()).hexdigest())

    @patch("tools.compare_v8.subprocess.run")
    def test_failed_process_not_successful(self, mock):
        mock.return_value = subprocess.CompletedProcess(
            ["d8"], 1, "ATTACK_CHAIN2_V8_RESULT=INVARIANT_VIOLATED\n", "error")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "d8.exe"
            path.write_bytes(b"mock")
            self.assertEqual(run_d8(str(path))["observation"], "INCONCLUSIVE")

    @patch("tools.compare_v8.subprocess.run")
    def test_duplicate_markers_rejected(self, mock):
        mock.return_value = subprocess.CompletedProcess(
            ["d8"], 0, "ATTACK_CHAIN2_V8_RESULT=INVARIANT_VIOLATED\nATTACK_CHAIN2_V8_RESULT=INVARIANT_HELD\n", "")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "d8.exe"
            path.write_bytes(b"mock")
            self.assertEqual(run_d8(str(path))["observation"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
