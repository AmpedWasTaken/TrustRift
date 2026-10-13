import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.v8_source_audit import FIXES, audit


class V8SourceAuditTests(unittest.TestCase):
    def test_both_fixes_have_upstream_regressions(self):
        self.assertIn("CVE-2026-85046", FIXES)
        self.assertIn("CVE-2026-87491", FIXES)
        self.assertTrue(all(
            any(p.startswith("test/") for p in f["expected_paths"])
            for f in FIXES.values()
        ))

    def test_nonexistent_checkout_rejected(self):
        with self.assertRaises(ValueError):
            audit(Path("/nonexistent/v8/source/checkout"))

    @patch("tools.v8_source_audit.git")
    def test_matching_commit_provenance_never_claims_exploit(self, git):
        cve = "CVE-2026-87491"
        spec = FIXES[cve]
        git.side_effect = [
            "true", spec["commit"],
            "\n".join(spec["expected_paths"]),
            "[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin",
        ]
        with TemporaryDirectory() as tmp:
            result = audit(Path(tmp), {cve: spec})
        self.assertTrue(result["all_patches_verified"])
        self.assertFalse(result["exploit_reproduction"])
        self.assertFalse(result["commits"][cve]["reproduced"])

    @patch("tools.v8_source_audit.git")
    def test_missing_regression_rejected(self, git):
        spec = FIXES["CVE-2026-87491"]
        git.side_effect = [
            "true", spec["commit"],
            "src/builtins/wasm.tq",
            "A V8 commit",
        ]
        with TemporaryDirectory() as tmp:
            result = audit(Path(tmp), {"CVE-2026-87491": spec})
        self.assertFalse(result["all_patches_verified"])

    @patch("tools.v8_source_audit.git")
    def test_wrong_commit_identity_rejected(self, git):
        spec = FIXES["CVE-2026-85046"]
        git.side_effect = [
            "true", "0" * 40,
            "\n".join(spec["expected_paths"]),
            "Example",
        ]
        with TemporaryDirectory() as tmp:
            result = audit(Path(tmp), {"CVE-2026-85046": spec})
        self.assertFalse(result["all_patches_verified"])


if __name__ == "__main__":
    unittest.main()
