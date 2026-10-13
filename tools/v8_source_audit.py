"""Verify real upstream V8 fixing commits from a local V8 Git checkout.

Checks commit identities and changed file paths, not exploitability. No
downloads or execution of historical binaries.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

FIXES = {
    "CVE-2026-85046": {
        "commit": "e0562d87ad9c17042b581582c99237d798572e67",
        "expected_paths": (
            "src/compiler/js-call-reducer.cc",
            "src/maglev/maglev-graph-builder.cc",
            "test/mjsunit/regress/regress-crbug-542403045.js",
        ),
        "issue": "https://issues.chromium.org/issues/542403045",
    },
    "CVE-2026-87491": {
        "commit": "36079c36283aaf3d0cee0797e46ddc278988f7f2",
        "expected_paths": (
            "src/builtins/builtins-wasm-gen.cc",
            "src/builtins/wasm.tq",
            "test/mjsunit/sandbox/regress/regress-543557673.js",
        ),
        "issue": "https://issues.chromium.org/issues/543557673",
    },
}


def git(repo: Path, *args: str) -> str:
    command = ["git", "-C", str(repo), *args]
    proc = subprocess.run(
        command, capture_output=True, text=True, timeout=20, check=False)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "git failed")
    return proc.stdout.strip()


def audit(repo: Path, fixes=None) -> dict:
    if not repo.is_dir():
        raise ValueError("V8 git checkout does not exist")
    if git(repo, "rev-parse", "--is-inside-work-tree") != "true":
        raise ValueError("Expected a git working tree")
    chosen = FIXES if fixes is None else fixes
    result = {
        "source_checkout": str(repo.resolve()),
        "scope": "upstream_patch_provenance_only",
        "exploit_reproduction": False,
        "commits": {},
    }
    for cve, spec in chosen.items():
        expected = spec["commit"]
        resolved = git(repo, "rev-parse", "--verify", expected + "^{commit}")
        files = git(repo, "diff-tree", "--no-commit-id", "--name-only",
                    "-r", expected).splitlines()
        subject = git(repo, "show", "-s", "--format=%s", expected)
        matching = resolved == expected and all(
            path in files for path in spec["expected_paths"])
        result["commits"][cve] = {
            "commit": resolved, "commit_url": "https://github.com/v8/v8/commit/" + expected,
            "issue": spec["issue"], "subject": subject,
            "changed_paths": files,
            "expected_paths_present": matching,
            "reproduced": False,
        }
    result["all_patches_verified"] = all(
        item["expected_paths_present"] for item in result["commits"].values())
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="Local checkout of v8/v8")
    parser.add_argument("--output", default="evidence/v8-source-audit.json")
    args = parser.parse_args()
    try:
        report = audit(Path(args.repo))
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        parser.exit(2, f"Source provenance verification failed: {e}\n")
    output = Path(args.output)
    output.parent.mkdir(exist_ok=True, parents=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"verified": report["all_patches_verified"],
                      "evidence": str(output),
                      "reproduced": False}))
    return 0 if report["all_patches_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
