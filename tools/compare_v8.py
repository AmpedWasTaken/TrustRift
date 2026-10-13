"""Compare the actual output of two local V8 d8 builds; do not invent findings.

The probe is a non-weaponizing CVE-2026-85046 V8 invariant check.
Requires locally supplied research d8 builds; no downloads or shellcode.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PROBE = Path(__file__).resolve().parents[1] / "poc" / "v8_invariant_probe.js"
PREFIX = "ATTACK_CHAIN2_V8_RESULT="
VALID = {"INVARIANT_VIOLATED", "INVARIANT_HELD"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_d8(executable: str, timeout: int = 20) -> dict:
    path = Path(executable).expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"d8 binary not found: {path}")
    if not PROBE.is_file():
        raise ValueError("Missing V8 regression probe")
    command = [str(path), "--allow-natives-syntax", "--maglev", str(PROBE)]
    try:
        process = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            check=False, errors="replace")
        output, stderr = process.stdout[-8000:], process.stderr[-8000:]
        markers = [line[len(PREFIX):].strip() for line in output.splitlines()
                   if line.startswith(PREFIX)]
        observed = (markers[0] if len(markers) == 1 and
                    markers[0] in VALID and process.returncode == 0
                    else "INCONCLUSIVE")
        return {"binary": str(path), "sha256": sha256(path), "command": command,
                "exit_code": process.returncode, "observation": observed,
                "stdout": output, "stderr": stderr,
                "executed_at_utc": datetime.now(timezone.utc).isoformat()}
    except subprocess.TimeoutExpired:
        return {"binary": str(path), "sha256": sha256(path), "command": command,
                "exit_code": None, "observation": "TIMEOUT", "stdout": "",
                "stderr": "",
                "executed_at_utc": datetime.now(timezone.utc).isoformat()}


def compare(vulnerable: dict, patched: dict) -> str:
    if (vulnerable["observation"] == "INVARIANT_VIOLATED" and
            patched["observation"] == "INVARIANT_HELD"):
        return "EXPECTED_VULNERABLE_VS_PATCHED_DIFFERENCE_OBSERVED"
    return "NOT_CONFIRMED"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vulnerable-d8", required=True,
                        help="Local historical V8 d8 research binary")
    parser.add_argument("--patched-d8", required=True,
                        help="Local V8 d8 binary containing security fix")
    parser.add_argument("--output", default="evidence/v8-comparison.json")
    args = parser.parse_args(argv)
    try:
        vulnerable = run_d8(args.vulnerable_d8)
        patched = run_d8(args.patched_d8)
    except (ValueError, OSError) as err:
        parser.exit(2, f"Probe error: {err}\n")
    result = {"cve": "CVE-2026-85046", "stage1_invariant_test": True,
              "stage2_sandbox_escape_reproduced": False,
              "stage3_windows_lpe_reproduced": False,
              "full_chain_reproduced": False,
              "vulnerable": vulnerable, "patched": patched,
              "verdict": compare(vulnerable, patched)}
    dest = Path(args.output)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": result["verdict"], "evidence": str(dest),
                      "vulnerable": vulnerable["observation"],
                      "patched": patched["observation"]}))
    return 0 if result["verdict"].startswith("EXPECTED_") else 1


if __name__ == "__main__":
    sys.exit(main())
