"""Offline Windows build evidence review for CVE-2026-85880.

Data from Microsoft's public CVE record as indexed by NVD, September 2026.
This is NOT an exploit, a live vulnerability scan, or verification of a KB.
A build number alone is not an exploitation test.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

# Windows version tuple -> first release revision outside published affected
# ranges. Product edition/architecture, ESU and hotfix status still matter.
# https://nvd.nist.gov/vuln/detail/CVE-2026-85880
BASELINES: dict[tuple[int, int, int], int] = {
    (6, 2, 9200): 26349,       # Windows Server 2012
    (6, 3, 9600): 23398,       # Windows Server 2012 R2
    (10, 0, 14393): 9512,     # Windows 10 1607 / Server 2016
    (10, 0, 17763): 9245,     # Windows 10 1809 / Server 2019
    (10, 0, 19044): 7725,     # Windows 10 21H2
    (10, 0, 19045): 7725,     # Windows 10 22H2
    (10, 0, 20348): 5622,     # Windows Server 2022
}
REFERENCE = "https://nvd.nist.gov/vuln/detail/CVE-2026-85880"


def assess(major: int, minor: int, build: int, ubr: int) -> dict:
    numbers = (major, minor, build, ubr)
    if any(type(n) is not int or n < 0 for n in numbers):
        raise ValueError("All version components must be nonnegative integers")
    baseline = BASELINES.get((major, minor, build))
    if baseline is None:
        verdict = "UNMAPPED_BUILD"
        explanation = ("No matching build/revision threshold is supplied in this "
                       "local copy of the public affected-version list.")
    elif ubr < baseline:
        verdict = "BELOW_PUBLISHED_FIXED_BASELINE"
        explanation = (
            "The recorded version is below the published fixed baseline. "
            "This suggests an affected release; it does NOT demonstrate a "
            "working exploit or independently verify the installed KB.")
    else:
        verdict = "AT_OR_ABOVE_PUBLISHED_FIXED_BASELINE"
        explanation = (
            "The recorded version meets the published baseline. This is not "
            "proof that the host is fully secured or that related issues "
            "have been remediated.")
    return {
        "cve": "CVE-2026-85880",
        "version": f"{major}.{minor}.{build}.{ubr}",
        "baseline": (f"{major}.{minor}.{build}.{baseline}"
                     if baseline is not None else None),
        "classification": verdict,
        "explanation": explanation,
        "actual_kernel_exploit_executed": False,
        "actual_privilege_escalation_observed": False,
        "reference": REFERENCE,
    }


def from_evidence(raw: dict) -> dict:
    version = raw.get("os_version")
    if not isinstance(version, dict):
        raise ValueError("Evidence must contain os_version")
    try:
        return assess(*(int(version[key]) for key in
                        ("major", "minor", "build", "ubr")))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid OS version fields in evidence") from exc


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--evidence", help="JSON file from Windows evidence collector")
    group.add_argument("--version", help="Exact Windows version, e.g. 10.0.19045.7725")
    parser.add_argument("--output", help="Optional classification report filename")
    args = parser.parse_args(argv)
    try:
        if args.evidence:
            data = json.loads(Path(args.evidence).read_text(encoding="utf-8-sig"))
            report = from_evidence(data)
        else:
            parts = args.version.split(".")
            if len(parts) != 4:
                raise ValueError("Version must contain four dotted integers")
            report = assess(*(int(x) for x in parts))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(report, indent=2) + "\n"
    print(rendered, end="")
    if args.output:
        p = Path(args.output)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
