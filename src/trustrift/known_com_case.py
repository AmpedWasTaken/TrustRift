"""Conservative audit of documented CVE-2026-66804 (NOT a novel finding).

Consumes read-only evidence from Inspect-KnownCrossDeviceCase.ps1.
The Microsoft CNA CVE record documents affected OS version ranges.
Never infers that a privilege-escalation exploit succeeded.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

CVE = "CVE-2026-66804"
SCHEMA = "trustrift.known_com_case.v1"
RESULT_SCHEMA = "trustrift.known_com_case.analysis.v1"
EXPECTED_CLSID = "{E9F83CF2-E0C0-4CA7-AF01-E90C70BEF496}"
# Fixed-version floors from the Microsoft-authored CVE record, 2026-08-11.
# Note: edition, KB and servicing history must be verified independently.
FIXED_UBR = {
    (10, 0, 19045): 7663,  # Windows 10 22H2
    (10, 0, 26100): 9168,  # Windows 11 24H2
    (10, 0, 26200): 9168,  # Windows 11 25H2
    (10, 0, 28000): 2704,  # Windows 11 26H1
}
REFERENCES = [
    "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-66804",
    "https://projectzero.google/2026/09/windows-dangling-com.html",
    "https://project-zero.issues.chromium.org/issues/538151139",
]


def _boolean_or_none(record: dict[str, Any], field: str) -> bool | None:
    value = record.get(field)
    if value is not None and type(value) is not bool:
        raise ValueError(f"{field} must be true, false or null")
    return value


def analyze(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Expected a JSON object")
    if raw.get("schema") != SCHEMA or raw.get("cve") != CVE:
        raise ValueError("Unexpected evidence schema or CVE")
    os_info, registration = raw.get("os"), raw.get("registration")
    if not isinstance(os_info, dict) or not isinstance(registration, dict):
        raise ValueError("Missing Windows version or COM registration evidence")
    major, minor, build, ubr = (
        os_info.get("major"), os_info.get("minor"),
        os_info.get("build"), os_info.get("ubr"),
    )
    if any(type(n) is not int or n < 0 for n in (major, minor, build)):
        raise ValueError("Invalid Windows release")
    if ubr is not None and (type(ubr) is not int or ubr < 0):
        raise ValueError("Invalid UBR")
    clsid = registration.get("clsid")
    if not isinstance(clsid, str) or clsid.upper() != EXPECTED_CLSID:
        raise ValueError("Evidence does not refer to the original reported CLSID")
    native_view = registration.get("native_registry_view")
    if native_view not in ("32", "64"):
        raise ValueError("Invalid native registry view")

    flags = {}
    for field in (
        "clsid_registered", "inproc_server_registered", "server_path_specified",
        "registered_dll_missing", "registered_path_under_programdata"
    ):
        flags[field] = _boolean_or_none(registration, field)
    for field in ("clsid_registered", "inproc_server_registered", "server_path_specified"):
        if flags[field] is None:
            raise ValueError(f"Missing required COM registration field: {field}")

    if not flags["clsid_registered"]:
        pattern = "REGISTRATION_NOT_PRESENT"
    elif (flags["inproc_server_registered"] and
          flags["server_path_specified"] and
          flags["registered_dll_missing"] is True and
          flags["registered_path_under_programdata"] is True):
        pattern = "REPORTED_STATIC_PATTERN_OBSERVED"
    elif (flags["registered_dll_missing"] is None or
          flags["registered_path_under_programdata"] is None):
        pattern = "INSUFFICIENT_REGISTRY_EVIDENCE"
    else:
        pattern = "REPORTED_STATIC_PATTERN_NOT_OBSERVED"

    floor = FIXED_UBR.get((major, minor, build))
    if floor is None:
        version = "RELEASE_NOT_MAPPED"
    elif ubr is None:
        version = "BUILD_REVISION_MISSING"
    elif ubr < floor:
        version = "BELOW_VENDOR_PUBLISHED_FIXED_VERSION"
    else:
        version = "AT_OR_ABOVE_VENDOR_PUBLISHED_FIXED_VERSION"
    needs_review = (
        version == "BELOW_VENDOR_PUBLISHED_FIXED_VERSION" and
        pattern == "REPORTED_STATIC_PATTERN_OBSERVED"
    )
    return {
        "schema": RESULT_SCHEMA,
        "case_id": CVE,
        "case_origin": "PUBLISHED_THIRD_PARTY_RESEARCH_NOT_OUR_DISCOVERY",
        "windows_release": f"{major}.{minor}.{build}",
        "windows_ubr": ubr,
        "fixed_version_reference": f"{major}.{minor}.{build}.{floor}" if floor is not None else None,
        "version_evidence": version,
        "registry_evidence": pattern,
        "investigation_priority": (
            "VERIFY_MICROSOFT_UPDATE_STATUS" if needs_review else "NO_STATIC_EXPOSURE_CONFIRMED"
        ),
        "affected_host_proven": False,
        "exploit_run": False,
        "arbitrary_code_execution_proven": False,
        "privilege_escalation_proven": False,
        "four_step_chain_proven": False,
        "new_cve_discovered": False,
        "limitations": (
            "Static COM registration and a published version boundary do NOT "
            "prove exploitable privilege escalation, nor does a missing DLL "
            "by itself establish unsafe write access or a privileged loader. "
            "Patched status requires independent update and binary verification."
        ),
        "references": REFERENCES,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence", required=True)
    p.add_argument("--output", default="evidence/crossdevice-analysis.json")
    args = p.parse_args(argv)
    try:
        source = Path(args.evidence)
        if source.stat().st_size > 128 * 1024:
            raise ValueError("Evidence file larger than 128 KiB")
        raw = json.loads(source.read_text(encoding="utf-8-sig"))
        report = analyze(raw)
        destination = Path(args.output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (ValueError, OSError, json.JSONDecodeError) as e:
        p.exit(2, f"Invalid evidence: {e}\n")
    print(json.dumps({
        "case": report["case_id"],
        "registry": report["registry_evidence"],
        "version": report["version_evidence"],
        "privilege_escalation_proven": False,
        "output": str(destination),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
