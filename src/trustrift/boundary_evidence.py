"""Offline comparison of genuine local Windows access-check snapshots.

The tool detects observable access-control differences. It never labels them
successful privilege escalation, CVE exploitation, or a patched vulnerability.
Admin consent, UAC, configuration differences and token switches can produce
similar symptoms; debugging and independent root-cause evidence are required.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

SCHEMA = "trustrift.boundary.evidence.v1"
PROBE_SCHEMA = "trustrift.boundary.v1"
MAX_BYTES = 256 * 1024
HASH = re.compile(r"^[0-9a-f]{64}$")
DENIED = "ACCESS_DENIED"
MATCH = "MARKER_READ_AND_VERIFIED"


def load(path: str | Path, phase: str) -> dict:
    source = Path(path)
    if source.stat().st_size > MAX_BYTES:
        raise ValueError(f"{phase}: evidence file exceeds 256 KiB")
    record = json.loads(source.read_text(encoding="utf-8-sig"))
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        raise ValueError(f"{phase}: invalid evidence schema")
    if not HASH.fullmatch(str(record.get("executable_sha256", "")).lower()):
        raise ValueError(f"{phase}: missing executable SHA-256")
    probe = record.get("probe")
    if not isinstance(probe, dict) or probe.get("schema") != PROBE_SCHEMA:
        raise ValueError(f"{phase}: invalid native probe record")
    if probe.get("phase") != phase:
        raise ValueError(f"{phase}: unexpected phase: {probe.get('phase')}")
    os_info, token, access = (probe.get(k) for k in ("os", "token", "access"))
    if not all(isinstance(v, dict) for v in (os_info, token, access)):
        raise ValueError(f"{phase}: missing OS/token/access information")
    for field in ("major", "minor", "build", "ubr"):
        if type(os_info.get(field)) is not int or os_info[field] < 0:
            raise ValueError(f"{phase}: invalid Windows {field}")
    if type(os_info.get("ubr_read")) is not bool or not os_info["ubr_read"]:
        raise ValueError(f"{phase}: missing UBR; patch comparison would be misleading")
    if not isinstance(token.get("user_sid"), str) or not re.fullmatch(
        r"S-1-[0-9]+(?:-[0-9]+)+", token["user_sid"]
    ):
        raise ValueError(f"{phase}: invalid user SID")
    for key in ("elevated", "app_container"):
        if type(token.get(key)) is not bool:
            raise ValueError(f"{phase}: invalid {key}")
    for key in ("integrity_rid", "logon_id"):
        if type(token.get(key)) is not int or token[key] < 0:
            raise ValueError(f"{phase}: invalid {key}")
    if access.get("operation") != "read_own_lab_marker":
        raise ValueError(f"{phase}: unexpected access operation")
    if access.get("fixture") != "%ProgramData%/TrustRift/boundary-marker.txt":
        raise ValueError(f"{phase}: unexpected fixture")
    if access.get("result") not in {
        "ACCESS_DENIED", "MARKER_READ_AND_VERIFIED",
        "FIXTURE_MISSING", "OPEN_ERROR", "OPENED_BUT_MARKER_INVALID"
    }:
        raise ValueError(f"{phase}: unexpected access outcome")
    if type(access.get("win32_error")) is not int:
        raise ValueError(f"{phase}: missing Win32 error")
    if type(access.get("opened")) is not bool or type(
        access.get("marker_verified")
    ) is not bool:
        raise ValueError(f"{phase}: invalid access booleans")
    if access["result"] == DENIED and (
        access["win32_error"] != 5 or access["opened"] or access["marker_verified"]
    ):
        raise ValueError(f"{phase}: contradictory access-denied record")
    if access["result"] == MATCH and (
        access["win32_error"] != 0 or not access["opened"]
        or not access["marker_verified"]
    ):
        raise ValueError(f"{phase}: contradictory successful-read record")
    return record


def _os(d: dict) -> dict:
    return d["probe"]["os"]


def _token(d: dict) -> dict:
    return d["probe"]["token"]


def _access(d: dict) -> str:
    return d["probe"]["access"]["result"]


def compare(baseline: dict, candidate: dict, patched: dict) -> dict:
    # Guard against forged or accidental comparison of mismatched evidence.
    for name, record in (("baseline", baseline),
                         ("candidate", candidate), ("patched", patched)):
        if record.get("schema") != SCHEMA:
            raise ValueError(f"{name}: invalid evidence schema")
        if record.get("probe", {}).get("phase") != name:
            raise ValueError(f"{name}: invalid evidence phase")
    b, c, p = _os(baseline), _os(candidate), _os(patched)
    same_before_build = all(
        b[key] == c[key] for key in ("major", "minor", "build", "ubr")
    )
    same_release_family = all(
        b[key] == p[key] for key in ("major", "minor", "build")
    )
    fixed_later = same_release_family and p["ubr"] > b["ubr"]
    same_probe_binary = len({
        baseline["executable_sha256"],
        candidate["executable_sha256"],
        patched["executable_sha256"]
    }) == 1

    denied_before = _access(baseline) == DENIED
    allowed_candidate = _access(candidate) == MATCH
    denied_after = _access(patched) == DENIED
    delta = denied_before and allowed_candidate and same_before_build
    negative_control = delta and denied_after and fixed_later and same_probe_binary

    tok_b, tok_c, tok_p = (_token(x) for x in (baseline, candidate, patched))
    alerts = []
    if not same_probe_binary:
        alerts.append("Executable SHA256 differs: tests may not use identical probes")
    if not same_before_build:
        alerts.append("Candidate and baseline have different Windows builds/revisions")
    if not same_release_family:
        alerts.append("Patched control is from a different Windows release family")
    elif not fixed_later:
        alerts.append("Patched control does not show a newer Windows UBR")
    if tok_b.get("user_sid") != tok_c.get("user_sid"):
        alerts.append("Candidate principal SID differs: this is not evidence of an exploit")
    if tok_b.get("elevated") != tok_c.get("elevated"):
        alerts.append("Elevation changed: authorized UAC/runas may explain the difference")
    if tok_b.get("logon_id") != tok_c.get("logon_id"):
        alerts.append("Authentication logon ID changed: inspect UAC/runas and login context")
    if tok_b.get("user_sid") != tok_p.get("user_sid"):
        alerts.append("Patched-control principal differs from baseline")
    if not denied_before:
        alerts.append("No confirmed baseline Windows access denial")
    if not allowed_candidate:
        alerts.append("No observed marker access during candidate experiment")
    if not denied_after:
        alerts.append("No denied patched negative control")
    return {
        "schema": "trustrift.boundary.comparison.v1",
        "stage3": {
            "status": ("ACCESS_CAPABILITY_DIFFERENCE_OBSERVED_CAUSE_UNVERIFIED"
                       if delta else "NOT_OBSERVED"),
            "native_access_delta_observed": delta,
            "security_boundary_violation_confirmed": False,
            "privilege_escalation_confirmed": False,
        },
        "stage4": {
            "status": ("NEWER_BUILD_NEGATIVE_CONTROL_OBSERVED_CAUSE_UNVERIFIED"
                       if negative_control else "NOT_OBSERVED"),
            "marker_access_read_and_verified": allowed_candidate,
            "newer_build_denied": denied_after and fixed_later,
            "controlled_negative_comparison_observed": negative_control,
            "patch_causality_proven": False,
        },
        "consistency": {
            "same_windows_baseline_candidate": same_before_build,
            "same_release_family": same_release_family,
            "later_windows_revision": fixed_later,
            "same_probe_sha256": same_probe_binary,
            "alerts": alerts,
        },
        "full_attack_chain_proven": False,
        "new_cve_discovered": False,
        "verdict": "MEASUREMENTS_ONLY_MANUAL_ROOT_CAUSE_REVIEW_REQUIRED",
        "limitations": (
            "Three JSON observations cannot establish a Windows exploit. "
            "Independent debugger traces, an attributable vulnerable component, "
            "matched VM configuration, absence of UAC/administrator consent, "
            "and vendor patch provenance are still required."
        ),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--patched", required=True)
    parser.add_argument("--output", default="evidence/boundary-comparison.json")
    args = parser.parse_args(argv)
    try:
        report = compare(
            load(args.baseline, "baseline"),
            load(args.candidate, "candidate"),
            load(args.patched, "patched"),
        )
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({
            "stage3": report["stage3"]["status"],
            "stage4": report["stage4"]["status"],
            "full_attack_chain_proven": False,
            "evidence": str(target),
        }))
        return 0
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        parser.exit(2, f"Invalid evidence: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
