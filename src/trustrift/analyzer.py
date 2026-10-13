"""COM/AppID/service graph analysis from actual Windows inventory.

Important: a privileged COM server is normal Windows design and is NOT a CVE.
The analyzer creates triage candidates, NEVER an exploitation verdict.
"""
from __future__ import annotations
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 12 * 1024 * 1024
MAX_ITEMS = 25000
SCHEMA = "trustrift.inventory.v1"
REPORT_SCHEMA = "trustrift.analysis.v1"

def _string(record: dict, key: str, limit: int = 4096) -> str:
    val = record.get(key, "")
    if val is None:
        return ""
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    if len(val) > limit:
        raise ValueError(f"{key} too long")
    return val.strip()

def _array(data: dict, name: str) -> list:
    value = data.get(name)
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ValueError(f"{name} must be an array containing at most {MAX_ITEMS} entries")
    if not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{name} entries must be objects")
    return value

def load_inventory(filename: str | Path) -> dict:
    path = Path(filename)
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError("Inventory exceeds 12 MiB input limit")
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"Expected schema {SCHEMA}")
    for key in ("appids", "classes", "services"):
        _array(data, key)
    if not isinstance(data.get("subject"), dict):
        raise ValueError("subject must be an object")
    return data

def _identity(account: str) -> str:
    account = account.casefold().replace(" ", "")
    if account in ("localsystem", "ntauthority\\system", "system"):
        return "LOCAL_SYSTEM"
    if account in ("ntauthority\\localservice", "localservice"):
        return "LOCAL_SERVICE"
    if account in ("ntauthority\\networkservice", "networkservice"):
        return "NETWORK_SERVICE"
    if account in ("", "interactiveuser"):
        return "UNKNOWN_OR_INTERACTIVE"
    return "CUSTOM_IDENTITY"

def _id(appid: str, service: str) -> str:
    return hashlib.sha256((appid.upper() + "\x00" + service.casefold()).encode("utf-8")).hexdigest()[:16]

def analyze(data: dict, limit: int = 25) -> dict:
    if not isinstance(limit, int) or not (1 <= limit <= 200):
        raise ValueError("limit must be between 1 and 200")
    for key in ("appids", "classes", "services"):
        _array(data, key)
    services = {}
    for s in data["services"]:
        name = _string(s, "name", 256)
        if name:
            services[name.casefold()] = s
    grouped = defaultdict(list)
    for cls in data["classes"]:
        clsid = _string(cls, "clsid", 128)
        appid = _string(cls, "appid", 128)
        if appid and clsid:
            grouped[appid.casefold()].append(clsid)
    entries: list[dict[str, Any]] = []
    for app in data["appids"]:
        appid = _string(app, "appid", 128)
        if not appid:
            continue
        classes = sorted(set(grouped.get(appid.casefold(), [])))
        if not classes:
            continue
        local_service = _string(app, "local_service", 256)
        run_as = _string(app, "run_as", 256)
        service = services.get(local_service.casefold(), {}) if local_service else {}
        service_present = bool(service)
        # Service identity supersedes RunAs for COM registered as a service.
        declared_account = _string(service, "account", 256) if local_service else run_as
        identity = _identity(declared_account)
        # This score is an *analyst review queue*, never a vulnerability severity score.
        score = (3 if local_service and service_present else 0)
        score += (2 if identity == "LOCAL_SYSTEM" else 0)
        score += (1 if app.get("launch_permission_configured") is True else 0)
        score += (1 if app.get("access_permission_configured") is True else 0)
        score += (1 if len(classes) > 1 else 0)
        entries.append({
            "candidate_id": _id(appid, local_service),
            "appid": appid,
            "clsid_count": len(classes),
            "clsids": classes[:15],
            "clsid_list_truncated": len(classes) > 15,
            "service_name": local_service or None,
            "service_registration_resolved": service_present,
            "service_state": _string(service, "state", 40) if service_present else None,
            "declared_identity_class": identity,
            "explicit_launch_permission": app.get("launch_permission_configured") is True,
            "explicit_access_permission": app.get("access_permission_configured") is True,
            "review_priority": score,
            "classification": "STATIC_BOUNDARY_RESEARCH_CANDIDATE",
            "observed_activation": False,
            "observed_authorization_bypass": False,
            "observed_privilege_escalation": False,
            "four_stage_attack_chain_proven": False,
            "unverified_gates": [
                "COM activation authorization and runtime COM security not tested",
                "No RPC method vulnerability demonstrated",
                "No token/security-boundary escape demonstrated",
                "No forbidden action or impact observed",
            ],
        })
    entries.sort(key=lambda e: (-e["review_priority"], e["appid"].casefold()))
    return {
        "schema": REPORT_SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_schema": data.get("schema"),
        "source_collected_at_utc": data.get("collected_at_utc"),
        "source_was_truncated": bool(data.get("truncated", False)),
        "source_type": "windows_registry_and_service_metadata",
        "total_com_classes_in_inventory": len(data["classes"]),
        "total_candidates": len(entries),
        "candidates": entries[:limit],
        "candidate_results_truncated": len(entries) > limit,
        "any_cve_reproduced": False,
        "any_attack_chain_proven": False,
        "interpretation": (
            "Registered COM-to-service edges for human review. "
            "Privileged COM service identities are often expected; "
            "static linkage and permission presence never prove a vulnerability."
        ),
    }
