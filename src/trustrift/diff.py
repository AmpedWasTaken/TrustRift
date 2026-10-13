"""Compare COM registration snapshots from different Windows builds.

Presence or removal of a registry entry is **not** a CVE fix verdict.
"""
from __future__ import annotations
from collections import defaultdict
import json
from .analyzer import _array, _string

def _canonical(data: dict) -> dict:
    for name in ("appids", "classes", "services"):
        _array(data, name)
    apps = {}
    for a in data["appids"]:
        key = _string(a, "appid", 128).casefold()
        if key:
            apps[key] = {
                "local_service": _string(a, "local_service", 256).casefold(),
                "run_as": _string(a, "run_as", 256).casefold(),
                "launch_permission_configured":
                    a.get("launch_permission_configured") is True,
                "access_permission_configured":
                    a.get("access_permission_configured") is True,
            }
    cls = defaultdict(set)
    for c in data["classes"]:
        key = _string(c, "appid", 128).casefold()
        val = _string(c, "clsid", 128).casefold()
        if key and val:
            cls[key].add(val)
    services = {}
    for s in data["services"]:
        key = _string(s, "name", 256).casefold()
        if key:
            services[key] = {
                "account": _string(s, "account", 256).casefold(),
                "state": _string(s, "state", 40).casefold(),
            }
    return {"apps": apps, "clsids": {k: sorted(v) for k, v in cls.items()},
            "services": services}

def compare(before: dict, after: dict) -> dict:
    a, b = _canonical(before), _canonical(after)
    changes = []
    for section in ("apps", "clsids", "services"):
        old, new = a[section], b[section]
        for key in sorted(set(old) | set(new)):
            if old.get(key) == new.get(key):
                continue
            change = ("added" if key not in old else
                      "removed" if key not in new else "changed")
            changes.append({
                "section": section, "id": key, "change": change,
                "before": old.get(key), "after": new.get(key),
                "not_a_vulnerability_finding": True,
            })
    return {
        "schema": "trustrift.diff.v1",
        "before_collected_at_utc": before.get("collected_at_utc"),
        "after_collected_at_utc": after.get("collected_at_utc"),
        "source_incomplete": bool(before.get("truncated") or after.get("truncated")),
        "differences": changes,
        "differences_count": len(changes),
        "patch_proven": False,
        "exploit_proven": False,
        "interpretation": (
            "Static COM/service registration delta. Changes do not establish "
            "a CVE patch, exploitation primitive or security vulnerability."
        ),
    }

def encode(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
