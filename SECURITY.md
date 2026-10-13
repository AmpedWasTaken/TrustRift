# Responsible research

Only the representation-state invariant from CVE-2026-85046 is probed. This repository contains no remote-targeting, shellcode, kernel exploit, browser sandbox escape, arbitrary memory access, payload delivery or SYSTEM escalation.

Use historical vulnerable V8 builds only in an isolated, disposable research VM. Never imply that a patched/unpatched software-version string alone proves exploitation. Raw evidence from actual tools is required.

The earlier Windows ACL example was an **authorized permissions restoration**, not an exploit. It has been removed from the active branch to avoid misleading claims; repository history is retained transparently.

Third-party V8-derived regression techniques remain under their upstream license. Give original discoverers and incident responders credit.
