# A new chain hypothesis, not an exploited vulnerability

**Question:** Is there a previously undocumented Windows COM/RPC trust-boundary interaction where a restricted caller can trigger privileged service behavior that breaks an intended authorization invariant?

This is an open research hypothesis. Neither an elevated service identity nor an accessible COM class is a security defect by itself.

## Four mandatory evidence gates

1. Restricted client execution must be observed, with a real access check proving the baseline restriction. Normal process execution does not count as exploiting a CVE.
2. A genuine service/COM boundary must be established, plus an observed **unexpected** authorization or isolation failure. Normal COM activation does not count.
3. A *separate* privilege boundary must be crossed without the operator intentionally changing ACLs, services, configuration or UAC consent. LocalSystem identity alone does not count.
4. A harmless forbidden action must be independently verified on the affected build and fail on the matched patched build. A user writing to their own file does not count.

Disqualify any proposed chain unless the output from each step supplies a capability required by the next, and removing any indispensable stage blocks the outcome.

## Evidence status labels

- STATIC_BOUNDARY_RESEARCH_CANDIDATE: registry/service metadata linked, not exploited.
- DYNAMIC_BEHAVIOR_OBSERVED: externally verified runtime operation (not emitted by this tool).
- SECURITY_BOUNDARY_VIOLATION_CONFIRMED: reproduced violation with debugger and access-check evidence (not emitted).
- PATCH_DIFFERENTIAL_CONFIRMED: same operation blocked after a verified fix (not emitted).
- CVE_ASSIGNED: vendor or CNA assigns an identifier; never auto-inferred.

## What this project will not pretend to do

It has no working sandbox escape, Windows kernel exploit, SYSTEM payload or remotely usable chain. It does not reuse BlueMoon, and it has not discovered a new CVE. A credible claim requires original experimental proof and responsible disclosure, not a plausible diagram.
