# Gate 3 and 4 — real Windows boundary observations

## Current status

- **Gate 3 (privilege escalation): NOT OBSERVED.** The native Windows API evidence observer is implemented, but no exploit has been run.
- **Gate 4 (impact + patched negative control): NOT OBSERVED.** Protected-marker read and three-snapshot comparison are implemented, but a CVE-specific affected/fixed experiment has not been conducted.

These tools collect authentic Windows evidence for a future original research hypothesis. They do not exploit COM/RPC, elevate privileges or cross a Windows security boundary.

## What is measured

A disposable Windows VM administrator creates a single test-only protected marker under the genuine ProgramData directory. Only the Administrators and LocalSystem security principals are granted access.

The native C++ observer attempts a **read-only** CreateFileW access. It records genuine GetTokenInformation results for its own user SID, logon LUID, integrity RID, elevation and AppContainer state; the Windows build/UBR; and the actual access-denied or verified-read result. Opening the file without its exact harmless marker is not counted as success.

A separate PowerShell capture script records the native binary SHA-256, UTC capture time and raw observation. A guarded cleanup script removes only the exact original fixture after manual verification. The offline comparator refuses to claim a CVE, kernel exploit or privilege escalation merely because access changes.

## 1. Setup — elevated Windows PowerShell 5.1 in an isolated VM

    .\scripts\Initialize-TrustRiftFixture.ps1

This creates only a new, test-specific ProgramData/TrustRift folder and marker, refuses to overwrite an existing path, and sets explicit ACLs for Windows Administrators and LocalSystem. The setup itself is an authorized administrative action, **not an exploit**.

## 2. Compile — Visual Studio Developer PowerShell

    cmake -S windows -B windows\build -A x64
    cmake --build windows\build --config Release

The build produces token_probe.exe and boundary_probe.exe. Windows runtime and build verification remain pending.

## 3. Baseline under a non-elevated user

    .\scripts\Collect-BoundarySnapshot.ps1 -Phase baseline -OutputPath evidence\baseline.json

A properly isolated normal user should observe ACCESS_DENIED (Win32 error 5). Missing files or other errors do not count as an observed restriction.

## 4. Candidate snapshot after independently authorized research

    .\scripts\Collect-BoundarySnapshot.ps1 -Phase candidate -OutputPath evidence\candidate.json

**TrustRift contains no exploit that makes the marker become readable.** This step is only useful after independently studying a real potential vulnerability. An elevated shell, a deliberate ACL change, or runas can also grant access and does not count as exploitation.

## 5. Newer Windows build negative control

In a matching VM with a documented Windows update, initialize the *same* lab fixture and use the **same binary**, under the equivalent standard-user context:

    .\scripts\Collect-BoundarySnapshot.ps1 -Phase patched -OutputPath evidence\patched.json

Collect and privately preserve the installed KB, VM/build parameters, hashes and debugger traces. A newer UBR is not proof that a specific CVE was fixed.

## 6. Compare the three real snapshots

    python -m pip install -e .
    python -m trustrift.boundary_evidence --baseline evidence\baseline.json --candidate evidence\candidate.json --patched evidence\patched.json --output evidence\boundary-comparison.json

Possible comparison statuses:

- NOT_OBSERVED
- ACCESS_CAPABILITY_DIFFERENCE_OBSERVED_CAUSE_UNVERIFIED
- NEWER_BUILD_NEGATIVE_CONTROL_OBSERVED_CAUSE_UNVERIFIED

Even a before/after difference is **not labeled** a security-boundary violation or an exploited CVE. Different users, UAC elevation, logon sessions, executable hashes or Windows builds must be investigated. Actual exploit causality requires debugger-backed source analysis and a matched patch control.

## How to make a defensible security finding

Establish a specific affected component and source/binary defect. Independently reproduce an unauthorized operation in a controlled VM. Show exactly which security boundary failed and why authorized broker semantics, UAC, policy/ACL changes and test configuration cannot explain it. Verify that the specific patch eliminates the root cause, not just that the OS version advanced. Coordinate disclosure if the issue was previously unknown.

A synthetic JSON test record only validates parser logic. It is **never** proof of an exploit. Keep all real Windows evidence private; the evidence folder is excluded from Git.

## Cleanup (elevated VM console)

    .\scripts\Remove-TrustRiftFixture.ps1

Cleanup checks that the folder contains only the expected marker and that its contents are unchanged. It refuses reparse points or other data and makes no changes beyond the TrustRift fixture.
