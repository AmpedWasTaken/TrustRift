# TrustRift — Windows COM / RPC Privilege Boundary Research

**Original security research tooling · Windows C++17 · PowerShell · Python**

> **Research status:** Local attack-surface mapping tools are implemented. No vulnerability, sandbox escape, SYSTEM escalation or previously unknown multi-CVE chain has been demonstrated. Privileged COM services are often intentional Windows architecture.

TrustRift explores **Windows COM class → AppID → privileged service** relationships and how they change across Windows versions. The objective is to discover a *previously undocumented boundary failure* using reproducible evidence, not to glue together unrelated existing CVE exploits.

## The four validation gates

| Gate | Genuine evidence required | Currently |
| --- | --- | --- |
| 1. Restricted client | Actual token and denied baseline operation | Native current-process token probe provided |
| 2. COM/RPC boundary | Real privileged COM relationship **and** proof of unintended access | Read-only registry links provided; bypass not observed |
| 3. Privilege escalation | Independently verified change in forbidden capability, not an authorized ACL change | Not observed |
| 4. Impact and negative control | Non-destructive action succeeds on affected version and fails on patched build | Not observed |

**There is no exploit chain in this repository at present.** The analyzer uses the status STATIC_BOUNDARY_RESEARCH_CANDIDATE, which is explicitly **not a vulnerability finding**.

## Quick start — offline example

Python 3.10+; no runtime dependencies beyond the standard library:

~~~powershell
python -m pip install -e .
python -m trustrift fixtures/synthetic_inventory.json
python -m unittest discover -s tests -v
~~~

The bundled fixture is synthetic and is never represented as a real Windows finding.

## Collect real local Windows COM metadata

Run on your own Windows 10/11 VM with PowerShell:

~~~powershell
.\scripts\collect-com.ps1 -OutputPath .\evidence\com.json
python -m trustrift .\evidence\com.json --out .\evidence\candidates.json
~~~

The collector reads HKLM COM AppID/CLSID registry keys and Win32_Service identity/state. It does **not** activate COM objects, invoke RPC methods or change security permissions. Real inventory data can be sensitive; evidence is gitignored.

The report maps real CLSIDs to AppIDs, the services referenced by those AppIDs, and declared service identities. It creates a review queue, not a CVSS ranking.

## Native C++ Windows token evidence

In a Visual Studio Developer PowerShell:

~~~powershell
cmake -S windows -B windows\build -A x64
cmake --build windows\build --config Release
.\windows\build\Release\token_probe.exe
~~~

Reads the current process token with OpenProcessToken / GetTokenInformation: integrity level, AppContainer state and elevation. No token changes or privilege escalation.

## Compare Windows builds

Collect snapshots on separate Windows builds or before/after an authorized update:

~~~powershell
python -m trustrift .\evidence\before.json --compare .\evidence\after.json --out .\evidence\diff.json
~~~

Shows added, removed or changed COM-to-service registrations. A registration difference is not evidence of a vulnerability fix, and the report never calls it one.

## Gate 3 and Gate 4 — real observation infrastructure

TrustRift now includes a **native Windows boundary probe** and an offline three-snapshot evidence comparison. This is useful for investigating potential local privilege escalations, but **no privilege escalation or CVE-specific impact has been observed**.

- The lab administrator creates a one-time, protected marker under the real Windows ProgramData folder.
- The native observer uses its **own Windows access token** and a read-only file open to capture an authentic deny/allow result, actual SID, integrity, elevation, logon ID, OS build and UBR.
- The evidence collector records the executable SHA-256 and full native output.
- The comparator checks baseline → candidate → patched observations, matched builds and binary hashes, while refusing to infer exploitation or patch causality.

Setup in an **elevated Windows PowerShell 5.1 console, inside your disposable VM**:

~~~powershell
.\scripts\Initialize-TrustRiftFixture.ps1
~~~

Build in Visual Studio Developer PowerShell:

~~~powershell
cmake -S windows -B windows\build -A x64
cmake --build windows\build --config Release
~~~

Capture a *normal non-elevated user's* baseline in the VM:

~~~powershell
.\scripts\Collect-BoundarySnapshot.ps1 -Phase baseline -OutputPath evidence\baseline.json
~~~

The candidate measurement can be performed **only after separately authorized, genuine vulnerability research**. TrustRift contains no exploit that makes this pass. Do not fake this by running as administrator.

~~~powershell
.\scripts\Collect-BoundarySnapshot.ps1 -Phase candidate -OutputPath evidence\candidate.json
~~~

On a separately verified, otherwise matched and updated Windows VM with an equivalent fixture and **the same binary**:

~~~powershell
.\scripts\Collect-BoundarySnapshot.ps1 -Phase patched -OutputPath evidence\patched.json
~~~

Compare the captured evidence offline:

~~~powershell
python -m trustrift.boundary_evidence --baseline evidence\baseline.json --candidate evidence\candidate.json --patched evidence\patched.json
~~~

[Read the full stage-3 and stage-4 evidence procedure](docs/BOUNDARY-VALIDATION.md).

After collecting your own lab evidence, clean up **only the TrustRift fixture** from an elevated VM console with `./scripts/Remove-TrustRiftFixture.ps1`.

**Reporting rule:** If the access check changes, the result is only ACCESS_CAPABILITY_DIFFERENCE_OBSERVED_CAUSE_UNVERIFIED. If the newer build denies access, it is only a negative-control observation. Neither independently proves a COM/RPC bug, a privilege escalation or a patch fix. The current status remains **NOT OBSERVED** until genuine measurements are collected and investigated.

## Evidence and prior art

- [Original research hypothesis and four-gate criteria](docs/HYPOTHESIS.md)
- [Architecture and static-analysis limitations](docs/ARCHITECTURE.md)
- [Evidence and reporting template](docs/EVIDENCE.md)
- [Primary documentation and prior art](docs/REFERENCES.md)
- [Security](SECURITY.md)

Microsoft confirms these are real Windows constructs: [CLSID](https://learn.microsoft.com/windows/win32/com/clsid-key-hklm), [COM LocalService](https://learn.microsoft.com/windows/win32/com/localservice), [COM RunAs](https://learn.microsoft.com/windows/win32/com/runas). The May 2026 academic paper [SLYP](https://arxiv.org/abs/2605.05000) independently demonstrates why elevated COM services are worth auditing; it does not verify any TrustRift finding.

### For your CV — current honest scope

Developed original Windows COM/RPC attack-surface mapping and version-differential research tools using C++, Win32 APIs, PowerShell and Python to investigate privileged service boundaries.

Do not claim a new CVE or working multi-stage exploit until a debugger-verified vulnerability and matched patched negative control exist.

**Project name:** TrustRift. **Current GitHub remote:** AmpedWasTaken/attack-chain2. The connector cannot rename repository settings, so its URL remains unchanged until you rename it.
