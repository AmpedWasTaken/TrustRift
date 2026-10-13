# Attack Chain 2 — Windows Security Boundary PoC

**Real Windows API operations · C++17 · independently verifiable evidence · non-destructive**

> **Research classification:** Windows security-boundary *control demonstration*, **not** a working CVE exploit or a new zero-day chain. The program does not gain SYSTEM privileges, escape a browser sandbox, or exploit a kernel vulnerability. It is intentionally honest about what its outputs prove.

This repository implements a **four-stage, end-to-end Windows demonstration** using the actual OS access-check and security-descriptor mechanisms. It does not print fabricated results: it creates a real child process, makes a real test file temporarily write-protected, observes an actual Windows `ACCESS_DENIED` result, restores the file's original ACL using the current owner's legitimate access, and writes and verifies a non-destructive proof marker.

## The four stages

| Step | Action executed | Objective evidence | Does this exploit a CVE? |
| --- | --- | --- | --- |
| 1. Initial code execution | `CreateProcessW` launches this executable in `--child` mode, reporting its own token | Child exits successfully; parent/child process identifiers | **No**; legitimate code execution |
| 2. Security boundary verification | Adds an explicit **deny-write** ACE for Everyone to its **own temporary test file**, then attempts a Windows write open | `CreateFileW(FILE_WRITE_DATA)` fails with `ERROR_ACCESS_DENIED` | **No**; boundary is enforced |
| 3. Authorized permission restoration | Restores the file's original DACL via `SetNamedSecurityInfoW` | API success; caller's integrity/elevation unchanged | **No**; there is **no** privilege escalation |
| 4. Proof of impact | Appends `ATTACK-CHAIN2-PROOF\n` after restoring permissions, then reads back and compares | Actual file contents on disk; result JSON | **No**; controlled authorized action |

**Important:** Steps 2 and 3 prove that a real Windows authorization boundary makes a measurable difference. The transition in step 3 is an **authorized ACL change**, *not* a sandbox escape or LPE. A full exploit chain would require separate, reproducible vulnerable→patched CVE experiments and evidence of each security boundary crossing.

## Build (Windows 10/11, native MSVC, CMake)

~~~powershell
git clone https://github.com/AmpedWasTaken/attack-chain2.git
cd attack-chain2
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\attack_chain2.exe
~~~

No administrator rights are required. Run from a normal user account and preferably inside a disposable Windows VM. The PoC changes the DACL only of a newly-created file in the current user's temporary directory and restores it before writing. It never changes any system file, service, scheduled task, user account or process token.

The program prints four machine-readable JSON result events. Successful completion reports `"pass":true` on all four steps. A non-zero exit code means at least one step could not be verified. It **does not** automatically claim root/SYSTEM.

Run a second, independent verification against the actual file marker:

~~~powershell
.\scripts\verify.ps1
~~~

The script rebuilds (if needed), executes the native program, checks the four JSON stages in order, and independently reads the generated file to verify the marker. It returns non-zero if a claimed stage was not proven.

## Folder structure

~~~text
attack-chain2/
├── src/windows_boundary_poc.cpp      # Native four-stage Windows API implementation
├── CMakeLists.txt                     # Windows MSVC build
├── scripts/verify.ps1                # End-to-end evidence verification
├── docs/RESEARCH-PLAN.md            # What a genuine CVE chain would need to establish
├── docs/EVIDENCE.md                 # Evidence and CV reporting standards
├── .github/workflows/validate.yml  # Manual Windows CI, no unattended usage
├── SECURITY.md
└── LICENSE
~~~

## Proof requirements for a future original CVE chain

A real chained vulnerability discovery requires all of the following, **not** just four printed steps:

1. An independently verifiable vulnerable Windows version and affected build numbers.
2. Source/binary evidence for each actual vulnerability and its required initial privileges.
3. Before/after token and sandbox evidence proving a **previously forbidden operation** became possible because of the vulnerability, rather than an authorized policy change.
4. Repeatability on a controlled VM plus a negative result on the corresponding patched build.
5. Proper credits to the CVE discoverers and responsible disclosure if a new weakness is found.

For an actual historical reference, see [Proofpoint's BlueMoon research](https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit). **BlueMoon is already known; this repo does not claim to have discovered or reproduced it.**

## Status and claims

- Windows API code: **written**; requires native Windows build/runtime confirmation.
- Four-stage evidence verifier: **included**; requires native Windows execution.
- A Windows kernel exploit / sandbox escape: **not included**.
- Original multi-CVE exploit chain: **not established**.

Contributions that improve the rigor of evidence, patch comparisons and safe non-destructive checks are welcome. Avoid publishing a deployable browser-to-SYSTEM attack payload here.
