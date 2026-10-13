# Attack Chain 2 — CVE-2026-85046 V8 Vulnerability Research

**A source-backed, non-weaponizing vulnerability regression experiment.**

This project **replaces the previous Windows ACL exercise**, which was not an exploit. The original experiment remains visible in Git history for transparency. Do not present it as privilege escalation.

## Real-world chain: BlueMoon, September 2026

Proofpoint and Volexity documented three separate vulnerabilities used together in real attacks. This sequence was publicly documented before this repository existed: **it is not a newly discovered exploit chain.**

| Stage | Vulnerability | Boundary | Independent reproduction in this repository |
| --- | --- | --- | --- |
| 1 | CVE-2026-85046 | Chromium V8 JIT representation/type confusion | **Runnable invariant probe; real vulnerable/fixed builds still need testing** |
| 2 | CVE-2026-87491 | V8 / WebAssembly sandbox escape | **Not reproduced** |
| 3 | CVE-2026-85880 | Windows ALPC kernel local privilege escalation | **Not reproduced** |
| 4 | Follow-on activity, not a separate CVE | More privileged process execution observed by researchers | **Not reproduced** |

**This is NOT a ready-to-run browser-to-SYSTEM exploit.** It does not escape a browser sandbox, execute shellcode, elevate to SYSTEM, exploit the Windows kernel, or prove an unreported CVE chain.

## What is genuinely technical here?

The first BlueMoon CVE has a publicly documented **real V8 source-code defect**, an upstream patch, and a regression test:

- [Chromium security issue 542403045](https://issues.chromium.org/issues/542403045)
- [V8 security fix e0562d87ad9c17042b581582c99237d798572e67](https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67)
- [Original V8 regression test](https://github.com/v8/v8/blob/e0562d87ad9c17042b581582c99237d798572e67/test/mjsunit/regress/regress-crbug-542403045.js)

The first-stage test checks whether optimized Array.prototype.sort leaves behind an impossible internal representation: a Smi-only array that still holds an earlier HeapObject. It reports only INVARIANT_VIOLATED or INVARIANT_HELD. **It does not leak pointers or gain an exploit primitive.**

## Real reproduction using historical and patched V8 d8 binaries

Prepare two **locally supplied research builds** of the V8 d8 engine in an isolated VM: one vulnerable revision and a matched build with the upstream fix. Neither the code nor this repository downloads vulnerable binaries or launches a browser.

Run a single check with the native V8 debugger shell:

~~~powershell
& 'C:\research\fixed\d8.exe' --allow-natives-syntax --maglev .\poc\v8_invariant_probe.js
~~~

Compare two actual binaries and record SHA-256 hashes, commands, exit codes and raw outputs:

~~~powershell
python -m tools.compare_v8 --vulnerable-d8 'C:\research\vulnerable\d8.exe' --patched-d8 'C:\research\fixed\d8.exe' --output evidence\v8-comparison.json
~~~

**Expected if the reproducer works on matching builds, not an observed result yet:**

| Genuine vulnerable build | Genuine patched build |
| --- | --- |
| INVARIANT_VIOLATED | INVARIANT_HELD |

If any result is inconclusive, the tool refuses to claim the differential was demonstrated.

## Other two CVEs: source and host evidence

**Stage 2 — CVE-2026-87491:** The real V8 upstream fix is [36079c36283aaf3d0cee0797e46ddc278988f7f2](https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2), which changes `WasmGetOwnProperty` behavior. Its upstream regression file is [regress-543557673.js](https://github.com/v8/v8/blob/36079c36283aaf3d0cee0797e46ddc278988f7f2/test/mjsunit/sandbox/regress/regress-543557673.js). We verify the *actual fixing source*, not a made-up sandbox escape. The upstream regression uses special V8 sandbox-testing mechanisms; it is not a normal browser JavaScript exploit.

Verify the real upstream Git commits for **both V8 CVEs** using your own local V8 checkout:

~~~powershell
python -m tools.v8_source_audit --repo "C:\src\v8"
~~~

The output contains actual commit hashes, file lists, and evidence that these are source-verification checks only.

**Stage 3 — CVE-2026-85880:** Microsoft describes a Windows ALPC kernel privilege-escalation flaw. The repository now includes **read-only Windows OS update evidence collection** and a comparator against Microsoft's published affected-version boundaries as listed by NVD. Neither tool attempts kernel exploitation or claims SYSTEM access.

~~~powershell
.\scripts\windows_kernel_evidence.ps1 -OutputPath evidence\windows-kernel-evidence.json
python -m tools.windows_build_audit --evidence evidence\windows-kernel-evidence.json
python -m tools.windows_build_audit --version 10.0.19045.7725
~~~

The script records the current OS version/UBR, a list of installed hotfixes and current token privilege listing; **do not publish unsanitized endpoint data**. A build below Microsoft's patch baseline does not prove successful exploitation. Builds omitted from NVD's affected-version mapping (including Windows 11 build 22000) are explicitly reported as unmapped, rather than guessed.

Primary references:
- [V8 stage 2 fixing commit](https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2)
- [Microsoft CVE-2026-85880](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880)
- [NVD CVE-2026-85880](https://nvd.nist.gov/vuln/detail/CVE-2026-85880)

**Nothing in these stage-2/3 additions executes a sandbox escape or elevates a Windows token.** Those stages remain **not reproduced**.

## Tests for the evidence harness

~~~powershell
python -m unittest discover -s tests -v
~~~

The original seven offline unit tests, plus tests for V8 fixing-commit provenance and Windows published patch baselines, validate evidence classification. They use mocked subprocess results — **they are not a real vulnerability reproduction and must not be described as one**.

## Evidence and limitations

A genuine report should include the exact source commits, d8 binary hashes, build configuration, host information, timestamps, actual stdout/stderr, and a patched negative control. Actual execution of historical d8 binaries, Windows evidence collection, and kernel debugging have **not** been performed by this project in the current environment. The newly added tests have not been independently run here.

- [Published chain and boundaries](docs/CHAIN.md)
- [Upstream provenance and evidence requirements](docs/PROVENANCE.md)
- [Original Proofpoint investigation](https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit)
- [Original Volexity investigation](https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/)

**Credit:** original vulnerability finders, V8 maintainers and incident responders retain attribution. Independent work here is the restricted invariant-check adaptation and reproducibility/evidence harness.
