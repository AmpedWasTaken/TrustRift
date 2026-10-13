# Published BlueMoon attack chain — primary-source analysis

**This chain was already known.** Proofpoint and Volexity reported the BlueMoon chain on September 9, 2026.

1. **CVE-2026-85046:** V8 optimized Array.prototype.sort type confusion gives the attacker a starting browser-engine memory corruption weakness. The upstream V8 commit and regression code are public. This repository provides only a non-weaponizing invariant check for that first stage.
2. **CVE-2026-87491:** A *separate* V8/WebAssembly sandbox escape was used to defeat engine isolation. This repository does **not** include its exploit or demonstrate execution outside the V8 sandbox.
3. **CVE-2026-85880:** The attackers used a Windows kernel ALPC vulnerability to move beyond the browser renderer's OS privilege restrictions. This repository does **not** reproduce kernel privilege escalation.
4. **Follow-on execution:** incident responders observed additional operations after compromise. These are campaign observations, **not an independently reproduced fourth exploit or fourth CVE**.

A V8 representation invariant violation is not equivalent to arbitrary memory read/write. It also cannot prove native renderer execution or SYSTEM privileges. Each transition requires separate evidence.

## Credible reproduction criteria

- Vulnerable/fixed versions must match real sources and binary SHA-256 hashes.
- Stage 1 needs observed V8 internal-state output for vulnerable and fixed d8 builds.
- Stage 2 requires evidence of crossing the V8 sandbox, not merely a JavaScript exception or crash.
- Stage 3 requires observed OS security-boundary change on an affected Windows build with an appropriate patched negative control.
- Stage 4 needs an independently verified controlled result.
- Unperformed stages are never labeled confirmed.

## Primary sources

- Chromium issue 542403045: https://issues.chromium.org/issues/542403045
- V8 fix commit e0562d87: https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
- Proofpoint: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
- Volexity: https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
- Microsoft: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880
