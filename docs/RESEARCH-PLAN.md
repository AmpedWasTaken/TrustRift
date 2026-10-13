# Towards an original four-step vulnerability chain

This is a **research plan**, not a claim that the included PoC exploits multiple CVEs.

## What would distinguish actual exploit research?

### Stage 1 — Initial code execution
- Required: a *specific, documented vulnerability* that causes code to run under a restricted user/token.
- Capture: exact vulnerable software version, patch identity, process token and integrity level.
- Negative control: patched version rejects the triggering input.
- Status here: **only normal Windows `CreateProcessW` is demonstrated**.

### Stage 2 — Security boundary escape
- Required: a separate *real* vulnerability responsible for crossing an OS-enforced process/sandbox boundary, with no unrelated changes in trust or configuration.
- Capture: same forbidden operation denied before and permitted after the vulnerability, with matching process token and version evidence.
- Status here: **the boundary is proven to block write access**; this project does **not** cross it through an exploit.

### Stage 3 — Privilege escalation
- Required: a documented Windows privilege boundary crossing from a restricted token to a more privileged security context.
- Capture: `GetTokenInformation`, audit telemetry, debugger evidence, and independent rights checks before/after.
- Negative control: patched Windows build blocks the same operation.
- Status here: **original DACL restored by its authorized owner**, without token changes. This is **not LPE**.

### Stage 4 — Proof of impact
- Required: a harmless, tightly scoped operation that could not occur before the *actual exploitable* security boundary was crossed.
- Capture: target evidence, access checks, artifact hash and cleanup behavior, both vulnerable and patched.
- Status here: **real file write and read-back under unchanged privileges**, made possible by authorized ACL restoration.

## Acceptance criteria for any claimed CVE chain

1. Each selected CVE is independently sourced and the affected OS/browser versions overlap.
2. The output primitive of CVE-A meets the required access context of CVE-B.
3. Every stage has authentic evidence from an isolated VM, not guessed payloads, placeholder traces or screenshots of the wrong build.
4. The combined result is demonstrably more capable than any one vulnerability alone.
5. Removing one necessary vulnerability prevents the full outcome.
6. A matched patched build blocks the corresponding stage.
7. The original discoverers are credited. Novelty requires prior-art review; combination by itself does not guarantee a new CVE.

## Suggested research tools

- WinDbg Preview + Microsoft public symbols, `!process`, `!token`, `!handle`, `!analyze -v`.
- Process Monitor for access decisions and file/registry activity.
- Sysmon for process ancestry / identity claims.
- Native Windows SDK calls for token/integrity/process evidence.
- Windows VMs with documented build number **and installed cumulative update KB**.

A real original Windows 0-day chain cannot honestly be represented by taking three unrelated public PoCs and running them sequentially.
