# Primary research references

Microsoft documents the COM metadata used in TrustRift:

- COM CLSID: https://learn.microsoft.com/en-us/windows/win32/com/clsid-key-hklm
- COM LocalService: https://learn.microsoft.com/en-us/windows/win32/com/localservice
- COM RunAs: https://learn.microsoft.com/en-us/windows/win32/com/runas
- COM security defaults: https://learn.microsoft.com/en-us/windows/win32/com/com-security-defaults
- DCOM launch and access rights: https://github.com/MicrosoftDocs/win32/blob/docs/desktop-src/com/dcom-security-enhancements-in-windows-xp-service-pack-2-and-windows-server-2003-service-pack-1.md

Independent academic prior art:
- Lee et al., Agentic Vulnerability Reasoning on Windows COM Binaries, May 2026: https://arxiv.org/abs/2605.05000

This is technical background, not evidence of TrustRift discovering new flaws. Novelty must be established by a thorough prior-art review and independent reproducibility.

## Real historical privilege-escalation example

- Google Project Zero (James Forshaw), Windows Exploitation Techniques: Dangling COM Object Registrations (September 21, 2026): https://projectzero.google/2026/09/windows-dangling-com.html
- Project Zero issue 538151139 (CVE-2026-66804): https://project-zero.issues.chromium.org/issues/538151139
- Microsoft advisory CVE-2026-66804: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-66804

This case is existing published prior art, not a new TrustRift discovery. All current verification code is non-exploiting.
