# Technical design and trust limitations

## Live data from Windows

- COM AppID metadata from HKLM/SOFTWARE/Classes/AppID: RunAs, LocalService and whether explicit registry ACLs are configured.
- COM CLSID metadata from HKLM/SOFTWARE/Classes/CLSID: AppID link.
- Win32_Service inventory: configured service identity and current service state.
- Current caller token admin role from WindowsIdentity/WindowsPrincipal.
- Separate C++17 executable queries its own token with OpenProcessToken and GetTokenInformation.

All collection is read-only. The application does not call CoCreateInstance, open remote RPC endpoints, alter security descriptors or query privileged process tokens.

## Offline analysis graph

Client token metadata → CLSID → AppID → configured COM service → declared service identity.

Each relationship comes from a real registry/service observation. The identity classifier distinguishes LocalSystem, LocalService, NetworkService, interactive/unknown, and custom accounts. A LocalService-linked service identity supersedes a RunAs hint (documented Windows COM behavior).

The resulting priority queue is intended to help choose code for manual review, NOT to assert authorization bypass or privilege escalation. Presence of LaunchPermission or AccessPermission entries is not an effective-permissions verdict: COM can have machine defaults and programmatic security.

## Before/after snapshots

The diff module compares AppIDs, CLSIDs and service identities from two collected inventories. It never claims that observed changes are patched CVEs: Windows update differences can reflect unrelated configuration drift. Truncated inventories are flagged.

## Safety constraints

- Collector operates on localhost only, using registry and CIM reads.
- No COM activation, fuzzing, DLL injection, shellcode, remote service enumeration or token privilege adjustment.
- JSON input size capped at 12 MiB, collection capped at 25,000 records.
- Local inventory may reveal host configuration: never publicly commit it.
- GitHub Actions run manually only to preserve quota.
