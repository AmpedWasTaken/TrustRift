# Security and research scope

The Windows PoC creates **only its own uniquely named file under the current user's TEMP directory**. It creates one controlled child process, queries the current token, temporarily applies an explicit deny-write ACE to that file, checks an OS access denial, restores the original ACL, and writes a harmless marker. It does **not** alter system files, services, user accounts, registry persistence, process privileges, or OS protections.

The "authorized ACL restoration" stage is not a Windows privilege-escalation vulnerability. There is no claim of a 0-day, an independently discovered CVE combination or a working sandbox escape. The program neither runs shellcode nor fetches external payloads.

The original ACL is preserved and restoration is attempted on error. If the process is forcibly terminated after changing the file DACL, the newly created temp file may retain the deny-write ACE; deletion of that **test artifact only** may be required. No existing files are modified.

For genuine CVE discovery, use isolated VMs, legitimate debugging, patch comparison, and coordinated disclosure. Do not publish unsupported exploitation claims.
