# Evidence and reporting

## What the included code truly proves

- **Execution:** Windows started a controlled child process and returned its exit status.
- **Access control:** Windows returned `ERROR_ACCESS_DENIED` when opening an explicitly write-denied file.
- **Authorized ACL restoration:** Windows accepted a legitimate ACL update on the file created by this user, while integrity level and elevation status stayed unchanged.
- **Impact:** the user wrote and read back a marker in the same file after restoring its ACL.

**It does not prove** SYSTEM access, sandbox escape, token theft, a kernel vulnerability, or a specific Windows CVE.

## Collect reproducible Windows output

~~~powershell
Get-ComputerInfo | Select-Object WindowsProductName, OsBuildNumber, WindowsVersion
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5
.scriptserify.ps1
~~~

Record the executed binary's SHA-256 (`Get-FileHash`), commit SHA (`git rev-parse HEAD`), OS build and cumulative update, and sanitized JSON output. Do not attach real token identifiers or private filesystem paths.

## Proof standards

- Confirm the baseline *denies* a protected action.
- Record exactly which security boundary changes.
- Independently verify the final artifact, not just a printed `PASS`.
- Repeat tests on patched/unpatched builds when researching a genuine CVE.
- Publish the debugger trace, patched source reference, and negative control.

Until all of the above is established, label research as a **candidate** or **demonstration**, not an undisclosed exploit chain.
