# Research provenance

**Original V8 report:** https://issues.chromium.org/issues/542403045

**V8 upstream fix:** https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67

**Original upstream regression:** https://github.com/v8/v8/blob/e0562d87ad9c17042b581582c99237d798572e67/test/mjsunit/regress/regress-crbug-542403045.js

The repository's JavaScript probe is a **limited, attributed adaptation** of the publicly available V8 regression technique. The V8 upstream source carries a BSD-style license. This repository does not claim ownership of the discovery or original regression logic.

Original independent research contribution: Python differential runner with recording of executable SHA-256, command, exit code, UTC timestamp and captured output. It does not auto-download or package a vulnerable binary. Unexpected results, crashes and timeouts do not count as success.

## Evidence checklist

- Source checkout/revision for each comparison binary
- Compiler configuration and actual V8 flags
- SHA-256 for vulnerable and patched d8 executable
- Actual exit code, stdout and stderr per run
- Negative control on a matching build with the fix
- Crash logs, if any, attributed to the correct build and process
- A label saying which exploit stages were independently reproduced

**Current state:** Local unit tests of the comparison code passed. Genuine vulnerable and patched d8 runtimes, Windows sandbox escape and ALPC kernel exploit were **not executed**. Neither a new CVE nor a novel chain has been identified.
