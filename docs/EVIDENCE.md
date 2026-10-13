# Evidence requirements for a genuinely novel Windows vulnerability

Every claim must be tied to real host evidence, no placeholder screenshots or fabricated debugger output.

## Host fingerprint
- Windows version, build and cumulative update KB:
- VM isolation details:
- Relevant COM CLSID/AppID/service:
- Service executable SHA-256, file version and signer:
- WinDbg version, symbol source, dump or trace hash:
- TrustRift Git commit:

## Reproduction checkpoints

| Stage | Required observed behavior | State today |
| --- | --- | --- |
| Initial restricted context | Token attributes and independently verified access denial | NOT DONE |
| Cross-process trust boundary | Registered COM/service link and actual authorization failure | NOT DONE |
| Elevation boundary | Previously impossible right available without authorized policy change | NOT DONE |
| Impact / patch delta | Controlled forbidden action + patched negative control | NOT DONE |

## Alternative explanations to rule out

Documented COM broker operation, prior elevation, administrator consent, normal system-service behavior, expected registry difference, disabled security protections, or inconsistent affected/patched builds.

Never equate a LocalSystem service with a vulnerability. The bundled fixture is synthetic and does not count as evidence.

Coordinate any independently reproduced previously unknown security flaw with Microsoft Security Response Center before disclosure.
