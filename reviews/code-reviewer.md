# Code Reviewer Review

**Verdict: PASS — all previously flagged pipeline wiring, input-validation, and MSI diff-classification issues are resolved; residual provenance and release-metadata notes are documented below.**

This re-audit verified the 4 verbatim pinned files, the Python validation/evidence/gate scripts, the certificate trust guide, and the UI rendering modules.

## Remediations Verified

1. **Client executable verification wired (`.github/workflows/build-signed-msi.yml:122-125`; `scripts/verify-and-scan-msi.ps1:16, 149-150, 177-178, 202`):** The workflow now passes `-ClientExePath C:/ff/clients/windows/packaging/out/stage/bin/freefall-windows.exe` to `verify-and-scan-msi.ps1`. Both `msi` and `client_exe` Authenticode signatures are recorded in `windows-verify.json` and enforced by `scripts/acceptance_gate.py`.
2. **Workflow action pins bound to manifest (`scripts/validate_inputs.py:13-18, 141-183`):** `check_workflow_action_pins` parses every `uses:` reference in `.github/workflows/build-signed-msi.yml`, rejects unpinned or non-40-char SHAs, and verifies each action against `ACTION_PINS` (all 13 references pass).
3. **Exact 3-exe `build_generated_executable` classification (`scripts/compare-msi-contents.ps1:531-541`):** The content-comparison script classifies only `PFiles64/Freefall/bin/(freefall-windows|freefall-brain|freefall).exe` as `build_generated_executable` and logs both `upstream_sha256` and `signed_sha256` in `allowed_diffs`, without widening the allowlist to any other binaries.
4. **Private-key purge assertions (`scripts/build-and-sign-msi.ps1:374-397`):** The `finally` block enforces deletion of the ephemeral signing certificate/private key and fails the build if any `.pfx`, `.p12`, `.key`, or `.pvk` files remain in `$OutDirResolved`.
5. **Trust guide prerequisite (`docs/INSTALL-CERTIFICATE-GUIDE.md`):** Out-of-band SHA-1/SHA-256 thumbprint verification is explicitly required before `Root` import, with clear `CurrentUser` vs `LocalMachine` scope guidance and thumbprint-based removal commands.

## Residual Risks (Transparently Accepted)

- **Low — same-run `SHA256SUMS.txt` scope (`scripts/render_evidence_bundle.py`, `.github/workflows/build-signed-msi.yml`):** `SHA256SUMS.txt` attests to transfer integrity of the 6 release assets produced in that CI run rather than independent third-party provenance; independent provenance rests on the pinned upstream commit (`fa158a33c32015ba89e0bc81e23e38678ca09824`), pinned upstream MSI SHA-256, and `compare-msi-contents.ps1` parity results.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No extra payload injection in reviewed scripts; `compare-msi-contents.ps1` enforces byte-for-byte parity outside the 3 `build_generated_executable` binaries and `dist-info/RECORD` metadata. |
| supply-chain tampering | assessed | Upstream commit, upstream MSI SHA-256, and all 13 workflow action SHAs are pinned and checked by `validate_inputs.py`. Same-run `SHA256SUMS.txt` is clearly scoped as release-transfer integrity alongside upstream parity evidence. |
| credential exfiltration | assessed | No unexpected credential transmission; `scripts/build-and-sign-msi.ps1:374-397` asserts ephemeral key purge and `scripts/check_secret_hygiene.py` exits 0 with zero findings. |
| prompt injection | assessed | `shared/dom.js` uses `textContent` and safe DOM construction; JSON-driven UI components do not interpret repository strings as HTML. |
| privacy/data breach | assessed | Evidence contains build, scan, and public certificate metadata only; no user telemetry or personal data collection. |
| unnecessary network or shell commands | assessed | All network and shell invocations map directly to build, signing, scanning, verification, and release steps; `-ClientExePath` is now properly wired. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
