# Security Auditor Review

**Verdict: PASS — post-remediation controls address the prior private-key cleanup, client-signature verification, action-pinning, and trust-guide gaps; residual release-job risks are documented below.**

This re-audit examined the 4 verbatim pinned pipeline files (`.github/workflows/build-signed-msi.yml`, `scripts/build-and-sign-msi.ps1`, `scripts/verify-and-scan-msi.ps1`, `scripts/compare-msi-contents.ps1`), the remediated Python tooling, the strengthened certificate trust guide (`docs/INSTALL-CERTIFICATE-GUIDE.md`), and the UI modules.

## Remediations Verified

1. **Strict private-key purge assertions (`scripts/build-and-sign-msi.ps1:370-397`):** The `finally` block now deletes `Cert:\CurrentUser\My\$($cert.Thumbprint)` with `-DeleteKey -Force -ErrorAction Stop` (with `certutil -delstore -user My` fallback), throws `SECURITY FAILURE` if the store entry remains, and throws `SECURITY FAILURE` if any `.pfx`, `.p12`, `.key`, or `.pvk` files exist in `$OutDirResolved`. `build-sign-meta.json` records `private_key_purged = $true`.
2. **Client executable Authenticode verification wired (`.github/workflows/build-signed-msi.yml:122-125`, `scripts/verify-and-scan-msi.ps1:16, 149-150, 177-178, 202`):** The workflow passes `-ClientExePath C:/ff/clients/windows/packaging/out/stage/bin/freefall-windows.exe` to the verifier, which validates path existence, checks its Authenticode signature, and includes `$clientValid` in the overall `PASS` gate.
3. **Workflow action SHA pin enforcement (`scripts/validate_inputs.py:13-18, 141-183`):** `check_workflow_action_pins` parses every `uses:` line in `.github/workflows/build-signed-msi.yml`, requires 40-character commit SHAs, and enforces exact matches against `ACTION_PINS`.
4. **Exact 3-executable diff classification (`scripts/compare-msi-contents.ps1:531-541`):** Only `PFiles64/Freefall/bin/(freefall-windows|freefall-brain|freefall).exe` are classified as `build_generated_executable` with both `upstream_sha256` and `signed_sha256` logged; all other payload files must remain byte-identical (with `dist-info/RECORD` metadata-only path parity).
5. **Strengthened trust guide (`docs/INSTALL-CERTIFICATE-GUIDE.md`):** Out-of-band SHA-1 thumbprint and SHA-256 fingerprint verification is an explicit prerequisite before `Root` import, and `Root` vs `TrustedPublisher` and `CurrentUser` vs `LocalMachine` trust scopes and removal steps are clearly explained.

## Residual Risks (Transparently Accepted)

- **Low — automated release publication on `main` (`.github/workflows/build-signed-msi.yml:389-431, 511`):** The publish job uses `contents: write`, `persist-credentials: true`, and `gh release upload "$RELEASE_TAG" release-assets/* --clobber` without a GitHub Environment manual approval gate. This is inherent to the automated single-tag release workflow and is mitigated by branch access controls, upstream parity comparison, and post-publish live SHA-256 verification.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No hidden payload or unauthorized download logic; `compare-msi-contents.ps1` verifies upstream payload parity and restricts rebuild variance to the 3 known `build_generated_executable` binaries plus `dist-info/RECORD` metadata. |
| supply-chain tampering | assessed | Upstream commit (`fa158a33c32015ba89e0bc81e23e38678ca09824`), upstream MSI SHA-256, and all 13 workflow `uses:` references are pinned and validated by `scripts/validate_inputs.py`. Automated `contents: write` release clobbering remains a documented low residual risk. |
| credential exfiltration | assessed | VT API key is scoped to the lookup step; ephemeral signing keys are strictly purged and asserted absent in `scripts/build-and-sign-msi.ps1:374-397`; `scripts/check_secret_hygiene.py` confirms zero leaked secrets or private key files. |
| prompt injection | assessed | Repository JSON and evidence strings are rendered via `textContent` / text nodes (`shared/dom.js`); no repository data is evaluated as shell or code. |
| privacy/data breach | assessed | Only public certificates (`.cer`/`.pem`) and build/scan metadata are published; no user telemetry or private key material is collected or exposed. |
| unnecessary network or shell commands | assessed | Network calls are limited to upstream MSI fetch, Authenticode timestamping, optional VT hash lookup, and release publication/verification. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
