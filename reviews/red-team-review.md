# Adversarial Red-Team Review

**Verdict: PASS — the trust-bootstrap guide now requires out-of-band thumbprint verification before Root import, and signing/verification/diff controls close the prior unverified-client and key-cleanup gaps; residual attacker surfaces are documented transparently.**

This re-audit evaluated the remediated pipeline and trust documentation from an adversarial perspective, testing substitution, trust-bootstrap abuse, and key-retention scenarios.

## Remediations Verified

1. **Out-of-band thumbprint prerequisite & Root scope clarity (`docs/INSTALL-CERTIFICATE-GUIDE.md`):** Users are explicitly instructed to inspect the `.cer` SHA-1 thumbprint and SHA-256 fingerprint via PowerShell and verify them against an independent out-of-band reference *before* importing into `Root`. The guide clearly explains the breadth of `Root` trust, distinguishes `CurrentUser` (narrower) from `LocalMachine` (machine-wide), and provides exact thumbprint-targeted removal steps for both `Root` and `TrustedPublisher`.
2. **Strict ephemeral key purge (`scripts/build-and-sign-msi.ps1:374-397`):** The `finally` block deletes the ephemeral key from `Cert:\CurrentUser\My`, falls back to `certutil -delstore -user My` if needed, and throws `SECURITY FAILURE` if the certificate or any `.pfx`/`.p12`/`.key`/`.pvk` file persists.
3. **Signed client exe verified (`.github/workflows/build-signed-msi.yml:122-125`, `scripts/verify-and-scan-msi.ps1:16, 149-150, 177-178, 202`):** An attacker cannot slip an unsigned or differently signed `freefall-windows.exe` past `verify-and-scan-msi.ps1`, because `-ClientExePath` is now passed and enforced.
4. **Tight 3-exe rebuild allowlist (`scripts/compare-msi-contents.ps1:531-541`):** Only the 3 expected build-generated executables (`freefall-windows.exe`, `freefall-brain.exe`, `freefall.exe`) are classified as `build_generated_executable`, preventing arbitrary binary additions or modifications from passing Step 11.
5. **Workflow action SHA pin check (`scripts/validate_inputs.py:141-183`):** `validate_inputs.py` blocks workflow-only action pin drift by checking all 13 `uses:` references against `ACTION_PINS`.

## Residual Risks (Transparently Accepted)

- **Low — mutable `v0.6.0-signed` release tag (`.github/workflows/build-signed-msi.yml:389-431, 511`):** The automated publish job holds `contents: write` and uses `--clobber` on `v0.6.0-signed`. A compromised commit on `main` could replace release assets; this is mitigated by repository branch protections, strict gate verification, and out-of-band thumbprint verification in `docs/INSTALL-CERTIFICATE-GUIDE.md`.
- **Low — plain HTTP Authenticode timestamping (`scripts/build-and-sign-msi.ps1:112-140`):** Timestamp requests use four HTTP TSA URLs with fallback. An on-path attacker could disrupt timestamping (causing a build failure or fallback), though they cannot forge the locally generated Authenticode signature.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No hidden payload logic in checked-in scripts; `compare-msi-contents.ps1` restricts payload differences to the 3 `build_generated_executable` binaries and `dist-info/RECORD` metadata. |
| supply-chain tampering | assessed | Pinned upstream commit, pinned action SHAs validated by `validate_inputs.py`, and out-of-band thumbprint verification mitigate substitution. Mutable tag clobbering on `main` remains a documented low residual risk. |
| credential exfiltration | assessed | VT key is step-scoped; ephemeral signing keys are strictly purged and asserted absent (`scripts/build-and-sign-msi.ps1:374-397`); secret hygiene scan passes with zero findings. |
| prompt injection | assessed | Repository data is rendered safely as text; upstream build execution is pinned to commit `fa158a33c32015ba89e0bc81e23e38678ca09824`. |
| privacy/data breach | assessed | Only public certificates and build evidence are published; `docs/INSTALL-CERTIFICATE-GUIDE.md` now mitigates blind Root trust via mandatory out-of-band thumbprint verification and clear removal instructions. |
| unnecessary network or shell commands | assessed | Network calls align with documented pipeline tasks; plain-HTTP TSA fallback (`scripts/build-and-sign-msi.ps1:112-140`) is documented as a low residual availability risk. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
