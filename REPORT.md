# Release verification: v0.6.0-signed

**Status: BLOCKED.** The four pinned files match the required SHA-256 values, and all requested local validation gates passed. No live CI run or release asset could be verified.

## Pinned file hashes

| File | SHA-256 | Verified |
|---|---|---|
| `.github/workflows/build-signed-msi.yml` | `2e5d2ccf13fd734d16912a0c0e59185a3d9d2b6bcc8d8b0c119ee485fda3918a` | yes |
| `scripts/build-and-sign-msi.ps1` | `13d5f1307f83ca746058fa4dc2e15e4d13dbaabaa178d4f46c5bfd1d7b7dba95` | yes |
| `scripts/verify-and-scan-msi.ps1` | `a6407348f1b63ee113a2f9fe8727c88fd961c289206d4227cdc4dc3264e26396` | yes |
| `scripts/compare-msi-contents.ps1` | `fce3eede8800ea104d30f8fb0ae91ebcb8de2ba0bca9bcdb8a7ed05e34a66cd0` | yes |

## Local verification

- `python3 scripts/validate_inputs.py`: PASS (exit 0; no symlinks).
- `python3 scripts/check_secret_hygiene.py`: PASS (33 files scanned, no findings).
- `python3 scripts/acceptance_gate.py --root . --pre-release`: PASS (exit 0).
- Temporary-directory dry run of `render_evidence_bundle.py`, followed by `acceptance_gate.py --pre-release` on the temporary tree: PASS (both exit 0); temporary files were removed.

## CI and release status

The repository is `Code-Manager-Factory-Apps/freefall-msi-pin-4-files-verbatim-workfl`, expected branch `main`, tag `v0.6.0-signed`. This checkout is local lane branch `slice/08-verify-hashes-push-watch-ci-` at `db4a6af21bf4b84c8bf21c5067172a0f9f2a02e2`; that SHA is not verified as remote `main`. `git remote -v` returned no configured remote, `gh auth status` reported no logged-in GitHub host, and this lane is expressly prohibited from running `git push`. Therefore no push or authenticated GitHub workflow/release query was performed. Run ID and conclusion are unavailable.

The six expected release asset names are listed in [release-verification-report.json](release-verification-report.json); each size is `null` because the release has not been verified from this lane. No green CI or public download claim is made.
