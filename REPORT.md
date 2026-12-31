# Release verification: v0.6.0-signed

**Status: BLOCKED.** All four mandatory pinned files are present on disk in the delivered tree and match their exact required SHA-256 values (including `.github/workflows/build-signed-msi.yml` with the `C:\ff` short clone path and `diag` failure-log job), and all local pre-release gates pass. No live GitHub push, CI workflow run, strict gate pass, or public release asset publication could be performed or verified from this unauthenticated standalone directory.

## Pinned file hashes

| File | SHA-256 | Present & Verified on Disk |
|---|---|---|
| `.github/workflows/build-signed-msi.yml` | `2e5d2ccf13fd734d16912a0c0e59185a3d9d2b6bcc8d8b0c119ee485fda3918a` | yes |
| `scripts/build-and-sign-msi.ps1` | `13d5f1307f83ca746058fa4dc2e15e4d13dbaabaa178d4f46c5bfd1d7b7dba95` | yes |
| `scripts/verify-and-scan-msi.ps1` | `a6407348f1b63ee113a2f9fe8727c88fd961c289206d4227cdc4dc3264e26396` | yes |
| `scripts/compare-msi-contents.ps1` | `fce3eede8800ea104d30f8fb0ae91ebcb8de2ba0bca9bcdb8a7ed05e34a66cd0` | yes |

## Local verification

- `python3 scripts/validate_inputs.py --root .`: PASS (exit 0; all 12 required files including `.github/workflows/build-signed-msi.yml`, all 4 pinned SHA-256 hashes, all 13 workflow action SHA pins, and 0 symlinks).
- `python3 scripts/check_secret_hygiene.py --root .`: PASS (exit 0; 31 files scanned, 0 findings).
- `python3 scripts/acceptance_gate.py --root . --pre-release`: PASS (exit 0; verifies `release_tooling`, `workflow_present`, `pinned_file_hashes` 4/4, and `validate_inputs`).
- `python3 scripts/acceptance_gate.py --root . --strict`: NOT PASSED / BLOCKED (requires live published `v0.6.0-signed` release assets, Windows Authenticode/Defender/diff outputs, and Linux ClamAV scan results from CI).

## CI and release status

The target repository is `Code-Manager-Factory-Apps/freefall-msi-pin-4-files-verbatim-workfl`, branch `main`, release tag `v0.6.0-signed`. This delivered directory contains no `.git` metadata or configured remote, and `gh auth status` reports no logged-in GitHub host. Consequently, committed-tree Git identity on remote `main` is not verified, no push or GitHub Actions dispatch was executed, and workflow run ID, conclusion, Linux scan results, strict gate pass, and release asset sizes remain `null` / unverified.

The six expected release asset names are listed in [release-verification-report.json](release-verification-report.json) with `size_bytes: null` and `verified: false`. No green CI or public download claim is made.
