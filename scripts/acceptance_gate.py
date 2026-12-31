#!/usr/bin/env python3
"""Run local and release evidence checks for Freefall MSI publication."""
import argparse
import hashlib
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

REVIEW_NAMES = ("security-auditor", "code-reviewer", "red-team-review")
THREAT_KEYS = ("malware", "persistence", "network", "privilege", "data_loss", "supply_chain")
PINNED_FILE_SHA256 = {
    ".github/workflows/build-signed-msi.yml": "2e5d2ccf13fd734d16912a0c0e59185a3d9d2b6bcc8d8b0c119ee485fda3918a",
    "scripts/build-and-sign-msi.ps1": "13d5f1307f83ca746058fa4dc2e15e4d13dbaabaa178d4f46c5bfd1d7b7dba95",
    "scripts/verify-and-scan-msi.ps1": "a6407348f1b63ee113a2f9fe8727c88fd961c289206d4227cdc4dc3264e26396",
    "scripts/compare-msi-contents.ps1": "fce3eede8800ea104d30f8fb0ae91ebcb8de2ba0bca9bcdb8a7ed05e34a66cd0",
}


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def live_msi(url):
    """Return (ok, detail), retrying transient HEAD failures three times."""
    if not url:
        return False, "release MSI URL is missing"
    last = "request failed"
    for attempt in range(3):
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Freefall-release-acceptance/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                size = int(response.headers.get("Content-Length", "0") or 0)
                if response.status == 200 and size > 20 * 1024 * 1024:
                    return True, f"HTTP 200, {size} bytes"
                last = f"HTTP {response.status}, content length {size}"
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            last = str(exc)
        if attempt < 2:
            time.sleep(1)
    return False, last


def add(results, name, ok, detail=""):
    results.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})


def run_script(root, relative, args=()):
    path = root / relative
    if not path.is_file():
        return False, f"missing {relative}"
    proc = subprocess.run(["python3", str(path), *args], cwd=root, capture_output=True, text=True)
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-1000:]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pre-release", action="store_true")
    mode.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    results = []

    tooling = all((root / p).is_file() for p in (
        ".github/workflows/build-signed-msi.yml",
        "scripts/render_evidence_bundle.py", "scripts/acceptance_gate.py", "scripts/run_release_pipeline.py",
        "scripts/validate_inputs.py", "scripts/check_secret_hygiene.py", "scripts/vt_hash_lookup.py",
        "scripts/build-and-sign-msi.ps1", "scripts/verify-and-scan-msi.ps1", "scripts/compare-msi-contents.ps1",
    ))
    add(results, "release_tooling", tooling)
    workflow_exists = (root / ".github/workflows/build-signed-msi.yml").is_file()
    add(results, "workflow_present", workflow_exists, "" if workflow_exists else "missing .github/workflows/build-signed-msi.yml")
    pin_errors = []
    for rel, expected in PINNED_FILE_SHA256.items():
        target = root / rel
        if not target.is_file():
            pin_errors.append(f"missing {rel}")
        else:
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual != expected:
                pin_errors.append(f"{rel} sha256 mismatch ({actual} != {expected})")
    add(results, "pinned_file_hashes", not pin_errors, "; ".join(pin_errors) if pin_errors else f"{len(PINNED_FILE_SHA256)}/4 verified")
    ok, detail = run_script(root, "scripts/validate_inputs.py", ("--root", str(root)))
    add(results, "validate_inputs", ok, detail)
    if args.strict:
        evidence = read_json(root / "data/evidence.json")
        release = evidence.get("release", {}) if isinstance(evidence, dict) else {}
        ok, detail = live_msi(release.get("msi_url") if isinstance(release, dict) else None)
        add(results, "live_release_msi", ok, detail)
        digest = str(release.get("msi_sha256", "")) if isinstance(release, dict) else ""
        downloaded = str(release.get("downloaded_sha256", "")) if isinstance(release, dict) else ""
        valid_digest = re.fullmatch(r"[0-9a-fA-F]{64}", digest) is not None
        add(results, "release_sha256", valid_digest and release.get("msi_verified") is True and
            release.get("sha256_match") is True and downloaded.lower() == digest.lower(),
            f"valid_sha256={valid_digest}; msi_verified={release.get('msi_verified') is True}; sha256_match={release.get('sha256_match') is True}")
        signatures = evidence.get("signatures", {})
        def signature_ok(value):
            if not isinstance(value, dict):
                return False
            if value.get("valid") is True:
                return True
            return str(value.get("status", "")).lower() in ("valid", "verified", "validsignature", "valid signature")
        add(results, "authenticode", isinstance(signatures, dict) and all(signature_ok(signatures.get(k)) for k in ("msi", "client_exe")))
        content_diff = evidence.get("content_diff", evidence.get("diff"))
        diff_status = str(content_diff.get("status", "")).upper() if isinstance(content_diff, dict) else ""
        add(results, "content_diff", diff_status == "PASS", diff_status or "missing")
        scans = evidence.get("scans", [])
        if isinstance(scans, dict):
            scans = list(scans.values())
        for label in ("Microsoft Defender", "ClamAV", "VirusTotal"):
            match = next((x for x in scans if isinstance(x, dict) and any(
                str(x.get(key, "")).strip().casefold() == label.casefold()
                for key in ("tool", "scanner", "name"))), {})
            state = str(match.get("status", match.get("result", ""))).strip().lower()
            if label == "VirusTotal":
                clean = state in ("clean", "pass")
                unavailable = state == "not_available"
                sha256 = str(match.get("sha256", ""))
                reason = str(match.get("reason", "")).strip()
                documented_lookup = unavailable and re.fullmatch(r"[0-9a-fA-F]{64}", sha256) is not None and bool(reason)
                ok = clean or documented_lookup
                detail = state if clean else ("documented hash lookup unavailable" if documented_lookup else state or "missing")
            else:
                ok = state in ("clean", "pass")
                detail = state or "missing"
            add(results, "scan:" + label.lower().replace(" ", ""), ok, detail)
        review_data = read_json(root / "data/reviews.json")
        review_data = review_data.get("reviews", review_data) if isinstance(review_data, dict) else review_data
        if isinstance(review_data, list):
            # data/reviews.json stores reviews as a list of objects keyed by id/name.
            review_data = {
                str(item.get("id") or item.get("name", "")): item
                for item in review_data
                if isinstance(item, dict)
            }
        elif not isinstance(review_data, dict):
            review_data = {}
        for name in REVIEW_NAMES:
            review = review_data.get(name, {}) if isinstance(review_data, dict) else {}
            verdict = review.get("verdict", "") if isinstance(review, dict) else ""
            categories = review.get("threat_categories", review.get("categories", {})) if isinstance(review, dict) else {}
            has_six = (isinstance(categories, dict) and len(categories) >= 6) or (isinstance(categories, list) and len(categories) >= 6)
            add(results, "review:" + name, str(verdict).lower() in ("pass", "approved", "approve", "clear") and has_six, f"verdict={verdict}; six_categories={has_six}")
        ok, detail = run_script(root, "scripts/check_secret_hygiene.py", ("--root", str(root)))
        add(results, "secret_hygiene", ok, detail)
        symlinks = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_symlink() and ".git" not in p.parts]
        add(results, "repository_symlinks", not symlinks, ", ".join(symlinks))

    failed = [r for r in results if r["status"] != "PASS"]
    print(json.dumps({"status": "FAIL" if failed else "PASS", "checks": results}, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
