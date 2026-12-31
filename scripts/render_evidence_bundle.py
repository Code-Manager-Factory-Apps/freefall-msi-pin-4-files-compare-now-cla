#!/usr/bin/env python3
"""Combine build and review inputs into the public release evidence bundle."""
import argparse
import hashlib
import json
from pathlib import Path

REVIEW_NAMES = ("security-auditor", "code-reviewer", "red-team-review")
SCAN_NAMES = {"defender": "Microsoft Defender", "clamav": "ClamAV", "virustotal": "VirusTotal"}
RELEASE_FIELDS = ("tag", "msi_url", "msi_filename", "msi_size_bytes", "msi_sha256", "downloaded_sha256", "msi_verified", "sha256_match", "cert_cer_url", "cert_pem_url", "sums_url", "workflow_run_url")


def load(path, default=None):
    if path is None:
        return default
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def write_json(path, value):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def scan_entry(source, name, key):
    """Normalize a scanner report entry for evidence.json."""
    if not isinstance(source, dict):
        return None
    # Accept both the scanner object itself and a wrapper with a scan field.
    value = source.get("defender_scan") if key == "defender" else source
    if isinstance(value, dict) and isinstance(value.get("scan"), dict):
        value = value["scan"]
    if not isinstance(value, dict) or not value:
        return None
    entry = dict(value)
    entry["tool"] = name
    entry["name"] = name
    entry["scanner"] = name
    if "lookup_url" not in entry and entry.get("permalink"):
        entry["lookup_url"] = entry["permalink"]
    if "raw_output" not in entry and "output" in entry:
        entry["raw_output"] = entry["output"]
    return entry


def normalize_signatures(raw_signatures):
    """Preserve Authenticode verification fields and populate UI defaults."""
    if not isinstance(raw_signatures, dict):
        return None
    normalized = {}
    for target, sig in raw_signatures.items():
        if isinstance(sig, dict):
            entry = dict(sig)
            entry.setdefault("authenticode_status", entry.get("status"))
            entry.setdefault("thumbprint", entry.get("signer_thumbprint"))
            entry.setdefault("signed", bool(entry.get("valid")))
            entry.setdefault("timestamped", bool(entry.get("timestamper_subject")))
            normalized[target] = entry
        else:
            normalized[target] = sig
    return normalized


def normalize_diff(raw_diff):
    """Preserve content diff fields and populate UI summary defaults."""
    if not isinstance(raw_diff, dict):
        return raw_diff
    normalized = dict(raw_diff)
    counts = normalized.get("counts") if isinstance(normalized.get("counts"), dict) else {}
    if "total_files" not in normalized and "signed_files" in counts:
        normalized["total_files"] = counts["signed_files"]
    if "modified_files" not in normalized:
        allowed = normalized.get("allowed_diffs") if isinstance(normalized.get("allowed_diffs"), list) else []
        unexpected = normalized.get("unexpected_diffs") if isinstance(normalized.get("unexpected_diffs"), list) else []
        normalized["modified_files"] = [*allowed, *unexpected]
    return normalized


def normalize_hygiene(raw_hygiene):
    """Preserve secret hygiene fields and populate UI summary defaults."""
    if not isinstance(raw_hygiene, dict):
        return raw_hygiene
    normalized = dict(raw_hygiene)
    if "files_scanned" not in normalized and "scanned_files" in normalized:
        normalized["files_scanned"] = normalized["scanned_files"]
    if "violations" not in normalized and "findings" in normalized:
        normalized["violations"] = normalized["findings"]
    return normalized


def review_verdicts(raw):
    """Extract verdict strings keyed by review id from list- or dict-shaped reviews."""
    if isinstance(raw, dict):
        data = raw.get("reviews", raw)
    elif isinstance(raw, list):
        data = raw
    else:
        data = {}
    if isinstance(data, list):
        data = {
            str(item.get("id") or item.get("name", "")): item
            for item in data
            if isinstance(item, dict)
        }
    elif not isinstance(data, dict):
        data = {}
    result = {}
    for name in REVIEW_NAMES:
        value = data.get(name)
        if isinstance(value, dict):
            result[name] = value.get("verdict", value.get("status", "unknown"))
        elif isinstance(value, str):
            result[name] = value
        else:
            result[name] = "unknown"
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", required=True)
    p.add_argument("--out-evidence", required=True)
    p.add_argument("--out-bundle", required=True)
    p.add_argument("--out-sums", required=True)
    p.add_argument("--upstream-manifest")
    p.add_argument("--reviews")
    for flag in ("windows-verify", "diff", "clamav", "vt", "hygiene", "release-check"):
        p.add_argument("--" + flag, dest=flag.replace("-", "_"))
    p.add_argument("--asset", action="append", default=[])
    args = p.parse_args()

    manifest = load(args.manifest, {})
    upstream = load(args.upstream_manifest, {})
    evidence = dict(manifest) if isinstance(manifest, dict) else {}
    if isinstance(upstream, dict):
        # Upstream metadata is retained at the top level and merged into an
        # existing upstream object when both manifests provide one.
        for key, value in upstream.items():
            if key == "upstream" and isinstance(value, dict) and isinstance(evidence.get(key), dict):
                evidence[key] = {**value, **evidence[key]}
            else:
                evidence.setdefault(key, value)

    # Authenticode results for the signed MSI and client exe live in
    # windows-verify.json; carry them into the evidence so the strict gate can
    # check them (it reads evidence["signatures"][msi|client_exe]).
    windows_verify = load(args.windows_verify, {})
    if isinstance(windows_verify, dict):
        signatures = normalize_signatures(windows_verify.get("signatures"))
        if signatures is not None:
            evidence["signatures"] = signatures

    scans = []
    inputs = (("defender", windows_verify), ("clamav", load(args.clamav, {})), ("virustotal", load(args.vt, {})))
    for key, source in inputs:
        item = scan_entry(source, SCAN_NAMES[key], key)
        if item and item not in scans:
            scans.append(item)
    evidence["scans"] = scans
    reviews = review_verdicts(load(args.reviews, {}))
    evidence["reviews"] = reviews

    diff_raw = load(args.diff, None)
    if diff_raw is not None:
        normalized_diff = normalize_diff(diff_raw)
        evidence["diff"] = normalized_diff
        evidence["content_diff"] = normalized_diff

    hygiene_raw = load(args.hygiene, None)
    if hygiene_raw is not None:
        normalized_hygiene = normalize_hygiene(hygiene_raw)
        evidence["hygiene"] = normalized_hygiene
        evidence["secret_hygiene"] = normalized_hygiene

    cert = evidence.setdefault("certificate", {})
    if isinstance(cert, dict):
        if "thumbprint_sha1" not in cert and evidence.get("cert_thumbprint"):
            cert["thumbprint_sha1"] = evidence["cert_thumbprint"]
        if "subject" not in cert and evidence.get("cert_subject"):
            cert["subject"] = evidence["cert_subject"]
        has_cert_identity = bool(cert.get("thumbprint_sha1") or cert.get("sha256_fingerprint"))
        cert["public_cer_path"] = "public-cert/Freefall-v0.6.0-SelfSigned.cer" if has_cert_identity else None
        cert["public_pem_path"] = "public-cert/Freefall-v0.6.0-SelfSigned.pem" if has_cert_identity else None

    release = load(args.release_check, {})
    if isinstance(release, dict) and release.get("msi_verified") is True and release.get("sha256_match") is True:
        evidence["msi_release_status"] = "published"
        evidence["release"] = {**(evidence.get("release", {}) if isinstance(evidence.get("release"), dict) else {}), **{k: release[k] for k in RELEASE_FIELDS if k in release}}

    bundle = {"evidence": evidence, "reviews": reviews}
    write_json(args.out_evidence, evidence)
    write_json(args.out_bundle, bundle)

    target = Path(args.out_sums)
    target.parent.mkdir(parents=True, exist_ok=True)
    assets = [Path(pth) for pth in args.asset if Path(pth).name != "SHA256SUMS.txt"]
    assets.sort(key=lambda x: (x.name.casefold(), x.name))
    lines = []
    for asset in assets:
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        lines.append(f"{digest}  {asset.name}")
    target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
