# How to Trust the Freefall v0.6.0 Self-Signed Certificate

Freefall v0.6.0 (`Freefall-windows-x64.msi`) is a 1:1 Windows rebuild of upstream [`walidboulanouar/freefall`](https://github.com/walidboulanouar/freefall) tag `v0.6.0` (commit `fa158a33c32015ba89e0bc81e23e38678ca09824`), signed with a **self-signed Authenticode certificate** instead of a paid commercial Certificate Authority (CA) certificate.

Because the certificate is self-signed, Windows does not trust it by default. Installing the **public** certificate (`Freefall-v0.6.0-SelfSigned.cer`) lets Windows verify that the MSI installer has not been modified since it was built and signed.

> **Security note:** Only the public certificate (`.cer` / `.pem`) is ever published or installed. Never import a `.pfx`, `.p12`, or private key file.

---

## Understanding Root Trust Scope Before Importing

Adding a certificate to **Trusted Root Certification Authorities (`Root`)** grants broad trust on your Windows system:

- **Why `Root` is required:** A self-signed certificate has no commercial CA parent chain. Windows Authenticode (`Get-AuthenticodeSignature` and Windows Installer `msiexec`) will only report `Status : Valid` if the certificate chains to a certificate in `Root`.
- **What `Root` trust means:** Any artifact signed with the corresponding private key is trusted by Windows within the chosen store scope. Unlike a CA-issued code-signing leaf certificate, a root certificate is a trust anchor.
- **Choosing `CurrentUser` vs `LocalMachine`:**
  - **`CurrentUser`** (narrower scope, no Administrator rights required): Trusts the certificate **only for your Windows user account**. Prefer this option for single-user machines.
  - **`LocalMachine`** (machine-wide scope, requires Administrator rights): Trusts the certificate for **all user accounts** on the computer.
- **Role of `Trusted Publishers`:** Placing the certificate in **Trusted Publishers** (`TrustedPublisher`) in addition to `Root` identifies the signer as an explicitly trusted software publisher for MSI installation prompts. `TrustedPublisher` alone does not satisfy chain validation for a self-signed certificate without `Root`.

---

## Step 1: Download the Public Certificate and MSI

From the `v0.6.0-signed` GitHub Release (or the `public-cert/` directory in this repository), download:
- `Freefall-v0.6.0-SelfSigned.cer` (public certificate)
- `Freefall-windows-x64.msi` (signed Windows installer)
- `SHA256SUMS.txt` and `evidence-bundle.json` (release checksums and build evidence)

---

## Step 2: Prerequisite — Out-of-Band Thumbprint & Hash Verification

**Do not import `Freefall-v0.6.0-SelfSigned.cer` until you have verified its identity out of band.**

If a download mirror or release page were ever compromised, an attacker could replace both the MSI and the `.cer` file together, causing Windows to report `Valid` for a substituted installer. Always confirm that the **SHA-1 thumbprint** and **SHA-256 fingerprint** of your downloaded `.cer` file match an independent reference (for example, the GitHub Actions build log, a pinned commit in the repository, or a separate trusted channel) **before** importing it into any certificate store.

Run the following PowerShell commands to inspect the downloaded `.cer` file and MSI hashes before importing:

```powershell
# 1. Inspect the public certificate's Subject, SHA-1 Thumbprint, and SHA-256 Fingerprint
$certPath = (Resolve-Path .\Freefall-v0.6.0-SelfSigned.cer).Path
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $certPath
$sha256Fingerprint = $cert.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)

[PSCustomObject]@{
    Subject           = $cert.Subject
    Thumbprint_SHA1   = $cert.Thumbprint
    Fingerprint_SHA256 = $sha256Fingerprint
    NotBefore         = $cert.NotBefore
    NotAfter          = $cert.NotAfter
} | Format-List

# 2. Verify file SHA-256 hashes against SHA256SUMS.txt
Get-FileHash .\Freefall-v0.6.0-SelfSigned.cer -Algorithm SHA256
Get-FileHash .\Freefall-windows-x64.msi -Algorithm SHA256
```

Proceed to Step 3 **only** if `Thumbprint_SHA1` and `Fingerprint_SHA256` match your out-of-band reference and `evidence-bundle.json`.

---

## Step 3: Install the Public Certificate

Choose **either** the Windows GUI method or the PowerShell method below.

### Option A: Windows GUI (Certificate Import Wizard)

1. Double-click `Freefall-v0.6.0-SelfSigned.cer`.
2. In the Certificate window, verify the **Details → Thumbprint** matches your out-of-band check, then click **Install Certificate...**.
3. Choose the store location:
   - **Current User** (recommended for single-user installs; narrower trust scope, no Administrator rights required), or
   - **Local Machine** (applies to all users on the machine; requires Administrator rights).
   Click **Next**.
4. Select **Place all certificates in the following store**, then click **Browse...**.
5. Select **Trusted Root Certification Authorities**, click **OK**, then click **Next**.
6. Click **Finish**.
7. When Windows shows a security warning asking if you want to install the certificate into Root, confirm again that the displayed thumbprint matches your out-of-band SHA-1/SHA-256 verification and click **Yes**.
8. *(Recommended for MSI publisher trust)* Repeat steps 1–6 and place the certificate in **Trusted Publishers** as well.

### Option B: PowerShell

For **Current User** (narrower scope, no Administrator privileges required):

```powershell
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\CurrentUser\Root
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\CurrentUser\TrustedPublisher
```

For **Local Machine** (all users; open PowerShell **as Administrator**):

```powershell
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
```

---

## Step 4: Verify the MSI Signature and Install

Before running the installer, confirm that Windows reports the Authenticode signature as `Valid` and that the signer thumbprint matches the certificate you verified in Step 2:

```powershell
Get-AuthenticodeSignature .\Freefall-windows-x64.msi | Format-List Status, StatusMessage, SignerCertificate
```

You should see `Status : Valid`. Once verified, double-click `Freefall-windows-x64.msi` (or run `msiexec /i .\Freefall-windows-x64.msi`) to install Freefall.

---

## How to Remove the Certificate Later

You can revoke trust for this self-signed certificate at any time (for example, immediately after installing or uninstalling Freefall). Removing it from **both** `Root` and `TrustedPublisher` ensures Windows no longer trusts the certificate.

### Option A: Windows GUI

1. Press `Win + R`, then run:
   - `certmgr.msc` (if you installed under **Current User**), or
   - `certlm.msc` (if you installed under **Local Machine**, requires Administrator).
2. Open **Trusted Root Certification Authorities → Certificates**, right-click the Freefall self-signed certificate, and click **Delete**.
3. Open **Trusted Publishers → Certificates**, right-click the same certificate, and click **Delete**.

### Option B: PowerShell (Remove by Verified Thumbprint)

Replace `<SHA1_THUMBPRINT>` with the exact SHA-1 thumbprint from Step 2 (or `evidence-bundle.json`):

```powershell
$thumbprint = "<SHA1_THUMBPRINT>"

# CurrentUser stores
Get-ChildItem Cert:\CurrentUser\Root, Cert:\CurrentUser\TrustedPublisher |
  Where-Object { $_.Thumbprint -eq $thumbprint } |
  Remove-Item

# LocalMachine stores (run PowerShell as Administrator if you used LocalMachine)
Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher |
  Where-Object { $_.Thumbprint -eq $thumbprint } |
  Remove-Item

# Confirm no matching certificate remains in either store
Get-ChildItem Cert:\CurrentUser\Root, Cert:\CurrentUser\TrustedPublisher, Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher -ErrorAction SilentlyContinue |
  Where-Object { $_.Thumbprint -eq $thumbprint }
```
