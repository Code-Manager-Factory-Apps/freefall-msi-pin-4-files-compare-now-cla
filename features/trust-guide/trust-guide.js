import { badge, clear, copyButton, el } from '../../shared/dom.js';
import { formatTimestamp } from '../../shared/format.js';

const EXPECTED_HOST = 'github.com';
const EXPECTED_REPO = 'Code-Manager-Factory-Apps/freefall-msi-pin-4-files-verbatim-workfl';
const EXPECTED_RELEASE_TAG = 'v0.6.0-signed';
const SHA1_RE = /^[0-9a-f]{40}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/i;

function normalizeHex(value) {
  if (typeof value !== 'string') return '';
  return value.trim().replace(/[:\s-]+/g, '');
}

function safeReleaseCertUrl(value, expectedTag = EXPECTED_RELEASE_TAG, expectedFilename = null) {
  if (typeof value !== 'string' || !value.trim()) return null;
  let parsed;
  try {
    parsed = new URL(value.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.hostname.toLowerCase() !== EXPECTED_HOST) return null;
  if (parsed.username || parsed.password || parsed.port) return null;
  if (parsed.search || parsed.hash) return null;

  const lower = parsed.pathname.toLowerCase();
  if (lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c') || lower.includes('\\')) {
    return null;
  }
  const prefix = `/${EXPECTED_REPO}/releases/download/${expectedTag}/`;
  if (!parsed.pathname.startsWith(prefix)) return null;

  const filename = parsed.pathname.slice(prefix.length);
  if (!filename || filename.includes('/')) return null;
  if (expectedFilename && filename !== expectedFilename) return null;
  return parsed.href;
}

function makeCodeBlock(codeText, copyLabel) {
  return el('div', {}, [
    el('div', { className: 'filter-bar' }, [
      copyButton(codeText, copyLabel),
    ]),
    el('pre', { className: 'log-viewer', text: codeText }),
  ]);
}

function makeCertField(label, value, copyable = false) {
  const hasValue = Boolean(value && String(value).trim());
  const display = hasValue ? String(value) : 'Not recorded (pending verified release)';
  return [
    el('dt', { text: label }),
    el('dd', {}, [
      el('span', { className: hasValue ? 'hash' : 'muted', text: display }),
      copyable && hasValue ? [' ', copyButton(display, `Copy ${label}`)] : null,
    ]),
  ];
}

/** Render the Windows GUI and PowerShell certificate trust guide with live metadata. */
export function renderTrustGuide(container, data) {
  if (!container) return;
  clear(container);

  const loadError = data?.errors?.evidence && !data?.evidence ? String(data.errors.evidence) : null;
  const evidence = data?.evidence ?? (loadError ? {} : (data ?? {}));
  const cert = evidence?.certificate ?? {};
  const release = evidence?.release ?? {};

  const tag = typeof release.tag === 'string' && release.tag.trim() ? release.tag.trim() : EXPECTED_RELEASE_TAG;
  const cerFilename = 'Freefall-v0.6.0-SelfSigned.cer';
  const pemFilename = 'Freefall-v0.6.0-SelfSigned.pem';
  const msiFilename = release.msi_filename || 'Freefall-windows-x64.msi';

  const thumbprintHex = normalizeHex(cert.thumbprint_sha1);
  const sha256Hex = normalizeHex(cert.sha256_fingerprint);
  const hasValidIdentity = Boolean(
    typeof cert.subject === 'string'
    && cert.subject.trim()
    && (SHA1_RE.test(thumbprintHex) || SHA256_RE.test(sha256Hex)),
  );
  const cerUrl = safeReleaseCertUrl(release.cert_cer_url, tag, cerFilename);
  const pemUrl = safeReleaseCertUrl(release.cert_pem_url, tag, pemFilename);
  const isPublished = !loadError
    && evidence?.msi_release_status === 'published'
    && release.msi_verified === true
    && release.sha256_match === true;
  const isCertReady = isPublished && hasValidIdentity && Boolean(cerUrl);

  container.append(
    el('p', { className: 'section-kicker', text: 'Certificate Trust Guide' }),
    el('h2', { text: 'Self-Signed Public Certificate Trust' }),
    el('p', {
      className: 'section-intro',
      text: 'Because this MSI is signed with an ephemeral self-signed Authenticode certificate instead of a paid commercial CA, trust instructions and public certificate downloads are only enabled after a verified release publishes the certificate and its cryptographic fingerprint. Never import a .pfx, .p12, or private key.',
    }),
  );

  if (loadError) {
    container.append(
      el('div', { className: 'error-state' }, [
        el('p', {}, [
          badge('LOAD ERROR', 'fail'),
          ' ',
          el('strong', { text: 'Certificate identity could not be loaded.' }),
        ]),
        el('p', {
          text: `Unable to load data/evidence.json (${loadError}). Certificate links and trust-store import commands are withheld until verified metadata loads.`,
        }),
      ]),
    );
    return;
  }

  const certCard = el('article', { className: 'trust-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: 'Live Certificate Identity' }),
        el('p', {
          text: isCertReady
            ? 'Match this subject and fingerprint when Windows prompts you to confirm trust.'
            : 'No published certificate fingerprint is available yet. Do not trust any local certificate file by filename alone.',
        }),
      ]),
      badge(isCertReady ? 'Certificate Verified' : 'Withheld — Unverified', isCertReady ? 'pass' : 'blocked'),
    ]),
    el('dl', { className: 'data-list' }, [
      ...makeCertField('Subject', isCertReady ? cert.subject : '', true),
      ...makeCertField('Thumbprint (SHA-1)', isCertReady ? cert.thumbprint_sha1 : '', true),
      ...makeCertField('Fingerprint (SHA-256)', isCertReady ? cert.sha256_fingerprint : '', true),
      ...makeCertField('Algorithm', cert.algorithm || 'RSA / SHA-256 Authenticode', false),
      ...makeCertField('Valid From', isCertReady && cert.not_before ? formatTimestamp(cert.not_before) : '', false),
      ...makeCertField('Valid Until', isCertReady && cert.not_after ? formatTimestamp(cert.not_after) : '', false),
      el('dt', { text: 'Public Cert Files' }),
      el('dd', {}, isCertReady
        ? [
          el('a', { href: cerUrl, target: '_blank', rel: 'noopener noreferrer', text: cerFilename }),
          ' · ',
          pemUrl
            ? el('a', { href: pemUrl, target: '_blank', rel: 'noopener noreferrer', text: pemFilename })
            : el('span', { className: 'muted', text: `${pemFilename} (unavailable)` }),
        ]
        : [
          el('span', { className: 'muted', text: `${cerFilename} (unavailable — not published yet)` }),
          ' · ',
          el('span', { className: 'muted', text: `${pemFilename} (unavailable — not published yet)` }),
        ]),
    ]),
  ]);

  if (!isCertReady) {
    const withheldCard = el('article', { className: 'trust-card' }, [
      el('h3', { text: 'Certificate Trust Actions Withheld' }),
      el('p', {
        text: 'Windows Certificate Import Wizard steps and PowerShell Import-Certificate commands are intentionally withheld while the release is unpublished and the certificate fingerprint is unknown.',
      }),
      el('p', {
        text: 'Importing an unverified local .cer file by filename into Trusted Root Certification Authorities is unsafe. Once the signed release publishes a verified public certificate and SHA-1/SHA-256 fingerprint, this section will display the verified download links and fingerprint-checked import commands.',
      }),
    ]);
    container.append(certCard, withheldCard);
    return;
  }

  const guiCard = el('article', { className: 'trust-card' }, [
    el('h3', { text: 'Option A: Windows GUI (Certificate Import Wizard)' }),
    el('p', { text: 'Use the built-in Windows wizard if you prefer a graphical setup.' }),
    el('ol', {}, [
      el('li', { text: `Download ${cerFilename} from the verified release link above, double-click it, and choose Install Certificate...` }),
      el('li', { text: 'Select Local Machine (all users, requires Administrator) or Current User (no Administrator required), then click Next.' }),
      el('li', { text: 'Choose Place all certificates in the following store -> Browse... -> Trusted Root Certification Authorities.' }),
      el('li', { text: 'Click Finish and confirm the thumbprint in the Windows security prompt matches the recorded thumbprint above before clicking Yes.' }),
      el('li', { text: 'Optional but recommended for MSI publisher trust: repeat steps 1–4 and place the certificate in Trusted Publishers as well.' }),
    ]),
  ]);

  const expectedThumbprint = SHA1_RE.test(thumbprintHex) ? thumbprintHex.toUpperCase() : '';
  const thumbprintGuard = expectedThumbprint
    ? [
      `$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path .\\${cerFilename})`,
      `if ($cert.Thumbprint -ne '${expectedThumbprint}') { throw "Certificate thumbprint mismatch: $($cert.Thumbprint)" }`,
    ]
    : [
      `# Verify the SHA-256 fingerprint of .\\${cerFilename} matches ${sha256Hex} before importing`,
    ];

  const adminPs = [
    `# Run in PowerShell as Administrator (LocalMachine)`,
    ...thumbprintGuard,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\LocalMachine\\Root`,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\LocalMachine\\TrustedPublisher`,
  ].join('\n');

  const userPs = [
    `# Or run as a standard user without Administrator rights (CurrentUser)`,
    ...thumbprintGuard,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\CurrentUser\\Root`,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\CurrentUser\\TrustedPublisher`,
  ].join('\n');

  const verifyPs = `Get-AuthenticodeSignature .\\${msiFilename} | Format-List Status, StatusMessage, SignerCertificate`;

  const psCard = el('article', { className: 'trust-card' }, [
    el('h3', { text: 'Option B: PowerShell (Fingerprint-Checked Import)' }),
    el('p', { text: 'Verify the certificate thumbprint, import the public certificate into Root and TrustedPublisher stores, then verify the MSI signature.' }),
    makeCodeBlock(adminPs, 'Copy Admin PowerShell'),
    makeCodeBlock(userPs, 'Copy CurrentUser PowerShell'),
    el('h3', { text: 'Verify Signature Before Installing' }),
    makeCodeBlock(verifyPs, 'Copy Verify Command'),
    el('p', {
      text: 'Expected result: Status : Valid. To remove trust later, open certlm.msc or certmgr.msc and delete the Freefall certificate from Trusted Root Certification Authorities and Trusted Publishers.',
    }),
  ]);

  container.append(
    certCard,
    el('div', { className: 'trust-grid' }, [guiCard, psCard]),
  );
}
