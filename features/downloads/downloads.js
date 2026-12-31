import { badge, clear, copyButton, el } from '../../shared/dom.js';
import { formatBytes, formatTimestamp, shortHash, statusClass } from '../../shared/format.js';

const EXPECTED_HOST = 'github.com';
const EXPECTED_REPO = 'Code-Manager-Factory-Apps/freefall-msi-pin-4-files-verbatim-workfl';
const EXPECTED_RELEASE_TAG = 'v0.6.0-signed';
const SHA256_RE = /^[0-9a-f]{64}$/i;
const VALID_SIG_STATUSES = new Set(['valid', 'verified', 'validsignature', 'valid signature']);

function hasPathTraversal(rawPath) {
  const lower = rawPath.toLowerCase();
  if (lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c') || lower.includes('\\')) {
    return true;
  }
  const segments = rawPath.split('/');
  return segments.some((segment) => segment === '.' || segment === '..');
}

function safeReleaseAssetUrl(value, expectedTag = EXPECTED_RELEASE_TAG, expectedFilename = null) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const trimmed = value.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.hostname.toLowerCase() !== EXPECTED_HOST) return null;
  if (parsed.username || parsed.password || parsed.port) return null;
  if (parsed.search || parsed.hash) return null;
  if (hasPathTraversal(parsed.pathname)) return null;

  const prefix = `/${EXPECTED_REPO}/releases/download/${expectedTag}/`;
  if (!parsed.pathname.startsWith(prefix)) return null;

  const filename = parsed.pathname.slice(prefix.length);
  if (!filename || filename.includes('/')) return null;
  if (expectedFilename && filename !== expectedFilename) return null;
  return parsed.href;
}

function safeWorkflowRunUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const trimmed = value.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.hostname.toLowerCase() !== EXPECTED_HOST) return null;
  if (parsed.username || parsed.password || parsed.port) return null;
  if (parsed.search || parsed.hash) return null;
  if (hasPathTraversal(parsed.pathname)) return null;

  const expectedPrefix = `/${EXPECTED_REPO}/actions/runs/`;
  if (!parsed.pathname.startsWith(expectedPrefix)) return null;
  const runId = parsed.pathname.slice(expectedPrefix.length);
  if (!/^\d+$/.test(runId)) return null;
  return parsed.href;
}

function isSignatureVerified(sig) {
  if (!sig || typeof sig !== 'object') return false;
  if (sig.valid === true) return true;
  const status = String(sig.authenticode_status ?? sig.status ?? '').trim().toLowerCase();
  return VALID_SIG_STATUSES.has(status);
}

function evaluateReleaseVerification(data) {
  const loadError = data?.errors?.evidence && !data?.evidence ? String(data.errors.evidence) : null;
  if (loadError) {
    return {
      loadError,
      isVerified: false,
      status: 'load_error',
      msiUrl: null,
      tag: EXPECTED_RELEASE_TAG,
      msiFilename: 'Freefall-windows-x64.msi',
      reasons: [`Unable to load data/evidence.json: ${loadError}`],
    };
  }

  const evidence = data?.evidence ?? data ?? {};
  const release = evidence?.release ?? {};
  const tag = typeof release.tag === 'string' && release.tag.trim() ? release.tag.trim() : EXPECTED_RELEASE_TAG;
  const msiFilename = typeof release.msi_filename === 'string' && release.msi_filename.trim()
    ? release.msi_filename.trim()
    : 'Freefall-windows-x64.msi';
  const rawStatus = typeof evidence?.msi_release_status === 'string' && evidence.msi_release_status.trim()
    ? evidence.msi_release_status.trim()
    : 'pending_workflow';

  const reasons = [];
  if (rawStatus !== 'published') {
    reasons.push(`release status is "${rawStatus}" (must be "published")`);
  }
  if (release.blocker_reason) {
    reasons.push(String(release.blocker_reason));
  }
  if (release.msi_verified !== true) {
    reasons.push('release.msi_verified is not true');
  }
  if (release.sha256_match !== true) {
    reasons.push(release.sha256_match === false ? 'MSI SHA-256 digest mismatch' : 'SHA-256 match is not confirmed');
  }

  const msiSha = typeof release.msi_sha256 === 'string' ? release.msi_sha256.trim() : '';
  const downloadedSha = typeof release.downloaded_sha256 === 'string' ? release.downloaded_sha256.trim() : '';
  if (!SHA256_RE.test(msiSha) || !SHA256_RE.test(downloadedSha)) {
    reasons.push('valid 64-hex MSI and downloaded SHA-256 digests are required');
  } else if (msiSha.toLowerCase() !== downloadedSha.toLowerCase()) {
    reasons.push('recorded MSI SHA-256 does not match downloaded SHA-256');
  }

  const sizeBytes = release.msi_size_bytes;
  if (typeof sizeBytes !== 'number' || !Number.isFinite(sizeBytes) || sizeBytes <= 0) {
    reasons.push('positive verified MSI size is required');
  }

  const msiUrl = safeReleaseAssetUrl(release.msi_url, tag, msiFilename);
  if (!msiUrl) {
    reasons.push(`MSI URL must be an HTTPS release asset under https://${EXPECTED_HOST}/${EXPECTED_REPO}/releases/download/${tag}/${msiFilename}`);
  }

  if (evidence?.signatures?.msi && !isSignatureVerified(evidence.signatures.msi)) {
    reasons.push('MSI Authenticode signature is not verified');
  }
  if (evidence?.content_diff && String(evidence.content_diff.status ?? '').trim().toLowerCase() !== 'pass') {
    reasons.push('MSI content comparison has not passed');
  }
  if (evidence?.secret_hygiene && String(evidence.secret_hygiene.status ?? '').trim().toLowerCase() !== 'pass') {
    reasons.push('secret hygiene check has not passed');
  }

  return {
    loadError: null,
    isVerified: reasons.length === 0,
    status: rawStatus,
    msiUrl,
    tag,
    msiFilename,
    reasons,
  };
}

function makeLink(href, label, className = '') {
  if (!href) return el('span', { className: 'muted', text: `${label} (unavailable)` });
  return el('a', {
    href,
    className,
    target: '_blank',
    rel: 'noopener noreferrer',
    text: label,
  });
}

function makeDataRow(label, valueNode) {
  return [
    el('dt', { text: label }),
    el('dd', {}, valueNode),
  ];
}

function renderBannerNode(bannerEl, evidence, verification) {
  if (!bannerEl) return;
  clear(bannerEl);

  const release = evidence?.release ?? {};
  const { isVerified, status, reasons, msiFilename } = verification;
  const hasExplicitMismatch = release.sha256_match === false
    || (release.msi_verified === true && !isVerified);
  const mappedClass = isVerified ? 'status-pass' : (hasExplicitMismatch ? 'status-fail' : statusClass(status));
  const dataStatus = isVerified
    ? 'pass'
    : (hasExplicitMismatch || status === 'blocked_no_gh_auth' ? 'fail' : 'blocked');

  bannerEl.className = mappedClass;
  bannerEl.dataset.status = dataStatus;

  if (isVerified) {
    bannerEl.append(
      el('div', { className: 'section-heading' }, [
        el('div', {}, [
          el('strong', { text: 'VERIFIED RELEASE AVAILABLE' }),
          el('p', {
            text: `Signed MSI (${msiFilename}) is published and SHA-256 verified. Install the self-signed public certificate below before running the installer.`,
          }),
        ]),
        badge('Verified', 'pass'),
      ]),
    );
    return;
  }

  const label = hasExplicitMismatch
    ? 'VERIFICATION FAILED'
    : (status === 'blocked_no_gh_auth' ? 'BLOCKED' : 'PENDING');
  const defaultReason = status === 'blocked_no_gh_auth'
    ? 'GitHub authentication is unavailable in this environment; the signed Windows MSI release has not been published yet.'
    : 'The Windows MSI build, signing, and verification workflow has not completed yet. No verified .msi installer is available for download.';
  const reason = hasExplicitMismatch
    ? `Release metadata failed fail-closed verification: ${reasons.join('; ')}.`
    : (release.blocker_reason || defaultReason);
  const workflowHref = safeWorkflowRunUrl(release.workflow_run_url);

  bannerEl.append(
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('strong', { text: `${label}: Signed MSI Not Yet Verified` }),
        el('p', { text: reason }),
        workflowHref
          ? el('p', {}, ['Workflow run: ', makeLink(workflowHref, workflowHref)])
          : null,
      ]),
      badge(label, hasExplicitMismatch ? 'fail' : (status === 'blocked_no_gh_auth' ? 'blocked' : 'na')),
    ]),
  );
}

/** Render the fail-closed release banner and download card. */
export function renderDownloads(container, data, options = {}) {
  if (!container) return;
  clear(container);

  const verification = evaluateReleaseVerification(data);
  const evidence = data?.evidence ?? (verification.loadError ? {} : (data ?? {}));
  const release = evidence?.release ?? {};
  const upstream = evidence?.upstream ?? {};
  const { isVerified, status, msiUrl, tag, msiFilename, loadError, reasons } = verification;

  const bannerTarget = options?.banner === null
    ? null
    : (options?.banner ?? (typeof document !== 'undefined' ? document.getElementById('gate-banner') : null));

  if (bannerTarget && bannerTarget !== container && !loadError) {
    renderBannerNode(bannerTarget, evidence, verification);
  }

  container.append(
    el('p', { className: 'section-kicker', text: 'Release Artifacts' }),
    el('h2', { text: 'Windows Installer Download' }),
    el('p', {
      className: 'section-intro',
      text: 'Fail-closed distribution: the .msi download link unlocks only when published evidence confirms matching SHA-256 digests, positive file size, passing verification checks, and the intended HTTPS GitHub release URL.',
    }),
  );

  if (loadError) {
    const errorBox = el('div', { className: 'error-state' }, [
      el('p', {}, [
        badge('LOAD ERROR', 'fail'),
        ' ',
        el('strong', { text: 'Evidence metadata failed to load; installer download is disabled.' }),
      ]),
      el('p', { text: `Unable to load data/evidence.json: ${loadError}` }),
      typeof options?.onRetry === 'function'
        ? el('button', {
          type: 'button',
          className: 'button',
          text: 'Retry loading evidence',
          onClick: (event) => {
            event.currentTarget.disabled = true;
            event.currentTarget.textContent = 'Retrying…';
            options.onRetry();
          },
        })
        : null,
    ]);
    container.append(errorBox);
    return;
  }

  if (!isVerified) {
    const hasExplicitMismatch = release.sha256_match === false || release.msi_verified === true;
    const inlineNotice = el('div', { className: 'error-state' });
    const noticeLabel = hasExplicitMismatch
      ? 'VERIFICATION FAILED'
      : (status === 'blocked_no_gh_auth' ? 'BLOCKED' : 'PENDING');
    inlineNotice.append(
      el('p', {}, [
        badge(noticeLabel, hasExplicitMismatch ? 'fail' : (status === 'blocked_no_gh_auth' ? 'blocked' : 'na')),
        ' ',
        el('strong', { text: 'Signed MSI download is withheld until full verification passes.' }),
      ]),
      el('p', {
        text: hasExplicitMismatch
          ? `Blocked due to inconsistent or unverified release evidence: ${reasons.join('; ')}.`
          : (release.blocker_reason
            || 'Once the Windows CI workflow builds, signs, scans, and verifies the MSI on the intended GitHub Release, this card will unlock the direct download.'),
      }),
    );
    container.append(inlineNotice);
  }

  const sha256Value = typeof release.msi_sha256 === 'string' && SHA256_RE.test(release.msi_sha256.trim())
    ? release.msi_sha256.trim()
    : '';
  const actionRow = el('div', { className: 'filter-bar' });

  if (isVerified) {
    actionRow.append(makeLink(msiUrl, `Download ${msiFilename}`, 'button'));
  } else {
    actionRow.append(
      el('button', {
        type: 'button',
        className: 'button',
        disabled: true,
        text: `${msiFilename} (Unavailable — ${status === 'blocked_no_gh_auth' ? 'Blocked' : 'Unverified'})`,
      }),
    );
  }

  if (sha256Value && isVerified) {
    actionRow.append(copyButton(sha256Value, 'Copy SHA-256'));
  }

  const certCerHref = isVerified ? safeReleaseAssetUrl(release.cert_cer_url, tag) : null;
  const certPemHref = isVerified ? safeReleaseAssetUrl(release.cert_pem_url, tag) : null;
  const sumsHref = isVerified ? safeReleaseAssetUrl(release.sums_url, tag) : null;
  const workflowHref = safeWorkflowRunUrl(release.workflow_run_url);

  const mainCard = el('article', { className: 'download-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: `Freefall ${tag}` }),
        el('p', {
          text: isVerified
            ? 'Authenticode self-signed 1:1 rebuild of upstream Freefall v0.6.0.'
            : 'Awaiting verified Windows build and release asset publication.',
        }),
      ]),
      badge(isVerified ? 'Verified' : (status === 'blocked_no_gh_auth' ? 'Blocked' : 'Unverified'), isVerified ? 'pass' : 'blocked'),
    ]),
    actionRow,
    el('dl', { className: 'data-list' }, [
      ...makeDataRow('Installer File', el('span', { className: 'mono', text: msiFilename })),
      ...makeDataRow('Installer Size', el('span', { text: typeof release.msi_size_bytes === 'number' && release.msi_size_bytes > 0 ? formatBytes(release.msi_size_bytes) : '—' })),
      ...makeDataRow(
        'MSI SHA-256',
        sha256Value
          ? el('span', { className: 'hash', title: sha256Value, text: sha256Value })
          : el('span', { className: 'muted', text: 'Not recorded yet' }),
      ),
      ...makeDataRow(
        'SHA-256 Match',
        release.sha256_match === true && isVerified
          ? badge('Matched', 'pass')
          : release.sha256_match === false || (release.sha256_match === true && !isVerified)
            ? badge('Mismatch / Unverified', 'fail')
            : badge('Pending', 'na'),
      ),
      ...makeDataRow('Generated At', el('span', { text: formatTimestamp(evidence.generated_at) })),
    ]),
  ]);

  const supportCard = el('article', { className: 'download-card' }, [
    el('h3', { text: 'Certificates, Checksums & Upstream Pin' }),
    el('p', { text: 'Install the verified public certificate only after publication, and verify hashes against SHA256SUMS.txt.' }),
    el('dl', { className: 'data-list' }, [
      ...makeDataRow('Public Cert (.cer)', makeLink(certCerHref, 'Download .cer')),
      ...makeDataRow('Public Cert (.pem)', makeLink(certPemHref, 'Download .pem')),
      ...makeDataRow('Checksums', makeLink(sumsHref, 'SHA256SUMS.txt')),
      ...makeDataRow('Workflow Run', makeLink(workflowHref, 'View GitHub Actions Run')),
      ...makeDataRow(
        'Upstream Source',
        el('span', {
          className: 'mono',
          text: `${upstream.repo || 'walidboulanouar/freefall'} @ ${upstream.tag || 'v0.6.0'} (${shortHash(upstream.commit_sha || 'fa158a33c32015ba89e0bc81e23e38678ca09824')})`,
        }),
      ),
      ...makeDataRow(
        'Upstream MSI SHA-256',
        el('span', { className: 'hash', text: upstream.msi_sha256 || 'Not recorded' }),
      ),
    ]),
  ]);

  container.append(el('div', { className: 'download-grid' }, [mainCard, supportCard]));
}
