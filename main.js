import { loadPortalData } from './shared/data-loader.js';
import { clear, el } from './shared/dom.js';
import { formatTimestamp } from './shared/format.js';
import { renderDownloads } from './features/downloads/downloads.js';
import { renderTrustGuide } from './features/trust-guide/trust-guide.js';
import { renderEvidence } from './features/evidence/evidence.js';
import { renderReviews } from './features/reviews/reviews.js';

function renderFatalError(bannerEl, message, onRetry) {
  if (!bannerEl) return;
  clear(bannerEl);
  bannerEl.className = 'status-fail';
  bannerEl.dataset.status = 'fail';
  const retryButton = typeof onRetry === 'function'
    ? el('button', {
      type: 'button',
      className: 'button',
      text: 'Retry loading evidence',
      onClick: (event) => {
        event.currentTarget.disabled = true;
        event.currentTarget.textContent = 'Retrying…';
        onRetry();
      },
    })
    : null;
  bannerEl.append(
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('strong', { text: 'PORTAL DATA ERROR' }),
        el('p', { text: message }),
      ]),
      retryButton,
    ]),
  );
}

async function initPortal() {
  const bannerEl = document.getElementById('gate-banner');
  const downloadsEl = document.getElementById('section-downloads');
  const trustGuideEl = document.getElementById('section-trust-guide');
  const evidenceEl = document.getElementById('section-evidence');
  const reviewsEl = document.getElementById('section-reviews');
  const footerStatusEl = document.getElementById('footer-status');

  const retry = () => {
    void initPortal();
  };

  const data = await loadPortalData();
  const hasEvidenceError = Boolean(data.errors?.evidence && !data.evidence);

  if (hasEvidenceError) {
    renderFatalError(bannerEl, `Unable to load data/evidence.json: ${data.errors.evidence}`, retry);
  }

  renderDownloads(downloadsEl, data, {
    banner: hasEvidenceError ? null : bannerEl,
    onRetry: retry,
  });
  renderTrustGuide(trustGuideEl, data);
  renderEvidence(evidenceEl, data);
  renderReviews(reviewsEl, data.reviews);

  if (footerStatusEl) {
    if (hasEvidenceError) {
      footerStatusEl.textContent = 'Evidence bundle failed to load — release verification status cannot be confirmed.';
    } else if (data.evidence?.generated_at) {
      footerStatusEl.textContent = `Evidence generated ${formatTimestamp(data.evidence.generated_at)} · Public certificates only — private keys are never published.`;
    }
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    void initPortal();
  });
} else {
  void initPortal();
}
