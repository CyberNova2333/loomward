// SPDX-License-Identifier: AGPL-3.0-only
import '../console/main.mjs';

const banner = document.getElementById('public-preview-banner');
if (banner) {
  const updateBannerHeight = () => document.documentElement.style.setProperty('--preview-banner-height', banner.offsetHeight + 'px');
  updateBannerHeight();
  new ResizeObserver(updateBannerHeight).observe(banner);
}
// No fetch, sockets, credential APIs, service worker or persisted application state.
