// SPDX-License-Identifier: AGPL-3.0-only
// Build-only adapter. Production imports continue to use ../shared/client.mjs.
import { el as realEl } from '../shared/client.mjs';
export { b64urlToBytes, bytesToB64url, clearNode, initThemeToggle, isSafeNavigationUrl, svgEl } from '../shared/client.mjs';
import { createFixtures, EXAMPLE_REQUEST_ID } from './fixtures.mjs';

export const READ_ONLY_MESSAGE = '公开只读演示：未连接设备，此操作不可用。请勿输入真实凭据。';
const allowedButtonIds = new Set(['lw-theme', 'lw-menu-open', 'lw-menu-close', 'lw-map-toggle', 'lw-review-cancel']);
const viewClasses = new Set(['lw-nav-item', 'lw-status-card', 'lw-flow-node', 'lw-board-link',
  'lw-tool-chip-link', 'lw-chevron-btn', 'lw-apifox-item', 'lw-apifox-chip', 'lw-view-tab']);
const viewLabels = new Set(['全部展开', '全部收起', '全部记录', '拦截与异常', '放行通过', '控制通道事件',
  '复制 JSON', '复制 Transport JSON', '复制 JSON-RPC', '已复制 JSON', '复制 cURL',
  '查看内置响应示例', '在 API 工作台逐个管理工具', '管理第三方 MCP 服务围栏 →']);

function labelOf(attrs, children) {
  if (typeof attrs.text === 'string') return attrs.text;
  return children.filter(Boolean).map(child => typeof child === 'string' ? child : child.textContent || '').join('');
}

function isViewButton(attrs, children) {
  const classes = String(attrs.class || '').split(/\s+/);
  const label = labelOf(attrs, children);
  return allowedButtonIds.has(attrs.id)
    || attrs['data-review-id'] === EXAMPLE_REQUEST_ID
    || classes.some(cls => viewClasses.has(cls))
    || viewLabels.has(label)
    || /^MCP 工具接口契约 \(\d+\)$/.test(label)
    || /^控制台 HTTP API \(\d+\)$/.test(label);
}

export function el(tag, attrs = {}, children = []) {
  const next = { ...attrs };
  const tagName = String(tag).toLowerCase();
  // Fail closed for new controls. Only local navigation, display filters and copying
  // the published examples are interactive; form values and all unknown actions are inert.
  const unavailable = (tagName === 'button' && !isViewButton(next, children))
    || (['input', 'textarea', 'select'].includes(tagName) && !(tagName === 'input' && next.type === 'search'));
  if (unavailable) {
    next.disabled = true;
    next['aria-disabled'] = 'true';
    next['data-preview-unavailable'] = 'true';
    next.title = READ_ONLY_MESSAGE;
    next.autocomplete = 'off';
    for (const key of Object.keys(next)) if (/^on[A-Z]/.test(key)) delete next[key];
    if (next.type === 'password') next.placeholder = '公开演示不接收凭据';
  }
  return realEl(tag, next, children);
}

function refusal(code, status) {
  const error = new Error(READ_ONLY_MESSAGE);
  error.code = code;
  error.status = status;
  return error;
}

export function createOriginClient() {
  const fixtures = createFixtures();
  return Object.freeze({
    publicPreview: true,
    getCsrf: () => '',
    getTabToken: () => '',
    setTokens: () => { throw refusal('PUBLIC_PREVIEW_READ_ONLY', 403); },
    clearTabToken: () => {},
    async api(path, options = {}) {
      const method = typeof options.method === 'string' ? options.method.toUpperCase() : 'GET';
      if (method === 'GET' && !Object.hasOwn(options, 'body') && Object.hasOwn(fixtures.reads, path)) {
        return structuredClone(fixtures.reads[path]);
      }
      // The real UI uses POST to open its review sheet. Here this is only a lookup of
      // one public example, without a review nonce, authorization or mutation.
      if (method === 'POST' && path === '/api/approvals/review'
          && options.body && Object.keys(options.body).length === 1
          && options.body.id === EXAMPLE_REQUEST_ID) {
        return structuredClone(fixtures.review);
      }
      throw refusal(method === 'GET' ? 'PUBLIC_PREVIEW_NOT_AVAILABLE' : 'PUBLIC_PREVIEW_READ_ONLY', method === 'GET' ? 404 : 403);
    },
    connectSse(path, { onStatus } = {}) {
      if (path !== '/api/events') throw refusal('PUBLIC_PREVIEW_NOT_AVAILABLE', 404);
      onStatus?.('demo');
      return () => {};
    },
  });
}
