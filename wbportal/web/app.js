'use strict';

/* WorkBuddy2API-Hub-Portal —— 零依赖单页应用。
   路由用 hash，所有请求同源，CSRF 令牌来自 /api/me。 */

const S = {
  config: null,
  me: null,
  csrf: '',
  fingerprint: '',
  models: null,
  modelQuery: '',
  modelFilter: 'all',
  templateId: 'openai-python',
  templateModelId: '',
  usage: null,
  recent: null,
  usageFilters: { keyId: '', model: '' },
  usageDays: 90,
  pendingEmail: '',
  loginNeedsTotp: false,
  loginChallenge: null,
  loginResendUntil: 0,
  admin: { users: null, models: null, audit: null, ops: null, health: null, backups: null, redeem: null,
    announcements: null, channels: null, pools: null, gateways: null, gatewayTests: {}, gatewayError: '',
    q: '', page: 1, redeemQ: '', redeemPage: 1, redeemKind: '',
    redeemEnabled: '', announcementQ: '', announcementPage: 1, announcementEnabled: '',
    announcementState: '', auditPage: 1, auditFilters: {} },
  adminTab: 'overview',
  payment: { cycle: 'month', limit: 20, offset: 0, loaded: false, loading: false, data: null, error: '' },
  adminPayment: { search: '', status: '', channelId: '', limit: 20, offset: 0, loaded: false,
    channels: null, catalog: null, events: null,
    eventsSearch: '', eventsProvider: '', eventsVerify: '', eventsProcess: '', eventsLimit: 20, eventsOffset: 0 },
  paymentReturnDone: '',
};

const STEP_UP_ROUTE_ACTIONS = [
  { method: 'PATCH', pattern: /^\/api\/admin\/settings$/, action: 'admin_settings_write' },
  { method: 'POST', pattern: /^\/api\/admin\/announcements$/, action: 'admin_announcement_write' },
  { method: 'PATCH', pattern: /^\/api\/admin\/announcements\/\d+$/, action: 'admin_announcement_write' },
  { method: 'DELETE', pattern: /^\/api\/admin\/announcements\/\d+$/, action: 'admin_announcement_write' },
  { method: 'POST', pattern: /^\/api\/admin\/redeem-codes(\/\d+\/toggle)?$/, action: 'admin_redeem_write' },
  { method: 'POST', pattern: /^\/api\/admin\/backups(\/cleanup|\/\d+\/restore)?$/, action: 'admin_backup_write' },
  { method: 'GET', pattern: /^\/api\/admin\/backups\/\d+\/download$/, action: 'admin_backup_write' },
  { method: 'DELETE', pattern: /^\/api\/admin\/backups\/\d+$/, action: 'admin_backup_write' },
  { method: 'POST', pattern: /^\/api\/admin\/sync\/(models|usage|quota)$/, action: 'admin_sync_write' },
  { method: 'PATCH', pattern: /^\/api\/admin\/models\/[^/]+$/, action: 'admin_model_write' },
  { method: 'POST', pattern: /^\/api\/admin\/models\/bulk$/, action: 'admin_models_bulk' },
  { method: 'PATCH', pattern: /^\/api\/admin\/users\/\d+$/, action: 'admin_user_quota' },
  { method: 'POST', pattern: /^\/api\/admin\/users\/\d+\/pool$/, action: 'user_pool' },
  { method: 'POST', pattern: /^\/api\/admin\/users\/\d+\/reset-password$/, action: 'admin_reset_password' },
  { method: 'POST', pattern: /^\/api\/admin\/users\/\d+\/rotate-key$/, action: 'key_rotate' },
  { method: 'POST', pattern: /^\/api\/keys\/create$/, action: 'key_create' },
  { method: 'POST', pattern: /^\/api\/key\/provision$/, action: 'key_create' },
  { method: 'POST', pattern: /^\/api\/keys\/toggle$/, action: 'key_create' },
  { method: 'POST', pattern: /^\/api\/keys\/rotate$/, action: 'key_rotate' },
  { method: 'POST', pattern: /^\/api\/keys\/delete$/, action: 'key_delete' },
  { method: 'POST', pattern: /^\/api\/auth\/password$/, action: 'auth_password' },
  { method: 'POST', pattern: /^\/api\/auth\/sessions\/revoke-others$/, action: 'session_revoke' },
  { method: 'POST', pattern: /^\/api\/auth\/totp\/disable$/, action: 'totp_reset' },
  { method: 'POST', pattern: /^\/api\/admin\/gateways(\/\d+(\/test)?)?$/, action: 'admin_gateway_write' },
  { method: 'PATCH', pattern: /^\/api\/admin\/gateways\/\d+$/, action: 'admin_gateway_write' },
  { method: 'DELETE', pattern: /^\/api\/admin\/gateways\/\d+$/, action: 'admin_gateway_write' },
];

function inferredStepUpAction(method, path, body) {
  const verb = String(method || 'GET').toUpperCase();
  if (verb === 'GET' || verb === 'HEAD' || verb === 'OPTIONS') {
    const readMatch = STEP_UP_ROUTE_ACTIONS.find(item => item.method === verb && item.pattern.test(path));
    return readMatch ? readMatch.action : '';
  }
  if (verb === 'PATCH' && /^\/api\/admin\/users\/\d+$/.test(path)) {
    if (body && anyOwnKeys(body, ['quota_monthly_tokens', 'plan', 'concurrency_limit'])) {
      return 'admin_user_quota';
    }
    if (body && anyOwnKeys(body, ['role', 'status', 'note'])) return 'admin_user_role';
  }
  const match = STEP_UP_ROUTE_ACTIONS.find(item => item.method === verb && item.pattern.test(path));
  return match ? match.action : '';
}

function anyOwnKeys(object, names) {
  return names.some(name => Object.prototype.hasOwnProperty.call(object, name));
}

function formHas(data, name) {
  if (!data) return false;
  if (typeof data.has === 'function') return data.has(name);
  const value = data.get(name);
  return value !== null && value !== undefined && value !== '' && value !== false;
}

const $ = (sel, root) => (root || document).querySelector(sel);
function byId(id) {
  if (typeof document.getElementById === 'function') return document.getElementById(id);
  return document.querySelector('#' + id);
}

/* ------------------------------------------------------------ 基础工具 */
function esc(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function icon(name, extraClass) {
  return `<svg class="icon${extraClass ? ' ' + extraClass : ''}" viewBox="0 0 24 24" aria-hidden="true"><use href="#i-${esc(name)}"></use></svg>`;
}

const ACTION_ICONS = {
  logout: 'logout', 'session-revoke-others': 'logout', copy: 'copy', 'model-filter': 'filter', 'code-tab': 'code',
  'admin-tab': 'dot', 'admin-search': 'search', 'resend-code': 'mail',
  probe: 'activity', 'provision-key': 'key', 'rotate-key': 'refresh',
  'totp-start': 'tls', 'totp-disable': 'tls', sync: 'refresh',
  'reload-health': 'activity', 'user-quota': 'gauge', 'user-status': 'user',
  'user-bonus': 'gift',
  'user-menu': 'more', 'user-reset-password': 'lock', 'user-rotate-key': 'key',
  'user-role': 'users', 'models-bulk': 'sliders', 'models-tier-bulk': 'tag',
  'model-tier': 'tag', 'model-toggle': 'eye', 'model-sort': 'swap',
  'close-modal': 'x', reload: 'refresh', announcements: 'bell', 'account-menu': 'more',
  'announcement-edit': 'pencil', 'announcement-delete': 'trash',
  'audit-reset': 'refresh', 'reload-ops': 'activity',
  'channel-accounts': 'users', 'channel-config': 'sliders', 'channel-test': 'activity',
  'sync-channels': 'refresh',
  'gateway-add': 'plus', 'gateway-edit': 'pencil', 'gateway-test': 'activity',
  'gateway-toggle': 'swap', 'gateway-delete': 'trash',
  'channel-account-action': 'sliders', 'pool-create': 'plus', 'pool-edit': 'pencil',
  'pool-order': 'swap', 'copy-client-template': 'copy',
  'payment-buy': 'arrow', 'payment-refund': 'refresh', 'payment-cycle': 'clock',
  'admin-payment-detail': 'search', 'admin-payment-query': 'refresh',
  'admin-payment-refund': 'refresh', 'admin-payment-adjust': 'sliders',
  'admin-payment-mark-refund': 'save', 'admin-payment-deliver': 'check',
  'admin-payment-cancel-refund': 'x', 'payment-refresh': 'refresh',
  'payment-continue': 'refresh', 'payment-cancel': 'x',
  'payment-check-now': 'check', 'payment-open-cashier': 'external',
  'admin-payment-channel-add': 'plus', 'admin-payment-channel-edit': 'pencil',
  'admin-payment-channel-delete': 'trash', 'admin-payment-addon-add': 'plus',
  'admin-payment-addon-delete': 'trash', 'admin-payment-reconcile': 'refresh',
  'usage-filter': 'filter', 'usage-filter-clear': 'x', 'key-create': 'plus',
  'key-toggle': 'swap', 'key-rotate': 'refresh', 'key-delete': 'trash', 'key-view': 'key',
  'home-anchor': 'arrow', 'restart-login': 'swap', 'backup-create': 'plus',
  'backup-cleanup': 'trash', 'backup-restore': 'refresh', 'backup-delete': 'trash',
  'reload-backups': 'refresh',
};
const TAB_ICONS = {
  overview: 'gauge', users: 'users', models: 'layers', payments: 'receipt',
  channels: 'plug', 'redeem-codes': 'ticket', announcements: 'megaphone',
  audit: 'list', system: 'sliders',
};
const FORM_ICONS = {
  login: 'arrow', register: 'arrow', verify: 'check', password: 'lock',
  rotate: 'refresh', 'totp-start': 'tls', 'totp-enable': 'tls',
  'totp-disable': 'tls', 'user-quota': 'check', 'user-bonus': 'check',
  'admin-settings': 'save', 'admin-invite-settings': 'save',
  'announcement-create': 'save', 'announcement-update': 'save',
  'channel-config': 'save', 'channel-account-form': 'save', 'pool-editor': 'save',
  'gateway-editor': 'save',
  'payment-buy': 'arrow', 'payment-refund': 'refresh', 'admin-payment-refund': 'save',
  'admin-payment-adjust': 'save', 'admin-payment-mark-refund': 'save',
  'admin-payment-deliver': 'check', 'admin-payment-cancel-refund': 'x',
  'admin-payment-channel': 'save', 'admin-payment-catalog': 'save',
  'admin-payment-addon-add': 'plus',
};
const NAV_ICONS = {
  '#/dashboard': 'home', '#/models': 'layers', '#/usage': 'chart',
  '#/docs': 'terminal', '#/admin/overview': 'sliders', '#/account': 'user', '#/billing': 'wallet',
};
const TITLE_ICONS = {
  '30 天积分消耗曲线': 'chart', '本月模型消耗排行': 'layers', '最新调用记录': 'clock',
  '接入指南': 'terminal', '模型广场': 'layers', '个人中心': 'user',
  '90 天积分消耗曲线': 'chart', '90 天成本曲线': 'wallet', '90 天模型排行': 'layers',
  '请求明细': 'list', '接入凭据': 'key', '在线连通性自检': 'activity',
  '基本资料': 'user', '登录密码': 'lock', '两步验证 TOTP': 'tls',
  '会话与退出': 'logout', '同步任务状态': 'refresh', '用户列表': 'users',
  '审计流水': 'list', '套餐默认额度': 'gauge', '邀请奖励规则': 'gift',
  '站点': 'settings', '注册与风控': 'users', '登录与安全': 'tls',
  '配额与模型策略': 'chart', '邮件发送': 'mail', '网关连接管理': 'server',
  '网关连通性': 'activity', '节点列表': 'server', '备份管理': 'database',
  'Ops 状态': 'gauge', '订阅套餐': 'layers', '积分加量包': 'gift', '订单记录': 'receipt',
  '客户端代码模板': 'code',
  '支付信息暂时无法加载': 'alert', '轮换 API Key': 'refresh', '安全验证': 'tls',
  '停用两步验证': 'tls', '绑定两步验证': 'tls', '调整用户额度与档位': 'gauge',
  '调整赠送余额': 'gift', '用户操作': 'sliders', '重置为临时密码': 'lock',
  '你的 API Key': 'key', '计费权重': 'tag', '确认订单': 'receipt',
  '站点公告': 'bell', '账户菜单': 'user', '渠道配置': 'plug', '账号列表': 'users',
  '兑换码已生成': 'ticket', '恢复数据库': 'database', '编辑公告': 'pencil',
  '编辑网关连接': 'pencil', '新增网关连接': 'plus', '设置权重': 'tag', '设置分组': 'tag',
  '邀请中心': 'gift', '兑换额度券 / 套餐升级券': 'ticket', 'API Key 列表': 'key',
  '负载池': 'layers', '渠道接入': 'plug', '跨渠道回退池': 'layers',
};

function decorateIcons(root) {
  const scope = root || document;
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  scope.querySelectorAll('.nav a[href]').forEach(node => {
    const name = NAV_ICONS[node.getAttribute('href')];
    if (name && !node.querySelector('.icon')) node.insertAdjacentHTML('afterbegin', icon(name, 'sm'));
  });
  scope.querySelectorAll('[data-action]').forEach(node => {
    if (node.querySelector('.icon')) return;
    const action = node.getAttribute('data-action');
    let name = ACTION_ICONS[action];
    if (action === 'admin-tab') name = TAB_ICONS[node.getAttribute('data-tab')] || 'dot';
    if (action === 'admin-page' || action === 'recent-page') {
      name = (node.textContent || '').includes('上') ? 'chevron-left' : 'chevron-right';
    }
    if (action === 'model-sort') name = (node.textContent || '').includes('↑') ? 'chevron-up' : 'chevron-down';
    if (action === 'model-toggle') name = node.getAttribute('data-visible') === '1' ? 'eye-off' : 'eye';
    if (name) node.insertAdjacentHTML('afterbegin', icon(name, 'sm'));
  });
  scope.querySelectorAll('form[data-form] [data-submit]').forEach(node => {
    const name = FORM_ICONS[node.closest('form').getAttribute('data-form')];
    if (name && !node.querySelector('.icon')) node.insertAdjacentHTML('afterbegin', icon(name, 'sm'));
  });
  scope.querySelectorAll('.card-title h2, .stat .label, .tabs button, .modal h3, .gw-board-head h2').forEach(node => {
    if (node.querySelector('.icon')) return;
    const key = (node.textContent || '').trim();
    const titleKey = Object.keys(TITLE_ICONS).find(item =>
      key === item || key.startsWith(item + '（') || key.startsWith(item + ' ·'));
    const name = TITLE_ICONS[titleKey] || (node.parentElement.classList.contains('tabs') ? 'dot' : '');
    if (name) node.insertAdjacentHTML('afterbegin', icon(name, 'sm'));
  });
  scope.querySelectorAll('.empty').forEach(node => {
    if (node.querySelector('.icon')) return;
    node.insertAdjacentHTML('afterbegin', icon('layers', 'lg'));
  });
}

function fmtInt(value) {
  const n = Number(value) || 0;
  return n.toLocaleString('zh-CN');
}

function fmtTokens(value) {
  const n = Number(value) || 0;
  if (n >= 1e8) return (n / 1e8).toFixed(2).replace(/\.?0+$/, '') + ' 亿';
  if (n >= 1e4) return (n / 1e4).toFixed(1).replace(/\.0$/, '') + ' 万';
  return fmtInt(n);
}

function fmtCredits(value) {
  if (value === null || value === undefined) return '未采集';
  const n = Number(value) || 0;
  return n.toLocaleString('zh-CN', { maximumFractionDigits: 3 });
}

function rawToCredits(value) {
  return (Number(value) || 0) / 1000;
}

function creditsToUnits(value) {
  return Math.round((Number(value) || 0) * 1000);
}

function fmtNumber(value) {
  const n = Number(value) || 0;
  if (n >= 1e6) return (n / 1e6).toFixed(2).replace(/\.?0+$/, '') + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1).replace(/\.0$/, '') + 'K';
  return String(n);
}

function fmtMetric(value, formatter) {
  return value === null || value === undefined ? '未采集' : formatter(value);
}

function fmtPercent(value) {
  return value === null || value === undefined ? '未采集' : (value * 100).toFixed(1) + '%';
}

function fmtMoney(value) {
  return value === null || value === undefined ? '未采集' : '¥' + Number(value).toFixed(4);
}

function fmtMs(value) {
  return fmtInt(value) + ' ms';
}

function usageCoverage(known, total, label) {
  const hasSamples = Number(total) > 0 && known !== null && known !== undefined;
  const rate = hasSamples ? Number(known) / Number(total) : null;
  return `<div class="usage-coverage">
    <div class="row"><span>${label}</span><span class="spacer"></span><strong>${fmtPercent(rate)}</strong></div>
    <div class="quota-bar"><span data-width="${hasSamples ? pct(known, total).toFixed(1) : '0'}"></span></div>
    <div class="meta">${hasSamples ? '已采集 ' + fmtInt(known) + ' / ' + fmtInt(total) + ' 请求' : '未采集'}</div>
  </div>`;
}

function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(Number(ts) * 1000);
  if (isNaN(d.getTime())) return '—';
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function fmtDay(ts) {
  const d = ts ? new Date(Number(ts) * 1000) : new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

function pct(part, total) {
  if (!total) return 0;
  return Math.max(0, Math.min(100, (Number(part) / Number(total)) * 100));
}

function toast(message, kind) {
  const root = $('#toast-root');
  const node = document.createElement('div');
  node.className = 'toast' + (kind ? ' ' + kind : '');
  node.textContent = message;
  root.appendChild(node);
  setTimeout(() => node.remove(), 4200);
}

let pendingStepUp = null;
let stepUpTimer = null;

function clearStepUpTimer() {
  if (stepUpTimer !== null) {
    try { if (window && typeof window.clearInterval === 'function') window.clearInterval(stepUpTimer); } catch (err) { /* ignore */ }
    stepUpTimer = null;
  }
}

function friendlyErrorMessage(err) {
  const code = err && err.code;
  const message = (err && err.message) || '操作失败';
  const retryAfter = err && (err.retry_after || err.retryAfter);
  if (code === 'code_cooldown') {
    return retryAfter ? `验证码发送冷却中，请 ${retryAfter} 秒后重试` : message;
  }
  if (code === 'code_rate_limited') return '本小时验证码请求过多，请稍后再试';
  if (code === 'mail_failed') return '验证码邮件发送失败，请检查 SMTP 配置或稍后重试';
  if (code === 'code_expired' || code === 'code_used' || code === 'code_mismatch') {
    return '验证码已失效，请点击「重发验证码」重新获取';
  }
  if (code === 'code_locked') return '验证码尝试次数过多，请点击「重发验证码」重新获取';
  if (code === 'invalid_step_up') return '当前操作不支持邮箱安全验证，请刷新页面后重试';
  if (code === 'password_change_required') return '请先修改临时密码';
  if (code === 'timeout') return message || '请求超时，请稍后重试';
  return message;
}

function rotateFormIdempotencyKey(form) {
  if (!form || !form.dataset) return;
  delete form.dataset.idempotencyKey;
  delete form.dataset.requestSignature;
  delete form.dataset.poolIdempotencyKey;
}

async function api(path, options) {
  const opts = options || {};
  const headers = Object.assign({}, opts.headers || {}, { 'Accept': 'application/json' });
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (S.csrf && opts.method && opts.method !== 'GET') headers['X-CSRF-Token'] = S.csrf;
  if (opts.method && opts.method !== 'GET' && location.origin) headers['Origin'] = location.origin;
  if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;
  let controller = null;
  let timer = null;
  if (typeof AbortController === 'function') {
    try {
      controller = new AbortController();
      const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 20000;
      timer = setTimeout(() => {
        try { controller.abort(); } catch (err) { /* ignore */ }
      }, timeoutMs);
    } catch (err) {
      controller = null;
      timer = null;
    }
  }
  let response;
  try {
    response = await fetch(path, {
      method: opts.method || 'GET',
      credentials: 'same-origin',
      headers: headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: controller ? controller.signal : undefined,
    });
  } catch (err) {
    if (controller && controller.signal && controller.signal.aborted) {
      throw { code: 'timeout', message: '请求超时，请稍后重试', status: 0 };
    }
    throw { code: 'network', message: '网络异常，请检查连接', status: 0 };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
  if (opts.responseType === 'blob' && response.ok) {
    let filename = '';
    try {
      const disposition = response.headers && typeof response.headers.get === 'function'
        ? String(response.headers.get('Content-Disposition') || '') : '';
      const matched = disposition.match(/filename="?([^";]+)"?/i);
      if (matched) filename = matched[1];
    } catch (err) { filename = ''; }
    return { ok: true, blob: await response.blob(), filename: filename };
  }
  let payload = {};
  try { payload = await response.json(); } catch (err) { payload = {}; }
  if (!response.ok || payload.ok === false) {
    if (response.status === 403 && payload.error === 'step_up_required' && !opts.stepUpReplay) {
      const action = opts.stepUpAction || inferredStepUpAction(opts.method || 'GET', path, opts.body);
      if (action) return verifyStepUp(path, opts, action);
    }
    if (response.status === 403 && payload.error === 'password_change_required') {
      if (S.me) S.me.must_change_password = true;
      if (!location.hash.startsWith('#/account')) location.hash = '#/account';
      throw {
        code: payload.error,
        message: friendlyErrorMessage({ code: payload.error, message: payload.message }),
        status: response.status,
      };
    }
    if (response.status === 401 && !opts.public && !opts.silent && path !== '/api/auth/login') {
      S.me = null;
      if (!location.hash.startsWith('#/login')) location.hash = '#/login';
    }
    throw {
      code: payload.error || 'http_' + response.status,
      message: payload.message || ('请求失败（' + response.status + '）'),
      status: response.status,
      retry_after: payload.retry_after,
      error: payload.error,
    };
  }
  return payload;
}

function copyText(text) {
  const done = () => toast('已复制到剪贴板', 'ok');
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  } else {
    fallbackCopy(text, done);
  }
}
function fallbackCopy(text, done) {
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', 'readonly');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  try { document.execCommand('copy'); done(); } catch (err) { toast('复制失败，请手动选择', 'err'); }
  document.body.removeChild(area);
}

/* ------------------------------------------------------------ 指纹 */
async function sha256Hex(text) {
  if (window.crypto && window.crypto.subtle && window.isSecureContext) {
    try {
      const data = new TextEncoder().encode(text);
      const digest = await window.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
    } catch (err) { /* 落到下面的快速摘要 */ }
  }
  let h1 = 0x811c9dc5, h2 = 0xc2b2ae35;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    h1 = (h1 ^ c) * 0x01000193 >>> 0;
    h2 = (h2 + c * (i + 1)) * 0x85ebca6b >>> 0;
  }
  return (h1.toString(16) + h2.toString(16)).padStart(16, '0');
}

async function collectFingerprint() {
  const parts = [
    navigator.userAgent, navigator.language,
    (navigator.languages || []).join(','),
    (screen.width || 0) + 'x' + (screen.height || 0) + 'x' + (screen.colorDepth || 0),
    window.devicePixelRatio || 1,
    new Date().getTimezoneOffset(),
    navigator.hardwareConcurrency || 0,
    navigator.deviceMemory || 0,
    navigator.platform || '',
    navigator.maxTouchPoints || 0,
    navigator.vendor || '',
  ];
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 220; canvas.height = 40;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.textBaseline = 'top';
      ctx.font = '14px "Arial"';
      ctx.fillStyle = '#f60';
      ctx.fillRect(0, 0, 90, 20);
      ctx.fillStyle = '#069';
      ctx.fillText('WorkBuddy-Portal-指纹', 2, 15);
      ctx.strokeStyle = 'rgba(102,204,0,0.7)';
      ctx.arc(140, 20, 12, 0, Math.PI * 1.6);
      ctx.stroke();
      parts.push(canvas.toDataURL());
    }
  } catch (err) { /* 隐私模式可能抛错，忽略 */ }
  try {
    const gl = document.createElement('canvas').getContext('webgl');
    if (gl) {
      const debug = gl.getExtension('WEBGL_debug_renderer_info');
      if (debug) {
        parts.push(String(gl.getParameter(debug.UNMASKED_VENDOR_WEBGL)));
        parts.push(String(gl.getParameter(debug.UNMASKED_RENDERER_WEBGL)));
      }
    }
  } catch (err) { /* ignore */ }
  return sha256Hex(parts.join('|'));
}

/* ------------------------------------------------------------ 路由 */
const AUTH_ROUTES = { login: 1, register: 1, verify: 1 };
const PUBLIC_ROUTES = { home: 1, login: 1, register: 1, verify: 1 };

function route() {
  const raw = (location.hash || '').replace(/^#\/?/, '');
  const parts = raw.split('/').filter(Boolean);
  return {
    name: parts[0] || 'home',
    sub: parts[1] || '',
    rest: parts.slice(2),
    segments: parts.slice(1),
  };
}

const ADMIN_NAV = [
  { id: 'overview', label: '运营概览', icon: 'gauge' },
  { id: 'users', label: '用户管理', icon: 'users', children: [
    { id: 'list', label: '用户列表' }, { id: 'plans', label: '套餐与额度' },
    { id: 'redeem-codes', label: '兑换码' }] },
  { id: 'models', label: '模型管理', icon: 'layers' },
  { id: 'gateways', label: '网关配置', icon: 'server', children: [
    { id: 'connections', label: '网关连接' }, { id: 'health', label: '连通性' },
    { id: 'prefix', label: '对外前缀' }] },
  { id: 'payments', label: '支付管理', icon: 'receipt', children: [
    { id: 'orders', label: '支付订单' }, { id: 'channels', label: '支付通道' },
    { id: 'catalog', label: '商品与定价' }] },
  { id: 'system', label: '系统设置', icon: 'settings', children: [
    { id: 'site', label: '站点设置' }, { id: 'registration', label: '注册与风控' },
    { id: 'security', label: '登录与安全' }, { id: 'quota', label: '配额与模型策略' },
    { id: 'smtp', label: '邮件发送' }, { id: 'backup', label: '备份管理' }] },
  { id: 'audit', label: '审计与公告', icon: 'list', children: [
    { id: 'logs', label: '审计日志' }, { id: 'announcements', label: '站点公告' }] },
];
// 兼容旧标签契约: ['payments', '支付管理']；旧「套餐与支付」已更名「套餐与充值」。
const ADMIN_LEGACY_TABS = [['overview', '运营概览'], ['users', '用户管理'], ['models', '模型管理'],
  ['gateways', '网关配置'], ['payments', '支付管理'], ['redeem-codes', '兑换码'],
  ['announcements', '公告'], ['audit', '审计日志'], ['system', '系统设置']];

function normalizeAdminSegments(raw) {
  const segs = (raw || []).filter(Boolean);
  if (!segs.length) return ['overview'];
  if (segs[0] === 'redeem-codes') return ['users', 'redeem-codes'];
  if (segs[0] === 'announcements') return ['audit', 'announcements'];
  if (segs[0] === 'audit' && (!segs[1] || segs[1] === 'audit')) return ['audit', 'logs'];
  // 隐藏子页保留直接 URL 可达（支付事件从侧栏隐藏）
  if (segs[0] === 'payments' && segs[1] === 'events') return ['payments', 'events'];
  const section = ADMIN_NAV.find(item => item.id === segs[0]);
  if (!section) return ['overview'];
  if (!section.children || !section.children.length) return [section.id];
  const child = section.children.find(item => item.id === segs[1]) || section.children[0];
  const result = [section.id, child.id];
  if (child.children && child.children.length) {
    const third = child.children.find(item => item.id === segs[2]) || child.children[0];
    result.push(third.id);
  } else if (segs[2]) {
    result.push(segs[2]);
  }
  return result;
}

function adminNodeChain(segments) {
  const chain = [];
  let nodes = ADMIN_NAV;
  for (const id of segments) {
    let node = (nodes || []).find(item => item.id === id);
    if (!node) {
      if (id === 'events') node = { id: 'events', label: '支付事件' };
      else if (id === 'redeem-codes') node = { id: 'redeem-codes', label: '兑换码' };
      else break;
    }
    chain.push(node);
    nodes = node.children || [];
  }
  return chain;
}

function adminTreeHtml(items, base, current, depth) {
  return items.map(item => {
    const path = base.concat(item.id);
    const hasChildren = !!(item.children && item.children.length);
    const exact = current.length === path.length && path.every((part, index) => current[index] === part);
    const ancestor = current.length > path.length && path.every((part, index) => current[index] === part);
    const cls = `nav-node depth-${depth}${exact ? ' active' : ''}${ancestor ? ' ancestor' : ''}`;
    const href = '#/admin/' + path.join('/');
    if (!hasChildren) {
      return `<a class="${cls}" href="${href}"${exact ? ' aria-current="page"' : ''}>${esc(item.label)}</a>`;
    }
    const open = ancestor || exact;
    return `<details class="nav-branch${ancestor ? ' ancestor' : ''}${exact ? ' active' : ''}"${open ? ' open' : ''}>
      <summary class="${cls}">${esc(item.label)}</summary>
      <div class="nav-children">${adminTreeHtml(item.children, path, current, depth + 1)}</div>
    </details>`;
  }).join('');
}

function go(hash) {
  if (location.hash === hash) render();
  else location.hash = hash;
}

function applySiteConfig(config) {
  const name = config && config.site_name ? config.site_name : 'API 门户';
  document.title = name;
}

async function refreshMe() {
  try {
    const payload = await api('/api/me', { silent: true });
    S.me = payload.data;
    S.csrf = payload.data.csrf || '';
    return S.me;
  } catch (err) {
    S.me = null;
    S.csrf = '';
    return null;
  }
}

/* ------------------------------------------------------------ 布局 */
function docsEntry() {
  const url = S.config && S.config.docs_url;
  return url
    ? `<a class="btn ghost sm" href="${esc(url)}" target="_blank" rel="noopener noreferrer" aria-label="查看接入文档" title="文档">${icon('book', 'sm')}文档</a>`
    : `<a class="btn ghost sm" href="#/docs" aria-label="查看接入指南" title="文档">${icon('book', 'sm')}文档</a>`;
}

function announcementButton() {
  // 默认隐藏公告入口；公告管理仍在「审计与公告」保留。
  return '';
  return `<button class="btn ghost sm" type="button" data-action="announcements" aria-label="查看站点公告" title="公告">${icon('bell', 'sm')}公告</button>`;
}

function accountMenuButton() {
  return `<button class="btn ghost sm" type="button" data-action="account-menu" aria-label="打开账户菜单" title="账户菜单">${icon('more', 'sm')}账户菜单</button>`;
}

function header(active) {
  const me = S.me || {};
  const email = me.email || '';
  const currentRoute = route();
  const adminSegs = active === 'admin' ? normalizeAdminSegments(currentRoute.segments) : [];
  const adminChain = adminSegs.length ? adminNodeChain(adminSegs) : [];
  const meta = PAGE_META[active] || ['compass', '工作空间', '控制台'];
  const initial = (email || '?').slice(0, 1).toUpperCase();
  const link = (name, label, hash) =>
    `<a href="${hash}" class="${active === name ? 'active' : ''}"${active === name ? ' aria-current="page"' : ''}>${label}</a>`;
  const admin = me.role === 'admin' ? link('admin', '运营后台', '#/admin/overview') : '';
  let adminOpen = active === 'admin';
  try {
    if (typeof localStorage !== 'undefined' && localStorage.getItem('admin-nav-expanded') === '0' && active !== 'admin') {
      adminOpen = false;
    }
  } catch (err) { /* 忽略存储不可用 */ }
  const adminTree = me.role === 'admin' ? `<details class="nav-admin-tree${active === 'admin' ? ' active' : ''}" data-admin-tree ${adminOpen ? 'open' : ''}>
    <summary class="nav-admin-root">${icon('sliders', 'sm')}运营后台</summary>
    <div class="nav-tree" role="group" aria-label="运营后台导航">${adminTreeHtml(ADMIN_NAV, [], adminSegs, 0)}</div>
  </details>` : '';
  const tagline = S.config && S.config.site_tagline ? S.config.site_tagline : '';
  const crumbHtml = active === 'admin' && adminChain.length
    ? `<span class="eyebrow">管理</span><span class="sep">/</span><a class="crumb-link" href="#/admin">运营后台</a>` +
      adminChain.map((node, index) => {
        const path = '#/admin/' + adminSegs.slice(0, index + 1).join('/');
        return `<span class="sep">/</span>` + (index === adminChain.length - 1
          ? `<span class="topbar-current" aria-current="page">${esc(node.label)}</span>`
          : `<a class="crumb-link" href="${path}">${esc(node.label)}</a>`);
      }).join('')
    : `<span class="eyebrow">${esc(meta[1])}</span><span class="sep">/</span><span class="topbar-current">${esc(meta[2])}</span>`;
  return `
  <div class="shell">
    <aside class="sidebar" aria-label="侧边导航">
      <a class="brand bare" href="#/dashboard">
        <span class="brand-mark">${logoSvg()}</span>
        <span>${esc(S.config ? S.config.site_name : '饕鬄API')}
          <small>API Console</small></span>
      </a>
      <div class="side-label">导航</div>
      <nav class="nav side-nav">
        ${link('dashboard', '总览', '#/dashboard')}
        ${link('models', '模型广场', '#/models')}
        ${link('usage', '用量洞察', '#/usage')}
        ${link('billing', '套餐与充值', '#/billing')}
        ${link('docs', '接入指南', '#/docs')}
        ${link('account', '账户中心', '#/account')}
        ${adminTree}
      </nav>
      <div class="side-foot">
        <span class="user-chip" title="${esc(email)}">
          <span class="avatar">${esc(initial)}</span>
          <span class="who">${esc(email || '未登录')}</span>
          ${me.role === 'admin' ? '<span class="badge blue">管理员</span>' : ''}
        </span>
        <div class="side-tools">
          <button class="btn ghost" type="button" data-action="logout"
            aria-label="退出登录" title="退出登录">${icon('logout', 'sm')}<span class="logout-text">退出</span></button>
        </div>
      </div>
    </aside>
    <div class="shell-main">
      <header class="topbar">
        <div class="topbar-inner">
          <div class="topbar-title">
            ${crumbHtml}
          </div>
          <div class="topbar-right">${tagline ? `<span class="hint">${esc(tagline)}</span>` : ''}</div>
        </div>
      </header>`;
}

function logoSvg() {
  return '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true">' +
    '<path d="M5 7.5 12 4l7 3.5-7 3.5-7-3.5Z" fill="currentColor"/>' +
    '<path d="M5 12.5 12 16l7-3.5" stroke="currentColor" stroke-width="1.8" ' +
    'stroke-linecap="round" stroke-linejoin="round"/>' +
    '<circle cx="12" cy="18.8" r="1.4" fill="currentColor"/></svg>';
}

const PAGE_META = {
  dashboard: ['home', '工作空间', '总览'], models: ['layers', '模型资源', '模型广场'],
  usage: ['chart', '数据分析', '用量洞察'], docs: ['terminal', '开发者', '接入指南'],
  account: ['user', '账户', '账户中心'], billing: ['wallet', '订阅', '套餐与充值'],
  admin: ['sliders', '管理', '运营后台'],
};

function page(active, title, subtitle, body, actions) {
  const meta = PAGE_META[active] || ['compass', '工作空间', '控制台'];
  return header(active) + `
  <main class="page">
    <div class="page-head">
      <div class="page-heading">
        <span class="page-icon">${icon(meta[0], 'lg')}</span>
        <div><div class="eyebrow">${esc(meta[1])} · ${esc(meta[2])}</div><h1>${esc(title)}</h1>
          ${subtitle ? `<p>${esc(subtitle)}</p>` : ''}</div>
      </div>
      <div class="row">${actions || ''}</div>
    </div>
    ${body}
  </main>
  </div></div>`;
}

/* ------------------------------------------------------------ 公开首页 */
function homeHeader() {
  const cfg = S.config || {};
  const name = cfg.site_name || '饕鬄API';
  const primary = S.me
    ? '<a class="btn primary sm" href="#/dashboard">进入工作台</a>'
    : `<a class="btn primary sm" href="#/login">登录</a>${cfg.registration_enabled
      ? '<a class="btn sm" href="#/register">注册</a>' : ''}`;
  return `<header class="topbar home-topbar"><div class="topbar-inner">
    <a class="brand bare" href="#/home"><span class="brand-mark">${logoSvg()}</span>
      <span>${esc(name)}<small>API Gateway</small></span></a>
    <nav class="nav home-nav" aria-label="首页导航">
      <a href="#/home" data-action="home-anchor" data-target="capabilities">核心能力</a>
      <a href="#/home" data-action="home-anchor" data-target="home-models">公开模型</a>
      <a href="#/home" data-action="home-anchor" data-target="home-steps">三步接入</a>
      <a href="#/home" data-action="home-anchor" data-target="home-faq">常见问题</a>
    </nav><div class="topbar-right">${announcementButton()}${docsEntry()}${primary}${S.me ? accountMenuButton() : ''}</div>
  </div></header>`;
}

let homeLoadToken = 0;

function homeModelsContent(data, failed) {
  const cfg = S.config || {};
  if (failed) {
    return `<div class="home-empty">${icon('alert', 'lg')}<b>公开模型加载失败</b>
      <p>请稍后刷新页面重试，或登录查看可用目录。</p></div>`;
  }
  const models = data && Array.isArray(data.models) ? data.models : [];
  return `${models.length ? `<div class="home-model-grid">${models.map(model => {
    const caps = (model && model.capabilities) || {};
    return `<article class="home-model"><div class="home-model-head"><h3>${esc(model.name)}</h3>
      ${caps.vision ? '<span class="badge blue">视觉</span>' : ''}
      ${caps.tool_calls ? '<span class="badge gray">工具调用</span>' : ''}</div>
      <code>${esc(model.id)}</code><p>${esc(model.description || '模型详情请参考网关目录。')}</p>
      <div class="home-model-meta">${model.context_length
        ? `<span>上下文 ${fmtTokens(model.context_length)}</span>` : ''}
      ${model.max_output ? `<span>输出 ${fmtTokens(model.max_output)}</span>` : ''}</div>
    </article>`;
  }).join('')}</div>`
    : `<div class="home-empty">${icon('layers', 'lg')}<b>暂无可公开显示的模型</b>
      <p>${cfg.models_public ? '模型目录同步后，已开放的模型会展示在这里。'
        : '站点尚未开启公开模型展示，登录后可查看可用目录。'}</p></div>`}
    ${data && data.updated_at
      ? `<p class="home-updated">目录更新时间：${esc(fmtTime(data.updated_at))}</p>` : ''}`;
}

function announcementsContent(items, failed) {
  if (failed) {
    return '<div class="home-empty"><b>公告加载失败</b><p>请稍后刷新页面重试。</p></div>';
  }
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) return '<div class="home-empty"><b>暂无生效公告</b><p>新的站点消息会在这里显示。</p></div>';
  return rows.map(item => `<article class="card announcement-card">
    <div class="card-title"><h3>${item.pinned ? '<span class="badge blue">置顶</span>' : ''}${esc(item.title)}</h3>
      <span class="hint">${esc(fmtTime(item.created_at))}</span></div>
    <p class="link-quiet">${item.content_format === 'markdown' ? 'Markdown 源文' : '原文'}</p>
    <pre class="announcement-content">${esc(item.content)}</pre>
  </article>`).join('');
}

function homeStatusContent(status) {
  if (!status) {
    return `<div class="home-status-card"><div class="home-status-icon">${icon('alert')}</div>
      <div class="home-status-main"><h3>状态暂时无法获取</h3>
      <p>请稍后刷新页面重试。</p></div></div>`;
  }
  const reachable = status.gateway_reachable;
  const sync = status.models_sync;
  return `<div class="home-status-card"><div class="home-status-icon ${reachable ? 'ok' : reachable === false ? 'bad' : ''}">
    ${icon(reachable ? 'check' : reachable === false ? 'alert' : 'activity')}</div>
    <div class="home-status-main"><h3>${reachable === null ? '状态暂时无法获取'
      : reachable ? '网关可达' : '网关暂时不可达'}</h3>
      <p>${reachable === null ? '请稍后刷新页面重试。' : reachable
        ? '网关健康检查通过，可继续使用已开通的服务。' : '门户仍可访问，请稍后重试模型调用。'}</p></div>
    <div class="home-status-sync"><span>模型目录同步</span>
      ${!sync ? '<b>状态未知</b>' : `<b class="${sync.ok ? 'success-text' : 'warning-text'}">${sync.ok ? '正常' : '等待同步'}</b>
        <small>${sync.at ? esc(fmtTime(sync.at)) : '尚无同步记录'}</small>`}</div>
  </div>`;
}

async function loadHomePublicData() {
  const token = ++homeLoadToken;
  const app = $('#app');
  const currentSection = (id) => {
    if (token !== homeLoadToken || route().name !== 'home' || $('#app') !== app) return null;
    return document.getElementById(id);
  };
  const loadModels = async () => {
    try {
      const payload = await api('/api/public/models', { public: true });
      const node = currentSection('home-models-content');
      if (node) node.innerHTML = homeModelsContent(payload.data || {}, false);
    } catch (err) {
      const node = currentSection('home-models-content');
      if (node) node.innerHTML = homeModelsContent(null, true);
    }
  };
  const loadStatus = async () => {
    try {
      const payload = await api('/api/public/status', { public: true });
      const node = currentSection('home-status-content');
      if (node) node.innerHTML = homeStatusContent(payload.data || null);
    } catch (err) {
      const node = currentSection('home-status-content');
      if (node) node.innerHTML = homeStatusContent(null);
    }
  };
  const loadAnnouncements = async () => {
    try {
      const payload = await api('/api/public/announcements', { public: true });
      const node = currentSection('home-announcements-content');
      if (node) node.innerHTML = announcementsContent(payload.data.announcements || [], false);
    } catch (err) {
      const node = currentSection('home-announcements-content');
      if (node) node.innerHTML = announcementsContent(null, true);
    }
  };
  await Promise.all([loadModels(), loadStatus(), loadAnnouncements()]);
}

async function viewHome() {
  const cfg = S.config || {};
  const name = cfg.site_name || '饕鬄API';
  const tagline = cfg.home_tagline || cfg.site_tagline || '一个 Key，连接你的模型工作流';
  const baseUrl = cfg.gateway_base_url || (typeof location !== 'undefined' ? location.origin + '/v1' : '');
  const example = `from openai import OpenAI\n\nclient = OpenAI(\n    api_key="YOUR_API_KEY",\n    base_url="${baseUrl}",\n)\n\nresponse = client.chat.completions.create(\n    model="MODEL_ID",\n    messages=[{"role": "user", "content": "你好"}],\n)\n\nprint(response.choices[0].message.content)`;
  const contact = cfg.contact_info || '';
  const accountStep = S.me
    ? '<a href="#/account">管理我的 Key →</a>'
    : cfg.registration_enabled ? '<a href="#/register">前往注册 →</a>'
      : '<a href="#/login">前往登录 →</a>';
  const capabilities = [
    ['key', '单一入口', '沿用 OpenAI 兼容接口，保留现有 SDK 与调用习惯，无需改造业务代码。'],
    ['layers', '真实目录', '模型 ID 来自网关目录，仅展示管理员已开放且当前可用的模型。'],
    ['chart', '用量透明', '按模型查看请求、原始 Token 与积分消耗，调用成本清晰可查。'],
    ['shield', '密钥自持', '独立 API Key、两步验证与管理员审计，控制面不代理模型流量。'],
  ];
  return `${homeHeader()}<main class="home">
    <section class="home-hero"><div class="home-container home-hero-grid">
      <div class="home-hero-copy">
        <span class="home-kicker">${esc(name)} · OpenAI Compatible</span>
        <h1>一个端点，<br><span>接上所有模型。</span></h1>
        <p class="home-lede">${esc(tagline)}</p>
        <p class="home-sub">一个 Key 连接已开放的模型。熟悉的接口、真实的目录、清晰的用量，
          从注册到第一次请求，只需三步。</p>
        <div class="home-actions">
          ${S.me ? '<a class="btn primary" href="#/dashboard">进入工作台</a>'
            : `<a class="btn primary" href="#/login">${cfg.registration_enabled ? '免费开始' : '登录账户'}</a>
               ${cfg.registration_enabled ? '<a class="btn" href="#/register">创建账户</a>' : ''}`}
          <a class="btn ghost" href="#/home" data-action="home-anchor" data-target="home-steps">查看接入步骤</a>
        </div>
        <div class="home-trust"><span>${icon('check', 'sm')}OpenAI 兼容</span>
          <span>${icon('check', 'sm')}用量可查</span>
          <span>${icon('check', 'sm')}独立 Key</span></div>
      </div>
      <div class="home-visual"><div class="home-orbit" aria-hidden="true"></div>
        <div class="home-terminal"><div class="home-terminal-bar"><span></span><span></span><span></span>
          <small>quickstart.py</small></div>
          <pre><code><span class="code-purple">from</span> openai <span class="code-purple">import</span> OpenAI

client = OpenAI(
    api_key=<span class="code-green">"YOUR_API_KEY"</span>,
    base_url=<span class="code-green">"${esc(baseUrl)}"</span>,
)

response = client.chat.completions.create(
    model=<span class="code-green">"MODEL_ID"</span>,
    messages=[{<span class="code-green">"role"</span>: <span class="code-green">"user"</span>,
               <span class="code-green">"content"</span>: <span class="code-green">"你好"</span>}],
)
<span class="code-purple">print</span>(response.choices[<span class="code-orange">0</span>].message.content)</code></pre>
        </div>
        <div class="home-float"><span class="home-float-icon">${icon('activity')}</span>
          <div><b>OpenAI 兼容</b><small>现有 SDK 直接接入</small></div></div>
      </div>
    </div></section>

    <section class="home-section home-section-soft" id="home-announcements"><div class="home-container">
      <div class="home-section-head"><div><span class="home-kicker">Notice</span>
        <h2>站点公告</h2></div><p>仅展示当前生效的公告，内容按纯文本 / Markdown 源文安全呈现。</p></div>
      <div id="home-announcements-content" aria-live="polite"><div class="home-loading" role="status">正在加载公告…</div></div>
    </div></section>

    <section class="home-section" id="capabilities"><div class="home-container">
      <div class="home-section-head"><div><span class="home-kicker">Capabilities</span>
        <h2>控制面集中管理，模型调用直连网关</h2></div>
        <p>账户、模型目录与用量集中管理，模型请求仍直连网关。</p></div>
      <div class="home-feature-grid">${capabilities.map(([ico, title, text]) =>
        `<article class="home-feature"><span class="home-feature-icon">${icon(ico)}</span>
          <h3>${esc(title)}</h3><p>${esc(text)}</p></article>`).join('')}</div>
    </div></section>

    <section class="home-section home-section-soft" id="home-models"><div class="home-container">
      <div class="home-section-head"><div><span class="home-kicker">Models</span>
        <h2>公开模型清单</h2></div><p>只展示当前可用且允许公开发布的模型。</p></div>
      <div id="home-models-content" aria-live="polite"><div class="home-loading" role="status">正在加载公开模型…</div></div>
    </div></section>

    <section class="home-section" id="home-steps"><div class="home-container">
      <div class="home-section-head"><div><span class="home-kicker">Quickstart</span>
        <h2>三步完成首次调用</h2></div><p>无需迁移到新协议，沿用你熟悉的 OpenAI SDK。</p></div>
      <div class="home-step-grid">
        <article class="home-step"><span class="home-step-no">01</span>
          <h3>${S.me || cfg.registration_enabled ? '创建账户' : '登录账户'}</h3>
          <p>${S.me ? '在账户页管理独立 API Key，调用记录与额度独立统计。'
            : cfg.registration_enabled ? '注册并登录门户，完成邮箱验证后获取独立 API Key。'
              : '暂未开放注册，请登录或联系站点管理员。'}</p>
          ${accountStep}</article>
        <article class="home-step"><span class="home-step-no">02</span><h3>配置 Base URL</h3>
          <p>将 Base URL 设置为下面的地址，并在请求中填入你的 Key。</p>
          <code class="home-base-url">${esc(baseUrl)}</code></article>
        <article class="home-step"><span class="home-step-no">03</span><h3>选择模型并发起请求</h3>
          <p>从模型目录复制真实模型 ID，替换示例中的 MODEL_ID 即可调用。</p>
          <a href="#/home" data-action="home-anchor" data-target="home-models">查看公开模型 →</a></article>
      </div>
      <div class="home-code-layout"><div class="home-code-copy"><span class="home-kicker">OpenAI SDK</span>
        <h3>Python 调用示例</h3><p>安装 <code>openai</code> 库后运行以下代码。请妥善保管 API Key，不要写入公开仓库。</p>
        <div class="home-note">${icon('shield')}<span>门户只提供控制面，模型请求直接发往网关，不经过门户转发。</span></div>
      </div><div class="code-block home-code"><pre><code>${esc(example)}</code></pre>
        <button class="btn sm copy home-copy" data-action="copy" data-text="${esc(example)}">${icon('copy', 'sm')}复制</button>
      </div></div>
    </div></section>

    <section class="home-section home-section-soft home-status" id="home-status"><div class="home-container">
      <div class="home-section-head"><div><span class="home-kicker">Status</span>
        <h2>服务运行状态</h2></div><p>状态来自网关健康检查与门户模型目录同步记录。</p></div>
      <div id="home-status-content" aria-live="polite"><div class="home-loading" role="status">正在检查服务状态…</div></div>
    </div></section>

    <section class="home-section" id="home-faq"><div class="home-container home-faq-layout">
      <div class="home-section-head"><div><span class="home-kicker">FAQ &amp; Contact</span>
        <h2>常见问题</h2></div><p>接入遇到问题？先从这里开始，或通过下方方式联系我们。</p></div>
      <div class="home-faq-list">
        <details open><summary>是否兼容 OpenAI SDK？<span>+</span></summary>
          <p>是。设置 Base URL、API Key 和真实模型 ID 后，即可使用 OpenAI 兼容的聊天接口。</p></details>
        <details><summary>如何查看调用用量？<span>+</span></summary>
          <p>登录后进入总览或用量洞察，可查看请求记录、原始 Token 与积分消耗。</p></details>
        <details><summary>公开目录中的模型就是全部模型吗？<span>+</span></summary>
          <p>不是。公开目录仅展示允许公开且当前可用的模型，登录后可查看账户可用目录。</p></details>
        <details><summary>API Key 应该如何保管？<span>+</span></summary>
          <p>请像保管密码一样保管 Key，不要提交到代码仓库。疑似泄露时及时在账户页轮换。</p></details>
      </div>
      <aside class="home-contact"><span class="home-feature-icon">${icon('mail')}</span>
        <h3>需要帮助？</h3><p>${contact ? '通过以下联系方式获取接入与账户支持。' : '登录门户查看账户信息，或联系站点管理员获取支持。'}</p>
        ${contact ? `<p class="home-contact-info">${esc(contact)}</p>` : ''}
        ${cfg.docs_url ? `<a href="${esc(cfg.docs_url)}" target="_blank" rel="noopener noreferrer">查看接入文档 →</a>` : ''}
      </aside>
    </div></section>

    <section class="home-cta"><div class="home-container"><div><h2>现在就开始接入</h2>
      <p>创建账户，用一个 Key 连接你的模型工作流。</p></div>
      ${S.me ? '<a class="btn primary" href="#/dashboard">进入工作台</a>'
        : `<a class="btn primary" href="${cfg.registration_enabled ? '#/register' : '#/login'}">${cfg.registration_enabled ? '免费创建账户' : '登录账户'}</a>`}
    </div></section>
    <footer class="home-footer" id="home-footer"><div class="home-container home-footer-inner">
      <a class="brand bare" href="#/home"><span class="brand-mark">${logoSvg()}</span><span>${esc(name)}</span></a>
      <p>OpenAI 兼容模型接入 · 真实目录 · 透明用量</p>
      <div><a href="#/home" data-action="home-anchor" data-target="home-faq">常见问题</a>${cfg.docs_url
        ? `<a href="${esc(cfg.docs_url)}" target="_blank" rel="noopener noreferrer">文档</a>` : ''}
        <a href="/assets/portal-poster.png" target="_blank" rel="noopener noreferrer">站点海报</a></div>
      <small>© ${new Date().getFullYear()} ${esc(name)}</small>
    </div></footer>
  </main>`;
}

/* ------------------------------------------------------------ 登录 / 注册 */
function authShell(inner) {
  const name = S.config ? S.config.site_name : '饕鬄API';
  return `
  <div class="auth">
    <aside class="auth-side">
      <div class="brand"><span class="brand-mark">${logoSvg()}</span>
        <span>${esc(name)}<small>API Console · 门户</small></span></div>
      <div>
        <h2>一个 Key，<br>连接你的模型工作流</h2>
        <p class="lede">门户负责账户、模型目录与额度；模型请求直连网关。
          沿用熟悉的 OpenAI 兼容接口，填好 Base URL 即可开始。</p>
        <div class="feature-list">
          <div class="feature"><span class="feature-dot">${icon('key')}</span><div>
            <b>专属 API Key</b><span>邮箱验证通过后自动开通，调用记录与额度独立统计。</span></div></div>
          <div class="feature"><span class="feature-dot">${icon('layers')}</span><div>
            <b>真实模型目录</b><span>模型直接使用网关返回的真实 ID，与 <code>/v1/models</code> 保持一致。</span></div></div>
          <div class="feature"><span class="feature-dot">${icon('chart')}</span><div>
            <b>清晰的用量账本</b><span>请求、原始 Token、积分消耗与剩余额度集中呈现，消费更透明。</span></div></div>
        </div>
      </div>
      <p class="mono-sm">Self-hosted · 数据只在本机 · 无第三方上报</p>
    </aside>
    <div class="auth-main"><div class="auth-card">${inner}</div></div>
  </div>`;
}

function viewLogin() {
  const challenge = S.loginChallenge;
  const seconds = Math.max(0, Math.ceil((S.loginResendUntil - Date.now()) / 1000));
  return authShell(`
    <h1>登录控制台</h1>
    <p class="sub">${challenge
      ? `验证码已发送至 <b>${esc(challenge.email)}</b>，请输入邮箱中的 6 位验证码。`
      : '常用设备与常用网络环境只需密码即可登录；新设备/新 IP 或管理员账号还需完成邮箱验证码（或开启的两步动态码）校验。'}</p>
    <form data-form="${challenge ? 'login-verify' : 'login'}" novalidate>
      ${challenge ? `<input type="hidden" name="challenge_id" value="${esc(challenge.id)}">
      <input type="hidden" name="email" value="${esc(challenge.email)}">` : `
      <div class="field">
        <label for="email">邮箱</label>
        <input id="email" name="email" type="email" autocomplete="username"
               placeholder="you@example.com" required>
      </div>
      <div class="field">
        <label for="password">密码</label>
        <input id="password" name="password" type="password" autocomplete="current-password"
               placeholder="••••••••" required>
      </div>`}
      ${challenge ? '' : `<div class="field" id="totp-field">
        <label for="totp">动态验证码（两步验证）</label>
        <input id="totp" name="totp" inputmode="numeric" autocomplete="one-time-code"
               placeholder="开启两步验证必填；管理员凭密码+动态码可直接登录" maxlength="6">
      </div>`}
      ${challenge ? '<p class="link-quiet">若你的账号已开启两步验证，也可点击「换个账户」后使用「密码 + 动态验证码」直接登录。</p>' : ''}
      ${challenge ? `
      <div class="field">
        <label for="login-code">邮箱验证码</label>
        <input id="login-code" name="code" class="code-input" inputmode="numeric" maxlength="6"
               autocomplete="one-time-code" placeholder="000000" required>
      </div>
      <div class="field">
        <label for="login-resend-password">重发时确认密码</label>
        <input id="login-resend-password" name="resend_password" type="password"
               autocomplete="current-password" placeholder="仅重发验证码时需要">
      </div>` : ''}
      <button class="btn primary block" type="submit" data-submit>
        ${challenge ? '验证并登录' : '登录'}</button>
      ${challenge ? `<div class="row between mt14">
        <button class="btn ghost sm" type="button" data-action="resend-login-code" ${seconds ? 'disabled' : ''}>
          重新发送<span data-resend-hint>${seconds ? `（${seconds}s）` : ''}</span></button>
        <a class="link-quiet" href="#/login" data-action="restart-login">换个账户</a>
      </div>` : ''}
      <p class="form-error" data-error hidden></p>
    </form>
    <p class="auth-foot">还没有账户？<a href="#/register">立即注册</a> ·
      忘记密码请联系管理员重置</p>
  `);
}

function viewRegister() {
  const invite = S.config && S.config.invite_code_required;
  const min = (S.config && S.config.password_min_length) || 10;
  return authShell(`
    <h1>注册新账户</h1>
    <p class="sub">验证邮箱后即可获得专属 API Key，并开始调用模型。</p>
    <form data-form="register" novalidate>
      <div class="field">
        <label for="email">邮箱</label>
        <input id="email" name="email" type="email" autocomplete="email"
               placeholder="you@example.com" required>
      </div>
      <div class="field">
        <label for="password">密码</label>
        <input id="password" name="password" type="password" autocomplete="new-password"
               placeholder="至少 ${min} 位，不要与其他站点重复" required>
        <span class="help">至少 ${min} 位；不要用常见弱口令。</span>
      </div>
      ${invite ? `<div class="field"><label for="invite">站点邀请码</label>
        <input id="invite" name="invite_code" placeholder="站点发放的邀请码"></div>` : ''}
      <div class="field"><label for="referral-invite">邀请人邀请码（选填）</label>
        <input id="referral-invite" name="referral_invite_code" autocomplete="off"
               placeholder="填写邀请人分享的邀请码，可获得邀请奖励资格">
        <span class="help">与站点访问邀请码不同，用于绑定邀请关系。</span></div>
      <button class="btn primary block" type="submit" data-submit>发送邮箱验证码</button>
      <p class="form-error" data-error hidden></p>
    </form>
    <p class="auth-foot">已有账户？<a href="#/login">直接登录</a> ·
      同一网络/设备最多注册两个账户</p>
  `);
}

function viewVerify() {
  const email = S.pendingEmail || sessionStorage.getItem('wb_pending_email') || '';
  if (!email) { location.hash = '#/register'; return '<div class="boot"><p>正在返回注册…</p></div>'; }
  return authShell(`
    <h1>验证邮箱</h1>
    <p class="sub">我们已向 <b>${esc(email)}</b> 发送 6 位验证码，10 分钟内有效。</p>
    <form data-form="verify" novalidate>
      <div class="field">
        <label for="code">6 位验证码</label>
        <input id="code" name="code" class="code-input" inputmode="numeric" maxlength="6"
               autocomplete="one-time-code" placeholder="000000" required>
      </div>
      <button class="btn primary block" type="submit" data-submit>验证并创建账户</button>
      <p class="form-error" data-error hidden></p>
    </form>
    <div class="row between mt14">
      <button class="btn ghost sm" data-action="resend-code" data-email="${esc(email)}">
        重新发送<span data-resend-hint></span></button>
      <a class="link-quiet" href="#/register">换个邮箱</a>
    </div>
    <p class="auth-foot">如果这个邮箱之前注册过，请直接<a href="#/login">登录</a>。</p>
  `);
}

/* ------------------------------------------------------------ 控制台 */
async function viewDashboard() {
  const [usage, recent] = await Promise.all([
    api('/api/usage?days=30').then(r => r.data).catch(() => null),
    api('/api/usage/recent?page=1').then(r => r.data).catch(() => null),
  ]);
  const me = S.me;
  const quota = me.quota || {};
  const month = (usage && usage.month_summary) || {};
  const requests = Number(month.requests) || 0;
  const errors = Number(month.errors) || 0;
  const success = requests ? ((requests - errors) / requests * 100) : 100;
  const usedPct = quota.unlimited ? 0 : pct(quota.used, quota.limit);
  const barClass = usedPct >= 100 ? 'full' : usedPct >= 80 ? 'warn' : '';
  const keyState = (me.key && me.key.state) || 'none';

  const keyCard = keyState === 'active'
    ? `<span class="key-pill"><span>${esc(me.key.masked || '已隐藏')}</span></span>`
    : keyState === 'error'
      ? `<span class="badge red">未开通</span>
         <button class="btn sm" data-action="provision-key">立即开通</button>`
      : `<span class="badge gray">待开通</span>
         <button class="btn sm" data-action="provision-key">开通 Key</button>`;

  const modelRows = ((usage && usage.by_model) || []).slice(0, 8);
  const totalModelTokens = modelRows.reduce((sum, r) => sum + (Number(r.standard_tokens) || 0), 0) || 1;

  return page('dashboard', '运行总览', `你好，${me.email}。额度、调用与接入状态一屏掌握。`, `
    ${!quota.unlimited && quota.effective_remaining <= 0 ? '<div class="notice bad mb16">额度已耗尽，API Key 已停用；剩余额度将在下月周期自动恢复。如需继续使用，请联系管理员升级套餐或购买加量包。</div>' : ''}
    <div class="grid cols-4 mb16">
      <div class="stat">
        <div class="label">本月积分消耗</div>
        <div class="value">${fmtCredits(quota.used || 0)}<small>/ ${quota.unlimited ? '不限' : fmtCredits(quota.limit)} 积分</small></div>
        <div class="quota-bar ${barClass}" data-quota-bar><span data-width="${usedPct.toFixed(1)}"></span></div>
        <div class="meta">实际原始 Token ${fmtMetric(month.raw_tokens, fmtTokens)} · 按官方输入/缓存/输出积分单价折算</div>
        <div class="meta">${quota.unlimited ? '管理员未设置月度上限' : '剩余 ' + fmtCredits(quota.remaining) + ' 积分 · ' + quota.period + ' 周期'}</div>
      </div>
      <div class="stat">
        <div class="label">本月调用次数</div>
        <div class="value">${fmtInt(requests)}<small>次</small></div>
        <div class="meta">失败 ${fmtInt(errors)} 次 · 成功率 ${success.toFixed(1)}%</div>
      </div>
      <div class="stat">
        <div class="label">本月原始 Token（参考）</div>
        <div class="value">${fmtMetric(month.raw_tokens, fmtTokens)}</div>
        <div class="meta">仅作流量统计，不参与积分计费</div>
      </div>
      <div class="stat">
        <div class="label">当前 API Key</div>
        <div class="value fs15 mt12">${keyCard}</div>
        <div class="meta">${me.key.created_at ? '创建于 ' + fmtTime(me.key.created_at) : '验证邮箱后自动生成'}</div>
      </div>
    </div>

    <div class="grid cols-2 mb16">
      <div class="card">
        <div class="card-title"><h2>30 天积分消耗曲线</h2>
          <span class="hint">${usage ? '按本地日切分 · 柱高为积分消耗' : '暂时读不到用量'}</span></div>
        ${barChart((usage && usage.series) || [])}
      </div>
      <div class="card">
        <div class="card-title"><h2>本月模型消耗排行</h2>
          <a class="hint" href="#/models">模型广场 →</a></div>
        ${modelRows.length ? `<div class="table-wrap"><table>
          <thead><tr><th>模型</th><th class="num">请求</th><th class="num">原始 Token（参考）</th><th class="num">积分</th><th>占比</th></tr></thead>
          <tbody>${modelRows.map(row => `
            <tr><td class="wrap mono">${esc(row.model)}</td>
              <td class="num">${fmtInt(row.requests)}</td>
              <td class="num">${fmtMetric(row.raw_tokens, fmtTokens)}</td>
              <td class="num">${fmtMetric(row.standard_tokens, fmtCredits)}</td>
              <td><div class="quota-bar"><span data-width="${(Number(row.standard_tokens) / totalModelTokens * 100).toFixed(1)}"></span></div></td>
            </tr>`).join('')}</tbody></table></div>`
          : '<div class="empty"><b>本月还没有调用</b>拿到 Key 后从接入指南发第一请求</div>'}
      </div>
    </div>

    <div class="card">
      <div class="card-title"><h2>最新调用记录</h2>
        <a class="hint" href="#/usage">查看全部 →</a></div>
      ${recentTable(recent, true)}
    </div>

    <div class="grid cols-3 mt16">
      <a class="card bare" href="#/docs">
        <div class="card-title"><h2>接入指南</h2><span class="hint">→</span></div>
        <p class="link-quiet">Base URL、curl / Python / Node 示例与在线连通性自检。</p>
      </a>
      <a class="card bare" href="#/models">
        <div class="card-title"><h2>模型广场</h2><span class="hint">→</span></div>
        <p class="link-quiet">登录后可见的可用模型，按能力筛选、一键复制模型 ID。</p>
      </a>
      <a class="card bare" href="#/account">
        <div class="card-title"><h2>个人中心</h2><span class="hint">→</span></div>
        <p class="link-quiet">修改密码、两步验证、轮换 API Key。</p>
      </a>
    </div>
  `);
}

function barChart(series) {
  if (!series || !series.length) return '<div class="empty"><b>暂无数据</b>有调用后这里会出现走势</div>';
  const width = 560, height = 168, pad = 26;
  const max = Math.max.apply(null, series.map(p => Number(p.tokens) || 0)) || 1;
  const slot = (width - pad * 2) / series.length;
  const barW = Math.max(3, slot * 0.58);
  const bars = series.map((point, index) => {
    const value = Number(point.tokens) || 0;
    const h = Math.max(value > 0 ? 2 : 1, (value / max) * (height - 46));
    const x = pad + index * slot + (slot - barW) / 2;
    const y = height - 22 - h;
    const label = index % Math.max(1, Math.floor(series.length / 6)) === 0
      ? `<text class="label" x="${(pad + index * slot + slot / 2).toFixed(1)}" y="${height - 4}" text-anchor="middle">${esc((point.day || '').slice(5))}</text>`
      : '';
    const raw = point.raw_tokens === null || point.raw_tokens === undefined
      ? null : Number(point.raw_tokens) || 0;
    const tip = raw === null
      ? `${fmtCredits(value)} 积分`
      : `${fmtCredits(value)} 积分 / 原始 ${fmtTokens(raw)} Token`;
    return `<rect class="bar ${value ? '' : 'zero'}" x="${x.toFixed(1)}" y="${y.toFixed(1)}" ` +
      `width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="2">` +
      `<title>${esc(point.day)} · ${tip} · ${fmtInt(point.requests)} 次</title></rect>${label}`;
  }).join('');
  const dataRows = series.map(point => `<tr><td>${esc(point.day || '')}</td>
    <td class="num">${fmtInt(point.requests)}</td>
    <td class="num">${point.raw_tokens === null || point.raw_tokens === undefined ? '未采集' : esc(fmtTokens(point.raw_tokens))}</td>
    <td class="num">${esc(fmtCredits(point.tokens))}</td></tr>`).join('');
  return `<div class="chart-wrap"><svg class="chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img"
    aria-label="近 ${series.length} 天积分消耗"><line class="axis" x1="${pad}" y1="${height - 22}" ` +
    `x2="${width - pad}" y2="${height - 22}"></line>${bars}</svg>
    <details class="chart-data"><summary>查看数据表</summary><div class="table-wrap"><table>
      <caption class="sr-only">近 ${series.length} 天积分消耗</caption>
      <thead><tr><th>日期</th><th class="num">请求</th><th class="num">原始 Token（参考）</th><th class="num">积分</th></tr></thead>
      <tbody>${dataRows}</tbody></table></div></details></div>`;
}

function costBarChart(costSeries, series) {
  const source = (series && series.length ? series : costSeries) || [];
  if (!source.length) return '<div class="empty"><b>暂无数据</b>有调用后这里会出现成本走势</div>';
  const costs = new Map((costSeries || []).map(point => [point.day, point]));
  const points = source.map(point => {
    const cost = costs.get(point.day);
    return {
      day: point.day,
      cost_cny: cost ? cost.cost_cny : null,
      requests: cost ? cost.requests : null,
    };
  });
  const values = points.filter(point => point.cost_cny !== null && point.cost_cny !== undefined)
    .map(point => Number(point.cost_cny) || 0);
  const max = values.length ? Math.max.apply(null, values) : 1;
  const scaleMax = max > 0 ? max : 1;
  const width = 560, height = 168, pad = 26;
  const slot = (width - pad * 2) / points.length;
  const barW = Math.max(3, slot * 0.58);
  const bars = points.map((point, index) => {
    const hasCost = point.cost_cny !== null && point.cost_cny !== undefined;
    const value = hasCost ? Number(point.cost_cny) : 0;
    const h = hasCost ? Math.max(value > 0 ? 2 : 1, (value / scaleMax) * (height - 46)) : 0;
    const x = pad + index * slot + (slot - barW) / 2;
    const y = hasCost ? height - 22 - h : pad;
    const label = index % Math.max(1, Math.floor(points.length / 6)) === 0
      ? `<text class="label" x="${(pad + index * slot + slot / 2).toFixed(1)}" y="${height - 4}" text-anchor="middle">${esc((point.day || '').slice(5))}</text>`
      : '';
    const title = hasCost
      ? `${point.day} · ${fmtMoney(value)} · ${fmtInt(point.requests)} 次`
      : `${point.day} · 未采集`;
    const rect = hasCost
      ? `<rect class="bar ${value ? '' : 'zero'}" x="${x.toFixed(1)}" y="${y.toFixed(1)}" ` +
        `width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="2"><title>${esc(title)}</title></rect>`
      : `<rect class="bar missing" x="${x.toFixed(1)}" y="${y.toFixed(1)}" ` +
        `width="${barW.toFixed(1)}" height="${(height - 22 - pad).toFixed(1)}" rx="2"><title>${esc(title)}</title></rect>`;
    return rect + label;
  }).join('');
  const empty = values.length ? '' : '<text class="label" x="280" y="82" text-anchor="middle">未采集</text>';
  const dataRows = points.map(point => `<tr><td>${esc(point.day || '')}</td>
    <td class="num">${point.cost_cny === null || point.cost_cny === undefined ? '未采集' : esc(fmtMoney(point.cost_cny))}</td>
    <td class="num">${point.requests === null || point.requests === undefined ? '未采集' : fmtInt(point.requests)}</td></tr>`).join('');
  return `<div class="chart-wrap"><svg class="chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img"
    aria-label="近 ${points.length} 天人民币成本"><line class="axis" x1="${pad}" y1="${height - 22}"
    x2="${width - pad}" y2="${height - 22}"></line>${empty}${bars}</svg>
    <details class="chart-data"><summary>查看数据表</summary><div class="table-wrap"><table>
      <caption class="sr-only">近 ${points.length} 天人民币成本</caption>
      <thead><tr><th>日期</th><th class="num">成本</th><th class="num">请求</th></tr></thead>
      <tbody>${dataRows}</tbody></table></div></details></div>`;
}

function fmtModelFallbackCount(row) {
  return fmtMetric(Number(row.fallback_known_requests) > 0 ? row.fallback_count : null, fmtInt);
}

function fallbackBadge(row) {
  if (Number(row.fallback_known) !== 1) return '<span class="badge gray">未采集</span>';
  const requestedKnown = Number(row.requested_model_known) === 1 && row.requested_model;
  const changed = Boolean(row.fallback_from) ||
    Boolean(requestedKnown && row.served_model && row.requested_model !== row.served_model);
  return changed ? '<span class="badge amber">已回退</span>' : '<span class="badge gray">未回退</span>';
}

function modelFlow(row) {
  const served = row.served_model || '未采集';
  const requestedKnown = Number(row.requested_model_known) === 1 && row.requested_model;
  const names = requestedKnown
    ? `<span class="usage-model-requested">${esc(row.requested_model)}</span>
       <span class="usage-model-arrow">→</span>
       <span class="usage-model-served">${esc(served)}</span>`
    : `<span class="usage-model-served">${esc(served)}</span>`;
  // 请求模型与回退未采集时不显示徽标：门户自计量链路拿不到这两个字段，
  // 挂着「未采集」占位只会让整列看起来像坏了。
  const badge = Number(row.fallback_known) === 1 ? fallbackBadge(row) : '';
  return `<div class="usage-model-flow"><div class="usage-model-names">${names}</div>${badge}</div>`;
}

function recentTable(recent, compact) {
  if (!recent || !recent.rows || !recent.rows.length) {
    return '<div class="empty"><b>还没有请求记录</b>发一次请求后这里会显示模型、积分与状态</div>';
  }
  const rows = recent.rows.slice(0, compact ? 6 : 20).map(row => {
    const outcome = row.outcome === null || row.outcome === undefined || row.outcome === ''
      ? null : String(row.outcome);
    const chip = outcome === null ? '<span class="badge gray">未采集</span>'
      : outcome === 'completed' ? '<span class="badge green">成功</span>'
        : `<span class="badge ${outcome === 'failed' ? 'red' : 'amber'}">${esc(outcomeLabel(outcome))}</span>`;
    return `<tr>
      <td class="mono-sm">${esc(fmtMetric(row.at, fmtTime))}</td>
      <td>${modelFlow(row)}</td>
      <td class="mono-sm">${esc(row.caller_key_id || '未采集')}</td>
      <td class="num">${fmtMetric(row.raw_tokens, fmtInt)}</td>
      <td class="num">${fmtMetric(row.standard_tokens !== undefined ? row.standard_tokens : row.total_tokens, fmtCredits)}</td>
      <td class="num">${fmtMetric(row.elapsed_ms, fmtMs)}</td>
      <td>${esc(row.status === null || row.status === undefined || row.status === '' ? '未采集' : row.status)}</td>
      <td>${chip}</td>
    </tr>`;
  }).join('');
  return `<div class="table-wrap"><table>
    <thead><tr><th>时间</th><th>模型</th><th>Key</th>
      <th class="num">原始 Token（参考）</th><th class="num">积分</th><th class="num">耗时</th>
      <th>状态</th><th>结果</th></tr></thead>
    <tbody>${rows}</tbody></table></div>`;
}

function outcomeLabel(outcome) {
  return ({ completed: '成功', failed: '失败', client_aborted: '客户端中断',
    upstream_aborted: '上游中断' })[outcome] || outcome;
}
function planLabel(plan) {
  const normalized = plan === 'ultimate' ? 'ultra' : plan;
  return ({ free: 'Free', plus: 'Plus', pro: 'Pro', ultra: 'Ultra' })[normalized] || normalized || 'Free';
}
function tierLabel(tier) {
  const normalized = tier === 'ultimate' ? 'ultra' : tier;
  return ({ free: 'Free 档', plus: 'Plus 档', pro: 'Pro 档', ultra: 'Ultra 档' })[normalized] || 'Free 档';
}
function tierRank(tier) {
  const normalized = tier === 'ultimate' ? 'ultra' : (tier || 'free');
  return { free: 0, plus: 1, pro: 2, ultra: 3 }[normalized];
}
function nextTier(tier) {
  const normalized = tier === 'ultimate' ? 'ultra' : (tier || 'free');
  const order = ['free', 'plus', 'pro', 'ultra'];
  const index = order.indexOf(normalized);
  if (index < 0) return 'free';
  return order[Math.min(order.length - 1, index + 1)];
}

/* ------------------------------------------------------------ 模型目录 */
function filteredModelList() {
  const data = S.models || { models: [] };
  const list = data.models || [];
  const query = S.modelQuery.toLowerCase();
  const filtered = list.filter(model => {
    if (query) {
      const hay = (model.id + ' ' + model.name + ' ' + (model.vendor || '') + ' ' +
        (model.description || '')).toLowerCase();
      if (!hay.includes(query)) return false;
    }
    const caps = model.capabilities || {};
    if (S.modelFilter === 'reasoning' && !caps.reasoning) return false;
    if (S.modelFilter === 'vision' && !caps.vision) return false;
    if (S.modelFilter === 'tools' && !caps.tool_calls) return false;
    return true;
  });
  return { data, list, filtered };
}

function updateModelResults() {
  if (route().name !== 'models') return;
  const holder = byId('model-results');
  const counter = byId('model-count');
  if (!holder) return;
  const { list, filtered } = filteredModelList();
  holder.innerHTML = filtered.length
    ? `<div class="model-grid">${filtered.map(modelCard).join('')}</div>`
    : '<div class="empty"><b>没有匹配的模型</b>换个关键词，或联系管理员开放更多模型</div>';
  if (counter) counter.textContent = `${filtered.length} / ${list.length} 个模型`;
  decorateIcons(holder);
  applyWidths(holder);
}

async function viewModels() {
  if (!S.models) {
    const payload = await api('/api/models');
    S.models = payload.data;
  }
  const { data, list, filtered } = filteredModelList();

  return page('models', '模型广场', '按能力筛选当前账户可调用的真实模型 ID，复制即可使用', `
    ${data.stale ? '<div class="notice warn mb14">最近一次与网关同步失败，下面是上一次成功的目录。</div>' : ''}
    <div class="toolbar">
      <label class="sr-only" for="model-search">搜索模型</label>
      <input class="search" id="model-search" placeholder="搜索模型名称、ID 或厂商"
             value="${esc(S.modelQuery)}" autocomplete="off" aria-label="搜索模型名称、ID 或厂商">
      <div class="chips" role="group" aria-label="按能力筛选模型">
        ${chip('all', '全部')}${chip('reasoning', '推理')}${chip('vision', '视觉')}${chip('tools', '工具调用')}
      </div>
      <span class="spacer"></span>
      <span class="hint" id="model-count">${filtered.length} / ${list.length} 个模型</span>
    </div>
    <div id="model-results">${filtered.length ? `<div class="model-grid">${filtered.map(modelCard).join('')}</div>`
      : `<div class="empty"><b>没有匹配的模型</b>换个关键词，或联系管理员开放更多模型</div>`}</div>
    <p class="link-quiet mt16">目录更新于 ${esc(fmtTime(data.updated_at))} ·
      在客户端里直接把 <code>model</code> 填成模型 ID 即可。</p>
  `);
}

function chip(key, label) {
  return `<button class="chip ${S.modelFilter === key ? 'active' : ''}" type="button" data-action="model-filter"
    data-key="${key}" aria-pressed="${S.modelFilter === key}">${label}</button>`;
}

function modelCard(model) {
  const caps = model.capabilities || {};
  const badges = [
    `<span class="badge ${model.tier === 'free' ? 'green' : 'amber'}">${tierLabel(model.tier)}</span>`,
    caps.reasoning ? '<span class="badge blue">推理</span>' : '',
    caps.vision ? '<span class="badge green">视觉</span>' : '',
    caps.tool_calls ? '<span class="badge gray">工具调用</span>' : '',
  ].filter(Boolean).join('');
  const ctx = Number(model.context_length) || 0;
  const maxOutput = Number(model.max_output) || 0;
  return `<article class="model-card">
    <div class="model-head">
      <div class="flex1 minw0">
        <div class="model-name">${esc(model.name || model.id)}</div>
        <div class="model-id">${esc(model.id)}</div>
      </div>
      ${model.vendor ? `<span class="badge gray">${esc(model.vendor)}</span>` : ''}
    </div>
    <p class="model-desc">${esc(model.description || '网关目录中的可用模型。')}</p>
    <div class="model-meta">
      ${badges || '<span class="badge gray">文本</span>'}
      ${ctx ? `<span class="badge gray">上下文 ${fmtNumber(ctx)}</span>` : ''}
      ${maxOutput > 0 ? `<span class="badge gray">最大输出 ${fmtNumber(maxOutput)}</span>` : ''}
      ${(model.tags || []).slice(0, 2).map(tag => `<span class="badge gray">${esc(tag)}</span>`).join('')}
    </div>
    <div class="model-foot">
      <button class="btn sm" data-action="copy" data-text="${esc(model.id)}">复制模型 ID</button>
      <a class="btn ghost sm" href="#/docs">查看示例</a>
    </div>
  </article>`;
}

/* ------------------------------------------------------------ 用量 */
function usageStatus(ledger) {
  const status = {
    running: ['blue', '正在回填', '正在回填历史用量……'],
    partial: ['amber', '回填不完整', '历史回填不完整，仅覆盖当前源账本可读取范围。'],
    complete: ['green', '回填完成', '历史用量回填完成。'],
  }[ledger.backfill_status];
  const badge = status
    ? `<span class="badge ${status[0]}">${status[1]}</span><span>${status[2]}</span>`
    : '<span class="badge gray">回填状态未采集</span>';
  const sync = fmtMetric(ledger.last_ingest_at, fmtTime);
  const error = Object.prototype.hasOwnProperty.call(ledger, 'last_error')
    ? (ledger.last_error ? esc(ledger.last_error) : '无')
    : '未采集';
  return `<div class="usage-status" aria-live="polite">
    <div class="usage-status-main">${badge}</div>
    <div class="usage-status-meta"><span>最后同步：${sync}</span><span>最后错误：${error}</span></div>
  </div>`;
}

function usageFilterQuery(page) {
  const params = new URLSearchParams();
  if (S.usageFilters.keyId) params.set('key_id', S.usageFilters.keyId);
  if (S.usageFilters.model) params.set('model', S.usageFilters.model);
  if (page) params.set('page', String(page));
  return params.toString();
}

function normalizeUsageDays(value) {
  const days = Number(value);
  return [7, 30, 90].includes(days) ? days : 90;
}

async function viewUsage() {
  const query = usageFilterQuery();
  const days = normalizeUsageDays(S.usageDays);
  const [usage, recent, keys, models] = await Promise.all([
    api('/api/usage?days=' + days + (query ? '&' + query : '')).then(r => r.data),
    api('/api/usage/recent?' + usageFilterQuery(1)).then(r => r.data).catch(() => null),
    api('/api/keys').then(r => r.data).catch(() => ({ keys: [] })),
    api('/api/models').then(r => r.data).catch(() => ({ models: [] })),
  ]);
  const insights = usage.insights || {};
  const month = usage.month_summary || {};
  const ledger = usage.ledger || (recent && recent.ledger) || {};
  const rows = (usage.model_insights || usage.by_model || []).slice().sort((a, b) =>
    (Number(b.standard_tokens) || 0) - (Number(a.standard_tokens) || 0));
  const total = rows.reduce((sum, row) => sum + (Number(row.standard_tokens) || 0), 0) || 1;
  const hasRequests = Number(insights.requests) > 0;
  const isAdmin = !!(S.me && S.me.role === 'admin');
  return page('usage', '用量洞察', '按积分口径统计模型消耗（输入/缓存命中/输出单价 × 时段倍率），同时保留原始 Token 参考', `
    <form data-form="usage-filter" class="card mb16">
      <div class="row">
        <div class="field"><label for="usage-key-filter">API Key</label>
          <select id="usage-key-filter" name="key_id">
            <option value="">全部 Key</option>
            ${((keys && keys.keys) || []).map(key => {
              const id = String(key.gateway_key_id || '');
              const label = (key.name || '未命名 Key') + ' · ' + (key.masked || id);
              return `<option value="${esc(id)}" ${S.usageFilters.keyId === id ? 'selected' : ''}>${esc(label)}</option>`;
            }).join('')}
          </select></div>
        <div class="field"><label for="usage-model-filter">模型</label>
          <select id="usage-model-filter" name="model">
            <option value="">全部模型</option>
            ${((models && models.models) || []).map(model => {
              const id = String(model.id || '');
              return `<option value="${esc(id)}" ${S.usageFilters.model === id ? 'selected' : ''}>${esc(model.name || id)}</option>`;
            }).join('')}
          </select></div>
        <div class="field"><span class="label">趋势范围</span>
          <div class="chips" role="group" aria-label="用量趋势天数">
            ${[7, 30, 90].map(option => `<button class="chip ${days === option ? 'active' : ''}" type="button"
              data-action="usage-days" data-days="${option}" aria-pressed="${days === option}">${option} 天</button>`).join('')}
          </div></div>
        <button class="btn primary sm" type="submit" data-action="usage-filter" data-submit>应用筛选</button>
        <button class="btn ghost sm" type="button" data-action="usage-filter-clear">清除筛选</button>
      </div>
    </form>
    <section class="card mb16" aria-labelledby="usage-month-title">
      <div class="card-title"><h2 id="usage-month-title">本月汇总</h2>
        <span class="hint">${esc(usage.month || '当前账期')} · 与趋势天数无关</span></div>
      <div class="grid cols-3">
        <div class="stat"><div class="label">本月请求数</div>
          <div class="value">${fmtMetric(month.requests, fmtInt)}${month.requests === null || month.requests === undefined ? '' : '<small>次</small>'}</div>
          <div class="meta">失败 ${fmtMetric(month.errors, fmtInt)} 次</div></div>
        <div class="stat"><div class="label">本月原始 Token（参考）</div>
          <div class="value">${fmtMetric(month.raw_tokens, fmtTokens)}</div>
          <div class="meta">模型实际返回的 prompt + completion</div></div>
        <div class="stat"><div class="label">本月积分消耗</div>
          <div class="value">${fmtMetric(month.standard_tokens, fmtCredits)}</div>
          <div class="meta">按官方模型输入/缓存/输出单价与时段倍率折算</div></div>
      </div>
    </section>
    <div class="grid cols-3 mb16">
      <div class="stat"><div class="label">${days} 天调用总数</div>
        <div class="value">${fmtMetric(insights.requests, fmtInt)}${insights.requests === null || insights.requests === undefined ? '' : '<small>次</small>'}</div></div>
      <div class="stat"><div class="label">${days} 天原始 Token（参考）</div>
        <div class="value">${fmtMetric(insights.raw_tokens, fmtTokens)}</div>
        ${isAdmin ? usageCoverage(insights.total_known_requests, insights.requests, '原始 Token 已知覆盖率') : ''}</div>
      <div class="stat"><div class="label">${days} 天积分消耗</div>
        <div class="value">${fmtMetric(insights.standard_tokens, fmtCredits)}</div>
        ${isAdmin ? usageCoverage(insights.standard_known_requests, insights.requests, '积分已知覆盖率') : ''}</div>
    </div>
    <div class="grid cols-4 mb16">
      <div class="stat"><div class="label" title="缓存读取 Token ÷ 输入 Token，按 Token 量加权">缓存命中率（Token 加权）</div>
        <div class="value">${fmtPercent(insights.cache_hit_rate)}</div>
        <div class="meta">${hasRequests ? '缓存读取 Token ÷ 输入 Token，按 Token 量加权' : '未采集'}</div></div>
      <div class="stat"><div class="label" title="已返回缓存字段的推理请求数 ÷ 推理请求总数">缓存覆盖率</div>
        <div class="value">${fmtPercent(insights.cache_coverage)}</div>
        <div class="meta">${hasRequests ? '已知缓存字段 ' + fmtInt(insights.cache_read_known_requests) + ' / ' + fmtInt(insights.requests) + ' 推理请求' : '未采集'}</div></div>
      <div class="stat"><div class="label">延迟分位 P50 / P95</div>
        <div class="value fs15 mt12">P50 ${fmtMetric(insights.elapsed_p50_ms, fmtMs)}<br>P95 ${fmtMetric(insights.elapsed_p95_ms, fmtMs)}</div>
        <div class="meta">${fmtMetric(insights.elapsed_sample_count, value => '样本 ' + fmtInt(value) + ' 条')}</div></div>
      <div class="stat"><div class="label">失败占比</div>
        <div class="value">${fmtPercent(insights.error_rate)}</div>
        <div class="meta">${hasRequests ? '失败 ' + fmtInt(insights.errors) + ' 次' : '未采集'}</div></div>
    </div>
    <div class="card mb16">
      <div class="card-title"><h2>${days} 天积分消耗曲线</h2><span class="hint">柱高 = 积分消耗（计费）</span></div>
      ${barChart(usage.series || [])}
    </div>
    <div class="card mb16">
      <div class="card-title"><h2>${days} 天模型排行</h2><span class="hint">${rows.length} 个模型 · 按积分消耗排序</span></div>
      ${rows.length ? `<div class="table-wrap"><table>
        <thead><tr><th>模型</th><th class="num">请求</th><th class="num">原始 Token（参考）</th><th class="num">积分</th>
          <th>占比</th></tr></thead>
        <tbody>${rows.map(row => `<tr>
          <td class="wrap mono">${esc(row.model)}</td>
          <td class="num">${fmtInt(row.requests)}</td>
          <td class="num">${fmtMetric(row.raw_tokens, fmtInt)}</td>
          <td class="num">${fmtMetric(row.standard_tokens, fmtCredits)}</td>
          <td><div class="quota-bar"><span data-width="${(Number(row.standard_tokens) / total * 100).toFixed(1)}"></span></div></td>
        </tr>`).join('')}</tbody></table></div>`
        : `<div class="empty"><b>近 ${days} 天暂无调用</b>去接入指南发第一请求</div>`}
    </div>
    ${isAdmin ? usageStatus(ledger) : ''}
    <div class="card">
      <div class="card-title"><h2>请求明细</h2>
        <span class="hint">${recent && recent.total_exact === false
          ? '网关仅扫描最近记录，总数为下界' : '来自本地用量账本，可直接翻页'}</span></div>
      <div id="recent-list">${recentTable(recent, false)}</div>
      ${recent ? pager(recent) : ''}
    </div>
  `);
}

function pager(data) {
  if (!data || (data.total_pages || 1) <= 1) return '';
  return `<div class="row right mt12">
    <button class="btn ghost sm" data-action="recent-page" data-page="${data.page - 1}"
      ${data.page <= 1 ? 'disabled' : ''}>上一页</button>
    <span class="hint">第 ${data.page} / ${data.total_pages} 页</span>
    <button class="btn ghost sm" data-action="recent-page" data-page="${data.page + 1}"
      ${data.page >= data.total_pages ? 'disabled' : ''}>下一页</button>
  </div>`;
}

/* ------------------------------------------------------------ 客户端模板 */
const CLIENT_TEMPLATES = [
  { id: 'openai-python', group: 'OpenAI SDK', label: 'Python', protocol: 'chat' },
  { id: 'openai-node', group: 'OpenAI SDK', label: 'Node.js', protocol: 'chat' },
  { id: 'claude-code-settings', group: 'Claude Code', label: 'settings.json', protocol: 'messages' },
  { id: 'anthropic-python', group: 'Anthropic SDK', label: 'Python', protocol: 'messages' },
  { id: 'anthropic-node', group: 'Anthropic SDK', label: 'Node.js', protocol: 'messages' },
  { id: 'chat-completions-curl', group: 'Chat Completions', label: 'cURL', protocol: 'chat' },
  { id: 'messages-curl', group: 'Messages', label: 'cURL', protocol: 'messages' },
];

function singleLine(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/[\r\n\u2028\u2029]+/g, ' ').replace(/[\u0000-\u001f\u007f]+/g, ' ');
}

function clientTemplateComments(modelId, prefix) {
  const lines = [
    '饕鬄API 客户端接入模板',
    '统一模型 ID: ' + singleLine(modelId),
  ];
  return lines.map(line => prefix + ' ' + line).join('\n') + '\n\n';
}

function clientTemplate(template, modelId) {
  const model = String(modelId || '');
  if (!model) return '';
  const base = ((S.me || {}).gateway || {}).base_url || '';
  const key = 'YOUR_API_KEY';
  const body = { model: model, messages: [{ role: 'user', content: '你好' }], stream: false };
  const messageBody = { model: model, max_tokens: 1024,
    messages: [{ role: 'user', content: '你好' }], stream: false };
  switch (template.id) {
    case 'openai-python':
      return clientTemplateComments(model, '#') + `from openai import OpenAI

client = OpenAI(
    api_key=${JSON.stringify(key)},
    base_url=${JSON.stringify(base)},
)

response = client.chat.completions.create(
    model=${JSON.stringify(model)},
    messages=[{"role": "user", "content": "你好"}],
)
print(response.choices[0].message.content)`;
    case 'openai-node':
      return clientTemplateComments(model, '//') + `import OpenAI from "openai";

const client = new OpenAI({
  apiKey: process.env.YOUR_API_KEY || ${JSON.stringify(key)},
  baseURL: ${JSON.stringify(base)},
});

const response = await client.chat.completions.create({
  model: ${JSON.stringify(model)},
  messages: [{ role: "user", content: "你好" }],
});
console.log(response.choices[0].message.content);`;
    case 'claude-code-settings':
      return JSON.stringify({
        _comment: {
          brand: '饕鬄API',
          model: singleLine(model),
        },
        env: {
          ANTHROPIC_BASE_URL: base,
          ANTHROPIC_AUTH_TOKEN: key,
          ANTHROPIC_MODEL: model,
        },
        model: model,
      }, null, 2);
    case 'anthropic-python':
      return clientTemplateComments(model, '#') + `from anthropic import Anthropic

client = Anthropic(
    api_key=${JSON.stringify(key)},
    base_url=${JSON.stringify(base)},
)

message = client.messages.create(
    model=${JSON.stringify(model)},
    max_tokens=1024,
    messages=[{"role": "user", "content": "你好"}],
)
print(message.content[0].text)`;
    case 'anthropic-node':
      return clientTemplateComments(model, '//') + `import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic({
  apiKey: process.env.YOUR_API_KEY || ${JSON.stringify(key)},
  baseURL: ${JSON.stringify(base)},
});

const message = await client.messages.create({
  model: ${JSON.stringify(model)},
  max_tokens: 1024,
  messages: [{ role: "user", content: "你好" }],
});
console.log(message.content[0].text);`;
    case 'chat-completions-curl':
      return clientTemplateComments(model, '#') + `curl ${base}/chat/completions \\
  -H "Authorization: Bearer ${key}" \\
  -H "Content-Type: application/json" \\
  -d '${JSON.stringify(body, null, 2)}'`;
    case 'messages-curl':
      return clientTemplateComments(model, '#') + `curl ${base}/messages \\
  -H "x-api-key: ${key}" \\
  -H "anthropic-version: 2023-06-01" \\
  -H "Content-Type: application/json" \\
  -d '${JSON.stringify(messageBody, null, 2)}'`;
    default:
      return '';
  }
}

function copyClientTemplate(node, modelId) {
  const id = (node && node.getAttribute('data-template')) || S.templateId;
  const template = CLIENT_TEMPLATES.find(item => item.id === id) || CLIENT_TEMPLATES[0];
  const explicitModel = typeof modelId === 'string' ? modelId : '';
  const selected = explicitModel || (node && node.getAttribute('data-model-id')) || S.templateModelId;
  if (!selected) return;
  copyText(clientTemplate(template, selected));
}

/* ------------------------------------------------------------ 开发接入 */
async function viewDocs() {
  let loadError = '';
  if (!S.models) {
    try {
      S.models = await api('/api/models').then(r => r.data);
    } catch (err) {
      loadError = err.message || '模型目录加载失败';
      S.models = null;
    }
  }
  const models = (S.models && S.models.models) || [];
  if (!models.some(model => model.id === S.templateModelId)) {
    S.templateModelId = (models[0] && models[0].id) || '';
  }
  if (!CLIENT_TEMPLATES.some(item => item.id === S.templateId)) S.templateId = 'openai-python';
  const model = S.templateModelId;
  const base = (S.me && S.me.gateway && S.me.gateway.base_url) || '';
  const template = CLIENT_TEMPLATES.find(item => item.id === S.templateId);
  const snippet = clientTemplate(template, model);

  return page('docs', '接入指南', '复制连接信息与示例代码，几分钟内接入你的客户端', `
    <div class="card mb16">
      <div class="card-title"><h2>接入凭据</h2><span class="hint">复制到客户端即可</span></div>
      <dl class="kv">
        <dt>Base URL</dt>
        <dd class="row"><span class="key-pill"><span>${esc(base)}</span></span>
          <button class="btn sm" data-action="copy" data-text="${esc(base)}">复制</button></dd>
        <dt>API Key</dt>
        <dd class="row"><span class="key-pill"><span>${esc((S.me.key && S.me.key.masked) || '未开通')}</span></span>
          <a class="btn ghost sm" href="#/account">轮换 / 查看</a></dd>
        <dt>聊天补全</dt><dd class="mono-sm">POST ${esc(base)}/chat/completions</dd>
        <dt>模型列表</dt><dd class="mono-sm">GET ${esc(base)}/models</dd>
        <dt>Responses</dt><dd class="mono-sm">POST ${esc(base)}/responses（Codex 等客户端）</dd>
      </dl>
      <div class="notice mt14">
        地址由你当前访问的域名与 <code>X-Forwarded-*</code> 推导而来，没有写死在代码或配置文件里；
        换域名、加 CDN、走内网都自动跟随。
      </div>
    </div>

    <div class="card mb16">
      <div class="card-title"><h2>在线连通性自检</h2><span class="hint">只在你的浏览器里发请求，Key 不会经过门户后端</span></div>
      <div class="row">
        <input id="probe-key" type="password" placeholder="粘贴你的 API Key（sk-wb-...）"
               autocomplete="off" class="flex260">
        <button class="btn" data-action="probe">测试连接</button>
      </div>
      <p class="form-note" data-probe-result hidden></p>
    </div>

    <div class="card">
      <div class="card-title"><h2>客户端代码模板</h2><span class="hint">仅复制完整片段，不下载、不写本机</span></div>
      ${models.length ? `<div class="grid cols-2 mb14">
        <div class="field"><label for="template-model">统一模型 ID</label>
          <select id="template-model" data-action="client-template-model">
            ${models.map(item => `<option value="${esc(item.id)}" ${item.id === model ? 'selected' : ''}>${esc(item.name || item.id)} · ${esc(item.id)}</option>`).join('')}
          </select></div>
        <div class="field"><label for="template-protocol">协议模板</label>
          <select id="template-protocol" data-action="client-template-select">
            ${CLIENT_TEMPLATES.map(item => `<option value="${item.id}" ${item.id === template.id ? 'selected' : ''}>${esc(item.group)} · ${esc(item.label)}</option>`).join('')}
          </select></div>
      </div>
      <div class="template-toolbar">
        <span class="badge blue">${esc(template.group)}</span>
        <span class="hint">${esc(template.label)} · 统一模型 ID：${esc(model)}</span>
        <span class="spacer"></span>
        <button class="btn primary sm" data-action="copy-client-template" data-template="${template.id}"
                data-model-id="${esc(model)}">${icon('copy', 'sm')}复制完整配置</button>
      </div>
      ${codeBlock(snippet)}
      <p class="link-quiet mt12">
        当前示例模型：<code>${esc(model)}</code>。请把 <code>YOUR_API_KEY</code> 替换为你的 Key。
        常见错误：<code>401</code> Key 不正确；<code>403</code> 月度额度用尽或模型未开放；<code>429</code> 并发/频率限制。
      </p>` : `<div class="empty"><b>${loadError ? esc(loadError) : '暂无可接入模型'}</b>${loadError ? '请稍后重试；当前没有可复制的模型配置。' : '当前账户没有可用模型，请联系管理员开放模型权限。'}
        ${loadError ? '<p class="mt12"><button class="btn sm" type="button" data-action="docs-retry">重试</button></p>' : ''}</div>`}
    </div>
  `);
}

function codeBlock(code) {
  return `<div class="code-block"><button class="btn ghost sm copy" data-action="copy"
    data-text="${esc(code)}">复制</button><pre>${esc(code)}</pre></div>`;
}

/* ------------------------------------------------------------ 账户 */
function forcedPasswordView() {
  const me = S.me || {};
  const min = (S.config && S.config.password_min_length) || 10;
  return authShell(`
    <h1>修改临时密码</h1>
    <p class="sub">账号 <b>${esc(me.email || '')}</b> 当前使用的是管理员重置的临时密码，
      请先设置新密码后再使用控制台其他功能。</p>
    <form data-form="password" data-forced="1" novalidate>
      <div class="field">
        <label for="forced-current-password">当前临时密码</label>
        <input id="forced-current-password" name="current" type="password"
               autocomplete="current-password" required>
      </div>
      <div class="field">
        <label for="forced-new-password">新密码</label>
        <input id="forced-new-password" name="new" type="password"
               autocomplete="new-password" required>
        <span class="help">至少 ${min} 位；不要用常见弱口令或与其他站点重复的密码。</span>
      </div>
      <div class="field"><label class="row tight" for="forced-revoke-keys">
        <input id="forced-revoke-keys" name="revoke_keys" type="checkbox">
        <span>同时轮换全部 API Key</span></label>
        <span class="help">勾选后旧 Key 立即失效，正在使用旧 Key 的客户端必须更新。</span></div>
      <button class="btn primary block" type="submit" data-submit>保存新密码并重新登录</button>
      <p class="form-error" data-error hidden></p>
    </form>
    <div class="row between mt14">
      <button class="btn ghost sm" type="button" data-action="logout">退出登录</button>
    </div>
  `);
}

async function viewAccount() {
  const me = S.me;
  if (me && me.must_change_password) return forcedPasswordView();
  const [keyData, inviteData] = await Promise.all([
    api('/api/keys').then(r => r.data),
    api('/api/invites').then(r => r.data),
  ]);
  const revealQuota = keyData.reveal || { limit: 3, remaining: 3 };
  const keyRows = (keyData.keys || []).map(key => {
    const active = key.state === 'active';
    return `<tr>
      <td><div>${esc(key.name || '未命名 Key')}</div>
        <div class="mono-sm">${key.is_primary ? '<span class="badge blue">兼容主 Key</span>' : '普通 Key'}</div></td>
      <td class="mono-sm">${esc(key.masked || '已隐藏')}</td>
      <td><span class="badge ${active ? 'green' : key.state === 'error' ? 'red' : 'gray'}">${active ? '启用' : key.state === 'error' ? '异常' : '停用'}</span></td>
      <td class="mono-sm">${esc(fmtTime(key.created_at))}</td>
      <td><div class="row tight">
        <button class="btn ghost sm" data-action="key-toggle" data-id="${esc(key.gateway_key_id)}"
          data-enabled="${active ? 'false' : 'true'}">${active ? '停用' : '启用'}</button>
        <button class="btn ghost sm" data-action="key-view" data-id="${esc(key.gateway_key_id)}">查看</button>
        <button class="btn ghost sm" data-action="key-rotate" data-id="${esc(key.gateway_key_id)}"
          data-name="${esc(key.name || '未命名 Key')}">轮换</button>
        <button class="btn danger sm" data-action="key-delete" data-id="${esc(key.gateway_key_id)}"
          data-name="${esc(key.name || '未命名 Key')}">删除</button>
      </div></td>
    </tr>`;
  });
  const inviteRows = (inviteData.invites || []).map(item => {
    const state = item.status === 'rewarded' ? '<span class="badge green">已奖励</span>'
      : '<span class="badge gray">待首次成功调用</span>';
    return `<tr>
      <td>${esc(item.email)}</td><td>${state}</td>
      <td class="mono-sm">${esc(fmtTime(item.created_at))}</td>
      <td class="mono-sm">${item.first_call_at ? esc(fmtTime(item.first_call_at)) : '—'}</td>
      <td class="num">${fmtCredits(item.reward_tokens || 0)}</td>
    </tr>`;
  }).join('');
  return page('account', '账户中心', '管理个人资料、登录保护、邀请奖励与 API Key', `
    ${me.must_change_password ? '<div class="notice mb16">当前使用的是管理员重置的临时密码，请先修改密码后再使用其他功能。</div>' : ''}
    <div class="grid cols-2">
      <div class="card">
        <div class="card-title"><h2>基本资料</h2></div>
        <dl class="kv">
          <dt>邮箱</dt><dd>${esc(me.email)}</dd>
          <dt>角色</dt><dd>${me.role === 'admin' ? '管理员' : '普通用户'}</dd>
          <dt>注册时间</dt><dd>${esc(fmtTime(me.created_at))}</dd>
          <dt>最近登录</dt><dd>${esc(fmtTime(me.last_login_at))}<br><span class="hint">IP：${esc(me.last_login_ip || '—')}</span></dd>
          <dt>兼容主 Key</dt><dd class="row"><span class="key-pill"><span>${esc(me.key.masked || '未开通')}</span></span>
            ${me.key.id ? `<button class="btn ghost sm" data-action="key-view" data-id="${esc(me.key.id)}">查看</button>` : ''}</dd>
          <dt>月度积分</dt><dd>${me.quota.unlimited ? '不限' : fmtCredits(me.quota.limit) + '（已用 ' + fmtCredits(me.quota.used) + '）'}</dd>
        </dl>
      </div>
      <div class="card">
        <div class="card-title"><h2>登录密码</h2></div>
        <form data-form="password" novalidate>
          <div class="field"><label for="account-current-password">当前密码</label>
            <input id="account-current-password" name="current" type="password" autocomplete="current-password" required></div>
          <div class="field"><label for="account-new-password">新密码</label>
            <input id="account-new-password" name="new" type="password" autocomplete="new-password" required>
            <span class="help">至少 ${(S.config && S.config.password_min_length) || 10} 位</span></div>
          <div class="field"><label class="row tight" for="account-revoke-keys">
            <input id="account-revoke-keys" name="revoke_keys" type="checkbox">
            <span>同时轮换全部 API Key</span></label>
            <span class="help">勾选后旧 Key 立即失效，正在使用旧 Key 的客户端必须更新。</span></div>
          <button class="btn primary" type="submit" data-submit>保存新密码</button>
          <p class="form-error" data-error hidden></p>
        </form>
      </div>
      <div class="card wide">
        <div class="card-title"><h2>API Key 列表</h2>
          <span class="badge gray">${keyRows.length} 把</span></div>
        <p class="link-quiet mb12">所有 Key 共享账户额度。点击「查看」可查看当前 Key 明文（<span data-key-reveal-remaining>今日剩余可查看 ${revealQuota.remaining} 次，上限 ${revealQuota.limit} 次/天</span>，次日自动重置）；超过次数后可明日再查看或点击「轮换」获取新 Key。</p>
        <form data-form="key-create" class="row mb12">
          <label class="sr-only" for="key-create-name">新 Key 名称</label>
          <input id="key-create-name" name="name" class="flex260" maxlength="40" placeholder="例如：生产环境" autocomplete="off" aria-label="新 Key 名称">
          <button class="btn primary sm" type="submit" data-submit>创建 Key</button>
          <p class="form-error" data-error hidden></p>
        </form>
        ${keyRows.length ? `<div class="table-wrap"><table>
          <thead><tr><th>名称</th><th>Key</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead>
          <tbody>${keyRows.join('')}</tbody></table></div>`
          : '<div class="empty"><b>还没有 API Key</b><p>使用上方表单创建第一把 Key。</p></div>'}
      </div>
      <details class="card wide invite-center">
        <summary class="card-title"><h2>邀请中心（邀请有礼）</h2>
          <span class="hint">点击展开邀请码与奖励记录</span></summary>
        <div class="mt12">
          <button class="btn ghost sm mb12" data-action="copy" data-text="${esc(inviteData.invite_code || '')}">复制邀请码</button>
          <p class="link-quiet mb12">好友注册得 ${fmtCredits(inviteData.invitee_reward_tokens || 0)} 积分、好友首次成功调用后你得 ${fmtCredits(inviteData.inviter_reward_tokens || 0)} 积分，赠送积分有效期 ${fmtInt(inviteData.expire_days || 30)} 天，到期未用完自动清零。</p>
          <div class="invite-code">${esc(inviteData.invite_code || '—')}</div>
          <div class="grid cols-4 mt16">
            <div class="stat"><div class="label">已邀请</div><div class="value">${fmtInt(inviteData.invite_count)}</div></div>
            <div class="stat"><div class="label">已获奖励</div><div class="value">${fmtInt(inviteData.rewarded_count)}</div></div>
            <div class="stat"><div class="label">累计奖励积分</div><div class="value">${fmtCredits(inviteData.reward_tokens || 0)}</div></div>
            <div class="stat"><div class="label">赠送余额</div><div class="value">${fmtCredits(inviteData.bonus_tokens || 0)}</div><div class="meta">赠送积分有效期 ${fmtInt(inviteData.expire_days || 30)} 天</div></div>
          </div>
          ${inviteRows ? `<div class="table-wrap mt16"><table>
            <thead><tr><th>受邀人</th><th>状态</th><th>邀请时间</th><th>首次成功调用</th><th class="num">奖励积分</th></tr></thead>
            <tbody>${inviteRows}</tbody></table></div>`
            : '<div class="empty mt16"><b>还没有邀请记录</b><p>复制上方邀请码分享给朋友即可开始。</p></div>'}
        </div>
      </details>
      <details class="card">
        <summary class="card-title"><h2>兑换额度券 / 套餐升级券</h2></summary>
        <div class="mt12">
          <p class="link-quiet mb12">兑换后额度立即计入账户，并同步到全部 API Key。套餐券仅支持向更高档位升级；不限额度账户兑换额度券不会降低权益。</p>
          <form data-form="redeem" class="row mb12">
            <label class="sr-only" for="redeem-code">兑换码</label>
            <input id="redeem-code" name="code" class="flex260" maxlength="64" placeholder="请输入兑换码" autocomplete="off" required aria-label="兑换码">
            <button class="btn primary sm" type="submit" data-submit>立即兑换</button>
            <p class="form-error" data-error hidden></p>
          </form>
          <p class="link-quiet">同一兑换请求请勿重复提交；如遇网络超时，可使用原请求重试。</p>
        </div>
      </details>
      <div class="card">
        <div class="card-title"><h2>两步验证 TOTP</h2>
          ${me.totp_enabled ? '<span class="badge green">已开启</span>' : '<span class="badge gray">未开启</span>'}</div>
        <p class="link-quiet mb12">
          开启后登录需要额外输入认证器里的 6 位动态码，管理员账户建议开启。</p>
        ${me.totp_enabled
          ? '<button class="btn danger sm" data-action="totp-disable">关闭验证</button>'
          : '<button class="btn sm" data-action="totp-start">绑定验证器</button>'}
      </div>
      <div class="card">
        <div class="card-title"><h2>会话与退出</h2></div>
        <p class="link-quiet mb12">
          修改密码会撤销所有会话；轮换 Key 会立刻让旧 Key 失效，正在跑的客户端需要换新 Key。</p>
        <dl class="kv mb12"><dt>最近登录时间</dt><dd>${esc(fmtTime(me.last_login_at))}</dd>
          <dt>最近登录 IP</dt><dd class="mono-sm">${esc(me.last_login_ip || '—')}</dd></dl>
        <div class="row">
          <button class="btn ghost sm" data-action="session-revoke-others">下线其他会话</button>
          <button class="btn ghost sm" data-action="logout">退出当前账户</button>
        </div>
      </div>
    </div>
  `);
}

/* ------------------------------------------------------------ 支付 */
const PAYMENT_STATUS = {
  pending: ['待支付', 'amber'], paid: ['已支付，确认中', 'amber'], delivered: ['已交付', 'green'],
  closed: ['已关闭', 'gray'], refunding: ['退款中', 'amber'], refunded: ['已退款', 'gray'],
  failed: ['失败', 'red'],
};
const PAYMENT_CYCLES = { month: '月付', year: '年付' };
const PLAN_RANK = { free: 0, plus: 1, pro: 2, ultra: 3 };

function paymentYuan(cents) {
  return (Number(cents || 0) / 100).toFixed(2);
}

function paymentStatusBadge(status) {
  const item = PAYMENT_STATUS[String(status || '').toLowerCase()] || ['未知', 'gray'];
  return `<span class="badge ${item[1]}">${esc(item[0])}</span>`;
}

function paymentSyncBadge(status) {
  const value = String(status || 'pending');
  const labels = { synced: '已同步', pending: '待同步', failed: '同步失败' };
  return `<span class="badge ${value === 'synced' ? 'green' : value === 'failed' ? 'red' : 'amber'}">${esc(labels[value] || value)}</span>`;
}

function paymentRefundableCents(order, excludePending) {
  if (!order) return 0;
  const statuses = excludePending ? ['processing', 'succeeded'] : ['pending', 'processing', 'succeeded'];
  const refunds = Array.isArray(order.refunds) ? order.refunds : null;
  const reserved = refunds !== null
    ? refunds.reduce((sum, refund) => sum + (statuses.includes(refund.status)
      ? Number(refund.amount_cents || 0) : 0), 0)
    : Number(order.refunded_cents || 0);
  return Math.max(0, Number(order.amount_cents || 0) - reserved);
}

function paymentCanReviewRefund(order) {
  return paymentRefundableCents(order, true) > 0 ||
    ((order && order.refunds) || []).some(refund => refund.status === 'pending');
}

function paymentCanManualDeliver(order) {
  return !!order && order.status === 'paid';
}

function paymentCanCancelRefund(refund) {
  return !!refund && refund.id !== null && refund.id !== undefined
    && ['pending', 'processing'].includes(refund.status);
}

function paymentCancellableRefund(order) {
  return ((order && order.refunds) || []).find(paymentCanCancelRefund) || null;
}

function paymentPager(total, limit, offset, action) {
  const pages = Math.max(1, Math.ceil(total / limit));
  const current = Math.floor(offset / limit) + 1;
  if (pages <= 1) return '';
  return `<div class="row right mt12"><span class="hint">共 ${fmtInt(total)} 条 · ${current} / ${pages} 页</span>
    <button class="btn ghost sm" data-action="${action}" data-page="${current - 1}" ${current <= 1 ? 'disabled' : ''}>上一页</button>
    <button class="btn ghost sm" data-action="${action}" data-page="${current + 1}" ${current >= pages ? 'disabled' : ''}>下一页</button></div>`;
}

function paymentOrderRows(orders, admin) {
  return orders.map(order => {
    const refundable = paymentRefundableCents(order);
    const supportApi = order.supports_refund_api !== false;
    const cancellableRefund = paymentCancellableRefund(order);
    const userOps = [];
    if (order.status === 'pending') {
      userOps.push(`<button class="btn primary sm" data-action="payment-continue" data-order="${esc(order.order_no)}">继续支付</button>`);
      userOps.push(`<button class="btn ghost sm" data-action="payment-refresh" data-order="${esc(order.order_no)}">我已完成支付</button>`);
      userOps.push(`<button class="btn ghost sm" data-action="payment-cancel" data-order="${esc(order.order_no)}">取消订单</button>`);
    }
    if (['delivered', 'refunding'].includes(order.status) && refundable > 0) {
      userOps.push(`<button class="btn ghost sm" data-action="payment-refund" data-order="${esc(order.order_no)}">申请退款</button>`);
    }
    const refundButton = supportApi
      ? `<button class="btn ghost sm" data-action="admin-payment-refund" data-id="${esc(order.id)}" ${paymentCanReviewRefund(order) ? '' : 'disabled'}>退款审核</button>`
      : `<button class="btn ghost sm" data-action="admin-payment-mark-refund" data-id="${esc(order.id)}" ${['delivered', 'refunding'].includes(order.status) && refundable > 0 ? '' : 'disabled'}>已线下退款，登记</button>`;
    return `<tr>
      <td class="break"><div class="mono-sm">${esc(order.order_no)}</div>
        <div class="hint">${esc(fmtTime(order.created_at))}</div></td>
      ${admin ? `<td class="break">${esc(order.user_email || '—')}</td>` : ''}
      <td class="break">${esc(order.title || '—')}<div class="hint">${esc(PAYMENT_CYCLES[order.billing_cycle] || order.product_type || '')}</div></td>
      ${admin ? `<td class="break">${esc(order.channel_name || order.provider || '—')}
        <div class="hint mono-sm">${esc(order.provider_order_no || '')}${order.provider_trade_no ? ' / ' + esc(order.provider_trade_no) : ''}</div></td>` : ''}
      <td class="num">¥${paymentYuan(order.amount_cents)}</td>
      <td>${paymentStatusBadge(order.status)}</td>
      <td class="mono-sm">${esc(fmtTime(order.paid_at))}</td>
      <td>${paymentSyncBadge(order.key_sync_status)}</td>
      <td>${admin ? `<div class="row tight">
        <button class="btn ghost sm" data-action="admin-payment-detail" data-id="${esc(order.id)}">详情</button>
        ${paymentCanManualDeliver(order) ? `<button class="btn primary sm" data-action="admin-payment-deliver" data-id="${esc(order.id)}">人工确认交付</button>` : ''}
        ${cancellableRefund ? `<button class="btn ghost sm" data-action="admin-payment-cancel-refund" data-id="${esc(order.id)}" data-refund-id="${esc(cancellableRefund.id)}">取消退款</button>` : ''}
        ${refundButton}
      </div>` : (userOps.length ? userOps.join('') : '<span class="hint">—</span>')}</td>
    </tr>`;
  }).join('');
}

async function loadPaymentData() {
  const state = S.payment;
  if (state.loading) return;
  state.loading = true;
  state.error = '';
  const query = '?limit=' + state.limit + '&offset=' + state.offset;
  try {
    const [products, orders] = await Promise.all([
      api('/api/payment/products').then(r => r.data),
      api('/api/payment/orders' + query).then(r => r.data),
    ]);
    state.data = { products, orders };
    state.loaded = true;
    state.error = '';
  } catch (err) {
    state.error = friendlyErrorMessage(err) || '暂时无法加载支付信息';
  } finally {
    state.loading = false;
    if (route().name === 'billing') render();
  }
}

async function viewBilling() {
  const state = S.payment;
  if (state.error) {
    return page('billing', '套餐与充值', '升级、续费或购买加量包，订单与退款记录集中查看',
      `<div class="card"><div class="card-title"><h2>支付信息暂时无法加载</h2></div>
        <p class="form-error">${esc(state.error)}</p>
        <p class="hint mt12">这通常是网络或支付服务暂时不可用，不代表账户没有商品或订单。</p>
        <p class="mt12"><button class="btn sm" type="button" data-action="payment-reload">重试</button></p></div>`);
  }
  if (!state.loaded) {
    if (!state.loading) loadPaymentData();
    return page('billing', '套餐与充值', '升级、续费或购买加量包，订单与退款记录集中查看',
      '<div class="card empty" role="status" aria-live="polite"><b>正在加载支付信息…</b><p>请稍候。</p></div>');
  }
  const products = (state.data && state.data.products) || { plans: [], addons: [], user: {} };
  const orderData = (state.data && state.data.orders) || { orders: [], total: 0 };
  const me = S.me;
  const pending = me.pending_plan_change;
  const planCards = (products.plans || []).map(plan => {
    const current = plan.current || plan.plan_id === me.plan;
    const rank = PLAN_RANK[plan.plan_id] || 0;
    const currentRank = PLAN_RANK[me.plan] || 0;
    const isDowngrade = !current && rank < currentRank;
    const label = current ? '续费' : rank > currentRank ? '升级' : '降级';
    const cycles = plan.billing_cycles || [];
    const actionButton = isDowngrade
      ? `<button class="btn block mt16" type="button" data-action="payment-plan-change"
          data-plan-id="${esc(plan.plan_id)}" data-cycle="${esc(state.cycle)}"
          ${plan.available ? '' : 'disabled'}>${label}${plan.available ? '（周期末生效）' : '（暂不可购买）'}</button>
        <p class="form-note">降级在当前付费周期结束后按剩余价值折算生效，不会立即覆盖现有权益。</p>`
      : `<button class="btn ${current ? '' : 'primary'} block mt16" type="button" data-action="payment-buy"
          data-product-type="plan" data-plan-id="${esc(plan.plan_id)}" data-cycle="${esc(state.cycle)}"
          ${plan.available ? '' : 'disabled'}>${label}${plan.available ? '' : '（暂不可购买）'}</button>
        ${current ? '<p class="form-note">续费在当前付费周期结束后顺延剩余时长。</p>' : ''}`;
    const yearHint = state.cycle === 'year' ? '<p class="form-note">年付每 30 天自动发放当月积分，共 12 个月</p>' : '';
    return `<article class="card billing-plan${current ? ' current' : ''}" data-plan="${esc(plan.plan_id)}">
      <div class="card-title"><h2>${esc(plan.title || plan.plan_id)}</h2>${current ? '<span class="badge blue">当前套餐</span>' : ''}</div>
      <div class="billing-price">¥${paymentYuan((cycles.find(item => item.billing_cycle === state.cycle) || cycles[0] || {}).amount_cents)}<small>/ ${esc(PAYMENT_CYCLES[state.cycle] || '月')}</small></div>
      <dl class="kv billing-kv"><dt>月度积分</dt><dd>${fmtCredits(plan.monthly_tokens)}</dd>
        <dt>日积分上限</dt><dd>${plan.daily_tokens ? fmtCredits(plan.daily_tokens) : '不限'}</dd>
        <dt>并发数</dt><dd>${fmtInt(plan.concurrency_limit)}</dd></dl>
      <div class="row tight" role="group" aria-label="${esc(plan.title || plan.plan_id)}付费周期">
        ${cycles.map(cycle => `<button class="btn ghost sm" type="button" data-action="payment-cycle" data-cycle="${esc(cycle.billing_cycle)}"
          aria-pressed="${state.cycle === cycle.billing_cycle}" ${state.cycle === cycle.billing_cycle ? 'disabled' : ''}>${esc(PAYMENT_CYCLES[cycle.billing_cycle] || cycle.billing_cycle)} ¥${paymentYuan(cycle.amount_cents)}</button>`).join('')}
      </div>
      ${yearHint}
      ${current && rank === 0 ? '<p class="form-note">免费套餐无需购买</p>' : actionButton}
    </article>`;
  }).join('');
  const addonCards = (products.addons || []).map(addon => `<article class="card billing-addon" data-addon="${esc(addon.addon_id)}">
    <div class="card-title"><h2>${esc(addon.title)}</h2><span class="badge blue">加量包</span></div>
    <div class="billing-price">¥${paymentYuan(addon.amount_cents)}</div>
    <p class="link-quiet">${fmtCredits(addon.tokens)} 积分 · 购买后计入加量包余额</p>
    <button class="btn primary block mt16" data-action="payment-buy" data-product-type="addon" data-addon-id="${esc(addon.addon_id)}"
      ${addon.available ? '' : 'disabled'}>${addon.available ? '购买加量包' : '超出本月购买上限'}</button>
  </article>`).join('');
  return page('billing', '套餐与充值', '升级、续费或购买加量包，订单与退款记录集中查看', `
    <section class="card billing-summary" aria-label="当前套餐状态">
      <div class="grid cols-4">
        <div class="stat"><div class="label">当前套餐</div><div class="value">${esc(me.plan_name || me.plan)}</div></div>
        <div class="stat"><div class="label">到期时间</div><div class="value fs15">${esc(fmtTime(me.plan_expires_at))}</div></div>
        <div class="stat"><div class="label">剩余积分</div><div class="value">${fmtCredits(me.quota && me.quota.remaining)}</div><div class="meta">月度 ${fmtCredits(me.quota && me.quota.limit)} 积分</div></div>
        <div class="stat"><div class="label">加量包余额</div><div class="value">${fmtCredits(me.addon_tokens)}</div><div class="meta">本月已购 ${fmtCredits(products.user.month_addon_purchased_tokens)} / 上限 ${fmtCredits(products.user.monthly_tokens)}</div></div>
      </div>
      <p class="notice mt16">${pending
        ? `待生效降级：${esc(pending.to_plan_id)} · ${esc(PAYMENT_CYCLES[pending.billing_cycle] || pending.billing_cycle)} · 生效时间：${esc(fmtTime(pending.effective_at))}`
        : '暂无待生效降级。降级在当前付费周期结束后生效。'}</p>
    </section>
    <div class="card-title billing-section-title"><h2>订阅套餐</h2><span class="hint">${esc(products.brand || '饕鬄API')} · 价格由服务端确定</span></div>
    ${((products.channels || []).length > 1) ? `<div class="card mb16"><div class="field mb4"><label for="payment-channel">支付通道</label>
      <select id="payment-channel">${products.channels.map(channel =>
        `<option value="${channel.id === null || channel.id === undefined ? '' : esc(channel.id)}">${esc(channel.name || channel.provider_label || channel.provider)}</option>`).join('')}</select>
      <span class="help">不同通道支持的支付方式不同；下单后跳转到所选通道完成支付。</span></div></div>` : ''}
    ${planCards ? `<div class="grid cols-3 billing-plans">${planCards}</div>` : '<div class="card empty"><b>当前账户暂无可购买商品</b><p>请稍后再试或联系管理员。</p></div>'}
    <div class="card-title billing-section-title"><h2>积分加量包</h2><span class="hint">当月已购 ${fmtCredits(products.user.month_addon_purchased_tokens)} / 上限 ${fmtCredits(products.user.monthly_tokens)}</span></div>
    ${addonCards ? `<div class="grid cols-3">${addonCards}</div>` : '<div class="card empty"><b>暂无可用加量包</b></div>'}
    <section class="card mt16" aria-labelledby="payment-orders-title">
      <div class="card-title"><h2 id="payment-orders-title">订单记录</h2><span class="hint">仅显示当前账户订单</span></div>
      ${(orderData.orders || []).length ? `<div class="table-wrap"><table>
        <thead><tr><th>订单号 / 创建时间</th><th>商品</th><th class="num">金额</th><th>状态</th><th>支付时间</th><th>Key 同步</th><th>操作</th></tr></thead>
        <tbody>${paymentOrderRows(orderData.orders, false)}</tbody></table></div>` : '<div class="empty"><b>暂无支付订单</b><p>选择上方套餐或加量包开始第一笔订单。</p></div>'}
      ${paymentPager(orderData.total || 0, orderData.limit || state.limit, orderData.offset || 0, 'payment-page')}
    </section>`);
}

function openPaymentRefund(orderNo) {
  openModal(`<h3>申请退款</h3><p class="sub">订单 ${esc(orderNo)}。提交后将由管理员审核，请勿重复提交。</p>
    <form data-form="payment-refund-request" data-order="${esc(orderNo)}">
      <div class="field"><label for="payment-refund-reason">退款原因</label>
        <textarea id="payment-refund-reason" name="reason" maxlength="500" rows="3" required></textarea></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>提交申请</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

/* ------------------------------------------------------------ 收银台弹窗 */
const PAYMENT_QR_GATEWAYS = ['https://openapi.alipay.com/gateway.do', 'https://openapi-sandbox.dl.alipaydev.com/gateway.do'];
const PAYMENT_QR_FRAME_NAME = 'zw-alipay-qr-frame';
const PAYMENT_CHECKOUT_POLL_MS = 6000;
const paymentCheckoutState = { timer: null, ticker: null, order: null, checkout: null, generatedAt: 0, qrSubmitted: false, closed: false };

function clearPaymentCheckoutTimers() {
  if (paymentCheckoutState.timer !== null) {
    try { clearTimeout(paymentCheckoutState.timer); } catch (err) { /* ignore */ }
    try { if (window && typeof window.clearTimeout === 'function') window.clearTimeout(paymentCheckoutState.timer); } catch (err) { /* ignore */ }
    paymentCheckoutState.timer = null;
  }
  if (paymentCheckoutState.ticker !== null) {
    try { clearInterval(paymentCheckoutState.ticker); } catch (err) { /* ignore */ }
    try { if (window && typeof window.clearInterval === 'function') window.clearInterval(paymentCheckoutState.ticker); } catch (err) { /* ignore */ }
    paymentCheckoutState.ticker = null;
  }
}

function closePaymentCheckout() {
  paymentCheckoutState.closed = true;
  clearPaymentCheckoutTimers();
}

/* 校验智维返回的 alipay_qr_form：gateway 必须是支付宝官方网关白名单，fields 必须是键名安全的普通对象。
   返回 { gateways: [...], fields } 或 null；不合法时绝不渲染表单，避免钓鱼/注入。 */
function safeAlipayQrForm(form) {
  if (!form || typeof form !== 'object' || Array.isArray(form)) return null;
  const gateway = String(form.gateway || '').trim();
  if (!PAYMENT_QR_GATEWAYS.includes(gateway)) return null;
  const rawFields = form.fields;
  if (!rawFields || typeof rawFields !== 'object' || Array.isArray(rawFields)) return null;
  const proto = Object.getPrototypeOf(rawFields);
  if (proto !== Object.prototype && proto !== null) return null;
  const entries = Object.entries(rawFields);
  if (!entries.length) return null;
  const fields = [];
  for (let i = 0; i < entries.length; i += 1) {
    const key = entries[i][0];
    const value = entries[i][1];
    if (!/^[A-Za-z0-9_]+$/.test(key)) return null;
    if (value === null || value === undefined) continue;
    if (typeof value === 'object') return null;
    fields.push([key, String(value)]);
  }
  if (!fields.length) return null;
  return { gateway: gateway, fields: fields };
}

function paymentSafeCheckoutUrl(url) {
  const value = String(url || '').trim();
  return /^https?:\/\//i.test(value) ? value : '';
}

function paymentExpiresText(ts) {
  const n = Number(ts || 0);
  if (!n) return '请以收银台页面显示为准';
  const left = Math.ceil((n * 1000 - Date.now()) / 1000);
  if (left <= 0) return '已超时';
  const m = Math.floor(left / 60);
  const s = left % 60;
  return (m > 0 ? m + ' 分 ' : '') + String(s).padStart(2, '0') + ' 秒';
}

function paymentExpired(ts) {
  const n = Number(ts || 0);
  return n > 0 && Date.now() >= n * 1000;
}

function updatePaymentCheckoutCountdown() {
  const hint = document.querySelector('[data-checkout-expires]');
  if (!hint) return;
  const expiresAt = paymentCheckoutState.order && paymentCheckoutState.order.checkout_expires_at;
  hint.textContent = paymentExpiresText(expiresAt);
  if (paymentExpired(expiresAt) && !paymentCheckoutState.closed) {
    clearPaymentCheckoutTimers();
    paymentCheckoutState.closed = true;
    const notice = document.querySelector('[data-checkout-notice]');
    if (notice) {
      notice.className = 'notice warn mt12';
      notice.textContent = '订单已超时关闭或即将关闭，请刷新订单列表或重新下单。';
    }
  }
}

function paymentCheckoutHtml(order, checkout) {
  const status = String(order.status || 'pending');
  const pending = status === 'pending';
  const safeUrl = paymentSafeCheckoutUrl(checkout && checkout.url);
  const qrForm = safeAlipayQrForm(checkout && checkout.alipay_qr_form);
  const qrUrl = paymentSafeCheckoutUrl(checkout && checkout.qr_url);
  const expiresAt = order.checkout_expires_at;
  const renderedAt = Date.now();
  // 不使用外域 <img>（站点 CSP img-src 'self' data:），无 alipay_qr_form 时仅展示文字指引 + 按钮。
  const extra = pending && qrForm
    ? `<div class="mt16">
        <div class="hint mb4">支付宝扫码支付（在下方内嵌页完成，或点击按钮在新窗口打开智维收银台）</div>
        <iframe name="${PAYMENT_QR_FRAME_NAME}" title="支付宝扫码支付" sandbox="allow-forms allow-scripts allow-same-origin" referrerpolicy="no-referrer"
          style="width:100%;max-width:320px;height:360px;border:1px solid var(--line-soft);border-radius:4px;background:#fff;display:block;margin:0 auto"></iframe>
        <form data-alipay-qr-form method="POST" accept-charset="UTF-8" target="${PAYMENT_QR_FRAME_NAME}" action="${esc(qrForm.gateway)}?charset=utf-8" hidden></form>
      </div>`
    : (pending && qrUrl
      ? `<div class="mt16"><a class="btn ghost sm" href="${esc(qrUrl)}" target="_blank" rel="noopener noreferrer" data-action="payment-cashier-qr">打开智维收银台页面</a>
          <span class="hint">支付完成后请保持本窗口开启</span></div>`
      : '');
  return `<h3>在线收银台</h3>
    <div class="card" style="box-shadow:none;border-color:var(--line-soft)">
      <dl class="kv">
        <dt>商品</dt><dd>${esc(order.title || order.product_type || '支付订单')}</dd>
        <dt>金额</dt><dd><b>¥${paymentYuan(order.amount_cents)}</b></dd>
        <dt>订单号</dt><dd class="mono-sm">${esc(order.order_no || '')}</dd>
        <dt>状态</dt><dd data-checkout-status>${paymentStatusBadge(status)}</dd>
      </dl>
    </div>
    ${pending
      ? `<p class="notice mt12">订单待支付。请在有效期（<span data-checkout-expires>${esc(paymentExpiresText(expiresAt))}</span>）内完成付款，完成后本窗口会自动确认到账。</p>
          ${extra}
          <div data-checkout-notice class="mt12"></div>
          <div class="modal-actions">
            <button class="btn ghost" type="button" data-action="close-modal">关闭</button>
            <button class="btn ghost" type="button" data-action="payment-check-now">我已完成支付</button>
            <button class="btn primary" type="button" data-action="payment-open-cashier" ${safeUrl ? '' : 'disabled'}>打开智维收银台付款</button>
          </div>
          <p class="hint mt12">若已在收银台付款，系统会在支付回调或轮询到账后自动更新订单，请勿重复付款。</p>`
      : `${status === 'delivered' || status === 'paid'
          ? `<p class="notice mt12" data-checkout-success>支付成功，权益已到账/确认中（当前状态：${paymentStatusBadge(status)}）。</p>
             <div class="modal-actions"><button class="btn primary" type="button" data-action="close-modal">完成</button></div>`
          : `<p class="notice bad mt12">订单已关闭或已完成，请重新下单。</p>
             <div class="modal-actions"><button class="btn primary" type="button" data-action="close-modal">关闭</button></div>`}`}`;
}

function mountPaymentCheckoutModal(order, checkout) {
  const root = $('#modal-root');
  if (!root) return;
  paymentCheckoutState.order = order;
  paymentCheckoutState.checkout = checkout;
  paymentCheckoutState.qrSubmitted = false;
  openModal(paymentCheckoutHtml(order, checkout));
  // openModal 会先把收银台状态置为 closed，挂载后重新打开。
  paymentCheckoutState.closed = false;
  const qrForm = safeAlipayQrForm(checkout && checkout.alipay_qr_form);
  const target = document.querySelector('form[data-alipay-qr-form]');
  if (qrForm && target && typeof target.submit === 'function') {
    // 每个字段用 DOM 创建 input，避免把服务端字段值拼进 HTML 字符串。
    qrForm.fields.forEach(pair => {
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = pair[0];
      input.value = pair[1];
      target.appendChild(input);
    });
    if (!paymentCheckoutState.qrSubmitted) {
      paymentCheckoutState.qrSubmitted = true;
      try { target.submit(); } catch (err) { /* 表单提交失败仅影响内嵌页，仍可用按钮打开收银台 */ }
    }
  }
  if (paymentCheckoutState.ticker !== null) {
    try { clearInterval(paymentCheckoutState.ticker); } catch (err) { /* ignore */ }
  }
  paymentCheckoutState.ticker = window.setInterval(updatePaymentCheckoutCountdown, 1000);
  updatePaymentCheckoutCountdown();
}

function schedulePaymentCheckoutPoll() {
  // 只重置轮询 timer，保留每秒刷新的倒计时 ticker。
  if (paymentCheckoutState.timer !== null) {
    try { clearTimeout(paymentCheckoutState.timer); } catch (err) { /* ignore */ }
    paymentCheckoutState.timer = null;
  }
  if (paymentCheckoutState.closed) return;
  if (!paymentCheckoutState.order || !paymentCheckoutState.order.order_no) return;
  const ms = Number(paymentCheckoutState.pollMs) > 0 ? Number(paymentCheckoutState.pollMs) : PAYMENT_CHECKOUT_POLL_MS;
  paymentCheckoutState.timer = setTimeout(async () => {
    paymentCheckoutState.timer = null;
    if (paymentCheckoutState.closed) return;
    if (paymentExpired(paymentCheckoutState.order.checkout_expires_at)) {
      updatePaymentCheckoutCountdown();
      return;
    }
    const orderNo = paymentCheckoutState.order.order_no;
    try {
      const payload = await api('/api/payment/orders/' + encodeURIComponent(orderNo) + '/refresh', { method: 'POST', body: {} });
      const order = (payload.data && payload.data.order) || {};
      if (paymentCheckoutState.closed || !paymentCheckoutState.order || paymentCheckoutState.order.order_no !== orderNo) return;
      const status = String(order.status || '');
      if (status === 'delivered' || status === 'paid') {
        paymentCheckoutState.order = Object.assign({}, paymentCheckoutState.order, order);
        clearPaymentCheckoutTimers();
        paymentCheckoutState.closed = true;
        toast(status === 'delivered' ? '支付成功，权益已到账' : '支付成功，权益确认中', 'ok');
        S.payment.loaded = false;
        S.payment.error = '';
        closeModal();
        await render();
        if (status === 'paid') toast('支付已确认，权益交付中，请稍后在订单记录查看', 'ok');
        return;
      }
      if (['closed', 'failed', 'refunded'].includes(status)) {
        paymentCheckoutState.order = Object.assign({}, paymentCheckoutState.order, order);
        clearPaymentCheckoutTimers();
        paymentCheckoutState.closed = true;
        toast(status === 'closed' ? '订单已关闭，请重新下单' : '订单状态：' + ((PAYMENT_STATUS[status] || [status])[0]), 'err');
        S.payment.loaded = false;
        closeModal();
        await render();
        return;
      }
    } catch (err) {
      if (paymentCheckoutState.closed) return;
    }
    schedulePaymentCheckoutPoll();
  }, ms);
}

function openPaymentCheckoutModal(order, checkout) {
  const safeOrder = Object.assign({}, order || {});
  const safeCheckout = Object.assign({}, checkout || {});
  safeCheckout.url = paymentSafeCheckoutUrl(safeCheckout.url);
  paymentCheckoutState.order = safeOrder;
  paymentCheckoutState.checkout = safeCheckout;
  paymentCheckoutState.closed = false;
  paymentCheckoutState.qrSubmitted = false;
  paymentCheckoutState.pollMs = PAYMENT_CHECKOUT_POLL_MS;
  mountPaymentCheckoutModal(safeOrder, safeCheckout);
  if (String(safeOrder.status || 'pending') === 'pending' && !paymentExpired(safeOrder.checkout_expires_at)) {
    schedulePaymentCheckoutPoll();
  }
}

function openAdminPaymentRefund(order) {
  if (!order || !order.id) return;
  const maximum = paymentRefundableCents(order, true);
  const action = order.product_type === 'addon' ? 'none' : 'revoke_period';
  openModal(`<h3>退款审核 · ${esc(order.order_no)}</h3><p class="sub">${esc(order.user_email)} · ${esc(order.title)} · 实付 ¥${paymentYuan(order.amount_cents)}</p>
    <form data-form="admin-payment-refund" data-id="${esc(order.id)}">
      <div class="field"><label for="admin-refund-decision">审核决定</label>
        <select id="admin-refund-decision" name="decision"><option value="approve">批准退款</option><option value="reject">拒绝退款</option></select></div>
      <div class="field"><label for="admin-refund-amount">退款金额（元）</label>
        <input id="admin-refund-amount" name="amount_cents" type="number" min="0.01" max="${paymentYuan(maximum)}" step="0.01" value="${paymentYuan(maximum)}">
        <span class="help">最大可退 ¥${paymentYuan(maximum)}（扣除进行中及成功的退款，当前待审申请可重新审核）</span></div>
      <div class="field"><label for="admin-refund-reason">审核原因</label>
        <textarea id="admin-refund-reason" name="reason" maxlength="500" rows="2" required></textarea></div>
      <div class="field"><label for="admin-refund-action">权益处理方式</label>
        <select id="admin-refund-action" name="action">
          ${order.product_type === 'addon' ? '<option value="none">自动回收剩余加量包</option><option value="manual">人工处理</option>'
            : '<option value="revoke_period">回收本订单付费周期</option><option value="partial_keep">部分保留（人工）</option><option value="manual">人工处理</option>'}
        </select></div>
      <div class="field"><label for="admin-refund-adjustment">权益调整说明</label>
        <input id="admin-refund-adjustment" name="adjustment" maxlength="1000" value="${action === 'none' ? '' : '收回本订单对应权益'}" placeholder="回收或保留权益的具体说明"></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn danger" type="submit" data-submit>验证邮箱并提交审核</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

function openAdminPaymentMarkRefund(order) {
  if (!order || !order.id) return;
  const maximum = paymentRefundableCents(order, true);
  const action = order.product_type === 'addon' ? 'none' : 'revoke_period';
  openModal(`<h3>线下退款登记 · ${esc(order.order_no)}</h3>
    <p class="sub">${esc(order.user_email)} · ${esc(order.title)} · 实付 ¥${paymentYuan(order.amount_cents)} · ${esc(order.channel_name || order.provider || '')}</p>
    <p class="notice mb12">仅在支付站已线下完成退款后登记；该操作会直接写入成功退款并立即执行所选权益调整。</p>
    <form data-form="admin-payment-mark-refund" data-id="${esc(order.id)}">
      <div class="field"><label for="admin-mark-refund-no">支付站退款单号（可选）</label>
        <input id="admin-mark-refund-no" name="provider_refund_no" maxlength="128" autocomplete="off"></div>
      <div class="field"><label for="admin-mark-refund-amount">退款金额（元）</label>
        <input id="admin-mark-refund-amount" name="amount_cents" type="number" min="0.01" max="${paymentYuan(maximum)}" step="0.01" value="${paymentYuan(maximum)}">
        <span class="help">最大可退 ¥${paymentYuan(maximum)}</span></div>
      <div class="field"><label for="admin-mark-refund-reason">退款原因</label>
        <textarea id="admin-mark-refund-reason" name="reason" maxlength="500" rows="2" required></textarea></div>
      <div class="field"><label for="admin-mark-refund-action">权益处理方式</label>
        <select id="admin-mark-refund-action" name="action">
          ${order.product_type === 'addon' ? '<option value="none">自动回收剩余加量包</option><option value="manual">人工处理</option>'
            : '<option value="revoke_period">回收本订单付费周期</option><option value="partial_keep">部分保留（人工）</option><option value="manual">人工处理</option>'}
        </select></div>
      <div class="field"><label for="admin-mark-refund-adjustment">权益调整说明</label>
        <input id="admin-mark-refund-adjustment" name="adjustment" maxlength="1000" value="${action === 'none' ? '' : '收回本订单对应权益'}" placeholder="回收或保留权益的具体说明"></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn danger" type="submit" data-submit>验证邮箱并登记退款</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

function openAdminPaymentAdjust(order) {
  if (!order || !order.id) return;
  const canRevokePeriod = order.product_type !== 'addon';
  openModal(`<h3>人工权益调整 · ${esc(order.order_no)}</h3><p class="sub">${esc(order.user_email)}。冲突或周期过期不会覆盖权益；提交需要邮箱 step-up。</p>
    <form data-form="admin-payment-adjust" data-id="${esc(order.id)}">
      ${canRevokePeriod ? `<div class="field"><label for="admin-adjust-action">处理方式</label>
        <select id="admin-adjust-action" name="action">
          <option value="manual">仅调整额度/并发（保持当前付费周期）</option>
          <option value="revoke_period">回收本订单付费周期（回到 Free，不自动退款）</option>
        </select>
        <span class="help">回收付费周期后用户立即回到 Free；0 元迁移赠送订单也可用此方式处理，之后再改套餐与额度。</span></div>` : ''}
      <div class="field"><label for="admin-adjust-quota">月度积分（0 表示不限）</label>
        <input id="admin-adjust-quota" name="quota_monthly_tokens" type="number" min="0" step="0.001"></div>
      <div class="field"><label for="admin-adjust-concurrency">并发数</label>
        <input id="admin-adjust-concurrency" name="concurrency_limit" type="number" min="1" step="1"></div>
      <div class="field"><label for="admin-adjust-note">用户备注</label><input id="admin-adjust-note" name="note" maxlength="500"></div>
      <div class="field"><label for="admin-adjust-reason">调整原因（必填）</label>
        <textarea id="admin-adjust-reason" name="adjustment" maxlength="1000" rows="2" required></textarea></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>验证邮箱并调整</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

function openAdminPeriodRevoke(user, period) {
  if (!user || !period) return;
  const orderId = Number(period.source_order_id) || 0;
  if (orderId <= 0) {
    toast('该付费周期没有关联支付订单，需人工核对', 'err');
    return;
  }
  openModal(`<h3>处理当前付费周期</h3>
    <p class="sub">${esc(user.email || '')} · 订单 ${esc(period.order_no || ('#' + orderId))} · ${esc(period.order_title || '')}</p>
    <dl class="kv">
      <dt>当前套餐</dt><dd>${esc(planLabel(period.plan_id))} · 月额度 ${fmtCredits(period.quota_tokens)} 积分</dd>
      <dt>周期到期</dt><dd>${esc(fmtTime(period.end_at))}</dd>
      <dt>实付金额</dt><dd>¥${paymentYuan(period.amount_cents || period.paid_amount_cents || 0)}</dd>
    </dl>
    <p class="notice warn mb12">回收后用户立即回到 Free（默认套餐额度与并发），本订单保持已交付状态且不会自动退款；如需退款请到支付订单发起退款。该操作需要邮箱 step-up 验证。</p>
    <form data-form="admin-user-period-revoke" data-order-id="${esc(orderId)}" data-user-id="${esc(user.id)}">
      <div class="field"><label for="admin-period-revoke-reason">处理原因（必填）</label>
        <textarea id="admin-period-revoke-reason" name="adjustment" maxlength="1000" rows="2" required>管理员回收当前付费周期</textarea></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn danger" type="submit" data-submit>验证邮箱并回收付费周期</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

function openAdminPaymentDeliver(order) {
  if (!paymentCanManualDeliver(order)) {
    toast('仅已支付、待交付的订单可人工确认交付，请刷新订单状态', 'err');
    return;
  }
  openModal(`<h3>人工确认交付 · ${esc(order.order_no)}</h3>
    <p class="sub">${esc(order.user_email || '—')} · ${esc(order.title || '—')} · 实付 ¥${paymentYuan(order.amount_cents)}</p>
    <p class="notice warn mb12">请先在支付渠道核实该订单确已到账。提交需要邮箱 step-up；重复请求使用同一幂等键，不会重复发放权益。</p>
    <form data-form="admin-payment-deliver" data-id="${esc(order.id)}">
      <div class="field"><label for="admin-deliver-reason">交付依据</label>
        <textarea id="admin-deliver-reason" name="reason" maxlength="200" rows="2" required>已核对支付渠道到账，人工确认交付</textarea></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>验证邮箱并确认交付</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

function openAdminPaymentCancelRefund(order, refundId) {
  const refund = ((order && order.refunds) || []).find(item => String(item.id) === String(refundId));
  if (!paymentCanCancelRefund(refund)) {
    toast('退款状态已变化或不可取消，请刷新后重试', 'err');
    return;
  }
  openModal(`<h3>取消退款 · ${esc(refund.refund_no || refund.id)}</h3>
    <p class="sub">订单 ${esc(order.order_no)} · 退款 ¥${paymentYuan(refund.amount_cents)} · 当前状态 ${esc(refund.status)}</p>
    <p class="notice warn mb12">仅可取消尚未发送给支付渠道的退款，或已确定未发送的结果待确认退款。服务端会再次校验状态；已发送的退款请先查单。</p>
    <form data-form="admin-payment-cancel-refund" data-refund-id="${esc(refund.id)}">
      <div class="field"><label for="admin-cancel-refund-reason">取消原因</label>
        <textarea id="admin-cancel-refund-reason" name="reason" maxlength="500" rows="2" required>管理员取消未发送退款</textarea></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">返回</button>
        <button class="btn danger" type="submit" data-submit>验证邮箱并取消退款</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

function adminPaymentDetail(order) {
  const snapshot = order.snapshot || {};
  const refunds = order.refunds || [];
  return `<h3>订单详情 · ${esc(order.order_no)}</h3>
    <p class="sub">${esc(order.user_email || '—')} · ${esc(fmtTime(order.created_at))}</p>
    <dl class="kv"><dt>商品快照</dt><dd>${esc(snapshot.title || order.title || '—')} · ${esc(PAYMENT_CYCLES[order.billing_cycle] || order.product_type || '')}
      ${snapshot.tokens ? ' · ' + (snapshot.unit === 'credit' ? fmtCredits(rawToCredits(snapshot.tokens)) + ' 积分' : fmtTokens(snapshot.tokens) + ' Token') : ''}${snapshot.monthly_tokens ? ' · 月额度 ' + (snapshot.unit === 'credit' ? fmtCredits(rawToCredits(snapshot.monthly_tokens)) + ' 积分' : fmtTokens(snapshot.monthly_tokens) + ' Token') : ''}</dd>
      <dt>金额</dt><dd>实付 ¥${paymentYuan(order.amount_cents)} · 原价 ¥${paymentYuan(order.original_amount_cents)} · 抵扣 ¥${paymentYuan(order.credit_cents)}</dd>
      <dt>退款累计</dt><dd>¥${paymentYuan(order.refunded_cents)} · 审核可退 ¥${paymentYuan(paymentRefundableCents(order, true))}</dd>
      <dt>权益交付</dt><dd>${esc(fmtTime(order.delivered_at))}</dd>
      <dt>Key 同步</dt><dd>${paymentSyncBadge(order.key_sync_status)}</dd>
      <dt>支付通道</dt><dd>${esc(order.channel_name || order.provider || '—')} · ${esc(order.channel_provider_label || order.provider || '')}${order.channel_id ? ` · #${esc(order.channel_id)}` : ''}</dd>
      <dt>Provider</dt><dd>${esc(order.provider || '—')} · <span class="mono-sm">${esc(order.provider_order_no || '—')}${order.provider_trade_no ? ' / ' + esc(order.provider_trade_no) : ''}</span></dd>
      <dt>订单状态</dt><dd>${paymentStatusBadge(order.status)}</dd>
      <dt>事件摘要</dt><dd>${refunds.length ? refunds.map(refund => `<div class="row between mb4">
        <span>${esc(refund.refund_no || refund.id)} · ${esc(refund.status)} · ¥${paymentYuan(refund.amount_cents)}</span>
        ${paymentCanCancelRefund(refund) ? `<button class="btn ghost sm" data-action="admin-payment-cancel-refund" data-id="${esc(order.id)}" data-refund-id="${esc(refund.id)}">取消退款</button>` : ''}
      </div>`).join('') : '暂无支付或退款事件'}</dd>
    </dl>
    <div class="row mt16"><button class="btn ghost sm" data-action="admin-payment-query" data-id="${esc(order.id)}">查单</button>
      ${paymentCanManualDeliver(order) ? `<button class="btn primary sm" data-action="admin-payment-deliver" data-id="${esc(order.id)}">人工确认交付</button>` : ''}
      ${order.supports_refund_api === false
        ? `<button class="btn danger sm" data-action="admin-payment-mark-refund" data-id="${esc(order.id)}" ${['delivered', 'refunding'].includes(order.status) && paymentRefundableCents(order, true) > 0 ? '' : 'disabled'}>已线下退款，登记</button>`
        : `<button class="btn danger sm" data-action="admin-payment-refund" data-id="${esc(order.id)}" ${paymentCanReviewRefund(order) ? '' : 'disabled'}>退款审核</button>`}
      <button class="btn primary sm" data-action="admin-payment-adjust" data-id="${esc(order.id)}">人工权益调整</button>
      <button class="btn ghost sm" data-action="close-modal">关闭</button></div>`;
}

async function adminPayments() {
  const state = S.adminPayment;
  const params = new URLSearchParams({ limit: state.limit, offset: state.offset });
  if (state.search) params.set('search', state.search);
  if (state.status) params.set('status', state.status);
  if (state.channelId) params.set('channel_id', state.channelId);
  const [data, channelData] = await Promise.all([
    api('/api/admin/payment/orders?' + params.toString()).then(r => r.data),
    api('/api/admin/payment/channels').then(r => r.data).catch(() => ({ channels: [] })),
  ]);
  S.admin.payments = data;
  const channels = channelData.channels || [];
  state.channels = channels;
  const orders = data.orders || [];
  return `<section class="card" aria-labelledby="admin-payment-title">
    <div class="card-title"><h2 id="admin-payment-title">支付订单</h2><span class="hint">共 ${fmtInt(data.total || 0)} 笔</span></div>
    <form data-form="admin-payment-filter" class="toolbar">
      <div class="field mb4 flex260"><label class="hint" for="admin-payment-search">用户 / 订单号 / Provider 交易号</label>
        <input id="admin-payment-search" name="search" value="${esc(state.search)}" maxlength="128" placeholder="输入关键词筛选"></div>
      <div class="field mb4 minw150"><label class="hint" for="admin-payment-status">状态</label>
        <select id="admin-payment-status" name="status"><option value="">全部状态</option>${Object.entries(PAYMENT_STATUS).map(([key, item]) =>
          `<option value="${key}" ${state.status === key ? 'selected' : ''}>${esc(item[0])}</option>`).join('')}</select></div>
      <div class="field mb4 minw150"><label class="hint" for="admin-payment-channel">支付通道</label>
        <select id="admin-payment-channel" name="channel_id"><option value="">全部通道</option>${channels.map(channel =>
          `<option value="${esc(channel.id)}" ${String(state.channelId) === String(channel.id) ? 'selected' : ''}>${esc(channel.name || channel.provider_label || channel.provider)}</option>`).join('')}</select></div>
      <button class="btn primary sm" type="submit">筛选</button>
      <button class="btn ghost sm" type="button" data-action="admin-payment-reset">重置</button>
    </form>
    ${orders.length ? `<div class="table-wrap"><table>
      <thead><tr><th>订单号 / 时间</th><th>用户</th><th>商品</th><th>通道 / 平台单号</th><th class="num">金额</th><th>状态</th><th>支付时间</th><th>Key 同步</th><th>操作</th></tr></thead>
      <tbody>${paymentOrderRows(orders, true)}</tbody></table></div>` : '<div class="empty"><b>暂无支付订单</b><p>调整筛选条件后再试。</p></div>'}
    ${paymentPager(data.total || 0, data.limit || state.limit, data.offset || 0, 'admin-payment-page')}
  </section>`;
}

async function adminPaymentsPage(kind) {
  const pageKind = kind || 'orders';
  if (pageKind === 'channels') return adminPaymentChannels();
  if (pageKind === 'catalog') return adminPaymentCatalog();
  if (pageKind === 'events') return adminPaymentEvents();
  return adminPayments() + '<p class="link-quiet mt12"><a class="hint" href="#/admin/payments/events">查看支付事件流水（隐藏入口）</a></p>';
}

function paymentChannelFieldset(channel, provider, activeProvider) {
  const cfg = (channel && channel.config) || {};
  const set = (channel && channel.secrets_set) || {};
  const isAlipay = provider === 'alipay';
  const inactive = provider !== activeProvider;
  const off = inactive ? ' disabled' : '';
  return `<div class="channel-provider-fields" data-provider-group="${isAlipay ? 'alipay' : 'zhiweipay'}" ${inactive ? 'hidden' : ''}>
    ${isAlipay ? `
      <div class="field"><label for="admin-channel-app-id">App ID</label>
        <input id="admin-channel-app-id" name="config.app_id" value="${esc(cfg.app_id || '')}" autocomplete="off"${off}></div>
      <div class="field"><label for="admin-channel-seller-id">Seller ID</label>
        <input id="admin-channel-seller-id" name="config.seller_id" value="${esc(cfg.seller_id || '')}" autocomplete="off"${off}></div>
      <div class="field"><label for="admin-channel-gateway-url">网关地址</label>
        <input id="admin-channel-gateway-url" name="config.gateway_url" value="${esc(cfg.gateway_url || 'https://openapi.alipay.com/gateway.do')}"${off}></div>
      <div class="field"><label for="admin-channel-app-private-key">应用私钥（${set.private_key_pem ? '已设置，留空保持' : '未设置'}）</label>
        <textarea id="admin-channel-app-private-key" name="secrets.private_key_pem" rows="3" autocomplete="off" placeholder="-----BEGIN PRIVATE KEY-----"${off}></textarea></div>
      <div class="field"><label for="admin-channel-alipay-public-key">支付宝公钥（${set.alipay_public_key_pem ? '已设置，留空保持' : '未设置'}）</label>
        <textarea id="admin-channel-alipay-public-key" name="secrets.alipay_public_key_pem" rows="3" autocomplete="off" placeholder="-----BEGIN PUBLIC KEY-----"${off}></textarea></div>`
    : `
      <div class="field"><label for="admin-channel-base-url">智维站点地址</label>
        <input id="admin-channel-base-url" name="config.base_url" value="${esc(cfg.base_url || '')}" placeholder="https://pay.example.com" autocomplete="off"${off}></div>
      <div class="field"><label for="admin-channel-callback">回调地址（可选）</label>
        <input id="admin-channel-callback" name="config.callback_url" value="${esc(cfg.callback_url || '')}" placeholder="留空使用站点 /api/payment/zhiweipay/notify" autocomplete="off"${off}>
        <span class="help">HTTPS 且不超过 100 字节；留空自动生成。</span></div>
      <div class="field"><label for="admin-channel-api-key">API Key（${set.api_key ? '已设置，留空保持' : '未设置'}）</label>
        <input id="admin-channel-api-key" name="secrets.api_key" type="password" autocomplete="new-password"${off}></div>`}
  </div>`;
}

function syncPaymentChannelProviderFields(activeProvider) {
  const value = activeProvider || 'zhiweipay';
  if (typeof document.querySelectorAll !== 'function') return;
  const groups = document.querySelectorAll('.channel-provider-fields');
  if (!groups || typeof groups.forEach !== 'function') return;
  groups.forEach(group => {
    const active = group.getAttribute('data-provider-group') === value;
    group.hidden = !active;
    if (typeof group.querySelectorAll === 'function') {
      group.querySelectorAll('input, select, textarea').forEach(input => {
        input.disabled = !active;
      });
    }
  });
}

function openAdminPaymentChannelModal(channel) {
  const editing = !!(channel && channel.id);
  const provider = editing ? channel.provider : 'zhiweipay';
  const timeout = Number((channel && channel.config && channel.config.timeout_seconds) || 15);
  openModal(`<h3>${editing ? '编辑支付通道' : '新增支付通道'}</h3>
    <p class="sub">秘密字段只写不回显；留空表示保持原值。保存需要邮箱 step-up 验证。</p>
    <form data-form="admin-payment-channel" data-id="${editing ? esc(channel.id) : ''}">
      <div class="field"><label for="admin-channel-provider">通道类型</label>
        <select id="admin-channel-provider" name="provider" ${editing ? 'disabled' : ''}>
          <option value="alipay" ${provider === 'alipay' ? 'selected' : ''}>支付宝直连</option>
          <option value="zhiweipay" ${provider === 'zhiweipay' ? 'selected' : ''}>智维支付</option>
        </select>
        ${editing ? `<input type="hidden" name="provider" value="${esc(provider)}">` : ''}</div>
      <div class="field"><label for="admin-channel-name">通道名称</label>
        <input id="admin-channel-name" name="name" value="${esc((channel && channel.name) || '')}" maxlength="60" required></div>
      <div class="grid cols-2">
        <div class="field"><label for="admin-channel-sort">排序</label>
          <input id="admin-channel-sort" name="sort" type="number" step="1" value="${Number((channel && channel.sort) || 0)}"></div>
        <div class="field"><label>启用状态</label>
          <label class="row tight"><input id="admin-channel-enabled" name="enabled" type="checkbox" ${!editing || channel.enabled ? 'checked' : ''}> 启用并允许新订单使用</label></div>
      </div>
      ${paymentChannelFieldset(channel, 'alipay', provider)}
      ${paymentChannelFieldset(channel, 'zhiweipay', provider)}
      <div class="field"><label for="admin-channel-timeout">超时时间（秒）</label>
        <input id="admin-channel-timeout" name="config.timeout_seconds" type="number" min="1" max="120" step="1"
          value="${Number.isFinite(timeout) ? timeout : 15}">
        <span class="help">适用于当前通道的支付请求超时，范围 1–120 秒。</span></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>验证邮箱并保存</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
  syncPaymentChannelProviderFields(provider);
  const select = document.querySelector('#admin-channel-provider');
  if (select && typeof select.addEventListener === 'function' && !editing) {
    select.addEventListener('change', () => syncPaymentChannelProviderFields(select.value));
  }
}

async function adminPaymentChannels() {
  const result = await api('/api/admin/payment/channels').then(r => r.data);
  S.adminPayment.channels = result.channels || [];
  const channels = result.channels || [];
  return `<section class="card" aria-labelledby="admin-payment-channels-title">
    <div class="card-title"><h2 id="admin-payment-channels-title">支付通道</h2>
      <button class="btn primary sm" type="button" data-action="admin-payment-channel-add">新增通道</button></div>
    <p class="sub">支持支付宝直连与智维支付；停用通道不影响历史订单，删除仅限无历史订单的通道。</p>
    ${channels.length ? `<div class="channel-grid payment-channel-grid">${channels.map(channel => {
      const set = channel.secrets_set || {};
      const cfg = channel.config || {};
      const secretText = Object.entries(set).map(([key, ok]) => `${key}: ${ok ? '已设置' : '未设置'}`).join(' · ') || '—';
      return `<article class="channel-card">
        <div class="channel-card-head"><div><h3>${esc(channel.name)}</h3>
          <span class="hint">${esc(channel.provider_label)} · 排序 ${fmtInt(channel.sort)}</span></div>
          <span class="badge ${channel.enabled ? 'green' : 'gray'}">${channel.enabled ? '启用' : '停用'}</span></div>
        <dl class="kv">
          <dt>配置状态</dt><dd><span class="badge ${channel.configured ? 'green' : 'amber'}">${channel.configured ? '已配置' : '未配置完整'}</span></dd>
          <dt>退款接口</dt><dd>${channel.supports_refund_api ? '支持' : '不支持（人工登记）'}</dd>
          <dt>站点/网关</dt><dd class="wrap mono-sm">${esc(cfg.base_url || cfg.gateway_url || '—')}</dd>
          <dt>秘密</dt><dd class="wrap mono-sm">${esc(secretText)}</dd>
        </dl>
        <div class="row channel-actions">
          <button class="btn sm" type="button" data-action="admin-payment-channel-edit" data-id="${esc(channel.id)}">编辑</button>
          <button class="btn danger sm" type="button" data-action="admin-payment-channel-delete" data-id="${esc(channel.id)}" data-name="${esc(channel.name)}">删除</button>
        </div>
      </article>`;
    }).join('')}</div>` : '<div class="empty"><b>暂无支付通道</b><p>点击“新增通道”配置支付宝直连或智维支付。</p></div>'}
  </section>`;
}

async function adminPaymentCatalog() {
  const data = await api('/api/admin/payment/catalog').then(r => r.data);
  S.adminPayment.catalog = data;
  const plans = data.plans || [];
  const addons = data.addons || [];
  return `<form data-form="admin-payment-catalog">
    <section class="card mb16">
      <div class="card-title"><h2>套餐定价</h2><span class="hint">金额单位为元；免费套餐固定为 0</span></div>
      <div class="table-wrap"><table>
        <thead><tr><th>套餐</th><th>月付（元）</th><th>年付（元）</th><th>月额度</th><th>启用</th></tr></thead>
        <tbody>${plans.map(plan => `<tr>
          <td><b>${esc(plan.name)}</b><div class="hint">${esc(plan.plan_id)}</div></td>
          <td><input name="plan_${esc(plan.plan_id)}_month" type="number" min="0" step="0.01" value="${paymentYuan(plan.price_month_cents)}" ${plan.plan_id === 'free' ? 'disabled' : ''}></td>
          <td><input name="plan_${esc(plan.plan_id)}_year" type="number" min="0" step="0.01" value="${paymentYuan(plan.price_year_cents)}" ${plan.plan_id === 'free' ? 'disabled' : ''}></td>
          <td>${fmtCredits(rawToCredits(plan.monthly_tokens))} 积分</td>
          <td><input name="plan_${esc(plan.plan_id)}_enabled" type="checkbox" ${plan.enabled ? 'checked' : ''} ${plan.plan_id === 'free' ? 'disabled' : ''}></td>
        </tr>`).join('')}</tbody></table></div>
    </section>
    <section class="card mb16">
      <div class="card-title"><h2>积分加量包</h2>
        <button class="btn sm" type="button" data-action="admin-payment-addon-add">新增加量包</button></div>
      ${addons.length ? `<div class="table-wrap"><table>
        <thead><tr><th>标识</th><th>标题</th><th>积分</th><th>售价（元）</th><th>排序</th><th>启用</th><th>引用</th><th>操作</th></tr></thead>
        <tbody>${addons.map(addon => `<tr>
          <td class="mono-sm">${esc(addon.id)}</td>
          <td><input name="addon_${esc(addon.id)}_title" value="${esc(addon.title)}" maxlength="80" required></td>
          <td><input name="addon_${esc(addon.id)}_tokens" type="number" min="0.001" step="0.001" value="${esc(rawToCredits(addon.tokens))}"></td>
          <td><input name="addon_${esc(addon.id)}_amount" type="number" min="0.01" step="0.01" value="${paymentYuan(addon.amount_cents)}"></td>
          <td><input name="addon_${esc(addon.id)}_sort" type="number" step="1" value="${Number(addon.sort) || 0}"></td>
          <td><input name="addon_${esc(addon.id)}_enabled" type="checkbox" ${addon.enabled ? 'checked' : ''}></td>
          <td class="num">${fmtInt(addon.reference_count)}</td>
          <td><button class="btn danger sm" type="button" data-action="admin-payment-addon-delete" data-id="${esc(addon.id)}" data-name="${esc(addon.title)}" ${addon.reference_count > 0 ? 'disabled' : ''}>删除</button></td>
        </tr>`).join('')}</tbody></table></div>`
        : '<div class="empty"><b>暂无加量包</b><p>点击“新增加量包”创建可售商品。</p></div>'}
    </section>
    <div class="row right"><button class="btn primary" type="submit" data-submit>验证邮箱并保存定价</button></div>
    <p class="form-error" data-error hidden></p>
  </form>`;
}

function openAdminPaymentAddonModal() {
  openModal(`<h3>新增加量包</h3>
    <form data-form="admin-payment-addon-add">
      <div class="field"><label for="admin-addon-id">标识</label>
        <input id="admin-addon-id" name="id" maxlength="32" placeholder="例如 addon_200m" required></div>
      <div class="field"><label for="admin-addon-title">标题</label>
        <input id="admin-addon-title" name="title" maxlength="80" required></div>
      <div class="grid cols-2">
        <div class="field"><label for="admin-addon-tokens">积分数量</label>
          <input id="admin-addon-tokens" name="tokens" type="number" min="0.001" step="0.001" required></div>
        <div class="field"><label for="admin-addon-amount">售价（元）</label>
          <input id="admin-addon-amount" name="amount" type="number" min="0.01" step="0.01" required></div>
      </div>
      <div class="grid cols-2">
        <div class="field"><label for="admin-addon-sort">排序</label>
          <input id="admin-addon-sort" name="sort" type="number" step="1" value="0"></div>
        <div class="field"><label class="row tight"><input id="admin-addon-enabled" name="enabled" type="checkbox" checked> 启用</label></div>
      </div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>验证邮箱并创建</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
}

async function adminPaymentEvents() {
  const state = S.adminPayment;
  const params = new URLSearchParams({ limit: state.eventsLimit, offset: state.eventsOffset });
  if (state.eventsSearch) params.set('search', state.eventsSearch);
  if (state.eventsProvider) params.set('provider', state.eventsProvider);
  if (state.eventsVerify) params.set('verify_status', state.eventsVerify);
  if (state.eventsProcess) params.set('process_status', state.eventsProcess);
  const data = await api('/api/admin/payment/events?' + params.toString()).then(r => r.data);
  state.events = data;
  const events = data.events || [];
  return `<section class="card" aria-labelledby="admin-payment-events-title">
    <div class="card-title"><h2 id="admin-payment-events-title">支付事件</h2>
      <div class="row"><span class="hint">共 ${fmtInt(data.total || 0)} 条</span>
        <button class="btn primary sm" type="button" data-action="admin-payment-reconcile">立即对账</button></div></div>
    <form data-form="admin-payment-events-filter" class="toolbar">
      <div class="field mb4 flex260"><label class="hint" for="admin-events-search">事件键 / 摘要</label>
        <input id="admin-events-search" name="search" value="${esc(state.eventsSearch)}" maxlength="128" placeholder="订单号 / 事件键"></div>
      <div class="field mb4 minw130"><label class="hint" for="admin-events-provider">通道</label>
        <select id="admin-events-provider" name="provider"><option value="">全部</option>
          <option value="alipay" ${state.eventsProvider === 'alipay' ? 'selected' : ''}>支付宝</option>
          <option value="zhiweipay" ${state.eventsProvider === 'zhiweipay' ? 'selected' : ''}>智维支付</option></select></div>
      <div class="field mb4 minw130"><label class="hint" for="admin-events-verify">验签</label>
        <select id="admin-events-verify" name="verify_status"><option value="">全部</option>
          <option value="verified" ${state.eventsVerify === 'verified' ? 'selected' : ''}>通过</option>
          <option value="failed" ${state.eventsVerify === 'failed' ? 'selected' : ''}>失败</option></select></div>
      <div class="field mb4 minw130"><label class="hint" for="admin-events-process">处理</label>
        <select id="admin-events-process" name="process_status"><option value="">全部</option>
          <option value="received" ${state.eventsProcess === 'received' ? 'selected' : ''}>待处理</option>
          <option value="processed" ${state.eventsProcess === 'processed' ? 'selected' : ''}>已处理</option>
          <option value="rejected" ${state.eventsProcess === 'rejected' ? 'selected' : ''}>已拒绝</option>
          <option value="manual_review" ${state.eventsProcess === 'manual_review' ? 'selected' : ''}>待人工审核</option></select></div>
      <button class="btn primary sm" type="submit">筛选</button>
      <button class="btn ghost sm" type="button" data-action="admin-payment-events-reset">重置</button>
    </form>
    ${events.length ? `<div class="table-wrap"><table>
      <thead><tr><th>时间</th><th>通道</th><th>事件键</th><th>状态</th><th>摘要</th><th>验签</th><th>处理</th><th>错误</th><th>操作</th></tr></thead>
      <tbody>${events.map(event => {
        const canRetry = event.verify_status === 'verified'
          && ['received', 'failed', 'rejected'].includes(event.process_status)
          && !(event.process_status === 'rejected' && event.provider !== 'zhiweipay');
        return `<tr>
        <td class="mono-sm">${esc(fmtTime(event.created_at))}</td>
        <td>${esc(event.provider)}</td>
        <td class="break"><span class="mono-sm">${esc(event.provider_event_key)}</span></td>
        <td>${esc(event.trade_status || '—')}</td>
        <td class="break mono-sm">${esc(JSON.stringify(event.summary || {}))}</td>
        <td><span class="badge ${event.verify_status === 'verified' ? 'green' : 'red'}">${event.verify_status === 'verified' ? '通过' : '失败'}</span></td>
        <td><span class="badge ${event.process_status === 'processed' ? 'green' : event.process_status === 'rejected' ? 'red' : 'amber'}">${esc(event.process_status)}</span></td>
        <td class="break">${esc(event.error || '—')}</td>
        <td><button class="btn ghost sm" type="button" data-action="admin-payment-event-retry"
          data-id="${esc(event.id)}" ${canRetry ? '' : 'disabled'}
          title="${canRetry ? '重新处理该支付事件' : '该事件当前无需重试或需人工核实'}">重试事件</button></td>
      </tr>`;
      }).join('')}</tbody></table></div>`
      : '<div class="empty"><b>暂无支付事件</b><p>收到支付回调或对账查单后会记录在这里。</p></div>'}
    ${paymentPager(data.total || 0, data.limit || state.eventsLimit, data.offset || state.eventsOffset, 'admin-payment-events-page')}
  </section>`;
}

/* ------------------------------------------------------------ 运营管理 */
async function viewAdmin(segments) {
  if (S.config && S.config.admin_totp_required && !S.me.totp_enabled) {
    return page('admin', '运营后台', '站点要求管理员先开启两步验证', `
      <div class="card">
        <div class="card-title"><h2>还差一步</h2></div>
        <p class="link-quiet">管理员强制两步验证已开启。请先在「账户」页绑定认证器，
          再回到运营后台。</p>
        <p class="mt12"><a class="btn primary" href="#/account">去开启两步验证</a></p>
      </div>`);
  }
  const segs = normalizeAdminSegments(segments);
  const [section, kind] = segs;
  const chain = adminNodeChain(segs);
  const title = chain.length ? chain[chain.length - 1].label : '运营后台';
  const crumbs = chain.length ? chain.map(item => item.label).join(' / ') : '运营后台';
  const body = await (section === 'users' ? adminUsersPage(kind)
    : section === 'models' ? adminModels()
      : section === 'gateways' ? adminGatewaysPage(kind)
      : section === 'payments' ? adminPaymentsPage(kind)
      : section === 'redeem-codes' ? adminRedeemCodes()
        : section === 'announcements' ? adminAnnouncements()
        : section === 'audit' ? (kind === 'announcements' ? adminAnnouncements() : adminAudit())
          : section === 'system' ? adminSystemPage(kind)
            : adminOverview());
  return page('admin', title, '运营后台 · ' + crumbs, body);
}

function channelHealthBadge(health) {
  const value = String(health || 'unknown');
  const labels = { healthy: '健康', ok: '健康', error: '异常', unavailable: '不可用',
    degraded: '降级', unknown: '未知', retired: '已退役', cooldown: '冷却中', disabled: '已停用' };
  const kind = ['healthy', 'ok'].includes(value) ? 'green'
    : ['error', 'unavailable'].includes(value) ? 'red' : 'amber';
  return `<span class="badge ${kind}">${esc(labels[value] || value)}</span>`;
}

function channelSyncContent(sync) {
  if (!sync || sync.at === undefined) return '<div class="notice">渠道控制面尚未执行周期同步，默认每 60 秒检查一次。</div>';
  const steps = sync.failed_steps || [];
  const drift = sync.drift || [];
  const badge = sync.ok ? '<span class="badge green">已同步</span>'
    : `<span class="badge ${sync.status === 'partial' ? 'blue' : 'red'}">${sync.status === 'partial' ? '部分失败' : '失败'}</span>`;
  return `<div class="channel-sync-status ${sync.ok ? '' : 'has-error'}">
    <div class="row"><b>控制面同步</b>${badge}<span class="hint">周期 ${fmtInt(sync.interval_seconds || 60)} 秒 · ${esc(fmtTime(sync.at))}</span></div>
    <p class="channel-sync-summary">${esc(sync.summary || '')}</p>
    ${steps.length ? `<ul class="channel-sync-steps">${steps.map(item =>
      `<li><code>${esc(item.step || 'unknown')}</code>${item.provider ? ' · ' + esc(item.provider) : ''}${item.uid ? ' / ' + esc(item.uid) : ''}：${esc(item.error || '失败')}</li>`).join('')}</ul>` : ''}
    ${drift.length ? `<details class="channel-drift"><summary>检测到 ${fmtInt(drift.length)} 项漂移</summary>${drift.map(item =>
      `<div><code>${esc(item.field || 'account')}</code>${item.uid ? ' / ' + esc(item.uid) : ''}：网关 ${esc(JSON.stringify(item.gateway))} · 门户 ${esc(JSON.stringify(item.portal))}</div>`).join('')}</details>` : ''}
    ${sync.last_success_snapshot && sync.last_success_snapshot.at ? `<p class="hint">上次成功快照：${esc(fmtTime(sync.last_success_snapshot.at))}</p>` : '<p class="hint">尚无成功快照；失败时保留现有渠道与账号缓存。</p>'}
  </div>`;
}

function channelAccountsContent(channel, data) {
  const rows = data.accounts || [];
  return `<h3>${esc(channel.display_name)} · 账号</h3>
    <p class="sub">账号秘密不会回显。启停、测试、删除${channel.provider !== 'codearts' ? '、分组与权重' : ''}均需要邮箱验证。</p>
    ${rows.length ? `<div class="table-wrap"><table>
      <thead><tr><th>昵称 / UID</th><th>分组</th><th>权重</th><th>范围</th><th>健康</th><th>操作</th></tr></thead>
      <tbody>${rows.map(account => `<tr>
        <td><b>${esc(account.nickname || '未命名')}</b><div class="mono-sm muted">${esc(account.uid)}</div></td>
        <td>${esc(account.group_name || '—')}</td><td class="num">${fmtInt(account.weight)}</td>
        <td>${esc(account.scope || 'text')}</td><td>${channelHealthBadge(account.health)}
          <div class="hint">连续 ${fmtInt(account.consecutive_failures)} 失败 / ${fmtInt(account.consecutive_successes)} 成功</div>
          <div class="hint">${account.enabled ? '当前启用' : ((account.metadata || {}).disabled_source === 'auto' ? '自动停用' : '手动停用')}</div></td>
        <td><div class="row channel-actions">
          <button class="btn sm" type="button" data-action="channel-account-action"
            data-channel-id="${Number(channel.id)}" data-account-id="${esc(account.uid)}"
            data-action-name="${account.enabled ? 'disable' : 'enable'}">${account.enabled ? '停用' : '启用'}</button>
          <button class="btn sm" type="button" data-action="channel-account-action"
            data-channel-id="${Number(channel.id)}" data-account-id="${esc(account.uid)}"
            data-action-name="test">测试</button>
          ${channel.provider !== 'codearts' ? `<button class="btn sm" type="button" data-action="channel-account-action"
            data-channel-id="${Number(channel.id)}" data-account-id="${esc(account.uid)}"
            data-action-name="group">分组</button>
          <button class="btn sm" type="button" data-action="channel-account-action"
            data-channel-id="${Number(channel.id)}" data-account-id="${esc(account.uid)}"
            data-action-name="weight">权重</button>` : ''}
          <button class="btn sm danger" type="button" data-action="channel-account-action"
            data-channel-id="${Number(channel.id)}" data-account-id="${esc(account.uid)}"
            data-action-name="delete">删除</button>
        </div></td></tr>`).join('')}</tbody></table></div>`
      : '<div class="empty"><b>暂无账号</b>请先在网关导入账号，再返回刷新渠道列表。</div>'}`;
}

async function adminChannels() {
  const [data, poolData] = await Promise.all([
    api('/api/admin/channels').then(r => r.data),
    api('/api/admin/pools').then(r => r.data),
  ]);
  S.admin.channels = data;
  S.admin.pools = poolData;
  const channels = data.channels || [];
  const poolRows = (poolData.pools || []).map(pool => `<article class="channel-card pool-card">
    <div class="channel-card-head"><div><h3>${esc(pool.name)}</h3>
      <span class="hint">${esc(pool.scope)} · ${pool.channels.length} 个渠道 · ${pool.members.length} 个成员</span></div>
      <span class="badge ${pool.enabled ? 'green' : 'gray'}">${pool.enabled ? '启用' : '停用'}</span></div>
    <div class="channel-stats"><div><span>回退顺序</span><b class="pool-chain">${esc(pool.channels.filter(item => item.enabled).map(item => item.realm).join(' → ') || '空池')}</b></div>
      <div><span>健康阈值</span><b>${fmtInt(pool.failure_threshold)} 失败 / ${fmtInt(pool.recovery_threshold)} 恢复</b></div></div>
    <div class="row channel-actions"><button class="btn sm" type="button" data-action="pool-edit"
      data-pool-id="${Number(pool.id)}">编辑负载池</button></div>
  </article>`).join('');
  return `<div class="card channel-management">
    <div class="card-title"><h2>渠道接入</h2>
      <div class="row"><button class="btn sm" type="button" data-action="pool-create">新建负载池</button>
      <button class="btn sm" type="button" data-action="sync-channels">立即同步控制面</button>
      <button class="btn sm" type="button" data-action="reload">刷新</button></div></div>
    <p class="sub">饕鬄API 控制面：查看渠道与账号缓存，配置保存和账号动作均需邮箱 step-up。门户不代理模型流量。</p>
    ${channelSyncContent(data.sync)}
    ${channels.length ? `<div class="channel-grid">${channels.map(channel => `<article class="channel-card">
      <div class="channel-card-head"><div><h3>${esc(channel.display_name)}</h3>
        <span class="hint">${esc(channel.provider_label)} · ${esc(channel.realm)}</span></div>
        ${channelHealthBadge(channel.health)}</div>
      <div class="channel-stats">
        <div><span>账号</span><b>${fmtInt(channel.account_count)}</b></div>
        <div><span>模型</span><b>${fmtInt(channel.model_count)}</b></div>
        <div><span>最后同步</span><b class="channel-time">${esc(fmtTime(channel.last_sync_at))}</b></div>
      </div>
      ${channel.last_error ? `<p class="form-error">${esc(channel.last_error)}</p>` : ''}
      <div class="row channel-actions">
        <button class="btn sm" type="button" data-action="channel-config"
          data-channel-id="${Number(channel.id)}">配置</button>
        <button class="btn sm" type="button" data-action="channel-accounts"
          data-channel-id="${Number(channel.id)}">账号</button>
        <button class="btn sm" type="button" data-action="channel-test"
          data-channel-id="${Number(channel.id)}">测试渠道</button>
      </div>
    </article>`).join('')}</div>` : '<div class="empty"><b>尚未同步渠道</b>网关可访问后，渠道配置与账号缓存会显示在这里。</div>'}
    <div class="card-title pool-title"><h2>跨渠道回退池</h2>
      <span class="hint">所有启用池共享一条全局回退顺序；池内顺序冲突会拒绝保存。CodeArts 分组/权重为 unsupported/skipped。</span></div>
    <p class="help pool-policy">系统完全无池时保留旧版无限制；有池但无归属（用户无覆盖且套餐无默认池）时，停用全部 Key 并清空白名单。</p>
    ${poolRows ? `<div class="channel-grid">${poolRows}</div>` : '<div class="empty"><b>尚未配置负载池</b>创建池后，为用户覆盖或套餐设置默认池。</div>'}
  </div>`;
}

async function adminOverview() {
  const [stats, opsResult] = await Promise.all([
    api('/api/admin/stats').then(r => r.data),
    api('/api/admin/ops').then(r => r.data).catch(err => ({ error: err.message || 'Ops 加载失败' })),
  ]);
  const ops = opsResult || {};
  S.admin.ops = ops;
  const sync = ops.sync || {};
  const badge = (ok, text) => `<span class="badge ${ok ? 'green' : 'red'}">${esc(text)}</span>`;
  const component = (title, data) => `<tr><td>${title}</td><td>${badge(data && data.ok,
    data && data.ok ? (data.status || '正常') : '异常')}</td>
    <td class="wrap mono-sm">${esc((data && (data.error || data.note)) || '无')}</td></tr>`;
  const box = (title, data, okText) => {
    const ok = data && data.ok;
    return `<tr><td>${title}</td><td>${ok ? badge(true, okText)
      : data && data.status === 'partial' ? '<span class="badge blue">部分失败</span>'
        : data && data.at !== undefined ? badge(false, '失败') : '<span class="badge gray">尚无记录</span>'}</td>
      <td>${data && data.last_success_at ? esc(fmtTime(data.last_success_at)) : '—'}</td>
      <td>${data && data.last_failure_at ? esc(fmtTime(data.last_failure_at)) : '—'}</td>
      <td>${data && data.duration_ms !== null && data.duration_ms !== undefined ? esc(data.duration_ms) + ' ms' : '—'}</td>
      <td class="num">${fmtInt(data && data.rows)}</td>
      <td class="wrap mono-sm">${esc((data && data.error) || '')}</td></tr>`;
  };
  return `
    <div class="grid cols-4 mb16">
      <div class="stat"><div class="label">用户总数</div><div class="value">${fmtInt(stats.users)}</div>
        <div class="meta">管理员 ${fmtInt(stats.admins)} · 停用 ${fmtInt(stats.suspended)}</div></div>
      <div class="stat"><div class="label">本月请求</div><div class="value">${fmtInt(stats.month.requests)}</div>
        <div class="meta">活跃用户 ${fmtInt(stats.month.active_users)}</div></div>
      <div class="stat"><div class="label">本月原始 Token（参考）</div><div class="value">${fmtTokens(stats.month.raw_tokens !== undefined ? stats.month.raw_tokens : stats.month.tokens)}</div>
        <div class="meta">积分消耗 ${fmtCredits(stats.month.standard_tokens)} · 失败 ${fmtInt(stats.month.errors)} 次</div></div>
      <div class="stat"><div class="label">模型 / 已开放</div><div class="value">${fmtInt(stats.visible_models)}<small>/ ${fmtInt(stats.models)}</small></div>
        <div class="meta">${stats.key_errors ? '<span class="danger-text">' + stats.key_errors + ' 个 Key 异常</span>' : '全部 Key 正常'}</div></div>
    </div>
    <details class="card mb16">
      <summary class="card-title"><h2>Ops 状态</h2>
        <div class="row"><span class="hint">检查于 ${esc(fmtTime(ops.checked_at))}</span>
          <button class="btn sm" data-action="reload-ops">刷新</button></div></div>
      ${ops.error ? `<div class="notice">${esc(ops.error)}</div>` : `<div class="table-wrap"><table>
        <thead><tr><th>组件</th><th>状态</th><th>说明</th></tr></thead><tbody>
          ${component('网关', ops.gateway)}
          ${component('网关管理面板', { ok: ops.gateway && ops.gateway.panel_ok,
            error: ops.gateway && ops.gateway.panel_error })}
          ${component('数据库', ops.database)}
          ${component('SMTP', ops.smtp)}
        </tbody></table></div>`}
      <p class="link-quiet mt12">仅展示门户真实探测与持久化数据，不提供 TTFT、QPS 等数据面指标。</p>
    </details>
    ${(() => {
      const metrics = ops.metrics || {};
      const schemaVersion = metrics.schema_version === null || metrics.schema_version === undefined
        ? '未采集' : String(metrics.schema_version);
      const missingDigest = metrics.api_keys_missing_digest === null || metrics.api_keys_missing_digest === undefined
        ? '未采集' : fmtInt(metrics.api_keys_missing_digest);
      const backups = metrics.backups || {};
      const lastRestore = metrics.last_restore;
      return `<details class="card mb16">
        <summary class="card-title"><h2>运维指标</h2><span class="hint">数据库版本、Key 摘要与用量写入健康度</span></summary>
        <dl class="kv">
          <dt>Schema 版本 <code>schema_version</code></dt><dd>${esc(schemaVersion)}</dd>
          <dt>缺少摘要的 Key <code>api_keys_missing_digest</code></dt><dd>${esc(missingDigest)}</dd>
          <dt>用量写入失败 <code>usage_write_failures</code></dt><dd>${fmtInt(metrics.usage_write_failures || 0)}</dd>
          <dt>用量缺失 <code>usage_missing</code></dt><dd>${fmtInt(metrics.usage_missing || 0)}</dd>
          <dt>最近用量写入错误</dt><dd class="wrap mono-sm">${esc(metrics.usage_last_error || '无')}
            ${metrics.usage_last_failure_at ? `<div class="hint">${esc(fmtTime(metrics.usage_last_failure_at))}</div>` : ''}</dd>
          <dt>备份数量</dt><dd>${fmtInt(backups.count || 0)}
            ${backups.latest_at ? `<span class="hint"> · 最近 ${esc(fmtTime(backups.latest_at))}</span>` : ''}</dd>
          <dt>最近恢复</dt><dd>${lastRestore
            ? `${esc(fmtTime(lastRestore.at))} · ${esc(lastRestore.status || lastRestore.action || '')}`
            : '暂无记录'}</dd>
        </dl>
      </details>`;
    })()}
    <div class="card">
      <div class="card-title"><h2>同步任务状态</h2>
        <div class="row">
          <button class="btn sm" data-action="sync" data-kind="models">同步模型</button>
          <button class="btn sm" data-action="sync" data-kind="usage" hidden style="display:none">同步用量</button>
          <button class="btn sm" data-action="sync" data-kind="quota">同步配额</button>
        </div></div>
      <div class="table-wrap"><table>
        <thead><tr><th>任务</th><th>最近结果</th><th>最近成功</th><th>最近失败</th><th>耗时</th><th class="num">处理行数</th><th>错误摘要</th></tr></thead>
        <tbody>
          ${box('模型目录', sync.models, '已同步')}
          ${box('用量账本', sync.usage, '已读取')}
          ${box('网关配额', sync.quota, '已下发')}
        </tbody></table></div>
      <p class="link-quiet mt12">
        配额同步每 ${(S.config && S.config.quota_sync_seconds) || 60} 秒检查一次：把「本月剩余额度」写成网关的每日上限，
        网关在额度耗尽时直接拒绝该 Key；次月自动恢复。</p>
    </div>`;
}

async function adminUsers() {
  const params = new URLSearchParams();
  if (S.admin.q) params.set('q', S.admin.q);
  params.set('page', String(S.admin.page || 1));
  const data = await api('/api/admin/users?' + params.toString()).then(r => r.data);
  S.admin.users = data;
  const rows = data.users.map(user => {
    const quota = user.quota || {};
    const usedPct = quota.limit ? pct(quota.used, quota.limit) : 0;
    const barClass = usedPct >= 100 ? 'full' : usedPct >= 80 ? 'warn' : '';
    const status = user.status === 'active'
      ? '<span class="badge green">正常</span>' : '<span class="badge red">已停用</span>';
    const keyBadge = user.key.state === 'active'
      ? `<span class="mono-sm">${esc(user.key.masked)}</span>`
      : `<span class="badge ${user.key.state === 'error' ? 'red' : 'gray'}">${user.key.state === 'error' ? 'Key 异常' : '未开通'}</span>`;
    const quotaAttr = quota.limit === null || quota.limit === undefined ? '' : quota.limit;
    const poolAttr = user.pool_id === null || user.pool_id === undefined ? '' : user.pool_id;
    return `<tr>
      <td><div>${esc(user.email)}</div>
        <div class="mono-sm">#${esc(user.id)} · ${esc(user.reg_ip || '—')}${user.note ? ' · ' + esc(user.note) : ''}</div></td>
      <td>${user.role === 'admin' ? '<span class="badge blue">管理员</span>' : '<span class="badge gray">用户</span>'}</td>
      <td>${status}</td>
      <td class="minw150">
        <div class="mono-sm">${fmtCredits(quota.used)} / ${quota.limit ? fmtCredits(quota.limit) : '不限'}</div>
        <div class="quota-bar ${barClass}"><span data-width="${usedPct.toFixed(1)}"></span></div>
        <div class="mono-sm">${planLabel(user.plan)} · 并发 ${user.concurrency_limit || 0}${user.active_paid_period ? ' · 付费周期至 ' + esc(fmtTime(user.active_paid_period.end_at)) : ''}</div></td>
      <td class="num">${fmtInt(user.usage ? user.usage.requests : 0)}</td>
      <td class="num">${fmtTokens(user.usage ? user.usage.tokens : 0)}</td>
      <td class="mono-sm">${user.last_login_at ? esc(fmtTime(user.last_login_at)) : '从未'}</td>
      <td>${keyBadge}</td>
      <td><div class="row tight">
        <button class="btn ghost sm" data-action="user-quota" data-id="${esc(user.id)}"
          data-quota="${esc(quotaAttr)}" data-email="${esc(user.email)}"
          data-plan="${esc(user.plan || 'free')}" data-concurrency="${esc(user.concurrency_limit || 0)}"
          data-pool-id="${esc(poolAttr)}">套餐额度</button>
        <button class="btn ghost sm" data-action="user-bonus" data-id="${esc(user.id)}"
          data-email="${esc(user.email)}" data-bonus="${esc(user.bonus_tokens || 0)}">赠送余额</button>
        <button class="btn ghost sm" data-action="user-status" data-id="${esc(user.id)}"
          data-status="${esc(user.status)}">${user.status === 'active' ? '停用' : '启用'}</button>
        <button class="btn ghost sm" data-action="user-menu" data-id="${esc(user.id)}"
          data-email="${esc(user.email)}">更多操作</button>
      </div></td>
    </tr>`;
  }).join('');
  return `
    <div class="card">
      <div class="card-title">
        <h2>用户列表（${fmtInt(data.total)}）</h2>
        <div class="row">
          <input id="admin-search" class="search mw240" placeholder="搜索邮箱或备注" value="${esc(S.admin.q)}"
                >
          <button class="btn sm" data-action="admin-search">搜索</button>
        </div>
      </div>
      ${data.users.length ? `<div class="table-wrap"><table>
        <thead><tr><th>用户</th><th>角色</th><th>状态</th><th>本月积分</th>
          <th class="num">请求</th><th class="num">原始 Token（参考）</th><th>最近登录</th><th>Key</th><th></th></tr></thead>
        <tbody>${rows}</tbody></table></div>` : '<div class="empty"><b>没有匹配的用户</b></div>'}
      ${data.pages > 1 ? `<div class="row right mt12">
        <button class="btn ghost sm" data-action="admin-page" data-page="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''}>上一页</button>
        <span class="hint">第 ${data.page} / ${data.pages} 页</span>
        <button class="btn ghost sm" data-action="admin-page" data-page="${data.page + 1}" ${data.page >= data.pages ? 'disabled' : ''}>下一页</button>
      </div>` : ''}
    </div>`;
}

async function adminModels() {
  const payload = await api('/api/admin/models').then(r => r.data);
  S.admin.models = payload;
  const models = payload.models || [];
  const rows = models.map((model, index) => {
    const sortValue = Number(model.sort);
    const sort = Number.isFinite(sortValue) ? sortValue : 0;
    return `<tr>
    <td><input class="model-select" type="checkbox" data-id="${esc(model.id)}" aria-label="选择 ${esc(model.name || model.id)}"></td>
    <td class="wrap"><div>${esc(model.name || model.id)}</div>
      <div class="mono-sm">${esc(model.id)}</div></td>
    <td>${(model.capabilities && model.capabilities.reasoning) ? '<span class="badge blue">推理</span>' : ''}
      ${(model.capabilities && model.capabilities.vision) ? '<span class="badge green">视觉</span>' : ''}
      ${(model.capabilities && model.capabilities.tool_calls) ? '<span class="badge gray">工具</span>' : ''}</td>
    <td class="num">${model.context_length ? fmtNumber(model.context_length) : '—'}</td>
    <td><span class="hint">回退权重 ${Number(model.weight || 0).toFixed(4).replace(/0+$/, '').replace(/\.$/, '')} 积分/千Token · 高峰 ×${Number(model.peak_multiplier || 1).toFixed(2)}</span></td>
    <td><button class="btn ghost sm" type="button" data-action="model-tier" data-id="${esc(model.id)}"
      data-tier="${esc(model.tier || 'free')}" title="点击切换到下一档，Ultra 为最高档">${tierLabel(model.tier || 'free')}</button></td>
    <td>${model.visible ? '<span class="badge green">开放</span>' : '<span class="badge gray">隐藏</span>'}</td>
    <td><div class="row tight">
      <button class="btn ghost sm" type="button" data-action="model-weight" data-id="${esc(model.id)}">计费设置</button>
      <button class="btn ghost sm" type="button" data-action="model-toggle" data-id="${esc(model.id)}"
        data-visible="${model.visible ? 1 : 0}">${model.visible ? '隐藏' : '开放'}</button>
      <button class="btn ghost sm" type="button" data-action="model-sort" data-id="${esc(model.id)}"
        data-sort="${sort - 10}" ${index === 0 ? 'disabled' : ''} aria-label="上移 ${esc(model.name || model.id)}">↑</button>
      <button class="btn ghost sm" type="button" data-action="model-sort" data-id="${esc(model.id)}"
        data-sort="${sort + 10}" ${index === models.length - 1 ? 'disabled' : ''} aria-label="下移 ${esc(model.name || model.id)}">↓</button>
    </div></td>
  </tr>`;
  }).join('');
  return `<div class="card">
    <div class="card-title"><h2>模型清单（${models.length}）</h2>
      <div class="row">
        <span class="hint">同步于 ${esc(fmtTime(payload.sync && payload.sync.at))} ·
          目录快照 ${esc(fmtTime(payload.sync && payload.sync.catalog_fetched_at))} ·
          全局已选 ${(payload.sync && payload.sync.selected_count) || 0} ·
          当前版本目录 ${(payload.sync && payload.sync.catalog_count) || 0} ·
          当前版本已选 ${models.length}</span>
        <button class="btn ghost sm" data-action="models-bulk" data-visible="1">全部开放</button>
        <button class="btn ghost sm" data-action="models-bulk" data-visible="0">全部隐藏</button>
        <button class="btn ghost sm" data-action="models-tier-bulk" data-tier="free">全部 Free</button>
        <button class="btn ghost sm" data-action="models-tier-bulk" data-tier="plus">全部 Plus</button>
        <button class="btn ghost sm" data-action="models-tier-bulk" data-tier="pro">全部 Pro</button>
        <button class="btn ghost sm" data-action="models-tier-bulk" data-tier="ultra">全部 Ultra</button>
        <button class="btn sm" data-action="sync" data-kind="models">立即同步</button>
      </div></div>
    ${models.length ? `<form data-form="models-bulk-form" class="toolbar model-bulk-form">
      <label>作用范围 <select name="scope">
        <option value="selected">所选模型</option><option value="all">全部模型</option></select></label>
      <label>回退权重（积分/千 Token） <input name="weight" type="number" min="0" max="1000" step="any" placeholder="不修改"></label>
      <label>高峰倍率 <input name="peak_multiplier" type="number" min="0" max="10" step="any" placeholder="不修改"></label>
      <label>档位 <select name="tier"><option value="">不修改</option>
        <option value="free">Free</option><option value="plus">Plus</option>
        <option value="pro">Pro</option><option value="ultra">Ultra</option></select></label>
      <label>广场可见 <select name="visible"><option value="">不修改</option>
        <option value="1">开放</option><option value="0">隐藏</option></select></label>
      <button class="btn primary sm" type="submit" data-submit>批量应用</button>
      <span class="hint" data-model-selection-count>已选 0 个</span>
      <p class="form-error" data-error hidden></p>
    </form>
    <div class="table-wrap"><table id="admin-models-table">
      <thead><tr><th><input class="model-select-all" type="checkbox" aria-label="选择全部模型"></th><th>模型</th><th>能力</th><th class="num">上下文</th><th>计费权重</th><th>档位</th><th>广场可见</th><th>排序 / 操作</th></tr></thead>
      <tbody>${rows}</tbody></table></div>` : '<div class="empty"><b>网关尚未勾选模型</b>请先在饕鬄API 看板的「网关模型清单」中勾选，再点「立即同步」</div>'}
    <p class="link-quiet mt12">
      批量修改模型可见性、档位或计费权重需要邮箱 step-up 验证。
      隐藏的模型不会出现在模型目录；开启 <code>models.enforce_visibility</code> 时，它也会从所有用户 Key 的白名单里移除，
      用户直接拿 ID 也调不到。模型档位表示最低套餐：Free / Plus / Pro / Ultra，高档套餐可使用低档模型。</p>
  </div>`;
}

async function adminRedeemCodes() {
  const params = new URLSearchParams();
  if (S.admin.redeemQ) params.set('q', S.admin.redeemQ);
  if (S.admin.redeemKind) params.set('kind', S.admin.redeemKind);
  if (S.admin.redeemEnabled) params.set('enabled', S.admin.redeemEnabled === '1' ? '1' : '0');
  params.set('page', String(S.admin.redeemPage || 1));
  const data = await api('/api/admin/redeem-codes?' + params.toString()).then(r => r.data);
  S.admin.redeem = data;
  const rows = data.codes.map(item => {
    const expired = item.expires_at && item.expires_at * 1000 <= Date.now();
    const state = !item.enabled ? '<span class="badge gray">已停用</span>'
      : expired ? '<span class="badge red">已过期</span>' : '<span class="badge green">生效中</span>';
    return `<tr>
      <td><div class="mono-sm break">${esc(item.code)}</div><div class="link-quiet">${esc(item.note || '—')}</div></td>
      <td>${item.kind === 'quota' ? '额度券' : '套餐券'}</td>
      <td>${item.kind === 'quota' ? fmtCredits(rawToCredits(item.amount)) + ' 积分' : esc(String(item.plan_id || '').toUpperCase() || '—')}</td>
      <td>${fmtInt(item.used_count)} / ${fmtInt(item.max_uses)}</td>
      <td>${state}</td>
      <td class="mono-sm">${esc(item.expires_at ? fmtTime(item.expires_at) : '永久')}</td>
      <td><button class="btn ghost sm" data-action="redeem-toggle" data-id="${item.id}"
        data-enabled="${item.enabled ? 'false' : 'true'}">${item.enabled ? '停用' : '启用'}</button></td>
    </tr>`;
  }).join('');
  return `
    <div class="card">
      <div class="card-title"><h2>生成兑换码</h2></div>
      <form data-form="redeem-generate">
        <div class="grid cols-3">
          <div class="field"><label>类型</label><select name="kind">
            <option value="quota">额度券</option><option value="plan">套餐升级券</option></select></div>
          <div class="field"><label>生成数量（1–100）</label><input name="count" type="number" min="1" max="100" value="1" required></div>
          <div class="field"><label>每张最大使用次数</label><input name="max_uses" type="number" min="1" max="1000000" value="1" required></div>
          <div class="field"><label>额度券额度（积分）</label><input name="amount" type="number" min="0.001" step="0.001" value="500"></div>
          <div class="field"><label>套餐券目标档位</label><select name="plan_id">
            <option value="plus">Plus</option><option value="pro">Pro</option><option value="ultra">Ultra</option></select></div>
          <div class="field"><label>备注</label><input name="note" maxlength="200" placeholder="可选"></div>
          <div class="field"><label>生效时间</label><input name="starts_at" type="datetime-local"></div>
          <div class="field"><label>过期时间</label><input name="expires_at" type="datetime-local"></div>
        </div>
        <button class="btn primary" type="submit">生成兑换码</button>
        <p class="form-error" data-error hidden></p>
      </form>
    </div>
    <div class="card mt16">
      <div class="card-title"><h2>兑换码记录（${fmtInt(data.total)}）</h2>
        <div class="row">
          <input id="redeem-search" class="search mw240" placeholder="搜索兑换码或备注" value="${esc(S.admin.redeemQ)}">
          <select id="redeem-kind" class="mw140"><option value="">全部类型</option>
            <option value="quota" ${S.admin.redeemKind === 'quota' ? 'selected' : ''}>额度券</option>
            <option value="plan" ${S.admin.redeemKind === 'plan' ? 'selected' : ''}>套餐券</option></select>
          <select id="redeem-enabled" class="mw140"><option value="">全部状态</option>
            <option value="1" ${S.admin.redeemEnabled === '1' ? 'selected' : ''}>启用</option>
            <option value="0" ${S.admin.redeemEnabled === '0' ? 'selected' : ''}>停用</option></select>
          <button class="btn sm" data-action="redeem-search">筛选</button>
        </div></div>
      ${data.codes.length ? `<div class="table-wrap"><table>
        <thead><tr><th>兑换码 / 备注</th><th>类型</th><th>权益</th><th>已用 / 上限</th><th>状态</th><th>过期时间</th><th>操作</th></tr></thead>
        <tbody>${rows}</tbody></table></div>` : '<div class="empty"><b>没有兑换码</b></div>'}
      <div class="row mt12"><button class="btn ghost sm" data-action="redeem-page" data-page="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''}>上一页</button>
        <span class="link-quiet">${data.page} / ${data.pages}</span>
        <button class="btn ghost sm" data-action="redeem-page" data-page="${data.page + 1}" ${data.page >= data.pages ? 'disabled' : ''}>下一页</button></div>
    </div>`;
}

function fmtDateTimeInput(ts) {
  if (!ts) return '';
  const d = new Date(Number(ts) * 1000);
  if (isNaN(d.getTime())) return '';
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

async function adminAnnouncements() {
  const params = new URLSearchParams();
  if (S.admin.announcementQ) params.set('q', S.admin.announcementQ);
  if (S.admin.announcementEnabled) params.set('enabled', S.admin.announcementEnabled);
  if (S.admin.announcementState) params.set('state', S.admin.announcementState);
  params.set('page', String(S.admin.announcementPage || 1));
  const data = await api('/api/admin/announcements?' + params.toString()).then(r => r.data);
  S.admin.announcements = data;
  const now = Date.now() / 1000;
  const rows = data.announcements.map(item => {
    const hasEndsAt = item.ends_at !== null && item.ends_at !== undefined && Number(item.ends_at) > 0;
    const endsAtLabel = hasEndsAt ? fmtTime(item.ends_at) : '永久';
    const state = !item.enabled ? '<span class="badge gray">已停用</span>'
      : item.starts_at && item.starts_at > now ? '<span class="badge blue">未生效</span>'
        : hasEndsAt && item.ends_at <= now ? '<span class="badge red">已过期</span>'
          : '<span class="badge green">生效中</span>';
    return `<tr>
      <td><div>${item.pinned ? '<span class="badge blue">置顶</span>' : ''}${esc(item.title)}</div>
        <div class="mono-sm break">${esc(item.content.slice(0, 120))}</div></td>
      <td>${state}</td>
      <td class="mono-sm">${esc(item.starts_at ? fmtTime(item.starts_at) : '立即')}</td>
      <td class="mono-sm">${esc(endsAtLabel)}</td>
      <td><div class="row tight">
        <button class="btn ghost sm" data-action="announcement-edit" data-id="${item.id}">编辑</button>
        <button class="btn danger sm" data-action="announcement-delete" data-id="${item.id}"
          data-title="${esc(item.title)}">删除</button>
      </div></td>
    </tr>`;
  }).join('');
  return `
    <div class="card">
      <div class="card-title"><h2>新建公告</h2><span class="hint">内容以 Markdown 源文展示，不渲染 HTML</span></div>
      <form data-form="announcement-create">
        <div class="grid cols-2">
          <div class="field"><label>标题</label><input name="title" maxlength="120" required></div>
          <div class="field"><label>生效时间</label><input name="starts_at" type="datetime-local"></div>
          <div class="field"><label>结束时间</label><input name="ends_at" type="datetime-local"></div>
          <div class="field"><label class="row"><input name="pinned" type="checkbox"><span>置顶公告</span></label></div>
          <div class="field"><label class="row"><input name="enabled" type="checkbox" checked><span>启用公告</span></label></div>
        </div>
        <div class="field"><label>Markdown 内容</label><textarea name="content" rows="6" maxlength="20000" required></textarea></div>
        <button class="btn primary" type="submit">发布公告</button>
        <p class="form-error" data-error hidden></p>
      </form>
    </div>
    <div class="card mt16">
      <div class="card-title"><h2>已发布公告（${fmtInt(data.total)}）</h2>
        <div class="row">
          <input id="announcement-search" class="search mw240" placeholder="搜索标题或内容" value="${esc(S.admin.announcementQ)}">
          <select id="announcement-enabled" class="mw140"><option value="">全部启用状态</option>
            <option value="1" ${S.admin.announcementEnabled === '1' ? 'selected' : ''}>启用</option>
            <option value="0" ${S.admin.announcementEnabled === '0' ? 'selected' : ''}>停用</option></select>
          <select id="announcement-state" class="mw140"><option value="">全部时间状态</option>
            <option value="active" ${S.admin.announcementState === 'active' ? 'selected' : ''}>生效中</option>
            <option value="upcoming" ${S.admin.announcementState === 'upcoming' ? 'selected' : ''}>未生效</option>
            <option value="expired" ${S.admin.announcementState === 'expired' ? 'selected' : ''}>已过期</option></select>
          <button class="btn sm" data-action="announcement-search">筛选</button>
        </div></div>
      ${data.announcements.length ? `<div class="table-wrap"><table>
        <thead><tr><th>标题 / 内容</th><th>状态</th><th>生效时间</th><th>结束时间</th><th>操作</th></tr></thead>
        <tbody>${rows}</tbody></table></div>` : '<div class="empty"><b>暂无公告</b></div>'}
      <div class="row mt12"><button class="btn ghost sm" data-action="announcement-page" data-page="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''}>上一页</button>
        <span class="link-quiet">${data.page} / ${data.pages}</span>
        <button class="btn ghost sm" data-action="announcement-page" data-page="${data.page + 1}" ${data.page >= data.pages ? 'disabled' : ''}>下一页</button></div>
    </div>`;
}

function auditDetailText(value) {
  try {
    const data = JSON.parse(value);
    if (data && typeof data === 'object' && data.message) {
      return data.message + (data.error ? '；同步错误：' + data.error : '');
    }
  } catch (err) { /* 非结构化历史详情按原文展示 */ }
  return value || '';
}

async function adminAudit() {
  const filters = S.admin.auditFilters || {};
  const params = new URLSearchParams();
  Object.keys(filters).forEach(key => {
    const value = filters[key];
    if (!value) return;
    if (key === 'from' || key === 'to') {
      const ms = new Date(value).getTime();
      if (!Number.isFinite(ms)) throw new Error('时间格式不正确');
      params.set(key === 'from' ? 'time_from' : 'time_to', String(ms / 1000));
    } else {
      params.set(key, value);
    }
  });
  params.set('page', String(S.admin.auditPage || 1));
  params.set('page_size', '100');
  const data = await api('/api/admin/audit?' + params.toString()).then(r => r.data);
  S.admin.audit = data;
  const rows = data.rows.map(row => `<tr>
    <td class="mono-sm">${esc(fmtTime(row.at))}</td>
    <td>${esc(row.actor_email || '—')}</td>
    <td><span class="badge gray">${esc(row.action)}</span></td>
    <td>${row.result === 'failed' ? '<span class="badge red">失败</span>'
      : row.result === 'partial' ? '<span class="badge blue">部分失败</span>'
        : '<span class="badge green">成功</span>'}</td>
    <td class="mono-sm">${esc(row.target || '')}</td>
    <td class="mono-sm">${esc(row.ip || '')}</td>
    <td class="wrap mono-sm">${esc(auditDetailText(row.detail))}</td>
  </tr>`).join('');
  return `<div class="card">
    <div class="card-title"><h2>审计流水（${fmtInt(data.total)}）</h2>
      <span class="hint">登录、注册、改额度、轮换 Key 都会记录</span></div>
    <form data-form="audit-filter" class="grid cols-3 mb16">
      <div class="field"><label>动作</label><input name="action" value="${esc(filters.action || '')}" placeholder="精确动作名"></div>
      <div class="field"><label>用户</label><input name="user" value="${esc(filters.user || '')}" placeholder="邮箱或用户 ID"></div>
      <div class="field"><label>IP</label><input name="ip" value="${esc(filters.ip || '')}" placeholder="来源 IP"></div>
      <div class="field"><label>开始时间</label><input name="from" type="datetime-local" value="${esc(filters.from || '')}"></div>
      <div class="field"><label>结束时间</label><input name="to" type="datetime-local" value="${esc(filters.to || '')}"></div>
      <div class="field"><label>结果</label><select name="result">
        <option value="">全部</option><option value="success" ${filters.result === 'success' ? 'selected' : ''}>成功</option>
        <option value="partial" ${filters.result === 'partial' ? 'selected' : ''}>部分失败</option>
        <option value="failed" ${filters.result === 'failed' ? 'selected' : ''}>失败</option></select></div>
      <div class="row"><button class="btn primary sm" type="submit" data-submit>筛选</button>
        <button class="btn ghost sm" type="button" data-action="audit-reset">重置</button></div>
    </form>
    ${data.rows.length ? `<div class="table-wrap"><table>
      <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>结果</th><th>对象</th><th>IP</th><th>详情</th></tr></thead>
      <tbody>${rows}</tbody></table></div>` : '<div class="empty"><b>暂无匹配记录</b></div>'}
    <div class="row right mt12">
      <button class="btn ghost sm" data-action="audit-page" data-page="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''}>上一页</button>
      <span class="hint">第 ${data.page} / ${data.pages} 页</span>
      <button class="btn ghost sm" data-action="audit-page" data-page="${data.page + 1}" ${data.page >= data.pages ? 'disabled' : ''}>下一页</button>
    </div>
  </div>`;
}

function settingId(key) {
  return 'setting-' + String(key || '').replace(/[^a-zA-Z0-9_-]/g, '-');
}

function settingText(key, label, value, help, type) {
  const id = settingId(key);
  return `<div class="field"><label for="${id}">${esc(label)}</label>
    <input id="${id}" name="${esc(key)}" type="${type || 'text'}" value="${esc(value === undefined || value === null ? '' : value)}">
    ${help ? `<span class="help">${esc(help)}</span>` : ''}</div>`;
}

function settingTextarea(key, label, valueList, help, rows) {
  const id = settingId(key);
  const text = Array.isArray(valueList) ? valueList.join('\n') : String(valueList || '');
  return `<div class="field"><label for="${id}">${esc(label)}</label>
    <textarea id="${id}" name="${esc(key)}" rows="${rows || 5}">${esc(text)}</textarea>
    ${help ? `<span class="help">${esc(help)}</span>` : ''}</div>`;
}

function parseDomainListInput(text) {
  const seen = new Set();
  const out = [];
  String(text == null ? '' : text).split(/[\n\r,，;；]+/).forEach(part => {
    const domain = String(part || '').trim().replace(/^@+/, '').toLowerCase();
    if (domain && !seen.has(domain)) { seen.add(domain); out.push(domain); }
  });
  return out;
}

const COMMON_EMAIL_DOMAINS = ['qq.com', 'foxmail.com', '163.com', '126.com', 'yeah.net', 'sina.com', 'sina.cn', 'sohu.com', 'gmail.com', 'outlook.com', 'hotmail.com', 'live.com', 'icloud.com', 'me.com', '139.com', 'wo.cn', '189.cn'];
const KNOWN_ABUSE_EMAIL_DOMAINS = ['niceground.shop', 'ooynib.com', 'olipii.com'];

function settingCheck(key, label, value, help) {
  const id = settingId(key);
  return `<div class="field"><label class="row" for="${id}">
    <input id="${id}" type="checkbox" name="${esc(key)}" data-setting-check ${value ? 'checked' : ''}>
    <span>${esc(label)}</span></label>
    ${help ? `<span class="help">${esc(help)}</span>` : ''}</div>`;
}

function registrationEmailVerificationReadonly() {
  return `<div class="field"><span class="label">注册邮箱验证</span>
    <div><span class="badge green">始终启用</span></div>
    <span class="help">注册必须完成邮箱验证码校验；这是强制安全策略，不能在运行时关闭。</span></div>`;
}

function settingSelect(key, label, value, options, help) {
  const id = settingId(key);
  return `<div class="field"><label for="${id}">${esc(label)}</label>
    <select id="${id}" name="${esc(key)}">${options.map(([val, text]) =>
      `<option value="${esc(val)}" ${String(value) === String(val) ? 'selected' : ''}>${esc(text)}</option>`).join('')}
    </select>${help ? `<span class="help">${esc(help)}</span>` : ''}</div>`;
}

function settingSecret(key, label, isSet, help) {
  const id = settingId(key);
  return `<div class="field"><label for="${id}">${esc(label)}</label>
    <input id="${id}" name="${esc(key)}" type="password" autocomplete="new-password"
           placeholder="${isSet ? '已设置，留空不修改' : '未设置'}">
    <span class="help">${esc(help || '出于安全考虑不回显明文；留空表示保持原值。')}</span></div>`;
}

function loadErrorCard(title, err) {
  return `<div class="card"><div class="card-title"><h2>${esc(title)}加载失败</h2></div>
    <p class="form-error">${esc(friendlyErrorMessage(err) || '接口暂时不可用')}</p>
    <p class="hint mt12">这表示接口暂时不可用，并不代表当前未配置；请稍后重试。</p>
    <p class="mt12"><button class="btn sm" type="button" data-action="reload">重试</button></p>
  </div>`;
}

function gatewayStaleNotice() {
  const stale = S.admin.gatewayStale;
  if (!stale) return '';
  return `<div class="notice warn mb14" role="alert">
    <b>网关 Key 版本已过期：</b>${esc(stale.message || 'Key 已轮换，需要同步并对齐 Key')}
    <div class="mt10"><button class="btn sm" type="button" data-action="gateway-sync-keys"
      data-id="${esc(stale.id)}">同步/对齐 Key</button></div>
  </div>`;
}

function gatewayStaleError(err) {
  const text = String((err && err.code) || '') + ' ' + String((err && err.message) || '');
  return /gateway_key_generation_stale|Key 已轮换/.test(text);
}

function showGatewayStale(id, err) {
  const list = (S.admin.gateways || {}).gateways || [];
  const item = list.find(row => String(row.id) === String(id));
  const message = friendlyErrorMessage(err);
  S.admin.gatewayStale = { id: id, message: message };
  openModal(`<h3>网关 Key 版本过期</h3>
    <p class="sub">${esc(item && item.name ? item.name : ('#' + id))} 的 Key 版本落后于门户当前版本，需要先同步并对齐 Key。</p>
    <p class="form-error">${esc(message)}</p>
    <p class="hint mt12">同步会重新下发门户托管的 Key 并更新该网关的 Key 版本；若网关当前启用，操作会短暂停用后重新启用该节点。</p>
    <div class="modal-actions">
      <button class="btn ghost" type="button" data-action="close-modal">取消</button>
      <button class="btn primary" type="button" data-action="gateway-sync-keys" data-id="${esc(id)}">同步/对齐 Key</button>
    </div>`);
}

function backupManagementCard(data) {
  const result = data || { backups: [], total: 0 };
  const rows = result.backups || [];
  const kinds = { manual: '手动', pre_restore: '恢复前自动' };
  return `<div class="card mt16" id="backup-management">
    <div class="card-title"><h2>备份管理</h2>
      <button class="btn sm primary" type="button" data-action="backup-create">立即备份</button></div>
    <p class="sub">备份保存在部署数据目录，仅供管理员下载。恢复前必须二次确认，并自动备份当前数据库。</p>
    ${result.error ? `<p class="form-error">${esc(result.error)}</p>` : ''}
    <div class="row mt12">
      <label for="backup-keep">保留份数</label>
      <input id="backup-keep" class="input-narrow" type="number" min="1" max="100" value="10">
      <button class="btn sm" type="button" data-action="backup-cleanup">清理旧备份</button>
      <button class="btn sm ghost" type="button" data-action="reload-backups">刷新列表</button>
    </div>
    ${rows.length ? `<div class="table-wrap"><table>
      <thead><tr><th>文件</th><th>类型</th><th>大小</th><th>创建时间</th><th>SHA-256</th><th>操作</th></tr></thead>
      <tbody>${rows.map(item => `<tr>
        <td class="mono-sm">${esc(item.filename)}</td>
        <td>${esc(kinds[item.kind] || item.kind)}</td>
        <td>${(Number(item.size_bytes) / 1048576).toFixed(2)} MB</td>
        <td>${esc(fmtTime(item.created_at))}</td>
        <td class="mono-sm wrap">${esc(item.sha256 || '—')}</td>
        <td><div class="row">
          <button class="btn sm ghost" type="button" data-action="backup-download" data-id="${Number(item.id)}" data-filename="${esc(item.filename)}">下载</button>
          <button class="btn sm" type="button" data-action="backup-restore" data-id="${Number(item.id)}" data-filename="${esc(item.filename)}">恢复</button>
          <button class="btn sm danger" type="button" data-action="backup-delete" data-id="${Number(item.id)}" data-filename="${esc(item.filename)}">删除</button>
        </div></td></tr>`).join('')}</tbody>
    </table></div>` : '<div class="empty mt12">暂无备份，请先创建一份一致性快照。</div>'}
  </div>`;
}

async function adminSystem() {
  const [settings, health, backupResult, planResult] = await Promise.all([
    api('/api/admin/settings').then(r => r.data),
    api('/api/admin/health').then(r => r.data).catch(err => ({ gateway: { ok: false, error: err.message } })),
    api('/api/admin/backups').then(r => r.data).catch(err => ({ error: err.message, backups: [], total: 0 })),
    api('/api/admin/plans').then(r => r.data).catch(() => ({ plans: [] })),
  ]);
  S.admin.health = health;
  S.admin.backups = backupResult;
  const r = settings.runtime || {};
  const v = (key, fallback) => (r[key] === undefined || r[key] === null) ? (fallback === undefined ? '' : fallback) : r[key];
  return `
    <div class="card mb16">
      <div class="card-title"><h2>套餐默认额度</h2><span class="hint">修改月额度、日额度或并发需要邮箱 step-up 验证</span></div>
      <div class="grid cols-4">
        ${Object.values(planResult.plans || {}).map(plan => `<form data-form="admin-plan" data-id="${esc(plan.id)}">
          <h3>${esc(plan.name)}（${esc(plan.id)}）</h3>
          <div class="field"><label>每月积分</label>
            <input name="monthly_tokens" type="number" min="0" step="0.001" value="${esc(rawToCredits(plan.monthly_tokens))}"></div>
          <div class="field"><label>每日积分上限（0 表示不限）</label>
            <input name="daily_tokens" type="number" min="0" step="0.001" value="${esc(rawToCredits(plan.daily_tokens))}"></div>
          <div class="field"><label>默认并发限制</label>
            <input name="concurrency_limit" type="number" min="0" max="1000" value="${Number(plan.concurrency_limit) || 0}"></div>
          <button class="btn primary" type="submit">保存套餐额度</button>
        </form>`).join('')}
      </div>
    </div>
    <div class="card mb16">
      <div class="card-title"><h2>邀请奖励规则</h2><span class="hint">保存需要邮箱 step-up 验证</span></div>
      <form data-form="admin-invite-settings">
        <div class="grid cols-2">
          ${settingCheck('invite_reward_enabled', '启用邀请奖励', v('invite_reward_enabled'), '开启后按下方额度向邀请人和被邀请人发放赠送余额')}
          ${settingText('invite_reward_tokens', '邀请人奖励积分', esc(rawToCredits(v('invite_reward_tokens', 300000))), '受邀人首次成功调用后发给邀请人；单位：积分', 'number')}
          ${settingText('invitee_reward_tokens', '被邀请人奖励积分', esc(rawToCredits(v('invitee_reward_tokens', 200000))), '受邀人注册成功即发放；单位：积分', 'number')}
          <div class="field"><label>赠送有效期（天）</label>
            <input name="invite_reward_expire_days" type="number" min="1" max="365" step="1" value="${esc(v('invite_reward_expire_days', 30) || 30)}" required>
            <span class="help">默认 30 天（1–365 天）；修改后对新发放的赠送积分生效，到期未用完自动清零。</span></div>
        </div>
        <button class="btn primary" type="submit" data-submit>保存邀请奖励</button>
        <p class="form-error" data-error hidden></p>
      </form>
    </div>
    <form data-form="admin-settings">
      <div class="notice warn mb16">
        这里的参数保存后立即生效，并写入门户数据库，重启后仍然保留。
        常规设置首次保存需邮箱验证，验证通过后当前会话 30 分钟内常规运营操作免重复验证。
        监听地址、监听端口、数据库路径属于部署级参数，不在此页修改。
      </div>
      <div class="grid cols-2">
        <div class="card">
          <div class="card-title"><h2>站点</h2></div>
          ${settingText('site_name', '站点名称', v('site_name'), '显示在浏览器标题与页面顶部')}
          ${settingText('site_tagline', '站点副标题', v('site_tagline'), '登录页上的一句话说明')}
          ${settingText('home_tagline', '首页副标题', v('home_tagline'), '显示在公开首页')}
          ${settingCheck('models_public', '公开模型目录', v('models_public'), '开启后公开首页可展示模型目录')}
          <div class="field"><label>文档地址</label>
            <input name="docs_url" type="url" value="${esc(v('docs_url'))}" pattern="(?:https?://.+)?">
            <span class="help">留空或填写 http(s) 文档地址</span>
          </div>
          ${settingText('contact_info', '联系方式', v('contact_info'), '显示在公开首页页脚')}
        </div>
        ${adminRegistrationCard(v)}
        <div class="card">
          <div class="card-title"><h2>登录与安全</h2></div>
          ${settingText('security.password_min_length', '密码最短长度', v('security.password_min_length'), '至少 8 位', 'number')}
          ${settingText('security.session_ttl_hours', '会话绝对有效期（小时）', v('security.session_ttl_hours'), '', 'number')}
          ${settingText('security.session_idle_minutes', '会话闲置超时（分钟）', v('security.session_idle_minutes'), '', 'number')}
          ${settingText('security.login_max_per_minute', '单 IP 登录尝试/分钟', v('security.login_max_per_minute'), '', 'number')}
          ${settingText('security.login_max_per_hour_per_email', '单邮箱登录尝试/小时', v('security.login_max_per_hour_per_email'), '', 'number')}
          ${settingText('security.register_max_per_hour_per_ip', '单 IP 注册请求/小时', v('security.register_max_per_hour_per_ip'), '', 'number')}
          ${settingCheck('security.admin_totp_required', '管理员必须开启两步验证', v('security.admin_totp_required'), '开启后未绑定 TOTP 的管理员无法进入后台')}
        </div>
        <div class="card">
          <div class="card-title"><h2>配额与模型策略</h2></div>
          ${settingCheck('quota.enforce', '强制月度配额', v('quota.enforce'), '关闭后只统计、不限制调用')}
          ${settingText('quota.sync_seconds', '配额同步间隔（秒）', v('quota.sync_seconds'), '最小 15 秒', 'number')}
          ${settingText('quota.default_concurrency', '新用户默认并发限制', v('quota.default_concurrency'), '0 表示不限；网关按 Key 强制执行', 'number')}
          ${settingText('models.sync_seconds', '模型目录同步间隔（秒）', v('models.sync_seconds'), '最小 60 秒', 'number')}
          ${settingCheck('models.enforce_visibility', '模型可见性同时约束 Key', v('models.enforce_visibility'), '隐藏模型会从用户 Key 白名单移除')}
          ${settingCheck('models.new_models_visible', '新模型默认开放', v('models.new_models_visible'), '建议关闭：新模型必须管理员明确勾选才进广场')}
          ${settingSelect('models.new_models_tier', '新模型默认档位', v('models.new_models_tier', 'free'), [['free', 'Free'], ['plus', 'Plus'], ['pro', 'Pro'], ['ultra', 'Ultra']], '只影响以后新增模型，不覆盖已有模型档位')}
        </div>
        <div class="card">
          <div class="card-title"><h2>邮件发送（SMTP）</h2></div>
          ${settingSelect('smtp.backend', '发信后端', v('smtp.backend'), [['file', '本地文件（测试）'], ['smtp', 'SMTP'], ['console', '控制台']])}
          ${settingText('smtp.host', 'SMTP 主机', v('smtp.host'), '例如 smtp.example.com')}
          ${settingText('smtp.port', 'SMTP 端口', v('smtp.port'), 'SSL 通常 465，STARTTLS 通常 587', 'number')}
          ${settingSelect('smtp.tls', '加密方式', v('smtp.tls'), [['ssl', 'SSL'], ['starttls', 'STARTTLS'], ['none', '无']])}
          ${settingText('smtp.username', 'SMTP 用户名', v('smtp.username'))}
          ${settingSecret('smtp.password', 'SMTP 密码 / 授权码', r['smtp.password__set'])}
          ${settingText('smtp.from_address', '发件人邮箱', v('smtp.from_address'), '必须是纯邮箱地址')}
          ${settingText('smtp.from_name', '发件人名称', v('smtp.from_name'))}
        </div>
      </div>
      <div class="row right mt16">
        <button class="btn primary" type="submit" data-submit>保存设置</button>
      </div>
      <p class="form-error" data-error hidden></p>
    </form>
    ${backupManagementCard(S.admin.backups)}`;
}

async function adminGateways() {
  const [gatewayResult, settings] = await Promise.all([
    api('/api/admin/gateways').then(r => r.data).catch(err => ({ gateways: [], error: err.message })),
    api('/api/admin/settings').then(r => r.data).catch(() => ({ runtime: {} })),
  ]);
  S.admin.gateways = gatewayResult;
  S.admin.gatewayError = gatewayResult.error || '';
  const gateways = gatewayResult.gateways || [];
  const runtime = settings.runtime || {};
  const prefix = runtime.public_gateway_path === undefined ? '' : runtime.public_gateway_path;
  return `
    <div class="card" id="gateway-connections">
      <div class="card-title"><h2>网关连接管理</h2><span class="hint">外部与本机网关统一在此接入、探测和调度</span></div>
      <div class="notice mb14">
        网关地址支持公网域名、HTTPS 与局域网地址，也支持为自签证书节点单独关闭 TLS 校验；
        门户通过该地址读取模型目录、下发 Key 并拉取用量。删除网关无需先停用，可一直删到 0 个节点。
      </div>
      ${S.admin.gatewayError ? `<div class="notice bad mb14">${esc(S.admin.gatewayError)}</div>` : ''}
      ${window.GatewayAdmin.renderGatewaysCard(gateways)}
    </div>
    <form data-form="admin-settings" class="mt16">
      <div class="card">
        <div class="card-title"><h2>对外 API 前缀</h2></div>
        ${settingText('public_gateway_path', '对外 API 前缀', prefix, '同域反代通常是 /v1')}
        <button class="btn primary" type="submit" data-submit>保存前缀</button>
        <p class="form-error" data-error hidden></p>
      </div>
    </form>
    ${gatewayHealthCard(gateways)}`;
}

async function adminUsersPage(kind) {
  if (kind === 'plans') return adminPlanQuotaPage();
  if (kind === 'redeem-codes') return adminRedeemCodes();
  return adminUsers();
}

async function adminPlanQuotaPage() {
  let settings;
  let planResult;
  try {
    [settings, planResult] = await Promise.all([
      api('/api/admin/settings').then(r => r.data),
      api('/api/admin/plans').then(r => r.data),
    ]);
  } catch (err) {
    return loadErrorCard('套餐与额度设置', err);
  }
  const r = settings.runtime || {};
  const v = (key, fallback) => (r[key] === undefined || r[key] === null) ? (fallback === undefined ? '' : fallback) : r[key];
  return `
    <div class="card mb16">
      <div class="card-title"><h2>套餐默认额度</h2><span class="hint">修改月额度、日额度或并发需要邮箱 step-up 验证</span></div>
      <div class="grid cols-4">
        ${Object.values(planResult.plans || {}).map(plan => `<form data-form="admin-plan" data-id="${esc(plan.id)}">
          <h3>${esc(plan.name)}（${esc(plan.id)}）</h3>
          <div class="field"><label>每月积分</label>
            <input name="monthly_tokens" type="number" min="0" step="0.001" value="${esc(rawToCredits(plan.monthly_tokens))}"></div>
          <div class="field"><label>每日积分上限（0 表示不限）</label>
            <input name="daily_tokens" type="number" min="0" step="0.001" value="${esc(rawToCredits(plan.daily_tokens))}"></div>
          <div class="field"><label>默认并发限制</label>
            <input name="concurrency_limit" type="number" min="0" max="1000" value="${Number(plan.concurrency_limit) || 0}"></div>
          <button class="btn primary" type="submit">保存套餐额度</button>
        </form>`).join('')}
      </div>
    </div>
    <div class="card mb16">
      <div class="card-title"><h2>邀请奖励规则</h2><span class="hint">保存需要邮箱 step-up 验证</span></div>
      <form data-form="admin-invite-settings">
        <div class="grid cols-2">
          ${settingCheck('invite_reward_enabled', '启用邀请奖励', v('invite_reward_enabled'), '开启后按下方额度向邀请人和被邀请人发放赠送余额')}
          ${settingText('invite_reward_tokens', '邀请人奖励积分', esc(rawToCredits(v('invite_reward_tokens', 300000))), '受邀人首次成功调用后发给邀请人；单位：积分', 'number')}
          ${settingText('invitee_reward_tokens', '被邀请人奖励积分', esc(rawToCredits(v('invitee_reward_tokens', 200000))), '受邀人注册成功即发放；单位：积分', 'number')}
          <div class="field"><label>赠送有效期（天）</label>
            <input name="invite_reward_expire_days" type="number" min="1" max="365" step="1" value="${esc(v('invite_reward_expire_days', 30) || 30)}" required>
            <span class="help">默认 30 天（1–365 天）；修改后对新发放的赠送积分生效，到期未用完自动清零。</span></div>
        </div>
        <button class="btn primary" type="submit" data-submit>保存邀请奖励</button>
        <p class="form-error" data-error hidden></p>
      </form>
    </div>`;
}

async function adminGatewaysPage(kind) {
  const pageKind = kind || 'connections';
  if (pageKind === 'prefix') {
    let settings;
    try {
      settings = await api('/api/admin/settings').then(r => r.data);
    } catch (err) {
      return loadErrorCard('对外 API 前缀设置', err);
    }
    const runtime = settings.runtime || {};
    const prefix = runtime.public_gateway_path === undefined ? '' : runtime.public_gateway_path;
    return `<form data-form="admin-settings">
      <div class="card">
        <div class="card-title"><h2>对外 API 前缀</h2></div>
        ${settingText('public_gateway_path', '对外 API 前缀', prefix, '同域反代通常是 /v1')}
        <button class="btn primary" type="submit" data-submit>保存前缀</button>
        <p class="form-error" data-error hidden></p>
      </div>
    </form>`;
  }
  let gatewayResult;
  try {
    gatewayResult = await api('/api/admin/gateways').then(r => r.data);
  } catch (err) {
    return loadErrorCard('网关配置', err);
  }
  S.admin.gateways = gatewayResult;
  S.admin.gatewayError = gatewayResult.error || '';
  const gateways = gatewayResult.gateways || [];
  if (pageKind === 'health') return gatewayStaleNotice() + gatewayHealthCard(gateways);
  return `${gatewayStaleNotice()}<div class="card" id="gateway-connections">
    <div class="card-title"><h2>网关连接管理</h2><span class="hint">外部与本机网关统一在此接入、探测和调度</span></div>
    <div class="notice mb14">
      网关地址支持公网域名、HTTPS 与局域网地址，也支持为自签证书节点单独关闭 TLS 校验；
      门户通过该地址读取模型目录、下发 Key 并拉取用量。删除网关无需先停用，可一直删到 0 个节点。
    </div>
    ${S.admin.gatewayError ? `<div class="notice bad mb14">${esc(S.admin.gatewayError)}</div>` : ''}
    ${window.GatewayAdmin.renderGatewaysCard(gateways)}
  </div>`;
}

function adminSiteCard(v) {
  return `<div class="card">
    <div class="card-title"><h2>站点</h2></div>
    ${settingText('site_name', '站点名称', v('site_name'), '显示在浏览器标题与页面顶部')}
    ${settingText('site_tagline', '站点副标题', v('site_tagline'), '登录页上的一句话说明')}
    ${settingText('home_tagline', '首页副标题', v('home_tagline'), '显示在公开首页')}
    ${settingCheck('models_public', '公开模型目录', v('models_public'), '开启后公开首页可展示模型目录')}
    <div class="field"><label>文档地址</label>
      <input name="docs_url" type="url" value="${esc(v('docs_url'))}" pattern="(?:https?://.+)?">
      <span class="help">留空或填写 http(s) 文档地址</span></div>
    ${settingText('contact_info', '联系方式', v('contact_info'), '显示在公开首页页脚')}
  </div>`;
}

function adminRegistrationCard(v) {
  return `<div class="card">
    <div class="card-title"><h2>注册与风控</h2></div>
    ${settingCheck('registration.enabled', '开放注册', v('registration.enabled'), '关闭后不再允许新用户注册')}
    ${registrationEmailVerificationReadonly()}
    ${settingText('registration.max_accounts_per_ip', '每 IP 最多账户数', v('registration.max_accounts_per_ip'), '0 表示不限制', 'number')}
    ${settingText('registration.max_accounts_per_fp', '每设备指纹最多账户数', v('registration.max_accounts_per_fp'), '0 表示不限制', 'number')}
    ${settingText('registration.window_days', '注册计数窗口（天）', v('registration.window_days'), '', 'number')}
    ${settingText('registration.default_monthly_tokens', '默认每月积分', esc(rawToCredits(v('registration.default_monthly_tokens'))), '500 = 500 积分；0 表示不限', 'number')}
    ${settingCheck('registration.invite_code_required', '注册需要邀请码', v('registration.invite_code_required'))}
    ${settingText('registration.invite_code', '邀请码', v('registration.invite_code'), '只有开启邀请码时才生效')}
    ${settingTextarea('registration.allowed_email_domains', '邮箱域名白名单（可选）', v('registration.allowed_email_domains', []), '留空 = 不限制域名；填写后仅允许列表中的域名（含其子域）注册。每行一个或逗号分隔，例如 qq.com。同时配置时黑名单优先。', 4)}
    <div class="row mb12"><button class="btn ghost sm" type="button" data-action="fill-common-email-domains">填入常用邮箱域名（qq / 163 / 126 / gmail / outlook 等）</button></div>
    ${settingTextarea('registration.blocked_email_domains', '一次性/禁用邮箱黑名单', v('registration.blocked_email_domains', []), '命中域名或其子域名均禁止注册。每行一个或逗号分隔。', 6)}
    <div class="row"><button class="btn ghost sm" type="button" data-action="block-known-abuse-domains">追加本次发现的恶意域名（niceground.shop 等）</button></div>
  </div>`;
}

function adminSecurityCard(v) {
  return `<div class="card">
    <div class="card-title"><h2>登录与安全</h2></div>
    ${settingText('security.password_min_length', '密码最短长度', v('security.password_min_length'), '至少 8 位', 'number')}
    ${settingText('security.session_ttl_hours', '会话绝对有效期（小时）', v('security.session_ttl_hours'), '', 'number')}
    ${settingText('security.session_idle_minutes', '会话闲置超时（分钟）', v('security.session_idle_minutes'), '', 'number')}
    ${settingText('security.login_max_per_minute', '单 IP 登录尝试/分钟', v('security.login_max_per_minute'), '', 'number')}
    ${settingText('security.login_max_per_hour_per_email', '单邮箱登录尝试/小时', v('security.login_max_per_hour_per_email'), '', 'number')}
    ${settingText('security.register_max_per_hour_per_ip', '单 IP 注册请求/小时', v('security.register_max_per_hour_per_ip'), '', 'number')}
    ${settingCheck('security.admin_totp_required', '管理员必须开启两步验证', v('security.admin_totp_required'), '开启后未绑定 TOTP 的管理员无法进入后台')}
  </div>`;
}

function adminQuotaCard(v) {
  return `<div class="card">
    <div class="card-title"><h2>配额与模型策略</h2></div>
    ${settingCheck('quota.enforce', '强制月度配额', v('quota.enforce'), '关闭后只统计、不限制调用')}
    ${settingText('quota.sync_seconds', '配额同步间隔（秒）', v('quota.sync_seconds'), '最小 15 秒', 'number')}
    ${settingText('quota.default_concurrency', '新用户默认并发限制', v('quota.default_concurrency'), '0 表示不限；网关按 Key 强制执行', 'number')}
    ${settingText('models.sync_seconds', '模型目录同步间隔（秒）', v('models.sync_seconds'), '最小 60 秒', 'number')}
    ${settingCheck('models.enforce_visibility', '模型可见性同时约束 Key', v('models.enforce_visibility'), '隐藏模型会从用户 Key 白名单移除')}
    ${settingCheck('models.new_models_visible', '新模型默认开放', v('models.new_models_visible'), '建议关闭：新模型必须管理员明确勾选才进广场')}
    ${settingSelect('models.new_models_tier', '新模型默认档位', v('models.new_models_tier', 'free'), [['free', 'Free'], ['plus', 'Plus'], ['pro', 'Pro'], ['ultra', 'Ultra']], '只影响以后新增模型，不覆盖已有模型档位')}
  </div>`;
}

function adminSmtpCard(v, r) {
  return `<div class="card">
    <div class="card-title"><h2>邮件发送（SMTP）</h2></div>
    ${settingSelect('smtp.backend', '发信后端', v('smtp.backend'), [['file', '本地文件（测试）'], ['smtp', 'SMTP'], ['console', '控制台']])}
    ${settingText('smtp.host', 'SMTP 主机', v('smtp.host'), '例如 smtp.example.com')}
    ${settingText('smtp.port', 'SMTP 端口', v('smtp.port'), 'SSL 通常 465，STARTTLS 通常 587', 'number')}
    ${settingSelect('smtp.tls', '加密方式', v('smtp.tls'), [['ssl', 'SSL'], ['starttls', 'STARTTLS'], ['none', '无']])}
    ${settingText('smtp.username', 'SMTP 用户名', v('smtp.username'))}
    ${settingSecret('smtp.password', 'SMTP 密码 / 授权码', r['smtp.password__set'])}
    ${settingText('smtp.from_address', '发件人邮箱', v('smtp.from_address'), '必须是纯邮箱地址')}
    ${settingText('smtp.from_name', '发件人名称', v('smtp.from_name'))}
  </div>`;
}

async function adminSystemPage(kind) {
  const pageKind = kind || 'site';
  if (pageKind === 'backup') {
    let backupResult;
    try {
      backupResult = await api('/api/admin/backups').then(r => r.data);
    } catch (err) {
      return loadErrorCard('备份管理', err);
    }
    S.admin.backups = backupResult;
    return backupManagementCard(backupResult);
  }
  let settings;
  try {
    settings = await api('/api/admin/settings').then(r => r.data);
  } catch (err) {
    return loadErrorCard('系统设置', err);
  }
  const r = settings.runtime || {};
  const v = (key, fallback) => (r[key] === undefined || r[key] === null) ? (fallback === undefined ? '' : fallback) : r[key];
  const card = pageKind === 'registration' ? adminRegistrationCard(v)
    : pageKind === 'security' ? adminSecurityCard(v)
      : pageKind === 'quota' ? adminQuotaCard(v)
        : pageKind === 'smtp' ? adminSmtpCard(v, r)
          : adminSiteCard(v);
  return `<form data-form="admin-settings">
    <div class="notice warn mb16">
      这里的参数保存后立即生效，并写入门户数据库，重启后仍然保留。
      监听地址、监听端口、数据库路径属于部署级参数，不在此页修改。
    </div>
    ${card}
    <div class="row right mt16">
      <button class="btn primary" type="submit" data-submit>保存设置</button>
    </div>
    <p class="form-error" data-error hidden></p>
  </form>`;
}

function gatewayHealthCard(gateways) {
  const gatewayTests = S.admin.gatewayTests || {};
  return `<div class="card mt16">
      <div class="card-title"><h2>网关连通性</h2>
        <button class="btn sm" type="button" data-action="reload-health">刷新</button></div>
      ${gateways.length ? `<div class="grid cols-2">${gateways.map(item => {
        const test = gatewayTests[String(item.id)] || {};
        const healthy = item.last_health_ok === true || item.last_health_ok === 1 || item.last_health_ok === '1';
        const unhealthy = item.last_health_ok === false || item.last_health_ok === 0 || item.last_health_ok === '0';
        const health = test.health && typeof test.health === 'object' ? JSON.stringify(test.health) : test.health;
        const tlsOn = item.verify_tls === undefined || item.verify_tls === null ? true
          : !(item.verify_tls === false || item.verify_tls === 0 || item.verify_tls === '0');
        return `<div class="gw-health-card">
          <div class="row between"><b>${esc(item.name || item.id)}</b>
            <span class="badge ${healthy ? 'green' : unhealthy ? 'red' : 'gray'}">${healthy ? '在线' : unhealthy ? '不可达' : '未探测'}</span></div>
          <dl class="kv">
            <dt>网关地址</dt><dd class="wrap mono-sm">${esc(item.base_url || '—')}</dd>
            <dt>用户 API 入口</dt><dd class="wrap mono-sm">${esc(item.public_base_url || '—')}</dd>
            <dt>区域 / Realm</dt><dd>${esc(item.realm || '默认')}</dd>
            <dt>证书校验</dt><dd>${tlsOn ? '校验系统信任链' : '<span class="danger-text">跳过 TLS 证书校验</span>'}</dd>
            <dt>权重 / 排序</dt><dd>${esc(item.weight)} / ${esc(item.sort)}</dd>
            <dt>用量账本</dt><dd class="wrap mono-sm">${esc(item.usage_dir || '使用站点默认')}</dd>
            <dt>最近健康检查</dt><dd>${esc(fmtTime(item.last_health_at))}</dd>
            <dt>最近测试</dt><dd>${test.ok === undefined ? '—' : test.ok
              ? `<span class="badge green">通过</span>${test.key_count === undefined ? '' : ' · Key ' + esc(test.key_count)}`
              : '<span class="badge red">未通过</span>'}${health === undefined || health === null || health === '' ? '' : ' · ' + esc(health)}</dd>
            <dt>错误</dt><dd class="wrap mono-sm">${esc(item.last_error || test.error || '无')}</dd>
          </dl>
        </div>`;
      }).join('')}</div>` : '<p class="hint">尚无网关连通性数据。添加网关并执行“测试连通”后会显示在这里。</p>'}
      <div class="notice mt14">网关不可达时，门户仍可登录与展示上一次的目录/用量，但无法开通新 Key 或下发配额。</div>
    </div>`;
}

/* ------------------------------------------------------------ 渲染 */
let renderGeneration = 0;
let lastRenderHash = null;

async function render() {
  const token = ++renderGeneration;
  const current = route();
  const routeKey = location.hash || '';
  if (lastRenderHash !== null && lastRenderHash !== routeKey) closeModal();
  const loggedIn = !!S.me;

  if (!loggedIn && !PUBLIC_ROUTES[current.name]) {
    location.hash = '#/login';
    return;
  }
  if (loggedIn && S.me.must_change_password && current.name !== 'account') {
    location.hash = '#/account';
    return;
  }
  if (loggedIn && AUTH_ROUTES[current.name]) {
    location.hash = '#/dashboard';
    return;
  }

  let html;
  try {
    if (loggedIn && S.me.must_change_password) html = forcedPasswordView();
    else if (current.name === 'home') html = await viewHome();
    else if (current.name === 'login') html = viewLogin();
    else if (current.name === 'register') html = viewRegister();
    else if (current.name === 'verify') html = viewVerify();
    else if (current.name === 'dashboard') html = await viewDashboard();
    else if (current.name === 'usage') html = await viewUsage();
    else if (current.name === 'models') html = await viewModels();
    else if (current.name === 'docs') html = await viewDocs();
    else if (current.name === 'account') html = await viewAccount();
    else if (current.name === 'billing') html = await viewBilling();
    else if (current.name === 'admin') {
      if (S.me.role !== 'admin') { location.hash = '#/dashboard'; return; }
      html = await viewAdmin(current.segments);
    } else {
      html = page('', '页面不存在', '', '<div class="card empty"><b>404</b><a href="#/dashboard">回控制台</a></div>');
    }
  } catch (err) {
    if (token !== renderGeneration || routeKey !== (location.hash || '')) return;
    if (err && err.status === 401) { location.hash = '#/login'; return; }
    html = header('') + `<main class="page"><div class="card">
      <div class="card-title"><h2>加载失败</h2></div>
      <p class="form-error">${esc(friendlyErrorMessage(err) || '未知错误')}</p>
      <p class="mt12"><button class="btn sm" type="button" data-action="reload">重试</button></p>
    </div></main></div></div>`;
  }
  if (token !== renderGeneration || routeKey !== (location.hash || '')) return;
  const app = $('#app');
  if (!app) return;
  lastRenderHash = routeKey;
  $('#app').innerHTML = html;
  decorateIcons(app);
  applyWidths(app);
  if (current.name === 'login' && S.loginChallenge) {
    window.clearInterval(S.loginTimer);
    const tick = () => {
      const left = Math.max(0, Math.ceil((S.loginResendUntil - Date.now()) / 1000));
      const hint = $('[data-resend-hint]');
      const button = $('[data-action="resend-login-code"]');
      if (hint) hint.textContent = left ? `（${left}s）` : '';
      if (button) button.disabled = left > 0;
      if (!left) window.clearInterval(S.loginTimer);
    };
    tick();
    S.loginTimer = window.setInterval(tick, 1000);
  } else {
    window.clearInterval(S.loginTimer);
  }
  if (current.name === 'home') loadHomePublicData();
  const adminTree = $('#app [data-admin-tree]');
  if (adminTree && typeof adminTree.addEventListener === 'function') {
    adminTree.addEventListener('toggle', () => {
      try {
        if (typeof localStorage !== 'undefined') {
          localStorage.setItem('admin-nav-expanded', adminTree.open ? '1' : '0');
        }
      } catch (err) { /* 忽略存储不可用 */ }
    });
  }
}

function applyWidths(root) {
  const scope = root || document;
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  scope.querySelectorAll('[data-width]').forEach(node => {
    const value = Number(node.getAttribute('data-width')) || 0;
    node.style.width = Math.max(0, Math.min(100, value)) + '%';
  });
}

function toastSync(result, successMessage) {
  const nested = result && result.sync && typeof result.sync === 'object' ? result.sync : null;
  const sync = nested || result;
  const failed = nested ? !nested.gateway_synced
    : !!(sync && Object.prototype.hasOwnProperty.call(sync, 'gateway_synced') && !sync.gateway_synced);
  if (failed) {
    const error = sync.error || (result && result.error) || '未知错误';
    toast(successMessage + '；网关同步失败：' + error, 'err');
    return;
  }
  toast(successMessage, 'ok');
}

function channelProviderLabel(provider) {
  return provider === 'workbuddy' ? '饕鬄API' : provider === 'codearts' ? 'CodeArts' : provider === 'raccoon' ? 'Raccoon' : esc(provider);
}

function openPoolEditor(pool) {
  const data = S.admin.pools || { pools: [], channels: [], accounts: [] };
  pool = pool || { name: '', scope: 'text', enabled: true, auto_health_enabled: true,
    failure_threshold: 5, recovery_threshold: 3, description: '', channels: [], members: [] };
  const selectedChannels = new Map((pool.channels || []).map(item => [String(item.channel_id), item]));
  const selectedMembers = new Map((pool.members || []).map(item => [String(item.account_id), item]));
  const channels = (data.channels || []).slice().sort((a, b) => {
    const left = selectedChannels.get(String(a.id)), right = selectedChannels.get(String(b.id));
    return (left ? left.priority : 9999) - (right ? right.priority : 9999) || a.id - b.id;
  });
  const accounts = (data.accounts || []).slice().sort((a, b) => {
    const left = selectedMembers.get(String(a.id)), right = selectedMembers.get(String(b.id));
    return (left ? left.position : 9999) - (right ? right.position : 9999) || a.id - b.id;
  });
  const channelRows = channels.map(channel => {
    const selected = selectedChannels.get(String(channel.id));
    return `<div class="pool-order-row" data-pool-channel-row="${Number(channel.id)}">
      <input type="checkbox" name="pool_channel_enabled" value="${Number(channel.id)}" ${selected ? 'checked' : ''} aria-label="加入池">
      <span class="pool-order-name">${esc(channel.display_name)} <small>${esc(channel.realm)}</small></span>
      <label>启用 <input type="checkbox" name="pool_channel_state" value="${Number(channel.id)}" ${!selected || selected.enabled ? 'checked' : ''}></label>
      <button class="btn ghost sm" type="button" data-action="pool-order" data-direction="-1">↑</button>
      <button class="btn ghost sm" type="button" data-action="pool-order" data-direction="1">↓</button>
    </div>`;
  }).join('');
  const memberRows = accounts.map(account => {
    const selected = selectedMembers.get(String(account.id));
    const codearts = account.provider === 'codearts';
    return `<div class="pool-member-row" data-pool-member-row="${Number(account.id)}" data-provider="${esc(account.provider)}">
      <input type="checkbox" name="pool_member_selected" value="${Number(account.id)}" ${selected ? 'checked' : ''} aria-label="加入池">
      <span class="pool-member-name"><b>${esc(account.nickname || account.uid)}</b><small>${channelProviderLabel(account.provider)} · ${esc(account.uid)} · ${esc(account.scope)} · ${channelHealthBadge(account.health)}</small></span>
      <label>启停 <input type="checkbox" name="pool_member_state" value="${Number(account.id)}" ${!selected || selected.enabled ? 'checked' : ''}></label>
      <label>权重 <input class="pool-member-weight" type="number" min="1" max="100" value="${selected ? selected.weight : 1}" ${codearts ? 'disabled title="CodeArts 权重不受部署网关支持，将记录 unsupported/skipped"' : ''}></label>
      <button class="btn ghost sm" type="button" data-action="pool-order" data-direction="-1">↑</button>
      <button class="btn ghost sm" type="button" data-action="pool-order" data-direction="1">↓</button>
    </div>`;
  }).join('');
  openModal(`<h3>${pool.id ? '编辑' : '新建'}负载池</h3>
    <p class="sub">所有启用池共享一条全局回退顺序；与其他池构成循环依赖时会提示全局回退顺序冲突并拒绝保存。账号权重仅在渠道内生效。保存需要邮箱 step-up，并读回验证。</p>
    <form data-form="pool-editor" data-id="${pool.id || ''}" class="pool-editor">
      <div class="grid cols-2">
        <div class="field"><label>池名称</label><input name="name" maxlength="60" value="${esc(pool.name)}" required></div>
        <div class="field"><label>范围</label><select name="scope"><option value="text" ${pool.scope === 'text' ? 'selected' : ''}>文本</option><option value="media" ${pool.scope === 'media' ? 'selected' : ''}>媒体</option></select></div>
      </div>
      <div class="row pool-toggles">
        <label><input type="checkbox" name="enabled" ${pool.enabled ? 'checked' : ''}>启用池</label>
        <label><input type="checkbox" name="auto_health_enabled" ${pool.auto_health_enabled ? 'checked' : ''}>自动健康摘除</label>
        <label>失败阈值 <input name="failure_threshold" type="number" min="1" max="100" value="${Number(pool.failure_threshold) || 5}"></label>
        <label>恢复阈值 <input name="recovery_threshold" type="number" min="1" max="100" value="${Number(pool.recovery_threshold) || 3}"></label>
      </div>
      <div class="field"><label>说明</label><input name="description" maxlength="500" value="${esc(pool.description || '')}"></div>
      <h4>渠道顺序与启停</h4><div class="pool-order pool-channel-order">${channelRows || '<div class="empty">暂无可选渠道</div>'}</div>
      <h4>池成员、顺序、权重与启停</h4><div class="pool-members">${memberRows || '<div class="empty">当前范围暂无账号</div>'}</div>
      <p class="help">CodeArts 成员的分组/权重会明确记录 unsupported/skipped；启停与 Key 白名单仍会应用。</p>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>保存并读回验证</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
  const modal = $('#modal-root .modal');
  if (modal) modal.classList.add('modal-wide');
  const form = $('#modal-root form');
  if (form) form.dataset.idempotencyKey = newIdempotencyKey();
}

function openChannelConfig(channel) {
  const credentials = Object.keys(channel.credentials_set || {});
  openModal(`<h3>渠道配置 · ${esc(channel.display_name)}</h3>
    <p class="sub">秘密只写不回显；留空保持网关原值。保存后会读回配置与账号，确认生效才更新门户缓存。</p>
    <form data-form="channel-config" data-channel-id="${Number(channel.id)}">
      <div class="field"><label>显示名称</label><input name="name" maxlength="60" value="${esc(channel.display_name)}" required></div>
      <div class="field"><label>非秘密配置 JSON</label><textarea name="config_json" rows="7" class="mono-sm" spellcheck="false" required>${esc(JSON.stringify(channel.config || {}, null, 2))}</textarea></div>
      <div class="field"><label>秘密配置 JSON（只写）</label><textarea name="secret_json" rows="3" class="mono-sm" autocomplete="off" spellcheck="false" placeholder='{"api_key":"填写新秘密"}'></textarea>
        <span class="help">已配置：${credentials.length ? esc(credentials.join('、')) : '无'}。关闭或保存后会清空输入。</span></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>保存配置</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
  const form = $('#modal-root form');
  if (form) form.dataset.idempotencyKey = newIdempotencyKey();
}

function openChannelAccountForm(channelId, accountId, action) {
  const isWeight = action === 'weight';
  openModal(`<h3>${isWeight ? '设置权重' : '设置分组'}</h3>
    <p class="sub">账号 ${esc(accountId)} · 修改需要邮箱 step-up，保存后读回确认。</p>
    <form data-form="channel-account-form" data-channel-id="${Number(channelId)}"
          data-account-id="${esc(accountId)}" data-action-name="${action}">
      <div class="field"><label>${isWeight ? '权重（1–100）' : '分组名称'}</label>
        <input name="${isWeight ? 'weight' : 'group'}" type="${isWeight ? 'number' : 'text'}"
          min="${isWeight ? '1' : ''}" max="${isWeight ? '100' : ''}" maxlength="${isWeight ? '' : '64'}" required></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>保存</button></div>
      <p class="form-error" data-error hidden></p>
    </form>`);
  const form = $('#modal-root form');
  if (form) form.dataset.idempotencyKey = newIdempotencyKey();
}

async function refreshChannelAccountsModal(channelId) {
  const modal = $('#modal-root .modal');
  if (!modal) return;
  try {
    const data = await api('/api/admin/channels/' + Number(channelId) + '/accounts').then(r => r.data);
    const currentModal = $('#modal-root .modal');
    if (!currentModal) return;
    const channel = (S.admin.channels.channels || []).find(
      item => String(item.id) === String(channelId));
    if (channel) currentModal.innerHTML = channelAccountsContent(channel, data);
    decorateIcons($('#modal-root'));
  } catch (err) {
    toast('账号列表刷新失败：' + err.message, 'err');
  }
}

async function runChannelAccountAction(node, action, fields, raiseOnError) {
  const channelId = Number(node.getAttribute('data-channel-id'));
  const accountId = node.getAttribute('data-account-id');
  if (!node.dataset.idempotencyKey) node.dataset.idempotencyKey = newIdempotencyKey();
  node.disabled = true;
  try {
    const result = await api('/api/admin/channels/' + channelId + '/accounts/' + encodeURIComponent(accountId) + '/' + action,
      { method: 'POST', stepUpAction: 'admin_channel_account', body: Object.assign({}, fields,
        { idempotency_key: node.dataset.idempotencyKey }) });
    delete node.dataset.idempotencyKey;
    if (action === 'test' && result.data && result.data.ok === false) {
      toast('账号测试未通过：账号健康状态异常', 'err');
    } else {
      toast('账号操作已生效', 'ok');
    }
    await render();
    await refreshChannelAccountsModal(channelId);
  } catch (err) {
    delete node.dataset.idempotencyKey;
    if (raiseOnError) throw err;
    toast(friendlyErrorMessage(err), 'err');
  }
  finally { node.disabled = false; }
}

/* ------------------------------------------------------------ 交互 */
function openGatewayForm(gateway) {
  const item = gateway || {};
  openModal(`<h3>${item.id ? '编辑网关连接' : '新增网关连接'}</h3>
    <p class="sub">网关地址用于门户访问网关管理面，支持公网域名、HTTPS 与局域网地址；用户 API 入口仅作备注展示。管理面板口令只写不回显，保存需要邮箱 step-up 验证。</p>
    ${window.GatewayAdmin.gatewayFormHtml(item)}`);
}

function resetSessionState() {
  clearStepUpTimer();
  try { if (window && typeof window.clearInterval === 'function') window.clearInterval(S.loginTimer); } catch (err) { /* ignore */ }
  try { if (window && typeof window.clearTimeout === 'function') window.clearTimeout(S._searchTimer); } catch (err) { /* ignore */ }
  S.me = null;
  S.csrf = '';
  S.models = null;
  S.modelQuery = '';
  S.modelFilter = 'all';
  S.templateId = 'openai-python';
  S.templateModelId = '';
  S.usage = null;
  S.recent = null;
  S.usageFilters = { keyId: '', model: '' };
  S.usageDays = 90;
  S.pendingEmail = '';
  S.loginNeedsTotp = false;
  S.loginChallenge = null;
  S.loginResendUntil = 0;
  S.loginTimer = null;
  S.admin = { users: null, models: null, audit: null, ops: null, health: null, backups: null, redeem: null,
    announcements: null, channels: null, pools: null, gateways: null, gatewayTests: {}, gatewayError: '',
    gatewayStale: null, q: '', page: 1, redeemQ: '', redeemPage: 1, redeemKind: '',
    redeemEnabled: '', announcementQ: '', announcementPage: 1, announcementEnabled: '',
    announcementState: '', auditPage: 1, auditFilters: {} };
  S.adminTab = 'overview';
  S.payment = { cycle: 'month', limit: 20, offset: 0, loaded: false, loading: false, data: null, error: '' };
  S.adminPayment = { search: '', status: '', channelId: '', limit: 20, offset: 0, loaded: false,
    channels: null, catalog: null, events: null,
    eventsSearch: '', eventsProvider: '', eventsVerify: '', eventsProcess: '', eventsLimit: 20, eventsOffset: 0 };
  S.paymentReturnDone = '';
  S.paymentReturnGeneration = (S.paymentReturnGeneration || 0) + 1;
  if (typeof closePaymentCheckout === 'function') closePaymentCheckout();
}

const actions = {
  'payment-cycle': (node) => { S.payment.cycle = node.getAttribute('data-cycle') || 'month'; render(); },
  'payment-plan-change': async (node) => {
    const planId = node.getAttribute('data-plan-id') || '';
    const cycle = node.getAttribute('data-cycle') || 'month';
    if (!planId) return;
    if (!confirm(`确定在当前付费周期结束后降级到 ${planLabel(planId)}（${PAYMENT_CYCLES[cycle] || cycle}）？`)) return;
    node.disabled = true;
    try {
      const payload = await api('/api/payment/plan-change', {
        method: 'POST', body: { plan_id: planId, billing_cycle: cycle },
      });
      const change = (payload.data && payload.data.change) || {};
      toast('降级已预约，生效时间：' + fmtTime(change.effective_at), 'ok');
      await refreshMe();
      S.payment.loaded = false;
      S.payment.error = '';
      await render();
    } catch (err) {
      toast(friendlyErrorMessage(err), 'err');
    } finally { node.disabled = false; }
  },
  'payment-buy': (node) => {
    const channelSelect = $('#payment-channel');
    const channelId = channelSelect ? channelSelect.value : '';
    openModal(`<h3>确认订单</h3><p class="sub">${esc(node.textContent || '')}。订单金额以服务端报价为准，支付结果返回后自动确认。</p>
      <form data-form="payment-buy">
        <input type="hidden" name="product_type" value="${esc(node.getAttribute('data-product-type') || '')}">
        <input type="hidden" name="plan_id" value="${esc(node.getAttribute('data-plan-id') || '')}">
        <input type="hidden" name="billing_cycle" value="${esc(node.getAttribute('data-cycle') || 'month')}">
        <input type="hidden" name="addon_id" value="${esc(node.getAttribute('data-addon-id') || '')}">
        <input type="hidden" name="channel_id" value="${esc(channelId)}">
        <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit" data-submit>创建订单并支付</button></div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'payment-refresh': async (node) => {
    const orderNo = node.getAttribute('data-order') || '';
    node.disabled = true;
    try {
      const payload = await api('/api/payment/orders/' + encodeURIComponent(orderNo) + '/refresh', {
        method: 'POST', body: {},
      });
      const result = (payload.data && payload.data.result) || {};
      const order = (payload.data && payload.data.order) || {};
      const status = (PAYMENT_STATUS[order.status] || [order.status || '已刷新'])[0];
      toast(result.ok ? '订单状态已刷新：' + status : '暂未确认支付：' + (result.status || '未支付'), result.ok ? 'ok' : 'err');
      S.payment.loaded = false;
      S.payment.error = '';
      render();
    } finally { node.disabled = false; }
  },
  'fill-common-email-domains': async (node) => {
    const textarea = document.getElementById(settingId('registration.allowed_email_domains'));
    if (!textarea) return;
    textarea.value = parseDomainListInput(textarea.value + '\n' + COMMON_EMAIL_DOMAINS.join('\n')).join('\n');
    toast('已填入常用域名，点击底部保存后生效', 'ok');
  },
  'block-known-abuse-domains': async (node) => {
    const textarea = document.getElementById(settingId('registration.blocked_email_domains'));
    if (!textarea) return;
    textarea.value = parseDomainListInput(textarea.value + '\n' + KNOWN_ABUSE_EMAIL_DOMAINS.join('\n')).join('\n');
    toast('已追加恶意域名，点击底部保存后生效', 'ok');
  },
  'payment-continue': async (node) => {
    const orderNo = node.getAttribute('data-order') || '';
    if (!orderNo || node.disabled) return;
    node.disabled = true;
    try {
      const payload = await api('/api/payment/orders/' + encodeURIComponent(orderNo) + '/checkout', {
        method: 'POST', body: { want_qr: true },
      });
      const data = (payload && payload.data) || {};
      const order = data.order || {};
      const checkout = data.checkout || {};
      const status = String(order.status || 'pending');
      if (!order.order_no) order.order_no = orderNo;
      if (status !== 'pending') {
        toast('订单已关闭或已完成，请重新下单', 'err');
        S.payment.loaded = false;
        S.payment.error = '';
        await render();
        return;
      }
      if (!paymentSafeCheckoutUrl(checkout.url)) {
        toast('支付渠道未返回可用收银台，请稍后再试或重新下单', 'err');
        return;
      }
      openPaymentCheckoutModal(order, checkout);
    } catch (err) {
      toast(friendlyErrorMessage(err), 'err');
      if (err && (err.code === 'payment_provider_failed' || err.code === 'payment_provider_timeout'
        || err.code === 'payment_rate_limited' || err.code === 'payment_order_closed'
        || err.code === 'payment_order_expired' || err.code === 'payment_not_found')) {
        S.payment.loaded = false;
        S.payment.error = '';
        await render();
      }
    } finally { node.disabled = false; }
  },
  'payment-cancel': async (node) => {
    const orderNo = node.getAttribute('data-order') || '';
    if (!orderNo || node.disabled) return;
    if (!confirm('确定取消该待支付订单？若已在收银台付款，系统仍会自动确认到账，请勿重复付款。')) return;
    node.disabled = true;
    try {
      const payload = await api('/api/payment/orders/' + encodeURIComponent(orderNo) + '/cancel', {
        method: 'POST', body: {},
      });
      const data = (payload && payload.data) || {};
      if (data.cancelled === false) toast('订单当前无法取消，可能已支付或状态已变更', 'err');
      else toast('订单已取消', 'ok');
      S.payment.loaded = false;
      S.payment.error = '';
      await render();
    } catch (err) {
      toast(friendlyErrorMessage(err), 'err');
      S.payment.loaded = false;
      S.payment.error = '';
      await render();
    } finally { node.disabled = false; }
  },
  'payment-open-cashier': () => {
    const checkout = paymentCheckoutState.checkout || {};
    const url = paymentSafeCheckoutUrl(checkout.url);
    if (!url) { toast('收银台链接不可用，请重新下单或联系管理员', 'err'); return; }
    window.open(url, '_blank', 'noopener');
  },
  'payment-check-now': async (node) => {
    const order = paymentCheckoutState.order || {};
    const orderNo = order.order_no || '';
    if (!orderNo || node.disabled) return;
    node.disabled = true;
    try {
      const payload = await api('/api/payment/orders/' + encodeURIComponent(orderNo) + '/refresh', {
        method: 'POST', body: {},
      });
      const result = (payload.data && payload.data.result) || {};
      const updated = (payload.data && payload.data.order) || {};
      const status = String(updated.status || '');
      if (status === 'delivered' || status === 'paid') {
        paymentCheckoutState.order = Object.assign({}, paymentCheckoutState.order, updated);
        clearPaymentCheckoutTimers();
        paymentCheckoutState.closed = true;
        toast(status === 'delivered' ? '支付成功，权益已到账' : '支付成功，权益确认中', 'ok');
        S.payment.loaded = false;
        S.payment.error = '';
        closeModal();
        await render();
        return;
      }
      toast(result.ok ? '订单状态已刷新' : '暂未确认支付：' + (result.status || '未支付'), result.ok ? 'ok' : 'err');
      if (status && status !== 'pending') {
        paymentCheckoutState.closed = true;
        clearPaymentCheckoutTimers();
        S.payment.loaded = false;
        closeModal();
        await render();
      }
    } finally { node.disabled = false; }
  },
  'payment-refund': (node) => openPaymentRefund(node.getAttribute('data-order') || ''),
  'payment-page': (node) => { S.payment.offset = Math.max(0, (Number(node.getAttribute('data-page')) || 1) - 1) * S.payment.limit; S.payment.loaded = false; render(); },
  'payment-reload': () => {
    S.payment.error = '';
    S.payment.loaded = false;
    S.payment.offset = 0;
    render();
  },
  'admin-payment-page': (node) => { S.adminPayment.offset = Math.max(0, (Number(node.getAttribute('data-page')) || 1) - 1) * S.adminPayment.limit; render(); },
  'admin-payment-event-retry': async (node) => {
    const id = node.getAttribute('data-id') || '';
    if (!node.dataset.idempotencyKey) node.dataset.idempotencyKey = newIdempotencyKey();
    const key = node.dataset.idempotencyKey;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/payment/events/' + encodeURIComponent(id) + '/retry', {
        method: 'POST', stepUpAction: 'admin_payment_event_retry', idempotencyKey: key,
        body: { idempotency_key: key },
      });
      delete node.dataset.idempotencyKey;
      const event = (payload.data && payload.data.event) || {};
      toast('支付事件已重试：' + (event.process_status || '已处理'), 'ok');
      render();
    } catch (err) {
      delete node.dataset.idempotencyKey;
      toast(friendlyErrorMessage(err), 'err');
    } finally { node.disabled = false; }
  },
  'admin-payment-reset': () => { Object.assign(S.adminPayment, { search: '', status: '', channelId: '', limit: 20, offset: 0 }); render(); },
  'admin-payment-detail': (node) => {
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(node.getAttribute('data-id')));
    if (order) openModal(adminPaymentDetail(order));
  },
  'admin-payment-mark-refund': (node) => {
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(node.getAttribute('data-id')));
    openAdminPaymentMarkRefund(order);
  },
  'admin-payment-deliver': (node) => {
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(node.getAttribute('data-id')));
    openAdminPaymentDeliver(order);
  },
  'admin-payment-cancel-refund': (node) => {
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(node.getAttribute('data-id')));
    openAdminPaymentCancelRefund(order, node.getAttribute('data-refund-id'));
  },
  'admin-payment-channel-add': () => openAdminPaymentChannelModal(null),
  'admin-payment-channel-edit': (node) => {
    const id = node.getAttribute('data-id');
    const channel = (S.adminPayment.channels || []).find(item => String(item.id) === String(id));
    openAdminPaymentChannelModal(channel || null);
  },
  'admin-payment-channel-delete': async (node) => {
    const id = node.getAttribute('data-id') || '';
    const name = node.getAttribute('data-name') || ('#' + id);
    if (!confirm('确认删除支付通道「' + name + '」？已有历史订单的通道只能停用。')) return;
    const key = newIdempotencyKey();
    node.disabled = true;
    try {
      await api('/api/admin/payment/channels/' + encodeURIComponent(id), {
        method: 'DELETE', stepUpAction: 'admin_payment_channel_write', idempotencyKey: key,
        body: { idempotency_key: key },
      });
      toast('支付通道已删除', 'ok');
      render();
    } finally { node.disabled = false; }
  },
  'admin-payment-addon-add': () => openAdminPaymentAddonModal(),
  'admin-payment-addon-delete': async (node) => {
    const id = node.getAttribute('data-id') || '';
    const name = node.getAttribute('data-name') || id;
    if (!confirm('确认删除加量包「' + name + '」？已有历史订单的加量包只能停用。')) return;
    const key = newIdempotencyKey();
    node.disabled = true;
    try {
      await api('/api/admin/payment/catalog', {
        method: 'PUT', stepUpAction: 'admin_payment_catalog_write', idempotencyKey: key,
        body: { idempotency_key: key, delete_addon_ids: [id] },
      });
      toast('加量包已删除', 'ok');
      render();
    } finally { node.disabled = false; }
  },
  'admin-payment-reconcile': async (node) => {
    const key = newIdempotencyKey();
    node.disabled = true;
    try {
      const payload = await api('/api/admin/payment/reconcile', {
        method: 'POST', stepUpAction: 'admin_payment_reconcile', idempotencyKey: key,
        body: { idempotency_key: key },
      });
      const result = payload.data || {};
      toast('对账完成：扫描 ' + fmtInt(result.scanned || 0) + ' 笔，交付 ' + fmtInt(result.delivered || 0) + ' 笔', 'ok');
      render();
    } finally { node.disabled = false; }
  },
  'admin-payment-events-page': (node) => {
    S.adminPayment.eventsOffset = Math.max(0, (Number(node.getAttribute('data-page')) || 1) - 1) * S.adminPayment.eventsLimit;
    render();
  },
  'admin-payment-events-reset': () => {
    Object.assign(S.adminPayment, { eventsSearch: '', eventsProvider: '', eventsVerify: '', eventsProcess: '', eventsOffset: 0 });
    render();
  },
  'admin-payment-query': async (node) => {
    const id = node.getAttribute('data-id');
    const key = node.dataset.idempotencyKey || newIdempotencyKey();
    node.dataset.idempotencyKey = key;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/payment/orders/' + encodeURIComponent(id) + '/query', {
        method: 'POST', stepUpAction: 'admin_payment_query', idempotencyKey: key, body: { idempotency_key: key },
      });
      delete node.dataset.idempotencyKey;
      const results = (payload.data && payload.data.results) || [];
      toast('查单完成：' + (results.map(item => item.status || (item.ok ? '成功' : '未确认')).join('，') || '无可查询状态'), 'ok');
      render();
    } catch (err) {
      delete node.dataset.idempotencyKey;
      toast(friendlyErrorMessage(err), 'err');
    } finally { node.disabled = false; }
  },
  'admin-payment-refund': (node) => {
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(node.getAttribute('data-id')));
    openAdminPaymentRefund(order);
  },
  'admin-payment-adjust': (node) => {
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(node.getAttribute('data-id')));
    openAdminPaymentAdjust(order);
  },
  'restart-login': () => {
    S.loginChallenge = null;
    S.loginNeedsTotp = false;
    render();
  },
  'resend-login-code': async (node) => {
    if (!S.loginChallenge) { toast('登录验证码已失效，请重新登录', 'err'); return; }
    let form = null;
    try { form = node.closest ? node.closest('form') : null; } catch (err) { form = null; }
    if (!form) form = document.querySelector('[data-form="login-verify"]');
    if (!form) { toast('登录表单已失效，请刷新页面后重试', 'err'); return; }
    let data;
    try {
      data = new FormData(form);
    } catch (err) {
      toast('登录表单已失效，请刷新页面后重试', 'err');
      return;
    }
    const passwordNode = document.getElementById ? document.getElementById('login-resend-password') : null;
    const password = data.get('resend_password') || (passwordNode && passwordNode.value) || '';
    if (!password) { formError(form, '请输入密码后再重发验证码'); return; }
    node.disabled = true;
    try {
      const payload = await api('/api/auth/login/start', {
        method: 'POST',
        body: { email: S.loginChallenge.email, password: password, totp: data.get('totp') || '' },
      });
      S.loginChallenge.id = payload.data.id;
      S.loginResendUntil = Date.now() + ((payload.data.resend_after || 60) * 1000);
      if (typeof form.reset === 'function') form.reset();
      toast('验证码已重发', 'ok');
      render();
    } catch (err) { formError(form, friendlyErrorMessage(err)); node.disabled = false; }
  },
  'step-up-resend': async (node) => {
    if (!pendingStepUp) return;
    node.disabled = true;
    try {
      await sendStepUpChallenge();
      toast('验证码已重发', 'ok');
    } catch (err) {
      if (pendingStepUp && err && err.retry_after) {
        pendingStepUp.resendUntil = Date.now() + Number(err.retry_after) * 1000;
        startStepUpCountdown(pendingStepUp);
      }
      toast(friendlyErrorMessage(err), 'err');
      node.disabled = false;
    }
  },
  'home-anchor': (node) => {
    const target = document.getElementById(node.getAttribute('data-target') || '');
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  },
  announcements: async () => {
    openModal(`<h3>站点公告</h3><div id="announcement-list"><div class="home-loading" role="status">正在加载公告…</div></div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">关闭</button></div>`);
    try {
      const payload = await api('/api/public/announcements', { public: true });
      const node = $('#announcement-list');
      if (node) node.innerHTML = announcementsContent(payload.data.announcements || [], false);
    } catch (err) {
      const node = $('#announcement-list');
      if (node) node.innerHTML = announcementsContent(null, true);
    }
  },
  'account-menu': () => {
    openModal(`<h3>账户菜单</h3><p class="sub">${esc((S.me && S.me.email) || '')}</p><div class="stack">
      <button class="btn ghost" data-action="menu-go" data-href="#/account">账户</button>
      <button class="btn ghost" data-action="menu-go" data-href="#/account">API Key</button>
      <button class="btn ghost" data-action="menu-go" data-href="#/usage">用量</button>
      <button class="btn ghost" data-action="menu-go" data-href="#/account">兑换</button>
      <button class="btn danger" data-action="logout">退出登录</button>
    </div>`);
  },
  'menu-go': (node) => {
    closeModal();
    location.hash = node.getAttribute('data-href') || '#/dashboard';
  },
  'key-view': async (node) => {
    const id = node.getAttribute('data-id') || '';
    if (!id) { toast('未找到可查看的 Key', 'err'); return; }
    node.disabled = true;
    try {
      const payload = await api('/api/keys/reveal', { method: 'POST', body: { id: id } });
      const info = payload.data || {};
      document.querySelectorAll('[data-key-reveal-remaining]').forEach(el => {
        el.textContent = `今日剩余可查看 ${info.remaining} 次，上限 ${info.limit} 次/天`;
      });
      revealKey(info.api_key || '', 'API Key 明文', info);
    } catch (err) {
      toast(friendlyErrorMessage(err), 'err');
    } finally {
      node.disabled = false;
    }
  },
  logout: async () => {
    closeModal();
    try { await api('/api/auth/logout', { method: 'POST', body: {} }); } catch (err) { /* 忽略 */ }
    resetSessionState();
    location.hash = '#/login';
  },
  'session-revoke-others': async (node) => {
    if (!confirm('确定下线除当前会话外的全部登录会话吗？其他设备需要重新登录。')) return;
    node.disabled = true;
    try {
      const payload = await api('/api/auth/sessions/revoke-others', {
        method: 'POST', stepUpAction: 'session_revoke', body: {},
      });
      const revoked = payload.data && payload.data.revoked;
      toast('其他会话已下线' + (revoked === undefined ? '' : '：' + fmtInt(revoked) + ' 个'), 'ok');
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  copy: (node) => copyText(node.getAttribute('data-text') || ''),
  'copy-client-template': (node) => copyClientTemplate(node),
  'client-template-select': async (node) => {
    S.templateId = node.value;
    await render();
  },
  'client-template-model': async (node) => {
    S.templateModelId = node.value;
    await render();
  },
  'model-filter': (node) => { S.modelFilter = node.getAttribute('data-key'); render(); },
  'docs-retry': () => { S.models = null; render(); },
  'code-tab': (node) => {
    const tab = node.getAttribute('data-tab');
    document.querySelectorAll('[data-code-panel]').forEach(panel => {
      panel.hidden = panel.getAttribute('data-code-panel') !== tab;
    });
    node.parentElement.querySelectorAll('button').forEach(btn => btn.classList.remove('active'));
    node.classList.add('active');
  },
  'admin-tab': (node) => { location.hash = '#/admin/' + node.getAttribute('data-tab'); },
  'admin-search': () => {
    S.admin.q = ($('#admin-search') || {}).value || '';
    S.admin.page = 1;
    render();
  },
  'redeem-search': () => {
    S.admin.redeemQ = ($('#redeem-search') || {}).value || '';
    S.admin.redeemKind = ($('#redeem-kind') || {}).value || '';
    S.admin.redeemEnabled = ($('#redeem-enabled') || {}).value || '';
    S.admin.redeemPage = 1;
    render();
  },
  'redeem-page': (node) => {
    S.admin.redeemPage = Number(node.getAttribute('data-page')) || 1;
    render();
  },
  'redeem-toggle': async (node) => {
    const enabled = node.getAttribute('data-enabled') === 'true';
    node.disabled = true;
    try {
      await api('/api/admin/redeem-codes/' + encodeURIComponent(node.getAttribute('data-id')) + '/toggle', {
        method: 'POST', stepUpAction: 'admin_redeem_write',
        body: { enabled: enabled, idempotency_key: newIdempotencyKey() },
      });
      toast(enabled ? '兑换码已启用' : '兑换码已停用', 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'announcement-search': () => {
    S.admin.announcementQ = ($('#announcement-search') || {}).value || '';
    S.admin.announcementEnabled = ($('#announcement-enabled') || {}).value || '';
    S.admin.announcementState = ($('#announcement-state') || {}).value || '';
    S.admin.announcementPage = 1;
    render();
  },
  'announcement-page': (node) => {
    S.admin.announcementPage = Number(node.getAttribute('data-page')) || 1;
    render();
  },
  'audit-page': (node) => {
    S.admin.auditPage = Number(node.getAttribute('data-page')) || 1;
    render();
  },
  'audit-reset': () => {
    S.admin.auditFilters = {};
    S.admin.auditPage = 1;
    render();
  },
  'reload-ops': () => render(),
  'pool-create': () => openPoolEditor(null),
  'pool-edit': (node) => {
    const pool = ((S.admin.pools || {}).pools || []).find(
      item => String(item.id) === String(node.getAttribute('data-pool-id')));
    if (pool) openPoolEditor(pool);
  },
  'pool-order': (node) => {
    const row = node.closest('[data-pool-channel-row], [data-pool-member-row]');
    if (!row) return;
    const direction = Number(node.getAttribute('data-direction')) || 0;
    const sibling = direction < 0 ? row.previousElementSibling : row.nextElementSibling;
    if (!sibling) return;
    if (direction < 0) row.parentElement.insertBefore(row, sibling);
    else row.parentElement.insertBefore(sibling, row);
  },
  'channel-accounts': async (node) => {
    const channel = (S.admin.channels.channels || []).find(
      item => String(item.id) === String(node.getAttribute('data-channel-id')));
    if (!channel) return;
    openModal('<h3>账号列表</h3><div class="home-loading" role="status">正在加载账号…</div>');
    try {
      const data = await api('/api/admin/channels/' + Number(channel.id) + '/accounts').then(r => r.data);
      const modal = $('#modal-root .modal');
      if (modal) modal.innerHTML = channelAccountsContent(channel, data);
      decorateIcons($('#modal-root'));
    } catch (err) {
      const modal = $('#modal-root .modal');
      if (modal) modal.innerHTML = `<h3>账号列表</h3><p class="form-error">${esc(err.message)}</p>`;
    }
  },
  'channel-config': (node) => {
    const channel = (S.admin.channels.channels || []).find(
      item => String(item.id) === String(node.getAttribute('data-channel-id')));
    if (channel) openChannelConfig(channel);
  },
  'channel-test': async (node) => {
    const id = Number(node.getAttribute('data-channel-id'));
    if (!node.dataset.idempotencyKey) node.dataset.idempotencyKey = newIdempotencyKey();
    node.disabled = true;
    try {
      const result = await api('/api/admin/channels/' + id + '/test', { method: 'POST', stepUpAction: 'admin_channel_config',
        body: { idempotency_key: node.dataset.idempotencyKey } });
      delete node.dataset.idempotencyKey;
      if (result.data && result.data.ok === false) {
        toast('渠道测试未通过：' + (result.data.error || '账号健康状态异常'), 'err');
      } else {
        toast('渠道测试通过，缓存已刷新', 'ok');
      }
      render();
    } catch (err) {
      delete node.dataset.idempotencyKey;
      toast(friendlyErrorMessage(err), 'err');
    }
    finally { node.disabled = false; }
  },
  'channel-account-action': async (node) => {
    const action = node.getAttribute('data-action-name');
    if (action === 'group' || action === 'weight') {
      openChannelAccountForm(node.getAttribute('data-channel-id'), node.getAttribute('data-account-id'), action);
      return;
    }
    if (action === 'delete' && !confirm('确定删除该账号？此操作不可撤销。')) return;
    await runChannelAccountAction(node, action, {});
  },
  'announcement-edit': (node) => {
    const id = node.getAttribute('data-id');
    const item = (S.admin.announcements.announcements || []).find(row => String(row.id) === String(id));
    if (!item) return;
    openModal(`<h3>编辑公告</h3>
      <form data-form="announcement-update" data-id="${item.id}">
        <div class="field"><label>标题</label><input name="title" maxlength="120" value="${esc(item.title)}" required></div>
        <div class="field"><label>Markdown 内容</label><textarea name="content" rows="6" maxlength="20000" required>${esc(item.content)}</textarea></div>
        <div class="grid cols-2">
          <div class="field"><label>生效时间</label><input name="starts_at" type="datetime-local" value="${esc(fmtDateTimeInput(item.starts_at))}"></div>
          <div class="field"><label>结束时间</label><input name="ends_at" type="datetime-local" value="${esc(fmtDateTimeInput(item.ends_at))}"></div>
          <div class="field"><label class="row"><input name="pinned" type="checkbox" ${item.pinned ? 'checked' : ''}><span>置顶公告</span></label></div>
          <div class="field"><label class="row"><input name="enabled" type="checkbox" ${item.enabled ? 'checked' : ''}><span>启用公告</span></label></div>
        </div>
        <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit">保存公告</button></div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'announcement-delete': async (node) => {
    const id = node.getAttribute('data-id');
    const title = node.getAttribute('data-title') || '';
    if (!confirm('确定删除公告「' + title + '」？此操作不可撤销。')) return;
    node.disabled = true;
    try {
      await api('/api/admin/announcements/' + encodeURIComponent(id), {
        method: 'DELETE', stepUpAction: 'admin_announcement_write',
        body: { idempotency_key: newIdempotencyKey() },
      });
      toast('公告已删除', 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'admin-page': (node) => { S.admin.page = Number(node.getAttribute('data-page')) || 1; render(); },
  'recent-page': async (node) => {
    const page = Number(node.getAttribute('data-page')) || 1;
    const query = route().name === 'usage' ? usageFilterQuery(page) : 'page=' + page;
    const data = await api('/api/usage/recent?' + query).then(r => r.data);
    $('#recent-list').innerHTML = recentTable(data, false);
    const holder = $('#recent-list').parentElement;
    const old = holder.querySelector('.row');
    if (old) old.remove();
    holder.insertAdjacentHTML('beforeend', pager(data));
  },
  'usage-days': (node) => {
    S.usageDays = normalizeUsageDays(node.getAttribute('data-days'));
    render();
  },
  'usage-filter-clear': () => {
    S.usageFilters = { keyId: '', model: '' };
    render();
  },
  'resend-code': async (node) => {
    const email = node.getAttribute('data-email');
    const hint = node.querySelector('[data-resend-hint]');
    node.disabled = true;
    try {
      const payload = await api('/api/auth/register/resend', { method: 'POST', body: { email: email } });
      const wait = (payload.data && payload.data.resend_after) || 60;
      let left = wait;
      if (hint) hint.textContent = `（${left}s）`;
      const timer = setInterval(() => {
        left -= 1;
        if (hint) hint.textContent = `（${left}s）`;
        if (left <= 0) { clearInterval(timer); node.disabled = false; if (hint) hint.textContent = ''; }
      }, 1000);
      toast('验证码已重新发送', 'ok');
    } catch (err) {
      node.disabled = false;
      toast(err.message, 'err');
    }
  },
  probe: async (node) => {
    const key = ($('#probe-key') || {}).value || '';
    const out = $('[data-probe-result]');
    if (!out) return;
    if (!key.trim()) { toast('请先粘贴 API Key', 'err'); return; }
    const base = (S.me && S.me.gateway && S.me.gateway.base_url) || '';
    if (!base) {
      out.hidden = false;
      out.className = 'form-error';
      out.textContent = '尚未配置网关地址，请先由管理员在网关配置中填写用户 API 入口。';
      return;
    }
    const button = node || null;
    if (button) button.disabled = true;
    out.hidden = false;
    out.className = 'form-note';
    out.textContent = '正在请求 ' + base + '/models …';
    let controller = null;
    let timer = null;
    if (typeof AbortController === 'function') {
      try {
        controller = new AbortController();
        timer = setTimeout(() => { try { controller.abort(); } catch (err) { /* ignore */ } }, 10000);
      } catch (err) { controller = null; timer = null; }
    }
    try {
      const response = await fetch(base.replace(/\/+$/, '') + '/models', {
        headers: { 'Authorization': 'Bearer ' + key.trim() },
        credentials: 'omit',
        signal: controller ? controller.signal : undefined,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        out.className = 'form-error';
        out.textContent = '网关返回 ' + response.status + '：' +
          ((payload.error && payload.error.message) || '请检查 Key 与额度');
        return;
      }
      const count = (payload.data || []).length;
      out.className = 'form-note';
      out.textContent = `连通正常，网关当前返回 ${count} 个模型。`;
    } catch (err) {
      out.className = 'form-error';
      if (controller && controller.signal && controller.signal.aborted) {
        out.textContent = '连接网关超时（10 秒）：请检查网关地址是否可达、网络或代理是否正常后重试。';
      } else if (err && err.name === 'TypeError') {
        const crossOrigin = typeof location !== 'undefined' && location.origin
          && !base.startsWith(location.origin);
        out.textContent = '无法连接到网关：请检查网关地址、网络连通性'
          + (crossOrigin ? '，并确认站点 CSP connect-src 已包含该网关来源或改用同源地址。' : '后重试。');
      } else {
        out.textContent = '请求失败：' + (err && err.message ? err.message : '请检查网关地址与网络');
      }
    } finally {
      if (timer !== null) clearTimeout(timer);
      if (button) button.disabled = false;
    }
  },
  'key-toggle': async (node) => {
    const enabled = node.getAttribute('data-enabled') === 'true';
    node.disabled = true;
    try {
      const payload = await api('/api/keys/toggle', { method: 'POST', stepUpAction: 'key_create', body: {
        id: node.getAttribute('data-id'), enabled: enabled,
        idempotency_key: newIdempotencyKey(),
      } });
      await refreshMe();
      if (payload.data.api_key) revealKey(payload.data.api_key, '网关 Key 已重建');
      toast(enabled ? 'Key 已启用' : 'Key 已停用', 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'key-rotate': (node) => {
    const id = node.getAttribute('data-id');
    const name = node.getAttribute('data-name') || '';
    if (!confirm(`确定轮换「${name}」？旧 Key 会立刻失效。`)) return;
    openModal(`<h3>轮换 API Key</h3>
      <p class="sub">「${esc(name)}」的旧 Key 会立刻失效，新明文只显示一次。</p>
      <form data-form="key-rotate" data-id="${esc(id)}">
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn danger" type="submit">确认轮换</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'key-delete': async (node) => {
    const id = node.getAttribute('data-id');
    const name = node.getAttribute('data-name') || '';
    if (!confirm(`确定删除「${name}」？删除后无法恢复。`)) return;
    node.disabled = true;
    try {
      await api('/api/keys/delete', { method: 'POST', stepUpAction: 'key_delete', body: {
        id: id, idempotency_key: newIdempotencyKey(),
      } });
      await refreshMe();
      toast('Key 已删除', 'ok');
      render();
    } catch (err) { toast(err.message, 'err'); }
    finally { node.disabled = false; }
  },
  'provision-key': async () => {
    try {
      const payload = await api('/api/key/provision', { method: 'POST', stepUpAction: 'key_create', body: {} });
      await refreshMe();
      revealKey(payload.data.api_key);
      render();
    } catch (err) { toast(err.message, 'err'); }
  },
  'rotate-key': () => {
    openModal(`<h3>轮换 API Key</h3>
      <p class="sub">旧 Key 会立刻失效，正在使用它的客户端需要更新。请确认密码。</p>
      <form data-form="rotate">
        <div class="field"><label>当前密码</label>
          <input name="password" type="password" autocomplete="current-password" required></div>
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn danger" type="submit">确认轮换</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'totp-start': () => {
    openModal(`<h3>安全验证</h3>
      <p class="sub">绑定两步验证前需要确认当前密码${S.me.totp_enabled ? '和现有动态验证码' : ''}。</p>
      <form data-form="totp-start">
        <div class="field"><label>当前密码</label>
          <input name="password" type="password" autocomplete="current-password" required></div>
        ${S.me.totp_enabled ? '<div class="field"><label>当前动态验证码</label><input name="totp" class="code-input" inputmode="numeric" maxlength="6" required></div>' : ''}
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit">继续</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'totp-disable': () => {
    openModal(`<h3>停用两步验证</h3>
      <p class="sub">关闭后登录仍需密码和邮箱验证码，确定继续？</p>
      <form data-form="totp-disable">
        <div class="field"><label>当前密码</label>
          <input name="password" type="password" required></div>
        <div class="field"><label>当前动态验证码</label>
          <input name="totp" class="code-input" inputmode="numeric" maxlength="6" required></div>
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn danger" type="submit">关闭</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'backup-create': async (node) => {
    node.disabled = true;
    try {
      const payload = await api('/api/admin/backups', {
        method: 'POST', stepUpAction: 'admin_backup_write',
        body: { idempotency_key: newIdempotencyKey() },
      });
      toast('备份完成：' + payload.data.filename, 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'backup-download': async (node) => {
    const id = Number(node.getAttribute('data-id'));
    const fallbackName = node.getAttribute('data-filename') || ('portal-backup-' + id + '.db');
    node.disabled = true;
    try {
      const result = await api('/api/admin/backups/' + encodeURIComponent(id) + '/download', {
        method: 'GET', stepUpAction: 'admin_backup_write', responseType: 'blob', timeoutMs: 120000,
      });
      if (!result || !result.blob) throw { message: '备份下载响应无效' };
      const createUrl = typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function'
        ? URL.createObjectURL : null;
      const url = createUrl ? createUrl(result.blob) : '';
      const link = document.createElement('a');
      link.href = url;
      link.download = result.filename || fallbackName;
      if (document.body && typeof document.body.appendChild === 'function') document.body.appendChild(link);
      if (typeof link.click === 'function') link.click();
      if (document.body && typeof document.body.removeChild === 'function') document.body.removeChild(link);
      if (url && typeof URL.revokeObjectURL === 'function') {
        setTimeout(() => { try { URL.revokeObjectURL(url); } catch (err) { /* ignore */ } }, 1000);
      }
      toast('备份下载已开始', 'ok');
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'backup-cleanup': async (node) => {
    const input = $('#backup-keep');
    const keep = Number(input && input.value);
    if (!Number.isInteger(keep) || keep < 1 || keep > 100) { toast('保留份数须为 1–100', 'err'); return; }
    if (!confirm(`确定保留最新 ${keep} 份备份并删除更旧的备份吗？`)) return;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/backups/cleanup', {
        method: 'POST', stepUpAction: 'admin_backup_write',
        body: { keep: keep, idempotency_key: newIdempotencyKey() },
      });
      toast('已清理 ' + payload.data.removed + ' 份旧备份', 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'backup-delete': async (node) => {
    const id = node.getAttribute('data-id');
    const filename = node.getAttribute('data-filename') || id;
    if (!confirm(`确定永久删除备份「${filename}」吗？此操作无法撤销。`)) return;
    node.disabled = true;
    try {
      await api('/api/admin/backups/' + encodeURIComponent(id), {
        method: 'DELETE', stepUpAction: 'admin_backup_write',
        body: { idempotency_key: newIdempotencyKey() },
      });
      toast('备份已删除', 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'backup-restore': (node) => {
    const id = node.getAttribute('data-id');
    const filename = node.getAttribute('data-filename') || id;
    if (!confirm(`确定要恢复备份「${filename}」吗？当前数据库将被覆盖。`)) return;
    if (!confirm('恢复会停写并校验 SQLite 完整性。系统会先自动备份当前数据库；恢复后现有会话可能失效。继续吗？')) return;
    openModal(`<h3>恢复数据库</h3>
      <p class="sub">即将恢复 <b>${esc(filename)}</b>。请输入 <b>RESTORE</b> 完成二次确认；系统会先自动备份当前数据库。</p>
      <form data-form="backup-restore" data-id="${esc(id)}" data-idempotency-key="${newIdempotencyKey()}">
        <div class="field"><label for="backup-restore-confirm">二次确认</label>
          <input id="backup-restore-confirm" name="confirm" autocomplete="off" required placeholder="RESTORE"></div>
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn danger" type="submit" data-submit>确认恢复</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`, { dismissible: false });
  },
  'reload-backups': () => render(),
  'sync': async (node) => {
    const kind = node.getAttribute('data-kind');
    node.disabled = true;
    try {
      const payload = await api('/api/admin/sync/' + kind, {
        method: 'POST', stepUpAction: 'admin_sync_write', body: {},
      });
      if (kind === 'models') S.models = null;
      const count = payload.data && payload.data.count;
      toastSync(payload.data, '同步完成' + (count !== undefined ? '：' + count + ' 个模型' : ''));
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'sync-channels': async (node) => {
    node.disabled = true;
    try {
      const payload = await api('/api/admin/channels/sync', {
        method: 'POST', body: {idempotency_key: newIdempotencyKey()}, stepUpAction: 'admin_channel_config',
      });
      toast(payload.data.summary || '渠道控制面同步完成', payload.data.ok ? 'ok' : 'err');
      render();
    } catch (err) { toast(err.message, 'err'); }
    finally { node.disabled = false; }
  },
  'reload-health': () => render(),
  'gateway-add': () => openGatewayForm(),
  'gateway-sync-keys': async (node) => {
    const id = node.getAttribute('data-id') || '';
    const list = (S.admin.gateways || {}).gateways || [];
    const item = list.find(row => String(row.id) === String(id));
    if (!item) { toast('网关信息已变化，请刷新后重试', 'err'); return; }
    const wasEnabled = item.enabled === true || item.enabled === 1 || item.enabled === '1';
    if (!confirm('将重新下发门户托管的 Key 并更新该网关的 Key 版本。'
      + (wasEnabled ? '该网关当前启用，操作会短暂停用后重新启用。' : '') + '继续吗？')) return;
    node.disabled = true;
    try {
      if (wasEnabled) {
        await api('/api/admin/gateways/' + encodeURIComponent(id), {
          method: 'PATCH', stepUpAction: 'admin_gateway_write', body: { enabled: false },
        });
      }
      await api('/api/admin/gateways/' + encodeURIComponent(id), {
        method: 'PATCH', stepUpAction: 'admin_gateway_write', body: { enabled: true },
      });
      S.admin.gatewayStale = null;
      delete S.admin.gatewayTests[id];
      closeModal();
      toast('Key 已同步并对齐版本', 'ok');
      await render();
    } catch (err) {
      if (gatewayStaleError(err)) showGatewayStale(id, err);
      else toast(friendlyErrorMessage(err), 'err');
    } finally { node.disabled = false; }
  },
  'gateway-edit': (node) => {
    const id = node.getAttribute('data-id');
    const item = ((S.admin.gateways || {}).gateways || []).find(row => String(row.id) === String(id));
    if (item) openGatewayForm(item);
  },
  'gateway-test': async (node) => {
    const id = node.getAttribute('data-id');
    node.disabled = true;
    try {
      const result = await api('/api/admin/gateways/' + encodeURIComponent(id) + '/test',
        { method: 'POST', stepUpAction: 'admin_gateway_write' });
      S.admin.gatewayTests[id] = result.data || {};
      if (result.data && result.data.ok === false) {
        toast('网关测试未通过：' + (result.data.error || '请检查网关配置'), 'err');
      } else {
        toast('网关测试通过，Key 数量：' + ((result.data && result.data.key_count) || 0), 'ok');
      }
      await render();
    } catch (err) {
      if (gatewayStaleError(err)) showGatewayStale(id, err);
      else toast(friendlyErrorMessage(err), 'err');
    }
    finally { node.disabled = false; }
  },
  'gateway-toggle': async (node) => {
    const id = node.getAttribute('data-id');
    const list = (S.admin.gateways || {}).gateways || [];
    const item = list.find(row => String(row.id) === String(id));
    if (!item) return;
    const wasEnabled = item.enabled === true || item.enabled === 1 || item.enabled === '1';
    const enabled = !wasEnabled;
    const otherEnabled = list.some(row => String(row.id) !== String(id)
      && (row.enabled === true || row.enabled === 1 || row.enabled === '1'));
    if (!enabled && !otherEnabled) {
      toast('这是唯一启用的网关，停用后将无法同步；如需移除请直接删除该节点', 'err');
      return;
    }
    node.disabled = true;
    try {
      await api('/api/admin/gateways/' + encodeURIComponent(id),
        { method: 'PATCH', stepUpAction: 'admin_gateway_write', body: { enabled } });
      delete S.admin.gatewayTests[id];
      S.admin.gatewayStale = null;
      toast(enabled ? '网关已启用' : '网关已停用', 'ok');
      await render();
    } catch (err) {
      if (gatewayStaleError(err)) showGatewayStale(id, err);
      else toast(friendlyErrorMessage(err), 'err');
    }
    finally { node.disabled = false; }
  },
  'gateway-delete': async (node) => {
    const id = node.getAttribute('data-id');
    const list = (S.admin.gateways || {}).gateways || [];
    const item = list.find(row => String(row.id) === String(id));
    if (!item) return;
    const wasEnabled = item.enabled === true || item.enabled === 1 || item.enabled === '1';
    const last = list.length <= 1;
    const message = '确定删除网关「' + (item.name || id) + '」？\n'
      + (wasEnabled ? '该网关正在参与调度，删除后会立即停止模型同步、Key 下发与用量读取。\n' : '')
      + (last ? '这是最后一个网关，删除后门户将没有可用网关节点，直到重新添加。\n' : '')
      + '历史用量会保留，重新添加同一地址可恢复该节点。删除需要邮箱 step-up 验证。';
    if (!confirm(message)) return;
    node.disabled = true;
    try {
      const result = await api('/api/admin/gateways/' + encodeURIComponent(id),
        { method: 'DELETE', stepUpAction: 'admin_gateway_write' });
      delete S.admin.gatewayTests[id];
      S.admin.gatewayStale = null;
      const remaining = result && result.data && typeof result.data.remaining === 'number'
        ? result.data.remaining : Math.max(0, list.length - 1);
      toast(remaining > 0 ? '网关已删除，当前剩余 ' + remaining + ' 个节点' : '网关已删除，当前没有网关节点', 'ok');
      await render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'user-quota': async (node) => {
    const id = node.getAttribute('data-id');
    const quota = Number(node.getAttribute('data-quota')) || 0;
    const email = node.getAttribute('data-email');
    const plan = node.getAttribute('data-plan') || 'free';
    const concurrency = Number(node.getAttribute('data-concurrency')) || 0;
    const poolId = node.getAttribute('data-pool-id') || '';
    const users = (S.admin.users && S.admin.users.users) || [];
    const user = users.find(item => String(item.id) === String(id)) || {};
    const period = user.active_paid_period || null;
    const periodExpired = !!(period && period.expired);
    const periodLocked = !!period;
    const canRevokePeriod = !!(period && !periodExpired && Number(period.source_order_id) > 0);
    if (!S.admin.pools) S.admin.pools = await api('/api/admin/pools').then(r => r.data);
    node.disabled = true;
    try {
      const poolOptions = ((S.admin.pools.pools || []).map(pool =>
        `<option value="${Number(pool.id)}" ${String(pool.id) === poolId ? 'selected' : ''}>${esc(pool.name)}（${esc(pool.scope)}）</option>`).join(''));
      const periodNotice = period ? `<div class="notice warn mb12">
        <b>当前有活跃付费周期：</b>${esc(planLabel(period.plan_id))}${period.order_no ? ' · 订单 ' + esc(period.order_no) : ''} · 到期 ${esc(fmtTime(period.end_at))} · 月额度 ${fmtCredits(period.quota_tokens)} 积分${period.order_title ? '（' + esc(period.order_title) + '）' : ''}。
        ${periodExpired
          ? '<div class="mt8">该付费周期已到期，系统将执行到期处理；完成后方可修改套餐/额度。</div>'
          : '<div class="mt8">活跃付费周期不能直接改套餐或额度，请先处理支付周期（回收后回到 Free），再修改套餐/额度。</div>'
            + (canRevokePeriod ? `<div class="row mt8"><button class="btn danger sm" type="button" data-action="user-period" data-id="${esc(id)}">处理当前付费周期</button></div>` : '')}
      </div>` : '';
      const locked = periodLocked ? ' disabled' : '';
      openModal(`<h3>调整用户额度与档位</h3>
      <p class="sub">${esc(email)} · 额度单位积分，0 表示不限。</p>
      ${periodNotice}
      <form data-form="user-quota" data-id="${esc(id)}" data-original-quota="${esc(quota)}"
        data-original-concurrency="${esc(concurrency)}" data-original-pool="${esc(poolId)}"
        data-original-plan="${esc(plan)}">
        <div class="field"><label for="user-quota-pool">负载池覆盖</label><select id="user-quota-pool" name="pool_id">
          <option value="">继承套餐默认池</option>${poolOptions}</select>
          <span class="help">单独修改覆盖需要邮箱 step-up；有池但用户无归属或空池会停用该用户的全部 Key，完全无池才保留旧版无限制。</span></div>
        <div class="field"><label for="user-quota-limit">每月积分上限</label>
          <input id="user-quota-limit" name="quota" type="number" min="0" step="0.001" value="${esc(quota)}"${locked}>
          <span class="help" data-quota-preview>${periodLocked ? '活跃付费周期期间不可直接修改额度，请先处理支付周期' : fmtCredits(quota) + ' 积分'}</span></div>
        <div class="row mb4">
          <button class="btn ghost sm" type="button" data-action="set-quota" data-value="500"${locked}>Free 500</button>
          <button class="btn ghost sm" type="button" data-action="set-quota" data-value="4500"${locked}>Plus 4500</button>
          <button class="btn ghost sm" type="button" data-action="set-quota" data-value="10000"${locked}>Pro 10000</button>
          <button class="btn ghost sm" type="button" data-action="set-quota" data-value="50000"${locked}>Ultra 50000</button>
          <button class="btn ghost sm" type="button" data-action="set-quota" data-value="0"${locked}>不限</button>
        </div>
        <div class="field"><label for="user-quota-plan">账户档位</label>
          <select id="user-quota-plan" name="plan"${locked}>
            <option value="free" ${plan === 'free' ? 'selected' : ''}>Free（免费模型）</option>
            <option value="plus" ${plan === 'plus' ? 'selected' : ''}>Plus（低档付费模型）</option>
            <option value="pro" ${plan === 'pro' ? 'selected' : ''}>Pro（中高档模型）</option>
            <option value="ultra" ${plan === 'ultra' || plan === 'ultimate' ? 'selected' : ''}>Ultra（全部模型）</option>
          </select></div>
        <div class="field"><label for="user-quota-concurrency">并发限制</label>
          <input id="user-quota-concurrency" name="concurrency" type="number" min="0" max="1000" value="${esc(concurrency)}">
          <span class="help">0 表示不限；网关按 Key 强制限制同时在途请求。</span></div>
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit" data-submit>保存</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'user-period': (node) => {
    const id = node.getAttribute('data-id');
    const users = (S.admin.users && S.admin.users.users) || [];
    const user = users.find(item => String(item.id) === String(id));
    const period = user && user.active_paid_period;
    if (!user || !period || Number(period.source_order_id) <= 0) {
      toast('未找到可处理的活跃付费周期，请刷新后重试', 'err');
      return;
    }
    openAdminPeriodRevoke(user, period);
  },
  'set-quota': (node) => {
    const input = $('#modal-root input[name="quota"]');
    if (input) {
      input.value = node.getAttribute('data-value');
      input.dispatchEvent(new Event('input'));
    }
  },
  'user-bonus': (node) => {
    const id = node.getAttribute('data-id');
    const email = node.getAttribute('data-email');
    const bonus = Number(node.getAttribute('data-bonus')) || 0;
    if (!node.dataset.idempotencyKey) node.dataset.idempotencyKey = newIdempotencyKey();
    openModal(`<h3>调整赠送余额</h3>
      <p class="sub">${esc(email)} · 当前赠送余额 ${fmtCredits(bonus)} 积分。正数增加，负数扣减。</p>
      <form data-form="user-bonus" data-id="${id}" data-idempotency-key="${node.dataset.idempotencyKey}">
        <div class="field"><label>调整数量（积分）</label>
          <input name="amount" type="number" step="0.001" required placeholder="例如 100">
          <span class="help">保存需要邮箱 step-up 验证，并写入余额账本与审计。</span></div>
        <div class="field"><label>调整原因</label>
          <input name="reason" maxlength="200" required placeholder="例如：活动补偿 / 账务纠错"></div>
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit">确认调整</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'user-status': async (node) => {
    const id = node.getAttribute('data-id');
    const status = node.getAttribute('data-status');
    const next = status === 'active' ? 'suspended' : 'active';
    if (!confirm(`确定${next === 'suspended' ? '停用' : '启用'}这个用户？`)) return;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/users/' + encodeURIComponent(id), {
        method: 'PATCH', stepUpAction: 'admin_user_role', body: { status: next },
      });
      toastSync(payload.data, '已更新');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'user-menu': (node) => {
    const id = node.getAttribute('data-id');
    const email = node.getAttribute('data-email');
    openModal(`<h3>用户操作</h3>
      <p class="sub">${esc(email)}</p>
      <div class="stack">
        <button class="btn ghost" data-action="user-reset-password" data-id="${id}">重置密码（生成临时密码）</button>
        <button class="btn ghost" data-action="user-rotate-key" data-id="${id}">重置 API Key</button>
        <button class="btn ghost" data-action="user-role" data-id="${id}">切换管理员 / 普通用户</button>
      </div>
      <div class="modal-actions"><button class="btn ghost" data-action="close-modal">关闭</button></div>`);
  },
  'user-reset-password': async (node) => {
    const id = node.getAttribute('data-id');
    try {
      const payload = await api('/api/admin/users/' + id + '/reset-password',
        { method: 'POST', stepUpAction: 'admin_reset_password', body: {} });
      closeModal();
      openModal(`<h3>重置为临时密码</h3>
        <p class="sub">只显示这一次，请通过安全渠道交给用户；对方登录后会被要求修改。</p>
        <div class="secret-box">${esc(payload.data.temp_password)}</div>
        <div class="modal-actions">
          <button class="btn ghost" data-action="close-modal">关闭</button>
          <button class="btn" data-action="copy" data-text="${esc(payload.data.temp_password)}">复制</button>
        </div>`);
    } catch (err) { toast(err.message, 'err'); }
  },
  'user-rotate-key': async (node) => {
    const id = node.getAttribute('data-id');
    if (!confirm('重置后旧 Key 立刻失效，确定继续？')) return;
    try {
      const payload = await api('/api/admin/users/' + id + '/rotate-key',
        { method: 'POST', stepUpAction: 'key_rotate', body: {} });
      closeModal();
      revealKey(payload.data.api_key);
    } catch (err) { toast(err.message, 'err'); }
  },
  'user-role': async (node) => {
    const id = node.getAttribute('data-id');
    const list = S.admin.users ? (S.admin.users.users || []) : [];
    const user = list.find(item => String(item.id) === String(id));
    if (!user) {
      toast('用户信息已变化，请刷新后重试', 'err');
      return;
    }
    const next = user.role === 'admin' ? 'user' : 'admin';
    const label = next === 'admin' ? '管理员' : '普通用户';
    if (!confirm(`确定将该用户「${user.email || id}」设为${label}？`)) return;
    node.disabled = true;
    try {
      await api('/api/admin/users/' + encodeURIComponent(id), {
        method: 'PATCH', stepUpAction: 'admin_user_role', body: { role: next },
      });
      closeModal();
      toast('角色已更新为' + label, 'ok');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'model-select-all': (node) => {
    document.querySelectorAll('#admin-models-table .model-select').forEach((input) => {
      input.checked = node.checked;
    });
    updateModelSelectionCount();
  },
  'model-weight': (node) => {
    const id = node.getAttribute('data-id');
    const model = ((S.admin.models && S.admin.models.models) || []).find(
      item => String(item.id) === String(id));
    if (!model) return;
    openModal(`<h3>计费权重 · ${esc(model.name || model.id)}</h3>
      <p class="sub">实际计费优先按官方输入/缓存/输出积分单价折算；基础权重仅用于缺失明细或未收录模型的回退（单位：积分/千原始 Token）。保存后会同步网关配额。</p>
      <form data-form="model-weight-form" data-id="${esc(model.id)}">
        <div class="grid cols-2">
          <div class="field"><label for="model-weight">回退权重（积分/千 Token，0–1000）</label>
            <input id="model-weight" name="weight" type="number" min="0" max="1000" step="any"
              value="${Number(model.weight || 0)}" required></div>
          <div class="field"><label for="model-peak-multiplier">高峰倍率（0–10）</label>
            <input id="model-peak-multiplier" name="peak_multiplier" type="number" min="0" max="10" step="any"
              value="${Number(model.peak_multiplier || 1)}" required></div>
        </div>
        <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit" data-submit>保存</button></div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'models-weight-bulk': async (node) => {
    const form = node.closest('form');
    const data = new FormData(form);
    const all = node.getAttribute('data-scope') === 'all';
    const ids = all ? (((S.admin.models && S.admin.models.models) || []).map(model => model.id))
      : Array.from(document.querySelectorAll('#admin-models-table .model-select:checked')).map(
        input => input.getAttribute('data-id'));
    if (!ids.length) { formError(form, '请先勾选需要更新的模型'); return; }
    const changes = {};
    for (const name of ['weight', 'peak_multiplier']) {
      const value = String(data.get(name) || '').trim();
      if (value) changes[name] = Number(value);
    }
    if (!Object.keys(changes).length) { formError(form, '请至少填写基础权重或高峰倍率'); return; }
    if (!confirm(`确定更新${all ? '全部' : '所选'} ${ids.length} 个模型的计费权重？此操作需要邮箱 step-up 验证。`)) return;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/models/bulk', {
        method: 'POST', stepUpAction: 'admin_models_bulk', body: Object.assign({ model_ids: ids }, changes),
      });
      toastSync(payload.data, `已更新 ${payload.data.updated} 个模型的计费权重`);
      render();
    } catch (err) {
      formError(form, err.message || '操作失败');
      toast(err.message || '操作失败', 'err');
    } finally { node.disabled = false; }
  },
  'models-bulk': async (node) => {
    const visible = node.getAttribute('data-visible') === '1';
    if (!confirm(visible ? '确定开放全部模型？此操作需要邮箱 step-up 验证。' : '确定隐藏全部模型？用户广场将不再显示任何模型，此操作需要邮箱 step-up 验证。')) return;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/models/bulk',
        { method: 'POST', stepUpAction: 'admin_models_bulk', body: { visible: visible } });
      S.models = null;
      toastSync(payload.data, `已${visible ? '开放' : '隐藏'} ${payload.data.updated} 个模型`);
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'models-tier-bulk': async (node) => {
    const tier = node.getAttribute('data-tier');
    if (!confirm(`确定把全部模型设为 ${tierLabel(tier)}？此操作需要邮箱 step-up 验证。`)) return;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/models/bulk',
        { method: 'POST', stepUpAction: 'admin_models_bulk', body: { tier: tier } });
      S.models = null;
      toastSync(payload.data, `已更新 ${payload.data.updated} 个模型`);
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'model-tier': async (node) => {
    const id = node.getAttribute('data-id');
    const current = node.getAttribute('data-tier') || 'free';
    const currentNorm = current === 'ultimate' ? 'ultra' : current;
    const tier = nextTier(current);
    if (tier === currentNorm) { toast('已是最高档位', 'ok'); return; }
    if (tierRank(tier) < tierRank(currentNorm)) {
      if (!confirm(`确定将模型档位从 ${tierLabel(currentNorm)} 降为 ${tierLabel(tier)}？`)) return;
    }
    node.disabled = true;
    try {
      const payload = await api('/api/admin/models/' + encodeURIComponent(id),
        { method: 'PATCH', stepUpAction: 'admin_model_write', body: { tier: tier } });
      S.models = null;
      toastSync(payload.data, '模型档位已更新');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'model-toggle': async (node) => {
    const id = node.getAttribute('data-id');
    const visible = node.getAttribute('data-visible') === '1';
    node.disabled = true;
    try {
      const payload = await api('/api/admin/models/' + encodeURIComponent(id),
        { method: 'PATCH', stepUpAction: 'admin_model_write', body: { visible: !visible } });
      S.models = null;
      toastSync(payload.data, visible ? '模型已隐藏' : '模型已开放');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'model-sort': async (node) => {
    const id = node.getAttribute('data-id');
    const sort = Number(node.getAttribute('data-sort')) || 0;
    node.disabled = true;
    try {
      const payload = await api('/api/admin/models/' + encodeURIComponent(id),
        { method: 'PATCH', stepUpAction: 'admin_model_write', body: { sort: sort } });
      S.models = null;
      toastSync(payload.data, '模型顺序已更新');
      render();
    } catch (err) { toast(friendlyErrorMessage(err), 'err'); }
    finally { node.disabled = false; }
  },
  'close-modal': () => closeModal(),
  'reload': () => { location.reload(); },
};

function paymentActionIdempotencyKey(form, signature) {
  if (form.dataset.requestSignature !== signature) {
    form.dataset.requestSignature = signature;
    form.dataset.idempotencyKey = newIdempotencyKey();
  }
  if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
  return form.dataset.idempotencyKey;
}

function clearPaymentActionIdempotency(form) {
  delete form.dataset.idempotencyKey;
  delete form.dataset.requestSignature;
}

const forms = {
  'models-bulk-form': async (form) => {
    const data = new FormData(form);
    const scope = String(data.get('scope') || 'selected');
    const body = { scope: scope };
    if (scope === 'selected') {
      const ids = Array.from(document.querySelectorAll('#admin-models-table .model-select:checked'))
        .map(input => input.getAttribute('data-id')).filter(Boolean);
      if (!ids.length) throw new Error('请先勾选需要更新的模型');
      body.model_ids = ids;
    }
    const weight = String(data.get('weight') || '').trim();
    if (weight !== '') body.weight = Number(weight);
    const peak = String(data.get('peak_multiplier') || '').trim();
    if (peak !== '') body.peak_multiplier = Number(peak);
    const tier = String(data.get('tier') || '').trim();
    if (tier !== '') body.tier = tier;
    const visible = String(data.get('visible') || '').trim();
    if (visible === '1') body.visible = true;
    else if (visible === '0') body.visible = false;
    const changed = Object.keys(body).filter(key => !['scope', 'model_ids'].includes(key));
    if (!changed.length) throw new Error('请至少填写一个修改项');
    const count = scope === 'all' ? '全部' : `所选 ${body.model_ids.length} 个`;
    if (!confirm(`确定批量更新${count}模型？此操作需要邮箱 step-up 验证。`)) return;
    const payload = await api('/api/admin/models/bulk', {
      method: 'POST', stepUpAction: 'admin_models_bulk', body: body,
    });
    S.models = null;
    toastSync(payload.data, `已更新 ${payload.data.updated} 个模型`);
    render();
  },
  'model-weight-form': async (form) => {
    const data = new FormData(form);
    const weight = Number(data.get('weight'));
    const peak = Number(data.get('peak_multiplier'));
    if (!Number.isFinite(weight) || weight < 0 || weight > 1000) throw { message: '基础权重必须是 0–1000 的数字' };
    if (!Number.isFinite(peak) || peak < 0 || peak > 10) throw { message: '高峰倍率必须是 0–10 的数字' };
    const payload = await api('/api/admin/models/' + encodeURIComponent(form.getAttribute('data-id')), {
      method: 'PATCH', stepUpAction: 'admin_model_write',
      body: { weight: weight, peak_multiplier: peak },
    });
    S.models = null;
    closeModal();
    toastSync(payload.data, '模型计费权重已更新');
    render();
  },
  'payment-buy': async (form) => {
    const data = new FormData(form);
    const productType = String(data.get('product_type') || '');
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    const body = { product_type: productType, want_qr: true, idempotency_key: form.dataset.idempotencyKey };
    if (productType === 'plan') {
      body.plan_id = String(data.get('plan_id') || '');
      body.billing_cycle = String(data.get('billing_cycle') || 'month');
    } else if (productType === 'addon') body.addon_id = String(data.get('addon_id') || '');
    else throw { message: '商品类型无效' };
    const channelId = String(data.get('channel_id') || '').trim();
    if (channelId) body.channel_id = /^\d+$/.test(channelId) ? Number(channelId) : channelId;
    let payload;
    try {
      payload = await api('/api/payment/orders', { method: 'POST', body, idempotencyKey: body.idempotency_key });
    } catch (err) {
      // 非幂等冲突类错误（如 502/网络超时）保留幂等键，重试可命中原订单；同时刷新底层订单列表便于点「继续支付」恢复。
      if (err && ['idempotency_conflict', 'idempotency_in_progress'].includes(err.code)) {
        delete form.dataset.idempotencyKey;
      }
      S.payment.loaded = false;
      S.payment.error = '';
      closeModal();
      toast('订单可能已创建，请在下方订单记录点击「继续支付」恢复，避免重复下单', 'err');
      render();
      return;
    }
    delete form.dataset.idempotencyKey;
    const order = (payload.data && payload.data.order) || {};
    const checkout = (payload.data && payload.data.checkout) || {};
    if (!order.order_no) order.order_no = String(payload.data && payload.data.order_no || '');
    const zeroDelivered = Number(order.amount_cents || 0) === 0 && order.status === 'delivered';
    if (zeroDelivered || order.status === 'delivered') {
      closeModal();
      toast('权益已到账', 'ok');
      S.payment.loaded = false;
      S.payment.error = '';
      render();
      return;
    }
    if (order.status !== 'pending') {
      closeModal();
      toast('订单已关闭或已完成，请重新下单', 'err');
      S.payment.loaded = false;
      S.payment.error = '';
      render();
      return;
    }
    const safeUrl = paymentSafeCheckoutUrl(checkout.url);
    if (!safeUrl) {
      closeModal();
      toast('订单可能已创建，请在下方订单记录点击「继续支付」恢复，避免重复下单', 'err');
      S.payment.loaded = false;
      S.payment.error = '';
      render();
      return;
    }
    openPaymentCheckoutModal(order, Object.assign({}, checkout, { url: safeUrl }));
  },
  'payment-refund-request': async (form) => {
    const data = new FormData(form);
    const reason = String(data.get('reason') || '').trim();
    if (!reason) throw { message: '请填写退款原因' };
    const orderNo = form.getAttribute('data-order') || '';
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    await api('/api/payment/orders/' + encodeURIComponent(orderNo) + '/refund-request', {
      method: 'POST', body: { reason, idempotency_key: form.dataset.idempotencyKey }, idempotencyKey: form.dataset.idempotencyKey,
    });
    delete form.dataset.idempotencyKey;
    closeModal();
    toast('退款申请已提交，等待管理员审核', 'ok');
    S.payment.loaded = false;
    render();
  },
  'admin-payment-filter': (form) => {
    const data = new FormData(form);
    S.adminPayment.search = String(data.get('search') || '').trim();
    S.adminPayment.status = String(data.get('status') || '');
    S.adminPayment.channelId = String(data.get('channel_id') || '');
    S.adminPayment.offset = 0;
    render();
  },
  'admin-payment-mark-refund': async (form) => {
    const data = new FormData(form);
    const reason = String(data.get('reason') || '').trim();
    if (!reason) throw { message: '请填写退款原因' };
    const amount = Number(data.get('amount_cents'));
    const cents = Math.round(amount * 100);
    if (!Number.isFinite(amount) || amount <= 0 || Math.abs(amount * 100 - cents) > 0.00001) {
      throw { message: '退款金额必须大于 0 且最多保留两位小数' };
    }
    const id = form.getAttribute('data-id');
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(id));
    if (order && cents > paymentRefundableCents(order, true)) throw { message: '退款金额超过最大可退金额' };
    const action = String(data.get('action') || '');
    const adjustment = String(data.get('adjustment') || '').trim();
    if (action !== 'none' && !adjustment) throw { message: '请填写权益调整说明' };
    const key = form.dataset.idempotencyKey || newIdempotencyKey();
    form.dataset.idempotencyKey = key;
    const body = { idempotency_key: key, amount_cents: cents, reason, action, adjustment };
    const providerRefundNo = String(data.get('provider_refund_no') || '').trim();
    if (providerRefundNo) body.provider_refund_no = providerRefundNo;
    try {
      await api('/api/admin/payment/orders/' + encodeURIComponent(id) + '/mark-refund', {
        method: 'POST', stepUpAction: 'admin_payment_mark_refund', idempotencyKey: key, body,
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    toast('线下退款已登记并应用权益调整', 'ok');
    render();
  },
  'admin-payment-channel': async (form) => {
    const data = new FormData(form);
    const provider = String(data.get('provider') || '').trim();
    const name = String(data.get('name') || '').trim();
    if (!provider || !name) throw { message: '请填写通道类型与名称' };
    const config = {};
    const secrets = {};
    if (provider === 'alipay') {
      config.app_id = String(data.get('config.app_id') || '').trim();
      config.seller_id = String(data.get('config.seller_id') || '').trim();
      config.gateway_url = String(data.get('config.gateway_url') || '').trim();
      const privateKey = String(data.get('secrets.private_key_pem') || '');
      const publicKey = String(data.get('secrets.alipay_public_key_pem') || '');
      if (privateKey.trim()) secrets.private_key_pem = privateKey;
      if (publicKey.trim()) secrets.alipay_public_key_pem = publicKey;
    } else {
      config.base_url = String(data.get('config.base_url') || '').trim();
      config.callback_url = String(data.get('config.callback_url') || '').trim();
      const apiKey = String(data.get('secrets.api_key') || '').trim();
      if (apiKey) secrets.api_key = apiKey;
    }
    const timeoutValue = Number(data.get('config.timeout_seconds') || 15);
    if (!Number.isInteger(timeoutValue) || timeoutValue < 1 || timeoutValue > 120) {
      throw { message: '超时时间必须是 1 到 120 的整数秒' };
    }
    config.timeout_seconds = timeoutValue;
    const sort = Number(data.get('sort') || 0);
    const enabledNode = form.querySelector && form.querySelector('[name="enabled"]');
    const body = {
      provider, name, enabled: !!(enabledNode && enabledNode.checked),
      sort: Number.isFinite(sort) ? sort : 0, config, secrets,
      idempotency_key: form.dataset.idempotencyKey || newIdempotencyKey(),
    };
    form.dataset.idempotencyKey = body.idempotency_key;
    const id = form.getAttribute('data-id') || '';
    try {
      if (id) {
        await api('/api/admin/payment/channels/' + encodeURIComponent(id), {
          method: 'PATCH', stepUpAction: 'admin_payment_channel_write', idempotencyKey: body.idempotency_key, body,
        });
      } else {
        await api('/api/admin/payment/channels', {
          method: 'POST', stepUpAction: 'admin_payment_channel_write', idempotencyKey: body.idempotency_key, body,
        });
      }
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    toast('支付通道已保存', 'ok');
    render();
  },
  'admin-payment-catalog': async (form) => {
    const data = new FormData(form);
    const catalog = S.adminPayment.catalog || { plans: [], addons: [] };
    const plans = (catalog.plans || []).filter(plan => plan.plan_id !== 'free').map(plan => {
      const monthRaw = String(data.get('plan_' + plan.plan_id + '_month') || '').trim();
      const yearRaw = String(data.get('plan_' + plan.plan_id + '_year') || '').trim();
      const month = Number(monthRaw);
      const year = Number(yearRaw);
      if (!monthRaw || !yearRaw || !Number.isFinite(month) || month <= 0
          || !Number.isFinite(year) || year <= 0) {
        throw { message: plan.name + ' 价格必须填写大于 0 的金额' };
      }
      const enabledNode = form.querySelector && form.querySelector('[name="plan_' + plan.plan_id + '_enabled"]');
      return { plan_id: plan.plan_id, price_month_cents: Math.round(month * 100),
        price_year_cents: Math.round(year * 100), enabled: !!(enabledNode && enabledNode.checked) };
    });
    const addons = (catalog.addons || []).map(addon => {
      const title = String(data.get('addon_' + addon.id + '_title') || '').trim();
      const tokens = creditsToUnits(data.get('addon_' + addon.id + '_tokens'));
      const amount = Number(data.get('addon_' + addon.id + '_amount'));
      const sort = Number(data.get('addon_' + addon.id + '_sort') || 0);
      if (!title || !Number.isFinite(tokens) || tokens < 1 || !Number.isFinite(amount) || amount <= 0) {
        throw { message: '加量包「' + (addon.title || addon.id) + '」配置无效' };
      }
      const enabledNode = form.querySelector && form.querySelector('[name="addon_' + addon.id + '_enabled"]');
      return { id: addon.id, title, tokens: tokens, amount_cents: Math.round(amount * 100),
        sort: Number.isFinite(sort) ? Math.round(sort) : 0, enabled: !!(enabledNode && enabledNode.checked) };
    });
    const key = form.dataset.idempotencyKey || newIdempotencyKey();
    form.dataset.idempotencyKey = key;
    let payload;
    try {
      payload = await api('/api/admin/payment/catalog', {
        method: 'PUT', stepUpAction: 'admin_payment_catalog_write', idempotencyKey: key,
        body: { idempotency_key: key, plans, addons },
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    S.adminPayment.catalog = payload.data || catalog;
    toast('商品定价已保存', 'ok');
    render();
  },
  'admin-payment-addon-add': async (form) => {
    const data = new FormData(form);
    const id = String(data.get('id') || '').trim().toLowerCase();
    const title = String(data.get('title') || '').trim();
    const tokens = creditsToUnits(data.get('tokens'));
    const amount = Number(data.get('amount'));
    const sort = Number(data.get('sort') || 0);
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(id)) throw { message: '加量包标识只能包含小写字母、数字、下划线和短横线' };
    if (!title) throw { message: '请填写加量包标题' };
    if (!Number.isFinite(tokens) || tokens < 1 || !Number.isFinite(amount) || amount <= 0) {
      throw { message: '积分数量和售价必须为正数' };
    }
    const enabledNode = form.querySelector && form.querySelector('[name="enabled"]');
    const key = form.dataset.idempotencyKey || newIdempotencyKey();
    form.dataset.idempotencyKey = key;
    try {
      await api('/api/admin/payment/catalog', {
        method: 'PUT', stepUpAction: 'admin_payment_catalog_write', idempotencyKey: key,
        body: { idempotency_key: key, addons: [{
          id, title, tokens: tokens, amount_cents: Math.round(amount * 100),
          sort: Number.isFinite(sort) ? Math.round(sort) : 0, enabled: !!(enabledNode && enabledNode.checked),
        }] },
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    toast('加量包已创建', 'ok');
    render();
  },
  'admin-payment-events-filter': (form) => {
    const data = new FormData(form);
    S.adminPayment.eventsSearch = String(data.get('search') || '').trim();
    S.adminPayment.eventsProvider = String(data.get('provider') || '');
    S.adminPayment.eventsVerify = String(data.get('verify_status') || '');
    S.adminPayment.eventsProcess = String(data.get('process_status') || '');
    S.adminPayment.eventsOffset = 0;
    render();
  },
  'admin-payment-refund': async (form) => {
    const data = new FormData(form);
    const reason = String(data.get('reason') || '').trim();
    if (!reason) throw { message: '请填写审核原因' };
    const decision = String(data.get('decision') || 'approve');
    const amount = Number(data.get('amount_cents'));
    const cents = Math.round(amount * 100);
    if (decision === 'approve' && (!Number.isFinite(amount) || amount <= 0 || Math.abs(amount * 100 - cents) > 0.00001)) {
      throw { message: '退款金额必须大于 0 且最多保留两位小数' };
    }
    const id = form.getAttribute('data-id');
    const order = ((S.admin.payments || {}).orders || []).find(item => String(item.id) === String(id));
    if (decision === 'approve' && order && cents > paymentRefundableCents(order, true)) throw { message: '退款金额超过最大可退金额' };
    const action = String(data.get('action') || '');
    const adjustment = String(data.get('adjustment') || '').trim();
    if (decision === 'approve' && action !== 'none' && !adjustment) throw { message: '请填写权益调整说明' };
    const key = form.dataset.idempotencyKey || newIdempotencyKey();
    form.dataset.idempotencyKey = key;
    const body = { idempotency_key: key, decision, reason };
    if (decision === 'approve') Object.assign(body, { amount_cents: cents, action, adjustment });
    try {
      await api('/api/admin/payment/orders/' + encodeURIComponent(id) + '/refund', {
        method: 'POST', stepUpAction: 'admin_payment_refund', idempotencyKey: key, body,
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    toast(decision === 'reject' ? '退款申请已拒绝' : '退款已提交，请查单确认处理结果', 'ok');
    render();
  },
  'admin-payment-deliver': async (form) => {
    const data = new FormData(form);
    const reason = String(data.get('reason') || '').trim();
    if (!reason) throw { message: '请填写人工交付依据' };
    const id = form.getAttribute('data-id');
    const key = paymentActionIdempotencyKey(form, JSON.stringify({ reason }));
    const body = { reason, idempotency_key: key };
    const payload = await api('/api/admin/payment/orders/' + encodeURIComponent(id) + '/deliver', {
      method: 'POST', stepUpAction: 'admin_payment_manual_deliver', idempotencyKey: key, body,
    });
    clearPaymentActionIdempotency(form);
    closeModal();
    const result = payload.data || {};
    toastSync(result, result.already_delivered ? '订单已交付，未重复发放权益' : '人工确认交付已完成');
    render();
  },
  'admin-payment-cancel-refund': async (form) => {
    const data = new FormData(form);
    const reason = String(data.get('reason') || '').trim();
    if (!reason) throw { message: '请填写取消原因' };
    const id = form.getAttribute('data-refund-id');
    const key = paymentActionIdempotencyKey(form, JSON.stringify({ reason }));
    const body = { reason, idempotency_key: key };
    await api('/api/admin/payment/refunds/' + encodeURIComponent(id) + '/cancel', {
      method: 'POST', stepUpAction: 'admin_payment_refund_cancel', idempotencyKey: key, body,
    });
    clearPaymentActionIdempotency(form);
    closeModal();
    toast('退款已取消；订单与退款状态以刷新后的记录为准', 'ok');
    render();
  },
  'admin-payment-adjust': async (form) => {
    const data = new FormData(form);
    const action = String(data.get('action') || 'manual');
    const adjustment = String(data.get('adjustment') || '').trim();
    const quota = String(data.get('quota_monthly_tokens') || '').trim();
    const concurrency = String(data.get('concurrency_limit') || '').trim();
    if (!adjustment) throw { message: '请填写调整原因' };
    if (action === 'manual') {
      if (!quota && !concurrency) throw { message: '请至少填写月度额度或并发数' };
      if (quota && (!/^\d+(\.\d+)?$/.test(quota) || Number(quota) < 0)) throw { message: '月额度必须是非负数字' };
      if (concurrency && (!/^\d+$/.test(concurrency) || Number(concurrency) < 1)) throw { message: '并发数必须是正整数' };
    } else if (action !== 'revoke_period') {
      throw { message: '不支持的权益处理方式' };
    }
    const body = { action, adjustment, idempotency_key: form.dataset.idempotencyKey || newIdempotencyKey() };
    form.dataset.idempotencyKey = body.idempotency_key;
    if (action === 'manual') {
      if (quota) body.quota_monthly_tokens = creditsToUnits(quota);
      if (concurrency) body.concurrency_limit = Number(concurrency);
      const note = String(data.get('note') || '').trim();
      if (note) body.note = note;
    }
    const id = form.getAttribute('data-id');
    try {
      await api('/api/admin/payment/orders/' + encodeURIComponent(id) + '/adjust-entitlement', {
        method: 'POST', stepUpAction: 'admin_payment_entitlement_adjustment', idempotencyKey: body.idempotency_key, body,
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    toast(action === 'revoke_period' ? '付费周期已回收，用户已恢复 Free' : '权益调整已保存，Key 同步状态以订单为准', 'ok');
    render();
  },
  'admin-user-period-revoke': async (form) => {
    const data = new FormData(form);
    const adjustment = String(data.get('adjustment') || '').trim();
    if (!adjustment) throw { message: '请填写处理原因' };
    const orderId = form.getAttribute('data-order-id');
    if (!orderId) throw { message: '缺少关联支付订单' };
    const key = form.dataset.idempotencyKey || newIdempotencyKey();
    form.dataset.idempotencyKey = key;
    const body = { action: 'revoke_period', adjustment, idempotency_key: key };
    try {
      await api('/api/admin/payment/orders/' + encodeURIComponent(orderId) + '/adjust-entitlement', {
        method: 'POST', stepUpAction: 'admin_payment_entitlement_adjustment', idempotencyKey: key, body,
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    toast('当前付费周期已回收，用户已恢复 Free；现在可以重新修改套餐与额度', 'ok');
    render();
  },
  'usage-filter': (form) => {
    const data = new FormData(form);
    S.usageFilters = {
      keyId: String(data.get('key_id') || ''),
      model: String(data.get('model') || ''),
    };
    render();
  },
  'step-up-verify': async (form) => {
    const pending = pendingStepUp;
    if (!pending) throw { message: '验证已取消，请重新执行操作' };
    const data = new FormData(form);
    const challengeId = data.get('challenge_id');
    const code = data.get('code');
    const method = String((pending.options && pending.options.method) || 'GET').toUpperCase();
    const headers = Object.assign({}, (pending.options && pending.options.headers) || {}, {
      'X-Step-Up-Challenge-Id': challengeId, 'X-Step-Up-Code': code,
    });
    const nextOptions = Object.assign({}, pending.options, { headers: headers });
    if (method !== 'GET' && method !== 'HEAD') {
      nextOptions.body = Object.assign({}, (pending.options && pending.options.body) || {}, {
        step_up_challenge_id: challengeId, step_up_code: code,
      });
    }
    // 挑战必须在原操作请求中消费；先调用独立 verify 会使其重放时失效。
    const payload = await api(pending.path, nextOptions);
    if (pendingStepUp === pending) pendingStepUp = null;
    form.reset();
    closeModal();
    pending.resolve(payload);
  },
  'audit-filter': (form) => {
    const data = new FormData(form);
    const filters = {};
    ['action', 'user', 'ip', 'from', 'to', 'result'].forEach(key => {
      const value = String(data.get(key) || '').trim();
      if (value) filters[key] = value;
    });
    S.admin.auditFilters = filters;
    S.admin.auditPage = 1;
    render();
  },
  login: async (form) => {
    const data = new FormData(form);
    const email = String(data.get('email') || '').trim();
    const totp = data.get('totp') || '';
    const payload = await api('/api/auth/login/start', {
      method: 'POST',
      body: { email: email, password: data.get('password'), totp: totp, fingerprint: S.fingerprint },
    });
    if (payload.data && payload.data.authenticated && payload.data.user) {
      S.loginChallenge = null;
      S.loginNeedsTotp = false;
      S.me = payload.data.user;
      form.reset();
      await refreshMe();
      location.hash = '#/dashboard';
      return;
    }
    S.loginChallenge = { id: payload.data.id, email: email };
    S.loginResendUntil = Date.now() + ((payload.data.resend_after || 60) * 1000);
    form.reset();
    await render();
    const input = $('#login-code');
    if (input) input.focus();
  },
  'login-verify': async (form) => {
    const data = new FormData(form);
    if (!S.loginChallenge) throw { message: '登录挑战已失效，请重新获取验证码' };
    const payload = await api('/api/auth/login/verify', {
      method: 'POST',
      body: { id: S.loginChallenge.id, email: data.get('email'), code: data.get('code'),
              fingerprint: S.fingerprint },
    });
    S.loginChallenge = null;
    S.loginNeedsTotp = false;
    S.me = payload.data.user;
    await refreshMe();
    location.hash = '#/dashboard';
  },
  register: async (form) => {
    const data = new FormData(form);
    const payload = await api('/api/auth/register/start', {
      method: 'POST',
      body: {
        email: data.get('email'),
        password: data.get('password'),
        invite_code: data.get('invite_code') || '',
        referral_invite_code: data.get('referral_invite_code') || '',
        fingerprint: S.fingerprint,
      },
    });
    S.pendingEmail = String(data.get('email') || '').trim().toLowerCase();
    sessionStorage.setItem('wb_pending_email', S.pendingEmail);
    toast('验证码已发送，请查收邮箱', 'ok');
    location.hash = '#/verify';
  },
  verify: async (form) => {
    const data = new FormData(form);
    const email = S.pendingEmail || sessionStorage.getItem('wb_pending_email') || '';
    const payload = await api('/api/auth/register/verify', {
      method: 'POST',
      body: { email: email, code: data.get('code'), fingerprint: S.fingerprint },
    });
    S.me = payload.data.user;
    await refreshMe();
    if (payload.data.api_key) {
      revealKey(payload.data.api_key, '账户已创建，这是你的 API Key');
    } else if (payload.data.warning) {
      toast(payload.data.warning, 'err');
    }
    sessionStorage.removeItem('wb_pending_email');
    location.hash = '#/dashboard';
  },
  password: async (form) => {
    const data = new FormData(form);
    await api('/api/auth/password', {
      method: 'POST',
      body: { current: data.get('current'), new: data.get('new'), revoke_keys: formHas(data, 'revoke_keys') },
      stepUpAction: 'auth_password',
    });
    toast('密码已更新，请重新登录', 'ok');
    resetSessionState();
    location.hash = '#/login';
  },
  'announcement-create': async (form) => {
    const data = new FormData(form);
    const timestamp = (value) => {
      const text = String(value || '').trim();
      if (!text) return null;
      const parsed = new Date(text).getTime();
      return Number.isFinite(parsed) ? parsed / 1000 : null;
    };
    const body = {
      title: String(data.get('title') || '').trim(),
      content: String(data.get('content') || ''),
      pinned: data.has('pinned'), enabled: data.has('enabled'),
      starts_at: timestamp(data.get('starts_at')), ends_at: timestamp(data.get('ends_at')),
    };
    const signature = JSON.stringify(body);
    if (form.dataset.requestSignature !== signature) {
      form.dataset.requestSignature = signature;
      form.dataset.idempotencyKey = newIdempotencyKey();
    }
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    body.idempotency_key = form.dataset.idempotencyKey;
    try {
      await api('/api/admin/announcements', { method: 'POST', stepUpAction: 'admin_announcement_write', body: body });
    } catch (err) {
      if (err && ['idempotency_conflict', 'idempotency_in_progress'].includes(err.code)) rotateFormIdempotencyKey(form);
      throw err;
    }
    delete form.dataset.idempotencyKey;
    delete form.dataset.requestSignature;
    toast('公告已发布', 'ok');
    render();
  },
  'announcement-update': async (form) => {
    const data = new FormData(form);
    const timestamp = (value) => {
      const text = String(value || '').trim();
      if (!text) return null;
      const parsed = new Date(text).getTime();
      return Number.isFinite(parsed) ? parsed / 1000 : null;
    };
    const id = form.getAttribute('data-id');
    const body = {
      title: String(data.get('title') || '').trim(),
      content: String(data.get('content') || ''),
      pinned: data.has('pinned'), enabled: data.has('enabled'),
      starts_at: timestamp(data.get('starts_at')), ends_at: timestamp(data.get('ends_at')),
    };
    const signature = JSON.stringify(body);
    if (form.dataset.requestSignature !== signature) {
      form.dataset.requestSignature = signature;
      form.dataset.idempotencyKey = newIdempotencyKey();
    }
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    body.idempotency_key = form.dataset.idempotencyKey;
    try {
      await api('/api/admin/announcements/' + encodeURIComponent(id), {
        method: 'PATCH', stepUpAction: 'admin_announcement_write', body: body,
      });
    } catch (err) {
      if (err && ['idempotency_conflict', 'idempotency_in_progress'].includes(err.code)) rotateFormIdempotencyKey(form);
      throw err;
    }
    delete form.dataset.idempotencyKey;
    delete form.dataset.requestSignature;
    closeModal();
    toast('公告已更新', 'ok');
    render();
  },
  redeem: async (form) => {
    const data = new FormData(form);
    const code = String(data.get('code') || '').trim();
    if (form.dataset.requestSignature !== code) {
      form.dataset.requestSignature = code;
      form.dataset.idempotencyKey = newIdempotencyKey();
    }
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    const payload = await api('/api/redeem', { method: 'POST', body: {
      code: code,
      idempotency_key: form.dataset.idempotencyKey,
    } });
    delete form.dataset.idempotencyKey;
    delete form.dataset.requestSignature;
    await refreshMe();
    toast(payload.data.unlimited_preserved ? '兑换成功，已保留不限额度权益'
      : payload.data.replayed ? '该兑换请求已处理，额度未重复增加'
        : payload.data.sync && payload.data.sync.gateway_synced ? '兑换成功，额度已同步'
          : '兑换成功，网关配额将自动同步', 'ok');
    render();
  },
  'redeem-generate': async (form) => {
    const data = new FormData(form);
    const timestamp = (value) => {
      const text = String(value || '').trim();
      if (!text) return null;
      const parsed = new Date(text).getTime();
      return Number.isFinite(parsed) ? parsed / 1000 : null;
    };
    const body = {
      kind: data.get('kind'), count: Number(data.get('count')),
      max_uses: Number(data.get('max_uses')), amount: creditsToUnits(data.get('amount')),
      plan_id: data.get('plan_id'), note: String(data.get('note') || '').trim(),
      starts_at: timestamp(data.get('starts_at')), expires_at: timestamp(data.get('expires_at')),
      idempotency_key: form.dataset.idempotencyKey || (form.dataset.idempotencyKey = newIdempotencyKey()),
    };
    let payload;
    try {
      payload = await api('/api/admin/redeem-codes', {
        method: 'POST', stepUpAction: 'admin_redeem_write', body: body,
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    const codes = payload.data.codes || [];
    openModal(`<h3>兑换码已生成</h3><p class="sub">请复制并妥善保管；关闭后仍可在兑换码列表中查看。</p>
      <div class="secret-box break mono-sm">${esc(codes.map(item => item.code).join('\n'))}</div>
      <div class="modal-actions"><button class="btn ghost" type="button" data-action="close-modal">关闭</button>
        <button class="btn primary" type="button" data-action="copy" data-text="${esc(codes.map(item => item.code).join('\n'))}">复制全部</button></div>`);
    render();
  },
  'key-create': async (form) => {
    const data = new FormData(form);
    const name = String(data.get('name') || '').trim();
    if (form.dataset.requestSignature !== name) {
      form.dataset.requestSignature = name;
      delete form.dataset.idempotencyKey;
    }
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    const key = form.dataset.idempotencyKey;
    let payload;
    try {
      payload = await api('/api/keys/create', { method: 'POST', stepUpAction: 'key_create', body: {
        name: name,
        idempotency_key: key,
      } });
    } catch (err) {
      rotateFormIdempotencyKey(form);
      throw err;
    }
    delete form.dataset.idempotencyKey;
    delete form.dataset.requestSignature;
    closeModal();
    await refreshMe();
    if (payload.data.api_key) revealKey(payload.data.api_key, 'API Key 已创建');
    render();
  },
  'key-rotate': async (form) => {
    if (!form.dataset.idempotencyKey) form.dataset.idempotencyKey = newIdempotencyKey();
    let payload;
    try {
      payload = await api('/api/keys/rotate', { method: 'POST', stepUpAction: 'key_rotate', body: {
        id: form.getAttribute('data-id'), idempotency_key: form.dataset.idempotencyKey,
      } });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    await refreshMe();
    revealKey(payload.data.api_key, 'API Key 已轮换');
    render();
  },
  rotate: async (form) => {
    const data = new FormData(form);
    const payload = await api('/api/key/rotate', {
      method: 'POST',
      stepUpAction: 'key_rotate',
      body: { password: data.get('password') },
    });
    closeModal();
    await refreshMe();
    revealKey(payload.data.api_key);
    render();
  },
  'totp-start': async (form) => {
    const data = new FormData(form);
    const payload = await api('/api/auth/totp/start', {
      method: 'POST',
      body: { password: data.get('password'), totp: data.get('totp') || '' },
    });
    const secret = payload.data;
    openModal(`<h3>绑定两步验证</h3>
      <p class="sub">在认证器（1Password / Google Authenticator 等）里手动添加下面的密钥，
        或直接导入 URI。</p>
      <div class="secret-box">${esc(secret.secret)}</div>
      <p class="mono-sm mt10 break">${esc(secret.uri)}</p>
      <form data-form="totp-enable" class="mt14">
        <div class="field"><label>认证器里的 6 位动态码</label>
          <input name="code" class="code-input" inputmode="numeric" maxlength="6" required></div>
        <div class="modal-actions">
          <button class="btn ghost" type="button" data-action="close-modal">取消</button>
          <button class="btn primary" type="submit">确认开启</button>
        </div>
        <p class="form-error" data-error hidden></p>
      </form>`);
  },
  'totp-enable': async (form) => {
    const data = new FormData(form);
    await api('/api/auth/totp/enable', { method: 'POST', body: { code: data.get('code') } });
    closeModal();
    await refreshMe();
    toast('两步验证已开启', 'ok');
    render();
  },
  'totp-disable': async (form) => {
    const data = new FormData(form);
    await api('/api/auth/totp/disable', {
      method: 'POST', stepUpAction: 'totp_reset',
      body: { password: data.get('password'), totp: data.get('totp') || '' } });
    closeModal();
    await refreshMe();
    toast('已关闭两步验证', 'ok');
    render();
  },
  'admin-plan': async (form) => {
    const data = new FormData(form);
    const payload = await api('/api/admin/plans/' + encodeURIComponent(form.dataset.id), {
      method: 'PATCH', stepUpAction: 'admin_user_quota', body: {
        monthly_tokens: creditsToUnits(data.get('monthly_tokens')),
        daily_tokens: creditsToUnits(data.get('daily_tokens')),
        concurrency_limit: Number(data.get('concurrency_limit')),
      },
    });
    toast('套餐额度已更新', 'ok');
    render();
    return payload;
  },
  'admin-invite-settings': async (form) => {
    const data = new FormData(form);
    const payload = await api('/api/admin/invites/settings', {
      method: 'POST', stepUpAction: 'admin_invite_settings', body: {
        invite_reward_enabled: data.has('invite_reward_enabled'),
        invite_reward_tokens: creditsToUnits(data.get('invite_reward_tokens')),
        invitee_reward_tokens: creditsToUnits(data.get('invitee_reward_tokens')),
        invite_reward_expire_days: Number(data.get('invite_reward_expire_days') || 30),
      },
    });
    toast('邀请奖励设置已保存', 'ok');
    render();
    return payload;
  },
  'user-bonus': async (form) => {
    const data = new FormData(form);
    const payload = await api('/api/admin/users/' + form.getAttribute('data-id') + '/bonus', {
      method: 'POST', stepUpAction: 'admin_user_bonus', body: {
        amount: creditsToUnits(data.get('amount')),
        reason: String(data.get('reason') || '').trim(),
        idempotency_key: form.dataset.idempotencyKey,
      },
    });
    closeModal();
    toastSync(payload.data, '赠送余额已调整');
    render();
  },
  'user-quota': async (form) => {
    const id = form.getAttribute('data-id');
    const data = new FormData(form);
    const quotaNode = typeof form.querySelector === 'function' ? form.querySelector('[name="quota"]') : null;
    const planNode = typeof form.querySelector === 'function' ? form.querySelector('[name="plan"]') : null;
    const quotaLocked = !!(quotaNode && quotaNode.disabled);
    const planLocked = !!(planNode && planNode.disabled);
    const originalQuota = Number(form.getAttribute('data-original-quota')) || 0;
    const quota = quotaLocked ? originalQuota : (Number(data.get('quota')) || 0);
    const concurrency = Number(data.get('concurrency')) || 0;
    const selectedPool = String(data.get('pool_id') || '');
    const originalPool = String(form.getAttribute('data-original-pool') || '');
    const normalize = value => value === 'ultimate' ? 'ultra' : value;
    const originalPlan = normalize(String(form.getAttribute('data-original-plan') || 'free'));
    const planValue = planLocked ? originalPlan : normalize(String(data.get('plan') || 'free'));
    const body = {};
    if (!planLocked && planValue !== originalPlan) body.plan = planValue;
    if (!quotaLocked && quota !== originalQuota) {
      body.quota_monthly_tokens = creditsToUnits(quota);
    }
    if (concurrency !== (Number(form.getAttribute('data-original-concurrency')) || 0)) {
      body.concurrency_limit = concurrency;
    }
    const poolChanged = selectedPool !== originalPool;
    if (!poolChanged && !Object.keys(body).length) {
      closeModal();
      toast('没有需要保存的修改', 'ok');
      return;
    }
    if (body.quota_monthly_tokens === 0 || body.concurrency_limit === 0) {
      if (!window.confirm('0 表示不限量/不限并发，确认取消该用户的上限？')) return;
      body.confirm_unlimited = true;
    }
    let poolPayload = null;
    if (poolChanged) {
      if (!form.dataset.poolIdempotencyKey) form.dataset.poolIdempotencyKey = newIdempotencyKey();
      try {
        poolPayload = await api('/api/admin/users/' + encodeURIComponent(id) + '/pool', {
          method: 'POST', stepUpAction: 'user_pool', body: {
            pool_id: selectedPool ? Number(selectedPool) : null,
            idempotency_key: form.dataset.poolIdempotencyKey,
          },
        });
        delete form.dataset.poolIdempotencyKey;
      } catch (err) {
        delete form.dataset.poolIdempotencyKey;
        throw err;
      }
    }
    if (!Object.keys(body).length) {
      closeModal();
      if (poolPayload) toastSync(poolPayload.data, '负载池覆盖已更新并同步 Key');
      render();
      return;
    }
    let payload;
    try {
      payload = await api('/api/admin/users/' + encodeURIComponent(id), {
        method: 'PATCH',
        stepUpAction: ['quota_monthly_tokens', 'plan', 'concurrency_limit'].some(
          field => body[field] !== undefined) ? 'admin_user_quota' : undefined,
        body: body,
      });
    } catch (err) {
      if (poolPayload) {
        toast('负载池覆盖已更新并生效', 'ok');
        throw { message: '负载池覆盖已更新，但额度/档位保存失败：' + friendlyErrorMessage(err) };
      }
      throw err;
    }
    closeModal();
    if (poolPayload) toastSync(poolPayload.data, '负载池覆盖已更新并同步 Key');
    toastSync(payload.data, '额度已更新');
    render();
  },
  'backup-restore': async (form) => {
    const data = new FormData(form);
    const confirmation = String(data.get('confirm') || '').trim();
    if (confirmation !== 'RESTORE') { formError(form, '请输入 RESTORE 完成二次确认'); return; }
    setBusy(form, true);
    try {
      const payload = await api('/api/admin/backups/' + encodeURIComponent(form.dataset.id) + '/restore', {
        method: 'POST', stepUpAction: 'admin_backup_write',
        timeoutMs: 120000,
        body: { confirm: confirmation, idempotency_key: form.dataset.idempotencyKey },
      });
      const result = payload.data || {};
      const warnings = Array.isArray(result.warnings) ? result.warnings : [];
      const restartRequired = !!result.restart_required;
      closeModal();
      if (warnings.length || restartRequired) {
        const parts = [];
        if (restartRequired) parts.push('需要重启门户服务以完成恢复');
        if (warnings.length) parts.push('警告：' + warnings.join('；'));
        const detail = parts.join('；');
        toast('恢复完成但存在警告：' + detail, 'err');
        openModal(`<h3>恢复完成，请检查警告</h3>
          <p class="sub">自动备份编号 ${esc(result.auto_backup_id === undefined ? '—' : result.auto_backup_id)}</p>
          ${restartRequired ? '<div class="notice warn mb12">需要重启门户服务以完成恢复。</div>' : ''}
          ${warnings.length ? `<div class="notice bad mb12"><b>恢复警告</b><ul class="mt10">${warnings.map(item => `<li>${esc(item)}</li>`).join('')}</ul></div>` : ''}
          <div class="modal-actions"><button class="btn primary" type="button" data-action="close-modal">我知道了</button></div>`);
      } else {
        toast('恢复完成，SQLite 完整性正常；自动备份编号 ' + result.auto_backup_id, 'ok');
      }
      await refreshMe();
      render();
    } catch (err) {
      formError(form, friendlyErrorMessage(err));
      toast(friendlyErrorMessage(err), 'err');
    } finally { setBusy(form, false); }
  },
  'pool-editor': async (form) => {
    const data = new FormData(form);
    const channels = Array.from(form.querySelectorAll('[data-pool-channel-row]')).filter(
      row => row.querySelector('input[name="pool_channel_enabled"]').checked).map((row, index) => ({
        channel_id: Number(row.getAttribute('data-pool-channel-row')), priority: index + 1,
        enabled: row.querySelector('input[name="pool_channel_state"]').checked,
      }));
    const members = Array.from(form.querySelectorAll('[data-pool-member-row]')).filter(
      row => row.querySelector('input[name="pool_member_selected"]').checked).map((row, index) => ({
        account_id: Number(row.getAttribute('data-pool-member-row')), position: index,
        enabled: row.querySelector('input[name="pool_member_state"]').checked,
        weight: Number(row.querySelector('.pool-member-weight').value) || 1,
      }));
    const body = {
      name: String(data.get('name') || '').trim(), scope: data.get('scope') || 'text',
      enabled: formHas(data, 'enabled'), auto_health_enabled: formHas(data, 'auto_health_enabled'),
      failure_threshold: Number(data.get('failure_threshold')) || 5,
      recovery_threshold: Number(data.get('recovery_threshold')) || 3,
      description: String(data.get('description') || '').trim(), channels: channels, members: members,
      idempotency_key: form.dataset.idempotencyKey || (form.dataset.idempotencyKey = newIdempotencyKey()),
    };
    if (form.getAttribute('data-id')) body.id = Number(form.getAttribute('data-id'));
    let payload;
    try {
      payload = await api('/api/admin/pools', { method: 'POST', stepUpAction: 'pool_manage', body: body });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    closeModal();
    const skipped = (payload.data && payload.data.sync && payload.data.sync.skipped) || [];
    toast('负载池已保存并读回验证' + (skipped.length ? '；CodeArts 分组/权重已跳过' : ''), 'ok');
    render();
  },
  'channel-config': async (form) => {
    const data = new FormData(form);
    let config;
    let secrets = {};
    try {
      config = JSON.parse(String(data.get('config_json') || '{}'));
      const secretText = String(data.get('secret_json') || '').trim();
      if (secretText) secrets = JSON.parse(secretText);
      if (!config || typeof config !== 'object' || Array.isArray(config)
          || !secrets || typeof secrets !== 'object' || Array.isArray(secrets)) {
        throw new Error('配置与秘密必须是 JSON 对象');
      }
    } catch (err) { throw { message: 'JSON 格式无效：' + err.message }; }
    const channel = (S.admin.channels.channels || []).find(
      item => String(item.id) === String(form.getAttribute('data-channel-id')));
    if (!channel) throw { message: '渠道不存在，请刷新后重试' };
    const body = { provider: channel.provider, realm: channel.realm,
      name: String(data.get('name') || '').trim(), config: Object.assign({}, config, secrets),
      idempotency_key: form.dataset.idempotencyKey || (form.dataset.idempotencyKey = newIdempotencyKey()) };
    try {
      await api('/api/admin/channels', { method: 'POST', stepUpAction: 'admin_channel_config', body: body });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    delete form.dataset.idempotencyKey;
    form.reset();
    closeModal();
    toast('渠道配置已保存并读回确认', 'ok');
    render();
  },
  'channel-account-form': async (form) => {
    const data = new FormData(form);
    const action = form.getAttribute('data-action-name');
    const fields = action === 'weight' ? { weight: Number(data.get('weight')) }
      : { group: String(data.get('group') || '').trim() };
    try {
      await runChannelAccountAction(form, action, fields, true);
    } catch (err) {
      delete form.dataset.idempotencyKey;
      throw err;
    }
    form.reset();
    closeModal();
  },
  'gateway-editor': async (form) => {
    const data = new FormData(form);
    const id = form.getAttribute('data-id');
    const weight = Number(data.get('weight'));
    const sort = Number(data.get('sort'));
    if (!Number.isInteger(weight) || weight < 1 || weight > 1000) throw { message: '权重必须是 1 到 1000 的整数' };
    if (!Number.isInteger(sort)) throw { message: '排序必须是整数' };
    const baseUrl = String(data.get('base_url') || '').trim();
    let parsedUrl = null;
    if (typeof URL === 'function') {
      try { parsedUrl = new URL(baseUrl); } catch (err) { parsedUrl = null; }
    }
    if (parsedUrl) {
      if (!['http:', 'https:'].includes(parsedUrl.protocol) || !parsedUrl.host) {
        throw { message: '网关地址必须是 http(s) 地址，例如 https://gateway.example.com' };
      }
      if (/\/v1\/?$/i.test(parsedUrl.pathname || '')) {
        throw { message: '网关地址请填写管理面根地址，不要带 /v1' };
      }
    } else if (!/^https?:\/\/[^\s]+$/i.test(baseUrl) || /\/v1\/?$/i.test(baseUrl)) {
      throw { message: '网关地址必须是 http(s) 地址，且不要带 /v1' };
    }
    const usageDir = String(data.get('usage_dir') || '').trim();
    if (usageDir) {
      const duplicate = (((S.admin.gateways || {}).gateways) || []).some(row => {
        if (String(row.id) === String(id)) return false;
        const rowEnabled = row.enabled === true || row.enabled === 1 || row.enabled === '1';
        return rowEnabled && String(row.usage_dir || '').trim() === usageDir;
      });
      if (duplicate) throw { message: '启用中的网关不能共用同一个非空用量目录：' + usageDir };
    }
    const body = {
      name: String(data.get('name') || '').trim(),
      base_url: baseUrl,
      public_base_url: String(data.get('public_base_url') || '').trim(),
      realm: String(data.get('realm') || ''),
      weight,
      usage_dir: usageDir,
      enabled: formHas(data, 'enabled'),
      verify_tls: formHas(data, 'verify_tls'),
      sort,
      idempotency_key: form.dataset.idempotencyKey || (form.dataset.idempotencyKey = newIdempotencyKey()),
    };
    if (!body.name) throw { message: '请填写节点名称' };
    const password = String(data.get('panel_password') || '');
    if (password) body.panel_password = password;
    const key = body.idempotency_key;
    try {
      await api('/api/admin/gateways' + (id ? '/' + encodeURIComponent(id) : ''), {
        method: id ? 'PATCH' : 'POST', stepUpAction: 'admin_gateway_write',
        idempotencyKey: key, body,
      });
    } catch (err) {
      delete form.dataset.idempotencyKey;
      if (gatewayStaleError(err) && id) showGatewayStale(id, err);
      throw err;
    }
    delete form.dataset.idempotencyKey;
    if (id) delete S.admin.gatewayTests[id];
    S.admin.gatewayStale = null;
    form.reset();
    closeModal();
    toast(id ? '网关已保存' : '网关已创建', 'ok');
    await render();
  },
  'admin-settings': async (form) => {
    const data = new FormData(form);
    const payload = {};
    for (const [key, value] of data.entries()) {
      if (key === 'registration.allowed_email_domains' || key === 'registration.blocked_email_domains') {
        payload[key] = parseDomainListInput(value);
      } else {
        payload[key] = key === 'registration.default_monthly_tokens' ? creditsToUnits(value) : value;
      }
    }
    // FormData 只包含勾选的 checkbox；未勾选必须显式传 false
    form.querySelectorAll('input[type="checkbox"][data-setting-check]').forEach(cb => {
      payload[cb.name] = cb.checked;
    });
    // 邮箱验证是部署级强制策略；兼容浏览器中尚未刷新的旧表单，绝不作为运行时设置提交。
    delete payload['registration.require_email_verification'];
    await api('/api/admin/settings', { method: 'PATCH', body: payload });
    try {
      S.config = await api('/api/public/config', { public: true });
      applySiteConfig(S.config);
    } catch (err) { /* 配置回读失败不覆盖已保存结果 */ }
    toast('设置已保存并立即生效', 'ok');
    render();
  },
};

function formError(form, message) {
  if (!form || typeof form.querySelector !== 'function') return;
  const node = form.querySelector('[data-error]');
  if (!node) return;
  node.hidden = !message;
  node.textContent = message || '';
}

function setBusy(form, busy) {
  if (!form || typeof form.querySelectorAll !== 'function') return;
  const controls = [];
  const explicit = typeof form.querySelector === 'function' ? form.querySelector('[data-submit]') : null;
  if (explicit) controls.push(explicit);
  form.querySelectorAll('button[type="submit"], [data-submit]').forEach(node => {
    if (!controls.includes(node)) controls.push(node);
  });
  if (!controls.length) return;
  if (busy) {
    form.dataset.submitting = '1';
    controls.forEach(node => {
      node.dataset.busyDisabled = node.disabled ? '1' : '0';
      node.disabled = true;
    });
    if (modalOpen) modalBusy = true;
  } else {
    delete form.dataset.submitting;
    controls.forEach(node => {
      if (node.dataset.busyDisabled !== '1') node.disabled = false;
      delete node.dataset.busyDisabled;
    });
    if (modalOpen) modalBusy = false;
  }
}

/* ------------------------------------------------------------ 弹窗 */
let modalOpen = false;
let modalDismissible = true;
let modalBusy = false;
let modalOpener = null;

function modalIsDestructive(html, options) {
  if (options && (options.destructive === true || options.dismissible === false)) return true;
  return /data-form="(backup-restore|key-rotate|totp-disable|admin-payment-refund|admin-payment-mark-refund|admin-payment-deliver|admin-payment-cancel-refund)"/.test(String(html || ''));
}

function modalFocusable(modal) {
  if (!modal || typeof modal.querySelectorAll !== 'function') return [];
  const raw = modal.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
  if (!raw || typeof raw.forEach !== 'function') return [];
  const list = [];
  raw.forEach(node => {
    if (!node || node.disabled || node.hidden) return;
    if (node.getAttribute && node.getAttribute('type') === 'hidden') return;
    list.push(node);
  });
  return list;
}

function verifyStepUp(path, options, action) {
  if (pendingStepUp) {
    const previous = pendingStepUp;
    pendingStepUp = null;
    previous.reject({ code: 'step_up_cancelled', message: '已取消敏感操作验证' });
  }
  clearStepUpTimer();
  return new Promise((resolve, reject) => {
    const pending = { path: path, options: Object.assign({}, options, {
      stepUpAction: undefined, stepUpReplay: true }),
      action: action, resolve: resolve, reject: reject, challenge: null, resendUntil: 0 };
    pendingStepUp = pending;
    sendStepUpChallenge().catch(err => {
      if (pendingStepUp !== pending) return;
      pendingStepUp = null;
      clearStepUpTimer();
      toast(friendlyErrorMessage(err), 'err');
      reject(err);
    });
  });
}

function stepUpResendSeconds(pending) {
  const until = pending && pending.resendUntil ? Number(pending.resendUntil) : 0;
  return Math.max(0, Math.ceil((until - Date.now()) / 1000));
}

function startStepUpCountdown(pending) {
  clearStepUpTimer();
  if (!pending) return;
  const tick = () => {
    if (pendingStepUp !== pending) { clearStepUpTimer(); return; }
    const left = stepUpResendSeconds(pending);
    const button = document.querySelector('[data-action="step-up-resend"]');
    const hint = document.querySelector('[data-step-up-resend-hint]');
    if (hint) hint.textContent = left > 0 ? `（${left}s）` : '';
    if (button) button.disabled = left > 0;
    if (left <= 0) clearStepUpTimer();
  };
  tick();
  if (window && typeof window.setInterval === 'function') {
    stepUpTimer = window.setInterval(tick, 1000);
  }
}

async function sendStepUpChallenge() {
  const pending = pendingStepUp;
  if (!pending) return;
  const payload = await api('/api/auth/step-up/start', {
    method: 'POST', body: { action: pending.action },
  });
  if (pendingStepUp !== pending) return;
  pending.challenge = payload.data;
  pending.resendUntil = Date.now() + ((payload.data.resend_after || 60) * 1000);
  const seconds = stepUpResendSeconds(pending);
  const email = (S.me && S.me.email) || '';
  openModal(`<h3>安全验证</h3>
    <p class="sub">敏感操作需要邮箱验证码。验证码已发送至 <b>${esc(email)}</b>。验证通过后，当前会话 30 分钟内常规运营操作免重复验证；高风险操作仍需单独验证。</p>
    <form data-form="step-up-verify">
      <input type="hidden" name="challenge_id" value="${esc(payload.data.id)}">
      <div class="field"><label for="step-up-code">邮箱验证码</label>
        <input id="step-up-code" name="code" class="code-input" inputmode="numeric" maxlength="6"
               autocomplete="one-time-code" placeholder="000000" required></div>
      <div class="modal-actions">
        <button class="btn ghost" type="button" data-action="step-up-resend"
          ${seconds > 0 ? 'disabled' : ''}>重发验证码<span data-step-up-resend-hint>${seconds > 0 ? `（${seconds}s）` : ''}</span></button>
        <button class="btn primary" type="submit" data-submit>验证并继续</button>
      </div>
      <p class="form-error" data-error hidden></p>
    </form>`);
  const input = $('#step-up-code');
  if (input && typeof input.focus === 'function') input.focus();
  startStepUpCountdown(pending);
}

function openModal(html, options) {
  closePaymentCheckout();
  const root = $('#modal-root');
  if (!root) return;
  clearStepUpTimer();
  if (!modalOpen) modalOpener = (typeof document !== 'undefined' ? document.activeElement : null) || null;
  const source = String(html === null || html === undefined ? '' : html);
  let marked = source;
  let labelled = true;
  if (/<h3\b[^>]*\bid=/.test(marked)) {
    // 已有标题 id 的弹窗保留自身标题关联
  } else if (/<h3\b/.test(marked)) {
    marked = marked.replace(/<h3\b/, '<h3 id="modal-title"');
  } else {
    labelled = false;
  }
  const labelAttr = labelled ? ' aria-labelledby="modal-title"' : ' aria-label="对话框"';
  modalOpen = true;
  modalBusy = false;
  modalDismissible = !modalIsDestructive(source, options);
  root.innerHTML = `<div class="modal-backdrop">
    <div class="modal" role="dialog" aria-modal="true"${labelAttr} tabindex="-1">${marked}</div></div>`;
  decorateIcons(root);
  const modal = typeof root.querySelector === 'function' ? root.querySelector('.modal') : null;
  const focusables = modalFocusable(modal);
  const target = focusables[0] || modal;
  if (target && typeof target.focus === 'function') {
    try { target.focus(); } catch (err) { /* ignore */ }
  }
}

function closeModal() {
  clearStepUpTimer();
  closePaymentCheckout();
  if (pendingStepUp) {
    const pending = pendingStepUp;
    pendingStepUp = null;
    pending.reject({ code: 'step_up_cancelled', message: '已取消敏感操作验证' });
  }
  const root = $('#modal-root');
  if (root) root.innerHTML = '';
  const wasOpen = modalOpen;
  modalOpen = false;
  modalBusy = false;
  modalDismissible = true;
  if (wasOpen && modalOpener && typeof modalOpener.focus === 'function') {
    try { modalOpener.focus(); } catch (err) { /* ignore */ }
  }
  modalOpener = null;
}

function newIdempotencyKey() {
  if (window.crypto && typeof window.crypto.randomUUID === 'function') return window.crypto.randomUUID();
  if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
    const bytes = window.crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
  }
  return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2);
}

function revealKey(key, title, meta) {
  const sub = meta && typeof meta.remaining === 'number'
    ? `本次为今日第 ${meta.used} 次查看（今日剩余 ${meta.remaining} 次）。请妥善保管，切勿泄露给他人。`
    : '这是它唯一一次以明文出现，请立刻保存到密码管理器。丢失只能轮换。';
  openModal(`<h3>${esc(title || '你的 API Key')}</h3>
    <p class="sub">${esc(sub)}</p>
    <div class="secret-box">${esc(key)}</div>
    <div class="modal-actions">
      <button class="btn ghost" data-action="close-modal">我已保存</button>
      <button class="btn primary" data-action="copy" data-text="${esc(key)}">复制</button>
    </div>
    <p class="link-quiet mt12">下一步：打开<a href="#/docs">接入指南</a>，
      把 Base URL 与这把 Key 填进客户端。</p>`);
}

/* ------------------------------------------------------------ 事件绑定 */
document.addEventListener('click', async (event) => {
  if (event.target && event.target.tagName === 'SELECT') return;
  const backdrop = event.target.classList && event.target.classList.contains('modal-backdrop');
  if (backdrop) {
    if (modalOpen && modalDismissible && !modalBusy) closeModal();
    else if (modalOpen) toast('该操作需要明确确认，请使用弹窗内的按钮关闭', 'err');
    return;
  }
  const node = event.target.closest && event.target.closest('[data-action]');
  if (!node) return;
  const action = node.getAttribute('data-action');
  const handler = actions[action];
  if (!handler) return;
  event.preventDefault();
  try {
    await handler(node, event);
  } catch (err) {
    toast(friendlyErrorMessage(err), 'err');
  }
});

function updateModelSelectionCount() {
  const count = document.querySelectorAll('#admin-models-table .model-select:checked').length;
  const total = document.querySelectorAll('#admin-models-table .model-select').length;
  const label = document.querySelector('[data-model-selection-count]');
  if (label) label.textContent = `已选 ${count} / ${total} 个`;
  const all = document.querySelector('#admin-models-table .model-select-all');
  if (all) {
    all.checked = total > 0 && count === total;
    all.indeterminate = count > 0 && count < total;
  }
}

document.addEventListener('change', async (event) => {
  const node = event.target;
  if (!node) return;
  if (node.id === 'admin-channel-provider') {
    syncPaymentChannelProviderFields(node.value);
    return;
  }
  if (node.classList && node.classList.contains('model-select-all')) {
    actions['model-select-all'](node);
    return;
  }
  if (node.classList && node.classList.contains('model-select')) {
    updateModelSelectionCount();
    return;
  }
  const action = node.getAttribute && node.getAttribute('data-action');
  if (!['client-template-model', 'client-template-select'].includes(action)) return;
  const handler = actions[action];
  if (!handler) return;
  try {
    await handler(node, event);
  } catch (err) {
    toast(friendlyErrorMessage(err), 'err');
  }
});

document.addEventListener('submit', async (event) => {
  const form = event.target;
  const name = form.getAttribute('data-form');
  if (!name) return;
  event.preventDefault();
  const handler = forms[name];
  if (!handler) return;
  if (form.dataset && form.dataset.submitting === '1') return;
  formError(form, '');
  setBusy(form, true);
  try {
    await handler(form);
  } catch (err) {
    const message = friendlyErrorMessage(err);
    formError(form, message);
    if (err && err.code === 'totp_required') {
      S.loginNeedsTotp = true;
      const field = $('#totp-field');
      if (field) { field.hidden = false; const input = $('#totp'); if (input && input.focus) input.focus(); }
      formError(form, '请输入认证器里的动态验证码');
    }
  } finally {
    setBusy(form, false);
  }
});

document.addEventListener('input', (event) => {
  const node = event.target;
  if (!node) return;
  if (node.closest && node.closest('form[data-form="channel-config"], form[data-form="channel-account-form"], form[data-form="pool-editor"]')) {
    delete node.closest('form').dataset.idempotencyKey;
  }
  if (node.id === 'model-search') {
    if (event.isComposing || node.dataset && node.dataset.composing === '1') return;
    S.modelQuery = node.value;
    window.clearTimeout(S._searchTimer);
    S._searchTimer = window.setTimeout(() => {
      const input = byId('model-search');
      if (input && input.dataset && input.dataset.composing === '1') return;
      updateModelResults();
    }, 180);
  }
  if (node.name === 'quota' && node.closest && node.closest('#modal-root')) {
    const preview = $('[data-quota-preview]');
    if (preview) preview.textContent = fmtCredits(Number(node.value) || 0) + (Number(node.value) ? ' 积分' : '（不限）');
  }
});

document.addEventListener('compositionstart', (event) => {
  const node = event.target;
  if (node && node.id === 'model-search' && node.dataset) node.dataset.composing = '1';
});

document.addEventListener('compositionend', (event) => {
  const node = event.target;
  if (!node || node.id !== 'model-search') return;
  if (node.dataset) node.dataset.composing = '0';
  S.modelQuery = node.value;
  window.clearTimeout(S._searchTimer);
  S._searchTimer = window.setTimeout(() => updateModelResults(), 0);
});

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && modalOpen) {
    if (modalDismissible && !modalBusy) closeModal();
    else toast('该操作需要明确确认，请使用弹窗内的按钮关闭', 'err');
    return;
  }
  if (event.key === 'Tab' && modalOpen) {
    const root = $('#modal-root');
    const modal = root && typeof root.querySelector === 'function' ? root.querySelector('.modal') : null;
    const items = modalFocusable(modal);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    if (event.shiftKey) {
      if (active === first || !modal || (typeof modal.contains === 'function' && !modal.contains(active))) {
        event.preventDefault();
        if (last && last.focus) last.focus();
      }
    } else if (active === last || !modal || (typeof modal.contains === 'function' && !modal.contains(active))) {
      event.preventDefault();
      if (first && first.focus) first.focus();
    }
    return;
  }
  if (event.key === 'Enter' && event.target && event.target.id === 'admin-search') {
    S.admin.q = event.target.value;
    S.admin.page = 1;
    render();
  }
});

/* ------------------------------------------------------------ 支付返回 */
function paymentReturnOrder() {
  const orderNo = new URLSearchParams(location.search).get('payment-return');
  return orderNo && /^[A-Za-z0-9_-]{1,64}$/.test(orderNo) ? orderNo : '';
}

function paymentResultCard(order, orderNo) {
  const status = order && order.status ? order.status : 'pending';
  const labels = {
    delivered: '支付成功，权益已交付', closed: '订单已关闭', refunding: '退款处理中',
    refunded: '订单已退款', failed: '支付失败', pending: '支付结果确认中', paid: '支付结果确认中',
  };
  const amount = order && order.amount_cents !== undefined && order.amount_cents !== null
    ? '¥' + paymentYuan(order.amount_cents) : '—';
  const syncLabels = { pending: '；Key 同步待完成', failed: '；Key 同步失败，请联系管理员处理' };
  const keySync = order && order.key_sync_status ? String(order.key_sync_status) : '';
  const sync = syncLabels[keySync] || '';
  return `<section class="card" data-payment-return="${esc(orderNo)}">
    <div class="card-title"><h2>支付结果</h2></div>
    <p class="sub">${esc(labels[status] || '支付结果确认中')}${esc(sync)}</p>
    <p class="sub">订单号：${esc(orderNo)}　实付：${esc(amount)}</p>
  </section>`;
}

function removePaymentReturnParam() {
  try {
    const params = new URLSearchParams(location.search || '');
    if (!params.has('payment-return')) return;
    params.delete('payment-return');
    const query = params.toString();
    if (typeof history !== 'undefined' && typeof history.replaceState === 'function') {
      history.replaceState(null, '', (location.pathname || '/') + (query ? '?' + query : '') + (location.hash || ''));
    }
  } catch (err) { /* ignore */ }
}

async function startPaymentReturn() {
  const orderNo = paymentReturnOrder();
  if (!orderNo) return;
  if (S.paymentReturnDone === orderNo) {
    removePaymentReturnParam();
    return;
  }
  const generation = (S.paymentReturnGeneration || 0) + 1;
  S.paymentReturnGeneration = generation;
  let host = $('#payment-return');
  if (!host) {
    host = document.createElement('div');
    host.id = 'payment-return';
    const app = $('#app');
    if (app) app.prepend(host);
  }
  host.innerHTML = paymentResultCard(null, orderNo);
  for (let attempt = 0; attempt < 15; attempt += 1) {
    if (S.paymentReturnGeneration !== generation) return;
    try {
      const payload = await api('/api/payment/orders/' + encodeURIComponent(orderNo), { silent: true });
      const order = payload.data || {};
      host.innerHTML = paymentResultCard(order, orderNo);
      if (['delivered', 'closed', 'refunding', 'refunded', 'failed'].includes(order.status)) {
        S.paymentReturnDone = orderNo;
        removePaymentReturnParam();
        return;
      }
    } catch (err) {
      host.innerHTML = paymentResultCard(null, orderNo) +
        `<p class="notice">${err.status === 401 ? '请先登录后查看支付结果。' : '暂时无法确认支付结果，请稍后刷新订单。'}</p>`;
      S.paymentReturnDone = orderNo;
      removePaymentReturnParam();
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
  S.paymentReturnDone = orderNo;
  host.innerHTML = paymentResultCard(null, orderNo) + '<p class="notice">支付结果仍在确认中，请稍后查看订单。</p>';
  removePaymentReturnParam();
}

/* ------------------------------------------------------------ 启动 */
(async function boot() {
  try {
    const payload = await api('/api/public/config', { public: true });
    S.config = payload;
  } catch (err) {
    S.config = { site_name: '饕鬄API', password_min_length: 10 };
  }
  applySiteConfig(S.config);
  S.fingerprint = await collectFingerprint();
  await refreshMe();
  if (!location.hash) location.hash = '#/home';
  window.addEventListener('hashchange', async () => {
    closeModal();
    await render();
    await startPaymentReturn();
  });
  await render();
  await startPaymentReturn();
})();
