'use strict';

/* 多网关管理 UI：仅生成 HTML，由调用方负责请求、事件绑定与 DOM 更新。
   依赖 app.js 的全局 esc / fmtTime / icon；请在 app.js 之后加载。 */
(function () {
  function escapeValue(value) {
    return esc(value === null || value === undefined ? '' : value);
  }

  function enabled(value) {
    return value === true || value === 1 || value === '1';
  }

  function truthyTls(value) {
    if (value === undefined || value === null || value === '') return true;
    if (value === false || value === 0) return false;
    if (value === '0' || value === 'false') return false;
    return true;
  }

  function healthState(gateway) {
    let value;
    if (Object.prototype.hasOwnProperty.call(gateway, 'ok')) value = gateway.ok;
    else if (Object.prototype.hasOwnProperty.call(gateway, 'healthy')) value = gateway.healthy;
    else value = gateway.last_health_ok;
    if (value === null || value === undefined || value === '') return 'unknown';
    return enabled(value) ? 'ok' : 'bad';
  }

  function healthBadge(gateway) {
    const state = healthState(gateway);
    if (state === 'unknown') return '<span class="badge gray">未探测</span>';
    if (state === 'ok') return '<span class="badge green">在线</span>';
    return '<span class="badge red">不可达</span>';
  }

  function nodeCard(gateway) {
    const item = gateway && typeof gateway === 'object' ? gateway : {};
    const id = escapeValue(item.id);
    const isEnabled = enabled(item.enabled);
    const passwordSet = enabled(item.panel_password_set);
    const tlsOn = truthyTls(item.verify_tls);
    const checkedAt = item.last_health_at ? fmtTime(item.last_health_at) : '未探测';
    const error = item.last_error || item.error || '';
    const state = healthState(item);
    const external = /^https:\/\//i.test(String(item.base_url || ''));
    return `<article class="gw-node${isEnabled ? '' : ' is-off'}" data-gateway-id="${id}">
      <header class="gw-node-head">
        <span class="gw-signal ${state}" aria-hidden="true"></span>
        <div class="gw-node-title">
          <h3>${escapeValue(item.name || '未命名网关')}</h3>
          <span class="mono-sm">节点 #${id}</span>
        </div>
        <div class="gw-node-tags">
          <span class="badge ${isEnabled ? 'green' : 'gray'}">${isEnabled ? '参与调度' : '已停用'}</span>
          <span class="badge ${tlsOn ? 'blue' : 'amber'}" title="${tlsOn ? '按系统信任链校验证书' : '跳过 TLS 证书校验，仅适用于自签证书'}">${tlsOn ? 'TLS 校验' : '跳过 TLS 校验'}</span>
          <span class="badge ${passwordSet ? 'blue' : 'gray'}">${passwordSet ? '口令已存' : '口令未设'}</span>
        </div>
      </header>
      <dl class="gw-facts">
        <div><dt>网关地址</dt><dd class="mono-sm">${escapeValue(item.base_url || '—')}${external ? ' <span class="gw-flag">HTTPS</span>' : ''}</dd></div>
        <div><dt>用户 API 入口</dt><dd class="mono-sm">${escapeValue(item.public_base_url || '未填写（沿用站点入口）')}</dd></div>
        <div class="gw-facts-inline">
          <span><dt>权重</dt><dd>${escapeValue(item.weight)}</dd></span>
          <span><dt>区域</dt><dd>${escapeValue(item.realm || '默认')}</dd></span>
          <span><dt>排序</dt><dd>${escapeValue(item.sort)}</dd></span>
          <span><dt>最近探测</dt><dd>${escapeValue(checkedAt)}</dd></span>
        </div>
      </dl>
      <div class="gw-node-health">${healthBadge(item)}
        ${error ? `<span class="gw-error">${escapeValue(error)}</span>` : '<span class="hint">管理面健康接口与 Key 列表检查</span>'}</div>
      <div class="gw-node-actions">
        <button class="btn sm" type="button" data-action="gateway-edit" data-id="${id}">编辑</button>
        <button class="btn sm" type="button" data-action="gateway-test" data-id="${id}">测试连通</button>
        <button class="btn ghost sm" type="button" data-action="gateway-toggle" data-id="${id}">${isEnabled ? '停用' : '启用'}</button>
        <span class="spacer"></span>
        <button class="btn danger sm" type="button" data-action="gateway-delete" data-id="${id}"
                title="删除该网关（启用中也可直接删除，删除后可在下方重新添加同一地址恢复）">删除</button>
      </div>
    </article>`;
  }

  function renderGatewaysCard(gateways) {
    const rows = Array.isArray(gateways) ? gateways : [];
    const active = rows.filter(function (item) { return item && enabled(item.enabled); }).length;
    const body = rows.map(nodeCard).join('');

    return `<section class="gw-board" aria-label="多网关节点">
      <div class="gw-board-head">
        <div>
          <h2>多网关节点</h2>
          <p class="hint">共 ${rows.length} 个节点，其中 ${active} 个参与调度。网关地址支持公网域名、HTTPS 与局域网地址；删除会立即把节点移出调度。</p>
        </div>
        <button class="btn primary sm" type="button" data-action="gateway-add">新增网关</button>
      </div>
      ${rows.length ? `<div class="gw-grid">${body}</div>`
        : `<div class="gw-empty"><b>当前没有网关节点</b>
            <p>门户仍可登录与查看历史数据，但在添加网关之前不会同步模型目录、下发 Key 或读取用量。</p>
            <button class="btn primary sm" type="button" data-action="gateway-add">添加第一个网关</button></div>`}
    </section>`;
  }

  function gatewayFormHtml(gateway) {
    const item = gateway && typeof gateway === 'object' ? gateway : {};
    const isEdit = Boolean(item.id);
    const prefix = `gateway-${isEdit ? escapeValue(item.id) : 'new'}`;
    const realm = String(item.realm || '');
    const weight = item.weight === null || item.weight === undefined || item.weight === '' ? 1 : item.weight;
    const sort = item.sort === null || item.sort === undefined || item.sort === '' ? 0 : item.sort;
    const tlsOn = truthyTls(item.verify_tls);
    const passwordHint = isEdit
      ? '留空表示不修改现有管理面板口令；口令不会回显。'
      : '用于访问网关管理面板，保存后不会回显。';

    return `<form class="gw-form" data-form="gateway-editor" data-id="${escapeValue(item.id)}" novalidate>
      <p class="form-section">连接信息</p>
      <div class="form-grid">
        <div class="field">
          <label for="${prefix}-name">节点名称</label>
          <input id="${prefix}-name" name="name" maxlength="60" required value="${escapeValue(item.name)}"
                 placeholder="例如：华东生产网关" autocomplete="off">
        </div>
        <div class="field">
          <label for="${prefix}-realm">区域 / Realm</label>
          <select id="${prefix}-realm" name="realm">
            <option value=""${realm === '' ? ' selected' : ''}>默认</option>
            <option value="intl"${realm === 'intl' ? ' selected' : ''}>国际站</option>
            <option value="cn"${realm === 'cn' ? ' selected' : ''}>国内站</option>
            <option value="codearts"${realm === 'codearts' ? ' selected' : ''}>CodeArts</option>
          </select>
        </div>
        <div class="field span-2">
          <label for="${prefix}-base-url">网关地址</label>
          <input id="${prefix}-base-url" name="base_url" type="url" required value="${escapeValue(item.base_url)}"
                 placeholder="https://gateway.example.com 或 http://127.0.0.1:8788" autocomplete="off">
          <span class="help">支持公网域名、HTTPS 与局域网地址，外部网关与本机网关同样可连接、测试并下发 Key。填写网关管理面的根地址，不要带 <code>/v1</code>。</span>
        </div>
        <div class="field span-2">
          <label for="${prefix}-public-base-url">用户 API 入口（选填）</label>
          <input id="${prefix}-public-base-url" name="public_base_url" type="url" value="${escapeValue(item.public_base_url)}"
                 placeholder="https://api.example.com/v1" autocomplete="off">
          <span class="help">仅作为节点备注展示，不改变用户实际调用的 API 入口。</span>
        </div>
        <div class="field span-2">
          <label for="${prefix}-panel-password">管理面板口令</label>
          <input id="${prefix}-panel-password" name="panel_password" type="password" autocomplete="new-password"
                 placeholder="${isEdit ? '留空不修改' : '输入管理面板口令'}">
          <span class="help">${passwordHint}</span>
        </div>
      </div>

      <p class="form-section">传输安全</p>
      <div class="check-field">
        <label class="check-line" for="${prefix}-verify-tls">
          <input id="${prefix}-verify-tls" name="verify_tls" type="checkbox"${tlsOn ? ' checked' : ''}>
          <span><b>校验 HTTPS 证书</b><small>关闭后跳过 TLS 证书校验，仅建议用于使用自签证书的外部网关；该设置只对当前节点生效。</small></span>
        </label>
      </div>

      <p class="form-section">调度与用量</p>
      <div class="form-grid">
        <div class="field">
          <label for="${prefix}-weight">负载权重</label>
          <input id="${prefix}-weight" name="weight" type="number" min="1" max="1000" step="1" required
                 value="${escapeValue(weight)}">
          <span class="help">1 到 1000 的整数，供前置负载均衡参考。</span>
        </div>
        <div class="field">
          <label for="${prefix}-sort">展示顺序</label>
          <input id="${prefix}-sort" name="sort" type="number" step="1" value="${escapeValue(sort)}">
          <span class="help">整数，数值越小越靠前。</span>
        </div>
        <div class="field span-2">
          <label for="${prefix}-usage-dir">用量目录</label>
          <input id="${prefix}-usage-dir" name="usage_dir" value="${escapeValue(item.usage_dir)}"
                 placeholder="./usage" autocomplete="off">
          <span class="help">启用中的网关不能共用同一个非空用量目录；留空使用站点默认值。</span>
        </div>
      </div>
      <div class="check-field">
        <label class="check-line" for="${prefix}-enabled">
          <input id="${prefix}-enabled" name="enabled" type="checkbox"${item.enabled === undefined || enabled(item.enabled) ? ' checked' : ''}>
          <span><b>启用该节点</b><small>启用后参与模型目录同步、Key 下发与用量读取。</small></span>
        </label>
      </div>
      <div class="modal-actions">
        <button class="btn ghost" type="button" data-action="close-modal">取消</button>
        <button class="btn primary" type="submit" data-submit>${isEdit ? '保存网关连接' : '创建网关连接'}</button>
      </div>
      <p class="form-error" data-error hidden></p>
    </form>`;
  }

  window.GatewayAdmin = {
    renderGatewaysCard: renderGatewaysCard,
    gatewayFormHtml: gatewayFormHtml,
  };
})();
