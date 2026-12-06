const state = {
  token: localStorage.getItem('ab_token') || '',
  search: '',
  ruleFormat: localStorage.getItem('ab_rule_format') || 'list',
  ruleText: '',
};

const eventLabels = {
  added: { text: 'Added', cls: 'ev-added' },
  direct_ok: { text: 'DIRECT OK', cls: 'ev-direct_ok' },
  both_failed: { text: 'Unreachable', cls: 'ev-both_failed' },
  ignored: { text: 'Ignored', cls: 'ev-ignored' },
  removed: { text: 'Removed', cls: 'ev-removed' },
  reload_err: { text: 'Reload Error', cls: 'ev-reload_err' },
};

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('ab_theme', theme);
  const sun = document.getElementById('theme-icon-sun');
  const moon = document.getElementById('theme-icon-moon');
  if (sun && moon) {
    sun.classList.toggle('hidden', theme !== 'light');
    moon.classList.toggle('hidden', theme === 'light');
  }
}

applyTheme(localStorage.getItem('ab_theme') || 'dark');

function showToast(message, kind = 'ok') {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast toast-${kind}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 3200);
}

async function apiFetch(url, options = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
  if (state.token) {
    headers['Authorization'] = `Bearer ${state.token}`;
  }
  const resp = await fetch(url, Object.assign({}, options, { headers }));
  if (resp.status === 401) {
    const tok = window.prompt('Enter web.auth_token to access the API:');
    if (tok !== null) {
      state.token = tok.trim();
      localStorage.setItem('ab_token', state.token);
      return apiFetch(url, options);
    }
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data;
}

async function fetchRuleText(format) {
  const endpoint = format === 'yaml' ? '/provider/autobypass.yaml' : '/provider/autobypass.list';
  const resp = await fetch(endpoint);
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return resp.text();
}

function escapeHTML(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

async function refreshRulesPreview() {
  try {
    const text = await fetchRuleText(state.ruleFormat);
    state.ruleText = text;
    document.getElementById('rule-preview').textContent = text;
    const ruleLines = text
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#') && l !== 'payload:' && l !== 'payload: []');
    document.getElementById('rule-count-pill').textContent = ruleLines.length;
  } catch (err) {
    document.getElementById('rule-preview').textContent = `Failed to load rules: ${err.message}`;
  }
}

async function refreshAll() {
  try {
    const [statusData, domainsData] = await Promise.all([
      apiFetch('/api/status'),
      apiFetch(`/api/domains?q=${encodeURIComponent(state.search)}`),
      refreshRulesPreview(),
    ]);
    renderStatus(statusData);
    renderDomains(domainsData.domains || []);
    renderIgnored(domainsData.ignored || []);
  } catch (err) {
    const badge = document.getElementById('mihomo-badge');
    badge.className = 'status-pill status-err';
    badge.querySelector('.status-text').textContent = `API Error: ${err.message}`;
  }
}

function renderStatus(data) {
  const rt = data.runtime || {};
  const badge = document.getElementById('mihomo-badge');
  const badgeText = badge.querySelector('.status-text');
  if (rt.mihomo_connected) {
    badge.className = 'status-pill status-ok';
    badgeText.textContent = `Mihomo ${rt.mihomo_version || 'OK'} · ${rt.rule_provider || 'autobypass'}`;
  } else {
    badge.className = 'status-pill status-err';
    badgeText.textContent = `Disconnected from Mihomo${rt.mihomo_error ? ': ' + rt.mihomo_error : ''}`;
  }

  document.getElementById('stat-bypass').textContent = rt.bypass_count ?? 0;
  document.getElementById('stat-ignored').textContent = rt.ignored_count ?? 0;
  document.getElementById('stat-group').textContent = rt.proxy_group || 'auto';
  document.getElementById('stat-cache').textContent = `${rt.direct_ok_count ?? 0} / ${rt.cooldown_count ?? 0}`;

  const eventsEl = document.getElementById('events-list');
  const events = data.events || [];
  if (events.length === 0) {
    eventsEl.innerHTML = '<li class="empty-state">No events yet</li>';
  } else {
    eventsEl.innerHTML = events.slice(0, 30).map((ev) => {
      const meta = eventLabels[ev.kind] || { text: ev.kind, cls: 'badge-soft' };
      return `
        <li class="timeline-item">
          <div class="timeline-meta">
            <span class="event-time">${escapeHTML(formatTime(ev.time))}</span>
            <span class="event-badge ${meta.cls}">${escapeHTML(meta.text)}</span>
            ${ev.domain ? `<span class="event-domain">${escapeHTML(ev.domain)}</span>` : ''}
          </div>
          <div class="event-msg">${escapeHTML(ev.message)}</div>
        </li>
      `;
    }).join('');
  }
}

function renderDomains(list) {
  document.getElementById('domains-count-pill').textContent = list.length;
  const tbody = document.getElementById('domains-tbody');
  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No bypassed domains yet</td></tr>';
    return;
  }
  tbody.innerHTML = list.map((d) => {
    const subHost = d.original_host && d.original_host !== d.domain ? `from ${escapeHTML(d.original_host)} · ` : '';
    const delayBadge = d.proxy_delay_ms ? `<span class="delay-pill">${d.proxy_delay_ms} ms</span>` : '';
    const srcText = d.source === 'manual' ? 'Manual' : 'Auto';
    const srcCls = d.source === 'manual' ? 'badge-manual' : 'badge-auto';
    return `
      <tr>
        <td>
          <div class="domain-name">+.${escapeHTML(d.domain)}</div>
          <div class="sub-meta">${subHost}${escapeHTML(formatTime(d.added_at))}</div>
        </td>
        <td>
          <div>${escapeHTML(d.reason || '—')}</div>
          <div class="sub-meta">${delayBadge}${d.direct_error ? escapeHTML(d.direct_error) : ''}</div>
        </td>
        <td><span class="badge-soft ${srcCls}">${srcText}</span></td>
        <td>
          <div class="actions-cell">
            <button class="btn btn-icon-action btn-warn-icon" type="button" data-tooltip="Add to ignore list (always DIRECT)" aria-label="Add to ignore list (always DIRECT)" onclick="moveToIgnore('${escapeHTML(d.domain)}')">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/></svg>
            </button>
            <button class="btn btn-icon-action btn-danger-icon" type="button" data-tooltip="Remove from bypass" aria-label="Remove from bypass" onclick="removeDomain('${escapeHTML(d.domain)}')">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
            </button>
          </div>
        </td>
      </tr>
    `;
  }).join('');
}

function renderIgnored(list) {
  const el = document.getElementById('ignore-list');
  if (list.length === 0) {
    el.innerHTML = '<li class="empty-state">No ignored domains</li>';
    return;
  }
  el.innerHTML = list.map((d) => `
    <li class="chip-item">
      <span>${escapeHTML(d)}</span>
      <button class="chip-del" type="button" title="Remove from ignore list" onclick="removeIgnore('${escapeHTML(d)}')">&times;</button>
    </li>
  `).join('');
}

function setProbeAlert(text, kind) {
  const out = document.getElementById('probe-result');
  out.className = `alert alert-${kind}`;
  out.textContent = text;
}

window.removeDomain = async (dom) => {
  try {
    await apiFetch(`/api/domains?domain=${encodeURIComponent(dom)}`, { method: 'DELETE' });
    showToast(`Removed: +.${dom}`);
    await refreshAll();
  } catch (err) {
    showToast(err.message, 'err');
  }
};

window.moveToIgnore = async (dom) => {
  try {
    await apiFetch('/api/ignore', { method: 'POST', body: JSON.stringify({ domain: dom }) });
    showToast(`Moved to ignore list: ${dom}`);
    await refreshAll();
  } catch (err) {
    showToast(err.message, 'err');
  }
};

window.removeIgnore = async (dom) => {
  try {
    await apiFetch(`/api/ignore?domain=${encodeURIComponent(dom)}`, { method: 'DELETE' });
    showToast(`Removed from ignore list: ${dom}`);
    await refreshAll();
  } catch (err) {
    showToast(err.message, 'err');
  }
};

document.getElementById('probe-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const domainInput = document.getElementById('domain-input').value.trim();
  const collapse = document.getElementById('collapse-checkbox').checked;
  const submitBtn = document.getElementById('probe-submit-btn');

  submitBtn.disabled = true;
  setProbeAlert('Probing DIRECT and PROXY...', 'warn');

  try {
    const res = await apiFetch('/api/probe', {
      method: 'POST',
      body: JSON.stringify({ domain: domainInput, auto_add: true, collapse }),
    });
    const r = res.result || {};
    if (r.direct_ok) {
      setProbeAlert(`DIRECT reachable (${r.direct_delay_ms} ms) — no bypass needed.`, 'ok');
    } else if (r.should_bypass) {
      const statusText = res.added ? `Added: +.${res.target_domain}` : `Already in list.`;
      setProbeAlert(`DIRECT failed (${r.direct_error}), PROXY (${r.proxy_group}) responded in ${r.proxy_delay_ms} ms. ${statusText}`, 'ok');
      if (res.added) showToast(`Added: +.${res.target_domain}`);
    } else {
      setProbeAlert(`Unreachable via both DIRECT (${r.direct_error}) and PROXY (${r.proxy_error}).`, 'err');
    }
    await refreshAll();
  } catch (err) {
    setProbeAlert(`Error: ${err.message}`, 'err');
  } finally {
    submitBtn.disabled = false;
  }
});

document.getElementById('add-direct-btn').addEventListener('click', async () => {
  const input = document.getElementById('domain-input');
  const domainInput = input.value.trim();
  const collapse = document.getElementById('collapse-checkbox').checked;
  if (!domainInput) return;
  try {
    const res = await apiFetch('/api/domains', {
      method: 'POST',
      body: JSON.stringify({ domain: domainInput, collapse }),
    });
    const msg = res.added ? `Added +.${res.domain}` : `Domain +.${res.domain} is already in the list`;
    setProbeAlert(msg, 'ok');
    showToast(msg);
    input.value = '';
    await refreshAll();
  } catch (err) {
    setProbeAlert(`Error: ${err.message}`, 'err');
  }
});

document.getElementById('ignore-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = document.getElementById('ignore-input');
  const dom = input.value.trim();
  if (!dom) return;
  try {
    await apiFetch('/api/ignore', { method: 'POST', body: JSON.stringify({ domain: dom }) });
    showToast(`Added to ignore list: ${dom}`);
    input.value = '';
    await refreshAll();
  } catch (err) {
    showToast(err.message, 'err');
  }
});

document.getElementById('reload-btn').addEventListener('click', async () => {
  try {
    await apiFetch('/api/reload', { method: 'POST' });
    showToast('Rule-provider reloaded in Mihomo');
    await refreshAll();
  } catch (err) {
    showToast(`Reload error: ${err.message}`, 'err');
  }
});

document.getElementById('search-input').addEventListener('input', (e) => {
  state.search = e.target.value;
  refreshAll();
});

document.getElementById('theme-toggle').addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(cur === 'dark' ? 'light' : 'dark');
});

document.querySelectorAll('.seg-btn').forEach((btn) => {
  btn.classList.toggle('active', btn.dataset.format === state.ruleFormat);
  btn.addEventListener('click', () => {
    state.ruleFormat = btn.dataset.format;
    localStorage.setItem('ab_rule_format', state.ruleFormat);
    document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
    refreshRulesPreview();
  });
});

document.getElementById('copy-rules-btn').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(state.ruleText || document.getElementById('rule-preview').textContent);
    showToast('Rule list copied to clipboard');
  } catch {
    showToast('Failed to copy to clipboard', 'err');
  }
});

document.getElementById('download-rules-btn').addEventListener('click', () => {
  const filename = state.ruleFormat === 'yaml' ? 'autobypass.yaml' : 'autobypass.list';
  const a = document.createElement('a');
  a.href = `/provider/${filename}`;
  a.download = filename;
  a.click();
});

refreshAll();
setInterval(refreshAll, 5000);
