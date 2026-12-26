import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const state = {
  ui: null,
  activeTab: 'key',
  auditFilter: 'all',
  myRepos: [],
  busy: false,
};

let hostApp = null;
let toastTimer = null;

const $ = (id) => document.getElementById(id);

const TOKEN_KIND_LABELS = {
  'Fine-grained PAT': '细粒度钥匙',
  'Classic PAT': '传统钥匙',
  'OAuth Token': '授权钥匙',
  'GitHub App User Token': '应用账号钥匙',
  'GitHub App Installation Token': '应用安装钥匙',
  'Refresh Token': '刷新钥匙',
  'Personal Access Token': '个人钥匙',
};

const SCOPE_LABELS = {
  repo: '管理代码项目',
  public_repo: '管理公开项目',
  workflow: '自动化打包/发布',
  'read:org': '查看组织信息',
  'write:org': '管理组织信息',
  'admin:org': '组织管理员',
  gist: '代码片段',
  user: '个人账号资料',
  'read:user': '查看账号资料',
  delete_repo: '删除项目',
  'admin:public_key': '管理 SSH 公钥',
  'admin:repo_hook': '管理外部通知',
  notifications: '查看通知',
  packages: '软件包管理',
  'write:packages': '上传软件包',
  'read:packages': '下载软件包',
};

const TOOL_LABELS = {
  settings_ui: '设置页',
  github_whoami: '检查账号状态',
  github_list_repos: '查看项目列表',
  github_get_repo: '查看项目详情',
  github_create_repo: '新建项目',
  github_update_repo: '修改项目设置',
  github_delete_repo: '删除项目',
  github_get_file: '读取文件',
  github_upsert_file: '修改或上传文件',
  github_delete_file: '删除文件',
  github_search: '搜索内容',
  github_issues: '问题单（Issue）',
  github_pull_requests: '合并请求（PR）',
  github_branches: '分支与标签',
  github_releases: '发布版本与附件',
  github_actions: '自动化与项目密码',
  github_security_admin: '成员与安全设置',
  github_gists: '代码片段',
  github_api_request: '通用官方接口',
  github_graphql: '高级查询接口',
  github_git_sync: '本地代码同步',
};

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatTime(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString('zh-CN', { hour12: false });
  } catch {
    return iso;
  }
}

function translateScope(scope) {
  const key = String(scope || '').trim();
  return SCOPE_LABELS[key] ? `${SCOPE_LABELS[key]} (${key})` : key;
}

function translateTokenKind(kind) {
  return TOKEN_KIND_LABELS[kind] || '个人钥匙';
}

function showToast(message, kind = 'info') {
  const el = $('toast');
  if (!el) return;
  el.textContent = message;
  el.className = `gv-toast gv-toast-${kind}`;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.add('hidden');
  }, 5500);
}

function setBusy(isBusy) {
  state.busy = isBusy;
  const ids = [
    'btn-save-token',
    'btn-test-token',
    'btn-clear-token',
    'btn-add-protected',
    'btn-load-my-repos',
    'btn-upload-secret',
    'btn-refresh-audit',
    'btn-clear-audit',
  ];
  for (const id of ids) {
    const el = $(id);
    if (el) el.disabled = isBusy;
  }
}

// ---------------- Viewport-clamped hover/focus/click Tooltip controller ----------------
function initTooltips() {
  const tipEl = $('gv-tooltip');
  if (!tipEl) return;

  let activeAnchor = null;
  let showTimer = null;
  let hideTimer = null;
  let pinned = false;

  function clearTimers() {
    if (showTimer) {
      clearTimeout(showTimer);
      showTimer = null;
    }
    if (hideTimer) {
      clearTimeout(hideTimer);
      hideTimer = null;
    }
  }

  function positionTooltip(anchor) {
    const margin = 10;
    const gap = 8;
    const rect = anchor.getBoundingClientRect();
    tipEl.style.left = '0px';
    tipEl.style.top = '0px';
    const tipRect = tipEl.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let top = rect.bottom + gap;
    if (top + tipRect.height + margin > vh && rect.top - tipRect.height - gap >= margin) {
      top = rect.top - tipRect.height - gap;
    }
    top = Math.max(margin, Math.min(top, vh - tipRect.height - margin));

    let left = rect.left + rect.width / 2 - tipRect.width / 2;
    left = Math.max(margin, Math.min(left, vw - tipRect.width - margin));

    tipEl.style.top = `${Math.round(top)}px`;
    tipEl.style.left = `${Math.round(left)}px`;
  }

  function openTip(anchor, isPinned = false) {
    const text = anchor?.getAttribute('data-tip');
    if (!text) return;
    clearTimers();
    if (activeAnchor && activeAnchor !== anchor) {
      activeAnchor.classList.remove('active');
    }
    activeAnchor = anchor;
    pinned = isPinned;
    anchor.classList.add('active');
    tipEl.textContent = text;
    tipEl.classList.remove('hidden');
    positionTooltip(anchor);
  }

  function closeTip() {
    clearTimers();
    pinned = false;
    if (activeAnchor) {
      activeAnchor.classList.remove('active');
      activeAnchor = null;
    }
    tipEl.classList.add('hidden');
  }

  function scheduleHide() {
    if (pinned) return;
    clearTimers();
    hideTimer = setTimeout(closeTip, 140);
  }

  document.addEventListener('pointerover', (e) => {
    const btn = e.target.closest?.('.gv-help-btn');
    if (!btn) return;
    clearTimers();
    if (activeAnchor === btn && !tipEl.classList.contains('hidden')) return;
    // 220ms hover delay avoids accidental flicker when sweeping across buttons
    showTimer = setTimeout(() => openTip(btn, false), 220);
  });

  document.addEventListener('pointerout', (e) => {
    const btn = e.target.closest?.('.gv-help-btn');
    if (!btn) return;
    if (e.relatedTarget && (e.relatedTarget === tipEl || tipEl.contains(e.relatedTarget))) {
      return;
    }
    scheduleHide();
  });

  tipEl.addEventListener('pointerenter', () => {
    clearTimers();
  });
  tipEl.addEventListener('pointerleave', () => {
    scheduleHide();
  });

  document.addEventListener('focusin', (e) => {
    const btn = e.target.closest?.('.gv-help-btn');
    if (btn) openTip(btn, false);
  });
  document.addEventListener('focusout', (e) => {
    if (e.target.closest?.('.gv-help-btn')) scheduleHide();
  });

  document.addEventListener('click', (e) => {
    const btn = e.target.closest?.('.gv-help-btn');
    if (btn) {
      // Consume click so a ? button inside a label never toggles a switch or submits a form
      e.preventDefault();
      e.stopPropagation();
      if (activeAnchor === btn && pinned && !tipEl.classList.contains('hidden')) {
        closeTip();
      } else {
        openTip(btn, true);
      }
      return;
    }
    if (!tipEl.contains(e.target)) {
      closeTip();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeTip();
  });

  window.addEventListener('scroll', closeTip, true);
  window.addEventListener('resize', () => {
    if (activeAnchor && !tipEl.classList.contains('hidden')) {
      positionTooltip(activeAnchor);
    }
  });
}

async function callTool(name, args = {}) {
  if (window.__GITHUB_VAULT_MOCK_BRIDGE__) {
    return window.__GITHUB_VAULT_MOCK_BRIDGE__.callServerTool({ name, arguments: args });
  }
  if (!hostApp) {
    throw new Error('还没连上插件服务，稍等一下再试。');
  }
  return hostApp.callServerTool({ name, arguments: args });
}

async function openExternalUrl(url) {
  if (window.__GITHUB_VAULT_MOCK_BRIDGE__?.openLink) {
    return window.__GITHUB_VAULT_MOCK_BRIDGE__.openLink({ url });
  }
  const caps = hostApp?.getHostCapabilities?.();
  if (hostApp && caps?.openLinks) {
    await hostApp.openLink({ url });
  } else {
    showToast(`请手动在浏览器打开：${url}`, 'info');
  }
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll('.gv-tab').forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.gv-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `panel-${tabName}`);
  });
}

function renderAll() {
  const data = state.ui;
  if (!data) return;

  const badge = $('header-badge');
  if (data.policy?.readOnly) {
    badge.className = 'gv-pill gv-pill-warn';
    badge.textContent = '只读模式已开启';
  } else if (data.hasToken && data.tokenMeta?.lastCheck?.ok) {
    badge.className = 'gv-pill gv-pill-success';
    badge.textContent = `已连上 @${data.tokenMeta.lastCheck.login}`;
  } else if (data.hasToken) {
    badge.className = 'gv-pill gv-pill-warn';
    badge.textContent = '已保存（还没检查连接）';
  } else {
    badge.className = 'gv-pill gv-pill-muted';
    badge.textContent = '还没填钥匙';
  }

  renderStatusCard(data);
  renderPolicyPanel(data);
  renderAuditPanel(data);
}

function renderStatusCard(data) {
  const body = $('vault-status-body');
  if (!data.hasToken) {
    body.innerHTML = `
      <div class="gv-stat">
        <div class="gv-stat-label">当前状态</div>
        <div class="gv-stat-val">还没保存 GitHub 钥匙</div>
      </div>
      <div class="gv-stat">
        <div class="gv-stat-label">加密保护</div>
        <div class="gv-stat-val">本机加密已就绪</div>
      </div>
    `;
    return;
  }

  const meta = data.tokenMeta || {};
  const check = meta.lastCheck || null;
  const accountText = check?.ok
    ? `@${escapeHtml(check.login)}${check.name ? ` (${escapeHtml(check.name)})` : ''}`
    : check?.error
      ? `没连上：${escapeHtml(check.error)}`
      : '还没检查连接';
  const quotaText =
    check?.rateLimitRemaining != null && check?.rateLimitLimit != null
      ? `剩 ${check.rateLimitRemaining} / ${check.rateLimitLimit} 次`
      : '—';
  const expiresText = check?.expiresAt ? formatTime(check.expiresAt) : '未设置到期日';
  const scopes = Array.isArray(check?.scopes) ? check.scopes : [];

  const scopesHtml =
    scopes.length > 0
      ? `<div class="gv-scopes-wrap"><span class="gv-stat-label">这把钥匙能做的事：</span>${scopes
          .map((s) => `<span class="gv-chip gv-chip-info">${escapeHtml(translateScope(s))}</span>`)
          .join('')}</div>`
      : meta.tokenKind === 'Fine-grained PAT'
        ? `<div class="gv-scopes-wrap"><span class="gv-stat-label">权限说明：</span><span class="gv-chip gv-chip-muted">细粒度钥匙按你在 GitHub 网页勾选的项目权限生效</span></div>`
        : '';

  body.innerHTML = `
    <div class="gv-stat">
      <div class="gv-stat-label">已连上的账号</div>
      <div class="gv-stat-val">${accountText}</div>
    </div>
    <div class="gv-stat">
      <div class="gv-stat-label">钥匙类型与状态</div>
      <div class="gv-stat-val">${escapeHtml(translateTokenKind(meta.tokenKind))} · <span style="white-space:nowrap">已加密 (${Number(meta.tokenLength || 0)}位)</span></div>
    </div>
    <div class="gv-stat">
      <div class="gv-stat-label">本小时可用次数</div>
      <div class="gv-stat-val">${escapeHtml(quotaText)}</div>
    </div>
    <div class="gv-stat">
      <div class="gv-stat-label">到期时间</div>
      <div class="gv-stat-val">${escapeHtml(expiresText)}</div>
    </div>
    ${scopesHtml}
  `;
}

function renderPolicyPanel(data) {
  const policy = data.policy || {
    readOnly: false,
    ownReposOnly: false,
    protectedRepos: [],
    protectedRepoMode: 'confirm',
    uiPlacement: 'sidebar',
  };

  $('radio-place-sidebar').checked = policy.uiPlacement !== 'aux_only';
  $('radio-place-aux').checked = policy.uiPlacement === 'aux_only';
  $('toggle-readonly').checked = Boolean(policy.readOnly);
  $('toggle-own-only').checked = Boolean(policy.ownReposOnly);
  $('radio-mode-confirm').checked = policy.protectedRepoMode !== 'block';
  $('radio-mode-block').checked = policy.protectedRepoMode === 'block';

  const listEl = $('protected-repos-list');
  if (!policy.protectedRepos || policy.protectedRepos.length === 0) {
    listEl.innerHTML = '<span class="gv-muted">目前还没有加入重点保护的项目。</span>';
  } else {
    listEl.innerHTML = policy.protectedRepos
      .map(
        (repo) =>
          `<span class="gv-repo-tag"><span>${escapeHtml(repo)}</span><button type="button" data-remove-repo="${escapeHtml(repo)}" aria-label="移出 ${escapeHtml(repo)}">×</button></span>`,
      )
      .join('');
  }

  renderRepoPicker();
}

function renderRepoPicker() {
  const pickerItems = $('repo-picker-items');
  if (!pickerItems || state.myRepos.length === 0) return;
  const protectedSet = new Set((state.ui?.policy?.protectedRepos || []).map((r) => r.toLowerCase()));
  pickerItems.innerHTML = state.myRepos
    .map((repo) => {
      const selected = protectedSet.has(repo.fullName.toLowerCase());
      const vis = repo.private ? '私密' : '公开';
      return `<button type="button" class="gv-picker-item${selected ? ' selected' : ''}" data-pick-repo="${escapeHtml(repo.fullName)}">${escapeHtml(repo.fullName)} · ${vis}</button>`;
    })
    .join('');
}

function renderAuditPanel(data) {
  const listEl = $('audit-list');
  const logs = Array.isArray(data.auditLogs) ? data.auditLogs : [];
  const filtered = logs.filter((entry) => {
    if (state.auditFilter === 'write') return entry.riskLevel === 'write' || entry.riskLevel === 'high';
    if (state.auditFilter === 'blocked') return entry.outcome === 'denied' || entry.outcome === 'error';
    return true;
  });

  if (filtered.length === 0) {
    listEl.innerHTML = '<div class="gv-empty">还没有这类操作记录。</div>';
    return;
  }

  const riskMap = {
    read: { text: '查看', cls: 'gv-chip-muted' },
    write: { text: '改动', cls: 'gv-chip-info' },
    high: { text: '高风险', cls: 'gv-chip-warn' },
  };
  const outcomeMap = {
    ok: { text: '成功', cls: 'gv-chip-ok' },
    warn: { text: '提醒', cls: 'gv-chip-warn' },
    denied: { text: '已拦下', cls: 'gv-chip-danger' },
    error: { text: '失败', cls: 'gv-chip-danger' },
  };

  listEl.innerHTML = filtered
    .map((entry) => {
      const r = riskMap[entry.riskLevel] || riskMap.read;
      const o = outcomeMap[entry.outcome] || outcomeMap.ok;
      const friendlyTool = TOOL_LABELS[entry.tool] || entry.tool;
      const repoTag = entry.targetRepo ? `<span class="gv-chip gv-chip-muted gv-mono">${escapeHtml(entry.targetRepo)}</span>` : '';
      return `
        <div class="gv-audit-item">
          <div class="gv-audit-top">
            <div class="gv-audit-badges">
              <span class="gv-chip ${r.cls}">${r.text}</span>
              <span class="gv-chip ${o.cls}">${o.text}</span>
              <span class="gv-audit-tool-label">${escapeHtml(friendlyTool)}</span>
              ${repoTag}
            </div>
            <span class="gv-audit-time">${escapeHtml(formatTime(entry.timestamp))}</span>
          </div>
          <div class="gv-audit-summary">${escapeHtml(entry.summary || entry.action || '')}</div>
        </div>
      `;
    })
    .join('');
}

async function refreshState() {
  try {
    const res = await callTool('app_get_state', {});
    if (res?.structuredContent) {
      state.ui = res.structuredContent;
      renderAll();
    }
  } catch (err) {
    showToast(`读取状态失败：${err.message}`, 'err');
  }
}

async function savePolicyPatch(patch, toastText) {
  setBusy(true);
  try {
    const res = await callTool('app_save_policy', patch);
    if (res?.structuredContent?.state) {
      state.ui = res.structuredContent.state;
      renderAll();
      if (toastText) showToast(toastText, 'ok');
    }
  } catch (err) {
    showToast(`保存失败：${err.message}`, 'err');
  } finally {
    setBusy(false);
  }
}

function bindEvents() {
  document.querySelectorAll('.gv-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('btn-toggle-token-vis').addEventListener('click', () => {
    const inp = $('input-token');
    const isPwd = inp.type === 'password';
    inp.type = isPwd ? 'text' : 'password';
    $('btn-toggle-token-vis').textContent = isPwd ? '隐藏' : '显示';
  });

  $('btn-save-token').addEventListener('click', async () => {
    const inp = $('input-token');
    const raw = inp.value.trim();
    if (!raw) {
      showToast('请先把 GitHub 钥匙粘贴到输入框里。', 'err');
      return;
    }
    setBusy(true);
    try {
      const res = await callTool('app_save_token', { token: raw, verify: true });
      inp.value = '';
      inp.type = 'password';
      $('btn-toggle-token-vis').textContent = '显示';
      const sc = res?.structuredContent;
      if (sc?.ok) {
        state.ui = sc.state;
        renderAll();
        if (sc.verification?.ok) {
          showToast(`保存好了，已连上账号 @${sc.verification.login}。`, 'ok');
        } else {
          showToast(`钥匙已加密存好，但刚连 GitHub 没通：${sc.verification?.error || '请检查钥匙或网络'}`, 'err');
        }
      } else {
        showToast(sc?.error || '没存成功，请检查钥匙是不是复制漏了或带了空格。', 'err');
      }
    } catch (err) {
      showToast(`保存失败：${err.message}`, 'err');
    } finally {
      setBusy(false);
    }
  });

  $('btn-test-token').addEventListener('click', async () => {
    setBusy(true);
    try {
      const res = await callTool('app_test_token', {});
      const sc = res?.structuredContent;
      if (sc?.state) {
        state.ui = sc.state;
        renderAll();
      }
      if (sc?.verification?.ok) {
        showToast(`连接正常，当前账号 @${sc.verification.login}（还剩 ${sc.verification.rateLimitRemaining ?? '?'} 次额度）。`, 'ok');
      } else {
        showToast(`连接没通过：${sc?.verification?.error || '请检查钥匙或网络'}`, 'err');
      }
    } catch (err) {
      showToast(`检查失败：${err.message}`, 'err');
    } finally {
      setBusy(false);
    }
  });

  $('btn-clear-token').addEventListener('click', () => {
    $('clear-confirm-wrap').classList.remove('hidden');
  });
  $('btn-clear-confirm-no').addEventListener('click', () => {
    $('clear-confirm-wrap').classList.add('hidden');
  });
  $('btn-clear-confirm-yes').addEventListener('click', async () => {
    $('clear-confirm-wrap').classList.add('hidden');
    setBusy(true);
    try {
      const res = await callTool('app_clear_token', {});
      if (res?.structuredContent?.state) {
        state.ui = res.structuredContent.state;
        renderAll();
      }
      showToast('已把保存的 GitHub 钥匙清空。', 'ok');
    } catch (err) {
      showToast(`清空失败：${err.message}`, 'err');
    } finally {
      setBusy(false);
    }
  });

  $('link-fine-grained').addEventListener('click', () => {
    openExternalUrl('https://github.com/settings/personal-access-tokens/new');
  });
  $('link-classic').addEventListener('click', () => {
    openExternalUrl('https://github.com/settings/tokens/new');
  });

  // Entry placement radio
  document.querySelectorAll('input[name="ui-placement"]').forEach((radio) => {
    radio.addEventListener('change', (e) => {
      const val = e.target.value;
      savePolicyPatch(
        { uiPlacement: val },
        val === 'aux_only'
          ? '已设为隐藏首页左侧入口。如果左边栏还没变化，刷新或重开一次反重力就会生效。'
          : '已设为在首页左侧栏常驻显示。如果左边栏还没出现，刷新或重开一次反重力即可。',
      );
    });
  });

  $('toggle-readonly').addEventListener('change', (e) => {
    savePolicyPatch(
      { readOnly: e.target.checked },
      e.target.checked ? '已打开「只看、不改」，现在 AI 只能查看和拉取。' : '已关闭只读模式，恢复正常操作。',
    );
  });

  $('toggle-own-only').addEventListener('change', (e) => {
    savePolicyPatch(
      { ownReposOnly: e.target.checked },
      e.target.checked ? '已打开「只管我自己的项目」。' : '已关掉限制，现在也能帮外部开源项目协作。',
    );
  });

  document.querySelectorAll('input[name="protected-mode"]').forEach((radio) => {
    radio.addEventListener('change', (e) => {
      savePolicyPatch(
        { protectedRepoMode: e.target.value },
        e.target.value === 'block' ? '重点保护项目已改为「一律不准 AI 改动」。' : '重点保护项目已改为「改动前弹窗让我确认」。',
      );
    });
  });

  const addProtected = () => {
    const inp = $('input-protected-repo');
    const val = inp.value.trim();
    if (!val || !val.includes('/')) {
      showToast('请按「用户名/项目名」填写，例如 xiaoming/my-app。', 'err');
      return;
    }
    const current = state.ui?.policy?.protectedRepos || [];
    inp.value = '';
    savePolicyPatch({ protectedRepos: [...current, val] }, `已把 ${val} 加入重点保护。`);
  };
  $('btn-add-protected').addEventListener('click', addProtected);
  $('input-protected-repo').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addProtected();
  });

  $('protected-repos-list').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-remove-repo]');
    if (!btn) return;
    const target = btn.dataset.removeRepo;
    const next = (state.ui?.policy?.protectedRepos || []).filter((r) => r !== target);
    savePolicyPatch({ protectedRepos: next }, `已把 ${target} 移出重点保护。`);
  });

  $('btn-load-my-repos').addEventListener('click', async () => {
    setBusy(true);
    try {
      const res = await callTool('app_list_my_repos', { perPage: 50 });
      const sc = res?.structuredContent;
      if (sc?.ok) {
        state.myRepos = sc.repos || [];
        $('repo-picker-box').classList.remove('hidden');
        renderRepoPicker();
        if (state.myRepos.length === 0) {
          $('repo-picker-items').innerHTML = '<span class="gv-muted">没有查到你有权限的项目。</span>';
        }
      } else {
        showToast(`没拉出项目列表：${sc?.error || '请先保存一把有效的钥匙'}`, 'err');
      }
    } catch (err) {
      showToast(`拉取失败：${err.message}`, 'err');
    } finally {
      setBusy(false);
    }
  });

  $('btn-close-picker').addEventListener('click', () => {
    $('repo-picker-box').classList.add('hidden');
  });

  $('repo-picker-items').addEventListener('click', (e) => {
    const item = e.target.closest('[data-pick-repo]');
    if (!item) return;
    const fullName = item.dataset.pickRepo;
    const current = state.ui?.policy?.protectedRepos || [];
    const exists = current.some((r) => r.toLowerCase() === fullName.toLowerCase());
    const next = exists
      ? current.filter((r) => r.toLowerCase() !== fullName.toLowerCase())
      : [...current, fullName];
    savePolicyPatch(
      { protectedRepos: next },
      exists ? `已取消保护：${fullName}` : `已加入保护：${fullName}`,
    );
  });

  $('btn-upload-secret').addEventListener('click', async () => {
    const repo = $('input-secret-repo').value.trim();
    const name = $('input-secret-name').value.trim();
    const value = $('input-secret-value').value;
    if (!repo || !repo.includes('/')) {
      showToast('项目名请按「用户名/项目名」填写。', 'err');
      return;
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      showToast('密码名称只能用英文字母、数字和下划线，不能以数字开头。', 'err');
      return;
    }
    if (!value) {
      showToast('请先填写密码内容。', 'err');
      return;
    }
    setBusy(true);
    try {
      const res = await callTool('app_set_repo_secret', {
        repoFullName: repo,
        secretName: name,
        secretValue: value,
      });
      $('input-secret-value').value = '';
      const sc = res?.structuredContent;
      if (sc?.ok) {
        if (sc.state) {
          state.ui = sc.state;
          renderAll();
        }
        showToast(`已经加密存进 ${repo}（名称：${name}），全程没经过聊天框。`, 'ok');
      } else {
        showToast(`存失败了：${sc?.error || '请确认这把钥匙有修改项目密码的权限'}`, 'err');
      }
    } catch (err) {
      showToast(`存失败了：${err.message}`, 'err');
    } finally {
      setBusy(false);
    }
  });

  $('audit-filters').addEventListener('click', (e) => {
    const pill = e.target.closest('[data-filter]');
    if (!pill) return;
    state.auditFilter = pill.dataset.filter;
    document.querySelectorAll('#audit-filters .gv-filter-pill').forEach((p) => {
      p.classList.toggle('active', p === pill);
    });
    if (state.ui) renderAuditPanel(state.ui);
  });

  $('btn-refresh-audit').addEventListener('click', async () => {
    await refreshState();
    showToast('已刷新记录。', 'info');
  });

  $('btn-clear-audit').addEventListener('click', () => {
    $('audit-confirm-wrap').classList.remove('hidden');
  });
  $('btn-audit-confirm-no').addEventListener('click', () => {
    $('audit-confirm-wrap').classList.add('hidden');
  });
  $('btn-audit-confirm-yes').addEventListener('click', async () => {
    $('audit-confirm-wrap').classList.add('hidden');
    setBusy(true);
    try {
      const res = await callTool('app_clear_audit_logs', {});
      if (res?.structuredContent?.state) {
        state.ui = res.structuredContent.state;
        renderAll();
      }
      showToast('操作记录已清空。', 'ok');
    } catch (err) {
      showToast(`清空失败：${err.message}`, 'err');
    } finally {
      setBusy(false);
    }
  });
}

function applyThemeFromContext(ctx) {
  if (!ctx) return;
  if (ctx.theme) {
    applyDocumentTheme(ctx.theme);
    document.documentElement.setAttribute('data-theme', ctx.theme);
  }
  if (ctx.styles?.variables) {
    applyHostStyleVariables(ctx.styles.variables);
  }
}

async function init() {
  initTooltips();
  bindEvents();

  if (window.__GITHUB_VAULT_MOCK_BRIDGE__) {
    if (window.__GITHUB_VAULT_MOCK_BRIDGE__.theme) {
      document.documentElement.setAttribute('data-theme', window.__GITHUB_VAULT_MOCK_BRIDGE__.theme);
    }
    await refreshState();
    return;
  }

  hostApp = new App({ name: 'GitHub 保险箱', version: '1.0.0' }, {});

  hostApp.ontoolinput = ({ arguments: args } = {}) => {
    if (args?.tab) switchTab(args.tab);
  };

  hostApp.ontoolresult = (result) => {
    if (result?.structuredContent) {
      if (result.structuredContent.initialTab) {
        switchTab(result.structuredContent.initialTab);
      }
      state.ui = result.structuredContent;
      renderAll();
    }
  };

  hostApp.onhostcontextchanged = (ctx) => {
    applyThemeFromContext(ctx);
  };

  try {
    await hostApp.connect();
    applyThemeFromContext(hostApp.getHostContext());
    if (!state.ui) {
      await refreshState();
    }
  } catch (err) {
    showToast(`界面还没连上插件服务：${err.message}`, 'err');
  }
}

init();
