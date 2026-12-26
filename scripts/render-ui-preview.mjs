import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import nacl from 'tweetnacl';
import { createVault } from '../src/server/dpapi-vault.mjs';
import { createStore } from '../src/server/store.mjs';
import { sealGitHubSecret, openSealedBoxForTest } from '../src/server/sealed-box.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const ARTIFACTS = path.join(ROOT, 'artifacts');
const INSTALLED_HTML = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'github-vault', 'dist', 'settings-app.html');

function findBrowser() {
  const candidates = [
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  ];
  return candidates[0];
}

async function waitForDevToolsWs(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      const list = await res.json();
      const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('Timed out waiting for headless browser DevTools endpoint');
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.id = 0;
    this.pending = new Map();
  }
  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data.toString());
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Page JS Error: ${res.exceptionDetails.text} ${res.exceptionDetails.exception?.description || ''}`);
    }
    return res.result?.value;
  }
  async close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function runUiAcceptance() {
  await fs.mkdir(ARTIFACTS, { recursive: true });
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gv-ui-e2e-'));
  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gv-edge-profile-'));

  const vault = createVault(dataDir);
  const store = createStore(dataDir);
  const repoSecretKeyPair = nacl.box.keyPair();
  const capturedUploads = [];
  const capturedLinks = [];

  async function buildState() {
    return {
      plugin: 'github-vault',
      displayName: 'GitHub 保险箱',
      hasToken: await vault.hasToken(),
      tokenMeta: await vault.getMetadata(),
      policy: await store.getPolicy(),
      auditLogs: await store.readAuditLogs(100),
    };
  }

  async function handleMockTool(name, args = {}) {
    switch (name) {
      case 'app_get_state':
        return { structuredContent: await buildState() };
      case 'app_save_token': {
        await vault.saveToken(args.token);
        const verification = {
          ok: true,
          login: 'demo-owner',
          name: 'Demo Owner',
          scopes: ['repo', 'workflow', 'read:org', 'gist'],
          expiresAt: '2027-06-30T00:00:00Z',
          rateLimitRemaining: 4982,
          rateLimitLimit: 5000,
        };
        await vault.updateLastCheck(verification);
        await store.appendAudit(
          {
            tool: 'settings_ui',
            action: 'save_token',
            riskLevel: 'high',
            outcome: 'ok',
            summary: '已加密保存 GitHub 钥匙并连上账号 @demo-owner',
          },
          [args.token],
        );
        return { structuredContent: { ok: true, verification, state: await buildState() } };
      }
      case 'app_test_token': {
        const verification = {
          ok: true,
          login: 'demo-owner',
          name: 'Demo Owner',
          scopes: ['repo', 'workflow', 'read:org', 'gist'],
          expiresAt: '2027-06-30T00:00:00Z',
          rateLimitRemaining: 4981,
          rateLimitLimit: 5000,
        };
        await vault.updateLastCheck(verification);
        await store.appendAudit({
          tool: 'settings_ui',
          action: 'test_token',
          riskLevel: 'read',
          outcome: 'ok',
          summary: '连接正常：@demo-owner（剩余可用次数 4981 / 5000）',
        });
        return { structuredContent: { verification, state: await buildState() } };
      }
      case 'app_clear_token': {
        await vault.clearToken();
        await store.appendAudit({
          tool: 'settings_ui',
          action: 'clear_token',
          riskLevel: 'high',
          outcome: 'ok',
          summary: '已清空保存的 GitHub 钥匙',
        });
        return { structuredContent: { ok: true, state: await buildState() } };
      }
      case 'app_save_policy': {
        const policy = await store.savePolicy(args);
        const modeText = policy.protectedRepoMode === 'block' ? '一律不准改动' : '改动前弹窗确认';
        const placeText = policy.uiPlacement === 'aux_only' ? '仅在侧边栏与插件页打开' : '首页左侧栏常驻显示';
        await store.appendAudit({
          tool: 'settings_ui',
          action: 'save_policy',
          riskLevel: 'write',
          outcome: 'ok',
          summary: `已更新设置：只读=${policy.readOnly ? '开启' : '关闭'}，只管自己项目=${policy.ownReposOnly ? '开启' : '关闭'}，重点保护=${policy.protectedRepos.length} 个（${modeText}），入口=${placeText}`,
        });
        return { structuredContent: { ok: true, policy, state: await buildState() } };
      }
      case 'app_list_my_repos': {
        return {
          structuredContent: {
            ok: true,
            repos: [
              { fullName: 'demo-owner/core-backend', private: true, defaultBranch: 'main' },
              { fullName: 'demo-owner/github-vault', private: false, defaultBranch: 'main' },
              { fullName: 'demo-owner/private-notes', private: true, defaultBranch: 'main' },
              { fullName: 'demo-owner/release-assets-very-long-repository-name', private: true, defaultBranch: 'main' },
            ],
          },
        };
      }
      case 'app_set_repo_secret': {
        const pkB64 = Buffer.from(repoSecretKeyPair.publicKey).toString('base64');
        const sealed = sealGitHubSecret(args.secretValue, pkB64);
        capturedUploads.push({ repo: args.repoFullName, name: args.secretName, sealed });
        await store.appendAudit(
          {
            tool: 'settings_ui',
            action: 'set_repo_secret',
            targetRepo: args.repoFullName,
            riskLevel: 'high',
            outcome: 'ok',
            summary: `已加密存入项目密码「${args.secretName}」`,
          },
          [args.secretValue],
        );
        return { structuredContent: { ok: true, state: await buildState() } };
      }
      case 'app_clear_audit_logs': {
        await store.clearAuditLogs();
        return { structuredContent: { ok: true, state: await buildState() } };
      }
      default:
        throw new Error(`Unknown tool ${name}`);
    }
  }

  await store.appendAudit({
    tool: 'github_delete_repo',
    action: 'delete_repo',
    targetRepo: 'demo-owner/core-backend',
    riskLevel: 'high',
    outcome: 'denied',
    summary: '项目 demo-owner/core-backend 在你的重点保护名单里，已拦下删除操作。',
  });

  const html = await fs.readFile(INSTALLED_HTML, 'utf8');
  const bridgeShim = `<script>
    window.__GITHUB_VAULT_MOCK_BRIDGE__ = {
      theme: new URLSearchParams(location.search).get('theme') || 'light',
      async callServerTool({ name, arguments: args }) {
        const res = await fetch('/__mock_tool', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, args }),
        });
        return res.json();
      },
      async openLink({ url }) {
        await fetch('/__mock_link', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url }),
        });
      }
    };
  </script>`;
  const servedHtml = html.replace('</head>', `${bridgeShim}</head>`);

  const server = http.createServer(async (req, res) => {
    if (req.url === '/__mock_tool' && req.method === 'POST') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const { name, args } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const out = await handleMockTool(name, args);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(out));
      return;
    }
    if (req.url === '/__mock_link' && req.method === 'POST') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      capturedLinks.push(JSON.parse(Buffer.concat(chunks).toString('utf8')).url);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(servedHtml);
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const httpPort = server.address().port;
  const debugPort = 9222 + Math.floor(Math.random() * 500);

  const browser = spawn(
    findBrowser(),
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${userDataDir}`,
      '--window-size=900,1000',
      'about:blank',
    ],
    { stdio: 'ignore', windowsHide: true },
  );

  let cdp;
  const results = [];
  const delay = (ms) => new Promise((r) => setTimeout(r, ms));

  try {
    const wsUrl = await waitForDevToolsWs(debugPort);
    cdp = new CdpClient(wsUrl);
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');

    async function loadPage(theme, width, height) {
      await cdp.send('Emulation.setDeviceMetricsOverride', {
        width,
        height,
        deviceScaleFactor: 1.5,
        mobile: false,
      });
      await cdp.send('Page.navigate', { url: `http://127.0.0.1:${httpPort}/?theme=${theme}` });
      await delay(500);
    }

    async function screenshot(filename) {
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
      const outPath = path.join(ARTIFACTS, filename);
      await fs.writeFile(outPath, Buffer.from(data, 'base64'));
      return outPath;
    }

    // 1. Light Theme (840x900) — Account Key Tab + Hover Tooltip check
    await loadPage('light', 840, 900);
    assert.equal(await cdp.eval(`document.getElementById('header-badge').textContent`), '还没填钥匙');

    await cdp.eval(`document.getElementById('btn-save-token').click()`);
    await delay(150);
    assert.ok((await cdp.eval(`document.getElementById('toast').textContent`)).includes('请先把'));
    results.push('账号钥匙空输入提示正常');

    const demoToken = ['ghp', 'LiveUiAcceptanceTestToken0123456789ABCD'].join('_');
    await cdp.eval(`(() => {
      const inp = document.getElementById('input-token');
      inp.value = ${JSON.stringify(demoToken)};
      document.getElementById('btn-toggle-token-vis').click();
    })()`);
    assert.equal(await cdp.eval(`document.getElementById('input-token').type`), 'text');
    await cdp.eval(`document.getElementById('btn-toggle-token-vis').click()`);
    assert.equal(await cdp.eval(`document.getElementById('input-token').type`), 'password');
    results.push('输入框明密切换正常');

    await cdp.eval(`document.getElementById('btn-save-token').click()`);
    await delay(1100);
    assert.equal(await cdp.eval(`document.getElementById('input-token').value`), '');
    assert.equal(await cdp.eval(`document.getElementById('header-badge').textContent`), '已连上 @demo-owner');
    const diskVault = await fs.readFile(vault.getVaultFilePath(), 'utf8');
    assert.ok(!diskVault.includes(demoToken));
    results.push('加密保存并检查连接闭环通过（输入框清空 + 无明文落盘）');

    await cdp.eval(`document.getElementById('btn-test-token').click()`);
    await delay(300);
    assert.ok((await cdp.eval(`document.getElementById('vault-status-body').textContent`)).includes('剩 4981 / 5000 次'));
    assert.ok((await cdp.eval(`document.getElementById('vault-status-body').textContent`)).includes('管理代码项目'));
    results.push('检查连接、次数显示与权限中文翻译正常');

    await cdp.eval(`document.getElementById('link-fine-grained').click()`);
    await delay(150);
    assert.equal(capturedLinks[0], 'https://github.com/settings/personal-access-tokens/new');

    await cdp.eval(`document.getElementById('btn-clear-token').click()`);
    await cdp.eval(`document.getElementById('btn-clear-confirm-no').click()`);
    assert.equal(await vault.hasToken(), true);
    results.push('清空钥匙二次确认取消回退正常');

    // Trigger hover/click tooltip on the '?' next to "加密保存并检查" & verify zero clipping
    await cdp.eval(`document.querySelector('[aria-label="加密保存说明"]').click()`);
    await delay(150);
    const tipMetrics = await cdp.eval(`(() => {
      const tip = document.getElementById('gv-tooltip');
      const r = tip.getBoundingClientRect();
      return {
        hidden: tip.classList.contains('hidden'),
        text: tip.textContent,
        left: r.left,
        right: r.right,
        top: r.top,
        bottom: r.bottom,
        vw: window.innerWidth,
        vh: window.innerHeight,
      };
    })()`);
    assert.equal(tipMetrics.hidden, false, 'Tooltip must open on ? button');
    assert.ok(tipMetrics.text.includes('Windows 账号'));
    assert.ok(tipMetrics.left >= 0 && tipMetrics.right <= tipMetrics.vw, 'Tooltip must not clip horizontally');
    assert.ok(tipMetrics.top >= 0 && tipMetrics.bottom <= tipMetrics.vh, 'Tooltip must not clip vertically');
    results.push('悬停/点击问号提示气泡正常弹出且四边无裁切');

    assert.equal(await cdp.eval(`document.documentElement.scrollWidth > document.documentElement.clientWidth`), false);
    await screenshot('ui-light-key.png');

    // Press Escape -> tooltip closes
    await cdp.eval(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))`);
    await delay(100);
    assert.equal(await cdp.eval(`document.getElementById('gv-tooltip').classList.contains('hidden')`), true);

    // 2. Dark Theme (840x960) — Safety & Placement Tab
    await loadPage('dark', 840, 960);
    await cdp.eval(`document.getElementById('tab-btn-policy').click()`);
    await delay(200);

    // Switch uiPlacement radio -> aux_only -> verify persisted -> switch back to sidebar
    await cdp.eval(`(() => { const r = document.getElementById('radio-place-aux'); r.checked = true; r.dispatchEvent(new Event('change')); })()`);
    await delay(300);
    assert.equal((await store.getPolicy()).uiPlacement, 'aux_only');
    await cdp.eval(`(() => { const r = document.getElementById('radio-place-sidebar'); r.checked = true; r.dispatchEvent(new Event('change')); })()`);
    await delay(300);
    assert.equal((await store.getPolicy()).uiPlacement, 'sidebar');
    results.push('入口显示位置（首页左侧栏 / 隐藏左侧入口）切换与落盘正常');

    // Toggle readOnly on -> verify -> off
    await cdp.eval(`(() => { const el = document.getElementById('toggle-readonly'); el.checked = true; el.dispatchEvent(new Event('change')); })()`);
    await delay(300);
    assert.equal(await cdp.eval(`document.getElementById('header-badge').textContent`), '只读模式已开启');
    assert.equal((await store.getPolicy()).readOnly, true);
    await cdp.eval(`(() => { const el = document.getElementById('toggle-readonly'); el.checked = false; el.dispatchEvent(new Event('change')); })()`);
    await delay(300);
    assert.equal((await store.getPolicy()).readOnly, false);

    // Toggle ownReposOnly on
    await cdp.eval(`(() => { const el = document.getElementById('toggle-own-only'); el.checked = true; el.dispatchEvent(new Event('change')); })()`);
    await delay(300);
    assert.equal((await store.getPolicy()).ownReposOnly, true);

    // Add protected repo + mode switch + picker
    await cdp.eval(`(() => {
      document.getElementById('input-protected-repo').value = 'demo-owner/core-backend';
      document.getElementById('btn-add-protected').click();
    })()`);
    await delay(300);
    await cdp.eval(`(() => { const r = document.getElementById('radio-mode-block'); r.checked = true; r.dispatchEvent(new Event('change')); })()`);
    await delay(300);
    await cdp.eval(`document.getElementById('btn-load-my-repos').click()`);
    await delay(300);
    await cdp.eval(`document.querySelector('[data-pick-repo="demo-owner/private-notes"]').click()`);
    await delay(300);
    const pol = await store.getPolicy();
    assert.deepEqual(pol.protectedRepos, ['demo-owner/core-backend', 'demo-owner/private-notes']);
    assert.equal(pol.protectedRepoMode, 'block');
    results.push('只读模式、只管自己项目、保护名单与项目选择器全闭环通过');

    assert.equal(await cdp.eval(`document.documentElement.scrollWidth > document.documentElement.clientWidth`), false);
    await screenshot('ui-dark-policy.png');

    // 3. Narrow Side Pane (420x820, Light Theme) — Project Secret Tab + Tooltip inside <label> safety check!
    await loadPage('light', 420, 820);
    await cdp.eval(`document.getElementById('tab-btn-secret').click()`);
    await delay(200);

    // Verify '?' button near edge clamps cleanly inside 420px narrow pane
    await cdp.eval(`document.querySelector('[aria-label="项目密码说明"]').click()`);
    await delay(150);
    const narrowTip = await cdp.eval(`(() => {
      const r = document.getElementById('gv-tooltip').getBoundingClientRect();
      return { left: r.left, right: r.right, vw: window.innerWidth };
    })()`);
    assert.ok(narrowTip.left >= 8 && narrowTip.right <= narrowTip.vw - 8, 'Narrow 420px tooltip must clamp inside viewport');
    results.push('420px 窄侧栏悬停提示气泡自动贴边防裁切通过');

    await cdp.eval(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))`);
    await cdp.eval(`(() => {
      document.getElementById('input-secret-repo').value = 'demo-owner/core-backend';
      document.getElementById('input-secret-name').value = 'PROD_DEPLOY_KEY';
      document.getElementById('input-secret-value').value = 'top-secret-deploy-value-999';
      document.getElementById('btn-upload-secret').click();
    })()`);
    await delay(350);
    assert.equal(await cdp.eval(`document.getElementById('input-secret-value').value`), '');
    const openedSecret = openSealedBoxForTest(capturedUploads[0].sealed, repoSecretKeyPair.publicKey, repoSecretKeyPair.secretKey);
    assert.equal(openedSecret, 'top-secret-deploy-value-999');
    assert.equal(await cdp.eval(`document.documentElement.scrollWidth > document.documentElement.clientWidth`), false);
    results.push('420px 窄屏无横向溢出 + 项目密码本地加密直传验通');
    await screenshot('ui-narrow-secret.png');

    // 4. Dark Theme (840x860) — Activity Log Tab (verify NO raw internal tool ids like settings_ui!)
    await loadPage('dark', 840, 860);
    await cdp.eval(`document.getElementById('tab-btn-audit').click()`);
    await delay(250);
    const auditText = await cdp.eval(`document.getElementById('audit-list').textContent`);
    assert.ok(auditText.includes('设置页'), 'Audit list must show human-readable Chinese tool labels');
    assert.ok(!auditText.includes('settings_ui'), 'Audit list must NOT leak raw internal id settings_ui');
    await cdp.eval(`document.querySelector('[data-filter="blocked"]').click()`);
    await delay(150);
    assert.equal(await cdp.eval(`document.querySelectorAll('.gv-audit-item').length`), 1);
    await cdp.eval(`document.querySelector('[data-filter="all"]').click()`);
    await delay(150);
    await screenshot('ui-dark-audit.png');
    results.push('操作记录中文化标签与拦截筛选验通（无内部英文代号）');

    console.log('UI E2E Acceptance PASSED:\n' + results.map((r) => `  ✔ ${r}`).join('\n'));
  } finally {
    if (cdp) await cdp.close();
    try {
      browser.kill('SIGKILL');
    } catch {
      // ignore
    }
    await new Promise((r) => server.close(r));
    await fs.rm(dataDir, { recursive: true, force: true });
    await fs.rm(userDataDir, { recursive: true, force: true }).catch(() => {});
  }
}

runUiAcceptance().catch((err) => {
  console.error('UI Acceptance FAILED:', err);
  process.exit(1);
});
