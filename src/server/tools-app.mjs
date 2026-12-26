import { z } from 'zod';
import { registerAppTool, RESOURCE_URI_META_KEY } from '@modelcontextprotocol/ext-apps/server';
import { APP_RESOURCE_URI, DISPLAY_NAME, PLUGIN_NAME } from '../shared/constants.mjs';
import { sealGitHubSecret } from './sealed-box.mjs';

const APP_ONLY_META = {
  ui: {
    visibility: ['app'],
  },
};

export function buildSettingsToolMeta(uiPlacement = 'sidebar') {
  const entrypoints =
    uiPlacement === 'aux_only'
      ? [{ type: 'aux_pane', title: DISPLAY_NAME }]
      : [
          { type: 'global', title: DISPLAY_NAME },
          { type: 'aux_pane', title: DISPLAY_NAME },
        ];

  return {
    ui: {
      resourceUri: APP_RESOURCE_URI,
    },
    [RESOURCE_URI_META_KEY]: APP_RESOURCE_URI,
    'com.google.antigravity/ui': {
      entrypoints,
    },
  };
}

function friendlyTokenError(rawError) {
  const msg = String(rawError || '');
  if (msg.includes('401') || /bad credentials/i.test(msg)) {
    return '这把钥匙无效或已过期，请回到 GitHub 重新生成一把再粘进来。';
  }
  if (msg.includes('403') && /rate limit/i.test(msg)) {
    return 'GitHub 暂时限制了访问频率，稍等几分钟再试。';
  }
  if (/fetch failed|ENOTFOUND|ETIMEDOUT|ECONNREFUSED|socket/i.test(msg)) {
    return '暂时连不上 GitHub，请检查一下网络或代理是否正常开启。';
  }
  return msg;
}

async function buildUiState(vault, store) {
  const [hasToken, tokenMeta, policy, auditLogs] = await Promise.all([
    vault.hasToken(),
    vault.getMetadata(),
    store.getPolicy(),
    store.readAuditLogs(100),
  ]);

  return {
    plugin: PLUGIN_NAME,
    displayName: DISPLAY_NAME,
    hasToken,
    tokenMeta: tokenMeta
      ? {
          scheme: tokenMeta.scheme || 'windows-dpapi-currentuser-v1',
          tokenKind: tokenMeta.tokenKind || 'Personal Access Token',
          tokenLength: tokenMeta.tokenLength || 0,
          savedAt: tokenMeta.savedAt || null,
          corrupted: Boolean(tokenMeta.corrupted),
          error: tokenMeta.error || null,
          lastCheck: tokenMeta.lastCheck || null,
        }
      : null,
    policy,
    auditLogs,
  };
}

export function registerAppTools(server, { vault, store, githubClient }) {
  const initialPolicy = typeof store.getPolicySync === 'function' ? store.getPolicySync() : { uiPlacement: 'sidebar' };

  const registeredSettingsTool = registerAppTool(
    server,
    'open_github_vault_settings',
    {
      title: '打开 GitHub 保险箱',
      description:
        'Open the GitHub Vault settings page so the user can save or replace their GitHub Key, check connection status, adjust safety switches or sidebar placement, upload repo secrets directly, or review activity history. Takes no required arguments.',
      inputSchema: {
        tab: z
          .enum(['key', 'policy', 'secret', 'audit'])
          .optional()
          .describe('Optional initial tab to open.'),
      },
      _meta: buildSettingsToolMeta(initialPolicy.uiPlacement),
    },
    async (args = {}) => {
      const state = await buildUiState(vault, store);
      const summaryLines = [
        `GitHub 保险箱：${state.hasToken ? '已加密保存钥匙' : '还没保存 GitHub 钥匙（请在打开的页面里粘贴保存）'}`,
      ];
      if (state.tokenMeta?.lastCheck?.login) {
        summaryLines.push(`已连接账号：@${state.tokenMeta.lastCheck.login}`);
      }
      summaryLines.push(
        `当前规则：只读模式=${state.policy.readOnly ? '开启' : '关闭'}，只管自己项目=${state.policy.ownReposOnly ? '开启' : '关闭'}，重点保护项目=${state.policy.protectedRepos.length} 个`,
      );

      return {
        content: [{ type: 'text', text: summaryLines.join('\n') }],
        structuredContent: {
          ...state,
          initialTab: args?.tab || 'key',
        },
      };
    },
  );

  // ---------------- APP-ONLY TOOLS (completely hidden from AI model) ----------------

  registerAppTool(
    server,
    'app_get_state',
    {
      title: '读取保险箱界面状态',
      description: 'App-only tool to load non-secret vault status, settings, and activity log.',
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      const state = await buildUiState(vault, store);
      return {
        content: [{ type: 'text', text: 'ok' }],
        structuredContent: state,
      };
    },
  );

  registerAppTool(
    server,
    'app_save_token',
    {
      title: '保存 GitHub 钥匙',
      description: 'App-only tool to encrypt and store the GitHub key locally via Windows DPAPI.',
      inputSchema: {
        token: z.string().min(10),
        verify: z.boolean().optional().default(true),
      },
      _meta: APP_ONLY_META,
    },
    async ({ token, verify = true }) => {
      try {
        await vault.saveToken(token);
        let verification = null;
        if (verify) {
          verification = await githubClient.verifyToken();
          if (verification && !verification.ok && verification.error) {
            verification = { ...verification, error: friendlyTokenError(verification.error) };
          }
        }
        await store.appendAudit(
          {
            tool: 'settings_ui',
            action: 'save_token',
            riskLevel: 'high',
            outcome: verification && !verification.ok ? 'warn' : 'ok',
            summary: verification?.ok
              ? `已加密保存 GitHub 钥匙并连上账号 @${verification.login}`
              : `已加密保存 GitHub 钥匙${verification?.error ? `（联网检查提示：${verification.error}）` : ''}`,
          },
          [token],
        );
        const state = await buildUiState(vault, store);
        return {
          content: [{ type: 'text', text: 'saved' }],
          structuredContent: { ok: true, verification, state },
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: err.message }],
          structuredContent: { ok: false, error: err.message },
        };
      }
    },
  );

  registerAppTool(
    server,
    'app_test_token',
    {
      title: '测试连接状态',
      description: 'App-only tool to test connectivity, account name, permissions, expiration, and quota.',
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      let verification = await githubClient.verifyToken();
      if (verification && !verification.ok && verification.error) {
        verification = { ...verification, error: friendlyTokenError(verification.error) };
      }
      const secrets = await vault.getRedactionSecrets();
      await store.appendAudit(
        {
          tool: 'settings_ui',
          action: 'test_token',
          riskLevel: 'read',
          outcome: verification.ok ? 'ok' : 'error',
          summary: verification.ok
            ? `连接正常：@${verification.login}（剩余可用次数 ${verification.rateLimitRemaining ?? '?'} / ${verification.rateLimitLimit ?? '?'}）`
            : `连接测试没通过：${verification.error}`,
        },
        secrets,
      );
      const state = await buildUiState(vault, store);
      return {
        content: [{ type: 'text', text: verification.ok ? 'ok' : verification.error || 'failed' }],
        structuredContent: { verification, state },
      };
    },
  );

  registerAppTool(
    server,
    'app_clear_token',
    {
      title: '清空已存钥匙',
      description: 'App-only tool to wipe the saved GitHub key from memory and encrypted disk file.',
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      await vault.clearToken();
      await store.appendAudit({
        tool: 'settings_ui',
        action: 'clear_token',
        riskLevel: 'high',
        outcome: 'ok',
        summary: '已清空保存的 GitHub 钥匙',
      });
      const state = await buildUiState(vault, store);
      return {
        content: [{ type: 'text', text: 'cleared' }],
        structuredContent: { ok: true, state },
      };
    },
  );

  registerAppTool(
    server,
    'app_save_policy',
    {
      title: '保存安全与显示设置',
      description: 'App-only tool to save readOnly, ownReposOnly, protectedRepos, protectedRepoMode, and uiPlacement.',
      inputSchema: {
        readOnly: z.boolean().optional(),
        ownReposOnly: z.boolean().optional(),
        protectedRepos: z.array(z.string()).optional(),
        protectedRepoMode: z.enum(['confirm', 'block']).optional(),
        uiPlacement: z.enum(['sidebar', 'aux_only']).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (patch) => {
      const prev = await store.getPolicy();
      const policy = await store.savePolicy(patch);

      // Dynamically update MCP App entrypoints and notify host when placement changes
      if (patch?.uiPlacement && policy.uiPlacement !== prev.uiPlacement) {
        registeredSettingsTool.update({
          _meta: buildSettingsToolMeta(policy.uiPlacement),
        });
      }

      const modeText = policy.protectedRepoMode === 'block' ? '一律不准改动' : '改动前弹窗确认';
      const placeText = policy.uiPlacement === 'aux_only' ? '仅在侧边栏与插件页打开' : '首页左侧栏常驻显示';
      await store.appendAudit({
        tool: 'settings_ui',
        action: 'save_policy',
        riskLevel: 'write',
        outcome: 'ok',
        summary: `已更新设置：只读=${policy.readOnly ? '开启' : '关闭'}，只管自己项目=${policy.ownReposOnly ? '开启' : '关闭'}，重点保护=${policy.protectedRepos.length} 个（${modeText}），入口=${placeText}`,
      });
      const state = await buildUiState(vault, store);
      return {
        content: [{ type: 'text', text: 'policy_saved' }],
        structuredContent: { ok: true, policy, state },
      };
    },
  );

  registerAppTool(
    server,
    'app_list_my_repos',
    {
      title: '加载我的项目列表',
      description: 'App-only tool to list repositories accessible to the saved key for picking protected repos.',
      inputSchema: {
        perPage: z.number().int().min(1).max(100).optional().default(50),
      },
      _meta: APP_ONLY_META,
    },
    async ({ perPage = 50 }) => {
      try {
        const res = await githubClient.apiRequest({
          method: 'GET',
          path: '/user/repos',
          query: { sort: 'updated', direction: 'desc', per_page: perPage, affiliation: 'owner,collaborator,organization_member' },
        });
        const repos = Array.isArray(res.data)
          ? res.data.map((r) => ({
              fullName: r.full_name,
              private: Boolean(r.private),
              defaultBranch: r.default_branch,
              updatedAt: r.updated_at,
            }))
          : [];
        return {
          content: [{ type: 'text', text: `loaded ${repos.length}` }],
          structuredContent: { ok: true, repos },
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: friendlyTokenError(err.message) }],
          structuredContent: { ok: false, error: friendlyTokenError(err.message), repos: [] },
        };
      }
    },
  );

  registerAppTool(
    server,
    'app_set_repo_secret',
    {
      title: '帮项目存第三方密码',
      description: 'App-only tool to encrypt and upload a repository Actions Secret directly from the UI without chat exposure.',
      inputSchema: {
        repoFullName: z.string().min(3),
        secretName: z.string().min(1).regex(/^[A-Za-z_][A-Za-z0-9_]*$/),
        secretValue: z.string().min(1),
      },
      _meta: APP_ONLY_META,
    },
    async ({ repoFullName, secretName, secretValue }) => {
      try {
        const cleanRepo = repoFullName.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '');
        const [owner, repo] = cleanRepo.split('/');
        if (!owner || !repo) throw new Error('项目名请按「用户名/项目名」格式填写，例如 xiaoming/my-app');

        const pkRes = await githubClient.apiRequest({
          method: 'GET',
          path: `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/actions/secrets/public-key`,
        });
        const encryptedValue = sealGitHubSecret(secretValue, pkRes.data.key);

        await githubClient.apiRequest({
          method: 'PUT',
          path: `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/actions/secrets/${encodeURIComponent(secretName)}`,
          body: {
            encrypted_value: encryptedValue,
            key_id: pkRes.data.key_id,
          },
        });

        const secrets = [...(await vault.getRedactionSecrets()), secretValue];
        await store.appendAudit(
          {
            tool: 'settings_ui',
            action: 'set_repo_secret',
            targetRepo: `${owner}/${repo}`,
            riskLevel: 'high',
            outcome: 'ok',
            summary: `已加密存入项目密码「${secretName}」`,
          },
          secrets,
        );

        const state = await buildUiState(vault, store);
        return {
          content: [{ type: 'text', text: 'secret_saved' }],
          structuredContent: { ok: true, state },
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: friendlyTokenError(err.message) }],
          structuredContent: { ok: false, error: friendlyTokenError(err.message) },
        };
      }
    },
  );

  registerAppTool(
    server,
    'app_clear_audit_logs',
    {
      title: '清空操作记录',
      description: 'App-only tool to clear local activity history.',
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      await store.clearAuditLogs();
      const state = await buildUiState(vault, store);
      return {
        content: [{ type: 'text', text: 'cleared' }],
        structuredContent: { ok: true, state },
      };
    },
  );

  return { registeredSettingsTool };
}
