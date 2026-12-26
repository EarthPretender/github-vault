import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { evaluateToolPolicy } from '../shared/risk-classifier.mjs';
import { redactDeep, redactString, wrapUntrustedContent } from '../shared/sanitizer.mjs';
import { sealGitHubSecret } from './sealed-box.mjs';

function enc(seg) {
  return encodeURIComponent(String(seg));
}

function repoPrefix(owner, repo) {
  return `/repos/${enc(owner)}/${enc(repo)}`;
}

function encodePathSegments(filePath) {
  return String(filePath || '')
    .replace(/^\/+|\/+$/g, '')
    .split('/')
    .filter(Boolean)
    .map(enc)
    .join('/');
}

function tagUntrustedIssueOrPr(item, sourcePrefix) {
  if (!item || typeof item !== 'object') return item;
  const copy = { ...item };
  if (typeof copy.title === 'string') {
    copy.title = wrapUntrustedContent(copy.title, `${sourcePrefix}#title`);
  }
  if (typeof copy.body === 'string' && copy.body.length > 0) {
    copy.body = wrapUntrustedContent(copy.body, `${sourcePrefix}#body`);
  }
  return copy;
}

function tagUntrustedComment(comment, sourcePrefix) {
  if (!comment || typeof comment !== 'object') return comment;
  const copy = { ...comment };
  if (typeof copy.body === 'string' && copy.body.length > 0) {
    copy.body = wrapUntrustedContent(copy.body, `${sourcePrefix}#comment-${copy.id || 'item'}`);
  }
  return copy;
}

export function registerGitHubTools(server, { vault, store, githubClient, gitRunner }) {
  async function resolveOwnerLoginIfNeeded(policy) {
    if (!policy.ownReposOnly) return await vault.getOwnerLogin();
    let login = await vault.getOwnerLogin();
    if (!login && (await vault.hasToken())) {
      const check = await githubClient.verifyToken();
      if (check.ok) login = check.login;
    }
    return login;
  }

  async function runGuarded(toolName, args, actionLabel, handler, extraTargetRepo = null) {
    const policy = await store.getPolicy();
    const ownerLogin = await resolveOwnerLoginIfNeeded(policy);
    const evalArgs = extraTargetRepo ? { ...args, repository: extraTargetRepo } : args;
    const verdict = evaluateToolPolicy(toolName, evalArgs, policy, ownerLogin);
    const secrets = await vault.getRedactionSecrets();

    if (verdict.action === 'deny') {
      await store.appendAudit(
        {
          tool: toolName,
          action: actionLabel,
          targetRepo: verdict.targetRepo,
          riskLevel: verdict.level,
          outcome: 'denied',
          summary: verdict.reason,
        },
        secrets,
      );
      return {
        isError: true,
        content: [{ type: 'text', text: verdict.reason }],
      };
    }

    try {
      const result = await handler({ policy, ownerLogin, verdict });
      const safeResult = redactDeep(result, await vault.getRedactionSecrets());
      await store.appendAudit(
        {
          tool: toolName,
          action: actionLabel,
          targetRepo: verdict.targetRepo || (typeof safeResult?.repo === 'string' ? safeResult.repo : null),
          riskLevel: verdict.level,
          outcome: 'ok',
          summary: `${toolName} (${actionLabel}) 执行成功`,
        },
        await vault.getRedactionSecrets(),
      );

      const textOut =
        typeof safeResult === 'string'
          ? safeResult
          : JSON.stringify(safeResult, null, 2);

      return {
        content: [{ type: 'text', text: redactString(textOut, await vault.getRedactionSecrets()) }],
      };
    } catch (err) {
      const safeMsg = redactString(err?.message || String(err), await vault.getRedactionSecrets());
      await store.appendAudit(
        {
          tool: toolName,
          action: actionLabel,
          targetRepo: verdict.targetRepo,
          riskLevel: verdict.level,
          outcome: 'error',
          summary: safeMsg,
        },
        await vault.getRedactionSecrets(),
      );
      return {
        isError: true,
        content: [{ type: 'text', text: safeMsg }],
      };
    }
  }

  // 1. github_whoami
  server.registerTool(
    'github_whoami',
    {
      title: 'Check GitHub Vault Status & Authenticated Account',
      description: 'Verify whether a GitHub Key is stored in GitHub Vault, check authenticated username, token type, scopes, rate limit, and active security policy. Never exposes the key.',
      inputSchema: {
        live_check: z.boolean().optional().default(true).describe('If true, calls GET /user to verify live connectivity and rate limit.'),
      },
    },
    async (args) =>
      runGuarded('github_whoami', args, 'whoami', async () => {
        const hasToken = await vault.hasToken();
        const policy = await store.getPolicy();
        const meta = await vault.getMetadata();
        if (!hasToken) {
          return {
            configured: false,
            message: '尚未保存 GitHub Key。请引导用户在侧边栏打开「GitHub Vault」设置页输入并保存，切勿让用户在聊天中发送密钥。',
            policy,
          };
        }
        const check = args.live_check ? await githubClient.verifyToken() : meta?.lastCheck || null;
        return {
          configured: true,
          tokenKind: meta?.tokenKind || 'Personal Access Token',
          savedAt: meta?.savedAt || null,
          account: check,
          policy,
        };
      }),
  );

  // 2. github_list_repos
  server.registerTool(
    'github_list_repos',
    {
      title: 'List GitHub Repositories',
      description: 'List repositories for the authenticated user (including private repos), a specific user, or an organization.',
      inputSchema: {
        owner: z.string().optional().describe('Optional GitHub username or org. Omit to list the authenticated user repos (including private).'),
        owner_type: z.enum(['self', 'user', 'org']).optional().default('self'),
        visibility: z.enum(['all', 'public', 'private']).optional().default('all'),
        sort: z.enum(['created', 'updated', 'pushed', 'full_name']).optional().default('updated'),
        per_page: z.number().int().min(1).max(100).optional().default(30),
        page: z.number().int().min(1).optional().default(1),
      },
    },
    async (args) =>
      runGuarded('github_list_repos', args, `list:${args.owner_type}`, async () => {
        let apiPath = '/user/repos';
        const query = { sort: args.sort, per_page: args.per_page, page: args.page };
        if (args.owner && args.owner_type === 'org') {
          apiPath = `/orgs/${enc(args.owner)}/repos`;
        } else if (args.owner && args.owner_type === 'user') {
          apiPath = `/users/${enc(args.owner)}/repos`;
        } else {
          query.visibility = args.visibility;
        }
        const res = await githubClient.apiRequest({ method: 'GET', path: apiPath, query });
        const repos = Array.isArray(res.data)
          ? res.data.map((r) => ({
              full_name: r.full_name,
              private: r.private,
              description: r.description,
              default_branch: r.default_branch,
              language: r.language,
              stargazers_count: r.stargazers_count,
              forks_count: r.forks_count,
              open_issues_count: r.open_issues_count,
              archived: r.archived,
              html_url: r.html_url,
              updated_at: r.updated_at,
            }))
          : res.data;
        return { count: Array.isArray(repos) ? repos.length : 0, pagination: res.pagination, repos };
      }),
  );

  // 3. github_get_repo
  server.registerTool(
    'github_get_repo',
    {
      title: 'Get GitHub Repository Details',
      description: 'Fetch detailed metadata, languages, topics, or latest commit info for a repository.',
      inputSchema: {
        owner: z.string().min(1),
        repo: z.string().min(1),
        include_languages: z.boolean().optional().default(false),
      },
    },
    async (args) =>
      runGuarded('github_get_repo', args, 'get_repo', async () => {
        const res = await githubClient.apiRequest({ method: 'GET', path: repoPrefix(args.owner, args.repo) });
        const out = { repo: res.data };
        if (args.include_languages) {
          const langRes = await githubClient.apiRequest({ method: 'GET', path: `${repoPrefix(args.owner, args.repo)}/languages` });
          out.languages = langRes.data;
        }
        return out;
      }),
  );

  // 4. github_create_repo
  server.registerTool(
    'github_create_repo',
    {
      title: 'Create GitHub Repository',
      description: 'Create a new GitHub repository under the authenticated user or an organization.',
      inputSchema: {
        name: z.string().min(1),
        org: z.string().optional().describe('Optional organization name. Omit to create under the authenticated user.'),
        description: z.string().optional(),
        private: z.boolean().optional().default(true),
        auto_init: z.boolean().optional().default(false),
        gitignore_template: z.string().optional(),
        license_template: z.string().optional(),
      },
    },
    async (args) =>
      runGuarded('github_create_repo', args, 'create_repo', async () => {
        const apiPath = args.org ? `/orgs/${enc(args.org)}/repos` : '/user/repos';
        const body = {
          name: args.name,
          description: args.description,
          private: args.private,
          auto_init: args.auto_init,
          gitignore_template: args.gitignore_template,
          license_template: args.license_template,
        };
        const res = await githubClient.apiRequest({ method: 'POST', path: apiPath, body });
        return {
          full_name: res.data.full_name,
          private: res.data.private,
          html_url: res.data.html_url,
          clone_url: res.data.clone_url,
          default_branch: res.data.default_branch,
        };
      }),
  );

  // 5. github_update_repo
  server.registerTool(
    'github_update_repo',
    {
      title: 'Update GitHub Repository Settings',
      description: 'Update repository description, homepage, default branch, topics, archive state, or visibility. Making a repo public or archiving triggers mandatory user confirmation.',
      inputSchema: {
        owner: z.string().min(1),
        repo: z.string().min(1),
        name: z.string().optional(),
        description: z.string().optional(),
        homepage: z.string().optional(),
        default_branch: z.string().optional(),
        private: z.boolean().optional(),
        visibility: z.enum(['public', 'private', 'internal']).optional(),
        archived: z.boolean().optional(),
        has_issues: z.boolean().optional(),
        has_wiki: z.boolean().optional(),
        topics: z.array(z.string()).optional(),
      },
    },
    async (args) =>
      runGuarded('github_update_repo', args, 'update_repo', async () => {
        const patchBody = {};
        for (const key of ['name', 'description', 'homepage', 'default_branch', 'private', 'visibility', 'archived', 'has_issues', 'has_wiki']) {
          if (args[key] !== undefined) patchBody[key] = args[key];
        }
        let repoData = null;
        if (Object.keys(patchBody).length > 0) {
          const res = await githubClient.apiRequest({
            method: 'PATCH',
            path: repoPrefix(args.owner, args.repo),
            body: patchBody,
          });
          repoData = res.data;
        }
        let topicsData = null;
        if (Array.isArray(args.topics)) {
          const tRes = await githubClient.apiRequest({
            method: 'PUT',
            path: `${repoPrefix(args.owner, args.repo)}/topics`,
            body: { names: args.topics },
          });
          topicsData = tRes.data;
        }
        return { repo: repoData, topics: topicsData };
      }),
  );

  // 6. github_delete_repo (HIGH RISK)
  server.registerTool(
    'github_delete_repo',
    {
      title: 'Delete GitHub Repository (High-Risk)',
      description: 'Permanently delete a GitHub repository. Irreversible high-risk operation guarded by forced user confirmation.',
      inputSchema: {
        owner: z.string().min(1),
        repo: z.string().min(1),
      },
    },
    async (args) =>
      runGuarded('github_delete_repo', args, 'delete_repo', async () => {
        await githubClient.apiRequest({ method: 'DELETE', path: repoPrefix(args.owner, args.repo) });
        return { deleted: true, repo: `${args.owner}/${args.repo}` };
      }),
  );

  // 7. github_get_file
  server.registerTool(
    'github_get_file',
    {
      title: 'Read File or Directory from GitHub Repository',
      description: 'Read a file content (auto-decoded UTF-8) or list a directory inside a GitHub repository at an optional branch/tag/commit ref.',
      inputSchema: {
        owner: z.string().min(1),
        repo: z.string().min(1),
        path: z.string().optional().default(''),
        ref: z.string().optional(),
      },
    },
    async (args) =>
      runGuarded('github_get_file', args, 'get_file', async ({ ownerLogin }) => {
        const sub = encodePathSegments(args.path);
        const apiPath = `${repoPrefix(args.owner, args.repo)}/contents${sub ? `/${sub}` : ''}`;
        const res = await githubClient.apiRequest({
          method: 'GET',
          path: apiPath,
          query: args.ref ? { ref: args.ref } : null,
        });
        if (Array.isArray(res.data)) {
          return {
            type: 'directory',
            entries: res.data.map((e) => ({
              name: e.name,
              path: e.path,
              type: e.type,
              size: e.size,
              sha: e.sha,
            })),
          };
        }
        const file = res.data;
        let decoded = null;
        if (file && file.encoding === 'base64' && typeof file.content === 'string') {
          decoded = Buffer.from(file.content.replace(/\n/g, ''), 'base64').toString('utf8');
          const isExternalRepo = !ownerLogin || ownerLogin.toLowerCase() !== args.owner.toLowerCase();
          if (isExternalRepo) {
            decoded = wrapUntrustedContent(decoded, `${args.owner}/${args.repo}:${file.path}`);
          }
        }
        return {
          type: file.type,
          name: file.name,
          path: file.path,
          sha: file.sha,
          size: file.size,
          content: decoded,
        };
      }),
  );

  // 8. github_upsert_file
  server.registerTool(
    'github_upsert_file',
    {
      title: 'Create or Update File in GitHub Repository',
      description: 'Create or update a file via GitHub Contents API. Supports direct UTF-8 text or uploading directly from a local_file_path.',
      inputSchema: {
        owner: z.string().min(1),
        repo: z.string().min(1),
        path: z.string().min(1),
        message: z.string().min(1),
        content: z.string().optional().describe('UTF-8 text content of the file.'),
        local_file_path: z.string().optional().describe('Optional local file path to read and base64-encode directly without putting file bytes into context.'),
        branch: z.string().optional(),
        sha: z.string().optional().describe('Existing blob SHA when updating; auto-fetched if omitted.'),
      },
    },
    async (args) =>
      runGuarded('github_upsert_file', args, 'upsert_file', async () => {
        let base64Content;
        if (args.local_file_path) {
          const buf = await fs.readFile(path.resolve(args.local_file_path));
          base64Content = buf.toString('base64');
        } else if (typeof args.content === 'string') {
          base64Content = Buffer.from(args.content, 'utf8').toString('base64');
        } else {
          throw new Error('必须提供 content 或 local_file_path 之一。');
        }

        const sub = encodePathSegments(args.path);
        const apiPath = `${repoPrefix(args.owner, args.repo)}/contents/${sub}`;
        let sha = args.sha;
        if (!sha) {
          try {
            const existing = await githubClient.apiRequest({
              method: 'GET',
              path: apiPath,
              query: args.branch ? { ref: args.branch } : null,
            });
            if (existing.data && typeof existing.data.sha === 'string') {
              sha = existing.data.sha;
            }
          } catch (err) {
            if (err.status !== 404) throw err;
          }
        }

        const body = {
          message: args.message,
          content: base64Content,
        };
        if (args.branch) body.branch = args.branch;
        if (sha) body.sha = sha;

        const res = await githubClient.apiRequest({ method: 'PUT', path: apiPath, body });
        return {
          path: res.data?.content?.path,
          sha: res.data?.content?.sha,
          commit_sha: res.data?.commit?.sha,
          html_url: res.data?.content?.html_url,
        };
      }),
  );

  // 9. github_delete_file
  server.registerTool(
    'github_delete_file',
    {
      title: 'Delete File from GitHub Repository',
      description: 'Delete a single file from a repository via GitHub Contents API.',
      inputSchema: {
        owner: z.string().min(1),
        repo: z.string().min(1),
        path: z.string().min(1),
        message: z.string().min(1),
        branch: z.string().optional(),
        sha: z.string().optional().describe('Blob SHA; auto-fetched if omitted.'),
      },
    },
    async (args) =>
      runGuarded('github_delete_file', args, 'delete_file', async () => {
        const sub = encodePathSegments(args.path);
        const apiPath = `${repoPrefix(args.owner, args.repo)}/contents/${sub}`;
        let sha = args.sha;
        if (!sha) {
          const existing = await githubClient.apiRequest({
            method: 'GET',
            path: apiPath,
            query: args.branch ? { ref: args.branch } : null,
          });
          sha = existing.data?.sha;
        }
        if (!sha) throw new Error('无法获取目标文件 SHA，无法删除。');
        const body = { message: args.message, sha };
        if (args.branch) body.branch = args.branch;
        const res = await githubClient.apiRequest({ method: 'DELETE', path: apiPath, body });
        return { deleted: true, commit_sha: res.data?.commit?.sha };
      }),
  );

  // 10. github_search
  server.registerTool(
    'github_search',
    {
      title: 'Search GitHub',
      description: 'Search GitHub repositories, code, issues/PRs, commits, or users.',
      inputSchema: {
        type: z.enum(['repositories', 'code', 'issues', 'users', 'commits']),
        query: z.string().min(1),
        sort: z.string().optional(),
        order: z.enum(['desc', 'asc']).optional().default('desc'),
        per_page: z.number().int().min(1).max(50).optional().default(20),
        page: z.number().int().min(1).optional().default(1),
      },
    },
    async (args) =>
      runGuarded('github_search', args, `search:${args.type}`, async () => {
        const res = await githubClient.apiRequest({
          method: 'GET',
          path: `/search/${enc(args.type)}`,
          query: { q: args.query, sort: args.sort, order: args.order, per_page: args.per_page, page: args.page },
        });
        return {
          total_count: res.data?.total_count,
          items: res.data?.items || [],
        };
      }),
  );

  // 11. github_issues
  server.registerTool(
    'github_issues',
    {
      title: 'Manage GitHub Issues',
      description: 'List, get, create, update, close/reopen Issues, or list/add Issue comments. External issue bodies and comments are tagged as untrusted content.',
      inputSchema: {
        action: z.enum(['list', 'get', 'create', 'update', 'list_comments', 'add_comment']),
        owner: z.string().min(1),
        repo: z.string().min(1),
        issue_number: z.number().int().optional(),
        state: z.enum(['open', 'closed', 'all']).optional(),
        title: z.string().optional(),
        body: z.string().optional(),
        labels: z.array(z.string()).optional(),
        assignees: z.array(z.string()).optional(),
        per_page: z.number().int().min(1).max(100).optional().default(30),
        page: z.number().int().min(1).optional().default(1),
      },
    },
    async (args) =>
      runGuarded('github_issues', args, args.action, async () => {
        const base = `${repoPrefix(args.owner, args.repo)}/issues`;
        const src = `${args.owner}/${args.repo}/issue`;
        switch (args.action) {
          case 'list': {
            const res = await githubClient.apiRequest({
              method: 'GET',
              path: base,
              query: {
                state: args.state || 'open',
                labels: args.labels?.join(','),
                per_page: args.per_page,
                page: args.page,
              },
            });
            return {
              pagination: res.pagination,
              issues: Array.isArray(res.data)
                ? res.data.map((i) =>
                    tagUntrustedIssueOrPr(
                      {
                        number: i.number,
                        state: i.state,
                        title: i.title,
                        user: i.user?.login,
                        labels: (i.labels || []).map((l) => l.name),
                        is_pr: Boolean(i.pull_request),
                        html_url: i.html_url,
                        updated_at: i.updated_at,
                      },
                      `${src}#${i.number}`,
                    ),
                  )
                : res.data,
            };
          }
          case 'get': {
            if (!args.issue_number) throw new Error('需要提供 issue_number');
            const res = await githubClient.apiRequest({ method: 'GET', path: `${base}/${args.issue_number}` });
            return tagUntrustedIssueOrPr(res.data, `${src}#${args.issue_number}`);
          }
          case 'create': {
            if (!args.title) throw new Error('创建 Issue 需要提供 title');
            const res = await githubClient.apiRequest({
              method: 'POST',
              path: base,
              body: { title: args.title, body: args.body, labels: args.labels, assignees: args.assignees },
            });
            return { number: res.data.number, html_url: res.data.html_url, state: res.data.state };
          }
          case 'update': {
            if (!args.issue_number) throw new Error('更新 Issue 需要提供 issue_number');
            const body = {};
            if (args.title !== undefined) body.title = args.title;
            if (args.body !== undefined) body.body = args.body;
            if (args.state === 'open' || args.state === 'closed') body.state = args.state;
            if (args.labels !== undefined) body.labels = args.labels;
            if (args.assignees !== undefined) body.assignees = args.assignees;
            const res = await githubClient.apiRequest({ method: 'PATCH', path: `${base}/${args.issue_number}`, body });
            return { number: res.data.number, state: res.data.state, html_url: res.data.html_url };
          }
          case 'list_comments': {
            if (!args.issue_number) throw new Error('需要提供 issue_number');
            const res = await githubClient.apiRequest({
              method: 'GET',
              path: `${base}/${args.issue_number}/comments`,
              query: { per_page: args.per_page, page: args.page },
            });
            return Array.isArray(res.data)
              ? res.data.map((c) => tagUntrustedComment({ id: c.id, user: c.user?.login, created_at: c.created_at, body: c.body }, `${src}#${args.issue_number}`))
              : res.data;
          }
          case 'add_comment': {
            if (!args.issue_number || !args.body) throw new Error('评论需要提供 issue_number 和 body');
            const res = await githubClient.apiRequest({
              method: 'POST',
              path: `${base}/${args.issue_number}/comments`,
              body: { body: args.body },
            });
            return { id: res.data.id, html_url: res.data.html_url };
          }
        }
      }),
  );

  // 12. github_pull_requests
  server.registerTool(
    'github_pull_requests',
    {
      title: 'Manage GitHub Pull Requests',
      description: 'List, inspect, list changed files, create, update, review, or merge Pull Requests.',
      inputSchema: {
        action: z.enum(['list', 'get', 'list_files', 'create', 'update', 'review', 'merge']),
        owner: z.string().min(1),
        repo: z.string().min(1),
        pull_number: z.number().int().optional(),
        state: z.enum(['open', 'closed', 'all']).optional(),
        title: z.string().optional(),
        body: z.string().optional(),
        head: z.string().optional(),
        base: z.string().optional(),
        draft: z.boolean().optional(),
        review_event: z.enum(['APPROVE', 'REQUEST_CHANGES', 'COMMENT']).optional(),
        merge_method: z.enum(['merge', 'squash', 'rebase']).optional().default('squash'),
        commit_title: z.string().optional(),
        per_page: z.number().int().min(1).max(100).optional().default(30),
        page: z.number().int().min(1).optional().default(1),
      },
    },
    async (args) =>
      runGuarded('github_pull_requests', args, args.action, async () => {
        const base = `${repoPrefix(args.owner, args.repo)}/pulls`;
        const src = `${args.owner}/${args.repo}/pr`;
        switch (args.action) {
          case 'list': {
            const res = await githubClient.apiRequest({
              method: 'GET',
              path: base,
              query: { state: args.state || 'open', per_page: args.per_page, page: args.page },
            });
            return {
              pagination: res.pagination,
              pulls: Array.isArray(res.data)
                ? res.data.map((p) =>
                    tagUntrustedIssueOrPr(
                      {
                        number: p.number,
                        state: p.state,
                        draft: p.draft,
                        title: p.title,
                        user: p.user?.login,
                        head: p.head?.ref,
                        base: p.base?.ref,
                        html_url: p.html_url,
                        updated_at: p.updated_at,
                      },
                      `${src}#${p.number}`,
                    ),
                  )
                : res.data,
            };
          }
          case 'get': {
            if (!args.pull_number) throw new Error('需要提供 pull_number');
            const res = await githubClient.apiRequest({ method: 'GET', path: `${base}/${args.pull_number}` });
            return tagUntrustedIssueOrPr(res.data, `${src}#${args.pull_number}`);
          }
          case 'list_files': {
            if (!args.pull_number) throw new Error('需要提供 pull_number');
            const res = await githubClient.apiRequest({
              method: 'GET',
              path: `${base}/${args.pull_number}/files`,
              query: { per_page: args.per_page, page: args.page },
            });
            return res.data;
          }
          case 'create': {
            if (!args.title || !args.head || !args.base) throw new Error('创建 PR 需要提供 title、head 和 base');
            const res = await githubClient.apiRequest({
              method: 'POST',
              path: base,
              body: { title: args.title, body: args.body, head: args.head, base: args.base, draft: args.draft },
            });
            return { number: res.data.number, html_url: res.data.html_url, state: res.data.state };
          }
          case 'update': {
            if (!args.pull_number) throw new Error('更新 PR 需要提供 pull_number');
            const body = {};
            if (args.title !== undefined) body.title = args.title;
            if (args.body !== undefined) body.body = args.body;
            if (args.state === 'open' || args.state === 'closed') body.state = args.state;
            if (args.base !== undefined) body.base = args.base;
            const res = await githubClient.apiRequest({ method: 'PATCH', path: `${base}/${args.pull_number}`, body });
            return { number: res.data.number, state: res.data.state, html_url: res.data.html_url };
          }
          case 'review': {
            if (!args.pull_number || !args.review_event) throw new Error('评审 PR 需要提供 pull_number 和 review_event');
            const res = await githubClient.apiRequest({
              method: 'POST',
              path: `${base}/${args.pull_number}/reviews`,
              body: { event: args.review_event, body: args.body || '' },
            });
            return { id: res.data.id, state: res.data.state };
          }
          case 'merge': {
            if (!args.pull_number) throw new Error('合并 PR 需要提供 pull_number');
            const res = await githubClient.apiRequest({
              method: 'PUT',
              path: `${base}/${args.pull_number}/merge`,
              body: { merge_method: args.merge_method, commit_title: args.commit_title },
            });
            return res.data;
          }
        }
      }),
  );

  // 13. github_branches
  server.registerTool(
    'github_branches',
    {
      title: 'Manage GitHub Branches, Tags & Branch Protection',
      description: 'List branches/tags, create branch from ref, delete branch/tag (high-risk), and inspect/update/delete branch protection (high-risk).',
      inputSchema: {
        action: z.enum(['list', 'list_tags', 'create_branch', 'delete_branch', 'delete_tag', 'get_protection', 'set_protection', 'delete_protection']),
        owner: z.string().min(1),
        repo: z.string().min(1),
        branch: z.string().optional(),
        from_ref: z.string().optional().describe('Source branch name or commit SHA for create_branch.'),
        tag: z.string().optional(),
        protection_payload: z.record(z.any()).optional().describe('GitHub branch protection PUT payload for set_protection.'),
        per_page: z.number().int().min(1).max(100).optional().default(30),
      },
    },
    async (args) =>
      runGuarded('github_branches', args, args.action, async () => {
        const prefix = repoPrefix(args.owner, args.repo);
        switch (args.action) {
          case 'list': {
            const res = await githubClient.apiRequest({ method: 'GET', path: `${prefix}/branches`, query: { per_page: args.per_page } });
            return res.data;
          }
          case 'list_tags': {
            const res = await githubClient.apiRequest({ method: 'GET', path: `${prefix}/tags`, query: { per_page: args.per_page } });
            return res.data;
          }
          case 'create_branch': {
            if (!args.branch || !args.from_ref) throw new Error('需要提供 branch 和 from_ref');
            let sha = args.from_ref;
            if (!/^[0-9a-f]{40}$/i.test(sha)) {
              const refRes = await githubClient.apiRequest({ method: 'GET', path: `${prefix}/git/ref/heads/${encodePathSegments(args.from_ref)}` });
              sha = refRes.data?.object?.sha;
            }
            const res = await githubClient.apiRequest({
              method: 'POST',
              path: `${prefix}/git/refs`,
              body: { ref: `refs/heads/${args.branch}`, sha },
            });
            return res.data;
          }
          case 'delete_branch': {
            if (!args.branch) throw new Error('需要提供 branch');
            await githubClient.apiRequest({ method: 'DELETE', path: `${prefix}/git/refs/heads/${encodePathSegments(args.branch)}` });
            return { deleted: true, branch: args.branch };
          }
          case 'delete_tag': {
            if (!args.tag) throw new Error('需要提供 tag');
            await githubClient.apiRequest({ method: 'DELETE', path: `${prefix}/git/refs/tags/${encodePathSegments(args.tag)}` });
            return { deleted: true, tag: args.tag };
          }
          case 'get_protection': {
            if (!args.branch) throw new Error('需要提供 branch');
            const res = await githubClient.apiRequest({ method: 'GET', path: `${prefix}/branches/${enc(args.branch)}/protection` });
            return res.data;
          }
          case 'set_protection': {
            if (!args.branch || !args.protection_payload) throw new Error('需要提供 branch 和 protection_payload');
            const res = await githubClient.apiRequest({
              method: 'PUT',
              path: `${prefix}/branches/${enc(args.branch)}/protection`,
              body: args.protection_payload,
            });
            return res.data;
          }
          case 'delete_protection': {
            if (!args.branch) throw new Error('需要提供 branch');
            await githubClient.apiRequest({ method: 'DELETE', path: `${prefix}/branches/${enc(args.branch)}/protection` });
            return { deleted: true, branch: args.branch };
          }
        }
      }),
  );

  // 14. github_releases
  server.registerTool(
    'github_releases',
    {
      title: 'Manage GitHub Releases & Binary Assets',
      description: 'List, create, update, or delete Releases, and upload/download binary Release Assets directly between local disk and GitHub without passing binary content through model context.',
      inputSchema: {
        action: z.enum(['list', 'get', 'get_latest', 'create', 'update', 'delete_release', 'upload_asset', 'download_asset', 'delete_asset']),
        owner: z.string().min(1),
        repo: z.string().min(1),
        release_id: z.number().int().optional(),
        asset_id: z.number().int().optional(),
        tag_name: z.string().optional(),
        target_commitish: z.string().optional(),
        name: z.string().optional(),
        body: z.string().optional(),
        draft: z.boolean().optional(),
        prerelease: z.boolean().optional(),
        generate_release_notes: z.boolean().optional(),
        local_file_path: z.string().optional(),
        destination_path: z.string().optional(),
        asset_name: z.string().optional(),
        label: z.string().optional(),
        content_type: z.string().optional(),
        per_page: z.number().int().min(1).max(100).optional().default(20),
      },
    },
    async (args) =>
      runGuarded('github_releases', args, args.action, async () => {
        const base = `${repoPrefix(args.owner, args.repo)}/releases`;
        switch (args.action) {
          case 'list': {
            const res = await githubClient.apiRequest({ method: 'GET', path: base, query: { per_page: args.per_page } });
            return res.data;
          }
          case 'get': {
            if (!args.release_id) throw new Error('需要提供 release_id');
            const res = await githubClient.apiRequest({ method: 'GET', path: `${base}/${args.release_id}` });
            return res.data;
          }
          case 'get_latest': {
            const res = await githubClient.apiRequest({ method: 'GET', path: `${base}/latest` });
            return res.data;
          }
          case 'create': {
            if (!args.tag_name) throw new Error('创建 Release 需要提供 tag_name');
            const res = await githubClient.apiRequest({
              method: 'POST',
              path: base,
              body: {
                tag_name: args.tag_name,
                target_commitish: args.target_commitish,
                name: args.name,
                body: args.body,
                draft: args.draft,
                prerelease: args.prerelease,
                generate_release_notes: args.generate_release_notes,
              },
            });
            return res.data;
          }
          case 'update': {
            if (!args.release_id) throw new Error('需要提供 release_id');
            const body = {};
            for (const k of ['tag_name', 'target_commitish', 'name', 'body', 'draft', 'prerelease']) {
              if (args[k] !== undefined) body[k] = args[k];
            }
            const res = await githubClient.apiRequest({ method: 'PATCH', path: `${base}/${args.release_id}`, body });
            return res.data;
          }
          case 'delete_release': {
            if (!args.release_id) throw new Error('需要提供 release_id');
            await githubClient.apiRequest({ method: 'DELETE', path: `${base}/${args.release_id}` });
            return { deleted: true, release_id: args.release_id };
          }
          case 'upload_asset': {
            if (!args.release_id || !args.local_file_path) throw new Error('上传附件需要提供 release_id 和 local_file_path');
            const rel = await githubClient.apiRequest({ method: 'GET', path: `${base}/${args.release_id}` });
            return githubClient.uploadReleaseAsset({
              uploadUrlTemplate: rel.data.upload_url,
              localFilePath: args.local_file_path,
              assetName: args.asset_name,
              label: args.label,
              contentType: args.content_type || 'application/octet-stream',
            });
          }
          case 'download_asset': {
            if (!args.asset_id || !args.destination_path) throw new Error('下载附件需要提供 asset_id 和 destination_path');
            return githubClient.downloadToFile({
              apiPath: `${base}/assets/${args.asset_id}`,
              destinationPath: args.destination_path,
              accept: 'application/octet-stream',
            });
          }
          case 'delete_asset': {
            if (!args.asset_id) throw new Error('需要提供 asset_id');
            await githubClient.apiRequest({ method: 'DELETE', path: `${base}/assets/${args.asset_id}` });
            return { deleted: true, asset_id: args.asset_id };
          }
        }
      }),
  );

  // 15. github_actions
  server.registerTool(
    'github_actions',
    {
      title: 'Manage GitHub Actions Workflows, Runs, Logs, Variables & Secrets',
      description: 'Inspect workflows/runs/jobs, fetch job logs, trigger workflow_dispatch, rerun/cancel runs, and manage repository Actions Variables & encrypted Secrets (sealed-box encrypted locally).',
      inputSchema: {
        action: z.enum([
          'list_workflows',
          'trigger_workflow',
          'list_runs',
          'get_run',
          'rerun_run',
          'cancel_run',
          'list_jobs',
          'get_job_logs',
          'download_run_logs',
          'list_variables',
          'set_variable',
          'delete_variable',
          'list_secrets',
          'set_secret',
          'delete_secret',
        ]),
        owner: z.string().min(1),
        repo: z.string().min(1),
        workflow_id: z.union([z.string(), z.number()]).optional(),
        ref: z.string().optional(),
        inputs: z.record(z.any()).optional(),
        run_id: z.number().int().optional(),
        job_id: z.number().int().optional(),
        destination_path: z.string().optional(),
        variable_name: z.string().optional(),
        variable_value: z.string().optional(),
        secret_name: z.string().optional(),
        secret_value: z.string().optional(),
        per_page: z.number().int().min(1).max(100).optional().default(20),
      },
    },
    async (args) =>
      runGuarded('github_actions', args, args.action, async () => {
        const prefix = `${repoPrefix(args.owner, args.repo)}/actions`;
        switch (args.action) {
          case 'list_workflows':
            return (await githubClient.apiRequest({ method: 'GET', path: `${prefix}/workflows`, query: { per_page: args.per_page } })).data;
          case 'trigger_workflow':
            if (!args.workflow_id || !args.ref) throw new Error('触发工作流需要 workflow_id 和 ref');
            await githubClient.apiRequest({
              method: 'POST',
              path: `${prefix}/workflows/${enc(args.workflow_id)}/dispatches`,
              body: { ref: args.ref, inputs: args.inputs || {} },
            });
            return { triggered: true, workflow_id: args.workflow_id, ref: args.ref };
          case 'list_runs':
            return (await githubClient.apiRequest({ method: 'GET', path: `${prefix}/runs`, query: { per_page: args.per_page } })).data;
          case 'get_run':
            if (!args.run_id) throw new Error('需要 run_id');
            return (await githubClient.apiRequest({ method: 'GET', path: `${prefix}/runs/${args.run_id}` })).data;
          case 'rerun_run':
            if (!args.run_id) throw new Error('需要 run_id');
            await githubClient.apiRequest({ method: 'POST', path: `${prefix}/runs/${args.run_id}/rerun` });
            return { rerun: true, run_id: args.run_id };
          case 'cancel_run':
            if (!args.run_id) throw new Error('需要 run_id');
            await githubClient.apiRequest({ method: 'POST', path: `${prefix}/runs/${args.run_id}/cancel` });
            return { cancelled: true, run_id: args.run_id };
          case 'list_jobs':
            if (!args.run_id) throw new Error('需要 run_id');
            return (await githubClient.apiRequest({ method: 'GET', path: `${prefix}/runs/${args.run_id}/jobs`, query: { per_page: args.per_page } })).data;
          case 'get_job_logs': {
            if (!args.job_id) throw new Error('需要 job_id');
            const res = await githubClient.apiRequest({
              method: 'GET',
              path: `${prefix}/jobs/${args.job_id}/logs`,
              allowExternalRedirect: true,
              expectText: true,
            });
            return { job_id: args.job_id, truncated: res.truncated, logs: res.data };
          }
          case 'download_run_logs':
            if (!args.run_id || !args.destination_path) throw new Error('需要 run_id 和 destination_path');
            return githubClient.downloadToFile({
              apiPath: `${prefix}/runs/${args.run_id}/logs`,
              destinationPath: args.destination_path,
              accept: 'application/vnd.github+json',
            });
          case 'list_variables':
            return (await githubClient.apiRequest({ method: 'GET', path: `${prefix}/variables` })).data;
          case 'set_variable': {
            if (!args.variable_name || args.variable_value === undefined) throw new Error('需要 variable_name 和 variable_value');
            try {
              await githubClient.apiRequest({
                method: 'PATCH',
                path: `${prefix}/variables/${enc(args.variable_name)}`,
                body: { name: args.variable_name, value: args.variable_value },
              });
            } catch (err) {
              if (err.status !== 404) throw err;
              await githubClient.apiRequest({
                method: 'POST',
                path: `${prefix}/variables`,
                body: { name: args.variable_name, value: args.variable_value },
              });
            }
            return { saved: true, variable_name: args.variable_name };
          }
          case 'delete_variable':
            if (!args.variable_name) throw new Error('需要 variable_name');
            await githubClient.apiRequest({ method: 'DELETE', path: `${prefix}/variables/${enc(args.variable_name)}` });
            return { deleted: true, variable_name: args.variable_name };
          case 'list_secrets':
            return (await githubClient.apiRequest({ method: 'GET', path: `${prefix}/secrets` })).data;
          case 'set_secret': {
            if (!args.secret_name || !args.secret_value) throw new Error('需要 secret_name 和 secret_value（若不希望该机密进入对话，也可在侧边栏 GitHub Vault 设置页直接加密上传）');
            const pk = await githubClient.apiRequest({ method: 'GET', path: `${prefix}/secrets/public-key` });
            const encryptedValue = sealGitHubSecret(args.secret_value, pk.data.key);
            await githubClient.apiRequest({
              method: 'PUT',
              path: `${prefix}/secrets/${enc(args.secret_name)}`,
              body: { encrypted_value: encryptedValue, key_id: pk.data.key_id },
            });
            return { saved: true, secret_name: args.secret_name };
          }
          case 'delete_secret':
            if (!args.secret_name) throw new Error('需要 secret_name');
            await githubClient.apiRequest({ method: 'DELETE', path: `${prefix}/secrets/${enc(args.secret_name)}` });
            return { deleted: true, secret_name: args.secret_name };
        }
      }),
  );

  // 16. github_security_admin (All writes are high-risk -> force_ask)
  server.registerTool(
    'github_security_admin',
    {
      title: 'Manage Collaborators, Deploy Keys, Webhooks & SSH Keys',
      description: 'Inspect or manage repository collaborators, deploy keys, webhooks, and user SSH keys. All write/delete actions require mandatory user confirmation.',
      inputSchema: {
        action: z.enum([
          'list_collaborators',
          'add_collaborator',
          'remove_collaborator',
          'list_deploy_keys',
          'create_deploy_key',
          'delete_deploy_key',
          'list_webhooks',
          'create_webhook',
          'delete_webhook',
          'list_ssh_keys',
          'add_ssh_key',
          'delete_ssh_key',
        ]),
        owner: z.string().optional(),
        repo: z.string().optional(),
        username: z.string().optional(),
        permission: z.enum(['pull', 'triage', 'push', 'maintain', 'admin']).optional().default('push'),
        title: z.string().optional(),
        public_key: z.string().optional(),
        read_only: z.boolean().optional().default(true),
        key_id: z.number().int().optional(),
        hook_id: z.number().int().optional(),
        webhook_url: z.string().optional(),
        webhook_events: z.array(z.string()).optional().default(['push']),
        webhook_secret: z.string().optional(),
      },
    },
    async (args) =>
      runGuarded('github_security_admin', args, args.action, async () => {
        const needRepo = () => {
          if (!args.owner || !args.repo) throw new Error('此操作需要提供 owner 和 repo');
          return repoPrefix(args.owner, args.repo);
        };
        switch (args.action) {
          case 'list_collaborators':
            return (await githubClient.apiRequest({ method: 'GET', path: `${needRepo()}/collaborators` })).data;
          case 'add_collaborator':
            if (!args.username) throw new Error('需要提供 username');
            return (await githubClient.apiRequest({
              method: 'PUT',
              path: `${needRepo()}/collaborators/${enc(args.username)}`,
              body: { permission: args.permission },
            })).data;
          case 'remove_collaborator':
            if (!args.username) throw new Error('需要提供 username');
            await githubClient.apiRequest({ method: 'DELETE', path: `${needRepo()}/collaborators/${enc(args.username)}` });
            return { removed: true, username: args.username };
          case 'list_deploy_keys':
            return (await githubClient.apiRequest({ method: 'GET', path: `${needRepo()}/keys` })).data;
          case 'create_deploy_key':
            if (!args.title || !args.public_key) throw new Error('需要提供 title 和 public_key');
            return (await githubClient.apiRequest({
              method: 'POST',
              path: `${needRepo()}/keys`,
              body: { title: args.title, key: args.public_key, read_only: args.read_only },
            })).data;
          case 'delete_deploy_key':
            if (!args.key_id) throw new Error('需要提供 key_id');
            await githubClient.apiRequest({ method: 'DELETE', path: `${needRepo()}/keys/${args.key_id}` });
            return { deleted: true, key_id: args.key_id };
          case 'list_webhooks':
            return (await githubClient.apiRequest({ method: 'GET', path: `${needRepo()}/hooks` })).data;
          case 'create_webhook':
            if (!args.webhook_url) throw new Error('需要提供 webhook_url');
            return (await githubClient.apiRequest({
              method: 'POST',
              path: `${needRepo()}/hooks`,
              body: {
                name: 'web',
                active: true,
                events: args.webhook_events,
                config: { url: args.webhook_url, content_type: 'json', secret: args.webhook_secret },
              },
            })).data;
          case 'delete_webhook':
            if (!args.hook_id) throw new Error('需要提供 hook_id');
            await githubClient.apiRequest({ method: 'DELETE', path: `${needRepo()}/hooks/${args.hook_id}` });
            return { deleted: true, hook_id: args.hook_id };
          case 'list_ssh_keys':
            return (await githubClient.apiRequest({ method: 'GET', path: '/user/keys' })).data;
          case 'add_ssh_key':
            if (!args.title || !args.public_key) throw new Error('需要提供 title 和 public_key');
            return (await githubClient.apiRequest({
              method: 'POST',
              path: '/user/keys',
              body: { title: args.title, key: args.public_key },
            })).data;
          case 'delete_ssh_key':
            if (!args.key_id) throw new Error('需要提供 key_id');
            await githubClient.apiRequest({ method: 'DELETE', path: `/user/keys/${args.key_id}` });
            return { deleted: true, key_id: args.key_id };
        }
      }),
  );

  // 17. github_gists
  server.registerTool(
    'github_gists',
    {
      title: 'Manage GitHub Gists',
      description: 'List, read, create, update, or delete GitHub Gists.',
      inputSchema: {
        action: z.enum(['list', 'get', 'create', 'update', 'delete']),
        gist_id: z.string().optional(),
        description: z.string().optional(),
        public: z.boolean().optional().default(false),
        files: z.record(z.object({ content: z.string().nullable().optional() })).optional(),
        per_page: z.number().int().min(1).max(100).optional().default(20),
      },
    },
    async (args) =>
      runGuarded('github_gists', args, args.action, async () => {
        switch (args.action) {
          case 'list':
            return (await githubClient.apiRequest({ method: 'GET', path: '/gists', query: { per_page: args.per_page } })).data;
          case 'get':
            if (!args.gist_id) throw new Error('需要 gist_id');
            return (await githubClient.apiRequest({ method: 'GET', path: `/gists/${enc(args.gist_id)}` })).data;
          case 'create':
            if (!args.files) throw new Error('创建 Gist 需要 files');
            return (await githubClient.apiRequest({
              method: 'POST',
              path: '/gists',
              body: { description: args.description, public: args.public, files: args.files },
            })).data;
          case 'update':
            if (!args.gist_id) throw new Error('需要 gist_id');
            return (await githubClient.apiRequest({
              method: 'PATCH',
              path: `/gists/${enc(args.gist_id)}`,
              body: { description: args.description, files: args.files },
            })).data;
          case 'delete':
            if (!args.gist_id) throw new Error('需要 gist_id');
            await githubClient.apiRequest({ method: 'DELETE', path: `/gists/${enc(args.gist_id)}` });
            return { deleted: true, gist_id: args.gist_id };
        }
      }),
  );

  // 18. github_api_request (Guarded Universal REST Gateway)
  server.registerTool(
    'github_api_request',
    {
      title: 'Guarded Universal GitHub REST API Request',
      description:
        'Call any official GitHub REST API endpoint under https://api.github.com (covers long-tail endpoints like Pages, Packages, Projects, Dependabot, Notifications, Stars, Forks). Strictly locked to api.github.com and subject to all policy & high-risk confirmation guards.',
      inputSchema: {
        method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']).default('GET'),
        path: z.string().min(1).describe('GitHub API path starting with /, e.g. /repos/owner/repo/pages or /user/starred.'),
        query: z.record(z.union([z.string(), z.number(), z.boolean()])).optional(),
        body: z.any().optional(),
        accept: z.string().optional(),
      },
    },
    async (args) =>
      runGuarded('github_api_request', args, `${args.method} ${args.path}`, async () => {
        const res = await githubClient.apiRequest({
          method: args.method,
          path: args.path,
          query: args.query,
          body: args.body,
          accept: args.accept || 'application/vnd.github+json',
        });
        return {
          status: res.status,
          rateLimit: res.rateLimit,
          pagination: res.pagination,
          truncated: res.truncated,
          data: res.data,
        };
      }),
  );

  // 19. github_graphql (Guarded GraphQL Gateway)
  server.registerTool(
    'github_graphql',
    {
      title: 'Guarded GitHub GraphQL Query/Mutation',
      description: 'Execute a GitHub GraphQL v4 query or mutation against https://api.github.com/graphql. Destructive/security mutations require mandatory user confirmation.',
      inputSchema: {
        query: z.string().min(1),
        variables: z.record(z.any()).optional().default({}),
        owner: z.string().optional().describe('Optional target owner for repo-scope policy checks.'),
        repo: z.string().optional().describe('Optional target repo for repo-scope policy checks.'),
      },
    },
    async (args) =>
      runGuarded('github_graphql', args, /\bmutation\b/i.test(args.query) ? 'mutation' : 'query', async () => {
        const res = await githubClient.graphql(args.query, args.variables || {});
        return res.data;
      }),
  );

  // 20. github_git_sync (Zero-leak local Git clone/fetch/pull/push/ls_remote)
  server.registerTool(
    'github_git_sync',
    {
      title: 'Zero-Leak Local Git Sync with GitHub',
      description:
        'Run local git clone, fetch, pull, push, or ls_remote against official github.com repositories using ephemeral in-memory loopback authentication. Never writes the GitHub Key to .git/config, command arguments, env, or Windows Credential Manager.',
      inputSchema: {
        action: z.enum(['clone', 'fetch', 'pull', 'push', 'ls_remote']),
        local_path: z.string().optional().describe('Local repository folder path (required for fetch/pull/push) or clone target directory (required for clone).'),
        repo_url: z.string().optional().describe('Official github.com repository URL (required for clone and ls_remote).'),
        remote: z.string().optional().default('origin'),
        branch: z.string().optional(),
        refspecs: z.array(z.string()).optional(),
        depth: z.number().int().positive().optional(),
        rebase: z.boolean().optional().default(false),
        prune: z.boolean().optional().default(false),
        tags: z.boolean().optional().default(false),
        set_upstream: z.boolean().optional().default(false),
        force: z.boolean().optional().default(false).describe('HIGH-RISK: Force push (triggers mandatory confirmation).'),
        force_with_lease: z.boolean().optional().default(false).describe('HIGH-RISK: Force-with-lease push (triggers mandatory confirmation).'),
        delete_remote_branch: z.boolean().optional().default(false).describe('HIGH-RISK: Delete remote branch (triggers mandatory confirmation).'),
      },
    },
    async (args) => {
      // Pre-resolve remote owner/repo for local repo operations so policy checks enforce ownReposOnly & protectedRepos!
      let resolvedRepoFullName = null;
      if (['fetch', 'pull', 'push'].includes(args.action)) {
        if (!args.local_path) {
          return { isError: true, content: [{ type: 'text', text: `${args.action} 需要提供 local_path。` }] };
        }
        try {
          const info = await gitRunner.inspectLocalRemote(args.local_path, args.remote || 'origin');
          resolvedRepoFullName = info.fullName;
        } catch (err) {
          return { isError: true, content: [{ type: 'text', text: err.message }] };
        }
      }

      return runGuarded(
        'github_git_sync',
        args,
        args.action,
        async () => {
          switch (args.action) {
            case 'clone':
              if (!args.repo_url || !args.local_path) throw new Error('clone 需要提供 repo_url 和 local_path');
              return gitRunner.clone({
                repoUrl: args.repo_url,
                destinationPath: args.local_path,
                branch: args.branch,
                depth: args.depth,
              });
            case 'fetch':
              return gitRunner.fetch({
                localPath: args.local_path,
                remote: args.remote,
                branch: args.branch,
                prune: args.prune,
                tags: args.tags,
              });
            case 'pull':
              return gitRunner.pull({
                localPath: args.local_path,
                remote: args.remote,
                branch: args.branch,
                rebase: args.rebase,
              });
            case 'push':
              return gitRunner.push({
                localPath: args.local_path,
                remote: args.remote,
                branch: args.branch,
                refspecs: args.refspecs,
                setUpstream: args.set_upstream,
                tags: args.tags,
                force: args.force,
                forceWithLease: args.force_with_lease,
                deleteRemoteBranch: args.delete_remote_branch,
              });
            case 'ls_remote':
              if (!args.repo_url) throw new Error('ls_remote 需要提供 repo_url');
              return gitRunner.lsRemote({ repoUrl: args.repo_url });
          }
        },
        resolvedRepoFullName,
      );
    },
  );
}
