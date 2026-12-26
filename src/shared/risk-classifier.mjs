function normalizeRepoName(owner, repo) {
  if (!owner || !repo) return null;
  const cleanOwner = String(owner).trim().replace(/^\/+|\/+$/g, '');
  const cleanRepo = String(repo).trim().replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
  if (!cleanOwner || !cleanRepo) return null;
  return `${cleanOwner}/${cleanRepo}`.toLowerCase();
}

export function parseGitHubRepoUrl(urlStr) {
  if (typeof urlStr !== 'string') return null;
  const trimmed = urlStr.trim();

  const httpsMatch = trimmed.match(/^https:\/\/(?:[^@\s/]+@)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i);
  if (httpsMatch) {
    return {
      owner: httpsMatch[1],
      repo: httpsMatch[2],
      fullName: `${httpsMatch[1]}/${httpsMatch[2]}`.toLowerCase(),
      httpsUrl: `https://github.com/${httpsMatch[1]}/${httpsMatch[2]}.git`,
    };
  }

  const sshMatch = trimmed.match(/^git@github\.com:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/i);
  if (sshMatch) {
    return {
      owner: sshMatch[1],
      repo: sshMatch[2],
      fullName: `${sshMatch[1]}/${sshMatch[2]}`.toLowerCase(),
      httpsUrl: `https://github.com/${sshMatch[1]}/${sshMatch[2]}.git`,
    };
  }

  const sshUrlMatch = trimmed.match(/^ssh:\/\/git@github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i);
  if (sshUrlMatch) {
    return {
      owner: sshUrlMatch[1],
      repo: sshUrlMatch[2],
      fullName: `${sshUrlMatch[1]}/${sshUrlMatch[2]}`.toLowerCase(),
      httpsUrl: `https://github.com/${sshUrlMatch[1]}/${sshUrlMatch[2]}.git`,
    };
  }

  return null;
}

export function extractTargetRepo(toolName, args = {}) {
  if (!args || typeof args !== 'object') return null;

  if (args.owner && args.repo) {
    return normalizeRepoName(args.owner, args.repo);
  }
  if (typeof args.repo === 'string' && args.repo.includes('/')) {
    const [o, r] = args.repo.split('/');
    return normalizeRepoName(o, r);
  }
  if (typeof args.repo_url === 'string') {
    const parsed = parseGitHubRepoUrl(args.repo_url);
    if (parsed) return parsed.fullName;
  }
  if (typeof args.repository === 'string' && args.repository.includes('/')) {
    const [o, r] = args.repository.split('/');
    return normalizeRepoName(o, r);
  }
  if (toolName === 'github_api_request' && typeof args.path === 'string') {
    const cleanPath = args.path.split('?')[0].replace(/^\/+/, '');
    const m = cleanPath.match(/^repos\/([^/]+)\/([^/]+)/i);
    if (m) return normalizeRepoName(m[1], m[2]);
  }
  return null;
}

export function matchesRepoPattern(repoFullName, patterns = []) {
  if (!repoFullName || !Array.isArray(patterns) || patterns.length === 0) return false;
  const target = repoFullName.toLowerCase();
  const [targetOwner] = target.split('/');
  for (const raw of patterns) {
    if (typeof raw !== 'string') continue;
    const p = raw.trim().toLowerCase().replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '').replace(/^\/+|\/+$/g, '');
    if (!p) continue;
    if (p === target) return true;
    if (p.endsWith('/*') && targetOwner === p.slice(0, -2)) return true;
  }
  return false;
}

const TOOL_FRIENDLY_NAMES = {
  github_create_repo: '新建项目',
  github_update_repo: '修改项目设置',
  github_delete_repo: '删除项目',
  github_upsert_file: '修改或上传文件',
  github_delete_file: '删除文件',
  github_issues: '操作问题单（Issue）',
  github_pull_requests: '操作合并请求（PR）',
  github_branches: '操作分支或保护规则',
  github_releases: '操作发布版本或附件',
  github_actions: '操作自动化流水线或密码',
  github_security_admin: '修改成员权限或安全密钥',
  github_gists: '操作代码片段（Gist）',
  github_git_sync: '同步本地代码到 GitHub',
  github_api_request: '调用 GitHub 官方接口',
  github_graphql: '调用 GitHub 数据变更接口',
};

export function isWriteOperation(toolName, args = {}) {
  switch (toolName) {
    case 'open_github_vault_settings':
    case 'github_whoami':
    case 'github_list_repos':
    case 'github_get_repo':
    case 'github_get_file':
    case 'github_search':
      return false;

    case 'github_create_repo':
    case 'github_update_repo':
    case 'github_delete_repo':
    case 'github_upsert_file':
    case 'github_delete_file':
      return true;

    case 'github_issues': {
      const act = String(args.action || 'list').toLowerCase();
      return !['list', 'get', 'list_comments'].includes(act);
    }
    case 'github_pull_requests': {
      const act = String(args.action || 'list').toLowerCase();
      return !['list', 'get', 'list_files', 'list_comments', 'list_reviews'].includes(act);
    }
    case 'github_branches': {
      const act = String(args.action || 'list').toLowerCase();
      return !['list', 'list_tags', 'get_protection'].includes(act);
    }
    case 'github_releases': {
      const act = String(args.action || 'list').toLowerCase();
      return !['list', 'get', 'get_latest', 'download_asset'].includes(act);
    }
    case 'github_actions': {
      const act = String(args.action || 'list_workflows').toLowerCase();
      return ![
        'list_workflows',
        'list_runs',
        'get_run',
        'list_jobs',
        'get_job_logs',
        'list_variables',
        'list_secrets',
      ].includes(act);
    }
    case 'github_security_admin': {
      const act = String(args.action || '').toLowerCase();
      return !['list_collaborators', 'list_deploy_keys', 'list_webhooks', 'list_ssh_keys'].includes(act);
    }
    case 'github_gists': {
      const act = String(args.action || 'list').toLowerCase();
      return !['list', 'get'].includes(act);
    }
    case 'github_git_sync': {
      const act = String(args.action || 'fetch').toLowerCase();
      return act === 'push';
    }
    case 'github_api_request': {
      const method = String(args.method || 'GET').toUpperCase();
      return !['GET', 'HEAD', 'OPTIONS'].includes(method);
    }
    case 'github_graphql': {
      const query = String(args.query || '');
      return /\bmutation\b/i.test(query);
    }
    default:
      return true;
  }
}

function classifyGenericApiHighRisk(args = {}) {
  const method = String(args.method || 'GET').toUpperCase();
  const rawPath = String(args.path || '');
  const path = '/' + rawPath.split('?')[0].replace(/^\/+/, '').replace(/\/+$/, '');
  const body = args.body && typeof args.body === 'object' ? args.body : {};
  const repoMatch = path.match(/^\/repos\/([^/]+)\/([^/]+)(?:\/(.*))?$/i);
  const repoName = repoMatch ? `${repoMatch[1]}/${repoMatch[2]}` : null;
  const subPath = repoMatch ? (repoMatch[3] || '') : '';

  if (method === 'DELETE' && repoMatch && subPath === '') {
    return `永久删除项目 ${repoName}（删掉后无法找回）`;
  }
  if (method === 'POST' && repoMatch && /^transfer$/i.test(subPath)) {
    return `把项目 ${repoName} 转让给其他账号`;
  }
  if (method === 'PATCH' && repoMatch && subPath === '') {
    if (body.private === false || String(body.visibility || '').toLowerCase() === 'public') {
      return `把私密项目 ${repoName} 改成公开（任何人都能看到代码和历史）`;
    }
  }
  if (method === 'DELETE' && repoMatch && /^git\/refs\//i.test(subPath)) {
    return `删除项目 ${repoName} 的分支或版本标签（${subPath}）`;
  }
  if (method === 'DELETE' && repoMatch && /^releases\//i.test(subPath)) {
    return `删除项目 ${repoName} 的发布版本或附件`;
  }
  if (['PUT', 'PATCH', 'POST', 'DELETE'].includes(method)) {
    if (repoMatch && /^(branches\/[^/]+\/protection|rulesets)/i.test(subPath)) {
      return `修改或取消项目 ${repoName} 的分支保护规则`;
    }
    if (repoMatch && /^(collaborators|teams|invitations)/i.test(subPath)) {
      return `增减项目 ${repoName} 的协作成员或权限`;
    }
    if (repoMatch && /secrets/i.test(subPath)) {
      return `修改或删除项目 ${repoName} 的保密变量（Secrets）`;
    }
    if (repoMatch && /^(hooks|keys)/i.test(subPath)) {
      return `修改项目 ${repoName} 的外部回调通知（Webhook）或部署密钥`;
    }
    if (/^\/user\/(keys|gpg_keys|ssh_signing_keys|emails|migrations)/i.test(path)) {
      return `修改你 GitHub 账号的安全设置（密钥或邮箱）`;
    }
    if (/^\/orgs\/[^/]+\/(memberships|hooks|actions\/secrets|dependabot\/secrets)/i.test(path)) {
      return `修改组织成员、通知或保密配置`;
    }
    if (method === 'DELETE' && /^\/gists\/[^/]+$/i.test(path)) {
      return `永久删除代码片段（Gist）`;
    }
  }
  return null;
}

function classifyHighRiskDetail(toolName, args = {}, targetRepo = null) {
  const repoLabel = targetRepo || '目标项目';

  switch (toolName) {
    case 'github_delete_repo':
      return `永久删除项目 ${repoLabel}（删掉后无法找回，里面的代码、记录和发布文件都会清空）`;

    case 'github_update_repo': {
      if (args.private === false || String(args.visibility || '').toLowerCase() === 'public') {
        return `把私密项目 ${repoLabel} 改成公开（改完后网上任何人都能看到代码和修改记录）`;
      }
      if (args.archived === true) {
        return `把项目 ${repoLabel} 设为归档只读（归档后不能再往里面提交新改动）`;
      }
      return null;
    }

    case 'github_branches': {
      const act = String(args.action || '').toLowerCase();
      if (act === 'delete_branch') return `删除项目 ${repoLabel} 的分支「${args.branch || ''}」`;
      if (act === 'delete_tag') return `删除项目 ${repoLabel} 的版本标签「${args.tag || ''}」`;
      if (act === 'set_protection') return `修改项目 ${repoLabel} 的分支保护规则（${args.branch || ''}）`;
      if (act === 'delete_protection') return `取消项目 ${repoLabel} 的分支保护规则（${args.branch || ''}）`;
      return null;
    }

    case 'github_releases': {
      const act = String(args.action || '').toLowerCase();
      if (act === 'delete_release') return `删除项目 ${repoLabel} 的发布版本（编号 ${args.release_id || '未知'}）`;
      if (act === 'delete_asset') return `删除项目 ${repoLabel} 的发布附件（编号 ${args.asset_id || '未知'}）`;
      return null;
    }

    case 'github_actions': {
      const act = String(args.action || '').toLowerCase();
      if (act === 'set_secret') return `写入或覆盖项目 ${repoLabel} 的保密密码「${args.secret_name || ''}」`;
      if (act === 'delete_secret') return `删除项目 ${repoLabel} 的保密密码「${args.secret_name || ''}」`;
      if (act === 'delete_variable') return `删除项目 ${repoLabel} 的环境变量「${args.variable_name || ''}」`;
      return null;
    }

    case 'github_security_admin': {
      const act = String(args.action || '').toLowerCase();
      const map = {
        add_collaborator: `给项目 ${repoLabel} 添加协作者「${args.username || ''}」（权限：${args.permission || 'push'}）`,
        remove_collaborator: `把协作者「${args.username || ''}」移出项目 ${repoLabel}`,
        create_deploy_key: `给项目 ${repoLabel} 新增部署密钥「${args.title || ''}」`,
        delete_deploy_key: `删除项目 ${repoLabel} 的部署密钥（编号 ${args.key_id || ''}）`,
        create_webhook: `给项目 ${repoLabel} 新增外部回调通知（地址：${args.webhook_url || ''}）`,
        update_webhook: `修改项目 ${repoLabel} 的外部回调通知（编号 ${args.hook_id || ''}）`,
        delete_webhook: `删除项目 ${repoLabel} 的外部回调通知（编号 ${args.hook_id || ''}）`,
        add_ssh_key: `往你的 GitHub 账号里新增一把 SSH 公钥「${args.title || ''}」`,
        delete_ssh_key: `删除你 GitHub 账号上的一把 SSH 公钥（编号 ${args.key_id || ''}）`,
      };
      return map[act] || null;
    }

    case 'github_gists': {
      if (String(args.action || '').toLowerCase() === 'delete') {
        return `永久删除代码片段（Gist 编号 ${args.gist_id || ''}）`;
      }
      return null;
    }

    case 'github_git_sync': {
      if (String(args.action || '').toLowerCase() === 'push') {
        const refspecs = Array.isArray(args.refspecs) ? args.refspecs : (args.refspec ? [args.refspec] : []);
        const hasForceRefspec = refspecs.some((r) => typeof r === 'string' && (r.trim().startsWith('+') || r.trim().startsWith(':')));
        if (args.force || args.force_with_lease || hasForceRefspec) {
          return `强行覆盖远程仓库的提交记录（可能导致远端已有代码被冲掉；分支：${args.branch || refspecs.join(', ') || '当前分支'}）`;
        }
        if (args.delete_remote_branch) {
          return `删除远程分支「${args.branch || ''}」`;
        }
      }
      return null;
    }

    case 'github_api_request':
      return classifyGenericApiHighRisk(args);

    case 'github_graphql': {
      const query = String(args.query || '');
      if (/\bmutation\b/i.test(query)) {
        if (/\b(delete|remove|transfer|archive|updateRepository|branchProtection|ruleset|secret|webhook|deployKey|sshKey|collaborator|visibility|public)\w*/i.test(query)) {
          return '通过 GitHub 接口执行高风险改动（涉及删除、成员权限、保护规则或把项目设为公开）';
        }
      }
      return null;
    }

    default:
      return null;
  }
}

export function evaluateToolPolicy(toolName, args = {}, policy = null, ownerLogin = null) {
  const targetRepo = extractTargetRepo(toolName, args);
  const isWrite = isWriteOperation(toolName, args);
  const highRiskReason = classifyHighRiskDetail(toolName, args, targetRepo);
  const level = highRiskReason ? 'high' : (isWrite ? 'write' : 'read');
  const friendlyTool = TOOL_FRIENDLY_NAMES[toolName] || '修改操作';

  if (policy) {
    if (policy.readOnly && isWrite) {
      return {
        level,
        isWrite,
        targetRepo,
        action: 'deny',
        reason: '你当前打开了「只看、不改（只读模式）」，本次修改已被拦下。如需修改，请到「GitHub 保险箱」里把只读开关关掉。',
      };
    }

    if (policy.ownReposOnly && ownerLogin && targetRepo) {
      const [targetOwner] = targetRepo.split('/');
      if (targetOwner.toLowerCase() !== String(ownerLogin).toLowerCase()) {
        return {
          level,
          isWrite,
          targetRepo,
          action: 'deny',
          reason: `你打开了「只管我自己的项目」，而 ${targetRepo} 不在当前账号（${ownerLogin}）名下，已自动拦下。`,
        };
      }
    }

    if (isWrite && targetRepo && matchesRepoPattern(targetRepo, policy.protectedRepos)) {
      if (policy.protectedRepoMode === 'block') {
        return {
          level: 'high',
          isWrite,
          targetRepo,
          action: 'deny',
          reason: `项目 ${targetRepo} 在你的「重点保护名单」里，当前设置为一律不准 AI 改动，本次操作已被拦下。`,
        };
      }
      const extraDetail = highRiskReason ? `，并且属于高风险操作：${highRiskReason}` : '';
      return {
        level: 'high',
        isWrite,
        targetRepo,
        action: 'force_ask',
        reason: `重点保护提醒：${targetRepo} 在你的保护名单中，AI 准备执行「${friendlyTool}」${extraDetail}。请确认是否同意？`,
      };
    }
  }

  if (highRiskReason) {
    return {
      level: 'high',
      isWrite,
      targetRepo,
      action: 'force_ask',
      reason: `高风险操作提醒：AI 准备${highRiskReason}。这类改动可能无法撤回，请确认是否同意？`,
    };
  }

  return {
    level,
    isWrite,
    targetRepo,
    action: 'allow',
    reason: '',
  };
}
