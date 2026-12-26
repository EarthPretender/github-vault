import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { PLUGIN_NAME } from '../shared/constants.mjs';
import { evaluateToolPolicy, parseGitHubRepoUrl } from '../shared/risk-classifier.mjs';

function resolveDataDir() {
  return process.env.PLUGIN_DATA || path.join(os.homedir(), '.gemini', 'config', 'plugin-data', PLUGIN_NAME);
}

function readJsonSafe(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function extractGitHubVaultCall(toolCall) {
  if (!toolCall || typeof toolCall !== 'object') return null;
  const rawName = String(toolCall.name || '');
  const rawArgs = toolCall.args && typeof toolCall.args === 'object' ? toolCall.args : {};

  // Case 1: Lazy MCP invocation via call_mcp_tool
  if (rawName === 'call_mcp_tool') {
    const serverName = String(rawArgs.ServerName || rawArgs.serverName || '');
    if (!/github[-_]vault/i.test(serverName)) {
      return null;
    }
    const toolName = String(rawArgs.ToolName || rawArgs.toolName || '');
    const toolArgs =
      rawArgs.Arguments && typeof rawArgs.Arguments === 'object'
        ? rawArgs.Arguments
        : rawArgs.arguments && typeof rawArgs.arguments === 'object'
          ? rawArgs.arguments
          : {};
    return toolName ? { toolName, toolArgs } : null;
  }

  // Case 2: Eager MCP invocation via mcp_github-vault_vault_<tool> or github-vault_vault_<tool>
  const eagerMatch = rawName.match(/^(?:mcp_)?github[-_]vault[_-](?:vault_)?(.+)$/i);
  if (eagerMatch && eagerMatch[1]) {
    return { toolName: eagerMatch[1], toolArgs: rawArgs };
  }

  return null;
}

function tryResolveLocalGitRepo(localPath, remoteName = 'origin') {
  if (!localPath || typeof localPath !== 'string') return null;
  try {
    const gitBin =
      process.env.GITHUB_VAULT_GIT_BIN ||
      (fs.existsSync('C:\\Program Files\\Git\\cmd\\git.exe') ? 'C:\\Program Files\\Git\\cmd\\git.exe' : 'git');
    const out = execFileSync(gitBin, ['-C', path.resolve(localPath), 'remote', 'get-url', remoteName], {
      encoding: 'utf8',
      timeout: 2000,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const parsed = parseGitHubRepoUrl(out);
    return parsed ? parsed.fullName : null;
  } catch {
    return null;
  }
}

export function evaluateHookPayload(payload, dataDir = resolveDataDir()) {
  const extracted = extractGitHubVaultCall(payload?.toolCall);
  if (!extracted) {
    return {};
  }

  const { toolName } = extracted;
  let toolArgs = extracted.toolArgs;

  // Read ONLY non-secret policy & cached login metadata; NEVER decrypt ciphertextBase64 in the hook
  const policy = readJsonSafe(path.join(dataDir, 'policy.json'));
  const vaultMeta = readJsonSafe(path.join(dataDir, 'vault.dpapi.json'));
  const ownerLogin = vaultMeta?.lastCheck?.login || null;

  // For local git_sync operations (push/pull/fetch), resolve target remote owner/repo so protectedRepos & ownReposOnly apply in PreToolUse too
  if (toolName === 'github_git_sync' && toolArgs.local_path && ['push', 'pull', 'fetch'].includes(String(toolArgs.action || ''))) {
    const resolvedRepo = tryResolveLocalGitRepo(toolArgs.local_path, toolArgs.remote || 'origin');
    if (resolvedRepo) {
      toolArgs = { ...toolArgs, repository: resolvedRepo };
    }
  }

  const verdict = evaluateToolPolicy(toolName, toolArgs, policy, ownerLogin);
  if (verdict.action === 'deny') {
    return {
      decision: 'deny',
      reason: verdict.reason,
    };
  }
  if (verdict.action === 'force_ask') {
    return {
      decision: 'force_ask',
      reason: verdict.reason,
    };
  }
  return {};
}

async function runCli() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) {
    process.stdout.write('{}\n');
    return;
  }
  try {
    const payload = JSON.parse(raw);
    const out = evaluateHookPayload(payload);
    process.stdout.write(JSON.stringify(out) + '\n');
  } catch {
    // Always output valid JSON and exit 0
    process.stdout.write('{}\n');
  }
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('guard-hook.mjs') || process.argv[1].endsWith('guard-hook.js'));

if (isMain) {
  runCli().catch(() => {
    process.stdout.write('{}\n');
  });
}
