import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { DPAPI_ENTROPY_TAG } from '../shared/constants.mjs';
import { classifyTokenKind } from '../shared/sanitizer.mjs';

const VAULT_FILENAME = 'vault.dpapi.json';
const ENTROPY_B64 = Buffer.from(DPAPI_ENTROPY_TAG, 'utf8').toString('base64');

function runDpapiPowerShell(mode, stdinText) {
  if (process.platform !== 'win32') {
    return Promise.reject(new Error('GitHub Vault DPAPI backend requires Windows.'));
  }

  const script = mode === 'protect'
    ? [
        '$ErrorActionPreference = "Stop"',
        'Add-Type -AssemblyName System.Security',
        '$raw = [Console]::In.ReadToEnd()',
        '$bytes = [System.Text.Encoding]::UTF8.GetBytes($raw)',
        `$entropy = [Convert]::FromBase64String('${ENTROPY_B64}')`,
        '$protected = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
        '[Console]::Out.Write([Convert]::ToBase64String($protected))',
      ].join('; ')
    : [
        '$ErrorActionPreference = "Stop"',
        'Add-Type -AssemblyName System.Security',
        '$b64 = [Console]::In.ReadToEnd().Trim()',
        '$protected = [Convert]::FromBase64String($b64)',
        `$entropy = [Convert]::FromBase64String('${ENTROPY_B64}')`,
        '$bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
        '[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($bytes))',
      ].join('; ');

  return new Promise((resolve, reject) => {
    const child = spawn(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-Command', script],
      {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      },
    );

    let stdout = '';
    let stderr = '';

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });

    child.on('error', (err) => reject(err));
    child.on('close', (code) => {
      if (code !== 0) {
        reject(new Error(`DPAPI ${mode} failed (exit ${code}): ${stderr.trim() || 'unknown error'}`));
        return;
      }
      resolve(stdout);
    });

    child.stdin.end(stdinText, 'utf8');
  });
}

export async function dpapiProtect(plaintext) {
  if (typeof plaintext !== 'string' || plaintext.length === 0) {
    throw new Error('Cannot encrypt an empty secret.');
  }
  return runDpapiPowerShell('protect', plaintext);
}

export async function dpapiUnprotect(ciphertextBase64) {
  if (typeof ciphertextBase64 !== 'string' || ciphertextBase64.trim().length === 0) {
    throw new Error('Cannot decrypt an empty payload.');
  }
  return runDpapiPowerShell('unprotect', ciphertextBase64.trim());
}

async function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  await fs.writeFile(tmpPath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  await fs.rename(tmpPath, filePath);
}

/**
 * Creates a private-closure token vault.
 * The raw token NEVER appears in serialized JSON, object properties, logs, or process.env.
 */
export function createVault(dataDir) {
  const vaultPath = path.join(dataDir, VAULT_FILENAME);

  // Strictly private closure variables (never exposed via Object.keys or JSON.stringify)
  let memoryToken = '';
  let loaded = false;
  let metadata = null;

  async function ensureLoaded() {
    if (loaded) return;
    loaded = true;
    try {
      const raw = await fs.readFile(vaultPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.ciphertextBase64 === 'string' && parsed.ciphertextBase64.length > 0) {
        memoryToken = await dpapiUnprotect(parsed.ciphertextBase64);
        metadata = {
          version: parsed.version || 1,
          scheme: parsed.scheme || 'windows-dpapi-currentuser-v1',
          tokenKind: parsed.tokenKind || classifyTokenKind(memoryToken),
          tokenLength: parsed.tokenLength || memoryToken.length,
          savedAt: parsed.savedAt || null,
          lastCheck: parsed.lastCheck || null,
        };
      }
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        memoryToken = '';
        metadata = null;
        return;
      }
      memoryToken = '';
      metadata = {
        corrupted: true,
        error: '无法解密本地保险箱文件（可能损坏或由其他 Windows 账户加密），请重新保存 Key。',
      };
    }
  }

  return Object.freeze({
    async hasToken() {
      await ensureLoaded();
      return memoryToken.length > 0;
    },

    async getMetadata() {
      await ensureLoaded();
      if (!metadata) return null;
      return structuredClone(metadata);
    },

    async getOwnerLogin() {
      await ensureLoaded();
      return metadata?.lastCheck?.login || null;
    },

    /**
     * Internal-only accessor for GitHub HTTP client / Git runner / sanitizer.
     * Callers MUST NEVER return this value to the model or write it to disk/env/logs.
     */
    async withToken(callback) {
      await ensureLoaded();
      if (!memoryToken) {
        throw new Error('尚未保存 GitHub Key。请打开反重力左侧栏的「GitHub Vault」设置页输入并保存你的 GitHub Personal Access Token。');
      }
      return callback(memoryToken);
    },

    /**
     * Returns active secrets array solely for the output redaction engine.
     */
    async getRedactionSecrets() {
      await ensureLoaded();
      return memoryToken ? [memoryToken] : [];
    },

    async saveToken(rawToken) {
      if (typeof rawToken !== 'string') {
        throw new Error('GitHub Key 必须是非空字符串。');
      }
      const trimmed = rawToken.trim();
      if (trimmed.length < 10 || /\s/.test(trimmed)) {
        throw new Error('GitHub Key 格式无效：不能包含空格或换行，且长度应至少 10 位。');
      }

      const ciphertextBase64 = await dpapiProtect(trimmed);
      const nextMeta = {
        version: 1,
        scheme: 'windows-dpapi-currentuser-v1',
        tokenKind: classifyTokenKind(trimmed),
        tokenLength: trimmed.length,
        savedAt: new Date().toISOString(),
        lastCheck: null,
      };

      await atomicWriteJson(vaultPath, {
        ...nextMeta,
        ciphertextBase64,
      });

      memoryToken = trimmed;
      metadata = nextMeta;
      loaded = true;
      return structuredClone(nextMeta);
    },

    async updateLastCheck(checkSummary) {
      await ensureLoaded();
      if (!memoryToken || !metadata || metadata.corrupted) return;
      const safeCheck = {
        ok: Boolean(checkSummary.ok),
        login: checkSummary.login || null,
        name: checkSummary.name || null,
        avatarUrl: checkSummary.avatarUrl || null,
        scopes: Array.isArray(checkSummary.scopes) ? checkSummary.scopes : [],
        expiresAt: checkSummary.expiresAt || null,
        rateLimitRemaining: checkSummary.rateLimitRemaining ?? null,
        rateLimitLimit: checkSummary.rateLimitLimit ?? null,
        error: checkSummary.error || null,
        checkedAt: new Date().toISOString(),
      };

      try {
        const raw = await fs.readFile(vaultPath, 'utf8');
        const parsed = JSON.parse(raw);
        parsed.lastCheck = safeCheck;
        await atomicWriteJson(vaultPath, parsed);
        metadata = { ...metadata, lastCheck: safeCheck };
      } catch {
        metadata = { ...metadata, lastCheck: safeCheck };
      }
    },

    async clearToken() {
      memoryToken = '';
      metadata = null;
      loaded = true;
      try {
        await fs.unlink(vaultPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
    },

    getVaultFilePath() {
      return vaultPath;
    },
  });
}
