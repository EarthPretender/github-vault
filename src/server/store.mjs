import fs from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DEFAULT_POLICY, MAX_AUDIT_ENTRIES } from '../shared/constants.mjs';
import { redactDeep, redactString } from '../shared/sanitizer.mjs';

const POLICY_FILENAME = 'policy.json';
const AUDIT_FILENAME = 'audit.jsonl';

function sanitizeProtectedRepos(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const cleaned = [];
  for (const item of list) {
    if (typeof item !== 'string') continue;
    const norm = item
      .trim()
      .replace(/^https?:\/\/github\.com\//i, '')
      .replace(/\.git$/i, '')
      .replace(/^\/+|\/+$/g, '');
    if (!norm || !norm.includes('/')) continue;
    const key = norm.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      cleaned.push(norm);
    }
  }
  return cleaned;
}

export function normalizePolicy(raw = {}) {
  const mode = raw.protectedRepoMode === 'block' ? 'block' : 'confirm';
  const uiPlacement = raw.uiPlacement === 'aux_only' ? 'aux_only' : 'sidebar';
  return {
    readOnly: Boolean(raw.readOnly),
    ownReposOnly: Boolean(raw.ownReposOnly),
    protectedRepos: sanitizeProtectedRepos(raw.protectedRepos),
    protectedRepoMode: mode,
    uiPlacement,
  };
}

async function atomicWriteJson(filePath, data) {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  await fs.writeFile(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  await fs.rename(tmpPath, filePath);
}

export function createStore(dataDir) {
  const policyPath = path.join(dataDir, POLICY_FILENAME);
  const auditPath = path.join(dataDir, AUDIT_FILENAME);

  return Object.freeze({
    getPolicySync() {
      try {
        const raw = readFileSync(policyPath, 'utf8');
        return normalizePolicy(JSON.parse(raw));
      } catch {
        return { ...DEFAULT_POLICY, protectedRepos: [] };
      }
    },

    async getPolicy() {
      try {
        const raw = await fs.readFile(policyPath, 'utf8');
        return normalizePolicy(JSON.parse(raw));
      } catch {
        return { ...DEFAULT_POLICY, protectedRepos: [] };
      }
    },

    async savePolicy(patch) {
      const current = await this.getPolicy();
      const next = normalizePolicy({ ...current, ...(patch || {}) });
      await atomicWriteJson(policyPath, next);
      return next;
    },

    async appendAudit(entry, secretValues = []) {
      await fs.mkdir(dataDir, { recursive: true });
      const safeEntry = redactDeep(
        {
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          tool: String(entry.tool || ''),
          action: String(entry.action || ''),
          targetRepo: entry.targetRepo ? String(entry.targetRepo) : null,
          riskLevel: entry.riskLevel || 'read',
          outcome: entry.outcome || 'ok',
          summary: redactString(String(entry.summary || ''), secretValues).slice(0, 400),
        },
        secretValues,
      );

      await fs.appendFile(auditPath, JSON.stringify(safeEntry) + '\n', 'utf8');

      try {
        const content = await fs.readFile(auditPath, 'utf8');
        const lines = content.split('\n').filter(Boolean);
        if (lines.length > MAX_AUDIT_ENTRIES + 50) {
          const trimmed = lines.slice(-MAX_AUDIT_ENTRIES).join('\n') + '\n';
          const tmp = `${auditPath}.${process.pid}.tmp`;
          await fs.writeFile(tmp, trimmed, 'utf8');
          await fs.rename(tmp, auditPath);
        }
      } catch {
        // Ignore trim errors
      }
      return safeEntry;
    },

    async readAuditLogs(limit = 100) {
      try {
        const content = await fs.readFile(auditPath, 'utf8');
        const lines = content.split('\n').filter(Boolean);
        const sliced = lines.slice(-Math.max(1, Math.min(limit, MAX_AUDIT_ENTRIES)));
        const entries = [];
        for (let i = sliced.length - 1; i >= 0; i--) {
          try {
            entries.push(JSON.parse(sliced[i]));
          } catch {
            // Skip malformed line
          }
        }
        return entries;
      } catch {
        return [];
      }
    },

    async clearAuditLogs() {
      try {
        await fs.unlink(auditPath);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
    },

    getPolicyFilePath() {
      return policyPath;
    },
  });
}
