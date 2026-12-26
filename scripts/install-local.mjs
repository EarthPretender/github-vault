import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const TARGET_DIR =
  process.env.GITHUB_VAULT_INSTALL_DIR ||
  path.join(os.homedir(), '.gemini', 'config', 'plugins', 'github-vault');

const RELEASE_FILES = [
  'plugin.json',
  'mcp_config.json',
  'hooks.json',
  'README.md',
  'assets/logo.svg',
  'skills/github-vault/SKILL.md',
  'dist/server.mjs',
  'dist/settings-app.html',
  'dist/guard-hook.mjs',
  'dist/askpass-helper.mjs',
  'dist/askpass-helper.cmd',
];

async function installLocal() {
  await fs.mkdir(TARGET_DIR, { recursive: true });

  // Clean stale directories before syncing (no permanent rules/AGENTS.md)
  await fs.rm(path.join(TARGET_DIR, 'dist'), { recursive: true, force: true });
  await fs.rm(path.join(TARGET_DIR, 'rules'), { recursive: true, force: true });

  for (const rel of RELEASE_FILES) {
    const src = path.join(ROOT, rel);
    const dst = path.join(TARGET_DIR, rel);
    await fs.mkdir(path.dirname(dst), { recursive: true });
    await fs.copyFile(src, dst);
  }

  console.log(`Synced ${RELEASE_FILES.length} plugin files -> ${TARGET_DIR}`);
}

installLocal().catch((err) => {
  console.error('Local install failed:', err);
  process.exit(1);
});
