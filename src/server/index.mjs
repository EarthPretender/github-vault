import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { registerAppResource } from '@modelcontextprotocol/ext-apps/server';
import { APP_MIME_TYPE, APP_RESOURCE_URI, DISPLAY_NAME, PLUGIN_NAME } from '../shared/constants.mjs';
import { createVault } from './dpapi-vault.mjs';
import { createStore } from './store.mjs';
import { createGitHubClient } from './github-client.mjs';
import { createGitRunner } from './git-runner.mjs';
import { registerAppTools } from './tools-app.mjs';
import { registerGitHubTools } from './tools-github.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function parseDataDirArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--data-dir' && argv[i + 1]) return argv[i + 1];
    if (argv[i].startsWith('--data-dir=')) return argv[i].slice('--data-dir='.length);
  }
  return process.env.PLUGIN_DATA || path.join(os.homedir(), '.gemini', 'config', 'plugin-data', PLUGIN_NAME);
}

async function loadSettingsAppHtml() {
  const candidates = [
    process.env.GITHUB_VAULT_APP_HTML,
    path.join(__dirname, 'settings-app.html'),
    path.resolve(__dirname, '..', '..', 'dist', 'settings-app.html'),
  ].filter(Boolean);

  for (const candidate of candidates) {
    try {
      const html = await fs.readFile(candidate, 'utf8');
      if (html && html.trim().length > 0) return html;
    } catch {
      // try next
    }
  }
  return '<!doctype html><html><body><h2>GitHub Vault UI asset missing — please run npm run build.</h2></body></html>';
}

export function createGitHubVaultServer(options = {}) {
  const dataDir = options.dataDir || parseDataDirArg(process.argv.slice(2));
  const vault = options.vault || createVault(dataDir);
  const store = options.store || createStore(dataDir);
  const githubClient = options.githubClient || createGitHubClient(vault, options.clientOptions);
  const gitRunner = options.gitRunner || createGitRunner(vault, options.gitOptions);

  const server = new McpServer(
    {
      name: `${PLUGIN_NAME}-server`,
      version: '1.0.0',
    },
    {
      capabilities: {
        tools: {},
        resources: {},
      },
    },
  );

  registerAppResource(
    server,
    `${DISPLAY_NAME} Settings`,
    APP_RESOURCE_URI,
    {
      description: 'Interactive GitHub Vault settings page for securely managing your GitHub Key, safety policies, repo secrets, and audit logs.',
      mimeType: APP_MIME_TYPE,
      _meta: {
        ui: {
          prefersBorder: false,
        },
      },
    },
    async () => {
      const html = await loadSettingsAppHtml();
      return {
        contents: [
          {
            uri: APP_RESOURCE_URI,
            mimeType: APP_MIME_TYPE,
            text: html,
          },
        ],
      };
    },
  );

  registerAppTools(server, { vault, store, githubClient });
  registerGitHubTools(server, { vault, store, githubClient, gitRunner });

  return { server, vault, store, githubClient, gitRunner, dataDir };
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectEntry) {
  const { server } = createGitHubVaultServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
