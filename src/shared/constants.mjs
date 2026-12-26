export const PLUGIN_NAME = 'github-vault';
export const DISPLAY_NAME = 'GitHub 保险箱';
export const SERVER_KEY = 'vault';
export const APP_RESOURCE_URI = 'ui://github-vault/settings.html';
export const APP_MIME_TYPE = 'text/html;profile=mcp-app';

export const GITHUB_API_BASE = 'https://api.github.com';
export const GITHUB_UPLOADS_BASE = 'https://uploads.github.com';
export const GITHUB_WEB_BASE = 'https://github.com';

export const ALLOWED_API_HOSTS = new Set([
  'api.github.com',
  'uploads.github.com',
]);

export const ALLOWED_GIT_HOSTS = new Set([
  'github.com',
]);

export const DPAPI_ENTROPY_TAG = 'antigravity::github-vault::dpapi-v1::current-user';

export const DEFAULT_POLICY = Object.freeze({
  readOnly: false,
  ownReposOnly: false,
  protectedRepos: [],
  protectedRepoMode: 'confirm', // 'confirm' | 'block'
  uiPlacement: 'sidebar', // 'sidebar' (首页左侧栏 + 侧边面板) | 'aux_only' (仅侧边面板与插件列表)
});

export const MAX_AUDIT_ENTRIES = 500;
export const MAX_TEXT_OUTPUT_BYTES = 256 * 1024;
export const USER_AGENT = 'Antigravity-GitHub-Vault/1.0.0';
