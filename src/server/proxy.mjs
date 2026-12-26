import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { ProxyAgent } from 'undici';

const execFileAsync = promisify(execFile);

let cachedProxyUrl = undefined;
let cachedProxyCheckedAt = 0;
let cachedAgent = null;
const PROXY_CACHE_TTL_MS = 30_000;

function normalizeProxyString(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let value = raw.trim();
  if (!value) return null;

  // Handle WinINET per-protocol syntax: "http=127.0.0.1:8080;https=127.0.0.1:8080"
  if (value.includes('=')) {
    const entries = value.split(';').map((s) => s.trim()).filter(Boolean);
    const map = {};
    for (const entry of entries) {
      const idx = entry.indexOf('=');
      if (idx > 0) {
        map[entry.slice(0, idx).trim().toLowerCase()] = entry.slice(idx + 1).trim();
      }
    }
    value = map.https || map.http || '';
  }

  if (!value) return null;
  // SOCKS proxies cannot be handled directly by undici ProxyAgent (HTTP CONNECT only); skip silently for undici
  if (/^socks/i.test(value)) return value;
  if (!/^https?:\/\//i.test(value)) {
    value = `http://${value}`;
  }
  return value;
}

async function readWindowsSystemProxy() {
  if (process.platform !== 'win32') return null;
  try {
    const { stdout } = await execFileAsync(
      'reg.exe',
      ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'],
      { windowsHide: true, timeout: 3000 },
    );
    const enableMatch = stdout.match(/ProxyEnable\s+REG_DWORD\s+0x([0-9a-f]+)/i);
    if (!enableMatch || parseInt(enableMatch[1], 16) !== 1) {
      return null;
    }
    const serverMatch = stdout.match(/ProxyServer\s+REG_SZ\s+(.+)/i);
    if (!serverMatch) return null;
    return normalizeProxyString(serverMatch[1]);
  } catch {
    return null;
  }
}

export async function detectProxyUrl(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedProxyUrl !== undefined && now - cachedProxyCheckedAt < PROXY_CACHE_TTL_MS) {
    return cachedProxyUrl;
  }

  const envProxy =
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.ALL_PROXY ||
    process.env.all_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    '';

  let detected = normalizeProxyString(envProxy);
  if (!detected) {
    detected = await readWindowsSystemProxy();
  }

  if (detected !== cachedProxyUrl) {
    if (cachedAgent) {
      try {
        cachedAgent.close();
      } catch {
        // ignore
      }
      cachedAgent = null;
    }
    cachedProxyUrl = detected;
  }
  cachedProxyCheckedAt = now;
  return cachedProxyUrl;
}

export async function getFetchDispatcher() {
  const proxyUrl = await detectProxyUrl();
  if (!proxyUrl || !/^https?:\/\//i.test(proxyUrl)) {
    return undefined;
  }
  if (!cachedAgent) {
    cachedAgent = new ProxyAgent(proxyUrl);
  }
  return cachedAgent;
}
