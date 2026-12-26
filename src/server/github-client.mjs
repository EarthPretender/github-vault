import fs from 'node:fs/promises';
import { createWriteStream } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fetch as undiciFetch } from 'undici';
import {
  ALLOWED_API_HOSTS,
  GITHUB_API_BASE,
  MAX_TEXT_OUTPUT_BYTES,
  USER_AGENT,
} from '../shared/constants.mjs';
import { redactDeep, redactString } from '../shared/sanitizer.mjs';
import { getFetchDispatcher } from './proxy.mjs';

export function assertAllowedGitHubApiUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`非法的 URL：${rawUrl}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`安全拦截：仅允许 HTTPS 访问 GitHub 官方接口（拒绝协议 ${parsed.protocol}）。`);
  }
  if (!ALLOWED_API_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`安全拦截：拒绝将 GitHub 密钥发往非官方域名（${parsed.hostname}）。仅允许 api.github.com 与 uploads.github.com。`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('安全拦截：URL 中禁止嵌入凭据信息。');
  }
  if (parsed.port && parsed.port !== '443') {
    throw new Error(`安全拦截：禁止使用非标准 HTTPS 端口（${parsed.port}）。`);
  }
  return parsed;
}

export function buildGitHubApiUrl(pathOrUrl, query = null, base = GITHUB_API_BASE) {
  if (typeof pathOrUrl !== 'string' || !pathOrUrl.trim()) {
    throw new Error('GitHub API 路径不能为空。');
  }
  const trimmed = pathOrUrl.trim();
  let url;
  if (/^https?:\/\//i.test(trimmed)) {
    url = assertAllowedGitHubApiUrl(trimmed);
  } else {
    const cleanPath = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
    url = assertAllowedGitHubApiUrl(`${base}${cleanPath}`);
  }

  if (query && typeof query === 'object') {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      url.searchParams.set(k, String(v));
    }
  }
  return url;
}

function parseLinkPagination(linkHeader) {
  if (!linkHeader) return undefined;
  const pages = {};
  for (const part of linkHeader.split(',')) {
    const m = part.match(/<[^>]*[?&]page=(\d+)[^>]*>;\s*rel="([^"]+)"/i);
    if (m) pages[m[2]] = Number(m[1]);
  }
  return Object.keys(pages).length > 0 ? pages : undefined;
}

function isRedirectStatus(status) {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

export function createGitHubClient(vault, options = {}) {
  const fetchImpl = options.fetchImpl || undiciFetch;
  const getDispatcher = options.getDispatcher || getFetchDispatcher;

  async function authenticatedFetch(targetUrl, init, token, { allowExternalRedirect = false, maxRedirects = 4 } = {}) {
    let currentUrl = assertAllowedGitHubApiUrl(targetUrl.toString());
    let currentMethod = (init.method || 'GET').toUpperCase();
    let currentBody = init.body;
    let sendAuth = true;
    const dispatcher = await getDispatcher();

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      const headers = {
        'User-Agent': USER_AGENT,
        'X-GitHub-Api-Version': '2022-11-28',
        ...(init.headers || {}),
      };

      if (sendAuth) {
        assertAllowedGitHubApiUrl(currentUrl.toString());
        headers.Authorization = `Bearer ${token}`;
      } else {
        delete headers.Authorization;
        delete headers.authorization;
      }

      const fetchOpts = {
        method: currentMethod,
        headers,
        body: currentBody,
        redirect: 'manual',
      };
      if (dispatcher) {
        fetchOpts.dispatcher = dispatcher;
      }

      const resp = await fetchImpl(currentUrl.toString(), fetchOpts);

      if (isRedirectStatus(resp.status)) {
        const loc = resp.headers.get('location');
        if (!loc) return resp;
        // Drain body if any to free socket
        try {
          await resp.arrayBuffer();
        } catch {
          // ignore
        }

        const nextUrl = new URL(loc, currentUrl);
        if (nextUrl.protocol !== 'https:') {
          throw new Error(`安全拦截：重定向目标不是 HTTPS（${nextUrl.protocol}）。`);
        }

        const nextHostAllowed = ALLOWED_API_HOSTS.has(nextUrl.hostname.toLowerCase());
        if (!nextHostAllowed) {
          if (!allowExternalRedirect) {
            throw new Error(`安全拦截：GitHub API 重定向到了外部主机 ${nextUrl.hostname}，已自动阻止继续请求以防凭据泄露。`);
          }
          // Strip Authorization permanently on cross-host redirect!
          sendAuth = false;
        }

        if (resp.status === 303 || ((resp.status === 301 || resp.status === 302) && currentMethod === 'POST')) {
          currentMethod = 'GET';
          currentBody = undefined;
        }
        currentUrl = nextUrl;
        continue;
      }

      return resp;
    }

    throw new Error('GitHub 请求重定向次数过多。');
  }

  async function apiRequest({
    method = 'GET',
    path: apiPath,
    query = null,
    body = undefined,
    accept = 'application/vnd.github+json',
    allowExternalRedirect = false,
    expectText = false,
  }) {
    const url = buildGitHubApiUrl(apiPath, query);
    return vault.withToken(async (token) => {
      const secrets = [token];
      try {
        const headers = { Accept: accept };
        let serializedBody;
        if (body !== undefined && body !== null && !['GET', 'HEAD'].includes(method.toUpperCase())) {
          headers['Content-Type'] = 'application/json; charset=utf-8';
          serializedBody = typeof body === 'string' ? body : JSON.stringify(body);
        }

        const resp = await authenticatedFetch(
          url,
          { method: method.toUpperCase(), headers, body: serializedBody },
          token,
          { allowExternalRedirect },
        );

        const rateLimit = {
          remaining: resp.headers.get('x-ratelimit-remaining') ? Number(resp.headers.get('x-ratelimit-remaining')) : null,
          limit: resp.headers.get('x-ratelimit-limit') ? Number(resp.headers.get('x-ratelimit-limit')) : null,
          reset: resp.headers.get('x-ratelimit-reset') ? Number(resp.headers.get('x-ratelimit-reset')) : null,
        };
        const pagination = parseLinkPagination(resp.headers.get('link'));
        const scopesHeader = resp.headers.get('x-oauth-scopes');
        const expiresHeader = resp.headers.get('github-authentication-token-expiration');

        if (resp.status === 204) {
          return { ok: true, status: 204, data: null, rateLimit, pagination };
        }

        const contentType = resp.headers.get('content-type') || '';
        const rawText = await resp.text();
        const truncated = rawText.length > MAX_TEXT_OUTPUT_BYTES;
        const safeText = redactString(
          truncated ? `${rawText.slice(0, MAX_TEXT_OUTPUT_BYTES)}\n...[truncated ${rawText.length - MAX_TEXT_OUTPUT_BYTES} chars]` : rawText,
          secrets,
        );

        let data = safeText;
        if (!expectText && contentType.includes('application/json') && !truncated) {
          try {
            data = redactDeep(JSON.parse(rawText), secrets);
          } catch {
            data = safeText;
          }
        }

        if (!resp.ok) {
          const errMsg =
            typeof data === 'object' && data && data.message
              ? `GitHub API 错误 (${resp.status}): ${data.message}`
              : `GitHub API 错误 (${resp.status}): ${String(safeText).slice(0, 300)}`;
          const err = new Error(redactString(errMsg, secrets));
          err.status = resp.status;
          err.responseData = data;
          throw err;
        }

        return {
          ok: true,
          status: resp.status,
          data,
          truncated,
          rateLimit,
          pagination,
          headers: {
            scopes: scopesHeader
              ? scopesHeader.split(',').map((s) => s.trim()).filter(Boolean)
              : [],
            expiresAt: expiresHeader || null,
          },
        };
      } catch (err) {
        const sanitizedErr = new Error(redactString(err?.message || String(err), secrets));
        sanitizedErr.status = err?.status;
        sanitizedErr.responseData = redactDeep(err?.responseData, secrets);
        throw sanitizedErr;
      }
    });
  }

  async function graphql(query, variables = {}) {
    if (typeof query !== 'string' || !query.trim()) {
      throw new Error('GraphQL query 不能为空。');
    }
    const resp = await apiRequest({
      method: 'POST',
      path: '/graphql',
      body: { query, variables },
    });
    if (resp.data && Array.isArray(resp.data.errors) && resp.data.errors.length > 0 && !resp.data.data) {
      throw new Error(`GitHub GraphQL 错误: ${resp.data.errors.map((e) => e.message).join('; ')}`);
    }
    return resp;
  }

  async function verifyToken() {
    const hasToken = await vault.hasToken();
    if (!hasToken) {
      return {
        ok: false,
        configured: false,
        error: '尚未配置 GitHub Key。',
      };
    }

    try {
      const res = await apiRequest({ method: 'GET', path: '/user' });
      const user = res.data || {};
      const checkSummary = {
        ok: true,
        login: user.login || null,
        name: user.name || null,
        avatarUrl: user.avatar_url || null,
        scopes: res.headers?.scopes || [],
        expiresAt: res.headers?.expiresAt || null,
        rateLimitRemaining: res.rateLimit?.remaining ?? null,
        rateLimitLimit: res.rateLimit?.limit ?? null,
        error: null,
      };
      await vault.updateLastCheck(checkSummary);
      return {
        ...checkSummary,
        configured: true,
      };
    } catch (err) {
      const checkSummary = {
        ok: false,
        error: err.message,
      };
      await vault.updateLastCheck(checkSummary);
      return {
        ok: false,
        configured: true,
        error: err.message,
      };
    }
  }

  async function uploadReleaseAsset({ uploadUrlTemplate, localFilePath, assetName, label, contentType = 'application/octet-stream' }) {
    const resolvedFile = path.resolve(localFilePath);
    const stat = await fs.stat(resolvedFile);
    if (!stat.isFile()) {
      throw new Error(`目标路径不是普通文件：${resolvedFile}`);
    }
    const baseUploadUrl = String(uploadUrlTemplate).replace(/\{[^}]*\}/g, '');
    const url = assertAllowedGitHubApiUrl(baseUploadUrl);
    if (url.hostname.toLowerCase() !== 'uploads.github.com') {
      throw new Error(`安全拦截：Release 附件上传只允许发往 uploads.github.com（收到 ${url.hostname}）。`);
    }
    url.searchParams.set('name', assetName || path.basename(resolvedFile));
    if (label) url.searchParams.set('label', label);

    const fileBytes = await fs.readFile(resolvedFile);
    return vault.withToken(async (token) => {
      const secrets = [token];
      try {
        const resp = await authenticatedFetch(
          url,
          {
            method: 'POST',
            headers: {
              Accept: 'application/vnd.github+json',
              'Content-Type': contentType,
              'Content-Length': String(fileBytes.byteLength),
            },
            body: fileBytes,
          },
          token,
          { allowExternalRedirect: false },
        );
        const text = await resp.text();
        let data;
        try {
          data = redactDeep(JSON.parse(text), secrets);
        } catch {
          data = redactString(text, secrets);
        }
        if (!resp.ok) {
          throw new Error(`上传 Release 附件失败 (${resp.status}): ${typeof data === 'object' ? data.message : String(data).slice(0, 300)}`);
        }
        return {
          ok: true,
          status: resp.status,
          bytesUploaded: fileBytes.byteLength,
          data,
        };
      } catch (err) {
        throw new Error(redactString(err?.message || String(err), secrets));
      }
    });
  }

  async function downloadToFile({ apiPath, destinationPath, accept = 'application/octet-stream' }) {
    const url = buildGitHubApiUrl(apiPath);
    const resolvedDest = path.resolve(destinationPath);
    await fs.mkdir(path.dirname(resolvedDest), { recursive: true });

    return vault.withToken(async (token) => {
      const secrets = [token];
      try {
        const resp = await authenticatedFetch(
          url,
          {
            method: 'GET',
            headers: { Accept: accept },
          },
          token,
          { allowExternalRedirect: true },
        );

        if (!resp.ok) {
          const errText = redactString(await resp.text(), secrets);
          throw new Error(`下载失败 (${resp.status}): ${errText.slice(0, 300)}`);
        }

        const hash = crypto.createHash('sha256');
        let bytesWritten = 0;
        const tmpPath = `${resolvedDest}.${process.pid}.${Date.now()}.part`;
        const ws = createWriteStream(tmpPath);

        if (resp.body) {
          const nodeStream = Readable.fromWeb(resp.body);
          nodeStream.on('data', (chunk) => {
            bytesWritten += chunk.length;
            hash.update(chunk);
          });
          await pipeline(nodeStream, ws);
        } else {
          const buf = Buffer.from(await resp.arrayBuffer());
          bytesWritten = buf.length;
          hash.update(buf);
          await fs.writeFile(tmpPath, buf);
        }

        await fs.rename(tmpPath, resolvedDest);
        return {
          ok: true,
          destinationPath: resolvedDest,
          bytesWritten,
          sha256: hash.digest('hex'),
        };
      } catch (err) {
        throw new Error(redactString(err?.message || String(err), secrets));
      }
    });
  }

  return Object.freeze({
    apiRequest,
    graphql,
    verifyToken,
    uploadReleaseAsset,
    downloadToFile,
  });
}
