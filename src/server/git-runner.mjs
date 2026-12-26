import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseGitHubRepoUrl } from '../shared/risk-classifier.mjs';
import { redactString } from '../shared/sanitizer.mjs';
import { detectProxyUrl } from './proxy.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveGitBinary() {
  const candidates = [
    process.env.GITHUB_VAULT_GIT_BIN,
    'C:\\Program Files\\Git\\cmd\\git.exe',
    'git',
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (candidate === 'git' || existsSync(candidate)) {
      return candidate;
    }
  }
  return 'git';
}

function runRawGit(gitBin, args, { cwd, env, timeoutMs = 120_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(gitBin, args, {
      cwd,
      env,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }, timeoutMs);

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code ?? 1,
        timedOut,
        stdout,
        stderr,
      });
    });
  });
}

function startEphemeralAskpassServer(token) {
  const nonce = crypto.randomBytes(32).toString('hex');
  let grantsLeft = 6; // Enough for username + password (+ potential git redirect) then dead

  const server = http.createServer((req, res) => {
    const remoteAddr = req.socket.remoteAddress || '';
    if (remoteAddr !== '127.0.0.1' && remoteAddr !== '::ffff:127.0.0.1') {
      res.writeHead(403);
      res.end();
      return;
    }

    const reqNonce = String(req.headers['x-gv-nonce'] || '');
    const expectedBuf = Buffer.from(nonce, 'utf8');
    const actualBuf = Buffer.from(reqNonce, 'utf8');
    if (
      actualBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(actualBuf, expectedBuf)
    ) {
      res.writeHead(403);
      res.end();
      return;
    }

    if (grantsLeft <= 0) {
      res.writeHead(410);
      res.end();
      return;
    }
    grantsLeft -= 1;

    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    const prompt = (urlObj.searchParams.get('prompt') || '').toLowerCase();

    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    if (prompt.includes('username')) {
      res.end('x-access-token\n');
    } else if (prompt.includes('password')) {
      res.end(`${token}\n`);
    } else {
      res.end('\n');
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        nonce,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

async function resolveAskpassLauncherPath() {
  // When bundled in dist/server.mjs, askpass-helper.cmd sits right next to it in dist/.
  const siblingCmd = path.join(__dirname, 'askpass-helper.cmd');
  if (existsSync(siblingCmd)) {
    return siblingCmd;
  }
  const distCmd = path.resolve(__dirname, '..', '..', 'dist', 'askpass-helper.cmd');
  if (existsSync(distCmd)) {
    return distCmd;
  }
  // Fallback for direct source test runs: create a small token-free launcher in system temp
  const helperScript = path.join(__dirname, 'askpass-helper.mjs');
  const tmpCmd = path.join(path.dirname(helperScript), '.askpass-dev-launcher.cmd');
  const content = `@echo off\r\n"${process.execPath}" "${helperScript}" %*\r\n`;
  await fs.writeFile(tmpCmd, content, 'utf8');
  return tmpCmd;
}

export function createGitRunner(vault, options = {}) {
  const gitBin = options.gitBin || resolveGitBinary();

  async function inspectLocalRemote(localPath, remoteName = 'origin') {
    const resolvedDir = path.resolve(localPath);
    const res = await runRawGit(gitBin, ['-C', resolvedDir, 'remote', 'get-url', remoteName], {
      timeoutMs: 10_000,
    });
    if (res.exitCode !== 0) {
      throw new Error(`无法读取本地仓库的远程地址 (${remoteName}): ${res.stderr.trim() || res.stdout.trim()}`);
    }
    const rawUrl = res.stdout.trim();
    const parsed = parseGitHubRepoUrl(rawUrl);
    if (!parsed) {
      throw new Error(`安全拦截：远程 ${remoteName} (${rawUrl}) 不是官方 github.com 仓库地址，拒绝注入凭据。`);
    }
    return {
      rawUrl,
      ...parsed,
    };
  }

  async function runAuthenticatedGit({ gitArgs, cwd, timeoutMs = 120_000 }) {
    const askpassCmd = await resolveAskpassLauncherPath();
    const proxyUrl = await detectProxyUrl();

    return vault.withToken(async (token) => {
      const secrets = [token];
      const askpassServer = await startEphemeralAskpassServer(token);

      try {
        const prefixArgs = [
          // Disable credential helpers so Git NEVER stores our token into Windows Credential Manager or disk
          '-c', 'credential.helper=',
          '-c', 'core.askPass=',
          // Transparently route SSH github.com remotes over HTTPS for this single invocation without mutating .git/config
          '-c', 'url.https://github.com/.insteadOf=git@github.com:',
          '-c', 'url.https://github.com/.insteadOf=ssh://git@github.com/',
        ];

        if (proxyUrl && /^https?:\/\//i.test(proxyUrl)) {
          prefixArgs.push('-c', `http.proxy=${proxyUrl}`, '-c', `https.proxy=${proxyUrl}`);
        }

        const childEnv = {
          ...process.env,
          GIT_TERMINAL_PROMPT: '0',
          GCM_INTERACTIVE: 'never',
          GIT_ASKPASS: askpassCmd,
          SSH_ASKPASS: askpassCmd,
          GV_ASKPASS_PORT: String(askpassServer.port),
          GV_ASKPASS_NONCE: askpassServer.nonce,
          GV_NODE_BIN: process.execPath,
        };
        // Make sure no stray GitHub token env leaks into child
        delete childEnv.GITHUB_TOKEN;
        delete childEnv.GH_TOKEN;

        const res = await runRawGit(gitBin, [...prefixArgs, ...gitArgs], {
          cwd,
          env: childEnv,
          timeoutMs,
        });

        const cleanStdout = redactString(res.stdout, secrets);
        const cleanStderr = redactString(res.stderr, secrets);

        if (res.timedOut) {
          throw new Error(`Git 操作超时（>${timeoutMs / 1000}s）。stderr: ${cleanStderr.slice(0, 400)}`);
        }

        return {
          ok: res.exitCode === 0,
          exitCode: res.exitCode,
          stdout: cleanStdout,
          stderr: cleanStderr,
        };
      } finally {
        await askpassServer.close();
      }
    });
  }

  return Object.freeze({
    inspectLocalRemote,

    async clone({ repoUrl, destinationPath, branch, depth }) {
      const parsed = parseGitHubRepoUrl(repoUrl);
      if (!parsed) {
        throw new Error(`安全拦截：只允许克隆官方 github.com 仓库（收到：${repoUrl}）。`);
      }
      const dest = path.resolve(destinationPath);
      const args = ['clone'];
      if (branch) args.push('--branch', String(branch));
      if (depth && Number(depth) > 0) args.push('--depth', String(Math.floor(Number(depth))));
      args.push(parsed.httpsUrl, dest);

      const res = await runAuthenticatedGit({ gitArgs: args });
      return { ...res, repo: parsed.fullName, destinationPath: dest };
    },

    async fetch({ localPath, remote = 'origin', branch, prune = false, tags = false }) {
      const info = await inspectLocalRemote(localPath, remote);
      const args = ['-C', path.resolve(localPath), 'fetch'];
      if (prune) args.push('--prune');
      if (tags) args.push('--tags');
      args.push(remote);
      if (branch) args.push(String(branch));

      const res = await runAuthenticatedGit({ gitArgs: args });
      return { ...res, repo: info.fullName };
    },

    async pull({ localPath, remote = 'origin', branch, rebase = false }) {
      const info = await inspectLocalRemote(localPath, remote);
      const args = ['-C', path.resolve(localPath), 'pull'];
      if (rebase) args.push('--rebase');
      args.push(remote);
      if (branch) args.push(String(branch));

      const res = await runAuthenticatedGit({ gitArgs: args });
      return { ...res, repo: info.fullName };
    },

    async push({
      localPath,
      remote = 'origin',
      branch,
      refspecs = [],
      setUpstream = false,
      tags = false,
      force = false,
      forceWithLease = false,
      deleteRemoteBranch = false,
    }) {
      const info = await inspectLocalRemote(localPath, remote);
      const args = ['-C', path.resolve(localPath), 'push'];
      if (setUpstream) args.push('--set-upstream');
      if (tags) args.push('--tags');
      if (force) args.push('--force');
      else if (forceWithLease) args.push('--force-with-lease');
      if (deleteRemoteBranch) args.push('--delete');

      args.push(remote);
      if (Array.isArray(refspecs) && refspecs.length > 0) {
        for (const r of refspecs) args.push(String(r));
      } else if (branch) {
        args.push(String(branch));
      }

      const res = await runAuthenticatedGit({ gitArgs: args });
      return { ...res, repo: info.fullName };
    },

    async lsRemote({ repoUrl, headsOnly = false, tagsOnly = false }) {
      const parsed = parseGitHubRepoUrl(repoUrl);
      if (!parsed) {
        throw new Error(`安全拦截：只允许查询官方 github.com 仓库（收到：${repoUrl}）。`);
      }
      const args = ['ls-remote'];
      if (headsOnly) args.push('--heads');
      if (tagsOnly) args.push('--tags');
      args.push(parsed.httpsUrl);

      const res = await runAuthenticatedGit({ gitArgs: args, timeoutMs: 30_000 });
      return { ...res, repo: parsed.fullName };
    },
  });
}
