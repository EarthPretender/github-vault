import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');

async function buildAll() {
  await fs.mkdir(DIST, { recursive: true });

  // 1. Bundle MCP Server (single self-contained ESM file, zero runtime node_modules needed)
  await esbuild.build({
    entryPoints: [path.join(ROOT, 'src', 'server', 'index.mjs')],
    outfile: path.join(DIST, 'server.mjs'),
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    minify: false,
    sourcemap: false,
    banner: {
      js: [
        "import { createRequire as __gvCreateRequire } from 'node:module';",
        'const require = __gvCreateRequire(import.meta.url);',
      ].join('\n'),
    },
  });

  // 2. Bundle PreToolUse Hook (tiny zero-dependency standalone script)
  await esbuild.build({
    entryPoints: [path.join(ROOT, 'src', 'hook', 'guard-hook.mjs')],
    outfile: path.join(DIST, 'guard-hook.mjs'),
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    minify: false,
  });

  // 3. Copy zero-dependency askpass helper + create Windows .cmd launcher (100% token-free, space-safe path)
  await fs.copyFile(
    path.join(ROOT, 'src', 'server', 'askpass-helper.mjs'),
    path.join(DIST, 'askpass-helper.mjs'),
  );
  await fs.writeFile(
    path.join(DIST, 'askpass-helper.cmd'),
    '@echo off\r\n"%GV_NODE_BIN%" "%~dp0askpass-helper.mjs" %*\r\n',
    'utf8',
  );

  // 4. Bundle MCP App UI into ONE self-contained HTML file (default-src 'none' CSP compliant)
  const uiBundle = await esbuild.build({
    entryPoints: [path.join(ROOT, 'src', 'ui', 'app.mjs')],
    bundle: true,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    minify: true,
    write: false,
  });

  const bundledJs = uiBundle.outputFiles[0].text.replace(/<\/script>/gi, '<\\/script>');
  const css = await fs.readFile(path.join(ROOT, 'src', 'ui', 'styles.css'), 'utf8');
  const htmlTemplate = await fs.readFile(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

  const finalHtml = htmlTemplate
    .replace('/*__INLINE_CSS__*/', () => css)
    .replace('/*__INLINE_JS__*/', () => bundledJs);

  const htmlOutPath = path.join(DIST, 'settings-app.html');
  await fs.writeFile(htmlOutPath, finalHtml, 'utf8');

  const files = await fs.readdir(DIST);
  const sizes = await Promise.all(
    files.map(async (name) => {
      const st = await fs.stat(path.join(DIST, name));
      return `  - dist/${name} (${(st.size / 1024).toFixed(1)} KB)`;
    }),
  );
  console.log('GitHub Vault build complete:\n' + sizes.join('\n'));
}

buildAll().catch((err) => {
  console.error('Build failed:', err);
  process.exit(1);
});
