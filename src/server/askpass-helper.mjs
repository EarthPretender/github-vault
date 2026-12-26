// Zero-dependency ephemeral GIT_ASKPASS helper.
// Connects ONLY to 127.0.0.1 on the ephemeral loopback port provided by git-runner.mjs
// and prints the one-shot answer to stdout without ever reading disk or printing args.
import http from 'node:http';

const port = Number(process.env.GV_ASKPASS_PORT || '0');
const nonce = process.env.GV_ASKPASS_NONCE || '';
const promptText = process.argv.slice(2).join(' ');

if (!port || !nonce) {
  process.exit(1);
}

const req = http.request(
  {
    hostname: '127.0.0.1',
    port,
    path: `/?prompt=${encodeURIComponent(promptText)}`,
    method: 'GET',
    headers: {
      'x-gv-nonce': nonce,
    },
    timeout: 5000,
  },
  (res) => {
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (chunk) => { body += chunk; });
    res.on('end', () => {
      if (res.statusCode !== 200) {
        process.exit(1);
      }
      process.stdout.write(body);
    });
  },
);

req.on('error', () => process.exit(1));
req.on('timeout', () => {
  req.destroy();
  process.exit(1);
});
req.end();
