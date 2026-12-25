'use strict';
// Usage (PowerShell): $env:DROP_TEST_USER="name"; $env:DROP_TEST_PASS="password"; node test/drops-check.js
// Starts the server on port 3999 and checks upload, public listing and download, delete, and access rules.
const { spawn } = require('child_process');
const crypto = require('crypto');
const http = require('http');
const path = require('path');

const PORT = 3999, HOST = '127.0.0.1';
const USER = process.env.DROP_TEST_USER, PASS = process.env.DROP_TEST_PASS;
if (!USER || !PASS) {
  console.error('Set DROP_TEST_USER and DROP_TEST_PASS to an approved account first.');
  process.exit(1);
}

let fails = 0;
const check = (name, ok) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (!ok) fails++; };
const wait = ms => new Promise(r => setTimeout(r, ms));

function request(method, urlPath, { headers = {}, body, cookie } = {}) {
  return new Promise((resolve, reject) => {
    const h = { ...headers };
    if (cookie) h.Cookie = cookie;
    const req = http.request({ host: HOST, port: PORT, method, path: urlPath, headers: h }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.end(body);
  });
}
const json = r => { try { return JSON.parse(r.body.toString()); } catch { return null; } };

(async () => {
  const server = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'), env: { ...process.env, PORT: String(PORT) }, stdio: 'ignore',
  });
  try {
    for (let i = 0; i < 40; i++) {
      try { await request('GET', '/'); break; } catch { await wait(150); }
    }

    const login = await request('POST', '/api/login', {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: USER, password: PASS }),
    });
    const cookie = (login.headers['set-cookie'] || []).find(c => c.startsWith('sid='))?.split(';')[0];
    check('test account signs in', login.status === 200 && Boolean(cookie));

    const data = crypto.randomBytes(1024 * 1024 + 123);
    const sha = crypto.createHash('sha256').update(data).digest('hex');
    const headers = {
      'Content-Type': 'application/octet-stream',
      'X-File-Name': encodeURIComponent('Lab notes ../ test.bin'),
      'Content-Length': data.length,
    };

    const anon = await request('PUT', '/api/drops', { headers, body: data });
    check('upload refused without sign-in (401)', anon.status === 401);

    const up = await request('PUT', '/api/drops', { headers, body: data, cookie });
    const meta = json(up);
    check('signed-in upload accepted (201)', up.status === 201 && Boolean(meta && meta.id));
    check('server SHA-256 matches the file', Boolean(meta && meta.sha256 === sha));
    check('file name sanitised (no path parts)', Boolean(meta && !meta.name.includes('/') && !meta.name.includes('..')));

    const list = json(await request('GET', '/api/drops'));
    check('guest can list drops without sign-in', Array.isArray(list) && list.some(d => d.id === meta.id));

    const dl = await request('GET', `/api/drops/${meta.id}/download`);
    check('guest download returns identical bytes',
      dl.status === 200 && crypto.createHash('sha256').update(dl.body).digest('hex') === sha);
    check('download sent as attachment with nosniff',
      /^attachment/.test(dl.headers['content-disposition'] || '') && dl.headers['x-content-type-options'] === 'nosniff');

    const bad = await request('GET', '/api/drops/not-a-real-id/download');
    check('malformed id returns 404', bad.status === 404);

    const delGuest = await request('DELETE', `/api/drops/${meta.id}`);
    check('guest cannot delete (401)', delGuest.status === 401);

    const delOwner = await request('DELETE', `/api/drops/${meta.id}`, { cookie });
    check('uploader can delete their file', delOwner.status === 200);

    const gone = await request('GET', `/api/drops/${meta.id}/download`);
    check('deleted file is no longer downloadable', gone.status === 404);

    const home = await request('GET', '/');
    check('pages refuse to be framed (X-Frame-Options: DENY)', home.headers['x-frame-options'] === 'DENY');
  } catch (ex) {
    console.error('Test error:', ex);
    fails++;
  } finally {
    server.kill();
  }
  console.log(fails ? `\n${fails} check(s) failed.` : '\nAll drop checks passed.');
  process.exit(fails ? 1 : 0);
})();
