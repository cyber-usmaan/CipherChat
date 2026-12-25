'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const store = require('./store');

const DROPS_DIR = path.join(store.DATA_DIR, 'drops');
const INDEX_FILE = path.join(store.DATA_DIR, 'drops.json');
const MAX_FILE_BYTES = 500 * 1024 * 1024;       // 500 MiB per file
const MAX_TOTAL_BYTES = 5 * 1024 * 1024 * 1024; // 5 GiB across all drops
const TTL_MS = 7 * 24 * 60 * 60 * 1000;         // files expire after 7 days
const ID_RE = /^[a-f0-9]{32}$/;

fs.mkdirSync(DROPS_DIR, { recursive: true, mode: 0o700 });
let index = loadIndex();

function loadIndex() {
  try {
    return JSON.parse(fs.readFileSync(INDEX_FILE, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
}

function saveIndex() {
  const tmp = `${INDEX_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(index, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, INDEX_FILE);
}

// Keep only the base name and remove characters that are unsafe in file names or headers.
function cleanName(raw) {
  const base = path.basename(String(raw)).replace(/[\u0000-\u001f\u007f"\\/:*?<>|]/g, '_').trim();
  return (base || 'file').slice(0, 180);
}

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return ''; }
}

function contentDisposition(name) {
  const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, "'");
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

const liveRecord = id => (ID_RE.test(id) ? index.find(d => d.id === id && d.expiresAt > Date.now()) : undefined);

// Public view of a drop. Never includes server-side paths.
const view = (d, canDelete) => ({
  id: d.id, name: d.name, size: d.size, sha256: d.sha256, uploadedBy: d.uploadedBy,
  uploadedAt: d.uploadedAt, expiresAt: d.expiresAt, downloads: d.downloads, canDelete,
});

function mount(app, { requireAuth, currentUser }) {
  // Remove partial uploads left behind by a crash.
  for (const f of fs.readdirSync(DROPS_DIR)) {
    if (f.endsWith('.part')) fs.rmSync(path.join(DROPS_DIR, f), { force: true });
  }

  // Upload: signed-in, approved users only. The body is the raw file; its name is in X-File-Name.
  app.put('/api/drops', requireAuth, (req, res) => {
    const name = cleanName(safeDecode(req.get('x-file-name') || ''));
    const declared = Number(req.get('content-length'));
    if (!Number.isInteger(declared) || declared <= 0) {
      return res.status(411).json({ error: 'A non-empty file is required' });
    }
    if (declared > MAX_FILE_BYTES) return res.status(413).json({ error: 'File is larger than 500 MiB' });
    const used = index.reduce((sum, d) => sum + d.size, 0);
    if (used + declared > MAX_TOTAL_BYTES) {
      return res.status(507).json({ error: 'Drops storage is full. Ask an admin to delete old files.' });
    }

    const id = crypto.randomBytes(16).toString('hex');
    const tmp = path.join(DROPS_DIR, `${id}.part`);
    const out = fs.createWriteStream(tmp, { mode: 0o600 });
    const hash = crypto.createHash('sha256');
    let received = 0;
    let finished = false;
    let failed = false;

    const fail = (status, error) => {
      if (failed) return;
      failed = true;
      req.unpipe(out);
      req.resume();
      out.destroy();
      fs.rm(tmp, { force: true }, () => {});
      if (!res.headersSent) res.status(status).json({ error });
    };

    req.on('data', chunk => {
      received += chunk.length;
      if (received > declared) return fail(400, 'Upload is larger than declared');
      hash.update(chunk);
    });
    req.on('aborted', () => fail(400, 'Upload was interrupted'));
    out.on('error', () => fail(500, 'Could not save the file'));
    out.on('finish', () => { finished = true; });
    out.on('close', () => {
      if (failed || !finished) return;
      if (received !== declared) return fail(400, 'Upload size does not match');
      fs.renameSync(tmp, path.join(DROPS_DIR, id));
      const now = Date.now();
      const record = {
        id, name, size: received, sha256: hash.digest('hex'), uploadedBy: req.username,
        uploadedAt: now, expiresAt: now + TTL_MS, downloads: 0,
      };
      index.push(record);
      saveIndex();
      res.status(201).json(view(record, true));
    });
    req.pipe(out);
  });

  // List live drops. Public. canDelete is true only for the uploader or an admin who is signed in.
  app.get('/api/drops', (req, res) => {
    const me = currentUser(req);
    const now = Date.now();
    res.json(index
      .filter(d => d.expiresAt > now)
      .sort((a, b) => b.uploadedAt - a.uploadedAt)
      .map(d => view(d, Boolean(me && (me.username === d.uploadedBy || me.role === 'admin')))));
  });

  // Download. Public. Served as an attachment so it cannot run as a page on this origin.
  app.get('/api/drops/:id/download', (req, res) => {
    const rec = liveRecord(req.params.id);
    const file = rec && path.join(DROPS_DIR, rec.id);
    if (!rec || !fs.existsSync(file)) return res.status(404).json({ error: 'File not found or expired' });
    rec.downloads += 1;
    saveIndex();
    res.set({
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(rec.size),
      'Content-Disposition': contentDisposition(rec.name),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    });
    const stream = fs.createReadStream(file);
    stream.on('error', () => res.destroy());
    stream.pipe(res);
  });

  // Delete: the uploader or an admin, while signed in.
  app.delete('/api/drops/:id', requireAuth, (req, res) => {
    const rec = ID_RE.test(req.params.id) ? index.find(d => d.id === req.params.id) : undefined;
    if (!rec) return res.status(404).json({ error: 'File not found' });
    const me = currentUser(req);
    if (!me || (me.username !== rec.uploadedBy && me.role !== 'admin')) {
      return res.status(403).json({ error: 'Only the uploader or an admin can delete this file' });
    }
    index = index.filter(d => d.id !== rec.id);
    saveIndex();
    fs.rm(path.join(DROPS_DIR, rec.id), { force: true }, () => {});
    res.json({ ok: true });
  });

  // Remove expired files once a minute.
  setInterval(() => {
    const now = Date.now();
    const expired = index.filter(d => d.expiresAt <= now);
    if (!expired.length) return;
    index = index.filter(d => d.expiresAt > now);
    saveIndex();
    for (const d of expired) fs.rm(path.join(DROPS_DIR, d.id), { force: true }, () => {});
  }, 60 * 1000).unref();
}

module.exports = { mount };
