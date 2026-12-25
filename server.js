'use strict';
const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const express = require('express');
const { Server } = require('socket.io');
const store = require('./lib/store');

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0'; // reachable from any client on the hotspot
const PID_FILE = path.join(store.DATA_DIR, 'server.pid');
const SESSION_TTL_MS = 2 * 60 * 60 * 1000; // short-lived sessions
const MAX_QUEUE = 500;                     // offline queue: text ciphertext only
const MAX_FAILS = 10;
const FAIL_WINDOW_MS = 15 * 60 * 1000;
const ALLOWED_TYPES = new Set(['msg', 'typing', 'file-init', 'file-chunk']);
const QUEUEABLE = new Set(['msg']);

const sessions = new Map(); // token -> { username, expires }   (in memory: restart = sign-out)
const presence = new Map(); // username -> Set<socketId>
const queues = new Map();   // username -> envelope[]
const failures = new Map(); // ip -> { count, since }

// ---- Encrypted message history (ciphertext only) ----
const MSG_FILE = path.join(store.DATA_DIR, 'messages.jsonl');
const HISTORY_LIMIT = 500;
const history = new Map();
const convKey = (a, b) => [a, b].sort().join('|');
const validMsg = p => p && typeof p.id === 'string' && p.id.length <= 64 &&
  Number.isFinite(p.ts) && typeof p.iv === 'string' && typeof p.ct === 'string' && p.ct.length <= 6e6;
function loadHistory() {
  if (!fs.existsSync(MSG_FILE)) return;
  for (const line of fs.readFileSync(MSG_FILE, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try { const r = JSON.parse(line); const k = convKey(r.from, r.to);
      if (!history.has(k)) history.set(k, []); history.get(k).push(r); } catch {}
  }
  for (const [k, l] of history) if (l.length > HISTORY_LIMIT) history.set(k, l.slice(-HISTORY_LIMIT));
}
function saveMessage(r) {
  const k = convKey(r.from, r.to);
  const list = history.get(k) || [];
  list.push(r);
  if (list.length > HISTORY_LIMIT) list.splice(0, list.length - HISTORY_LIMIT);
  history.set(k, list);
  fs.appendFileSync(MSG_FILE, JSON.stringify(r) + '\n', { mode: 0o600 });
}
loadHistory();


function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

// Returns the username if the token is live AND the account is still approved.
function userFromToken(token) {
  const s = token && sessions.get(token);
  if (!s) return null;
  const u = store.loadDb().users[s.username];
  if (s.expires < Date.now() || !u || u.status !== 'approved') {
    sessions.delete(token);
    return null;
  }
  return s.username;
}

function requireAuth(req, res, next) {
  const username = userFromToken(parseCookies(req.headers.cookie).sid);
  if (!username) return res.status(401).json({ error: 'Not signed in' });
  req.username = username;
  next();
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '4kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "frame-ancestors 'none'");
  next();
});
// index.html is the login screen; chat data is only served behind requireAuth.
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));

app.post('/api/login', (req, res) => {
  const ip = req.socket.remoteAddress;
  const now = Date.now();
  let f = failures.get(ip);
  if (f && now - f.since > FAIL_WINDOW_MS) { failures.delete(ip); f = null; }
  if (f && f.count >= MAX_FAILS) return res.status(429).json({ error: 'Too many attempts. Wait 15 minutes.' });

  const username = String(req.body?.username ?? '').trim().toLowerCase();
  const password = String(req.body?.password ?? '');
  const user = store.loadDb().users[username];
  // Always run one scrypt check so timing does not reveal whether a username exists.
  const valid = store.verifyPassword(password, user ? user.passwordHash : store.DUMMY_HASH);
  if (!user || !valid) {
    const cur = failures.get(ip) || { count: 0, since: now };
    cur.count++;
    failures.set(ip, cur);
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  if (user.status !== 'approved') {
    return res.status(403).json({ error: `Account is ${user.status}. Ask the administrator to approve it.` });
  }

  failures.delete(ip);
  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(token, { username, expires: now + SESSION_TTL_MS });
  res.cookie('sid', token, { httpOnly: true, sameSite: 'strict', maxAge: SESSION_TTL_MS, path: '/', secure: TLS_ON });
  // Wrapped key is returned only after password verification; the client unwraps it locally.
  res.json({
    username,
    displayName: user.displayName,
    role: user.role,
    color: user.color,
    fingerprint: user.fingerprint,
    wrappedKey: user.wrappedKey,
  });
});

app.post('/api/logout', (req, res) => {
  sessions.delete(parseCookies(req.headers.cookie).sid);
  res.clearCookie('sid', { path: '/' });
  res.json({ ok: true });
});

// Public profiles only: never exposes wrappedKey or passwordHash.
app.get('/api/contacts', requireAuth, (req, res) => {
  const list = Object.values(store.loadDb().users)
    .filter(u => u.username !== req.username && u.status === 'approved')
    .map(u => ({
      username: u.username,
      displayName: u.displayName,
      color: u.color,
      publicKey: u.publicKey,
      fingerprint: u.fingerprint,
      online: presence.has(u.username),
    }));
  res.json(list);
});

app.get('/api/me', requireAuth, (req, res) => {
  const u = store.loadDb().users[req.username];
  res.json({ username: u.username, displayName: u.displayName, role: u.role, color: u.color, fingerprint: u.fingerprint });
});
app.get('/api/history/:peer', requireAuth, (req, res) => {
  res.json(history.get(convKey(req.username, req.params.peer)) || []);
});
// Drops: public file sharing. Uploads need a signed-in, approved user.
require('./lib/drops').mount(app, {
  requireAuth,
  currentUser: req => {
    const username = userFromToken(parseCookies(req.headers.cookie).sid);
    return username ? { username, role: store.loadDb().users[username].role } : null;
  },
});

// TLS: HTTPS when TLS_CERT and TLS_KEY point at a certificate pair; plain HTTP otherwise.
const TLS_CERT = process.env.TLS_CERT;
const TLS_KEY = process.env.TLS_KEY;
const TLS_ON = Boolean(TLS_CERT && TLS_KEY);
const server = TLS_ON
  ? https.createServer({ cert: fs.readFileSync(TLS_CERT), key: fs.readFileSync(TLS_KEY) }, app)
  : http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 8e6, pingTimeout: 20000 });

io.use((socket, next) => {
  const token = parseCookies(socket.request.headers.cookie).sid;
  const username = userFromToken(token);
  if (!username) return next(new Error('unauthorized'));
  socket.data.username = username;
  socket.data.token = token;
  next();
});

const broadcastPresence = () => io.emit('presence', [...presence.keys()]);

io.on('connection', socket => {
  const me = socket.data.username;
  socket.join(`u:${me}`);
  if (!presence.has(me)) presence.set(me, new Set());
  presence.get(me).add(socket.id);
  broadcastPresence();

  for (const env of queues.get(me) || []) socket.emit('relay', env);
  queues.delete(me);

  // Generic relay. The server routes opaque payloads and never inspects ciphertext.
  socket.on('relay', (msg, ack = () => {}) => {
    const { to, type, payload } = msg || {};
    const target = store.loadDb().users[to];
    if (!ALLOWED_TYPES.has(type) || !target || target.status !== 'approved' || to === me) {
      return ack({ ok: false, error: 'rejected' });
    }
    if (type === 'msg') {
      if (!validMsg(payload)) return ack({ ok: false, error: 'bad payload' });
      saveMessage({ id: payload.id, from: me, to, ts: payload.ts, iv: payload.iv, ct: payload.ct });
    }
    const env = { from: me, type, payload, sentAt: Date.now() };
    const online = presence.has(to);
    if (online) {
      io.to(`u:${to}`).emit('relay', env);
    } else if (QUEUEABLE.has(type)) {
      const q = queues.get(to) || [];
      if (q.length < MAX_QUEUE) { q.push(env); queues.set(to, q); }
    }
    ack({ ok: true, delivered: online, queued: !online && QUEUEABLE.has(type) });
  });

  socket.on('disconnect', () => {
    const set = presence.get(me);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) presence.delete(me);
    }
    broadcastPresence();
  });
});

// Directory signature: changes when an approved account is added, removed, or its public details change.
let directorySig = null;
function currentDirectorySig(db) {
  return JSON.stringify(Object.values(db.users)
    .filter(u => u.status === 'approved')
    .map(u => [u.username, u.displayName, u.color, u.publicKey])
    .sort((a, b) => a[0].localeCompare(b[0])));
}

// Revocation sweep (every 5 s): disconnects suspended, revoked, or expired sessions, and tells
// the remaining clients to refresh their contact lists when the directory has changed.
setInterval(() => {
  const db = store.loadDb();
  for (const socket of io.sockets.sockets.values()) {
    const u = db.users[socket.data.username];
    if (!sessions.has(socket.data.token) || !u || u.status !== 'approved') {
      socket.emit('kicked', 'Your access was changed by the administrator.');
      socket.disconnect(true);
    }
  }
  for (const token of sessions.keys()) userFromToken(token); // prunes dead sessions

  const sig = currentDirectorySig(db);
  if (directorySig !== null && sig !== directorySig) io.emit('contacts-changed');
  directorySig = sig;
}, 5000).unref();

server.on('error', err => {
  console.error(err.code === 'EADDRINUSE'
    ? `Port ${PORT} is already in use. Run "npm run stop" or start with PORT=3001.`
    : err);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  fs.writeFileSync(PID_FILE, String(process.pid));
  console.log(`Secure chat listening on 0.0.0.0:${PORT}`);
  console.log(`Phones on the hotspot: http://<laptop-hotspot-ipv4>:${PORT}`);
});

function shutdown(signal) {
  console.log(`\n${signal} received, closing connections...`);
  io.close(() => {
    try { fs.unlinkSync(PID_FILE); } catch { /* already gone */ }
    process.exit(0);
  });
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
