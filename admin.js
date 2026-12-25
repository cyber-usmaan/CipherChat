#!/usr/bin/env node
'use strict';
const fs = require('fs');
const crypto = require('crypto');
const store = require('./lib/store');

const PALETTE = ['#e57373', '#64b5f6', '#81c784', '#ffb74d', '#ba68c8', '#4db6ac', '#f06292', '#9575cd'];
const PID_FILE = `${store.DATA_DIR}/server.pid`;
const USERNAME_RE = /^[a-z0-9_.-]{3,32}$/;
const PBKDF2_ITER = 200000; // must match lib/store.js and public/app.js
const [, , cmd, ...args] = process.argv;

const die = msg => { console.error(`Error: ${msg}`); process.exit(1); };

function usage() {
  console.log(`LAN Chat admin

  node admin.js add <username> "<display name>" <password> [user|admin]
        Create an account in PENDING state with a fresh X25519 key pair.
  node admin.js approve <username>                    Allow sign-in (also restores a suspended account)
  node admin.js suspend <username>                    Block sign-in and disconnect live sessions
  node admin.js revoke <username>                     Permanently block the account
  node admin.js passwd <username> <current> <new>     Change the password (keys and history are kept)
  node admin.js list                                  Show all accounts and key fingerprints
  node admin.js stop                                  Stop the running server (clean shutdown)

Note: passwords on the command line can appear in shell history. Clear it after use.`);
  process.exit(cmd && cmd !== 'help' ? 1 : 0);
}

const getUser = (db, name) => db.users[name] || die(`no such user "${name}"`);

// Re-protects the private key under a new password. The key itself does not change.
// It is decrypted with the current password, encrypted with the new one, and the new
// copy is decrypted again and compared before the caller saves anything.
function reprotectKey(wrapped, currentPassword, newPassword) {
  const raw = Buffer.from(wrapped.ct, 'base64');
  const tag = raw.subarray(raw.length - 16);
  const body = raw.subarray(0, raw.length - 16);

  const oldKek = crypto.pbkdf2Sync(currentPassword, Buffer.from(wrapped.salt, 'base64'), PBKDF2_ITER, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', oldKek, Buffer.from(wrapped.iv, 'base64'));
  decipher.setAuthTag(tag);
  const privateKey = Buffer.concat([decipher.update(body), decipher.final()]);

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const newKek = crypto.pbkdf2Sync(newPassword, salt, PBKDF2_ITER, 32, 'sha256');
  const cipher = crypto.createCipheriv('aes-256-gcm', newKek, iv);
  const ct = Buffer.concat([cipher.update(privateKey), cipher.final(), cipher.getAuthTag()]);

  const check = crypto.createDecipheriv('aes-256-gcm', newKek, iv);
  check.setAuthTag(ct.subarray(ct.length - 16));
  const back = Buffer.concat([check.update(ct.subarray(0, ct.length - 16)), check.final()]);
  const ok = back.equals(privateKey);
  privateKey.fill(0);
  back.fill(0);
  if (!ok) throw new Error('verification of the new key wrapping failed');

  return { salt: salt.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64') };
}

switch (cmd) {
  case 'add': {
    const [username, displayName, password, role = 'user'] = args;
    if (!username || !displayName || !password) usage();
    if (!USERNAME_RE.test(username)) die('username must be 3-32 chars: a-z 0-9 _ . -');
    if (password.length < 10) die('password must be at least 10 characters');
    if (!['user', 'admin'].includes(role)) die('role must be "user" or "admin"');
    const db = store.loadDb();
    if (db.users[username]) die('user already exists');
    db.users[username] = {
      username,
      displayName,
      role,
      status: 'pending',
      color: PALETTE[Object.keys(db.users).length % PALETTE.length],
      passwordHash: store.hashPassword(password),
      ...store.newIdentity(password),
      createdAt: new Date().toISOString(),
    };
    store.saveDb(db);
    console.log(`Created "${username}" (pending). Approve with: node admin.js approve ${username}`);
    break;
  }

  case 'approve':
  case 'suspend':
  case 'revoke': {
    const db = store.loadDb();
    const u = getUser(db, args[0]);
    u.status = { approve: 'approved', suspend: 'suspended', revoke: 'revoked' }[cmd];
    store.saveDb(db);
    console.log(`${u.username} is now ${u.status}. Live sessions are dropped within 5 seconds.`);
    break;
  }

  case 'passwd': {
    const [username, currentPassword, newPassword] = args;
    if (!username || !currentPassword || !newPassword) usage();
    if (newPassword.length < 10) die('new password must be at least 10 characters');
    if (newPassword === currentPassword) die('new password must be different from the current one');

    const db = store.loadDb();
    const u = getUser(db, username);
    if (!store.verifyPassword(currentPassword, u.passwordHash)) die('current password is incorrect');

    let wrappedKey;
    try {
      wrappedKey = reprotectKey(u.wrappedKey, currentPassword, newPassword);
    } catch (err) {
      die(`could not re-protect the private key (${err.message}). Password was NOT changed.`);
    }
    u.wrappedKey = wrappedKey;
    u.passwordHash = store.hashPassword(newPassword);
    store.saveDb(db);
    console.log(`Password changed for "${u.username}". Keys and message history are unchanged.`);
    console.log('Their existing sessions end at the 2-hour limit. Restart the server to end them now.');
    break;
  }

  case 'list': {
    const rows = Object.values(store.loadDb().users);
    if (!rows.length) console.log('No users yet.');
    for (const u of rows) {
      console.log(`${u.status.padEnd(10)} ${u.username.padEnd(16)} ${u.role.padEnd(6)} ${u.displayName}  [${u.fingerprint}]`);
    }
    break;
  }

  case 'stop': {
    let pid;
    try { pid = Number(fs.readFileSync(PID_FILE, 'utf8')); } catch { die('no running server found (no pid file)'); }
    try {
      process.kill(pid, 'SIGTERM');
      console.log(`Sent SIGTERM to server process ${pid}.`);
    } catch {
      console.log('Server was not running; removing stale pid file.');
    }
    fs.rmSync(PID_FILE, { force: true });
    break;
  }

  default:
    usage();
}
