'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const PBKDF2_ITER = 200000; // must match PBKDF2_ITER in public/app.js
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

// Only the admin CLI writes the DB; the server reads it fresh on each check,
// so approvals, suspensions and revocations take effect without a restart.
function loadDb() {
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return { users: {} };
    throw err;
  }
}

function saveDb(db) {
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE); // atomic replace: readers never see a partial file
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}

function verifyPassword(password, stored) {
  const [, saltB64, hashB64] = String(stored).split('$');
  const expected = Buffer.from(hashB64 || '', 'base64');
  const actual = crypto.scryptSync(password, Buffer.from(saltB64 || '', 'base64'), 64);
  return expected.length === 64 && crypto.timingSafeEqual(actual, expected);
}

// Used to equalize login timing for unknown usernames.
const DUMMY_HASH = hashPassword(crypto.randomBytes(12).toString('hex'));

// Creates an X25519 identity. The private key is wrapped with AES-256-GCM under a
// PBKDF2 key derived from the user's password, so the stored blob is ciphertext.
function newIdentity(password) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const kek = crypto.pbkdf2Sync(password, salt, PBKDF2_ITER, 32, 'sha256');
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  const ct = Buffer.concat([cipher.update(privateKey), cipher.final(), cipher.getAuthTag()]);
  const fingerprint = crypto.createHash('sha256').update(publicKey).digest('hex')
    .slice(0, 32).match(/.{4}/g).join(' ');
  return {
    publicKey: publicKey.toString('base64'),
    fingerprint,
    wrappedKey: {
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      ct: ct.toString('base64'),
    },
  };
}

module.exports = {
  DATA_DIR, loadDb, saveDb, hashPassword, verifyPassword, DUMMY_HASH, newIdentity,
};
