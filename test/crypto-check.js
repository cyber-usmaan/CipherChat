'use strict';
// Verifies the same X25519 / HKDF / AES-GCM steps that public/app.js performs,
// using Node's WebCrypto (identical API to the browser) and the project's key generator.
const { webcrypto } = require('crypto');
const subtle = webcrypto.subtle;
const store = require('../lib/store');

const enc = new TextEncoder(), dec = new TextDecoder();
const fromB64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const toB64 = b => Buffer.from(b).toString('base64');
let fails = 0;
const check = (name, ok) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (!ok) fails++; };

// --- mirrors of app.js functions ---
async function unwrap(w, password) {
  const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const kek = await subtle.deriveKey({ name: 'PBKDF2', salt: fromB64(w.salt), iterations: 200000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const der = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(w.iv) }, kek, fromB64(w.ct));
  return subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits']);
}
async function deriveConvKey(myPriv, myName, peerName, peerPubB64) {
  const pub = await subtle.importKey('spki', fromB64(peerPubB64), { name: 'X25519' }, false, []);
  const shared = await subtle.deriveBits({ name: 'X25519', public: pub }, myPriv, 256);
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const salt = enc.encode([myName, peerName].sort().join('|'));
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('lan-chat/v2 AES-256-GCM') },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, ad, bytes) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, bytes);
  return { iv: toB64(iv), ct: toB64(ct) };
}
async function open(key, ad, { iv, ct }) {
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv), additionalData: ad }, key, fromB64(ct)));
}
const rejects = async p => { try { await p; return false; } catch { return true; } };

(async () => {
  const pwA = 'alice-password-123', pwB = 'bob-password-4567', pwC = 'carol-password-89';
  const A = store.newIdentity(pwA), B = store.newIdentity(pwB), C = store.newIdentity(pwC);

  check('password hash verifies correct password', store.verifyPassword(pwA, store.hashPassword(pwA)));
  check('password hash rejects wrong password', !store.verifyPassword('nope-nope-nope', store.hashPassword(pwA)));

  const aPriv = await unwrap(A.wrappedKey, pwA);
  const bPriv = await unwrap(B.wrappedKey, pwB);
  const cPriv = await unwrap(C.wrappedKey, pwC);
  check('private key unwraps with the right password', !!(aPriv && bPriv && cPriv));
  check('private key does not unwrap with the wrong password', await rejects(unwrap(A.wrappedKey, 'wrong-password')));

  const kA = await deriveConvKey(aPriv, 'alice', 'bob', B.publicKey);   // Alice's view
  const kB = await deriveConvKey(bPriv, 'bob', 'alice', A.publicKey);   // Bob's view
  const adAB = enc.encode('msg|alice|bob|m1|1700000000000');

  const sealed = await seal(kA, adAB, enc.encode('hello bob 🔒'));
  check('Alice -> Bob: decrypts to the original text',
    dec.decode(await open(kB, adAB, sealed)) === 'hello bob 🔒');

  const sealed2 = await seal(kB, enc.encode('msg|bob|alice|m2|1700000000001'), enc.encode('reply'));
  check('Bob -> Alice: decrypts (both directions use the same key)',
    dec.decode(await open(kA, enc.encode('msg|bob|alice|m2|1700000000001'), sealed2)) === 'reply');

  check('ciphertext does not contain the plaintext',
    !Buffer.from(sealed.ct, 'base64').toString('latin1').includes('hello'));

  const again = await seal(kA, adAB, enc.encode('hello bob 🔒'));
  check('same message encrypted twice gives different output (fresh IV)', again.ct !== sealed.ct && again.iv !== sealed.iv);

  check('changed message ID (AAD) is rejected',
    await rejects(open(kB, enc.encode('msg|alice|bob|m9|1700000000000'), sealed)));

  const flipped = Buffer.from(sealed.ct, 'base64'); flipped[0] ^= 1;
  check('tampered ciphertext is rejected',
    await rejects(open(kB, adAB, { iv: sealed.iv, ct: flipped.toString('base64') })));

  const kC = await deriveConvKey(cPriv, 'carol', 'bob', B.publicKey);
  check('third party (Carol) cannot read Alice -> Bob messages',
    await rejects(open(kC, adAB, sealed)));

  console.log(fails === 0 ? '\nAll checks passed.' : `\n${fails} check(s) failed.`);
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error('Test error:', e); process.exit(1); });
