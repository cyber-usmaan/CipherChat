'use strict';
(() => {
  const $ = sel => document.querySelector(sel);
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const CHUNK = 256 * 1024;
  const PBKDF2_ITER = 200000; // must match lib/store.js
  const MAX_FILE = 100 * 1024 * 1024;

  const state = {
    me: null, priv: null, socket: null,
    contacts: [], online: new Set(), peer: null,
    keys: new Map(), threads: new Map(), unread: new Map(),
    inbound: new Map(), typingTimer: null,
  };
  let peerTypingTimer = null;
  let lastTypingSent = 0;

  // ---------- helpers ----------
  const toB64 = buf => {
    const u = new Uint8Array(buf); let s = '';
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const toHex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  const aad = (...parts) => enc.encode(parts.join('|')); // usernames cannot contain '|'
  const initials = n => n.split(/\s+/).map(w => w[0] || '').join('').slice(0, 2).toUpperCase();
  const fmtSize = n => (n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  const contact = name => state.contacts.find(c => c.username === name);
  const thread = name => { if (!state.threads.has(name)) state.threads.set(name, []); return state.threads.get(name); };

  function flash(text) {
    const el = $('#notice');
    el.textContent = text;
    setTimeout(() => { if (el.textContent === text) el.textContent = ''; }, 4000);
  }

  async function api(path, body) {
    const res = await fetch(path, {
      method: body !== undefined ? 'POST' : 'GET',
      headers: { 'Content-Type': 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: 'same-origin',
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  // ---------- device key store (IndexedDB) ----------
  // Keeps the unwrapped X25519 CryptoKey (non-extractable) so a reload does not need the password.
  // Scripts can use the key for crypto operations but cannot read its raw bytes.
  const DB_NAME = 'lan-chat', STORE = 'keys';
  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbRun(mode, fn) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = fn(tx.objectStore(STORE));
      tx.oncomplete = () => { db.close(); resolve(req.result); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      tx.onabort = () => { db.close(); reject(tx.error); };
    });
  }
  const saveKey = (user, key) => idbRun('readwrite', s => s.put(key, user));
  const loadKey = user => idbRun('readonly', s => s.get(user));
  const deleteKey = user => idbRun('readwrite', s => s.delete(user));

  // ---------- crypto ----------
  // PBKDF2(password) -> AES-GCM decrypt -> non-extractable X25519 private key.
  async function unwrapPrivateKey(w, password) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    const kek = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: fromB64(w.salt), iterations: PBKDF2_ITER, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const der = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(w.iv) }, kek, fromB64(w.ct));
    return crypto.subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits']);
  }

  // X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM key. Both sides derive the same key.
  async function keyFor(username) {
    if (state.keys.has(username)) return state.keys.get(username);
    const peer = contact(username);
    if (!peer) throw new Error('Unknown contact');
    const pub = await crypto.subtle.importKey('spki', fromB64(peer.publicKey), { name: 'X25519' }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, state.priv, 256);
    const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    const salt = enc.encode([state.me.username, username].sort().join('|'));
    const key = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('lan-chat/v2 AES-256-GCM') },
      ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    state.keys.set(username, key);
    return key;
  }

  // Fresh random 96-bit IV per message/chunk; AAD binds the ciphertext to its context.
  async function seal(key, ad, bytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, bytes);
    return { iv: toB64(iv), ct: toB64(ct) };
  }
  async function open(key, ad, { iv, ct }) {
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(iv), additionalData: ad }, key, fromB64(ct)));
  }

  // ---------- startup: resume an existing sign-in if possible ----------
  async function boot() {
    let me = null, priv = null;
    try {
      me = await api('/api/me');          // valid session cookie?
      priv = await loadKey(me.username);  // this device still holds the key?
    } catch {
      priv = null;
    }
    if (!priv) return;                    // otherwise the login form stays visible
    state.me = me;
    state.priv = priv;
    try {
      await enterApp();
    } catch (ex) {
      console.error('Could not start the workspace:', ex);
      flash(`Could not start the chat: ${ex.message}`);
    }
  }

  // ---------- login ----------
  $('#loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    const form = e.currentTarget;
    const btn = $('#loginBtn');
    const err = $('#loginErr');
    const username = form.username.value.trim().toLowerCase();
    const password = form.password.value;
    btn.disabled = true; err.textContent = '';
    try {
      const { wrappedKey, ...me } = await api('/api/login', { username, password });
      try {
        if (!window.isSecureContext) {
          throw new Error('Open this app over HTTPS (or on localhost) so encryption can run.');
        }
        state.priv = await unwrapPrivateKey(wrappedKey, password);
      } catch (inner) {
        console.error('Key unlock failed:', inner);
        throw new Error(inner.message.startsWith('Open this app')
          ? inner.message
          : 'Could not unlock your keys. Check your password, or see the console for details.');
      }
      state.me = me;
      try {
        await saveKey(me.username, state.priv); // keeps sign-in across reloads on this device
      } catch (ex) {
        console.warn('Could not remember the key on this device; sign-in will be needed after reloads.', ex);
      }
      form.reset();
      await enterApp();
    } catch (ex) {
      err.textContent = ex.message;
    } finally {
      btn.disabled = false;
    }
  });

  async function enterApp() {
    $('#login').classList.add('hidden');
    $('#app').classList.remove('hidden');
    $('#meAvatar').replaceChildren(avatar(state.me));
    $('#meName').textContent = state.me.displayName;

    state.socket = io({ transports: ['websocket', 'polling'] });
    state.socket.on('connect_error', e => { if (e.message === 'unauthorized') location.reload(); });
    state.socket.on('presence', list => { state.online = new Set(list); renderContacts(); refreshPeerStatus(); });
    state.socket.on('relay', onRelay);
    state.socket.on('contacts-changed', onContactsChanged);
    state.socket.on('kicked', async msg => {
      await deleteKey(state.me.username).catch(() => {});
      alert(msg);
      location.reload();
    });
    await loadContacts();
    await loadHistory();
  }

  // Runs when an account is revoked, suspended, approved, or its details change.
  async function onContactsChanged() {
    const before = new Set(state.contacts.map(c => c.username));
    try {
      await loadContacts();
    } catch (ex) {
      console.warn('Could not refresh contacts:', ex);
      return;
    }
    const after = new Set(state.contacts.map(c => c.username));
    for (const name of before) {
      if (after.has(name)) continue;
      state.keys.delete(name);
      state.threads.delete(name);
      state.unread.delete(name);
      if (state.peer === name) closeChat();
    }
    updateUnreadTotal();
  }

  // Clears the open conversation when its contact is no longer available.
  function closeChat() {
    state.peer = null;
    $('#peerName').textContent = 'Select a conversation';
    $('#peerStatus').textContent = '';
    $('#peerAvatar').replaceChildren();
    $('#messages').replaceChildren();
    setTyping(false);
    $('#app').classList.remove('show-chat');
    flash('This contact is no longer available.');
  }

  async function loadContacts() {
    state.contacts = await api('/api/contacts');
    renderContacts();
  }

  // Fetches the encrypted history for every contact and decrypts it locally.
  async function loadHistory() {
    await Promise.all(state.contacts.map(async c => {
      let records = [];
      try {
        records = await api(`/api/history/${encodeURIComponent(c.username)}`);
      } catch (ex) {
        console.warn('Could not load history for', c.username, ex);
        return;
      }
      const list = thread(c.username);
      for (const r of records) {
        if (list.some(m => m.id === r.id)) continue; // already received live
        try {
          const bytes = await open(await keyFor(c.username), aad('msg', r.from, r.to, r.id, r.ts), r);
          list.push({ id: r.id, kind: 'text', out: r.from === state.me.username, text: dec.decode(bytes), ts: r.ts });
        } catch (ex) {
          console.warn('History record could not be decrypted:', r.id, ex);
        }
      }
      list.sort((a, b) => a.ts - b.ts);
    }));
    renderContacts();
  }

  // ---------- contacts ----------
  function avatar(u, online) {
    const el = document.createElement('div');
    el.className = 'avatar';
    el.style.background = u.color;
    el.textContent = initials(u.displayName);
    if (online !== undefined) {
      const dot = document.createElement('span');
      dot.className = 'dot' + (online ? ' on' : '');
      el.append(dot);
    }
    return el;
  }

  function renderContacts() {
    const q = $('#search').value.trim().toLowerCase();
    const isOn = name => state.online.has(name);
    const rows = state.contacts
      .filter(c => `${c.displayName} ${c.username}`.toLowerCase().includes(q))
      .sort((a, b) => Number(isOn(b.username)) - Number(isOn(a.username)) || a.displayName.localeCompare(b.displayName));

    $('#contacts').replaceChildren(...rows.map(c => {
      const li = document.createElement('li');
      li.className = 'contact' + (c.username === state.peer ? ' active' : '');
      li.tabIndex = 0;
      const info = document.createElement('div');
      info.className = 'grow';
      const name = document.createElement('strong');
      name.textContent = c.displayName;
      const sub = document.createElement('small');
      sub.className = 'muted';
      sub.textContent = isOn(c.username) ? 'online' : `@${c.username}`;
      info.append(name, sub);
      li.append(avatar(c, isOn(c.username)), info);
      const unread = state.unread.get(c.username);
      if (unread) {
        const b = document.createElement('span');
        b.className = 'badge';
        b.textContent = unread;
        li.append(b);
      }
      li.addEventListener('click', () => openChat(c.username));
      li.addEventListener('keydown', e => { if (e.key === 'Enter') openChat(c.username); });
      return li;
    }));
  }

  function refreshPeerStatus() {
    if (!state.peer) return;
    const c = contact(state.peer);
    const on = state.online.has(c.username);
    $('#peerAvatar').replaceChildren(avatar(c, on));
    $('#peerStatus').textContent = `${on ? 'online' : 'offline'} · key ${c.fingerprint}`;
  }

  function openChat(name) {
    state.peer = name;
    state.unread.delete(name);
    updateUnreadTotal();
    $('#peerName').textContent = contact(name).displayName;
    refreshPeerStatus();
    setTyping(false);
    renderMessages();
    $('#app').classList.add('show-chat');
    renderContacts();
    $('#text').focus();
  }

  // Shows the animated three-dot bubble, or clears it when `on` is false.
  function setTyping(on, name = '') {
    const el = $('#typing');
    el.replaceChildren();
    if (!on) return;
    const bubble = document.createElement('div');
    bubble.className = 'typing-bubble';
    bubble.setAttribute('role', 'status');
    bubble.setAttribute('aria-label', `${name} is typing`);
    for (let i = 0; i < 3; i++) bubble.append(document.createElement('span'));
    el.append(bubble);
  }

  // Updates the total unread count in the sidebar, the mobile back button, and the tab title.
  function updateUnreadTotal() {
    const total = [...state.unread.values()].reduce((a, b) => a + b, 0);
    const label = total > 99 ? '99+' : String(total);
    document.querySelectorAll('.unread-total').forEach(b => {
      b.textContent = label;
      b.classList.toggle('hidden', total === 0);
    });
    document.title = total ? `(${label}) CipherChat` : 'CipherChat';
  }

  // ---------- messages ----------
  function renderMessages() {
    const box = $('#messages');
    box.replaceChildren(...thread(state.peer).map(m => bubble(m)));
    box.scrollTop = box.scrollHeight;
  }

  // Adds a message to a thread. Duplicates (same id) are ignored, so live and history messages can overlap safely.
  function addMsg(name, m) {
    const list = thread(name);
    if (m.id && list.some(x => x.id === m.id)) return m;
    list.push(m);
    if (state.peer === name) {
      const box = $('#messages');
      box.append(bubble(m));
      box.scrollTop = box.scrollHeight;
    } else {
      state.unread.set(name, (state.unread.get(name) || 0) + 1);
      renderContacts();
      updateUnreadTotal();
    }
    return m;
  }

  function bubble(m) {
    const el = document.createElement('div');
    el.className = 'msg' + (m.out ? ' out' : '');
    m.node = el;
    paint(m);
    return el;
  }

  // Text is set via textContent / text nodes only, never innerHTML.
  function paint(m) {
    const el = m.node;
    if (!el) return;
    el.replaceChildren();
    if (m.kind === 'text') {
      el.append(m.text);
    } else {
      const title = document.createElement('div');
      title.textContent = `📎 ${m.name} · ${fmtSize(m.size)}`;
      el.append(title);
      if (m.url) {
        const a = document.createElement('a');
        a.href = m.url; a.download = m.name; a.textContent = 'Download';
        title.append(' · ', a);
      } else if (m.error) {
        const s = document.createElement('small'); s.textContent = m.error; el.append(s);
      } else if (m.out && m.sent) {
        const s = document.createElement('small'); s.textContent = 'Sent · encrypted'; el.append(s);
      } else {
        const p = document.createElement('progress');
        p.max = 100; p.value = m.pct;
        const s = document.createElement('small');
        s.textContent = `${m.out ? 'Sending' : 'Receiving'} ${m.pct}%`;
        el.append(p, s);
      }
    }
    const t = document.createElement('small');
    t.textContent = new Date(m.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    el.append(t);
  }

  async function sendText(e) {
    e.preventDefault();
    const input = $('#text');
    const text = input.value.trim();
    const to = state.peer;
    if (!text || !to) return;
    input.value = '';
    const id = crypto.randomUUID();
    const ts = Date.now();
    try {
      const sealed = await seal(await keyFor(to), aad('msg', state.me.username, to, id, ts), enc.encode(text));
      const ack = await state.socket.timeout(8000).emitWithAck('relay', { to, type: 'msg', payload: { id, ts, ...sealed } });
      if (!ack.ok) throw new Error('rejected by server');
      addMsg(to, { id, kind: 'text', out: true, text, ts });
    } catch (ex) {
      flash(`Message not sent: ${ex.message}`);
    }
  }

  function onTypingInput() {
    const to = state.peer;
    if (!to) return;
    const now = Date.now();
    if (now - lastTypingSent > 1000) {
      lastTypingSent = now;
      state.socket.emit('relay', { to, type: 'typing', payload: { on: true } });
    }
    clearTimeout(state.typingTimer);
    state.typingTimer = setTimeout(() => {
      state.socket.emit('relay', { to, type: 'typing', payload: { on: false } });
    }, 1500);
  }

  // ---------- encrypted file transfer (live only; files are not kept in history) ----------
  async function relayAck(to, type, payload) {
    const ack = await state.socket.timeout(15000).emitWithAck('relay', { to, type, payload });
    if (!ack.ok) throw new Error('rejected by server');
    if (!ack.delivered) throw new Error('recipient went offline (files need both sides online)');
  }

  async function sendFile(file) {
    const to = state.peer;
    if (!to) return flash('Choose a contact first.');
    if (file.size > MAX_FILE) return flash('File too large (max 100 MB).');
    const fid = crypto.randomUUID();
    const ts = Date.now();
    const bytes = await file.arrayBuffer();
    const meta = {
      name: file.name,
      size: file.size,
      mime: file.type || 'application/octet-stream',
      sha256: toHex(await crypto.subtle.digest('SHA-256', bytes)),
      chunks: Math.max(1, Math.ceil(bytes.byteLength / CHUNK)),
      ts,
    };
    const m = addMsg(to, { kind: 'file', out: true, name: file.name, size: file.size, ts, pct: 0 });
    try {
      const key = await keyFor(to);
      await relayAck(to, 'file-init', { fid, meta });
      for (let i = 0; i < meta.chunks; i++) {
        const sealed = await seal(key, aad('file', state.me.username, to, fid, i),
          bytes.slice(i * CHUNK, (i + 1) * CHUNK));
        await relayAck(to, 'file-chunk', { fid, idx: i, ...sealed });
        m.pct = Math.round(((i + 1) / meta.chunks) * 100);
        paint(m);
      }
      m.sent = true;
      paint(m);
    } catch (ex) {
      m.error = ex.message;
      paint(m);
    }
  }

  function startInbound(from, { fid, meta }) {
    const m = addMsg(from, { kind: 'file', out: false, name: meta.name, size: meta.size, ts: meta.ts, pct: 0 });
    state.inbound.set(fid, { from, meta, parts: new Array(meta.chunks), got: 0, m });
  }

  async function takeChunk(from, { fid, idx, iv, ct }) {
    const f = state.inbound.get(fid);
    if (!f || f.from !== from || !Number.isInteger(idx) || idx < 0 || idx >= f.meta.chunks) return;
    f.parts[idx] = await open(await keyFor(from), aad('file', from, state.me.username, fid, idx), { iv, ct });
    f.got++;
    f.m.pct = Math.round((f.got / f.meta.chunks) * 100);
    paint(f.m);
    if (f.got < f.meta.chunks) return;

    state.inbound.delete(fid);
    const blob = new Blob(f.parts); // untyped: downloads only, never rendered in the page
    const digest = toHex(await crypto.subtle.digest('SHA-256', await blob.arrayBuffer()));
    if (digest !== f.meta.sha256) {
      f.m.error = 'Integrity check failed. File discarded.';
      paint(f.m);
      return;
    }
    f.m.url = URL.createObjectURL(blob);
    paint(f.m);
  }

  // ---------- incoming relay dispatcher ----------
  async function onRelay({ from, type, payload }) {
    try {
      if (type === 'msg') {
        const bytes = await open(await keyFor(from),
          aad('msg', from, state.me.username, payload.id, payload.ts), payload);
        if (state.peer === from) setTyping(false);
        addMsg(from, { id: payload.id, kind: 'text', out: false, text: dec.decode(bytes), ts: payload.ts });
      } else if (type === 'typing') {
        if (state.peer !== from) return;
        clearTimeout(peerTypingTimer);
        setTyping(payload.on, contact(from).displayName);
        if (payload.on) peerTypingTimer = setTimeout(() => setTyping(false), 3000);
      } else if (type === 'file-init') {
        startInbound(from, payload);
      } else if (type === 'file-chunk') {
        await takeChunk(from, payload);
      }
    } catch (ex) {
      console.warn('Dropped message that failed authentication or decryption:', from, ex);
    }
  }

  // ---------- wiring ----------
  $('#composer').addEventListener('submit', sendText);
  $('#text').addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      $('#composer').requestSubmit();
    }
  });
  $('#text').addEventListener('input', onTypingInput);
  $('#fileInput').addEventListener('change', e => {
    const f = e.target.files[0];
    e.target.value = '';
    if (f) sendFile(f);
  });
  $('#search').addEventListener('input', renderContacts);
  $('#backBtn').addEventListener('click', () => $('#app').classList.remove('show-chat'));
  $('#logoutBtn').addEventListener('click', async () => {
    try {
      if (state.me) await deleteKey(state.me.username);
      await api('/api/logout', {});
    } catch (ex) {
      console.warn('Sign-out cleanup failed:', ex);
    } finally {
      location.reload();
    }
  });

  // ---------- Drops: public file sharing ----------
  const DROP_MAX = 500 * 1024 * 1024;
  let dropsTimer = null;

  function dropStatus(text, isError = false) {
    const el = $('#dropMsg');
    el.textContent = text;
    el.classList.toggle('error', isError);
    el.classList.toggle('ok', !isError);
  }

  function setDropProgress(pct) {
    $('#dropProgress').classList.toggle('hidden', pct === null);
    if (pct !== null) {
      $('#dropBar').value = pct;
      $('#dropPct').textContent = pct < 100 ? `Uploading ${pct}%` : 'Saving…';
    }
  }

  async function loadDrops() {
    try {
      const items = await api('/api/drops');
      const list = $('#dropList');
      list.replaceChildren(...items.map(dropItem));
      if (!items.length) {
        const li = document.createElement('li');
        li.className = 'drop-empty';
        li.textContent = 'No files are shared right now.';
        list.append(li);
      }
    } catch (ex) {
      dropStatus(`Could not load files: ${ex.message}`, true);
    }
  }

  function dropItem(d) {
    const li = document.createElement('li');
    li.className = 'drop-item';
    const info = document.createElement('div');
    info.className = 'grow';
    const name = document.createElement('strong');
    name.textContent = d.name;
    const meta = document.createElement('small');
    meta.className = 'muted';
    meta.textContent = `${fmtSize(d.size)} · shared by ${d.uploadedBy} · expires ${new Date(d.expiresAt).toLocaleDateString()} · ${d.downloads} downloads`;
    const hash = document.createElement('code');
    hash.className = 'hash';
    hash.textContent = `SHA-256 ${d.sha256}`;
    info.append(name, meta, hash);

    const get = document.createElement('a');
    get.className = 'pill';
    get.textContent = 'Download';
    get.href = `api/drops/${d.id}/download`;
    li.append(info, get);

    if (d.canDelete) {
      const del = document.createElement('button');
      del.type = 'button';
      del.className = 'pill danger';
      del.textContent = 'Delete';
      del.addEventListener('click', async () => {
        if (!confirm(`Delete ${d.name}? Everyone will lose access to it.`)) return;
        try {
          const res = await fetch(`/api/drops/${d.id}`, { method: 'DELETE', credentials: 'same-origin' });
          if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
          dropStatus('File deleted.');
          loadDrops();
        } catch (ex) {
          dropStatus(`Could not delete: ${ex.message}`, true);
        }
      });
      li.append(del);
    }
    return li;
  }

  function uploadDrop(file) {
    if (!file) return;
    if (file.size === 0) return dropStatus('Empty files cannot be shared.', true);
    if (file.size > DROP_MAX) return dropStatus('That file is larger than 500 MiB.', true);
    dropStatus(`Uploading ${file.name}…`);
    setDropProgress(0);

    const xhr = new XMLHttpRequest();
    xhr.open('PUT', '/api/drops');
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-File-Name', encodeURIComponent(file.name));
    xhr.upload.onprogress = e => {
      if (e.lengthComputable) setDropProgress(Math.min(99, Math.round((e.loaded / e.total) * 100)));
    };
    xhr.onload = () => {
      setDropProgress(null);
      let body = {};
      try { body = JSON.parse(xhr.responseText); } catch { /* not JSON */ }
      if (xhr.status === 201) {
        dropStatus(`Shared ${file.name}. Anyone on this network can download it.`);
        loadDrops();
      } else {
        dropStatus(body.error || `Upload failed (HTTP ${xhr.status})`, true);
      }
    };
    xhr.onerror = () => {
      setDropProgress(null);
      dropStatus('Upload failed: the connection was lost.', true);
    };
    xhr.send(file);
  }

  $('#dropsBtn').addEventListener('click', () => {
    $('#dropsPanel').classList.remove('hidden');
    loadDrops();
    clearInterval(dropsTimer);
    dropsTimer = setInterval(loadDrops, 20000);
  });
  $('#dropsClose').addEventListener('click', () => {
    $('#dropsPanel').classList.add('hidden');
    clearInterval(dropsTimer);
  });
  $('#dropInput').addEventListener('change', e => {
    const f = e.target.files[0];
    e.target.value = '';
    uploadDrop(f);
  });
  const dropZone = $('#dropZone');
  ['dragenter', 'dragover'].forEach(t => dropZone.addEventListener(t, e => {
    e.preventDefault();
    dropZone.classList.add('over');
  }));
  ['dragleave', 'drop'].forEach(t => dropZone.addEventListener(t, e => {
    e.preventDefault();
    dropZone.classList.remove('over');
  }));
  dropZone.addEventListener('drop', e => uploadDrop(e.dataTransfer.files[0]));

  boot();
})();
