'use strict';
(() => {
  const $ = sel => document.querySelector(sel);
  const fmtSize = n => (n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

  function item(d) {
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
    return li;
  }

  async function load() {
    try {
      const res = await fetch('api/drops', { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const items = await res.json();
      $('#list').replaceChildren(...items.map(item));
      $('#empty').classList.toggle('hidden', items.length > 0);
      $('#status').textContent = `Updated ${new Date().toLocaleTimeString()}`;
    } catch (ex) {
      $('#status').textContent = `Could not load files (${ex.message}). Retrying.`;
    }
  }

  load();
  setInterval(load, 20000);
})();
