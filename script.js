/* Advanced Password Vault — Full Features
   - Master password (PBKDF2) + AES-GCM encryption
   - Secure Reset (requires master password)
   - Auto-lock on inactivity (60s)
   - Export / Import encrypted backup
   - Change master password (re-encrypt)
   - Clipboard clear after 20s
   - Favorites, Categories, Password history, Expiry, Strength meter
*/

(() => {
  // DOM refs
  const firstRun = document.getElementById('firstRun');
  const loginRun = document.getElementById('loginRun');
  const createMasterBtn = document.getElementById('createMasterBtn');
  const loginBtn = document.getElementById('loginBtn');
  const resetBtn = document.getElementById('resetBtn');
  const newMaster = document.getElementById('newMaster');
  const confirmMaster = document.getElementById('confirmMaster');
  const masterLogin = document.getElementById('masterLogin');
  const masterStrength = document.getElementById('masterStrength');
  const statusEl = document.getElementById('status');
  const vaultSection = document.getElementById('vaultSection');

  const siteInput = document.getElementById('site');
  const userInput = document.getElementById('username');
  const pwInput = document.getElementById('password');
  const notesInput = document.getElementById('notes');
  const categoryInput = document.getElementById('category');
  const addBtn = document.getElementById('addBtn');
  const updateBtn = document.getElementById('updateBtn');
  const clearBtn = document.getElementById('clearBtn');
  const genBtn = document.getElementById('genBtn');
  const showHideBtn = document.getElementById('showHideBtn');
  const listDiv = document.getElementById('list');
  const searchInput = document.getElementById('search');
  const filterCategory = document.getElementById('filterCategory');
  const sortBy = document.getElementById('sortBy');

  const totalCount = document.getElementById('totalCount');
  const favCount = document.getElementById('favCount');
  const weakCount = document.getElementById('weakCount');
  const expCount = document.getElementById('expCount');

  const lockBtn = document.getElementById('lockBtn');
  const exportBtn = document.getElementById('exportBtn');
  const importFile = document.getElementById('importFile');
  const changeMasterBtn = document.getElementById('changeMasterBtn');
  const changeModal = document.getElementById('changeMasterModal');
  const oldMaster = document.getElementById('oldMaster');
  const newMaster2 = document.getElementById('newMaster2');
  const confirmMaster2 = document.getElementById('confirmMaster2');
  const doChangeBtn = document.getElementById('doChangeBtn');
  const cancelChange = document.getElementById('cancelChange');
  const toast = document.getElementById('toast');
  const themeToggle = document.getElementById('themeToggle');
  const clearClipboardBtn = document.getElementById('clearClipboardBtn');

  // Crypto params
  const PBKDF2_ITER = 200_000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;

  // State
  let masterKey = null;
  let vault = []; // entries array
  let editingIndex = -1;
  let lastActivity = Date.now();
  let autoLockTimer = null;
  let clipboardTimer = null;

  const AUTOLOCK_MS = 60_000; // 60 sec
  const CLIP_CLEAR_MS = 20_000; // 20 sec
  const PASSWORD_HISTORY_LIMIT = 3;
  const EXPIRY_DAYS = 90;

  // helpers
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const bufToB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const b64ToBuf = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));

  async function deriveKey(password, salt, iterations = PBKDF2_ITER) {
    const baseKey = await crypto.subtle.importKey('raw', encoder.encode(password), {name: 'PBKDF2'}, false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {name: 'PBKDF2', salt, iterations, hash: 'SHA-256'},
      baseKey,
      {name: 'AES-GCM', length: 256},
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encrypt(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const data = encoder.encode(JSON.stringify(obj));
    const cipherBuf = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, data);
    return {cipher: bufToB64(cipherBuf), iv: bufToB64(iv.buffer)};
  }

  async function decrypt(key, cipherB64, ivB64) {
    try {
      const cipherBuf = b64ToBuf(cipherB64);
      const iv = b64ToBuf(ivB64);
      const plainBuf = await crypto.subtle.decrypt({name: 'AES-GCM', iv}, key, cipherBuf);
      return JSON.parse(decoder.decode(plainBuf));
    } catch (e) {
      throw new Error('Decryption failed');
    }
  }

  // storage
  function saveMeta(meta) { localStorage.setItem('vault_meta', JSON.stringify(meta)); }
  function loadMeta() { const s = localStorage.getItem('vault_meta'); return s ? JSON.parse(s) : null; }
  function saveCipher(text) { localStorage.setItem('vault_data', text); }
  function loadCipher() { return localStorage.getItem('vault_data'); }
  function clearAll() { localStorage.removeItem('vault_meta'); localStorage.removeItem('vault_data'); }

  // UI helpers
  function toastMsg(txt, ms = 2200) {
    toast.textContent = txt; toast.classList.remove('hidden');
    setTimeout(() => toast.classList.add('hidden'), ms);
  }
  function setStatus(txt) { statusEl.textContent = txt; }
  function showVault(open) {
    document.getElementById('vaultSection').classList.toggle('hidden', !open);
    document.getElementById('authSection').classList.toggle('hidden', open);
  }

  // initial
  (function init() {
    const meta = loadMeta();
    if (!meta) {
      firstRun.style.display = 'block';
      loginRun.style.display = 'none';
      setStatus('No Vault — create one');
    } else {
      firstRun.style.display = 'none';
      loginRun.style.display = 'block';
      setStatus('Locked');
    }
    attachActivity();
    applyTheme();
  })();

  // strength
  function calcStrength(pw) {
    if (!pw) return 0;
    let score = 0;
    if (pw.length >= 8) score += 25;
    if (/[A-Z]/.test(pw)) score += 20;
    if (/[a-z]/.test(pw)) score += 20;
    if (/[0-9]/.test(pw)) score += 20;
    if (/[^A-Za-z0-9]/.test(pw)) score += 15;
    return Math.min(100, score);
  }
  function setMeter(el, val) { el.innerHTML = `<span style="width:${val}%"></span>`; }

  // Create vault
  createMasterBtn.addEventListener('click', async () => {
    const a = newMaster.value.trim(), b = confirmMaster.value.trim();
    if (!a || !b) return alert('Enter & confirm master password');
    if (a !== b) return alert('Passwords do not match');
    const strength = calcStrength(a);
    if (strength < 50 && !confirm('Password appears weak. Continue?')) return;

    const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const key = await deriveKey(a, salt, PBKDF2_ITER);
    masterKey = key;
    vault = [];

    const {cipher, iv} = await encrypt(masterKey, vault);
    saveCipher(cipher);
    saveMeta({salt: bufToB64(salt.buffer), iterations: PBKDF2_ITER, iv});
    newMaster.value = confirmMaster.value = '';
    firstRun.style.display = 'none';
    loginRun.style.display = 'block';
    setStatus('Vault created — locked');
    toastMsg('Vault created. Unlock to use.');
  });

  // Login / Unlock
  loginBtn.addEventListener('click', async () => {
    const pass = masterLogin.value;
    if (!pass) return alert('Enter master password');
    const meta = loadMeta(); if (!meta) return alert('No vault metadata');
    try {
      const key = await deriveKey(pass, b64ToBuf(meta.salt), meta.iterations);
      const cipher = loadCipher();
      const data = cipher ? await decrypt(key, cipher, meta.iv) : [];
      masterKey = key; vault = Array.isArray(data) ? data : [];
      masterLogin.value = '';
      setStatus('Unlocked');
      showVault(true);
      renderList();
      updateDashboard();
      startAutoLock();
      toastMsg('Vault unlocked');
    } catch (e) {
      console.error(e);
      alert('Incorrect master password');
    }
  });

  // Secure Reset (requires master password verification)
  resetBtn.addEventListener('click', async () => {
    const meta = loadMeta();
    if (!meta) return alert('No vault to reset');
    const entered = prompt('Enter MASTER PASSWORD to confirm reset:');
    if (!entered) return;
    try {
      const testKey = await deriveKey(entered, b64ToBuf(meta.salt), meta.iterations);
      const cipher = loadCipher();
      // try decrypt to verify
      await decrypt(testKey, cipher, meta.iv);
      if (!confirm('Verified. This will permanently DELETE your vault (local browser). Continue?')) return;
      clearAll();
      location.reload();
    } catch (e) {
      alert('Wrong master password. Reset aborted.');
    }
  });

  // Lock
  lockBtn.addEventListener('click', () => { lockVault(); toastMsg('Locked'); });

  function lockVault() {
    masterKey = null; vault = []; editingIndex = -1;
    showVault(false);
    setStatus('Locked');
    stopAutoLock();
  }

  // Auto-lock
  function attachActivity() {
    ['click', 'keydown', 'mousemove', 'touchstart'].forEach(ev => window.addEventListener(ev, () => lastActivity = Date.now()));
  }
  function startAutoLock() {
    stopAutoLock();
    autoLockTimer = setInterval(() => {
      if (Date.now() - lastActivity > AUTOLOCK_MS) {
        lockVault();
        toastMsg('Auto-locked due to inactivity');
      }
    }, 3000);
  }
  function stopAutoLock() { if (autoLockTimer) { clearInterval(autoLockTimer); autoLockTimer = null; } }

  // Add entry
  addBtn.addEventListener('click', async () => {
    if (!masterKey) return alert('Unlock vault first');
    const site = siteInput.value.trim(), user = userInput.value.trim(), pw = pwInput.value;
    const cat = categoryInput.value || 'Other', notes = notesInput.value.trim();
    if (!site || !user || !pw) return alert('Fill site, username and password');
    const entry = { site, user, pw, notes, category: cat, fav: false, history: [{ pw, ts: Date.now() }], added: Date.now(), updated: Date.now() };
    vault.unshift(entry);
    await persistVault();
    clearForm(); renderList(); updateDashboard();
    toastMsg('Entry added');
  });

  // Update entry
  updateBtn.addEventListener('click', async () => {
    if (editingIndex < 0) return;
    const site = siteInput.value.trim(), user = userInput.value.trim(), pw = pwInput.value;
    if (!site || !user || !pw) return alert('Fill required fields');
    const entry = vault[editingIndex];
    if (entry.pw !== pw) {
      entry.history = (entry.history || []).slice(0, PASSWORD_HISTORY_LIMIT - 1);
      entry.history.unshift({ pw, ts: Date.now() });
    }
    entry.site = site; entry.user = user; entry.pw = pw; entry.notes = notesInput.value.trim(); entry.category = categoryInput.value; entry.updated = Date.now();
    editingIndex = -1; toggleEdit(false);
    await persistVault(); renderList(); updateDashboard();
    toastMsg('Entry updated');
  });

  // Clear form
  clearBtn.addEventListener('click', () => { clearForm(); toggleEdit(false); });

  // Generator & show/hide
  genBtn.addEventListener('click', () => { const g = generatePassword(16, true, true, true, true); pwInput.value = g; setMeter(document.getElementById('pwStrength'), calcStrength(g)); });
  showHideBtn.addEventListener('click', () => { pwInput.type = pwInput.type === 'password' ? 'text' : 'password'; showHideBtn.textContent = pwInput.type === 'password' ? 'Show' : 'Hide'; });

  // Render list
  function renderList() {
    const q = (searchInput.value || '').toLowerCase();
    const cat = filterCategory.value;
    const s = sortBy.value;
    let arr = [...vault];
    if (s === 'addedDesc') arr.sort((a, b) => b.added - a.added);
    else if (s === 'siteAsc') arr.sort((a, b) => a.site.localeCompare(b.site));
    else if (s === 'weakFirst') arr.sort((a, b) => calcStrength(a.pw) - calcStrength(b.pw));
    else if (s === 'expFirst') arr.sort((a, b) => expiryScore(a) - expiryScore(b));
    arr = arr.filter(e => (cat === 'All' || e.category === cat) && (!q || (e.site + ' ' + e.user + ' ' + (e.notes || '')).toLowerCase().includes(q)));
    listDiv.innerHTML = arr.length ? arr.map((e, idx) => renderEntry(e, idx)).join('') : '<div class="small muted">No entries yet</div>';
    attachEntryListeners();
  }

  function renderEntry(e, idx) {
    const weak = calcStrength(e.pw) < 50;
    const daysSince = Math.floor((Date.now() - (e.updated || e.added)) / (1000 * 60 * 60 * 24));
    const expWarning = daysSince >= EXPIRY_DAYS - 7 ? `⏰ ${daysSince}d` : `${daysSince}d`;
    const favMark = e.fav ? '⭐' : '☆';
    // idx here is relative to filtered array; find real index for operations
    const realIndex = vault.findIndex(v => v.added === e.added && v.site === e.site && v.user === e.user);
    return `
      <div class="entry ${weak ? 'weak' : ''}" data-i="${realIndex}">
        <div class="meta">
          <div>
            <strong>${escapeHtml(e.site)}</strong>
            <div class="small">${escapeHtml(e.user)} • <span class="small">${escapeHtml(e.category)}</span></div>
            <div class="small">${escapeHtml(e.notes || '')}</div>
          </div>
        </div>
        <div class="badges">
          <div class="badge small">${favMark}</div>
          <div class="badge small">${expWarning}</div>
          <button class="badge" data-act="show" data-i="${realIndex}">Show</button>
          <button class="badge" data-act="copy" data-i="${realIndex}">Copy</button>
          <button class="badge" data-act="fav" data-i="${realIndex}">${e.fav ? 'Unfav' : 'Fav'}</button>
          <button class="badge" data-act="edit" data-i="${realIndex}">Edit</button>
          <button class="badge" data-act="del" data-i="${realIndex}">Delete</button>
          <button class="badge" data-act="regen" data-i="${realIndex}">Regen</button>
        </div>
      </div>
    `;
  }

  function attachEntryListeners() {
    listDiv.querySelectorAll('[data-act]').forEach(btn => {
      btn.onclick = async (ev) => {
        const act = btn.dataset.act; const idx = Number(btn.dataset.i);
        const entry = vault[idx];
        if (!entry) return;
        if (act === 'show') { if (confirm(`Show password for ${entry.site}?`)) alert(`Password: ${entry.pw}`); }
        else if (act === 'copy') { await copyToClipboard(entry.pw); toastMsg('Copied to clipboard'); scheduleClipboardClear(); }
        else if (act === 'fav') { entry.fav = !entry.fav; await persistVault(); renderList(); updateDashboard(); }
        else if (act === 'edit') { populateFormForEdit(idx); }
        else if (act === 'del') { if (confirm('Delete this entry?')) { vault.splice(idx, 1); await persistVault(); renderList(); updateDashboard(); } }
        else if (act === 'regen') { const newp = generatePassword(16, true, true, true, true); entry.history = (entry.history || []).slice(0, PASSWORD_HISTORY_LIMIT - 1); entry.history.unshift({ pw: newp, ts: Date.now() }); entry.pw = newp; entry.updated = Date.now(); await persistVault(); renderList(); updateDashboard(); toastMsg('Password regenerated'); }
      };
    });
  }

  function populateFormForEdit(idx) {
    const e = vault[idx];
    siteInput.value = e.site; userInput.value = e.user; pwInput.value = e.pw; notesInput.value = e.notes || ''; categoryInput.value = e.category || 'Other';
    editingIndex = idx; toggleEdit(true); window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function toggleEdit(edit) {
    addBtn.classList.toggle('hidden', edit);
    updateBtn.classList.toggle('hidden', !edit);
  }

  function clearForm() { siteInput.value = userInput.value = pwInput.value = notesInput.value = ''; categoryInput.value = 'Other'; setMeter(document.getElementById('pwStrength'), 0); editingIndex = -1; }

  // Persist vault encrypted
  async function persistVault() {
    if (!masterKey) throw new Error('No master key');
    const { cipher, iv } = await encrypt(masterKey, vault);
    saveCipher(cipher);
    const meta = loadMeta() || {}; meta.iv = iv; saveMeta(meta);
  }

  // Export (encrypted backup)
  exportBtn.addEventListener('click', async () => {
    if (!masterKey) return alert('Unlock vault first');
    const cipher = loadCipher(); const meta = loadMeta();
    if (!cipher || !meta) return alert('Nothing to export');
    const payload = { meta, cipher };
    const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = 'vault-backup.encrypted.json'; a.click(); URL.revokeObjectURL(url);
    toastMsg('Encrypted backup downloaded');
  });

  // Import (encrypted backup) — overwrite after confirmation
  importFile.addEventListener('change', async (ev) => {
    const file = ev.target.files[0]; if (!file) return;
    const text = await file.text();
    try {
      const obj = JSON.parse(text);
      if (!obj.meta || !obj.cipher) throw new Error('Invalid backup');
      if (!confirm('Import will overwrite current vault. Continue?')) return;
      localStorage.setItem('vault_meta', JSON.stringify(obj.meta)); localStorage.setItem('vault_data', obj.cipher);
      toastMsg('Backup imported. Reloading...'); setTimeout(() => location.reload(), 700);
    } catch (e) {
      alert('Import failed: invalid file');
    }
  });

  // Change master password (re-encrypt)
  changeMasterBtn.addEventListener('click', () => changeModal.classList.toggle('hidden'));
  cancelChange.addEventListener('click', () => changeModal.classList.add('hidden'));
  doChangeBtn.addEventListener('click', async () => {
    if (!masterKey) return alert('Unlock vault first');
    const oldp = oldMaster.value, newp = newMaster2.value, conf = confirmMaster2.value;
    if (!oldp || !newp || !conf) return alert('Fill all fields');
    if (newp !== conf) return alert('New passwords do not match');
    const meta = loadMeta(); if (!meta) return alert('No meta found');
    try {
      const oldKey = await deriveKey(oldp, b64ToBuf(meta.salt), meta.iterations);
      // verify
      const cipher = loadCipher();
      await decrypt(oldKey, cipher, meta.iv);
      // derive new
      const newSalt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
      const newKey = await deriveKey(newp, newSalt, PBKDF2_ITER);
      const { cipher: newCipher, iv } = await encrypt(newKey, vault);
      saveCipher(newCipher); saveMeta({ salt: bufToB64(newSalt.buffer), iterations: PBKDF2_ITER, iv });
      oldMaster.value = newMaster2.value = confirmMaster2.value = '';
      changeModal.classList.add('hidden');
      toastMsg('Master password changed');
    } catch (e) {
      console.error(e);
      alert('Current master incorrect');
    }
  });

  // Clipboard helpers
  async function copyToClipboard(text) {
    try { await navigator.clipboard.writeText(text); } catch (e) { alert('Clipboard write failed'); }
  }
  function scheduleClipboardClear() {
    if (clipboardTimer) clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(async () => {
      try { await navigator.clipboard.writeText(''); toastMsg('Clipboard cleared'); } catch (e) { /* ignore */ }
    }, CLIP_CLEAR_MS);
  }
  clearClipboardBtn.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(''); toastMsg('Clipboard cleared'); } catch (e) { alert('Clear failed'); }
  });

  // Password generator
  function generatePassword(len = 16, lower = true, upper = true, num = true, sym = true) {
    const lowers = 'abcdefghijklmnopqrstuvwxyz', uppers = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', nums = '0123456789', syms = '!@#$%^&*()-_=+[]{};:,.<>?';
    let chars = ''; if (lower) chars += lowers; if (upper) chars += uppers; if (num) chars += nums; if (sym) chars += syms; if (!chars) chars = lowers + uppers + nums;
    const arr = new Uint32Array(len); crypto.getRandomValues(arr); let out = '';
    for (let i = 0; i < len; i++) out += chars[arr[i] % chars.length];
    return out;
  }

  // Utility: escapeHtml
  function escapeHtml(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

  // Persist wrapper used earlier
  async function persistVault() {
    if (!masterKey) throw new Error('No key');
    const { cipher, iv } = await encrypt(masterKey, vault);
    saveCipher(cipher);
    const meta = loadMeta() || {}; meta.iv = iv; saveMeta(meta);
  }

  // Render & dashboard
  function updateDashboard() {
    totalCount.textContent = vault.length;
    favCount.textContent = vault.filter(v => v.fav).length;
    weakCount.textContent = vault.filter(v => calcStrength(v.pw) < 50).length;
    expCount.textContent = vault.filter(v => isExpired(v)).length;
  }

  function isExpired(e) { return (Date.now() - (e.updated || e.added)) > EXPIRY_DAYS * 24 * 60 * 60 * 1000; }
  function expiryScore(e) { return (e.updated || e.added); }

  // UI attach for search/filter/sort
  [searchInput, filterCategory, sortBy].forEach(el => el.addEventListener('input', () => renderList()));
  masterStrength && newMaster.addEventListener('input', () => setMeter(masterStrength, calcStrength(newMaster.value)));
  pwInput && pwInput.addEventListener('input', () => setMeter(document.getElementById('pwStrength'), calcStrength(pwInput.value)));

  // Copy + clear scheduling called in attachEntryListeners

  // Expose some debugging helpers
  window.__vaultDebug = () => ({ meta: loadMeta(), cipher: loadCipher(), vaultLength: vault.length, locked: !masterKey });

  // initial interval to update dashboard when unlocked
  setInterval(() => { if (masterKey) updateDashboard(); }, 4000);

  // small helpers used earlier
  function scheduleClipboardClear() { if (clipboardTimer) clearTimeout(clipboardTimer); clipboardTimer = setTimeout(async () => { try { await navigator.clipboard.writeText(''); toastMsg('Clipboard cleared'); } catch (e) { } }, CLIP_CLEAR_MS); }

  // Theme toggle simple switch (persist)
  function applyTheme() {
    const t = localStorage.getItem('theme') || 'dark';
    if (t === 'light') {
      document.documentElement.style.setProperty('--background', '#ffffff');
    } else {
      document.documentElement.style.removeProperty('--background');
    }
    localStorage.setItem('theme', t);
  }
  themeToggle.addEventListener('click', () => {
    const cur = localStorage.getItem('theme') || 'dark'; const next = cur === 'dark' ? 'light' : 'dark'; localStorage.setItem('theme', next);
    toastMsg(`Theme: ${next}`);
    applyTheme();
  });

  // Done.
})();
