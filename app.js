/* ============================================================
   2FA Vault — 本地 2FA 验证码管理器
   默认：无密码直接使用，数据存 localStorage
   可选：开启 AES-256-GCM 加密保护
   ============================================================ */
'use strict';

// ============================================================
// 常量
// ============================================================
const STORAGE_KEY  = '2fa_vault_accounts';   // 普通模式：明文 JSON 数组
const CRYPTO_KEY   = '2fa_vault_encrypted';  // 加密模式：{ salt, verifySalt, verifyHash, data }
const SETTINGS_KEY = '2fa_vault_settings';   // { theme, encrypted }
const PBKDF2_ITER  = 310000;
const SALT_LEN     = 16;
const IV_LEN       = 12;

const CARD_COLORS = [
  '#58a6ff','#3fb950','#f78166','#e3b341',
  '#bc8cff','#79c0ff','#56d364','#ffa657',
  '#ff7b72','#d2a8ff','#80ccfe','#7ee787',
];

// ============================================================
// 状态
// ============================================================
let state = {
  accounts: [],
  isEncrypted: false,
  masterKey: null,
  theme: 'dark',
  tickInterval: null,
  quickTickInterval: null,
  previewTickInterval: null,
  cameraStream: null,
  cameraInterval: null,
  editingId: null,
  importFile: null,
  confirmResolve: null,
  deferredInstall: null,
};

// ============================================================
// 工具
// ============================================================
const $ = id => document.getElementById(id);
const show = el => { if (typeof el === 'string') el = $(el); el?.classList.remove('hidden'); };
const hide = el => { if (typeof el === 'string') el = $(el); el?.classList.add('hidden'); };

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}
function getCardColor(id) {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) | 0;
  return CARD_COLORS[Math.abs(h) % CARD_COLORS.length];
}
function escHtml(s) {
  const d = document.createElement('div');
  d.appendChild(document.createTextNode(s));
  return d.innerHTML;
}
function bytesToBase64(b) { return btoa(String.fromCharCode(...b)); }
function base64ToBytes(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }

// ============================================================
// BASE32 解码
// ============================================================
function base32Decode(input) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/\s|=/g, '');
  let bits = 0, val = 0, idx = 0;
  const out = new Uint8Array(Math.ceil(clean.length * 5 / 8));
  for (const ch of clean) {
    const i = alpha.indexOf(ch);
    if (i === -1) throw new Error(`无效字符: ${ch}`);
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out[idx++] = (val >>> (bits - 8)) & 0xff; bits -= 8; }
  }
  return out.slice(0, idx);
}

// ============================================================
// TOTP (RFC 6238)
// ============================================================
async function generateTOTP(secret, digits = 6, period = 30, algorithm = 'SHA-1') {
  const key = base32Decode(secret.replace(/\s/g, ''));
  const counter = Math.floor(Date.now() / 1000 / period);
  const buf = new ArrayBuffer(8);
  new DataView(buf).setUint32(4, counter >>> 0, false);
  const algoMap = { 'SHA-1': 'SHA-1', 'SHA-256': 'SHA-256', 'SHA-512': 'SHA-512' };
  const ck = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: algoMap[algorithm] || 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', ck, buf));
  const off = sig[sig.length - 1] & 0x0f;
  const code = (((sig[off] & 0x7f) << 24) | ((sig[off+1] & 0xff) << 16) | ((sig[off+2] & 0xff) << 8) | (sig[off+3] & 0xff)) % 10 ** digits;
  return code.toString().padStart(digits, '0');
}

function getCountdown(period = 30) {
  return period - (Math.floor(Date.now() / 1000) % period);
}

function fmtCode(code) {
  return code.length === 6 ? code.slice(0,3) + ' ' + code.slice(3) : code.slice(0,4) + ' ' + code.slice(4);
}

// ============================================================
// 加密工具
// ============================================================
async function deriveKey(password, salt) {
  const raw = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' },
    raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}
async function encryptData(data, key) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(data)));
  const r = new Uint8Array(IV_LEN + ct.byteLength);
  r.set(iv); r.set(new Uint8Array(ct), IV_LEN);
  return bytesToBase64(r);
}
async function decryptData(b64, key) {
  const buf = base64ToBytes(b64);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, IV_LEN) }, key, buf.slice(IV_LEN));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function hashPassword(pw, salt) {
  const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, km, 256);
  return bytesToBase64(new Uint8Array(bits));
}

// ============================================================
// 存储
// ============================================================
function loadSettings() {
  try { return JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}'); } catch { return {}; }
}
function saveSettings(obj) {
  const cur = loadSettings();
  localStorage.setItem(SETTINGS_KEY, JSON.stringify({ ...cur, ...obj }));
}

// 普通模式：明文存取
function loadPlainAccounts() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]'); } catch { return []; }
}
function savePlainAccounts(accounts) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(accounts));
}

// 加密模式：读写 crypto 存储
async function persistAccounts() {
  if (state.isEncrypted && state.masterKey) {
    const raw = JSON.parse(localStorage.getItem(CRYPTO_KEY) || '{}');
    raw.data = await encryptData(state.accounts, state.masterKey);
    localStorage.setItem(CRYPTO_KEY, JSON.stringify(raw));
  } else {
    savePlainAccounts(state.accounts);
  }
}

// ============================================================
// 主题
// ============================================================
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  state.theme = theme;
  const moon = document.querySelector('.icon-moon'), sun = document.querySelector('.icon-sun');
  if (theme === 'dark') { show(moon); hide(sun); } else { hide(moon); show(sun); }
  saveSettings({ theme });
}

// ============================================================
// Toast
// ============================================================
function toast(msg, type = 'info', dur = 2800) {
  const icons = {
    success: '<polyline points="20 6 9 17 4 12"/>',
    error: '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
    info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  };
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  t.innerHTML = `<svg class="toast-icon" viewBox="0 0 24 24">${icons[type]||icons.info}</svg><span>${msg}</span>`;
  $('toast-container').appendChild(t);
  setTimeout(() => { t.classList.add('removing'); setTimeout(() => t.remove(), 250); }, dur);
}

// ============================================================
// 确认对话框
// ============================================================
function confirm(title, msg) {
  return new Promise(res => {
    $('confirm-title').textContent = title;
    $('confirm-message').textContent = msg;
    show('confirm-overlay');
    state.confirmResolve = res;
  });
}

// ============================================================
// 视图
// ============================================================
function showView(view) {
  hide('loading-screen'); hide('lock-screen'); hide('app');
  if (view === 'lock') show('lock-screen');
  else if (view === 'app') show('app');
  else show('loading-screen');
}

function updateFooterBadge() {
  const el = $('footer-security-badge');
  if (state.isEncrypted) {
    el.innerHTML = `<svg viewBox="0 0 16 16"><path d="M8 1l6 2.5v4C14 11 11.5 14 8 15 4.5 14 2 11 2 7.5v-4L8 1z" fill="none" stroke="currentColor" stroke-width="1.2"/></svg>AES-256 加密保护已开启`;
    el.className = 'footer-security encrypted';
  } else {
    el.innerHTML = `<svg viewBox="0 0 16 16"><path d="M8 1l6 2.5v4C14 11 11.5 14 8 15 4.5 14 2 11 2 7.5v-4L8 1z" fill="none" stroke="currentColor" stroke-width="1.2"/></svg>数据仅保存在本机 · 离线可用`;
    el.className = 'footer-security';
  }
}

// ============================================================
// 初始化
// ============================================================
async function init() {
  const settings = loadSettings();
  applyTheme(settings.theme || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
  show('loading-screen');

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').then(reg => {
      reg.addEventListener('updatefound', () => {
        const nw = reg.installing;
        nw?.addEventListener('statechange', () => {
          if (nw.state === 'installed' && navigator.serviceWorker.controller) {
            nw.postMessage({ type: 'SKIP_WAITING' });
            location.reload();
          }
        });
      });
    }).catch(() => {});
  }
  window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); state.deferredInstall = e; showPwaBanner(); });

  await new Promise(r => setTimeout(r, 400));

  const cryptoRaw = localStorage.getItem(CRYPTO_KEY);

  if (settings.encrypted && cryptoRaw) {
    // 加密模式 → 显示解锁屏
    state.isEncrypted = true;
    showView('lock');
    $('unlock-password').focus();
  } else {
    // 普通模式 → 直接进入
    state.isEncrypted = false;
    state.accounts = loadPlainAccounts();
    enterApp();
  }
}

function enterApp() {
  showView('app');
  updateFooterBadge();
  updateEncryptToggleUI();
  renderAccounts();
  startTick();
}

// ============================================================
// 解锁（加密模式）
// ============================================================
async function handleUnlock(password) {
  const btn = document.querySelector('#unlock-form .btn-primary');
  btn.disabled = true; btn.textContent = '解锁中…';
  hide('unlock-error');
  try {
    const raw = JSON.parse(localStorage.getItem(CRYPTO_KEY));
    const verifySalt = base64ToBytes(raw.verifySalt);
    const hash = await hashPassword(password, verifySalt);
    if (hash !== raw.verifyHash) throw new Error('wrong');
    const key = await deriveKey(password, base64ToBytes(raw.salt));
    state.masterKey = key;
    state.accounts  = await decryptData(raw.data, key);
    enterApp();
  } catch {
    show('unlock-error');
    $('unlock-password').value = '';
    $('unlock-password').focus();
  } finally {
    btn.disabled = false; btn.textContent = '解锁';
  }
}

// ============================================================
// 开启加密
// ============================================================
async function enableEncryption(password, confirm) {
  if (password !== confirm) { toast('两次密码不一致', 'error'); return false; }
  if (password.length < 8) { toast('密码至少 8 位', 'error'); return false; }
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const verifySalt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const key = await deriveKey(password, salt);
  const verifyHash = await hashPassword(password, verifySalt);
  state.masterKey = key;
  state.isEncrypted = true;
  const raw = {
    salt: bytesToBase64(salt),
    verifySalt: bytesToBase64(verifySalt),
    verifyHash,
    data: await encryptData(state.accounts, key),
  };
  localStorage.setItem(CRYPTO_KEY, JSON.stringify(raw));
  localStorage.removeItem(STORAGE_KEY); // 删除明文
  saveSettings({ encrypted: true });
  toast('加密保护已开启 🔐', 'success');
  updateFooterBadge();
  updateEncryptToggleUI();
  return true;
}

// ============================================================
// 关闭加密
// ============================================================
async function disableEncryption() {
  const ok = await confirm('关闭加密', '关闭后账号数据将以明文保存在浏览器中，确定继续？');
  if (!ok) return;
  savePlainAccounts(state.accounts);
  localStorage.removeItem(CRYPTO_KEY);
  saveSettings({ encrypted: false });
  state.isEncrypted = false;
  state.masterKey = null;
  toast('加密保护已关闭', 'info');
  updateFooterBadge();
  updateEncryptToggleUI();
}

// ============================================================
// 修改密码
// ============================================================
async function handleChangePassword(oldPw, newPw, confirmPw) {
  const res = $('change-password-result');
  hide(res);
  if (newPw !== confirmPw) { res.className='result-msg error'; res.textContent='新密码不一致'; show(res); return; }
  if (newPw.length < 8) { res.className='result-msg error'; res.textContent='新密码至少 8 位'; show(res); return; }
  try {
    const raw = JSON.parse(localStorage.getItem(CRYPTO_KEY));
    const vs = base64ToBytes(raw.verifySalt);
    if (await hashPassword(oldPw, vs) !== raw.verifyHash) throw new Error('当前密码错误');
    const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const verifySalt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const key = await deriveKey(newPw, salt);
    const verifyHash = await hashPassword(newPw, verifySalt);
    state.masterKey = key;
    const newRaw = { salt: bytesToBase64(salt), verifySalt: bytesToBase64(verifySalt), verifyHash, data: await encryptData(state.accounts, key) };
    localStorage.setItem(CRYPTO_KEY, JSON.stringify(newRaw));
    res.className = 'result-msg success'; res.textContent = '主密码已更改 ✓'; show(res);
    $('change-password-form').reset();
    toast('主密码已更新', 'success');
  } catch (e) {
    res.className='result-msg error'; res.textContent='失败：' + e.message; show(res);
  }
}

// ============================================================
// 加密设置 UI 状态同步
// ============================================================
function updateEncryptToggleUI() {
  const toggle = $('encrypt-toggle');
  const setupArea = $('encrypt-setup-area');
  const changeArea = $('encrypt-change-area');
  toggle.checked = state.isEncrypted;
  if (state.isEncrypted) { hide(setupArea); show(changeArea); }
  else { show(setupArea); hide(changeArea); }
}

// ============================================================
// 渲染账号列表
// ============================================================
async function renderAccounts(filter = '') {
  const grid = $('token-grid'), empty = $('empty-state');
  $('account-count').textContent = state.accounts.length;
  const filtered = filter
    ? state.accounts.filter(a => a.name.toLowerCase().includes(filter) || (a.issuer||'').toLowerCase().includes(filter))
    : state.accounts;
  if (state.accounts.length === 0) { show(empty); hide(grid); return; }
  hide(empty); show(grid);
  grid.innerHTML = '';
  for (const a of filtered) grid.appendChild(await createTokenCard(a));
}

async function createTokenCard(acct) {
  const color = getCardColor(acct.id);
  const rem = getCountdown(acct.period || 30);
  const pct = (rem / (acct.period || 30)) * 100;
  const exp = rem <= 5;
  let code = '------';
  try { code = await generateTOTP(acct.secret, acct.digits, acct.period, acct.algorithm); } catch {}
  const card = document.createElement('div');
  card.className = 'token-card'; card.id = `card-${acct.id}`;
  card.style.setProperty('--card-accent', color);
  card.dataset.id = acct.id;
  card.innerHTML = `
    <div class="token-card-header">
      <div class="token-card-info">
        ${acct.issuer ? `<div class="token-issuer">${escHtml(acct.issuer)}</div>` : ''}
        <div class="token-name">${escHtml(acct.name)}</div>
      </div>
      <div class="token-actions">
        <button class="token-action-btn edit-btn" data-id="${acct.id}" title="编辑">
          <svg viewBox="0 0 24 24"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
        </button>
        <button class="token-action-btn delete delete-btn" data-id="${acct.id}" title="删除">
          <svg viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>
        </button>
      </div>
    </div>
    <div class="token-code-row">
      <span class="token-code mono ${exp?'expiring':''}" id="code-${acct.id}">${fmtCode(code)}</span>
      <button class="copy-btn" data-id="${acct.id}" data-code="${code}" title="复制">
        <svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
      </button>
    </div>
    <div class="token-progress-row">
      <div class="progress-bar-track"><div class="progress-bar-fill ${exp?'expiring':''}" id="prog-${acct.id}" style="width:${pct}%"></div></div>
      <span class="token-timer mono ${exp?'expiring':''}" id="timer-${acct.id}">${rem}s</span>
    </div>`;
  card.querySelector('.copy-btn').addEventListener('click', e => { e.stopPropagation(); handleCopy(acct.id, code); });
  card.querySelector('.edit-btn').addEventListener('click', e => { e.stopPropagation(); openEditModal(acct.id); });
  card.querySelector('.delete-btn').addEventListener('click', e => { e.stopPropagation(); handleDelete(acct.id); });
  return card;
}

// ============================================================
// Tick（每秒更新）
// ============================================================
async function tick() {
  for (const acct of state.accounts) {
    const rem = getCountdown(acct.period || 30);
    const pct = (rem / (acct.period || 30)) * 100;
    const exp = rem <= 5;
    const te = $(`timer-${acct.id}`), pe = $(`prog-${acct.id}`), ce = $(`code-${acct.id}`);
    if (!te) continue;
    te.textContent = rem + 's';
    te.classList.toggle('expiring', exp);
    pe.style.width = pct + '%';
    pe.classList.toggle('expiring', exp);
    ce.classList.toggle('expiring', exp);
    if (rem === (acct.period||30)) {
      try {
        const code = await generateTOTP(acct.secret, acct.digits, acct.period, acct.algorithm);
        ce.textContent = fmtCode(code);
        const cb = document.querySelector(`[data-id="${acct.id}"].copy-btn`);
        if (cb) cb.dataset.code = code;
      } catch {}
    }
  }
}
function startTick() { stopTick(); state.tickInterval = setInterval(tick, 1000); }
function stopTick() { if (state.tickInterval) { clearInterval(state.tickInterval); state.tickInterval = null; } }

// ============================================================
// 复制
// ============================================================
async function handleCopy(id, code) {
  try {
    await navigator.clipboard.writeText(code);
    const btn = document.querySelector(`[data-id="${id}"].copy-btn`);
    if (btn) {
      btn.classList.add('copied');
      btn.innerHTML = `<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>`;
      setTimeout(() => { btn.classList.remove('copied'); btn.innerHTML = `<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`; }, 2000);
    }
    toast('已复制 ✓', 'success');
  } catch { toast('复制失败', 'error'); }
}

// ============================================================
// 账号操作
// ============================================================
async function handleAddAccount(data) {
  const { name, issuer, secret, digits, period, algorithm } = data;
  try { base32Decode(secret); } catch { toast('密钥格式无效', 'error'); return; }
  try { await generateTOTP(secret, digits, period, algorithm); } catch (e) { toast('密钥错误：' + e.message, 'error'); return; }
  const acct = { id: generateId(), name: name.trim(), issuer: issuer.trim(), secret: secret.replace(/\s/g,'').toUpperCase(), digits, period, algorithm, addedAt: Date.now() };
  state.accounts.unshift(acct);
  await persistAccounts();
  await renderAccounts();
  closeAddModal();
  toast(`"${name}" 已保存`, 'success');
}

async function handleDelete(id) {
  const a = state.accounts.find(x => x.id === id);
  if (!a) return;
  const ok = await confirm('删除账号', `确定删除 "${a.name}"？`);
  if (!ok) return;
  state.accounts = state.accounts.filter(x => x.id !== id);
  await persistAccounts();
  await renderAccounts();
  toast('已删除', 'success');
}

function openEditModal(id) {
  const a = state.accounts.find(x => x.id === id);
  if (!a) return;
  $('edit-account-id').value = id;
  $('edit-name').value = a.name;
  $('edit-issuer').value = a.issuer || '';
  show('edit-modal');
  $('edit-name').focus();
}

async function handleEditSave(id, name, issuer) {
  const i = state.accounts.findIndex(a => a.id === id);
  if (i === -1) return;
  state.accounts[i].name = name.trim();
  state.accounts[i].issuer = issuer.trim();
  await persistAccounts();
  await renderAccounts();
  hide('edit-modal');
  toast('已更新', 'success');
}

// ============================================================
// QR 解析
// ============================================================
function parseOtpAuth(uri) {
  if (!uri.startsWith('otpauth://')) throw new Error('非 otpauth URI');
  const url = new URL(uri);
  const raw = decodeURIComponent(url.pathname.slice(1));
  const p = url.searchParams;
  let name = raw, issuer = '';
  if (raw.includes(':')) { [issuer, name] = raw.split(':').map(s => s.trim()); }
  return {
    id: generateId(),
    name: name || raw, issuer: p.get('issuer') || issuer,
    secret: (p.get('secret')||'').replace(/\s/g,'').toUpperCase(),
    digits: parseInt(p.get('digits')||'6'), period: parseInt(p.get('period')||'30'),
    algorithm: (p.get('algorithm')||'SHA1').replace('SHA','SHA-'),
    addedAt: Date.now(),
  };
}

async function scanQrFromImage(file) {
  return new Promise((res, rej) => {
    const reader = new FileReader();
    reader.onload = e => {
      const img = new Image();
      img.onload = () => {
        const c = $('qr-canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
        c.getContext('2d').drawImage(img, 0, 0);
        const id = c.getContext('2d').getImageData(0, 0, c.width, c.height);
        const r = jsQR(id.data, id.width, id.height);
        r ? res(r.data) : rej(new Error('未识别到二维码，请确保图片清晰'));
      };
      img.onerror = () => rej(new Error('图片加载失败'));
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);
  });
}

async function startCamera() {
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    state.cameraStream = stream;
    const v = $('camera-video');
    v.srcObject = stream; await v.play();
    hide('start-camera-btn'); show('stop-camera-btn');
    const c = $('camera-canvas');
    state.cameraInterval = setInterval(() => {
      if (v.readyState < v.HAVE_ENOUGH_DATA) return;
      c.width = v.videoWidth; c.height = v.videoHeight;
      c.getContext('2d').drawImage(v, 0, 0);
      const id = c.getContext('2d').getImageData(0, 0, c.width, c.height);
      const r = jsQR(id.data, id.width, id.height);
      if (r) { stopCamera(); handleQrData(r.data, 'camera'); }
    }, 250);
  } catch (e) { toast('无法访问摄像头：' + e.message, 'error'); }
}

function stopCamera() {
  if (state.cameraInterval) { clearInterval(state.cameraInterval); state.cameraInterval = null; }
  if (state.cameraStream) { state.cameraStream.getTracks().forEach(t => t.stop()); state.cameraStream = null; const v = $('camera-video'); if (v) v.srcObject = null; }
  show('start-camera-btn'); hide('stop-camera-btn');
}

function handleQrData(data, src) {
  const el = $(src === 'camera' ? 'camera-result' : 'qr-result');
  try {
    const acct = parseOtpAuth(data);
    el.className = 'qr-result success';
    el.innerHTML = `<strong>✓ 识别成功！</strong><br>服务商：${escHtml(acct.issuer||'未知')}<br>账号：${escHtml(acct.name)}<br><button class="btn btn-primary" id="confirm-qr-btn" style="margin-top:10px">添加此账号</button>`;
    show(el);
    $('confirm-qr-btn').addEventListener('click', async () => {
      state.accounts.unshift(acct);
      await persistAccounts();
      await renderAccounts();
      closeAddModal();
      toast(`"${acct.name}" 已添加`, 'success');
    });
  } catch (e) { el.className = 'qr-result error'; el.textContent = '✗ ' + e.message; show(el); }
}

// ============================================================
// 添加 Modal
// ============================================================
function openAddModal() { show('add-modal'); resetAddModal(); $('account-secret').focus(); }
function closeAddModal() {
  hide('add-modal'); stopCamera(); resetAddModal();
  if (state.previewTickInterval) { clearInterval(state.previewTickInterval); state.previewTickInterval = null; }
  hide('secret-preview'); hide('secret-error');
}
function resetAddModal() {
  $('manual-form').reset(); hide('qr-result'); hide('camera-result');
  switchTab('manual');
}
function switchTab(name) {
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach(p => { p.classList.toggle('active', p.id === `tab-${name}`); if (p.id !== `tab-${name}`) hide(p); else show(p); });
  if (name !== 'camera') stopCamera();
}

// ============================================================
// 密钥实时预览（添加 Modal）
// ============================================================
function startSecretPreview() {
  const input = $('account-secret'), preview = $('secret-preview');
  const codeEl = $('preview-code'), barEl = $('preview-bar'), timerEl = $('preview-timer'), errEl = $('secret-error');

  async function update() {
    const s = input.value.replace(/\s/g,'').toUpperCase();
    if (s.length < 8) { hide(preview); hide(errEl); stopPT(); return; }
    try {
      const code = await generateTOTP(s);
      const rem = getCountdown(30);
      codeEl.textContent = fmtCode(code);
      barEl.style.width = (rem/30*100) + '%';
      timerEl.textContent = rem + 's';
      hide(errEl); show(preview); startPT();
    } catch (e) { hide(preview); errEl.textContent = '密钥无效：' + e.message; show(errEl); stopPT(); }
  }

  function stopPT() { if (state.previewTickInterval) { clearInterval(state.previewTickInterval); state.previewTickInterval = null; } }
  function startPT() {
    if (state.previewTickInterval) return;
    state.previewTickInterval = setInterval(async () => {
      const s = input.value.replace(/\s/g,'').toUpperCase();
      if (s.length < 8) { stopPT(); return; }
      try {
        const code = await generateTOTP(s), rem = getCountdown(30);
        codeEl.textContent = fmtCode(code);
        barEl.style.width = (rem/30*100) + '%';
        timerEl.textContent = rem + 's';
      } catch {}
    }, 1000);
  }

  input.addEventListener('input', update);
  input.addEventListener('paste', () => { setTimeout(update, 10); });
}

// ============================================================
// 顶部快速生码横幅
// ============================================================
function startQuickBanner() {
  const input = $('quick-secret'), output = $('quick-output');
  const codeEl = $('quick-code'), fillEl = $('quick-mini-fill'), timerEl = $('quick-timer');

  function stopQT() { if (state.quickTickInterval) { clearInterval(state.quickTickInterval); state.quickTickInterval = null; } }

  async function update() {
    const s = input.value.replace(/\s/g,'').toUpperCase();
    if (!s) { hide(output); stopQT(); return; }
    try {
      const code = await generateTOTP(s), rem = getCountdown(30);
      codeEl.textContent = fmtCode(code);
      fillEl.style.width = (rem/30*100) + '%';
      timerEl.textContent = rem + 's';
      $('quick-copy-btn').dataset.code = code;
      show(output);
      if (!state.quickTickInterval) {
        state.quickTickInterval = setInterval(async () => {
          const s2 = input.value.replace(/\s/g,'').toUpperCase();
          if (!s2) { hide(output); stopQT(); return; }
          try {
            const c2 = await generateTOTP(s2), r2 = getCountdown(30);
            codeEl.textContent = fmtCode(c2);
            fillEl.style.width = (r2/30*100) + '%';
            timerEl.textContent = r2 + 's';
            $('quick-copy-btn').dataset.code = c2;
          } catch {}
        }, 1000);
      }
    } catch { hide(output); stopQT(); }
  }

  input.addEventListener('input', update);
  input.addEventListener('paste', () => setTimeout(update, 10));

  $('quick-clear').addEventListener('click', () => { input.value = ''; hide(output); stopQT(); input.focus(); });
  $('quick-copy-btn').addEventListener('click', async () => {
    const code = $('quick-copy-btn').dataset.code;
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      const btn = $('quick-copy-btn');
      btn.classList.add('copied');
      btn.innerHTML = `<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>`;
      setTimeout(() => { btn.classList.remove('copied'); btn.innerHTML = `<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`; }, 2000);
      toast('已复制 ✓', 'success');
    } catch { toast('复制失败', 'error'); }
  });
}

// ============================================================
// 备份导出 / 导入
// ============================================================
async function exportBackup() {
  const payload = {
    version: 2, exportedAt: new Date().toISOString(), app: '2FA Vault',
    encrypted: state.isEncrypted,
  };
  if (state.isEncrypted) {
    Object.assign(payload, JSON.parse(localStorage.getItem(CRYPTO_KEY)));
  } else {
    payload.accounts = state.accounts;
  }
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `2fa-backup-${new Date().toISOString().slice(0,10)}.json`; a.click();
  URL.revokeObjectURL(url);
  toast('备份已下载', 'success');
}

async function importBackup(file, password) {
  const res = $('import-result');
  try {
    const payload = JSON.parse(await file.text());
    let imported = [];
    if (payload.encrypted || payload.verifyHash) {
      if (!password) throw new Error('此备份文件已加密，请输入主密码');
      const salt = base64ToBytes(payload.salt), vs = base64ToBytes(payload.verifySalt);
      if (await hashPassword(password, vs) !== payload.verifyHash) throw new Error('主密码错误');
      const key = await deriveKey(password, salt);
      imported = await decryptData(payload.data, key);
    } else {
      imported = payload.accounts || [];
    }
    let added = 0;
    for (const a of imported) {
      if (!state.accounts.some(x => x.secret === a.secret && x.issuer === a.issuer)) { state.accounts.push(a); added++; }
    }
    await persistAccounts();
    await renderAccounts();
    res.className = 'result-msg success'; res.textContent = `导入成功！新增 ${added} 个，跳过重复 ${imported.length - added} 个。`; show(res);
    toast(`导入 ${added} 个账号`, 'success');
  } catch (e) { res.className = 'result-msg error'; res.textContent = '导入失败：' + e.message; show(res); }
}

// ============================================================
// PWA
// ============================================================
function showPwaBanner() {
  const b = document.createElement('div'); b.className = 'pwa-banner';
  b.innerHTML = `<p>📱 安装到桌面，支持完全离线使用</p><button class="btn btn-primary btn-sm" id="pwa-ok">安装</button><button class="btn btn-ghost btn-sm" id="pwa-no">稍后</button>`;
  document.body.appendChild(b);
  $('pwa-ok').addEventListener('click', async () => { if (state.deferredInstall) { await state.deferredInstall.prompt(); b.remove(); } });
  $('pwa-no').addEventListener('click', () => b.remove());
}

// ============================================================
// 密码强度
// ============================================================
function watchPasswordStrength(inputId, barId) {
  const inp = $(inputId), bar = $(barId);
  if (!inp || !bar) return;
  inp.addEventListener('input', () => {
    const pw = inp.value; let s = 0;
    if (pw.length >= 8) s++; if (pw.length >= 12) s++;
    if (/[A-Z]/.test(pw)) s++; if (/[a-z]/.test(pw)) s++;
    if (/[0-9]/.test(pw)) s++; if (/[^A-Za-z0-9]/.test(pw)) s++;
    bar.style.setProperty('--strength-width', Math.round(s/6*100)+'%');
    bar.style.setProperty('--strength-color', s<=1?'var(--red)':s<=3?'var(--yellow)':'var(--green)');
  });
}

// ============================================================
// 事件绑定
// ============================================================
document.addEventListener('DOMContentLoaded', () => {

  // 主题
  $('theme-toggle').addEventListener('click', () => applyTheme(state.theme === 'dark' ? 'light' : 'dark'));

  // 显示/隐藏密码
  document.querySelectorAll('.eye-btn').forEach(btn => {
    btn.addEventListener('click', () => { const el = $(btn.dataset.target); if (el) el.type = el.type === 'password' ? 'text' : 'password'; });
  });

  // 解锁
  $('unlock-form').addEventListener('submit', e => { e.preventDefault(); handleUnlock($('unlock-password').value); });
  $('disable-encrypt-btn').addEventListener('click', async () => {
    const ok = await confirm('关闭加密', '这将清除所有加密数据并退出，确定吗？');
    if (ok) { localStorage.removeItem(CRYPTO_KEY); saveSettings({ encrypted: false }); location.reload(); }
  });

  // 添加账号
  $('add-btn').addEventListener('click', openAddModal);
  $('empty-add-btn').addEventListener('click', openAddModal);
  $('add-modal-close').addEventListener('click', closeAddModal);
  $('manual-cancel').addEventListener('click', closeAddModal);
  $('manual-form').addEventListener('submit', e => {
    e.preventDefault();
    handleAddAccount({ name: $('account-name').value, issuer: $('account-issuer').value, secret: $('account-secret').value, digits: +$('account-digits').value, period: +$('account-period').value, algorithm: $('account-algorithm').value });
  });

  // Tab
  document.querySelectorAll('.tab-btn').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));

  // QR 拖拽上传
  const dz = $('qr-drop-zone');
  dz.addEventListener('click', () => $('qr-file-input').click());
  dz.addEventListener('keydown', e => { if (e.key==='Enter'||e.key===' ') $('qr-file-input').click(); });
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag-over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag-over'));
  dz.addEventListener('drop', async e => { e.preventDefault(); dz.classList.remove('drag-over'); const f = e.dataTransfer.files[0]; if (f) await processQrFile(f); });
  $('qr-file-input').addEventListener('change', async e => { const f = e.target.files[0]; if (f) await processQrFile(f); e.target.value=''; });

  async function processQrFile(file) {
    const el = $('qr-result'); el.className='qr-result'; el.textContent='识别中…'; show(el);
    try { handleQrData(await scanQrFromImage(file), 'qr'); } catch (e) { el.className='qr-result error'; el.textContent='✗ '+e.message; }
  }

  // 摄像头
  $('start-camera-btn').addEventListener('click', startCamera);
  $('stop-camera-btn').addEventListener('click', stopCamera);

  // 设置
  $('settings-btn').addEventListener('click', () => { updateEncryptToggleUI(); show('settings-modal'); });
  $('settings-modal-close').addEventListener('click', () => hide('settings-modal'));

  // 加密开关
  $('encrypt-toggle').addEventListener('change', e => {
    if (e.target.checked) { show('encrypt-setup-area'); hide('encrypt-change-area'); }
    else { disableEncryption(); }
  });
  watchPasswordStrength('enc-password', 'enc-strength');
  $('encrypt-setup-form').addEventListener('submit', async e => {
    e.preventDefault();
    const ok = await enableEncryption($('enc-password').value, $('enc-password-confirm').value);
    if (ok) $('encrypt-setup-form').reset();
  });
  $('disable-encrypt-setting-btn').addEventListener('click', disableEncryption);
  $('change-password-form').addEventListener('submit', e => {
    e.preventDefault();
    handleChangePassword($('old-password').value, $('new-password').value, $('confirm-new-password').value);
  });

  // 备份
  $('export-btn').addEventListener('click', exportBackup);
  $('import-select-btn').addEventListener('click', () => $('import-file').click());
  $('import-file').addEventListener('change', e => {
    const f = e.target.files[0]; if (!f) return;
    state.importFile = f; $('import-filename').textContent = f.name;
    show('import-password-group'); show('import-confirm-btn'); e.target.value='';
  });
  $('import-confirm-btn').addEventListener('click', () => {
    if (!state.importFile) { toast('请选择备份文件','error'); return; }
    importBackup(state.importFile, $('import-password').value);
  });

  // 清除数据
  $('clear-vault-btn').addEventListener('click', async () => {
    const ok = await confirm('⚠️ 清除全部数据','所有账号将被永久删除，无法恢复！');
    if (ok) { localStorage.clear(); location.reload(); }
  });

  // 编辑
  $('edit-modal-close').addEventListener('click', () => hide('edit-modal'));
  $('edit-cancel').addEventListener('click', () => hide('edit-modal'));
  $('edit-form').addEventListener('submit', e => { e.preventDefault(); handleEditSave($('edit-account-id').value, $('edit-name').value, $('edit-issuer').value); });

  // 搜索
  $('search-input').addEventListener('input', e => {
    const q = e.target.value.toLowerCase().trim();
    q ? show('search-clear') : hide('search-clear');
    renderAccounts(q);
  });
  $('search-clear').addEventListener('click', () => { $('search-input').value=''; hide('search-clear'); renderAccounts(); $('search-input').focus(); });

  // 确认对话框
  $('confirm-ok').addEventListener('click', () => { hide('confirm-overlay'); if (state.confirmResolve) { state.confirmResolve(true); state.confirmResolve=null; } });
  $('confirm-cancel').addEventListener('click', () => { hide('confirm-overlay'); if (state.confirmResolve) { state.confirmResolve(false); state.confirmResolve=null; } });

  // 点击遮罩关闭
  document.querySelectorAll('.modal-overlay').forEach(o => {
    o.addEventListener('click', e => { if (e.target===o && o.id!=='confirm-overlay') { o.classList.add('hidden'); if (o.id==='add-modal') stopCamera(); } });
  });

  // ESC 关闭
  document.addEventListener('keydown', e => {
    if (e.key==='Escape') { document.querySelectorAll('.modal-overlay:not(.hidden)').forEach(m => { if (m.id!=='confirm-overlay') { m.classList.add('hidden'); stopCamera(); } }); }
  });

  // 启动功能
  startSecretPreview();
  startQuickBanner();

  // 启动 App
  init();
});
