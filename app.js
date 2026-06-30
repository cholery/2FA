/* ============================================================
   2FA Vault — 本地 2FA 验证码管理器
   默认无密码直接使用；加密保护可选开启
   ============================================================ */
'use strict';

const STORAGE_KEY  = '2fa_vault_accounts';
const CRYPTO_KEY   = '2fa_vault_encrypted';
const SETTINGS_KEY = '2fa_vault_settings';
const PBKDF2_ITER  = 310000;
const SALT_LEN     = 16;
const IV_LEN       = 12;
const RING_CIRC    = 213.63; // 2π×34

const CARD_COLORS = [
  { accent: '#818cf8', color: '#818cf8' },
  { accent: '#34d399', color: '#34d399' },
  { accent: '#fb923c', color: '#fb923c' },
  { accent: '#f472b6', color: '#f472b6' },
  { accent: '#38bdf8', color: '#38bdf8' },
  { accent: '#a78bfa', color: '#a78bfa' },
  { accent: '#fbbf24', color: '#fbbf24' },
  { accent: '#4ade80', color: '#4ade80' },
];

let state = {
  accounts: [],
  isEncrypted: false,
  masterKey: null,
  theme: 'dark',
  tickInterval: null,
  previewTickInterval: null,
  cameraStream: null,
  cameraInterval: null,
  confirmResolve: null,
  deferredInstall: null,
  importFile: null,
};

const $ = id => document.getElementById(id);
const show = el => { if (typeof el === 'string') el = $(el); el?.classList.remove('hidden'); };
const hide = el => { if (typeof el === 'string') el = $(el); el?.classList.add('hidden'); };
const generateId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const escHtml = s => { const d = document.createElement('div'); d.appendChild(document.createTextNode(s)); return d.innerHTML; };
const b64enc = b => btoa(String.fromCharCode(...b));
const b64dec = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

function getCardTheme(id) {
  let h = 0; for (const c of id) h = (h * 31 + c.charCodeAt(0)) | 0;
  return CARD_COLORS[Math.abs(h) % CARD_COLORS.length];
}

// ============================================================
// BASE32
// ============================================================
function base32Decode(input) {
  const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const s = input.toUpperCase().replace(/\s|=/g, '');
  let bits = 0, val = 0, idx = 0;
  const out = new Uint8Array(Math.ceil(s.length * 5 / 8));
  for (const ch of s) {
    const i = a.indexOf(ch);
    if (i < 0) throw new Error(`无效字符: ${ch}`);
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
  const ck = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: algorithm || 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', ck, buf));
  const off = sig[sig.length - 1] & 0x0f;
  const code = (((sig[off] & 0x7f) << 24) | ((sig[off+1] & 0xff) << 16) | ((sig[off+2] & 0xff) << 8) | (sig[off+3] & 0xff)) % (10 ** digits);
  return code.toString().padStart(digits, '0');
}

const getCountdown = (period = 30) => period - (Math.floor(Date.now() / 1000) % period);
const fmtCode = code => code.length === 6 ? `${code.slice(0,3)} ${code.slice(3)}` : `${code.slice(0,4)} ${code.slice(4)}`;

// ============================================================
// 加密
// ============================================================
async function deriveKey(pw, salt) {
  const raw = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encryptData(data, key) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(data)));
  const r = new Uint8Array(IV_LEN + ct.byteLength); r.set(iv); r.set(new Uint8Array(ct), IV_LEN);
  return b64enc(r);
}
async function decryptData(b64, key) {
  const buf = b64dec(b64);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, IV_LEN) }, key, buf.slice(IV_LEN));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function hashPw(pw, salt) {
  const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, km, 256);
  return b64enc(new Uint8Array(bits));
}

// ============================================================
// 存储
// ============================================================
const loadSettings = () => { try { return JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}'); } catch { return {}; } };
const saveSettings = o => { localStorage.setItem(SETTINGS_KEY, JSON.stringify({ ...loadSettings(), ...o })); };
const loadPlain = () => { try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]'); } catch { return []; } };
const savePlain = a => localStorage.setItem(STORAGE_KEY, JSON.stringify(a));

async function persist() {
  if (state.isEncrypted && state.masterKey) {
    const raw = JSON.parse(localStorage.getItem(CRYPTO_KEY) || '{}');
    raw.data = await encryptData(state.accounts, state.masterKey);
    localStorage.setItem(CRYPTO_KEY, JSON.stringify(raw));
  } else {
    savePlain(state.accounts);
  }
}

// ============================================================
// 主题
// ============================================================
function applyTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  state.theme = t;
  const m = document.querySelector('.icon-moon'), s = document.querySelector('.icon-sun');
  t === 'dark' ? (show(m), hide(s)) : (hide(m), show(s));
  saveSettings({ theme: t });
}

// ============================================================
// Toast
// ============================================================
function toast(msg, type = 'info', dur = 2600) {
  const icons = { success: '<polyline points="20 6 9 17 4 12"/>', error: '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>', info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>' };
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  t.innerHTML = `<svg class="toast-icon" viewBox="0 0 24 24">${icons[type]||icons.info}</svg><span>${msg}</span>`;
  $('toast-container').appendChild(t);
  setTimeout(() => { t.classList.add('removing'); setTimeout(() => t.remove(), 220); }, dur);
}

// ============================================================
// 确认对话框
// ============================================================
const confirm = (title, msg) => new Promise(res => {
  $('confirm-title').textContent = title;
  $('confirm-message').textContent = msg;
  show('confirm-overlay');
  state.confirmResolve = res;
});

// ============================================================
// 视图
// ============================================================
function showView(v) {
  hide('loading-screen'); hide('lock-screen'); hide('app');
  v === 'lock' ? show('lock-screen') : v === 'app' ? show('app') : show('loading-screen');
}

function updateFooter() {
  const el = $('footer-security-badge');
  if (state.isEncrypted) {
    el.innerHTML = `<svg viewBox="0 0 16 16"><path d="M8 1l6 2.5v4C14 11 11.5 14 8 15 4.5 14 2 11 2 7.5v-4L8 1z" fill="none" stroke="currentColor" stroke-width="1.2"/></svg>AES-256 加密已开启`;
    el.className = 'footer-left enc';
  } else {
    el.innerHTML = `<svg viewBox="0 0 16 16"><path d="M8 1l6 2.5v4C14 11 11.5 14 8 15 4.5 14 2 11 2 7.5v-4L8 1z" fill="none" stroke="currentColor" stroke-width="1.2"/></svg>数据仅保存在本机 · 离线可用`;
    el.className = 'footer-left';
  }
}

// ============================================================
// 初始化
// ============================================================
async function init() {
  const s = loadSettings();
  applyTheme(s.theme || (window.matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light'));
  show('loading-screen');

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').then(reg => {
      reg.addEventListener('updatefound', () => {
        const nw = reg.installing;
        nw?.addEventListener('statechange', () => {
          if (nw.state === 'installed' && navigator.serviceWorker.controller) { nw.postMessage({ type: 'SKIP_WAITING' }); location.reload(); }
        });
      });
    }).catch(() => {});
  }
  window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); state.deferredInstall = e; showPwaBanner(); });

  await new Promise(r => setTimeout(r, 500));

  const cryptoRaw = localStorage.getItem(CRYPTO_KEY);
  if (s.encrypted && cryptoRaw) {
    state.isEncrypted = true;
    showView('lock');
    $('unlock-password').focus();
  } else {
    state.isEncrypted = false;
    state.accounts = loadPlain();
    enterApp();
  }
}

function enterApp() {
  showView('app');
  updateFooter();
  updateEncryptUI();
  renderAccounts();
  startTick();
}

// ============================================================
// 解锁
// ============================================================
async function handleUnlock(pw) {
  const btn = document.querySelector('#unlock-form .btn-gradient');
  btn.disabled = true; btn.textContent = '解锁中…';
  hide('unlock-error');
  try {
    const raw = JSON.parse(localStorage.getItem(CRYPTO_KEY));
    if (await hashPw(pw, b64dec(raw.verifySalt)) !== raw.verifyHash) throw 0;
    state.masterKey = await deriveKey(pw, b64dec(raw.salt));
    state.accounts  = await decryptData(raw.data, state.masterKey);
    enterApp();
  } catch {
    show('unlock-error');
    $('unlock-password').value = '';
    $('unlock-password').focus();
  } finally { btn.disabled = false; btn.textContent = '解锁保险库'; }
}

// ============================================================
// 加密管理
// ============================================================
async function enableEncryption(pw, pw2) {
  if (pw !== pw2) { toast('两次密码不一致', 'error'); return false; }
  if (pw.length < 8) { toast('密码至少 8 位', 'error'); return false; }
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const vs   = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const key  = await deriveKey(pw, salt);
  state.masterKey = key; state.isEncrypted = true;
  const raw = { salt: b64enc(salt), verifySalt: b64enc(vs), verifyHash: await hashPw(pw, vs), data: await encryptData(state.accounts, key) };
  localStorage.setItem(CRYPTO_KEY, JSON.stringify(raw));
  localStorage.removeItem(STORAGE_KEY);
  saveSettings({ encrypted: true });
  toast('加密保护已开启 🔐', 'success');
  updateFooter(); updateEncryptUI();
  return true;
}

async function disableEncryption() {
  const ok = await confirm('关闭加密', '数据将恢复为明文存储，确定继续？');
  if (!ok) return;
  savePlain(state.accounts);
  localStorage.removeItem(CRYPTO_KEY);
  saveSettings({ encrypted: false });
  state.isEncrypted = false; state.masterKey = null;
  toast('加密保护已关闭', 'info');
  updateFooter(); updateEncryptUI();
}

async function handleChangePassword(old, nw, nw2) {
  const res = $('change-password-result'); hide(res);
  if (nw !== nw2) { res.className='result-msg error'; res.textContent='新密码不一致'; show(res); return; }
  if (nw.length < 8) { res.className='result-msg error'; res.textContent='新密码至少 8 位'; show(res); return; }
  try {
    const raw = JSON.parse(localStorage.getItem(CRYPTO_KEY));
    if (await hashPw(old, b64dec(raw.verifySalt)) !== raw.verifyHash) throw new Error('当前密码错误');
    const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const vs   = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const key  = await deriveKey(nw, salt);
    state.masterKey = key;
    localStorage.setItem(CRYPTO_KEY, JSON.stringify({ salt: b64enc(salt), verifySalt: b64enc(vs), verifyHash: await hashPw(nw, vs), data: await encryptData(state.accounts, key) }));
    res.className = 'result-msg success'; res.textContent = '密码已更改 ✓'; show(res);
    $('change-password-form').reset();
    toast('主密码已更新', 'success');
  } catch (e) { res.className='result-msg error'; res.textContent='失败：'+e.message; show(res); }
}

function updateEncryptUI() {
  const toggle = $('encrypt-toggle');
  toggle.checked = state.isEncrypted;
  state.isEncrypted ? (hide('encrypt-setup-area'), show('encrypt-change-area')) : (show('encrypt-setup-area'), hide('encrypt-change-area'));
}

// ============================================================
// 渲染账号
// ============================================================
async function renderAccounts(filter = '') {
  const grid = $('token-grid'), empty = $('empty-state');
  $('account-count').textContent = state.accounts.length;
  const list = filter ? state.accounts.filter(a => a.name.toLowerCase().includes(filter) || (a.issuer||'').toLowerCase().includes(filter)) : state.accounts;
  if (!state.accounts.length) { show(empty); hide(grid); return; }
  hide(empty); show(grid);
  grid.innerHTML = '';
  for (const a of list) grid.appendChild(await makeCard(a));
}

async function makeCard(acct) {
  const theme = getCardTheme(acct.id);
  const rem   = getCountdown(acct.period || 30);
  const pct   = (rem / (acct.period || 30)) * 100;
  const exp   = rem <= 5;
  let code = '------';
  try { code = await generateTOTP(acct.secret, acct.digits, acct.period, acct.algorithm); } catch {}

  const card = document.createElement('div');
  card.className = 'token-card'; card.id = `card-${acct.id}`;
  card.style.setProperty('--card-accent', `linear-gradient(90deg,${theme.accent},${theme.accent}88)`);
  card.style.setProperty('--card-accent-color', theme.color);
  card.dataset.id = acct.id;
  card.innerHTML = `
    <div class="token-card-header">
      <div class="token-card-info">
        ${acct.issuer ? `<div class="token-issuer">${escHtml(acct.issuer)}</div>` : ''}
        <div class="token-name">${escHtml(acct.name)}</div>
      </div>
      <div class="token-actions">
        <button class="tok-btn edit-btn" data-id="${acct.id}" title="编辑">
          <svg viewBox="0 0 24 24"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
        </button>
        <button class="tok-btn del delete-btn" data-id="${acct.id}" title="删除">
          <svg viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>
        </button>
      </div>
    </div>
    <div class="token-code-row">
      <span class="token-code mono ${exp?'expiring':''}" id="code-${acct.id}" style="color:${exp?'var(--red)':theme.color}">${fmtCode(code)}</span>
      <button class="copy-btn" data-id="${acct.id}" data-code="${code}" title="复制">
        <svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
      </button>
    </div>
    <div class="token-progress-row">
      <div class="prog-track"><div class="prog-fill ${exp?'exp':''}" id="prog-${acct.id}" style="width:${pct}%;background:${exp?'var(--red)':theme.color}"></div></div>
      <span class="prog-timer mono ${exp?'exp':''}" id="timer-${acct.id}">${rem}s</span>
    </div>`;

  card.querySelector('.copy-btn').addEventListener('click', e => { e.stopPropagation(); handleCopy(acct.id, code, theme.color); });
  card.querySelector('.edit-btn').addEventListener('click', e => { e.stopPropagation(); openEdit(acct.id); });
  card.querySelector('.delete-btn').addEventListener('click', e => { e.stopPropagation(); handleDelete(acct.id); });
  return card;
}

// ============================================================
// Tick
// ============================================================
async function tick() {
  for (const acct of state.accounts) {
    const rem = getCountdown(acct.period || 30);
    const pct = (rem / (acct.period || 30)) * 100;
    const exp = rem <= 5;
    const te = $(`timer-${acct.id}`), pe = $(`prog-${acct.id}`), ce = $(`code-${acct.id}`);
    if (!te) continue;
    te.textContent = rem + 's'; te.classList.toggle('exp', exp);
    pe.style.width = pct + '%';
    ce.classList.toggle('expiring', exp);
    const theme = getCardTheme(acct.id);
    pe.style.background = exp ? 'var(--red)' : theme.color;
    ce.style.color = exp ? 'var(--red)' : theme.color;
    if (rem === (acct.period||30)) {
      try {
        const c = await generateTOTP(acct.secret, acct.digits, acct.period, acct.algorithm);
        ce.textContent = fmtCode(c);
        const cb = document.querySelector(`[data-id="${acct.id}"].copy-btn`); if (cb) cb.dataset.code = c;
      } catch {}
    }
  }
}
const startTick = () => { stopTick(); state.tickInterval = setInterval(tick, 1000); };
const stopTick  = () => { if (state.tickInterval) { clearInterval(state.tickInterval); state.tickInterval = null; } };

// ============================================================
// 复制
// ============================================================
async function handleCopy(id, code, color) {
  try {
    await navigator.clipboard.writeText(code);
    const btn = id === 'quick' ? $('preview-copy-btn') : document.querySelector(`[data-id="${id}"].copy-btn`);
    if (btn) {
      btn.classList.add('copied');
      const origHTML = btn.innerHTML;
      btn.innerHTML = `<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>${id === 'quick' ? '已复制！' : ''}`;
      setTimeout(() => { btn.classList.remove('copied'); btn.innerHTML = origHTML; }, 2000);
    }
    toast('验证码已复制 ✓', 'success');
  } catch { toast('复制失败', 'error'); }
}

// ============================================================
// 账号操作
// ============================================================
async function handleAdd(data) {
  const { name, issuer, secret, digits, period, algorithm } = data;
  try { base32Decode(secret); } catch { toast('密钥格式无效', 'error'); return; }
  try { await generateTOTP(secret, digits, period, algorithm); } catch (e) { toast('密钥错误：' + e.message, 'error'); return; }
  const acct = { id: generateId(), name: name.trim(), issuer: (issuer||'').trim(), secret: secret.replace(/\s/g,'').toUpperCase(), digits, period, algorithm, addedAt: Date.now() };
  state.accounts.unshift(acct);
  await persist();
  await renderAccounts();
  closeAddModal();
  toast(`"${name}" 已保存`, 'success');
}

async function handleDelete(id) {
  const a = state.accounts.find(x => x.id === id);
  if (!a) return;
  if (!await confirm('删除账号', `确定删除 "${a.name}"？`)) return;
  state.accounts = state.accounts.filter(x => x.id !== id);
  await persist(); await renderAccounts();
  toast('已删除', 'success');
}

function openEdit(id) {
  const a = state.accounts.find(x => x.id === id); if (!a) return;
  $('edit-account-id').value = id; $('edit-name').value = a.name; $('edit-issuer').value = a.issuer||'';
  show('edit-modal'); $('edit-name').focus();
}

async function handleEditSave(id, name, issuer) {
  const i = state.accounts.findIndex(a => a.id === id); if (i < 0) return;
  state.accounts[i].name = name.trim(); state.accounts[i].issuer = (issuer||'').trim();
  await persist(); await renderAccounts(); hide('edit-modal'); toast('已更新', 'success');
}

// ============================================================
// QR / 摄像头
// ============================================================
function parseOtpAuth(uri) {
  if (!uri.startsWith('otpauth://')) throw new Error('非 otpauth URI');
  const url = new URL(uri), raw = decodeURIComponent(url.pathname.slice(1)), p = url.searchParams;
  let name = raw, issuer = '';
  if (raw.includes(':')) { [issuer, name] = raw.split(':').map(s => s.trim()); }
  return { id: generateId(), name: name||raw, issuer: p.get('issuer')||issuer, secret: (p.get('secret')||'').replace(/\s/g,'').toUpperCase(), digits: +p.get('digits')||6, period: +p.get('period')||30, algorithm: (p.get('algorithm')||'SHA1').replace('SHA','SHA-'), addedAt: Date.now() };
}

async function scanImg(file) {
  return new Promise((res, rej) => {
    const reader = new FileReader();
    reader.onload = e => {
      const img = new Image();
      img.onload = () => {
        const c = $('qr-canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
        c.getContext('2d').drawImage(img, 0, 0);
        const d = c.getContext('2d').getImageData(0, 0, c.width, c.height);
        const r = jsQR(d.data, d.width, d.height);
        r ? res(r.data) : rej(new Error('未识别到二维码'));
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
    const v = $('camera-video'); v.srcObject = stream; await v.play();
    hide('start-camera-btn'); show('stop-camera-btn');
    const c = $('camera-canvas');
    state.cameraInterval = setInterval(() => {
      if (v.readyState < v.HAVE_ENOUGH_DATA) return;
      c.width = v.videoWidth; c.height = v.videoHeight;
      c.getContext('2d').drawImage(v, 0, 0);
      const d = c.getContext('2d').getImageData(0, 0, c.width, c.height);
      const r = jsQR(d.data, d.width, d.height);
      if (r) { stopCamera(); handleQrData(r.data, 'camera'); }
    }, 250);
  } catch (e) { toast('摄像头访问失败：' + e.message, 'error'); }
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
    el.innerHTML = `<strong>✓ 识别成功！</strong><br>服务商：${escHtml(acct.issuer||'未知')}&nbsp;&nbsp;账号：${escHtml(acct.name)}<br><button class="btn btn-gradient btn-sm" id="confirm-qr" style="margin-top:10px">添加到仪表盘</button>`;
    show(el);
    $('confirm-qr').addEventListener('click', async () => { state.accounts.unshift(acct); await persist(); await renderAccounts(); closeAddModal(); toast(`"${acct.name}" 已添加`, 'success'); });
  } catch (e) { el.className = 'qr-result error'; el.textContent = '✗ ' + e.message; show(el); }
}

// ============================================================
// 密钥实时预览（添加弹窗）
// ============================================================
function initSecretPreview() {
  const input = $('account-secret');
  const card  = $('code-preview-card');
  const codeEl = $('preview-code');
  const ringEl = $('preview-ring-fill');
  const secEl  = $('preview-ring-sec');
  const errEl  = $('secret-error');

  let ptInterval = null;
  const stopPT = () => { if (ptInterval) { clearInterval(ptInterval); ptInterval = null; } };

  async function update() {
    const s = input.value.replace(/\s/g,'').toUpperCase();
    if (s.length < 8) { hide(card); hide(errEl); stopPT(); return; }
    try {
      const code = await generateTOTP(s);
      const rem  = getCountdown(30);
      codeEl.textContent = fmtCode(code);
      const offset = RING_CIRC * (1 - rem / 30);
      ringEl.style.strokeDashoffset = offset;
      secEl.textContent = rem;
      $('preview-copy-btn').dataset.code = code;
      hide(errEl); show(card);
      if (!ptInterval) {
        ptInterval = setInterval(async () => {
          const s2 = input.value.replace(/\s/g,'').toUpperCase();
          if (s2.length < 8) { stopPT(); return; }
          try {
            const c2 = await generateTOTP(s2), r2 = getCountdown(30);
            codeEl.textContent = fmtCode(c2);
            ringEl.style.strokeDashoffset = RING_CIRC * (1 - r2 / 30);
            secEl.textContent = r2;
            $('preview-copy-btn').dataset.code = c2;
          } catch {}
        }, 1000);
      }
    } catch (e) { hide(card); errEl.textContent = '密钥格式无效：' + e.message; show(errEl); stopPT(); }
  }

  input.addEventListener('input', update);
  input.addEventListener('paste', () => setTimeout(update, 10));

  $('preview-copy-btn').addEventListener('click', () => handleCopy('quick', $('preview-copy-btn').dataset.code));

  // 关闭时清理
  window._stopPreviewTick = () => { stopPT(); hide(card); hide(errEl); };
}

// ============================================================
// 添加弹窗
// ============================================================
function openAddModal() {
  show('add-modal');
  $('manual-form').reset();
  hide('code-preview-card'); hide('secret-error');
  hide('qr-result'); hide('camera-result');
  switchTab('manual');
  setTimeout(() => $('account-secret').focus(), 100);
}

function closeAddModal() {
  hide('add-modal');
  stopCamera();
  window._stopPreviewTick?.();
  if (state.previewTickInterval) { clearInterval(state.previewTickInterval); state.previewTickInterval = null; }
}

function switchTab(name) {
  document.querySelectorAll('.add-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.add-panel').forEach(p => { const on = p.id === `tab-${name}`; on ? show(p) : hide(p); });
  if (name !== 'camera') stopCamera();
}

// ============================================================
// 备份导入导出
// ============================================================
async function exportBackup() {
  const payload = { version: 2, exportedAt: new Date().toISOString(), app: '2FA Vault', encrypted: state.isEncrypted };
  if (state.isEncrypted) Object.assign(payload, JSON.parse(localStorage.getItem(CRYPTO_KEY)));
  else payload.accounts = state.accounts;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }));
  a.download = `2fa-backup-${new Date().toISOString().slice(0,10)}.json`; a.click();
  toast('备份已下载', 'success');
}

async function importBackup(file, pw) {
  const res = $('import-result');
  try {
    const p = JSON.parse(await file.text());
    let imported = [];
    if (p.encrypted || p.verifyHash) {
      if (!pw) throw new Error('此备份已加密，请输入主密码');
      if (await hashPw(pw, b64dec(p.verifySalt)) !== p.verifyHash) throw new Error('主密码错误');
      imported = await decryptData(p.data, await deriveKey(pw, b64dec(p.salt)));
    } else { imported = p.accounts || []; }
    let added = 0;
    for (const a of imported) { if (!state.accounts.some(x => x.secret === a.secret && x.issuer === a.issuer)) { state.accounts.push(a); added++; } }
    await persist(); await renderAccounts();
    res.className = 'result-msg success'; res.textContent = `导入成功！新增 ${added} 个，跳过重复 ${imported.length - added} 个`; show(res);
    toast(`导入 ${added} 个账号`, 'success');
  } catch (e) { res.className = 'result-msg error'; res.textContent = '导入失败：' + e.message; show(res); }
}

// ============================================================
// PWA
// ============================================================
function showPwaBanner() {
  if (document.querySelector('.pwa-banner')) return;
  const b = document.createElement('div');
  b.className = 'pwa-banner';
  b.style.cssText = 'position:fixed;bottom:70px;left:50%;transform:translateX(-50%);background:var(--card);border:1px solid var(--accent-border);border-radius:var(--r);padding:12px 20px;display:flex;align-items:center;gap:12px;box-shadow:var(--shadow);z-index:300;white-space:nowrap';
  b.innerHTML = `<p style="font-size:13px">📱 安装到桌面，支持完全离线</p><button class="btn btn-gradient btn-sm" id="pwa-ok">安装</button><button class="btn btn-ghost btn-sm" id="pwa-no">稍后</button>`;
  document.body.appendChild(b);
  $('pwa-ok').addEventListener('click', async () => { if (state.deferredInstall) { await state.deferredInstall.prompt(); b.remove(); } });
  $('pwa-no').addEventListener('click', () => b.remove());
}

// ============================================================
// 密码强度
// ============================================================
function watchStrength(inputId, barId) {
  const inp = $(inputId), bar = $(barId); if (!inp||!bar) return;
  inp.addEventListener('input', () => {
    const pw = inp.value; let s = 0;
    if (pw.length>=8) s++; if (pw.length>=12) s++;
    if (/[A-Z]/.test(pw)) s++; if (/[a-z]/.test(pw)) s++;
    if (/[0-9]/.test(pw)) s++; if (/[^A-Za-z0-9]/.test(pw)) s++;
    bar.style.setProperty('--strength-width', Math.round(s/6*100)+'%');
    bar.style.setProperty('--strength-color', s<=1?'var(--red)':s<=3?'orange':'var(--green)');
  });
}

// ============================================================
// 绑定事件
// ============================================================
document.addEventListener('DOMContentLoaded', () => {

  // 主题
  $('theme-toggle').addEventListener('click', () => applyTheme(state.theme==='dark'?'light':'dark'));

  // 显示密码
  document.querySelectorAll('.eye-btn').forEach(b => b.addEventListener('click', () => { const el = $(b.dataset.target); if (el) el.type = el.type==='password'?'text':'password'; }));

  // 解锁
  $('unlock-form').addEventListener('submit', e => { e.preventDefault(); handleUnlock($('unlock-password').value); });
  $('disable-encrypt-btn').addEventListener('click', async () => {
    if (await confirm('关闭加密', '将清除所有加密数据，确定？')) { localStorage.removeItem(CRYPTO_KEY); saveSettings({ encrypted: false }); location.reload(); }
  });

  // 添加
  $('add-btn').addEventListener('click', openAddModal);
  $('empty-add-btn').addEventListener('click', openAddModal);
  $('add-modal-close').addEventListener('click', closeAddModal);
  $('manual-cancel').addEventListener('click', closeAddModal);
  $('manual-form').addEventListener('submit', e => {
    e.preventDefault();
    handleAdd({ name: $('account-name').value, issuer: $('account-issuer').value, secret: $('account-secret').value, digits: +$('account-digits').value, period: +$('account-period').value, algorithm: $('account-algorithm').value });
  });

  // Tab 切换
  document.querySelectorAll('.add-tab').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));

  // QR 拖拽
  const dz = $('qr-drop-zone');
  dz.addEventListener('click', () => $('qr-file-input').click());
  dz.addEventListener('keydown', e => { if (e.key==='Enter'||e.key===' ') $('qr-file-input').click(); });
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag-over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag-over'));
  dz.addEventListener('drop', async e => { e.preventDefault(); dz.classList.remove('drag-over'); const f = e.dataTransfer.files[0]; if (f) processQr(f); });
  $('qr-file-input').addEventListener('change', async e => { const f = e.target.files[0]; if (f) processQr(f); e.target.value=''; });

  async function processQr(file) {
    const el = $('qr-result'); el.className='qr-result'; el.textContent='识别中…'; show(el);
    try { handleQrData(await scanImg(file), 'qr'); } catch (e) { el.className='qr-result error'; el.textContent='✗ '+e.message; }
  }

  // 摄像头
  $('start-camera-btn').addEventListener('click', startCamera);
  $('stop-camera-btn').addEventListener('click', stopCamera);

  // 设置
  $('settings-btn').addEventListener('click', () => { updateEncryptUI(); show('settings-modal'); });
  $('settings-modal-close').addEventListener('click', () => hide('settings-modal'));
  $('encrypt-toggle').addEventListener('change', e => { e.target.checked ? (show('encrypt-setup-area'), hide('encrypt-change-area')) : disableEncryption(); });
  watchStrength('enc-password', 'enc-strength');
  $('encrypt-setup-form').addEventListener('submit', async e => { e.preventDefault(); if (await enableEncryption($('enc-password').value, $('enc-password-confirm').value)) $('encrypt-setup-form').reset(); });
  $('disable-encrypt-setting-btn').addEventListener('click', disableEncryption);
  $('change-password-form').addEventListener('submit', e => { e.preventDefault(); handleChangePassword($('old-password').value, $('new-password').value, $('confirm-new-password').value); });
  $('export-btn').addEventListener('click', exportBackup);
  $('import-select-btn').addEventListener('click', () => $('import-file').click());
  $('import-file').addEventListener('change', e => { const f = e.target.files[0]; if (!f) return; state.importFile = f; $('import-filename').textContent = f.name; show('import-password-group'); show('import-confirm-btn'); e.target.value=''; });
  $('import-confirm-btn').addEventListener('click', () => { if (!state.importFile) { toast('请选择备份文件','error'); return; } importBackup(state.importFile, $('import-password').value); });
  $('clear-vault-btn').addEventListener('click', async () => { if (await confirm('⚠️ 清除全部数据','所有账号将被永久删除，无法恢复！')) { localStorage.clear(); location.reload(); } });

  // 编辑
  $('edit-modal-close').addEventListener('click', () => hide('edit-modal'));
  $('edit-cancel').addEventListener('click', () => hide('edit-modal'));
  $('edit-form').addEventListener('submit', e => { e.preventDefault(); handleEditSave($('edit-account-id').value, $('edit-name').value, $('edit-issuer').value); });

  // 搜索
  $('search-input').addEventListener('input', e => { const q = e.target.value.toLowerCase().trim(); q ? show('search-clear') : hide('search-clear'); renderAccounts(q); });
  $('search-clear').addEventListener('click', () => { $('search-input').value=''; hide('search-clear'); renderAccounts(); $('search-input').focus(); });

  // 确认框
  $('confirm-ok').addEventListener('click', () => { hide('confirm-overlay'); if (state.confirmResolve) { state.confirmResolve(true); state.confirmResolve=null; } });
  $('confirm-cancel').addEventListener('click', () => { hide('confirm-overlay'); if (state.confirmResolve) { state.confirmResolve(false); state.confirmResolve=null; } });

  // 遮罩关闭
  document.querySelectorAll('.modal-overlay').forEach(o => o.addEventListener('click', e => { if (e.target===o && o.id!=='confirm-overlay') { o.classList.add('hidden'); if (o.id==='add-modal') { stopCamera(); window._stopPreviewTick?.(); } } }));
  document.addEventListener('keydown', e => { if (e.key==='Escape') document.querySelectorAll('.modal-overlay:not(.hidden)').forEach(m => { if (m.id!=='confirm-overlay') { m.classList.add('hidden'); stopCamera(); } }); });

  // 初始化预览
  initSecretPreview();

  // 启动
  init();
});
