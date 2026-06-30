/* ============================================================
   2FA Vault — 纯前端零知识本地加密 2FA 管理器
   算法：TOTP (RFC 6238) + AES-256-GCM + PBKDF2-SHA256
   数据：仅存于 localStorage，永不离开设备
   ============================================================ */

'use strict';

// ============================================================
// 常量
// ============================================================
const STORAGE_KEY   = '2fa_vault_v1';
const SETTINGS_KEY  = '2fa_settings_v1';
const PBKDF2_ITER   = 310000;
const SALT_LEN      = 16;
const IV_LEN        = 12;
const KEY_LEN       = 256;

// 卡片颜色池（HSL色相）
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
  masterKey: null,
  salt: null,
  verifyHash: null,
  verifySalt: null,
  theme: 'dark',
  isSetup: false,
  isUnlocked: false,
  cameraStream: null,
  cameraInterval: null,
  tickInterval: null,
  editingId: null,
  importFile: null,
  pendingQrData: null,
  confirmResolve: null,
  deferredInstall: null,
};

// ============================================================
// 工具函数
// ============================================================
function $(id) { return document.getElementById(id); }

function show(el) {
  if (typeof el === 'string') el = $(el);
  el?.classList.remove('hidden');
}
function hide(el) {
  if (typeof el === 'string') el = $(el);
  el?.classList.add('hidden');
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytes;
}

function bytesToBase64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

function getCardColor(id) {
  let hash = 0;
  for (let i = 0; i < id.length; i++) hash = (hash * 31 + id.charCodeAt(i)) | 0;
  return CARD_COLORS[Math.abs(hash) % CARD_COLORS.length];
}

// ============================================================
// BASE32 解码
// ============================================================
function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/\s|=/g, '');
  let bits = 0, value = 0, index = 0;
  const output = new Uint8Array(Math.ceil(clean.length * 5 / 8));
  for (let i = 0; i < clean.length; i++) {
    const idx = alphabet.indexOf(clean[i]);
    if (idx === -1) throw new Error(`无效的 Base32 字符: ${clean[i]}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output[index++] = (value >>> (bits - 8)) & 255;
      bits -= 8;
    }
  }
  return output.slice(0, index);
}

// ============================================================
// TOTP 生成 (RFC 6238)
// ============================================================
const ALGO_MAP = { 'SHA-1': 'SHA-1', 'SHA-256': 'SHA-256', 'SHA-512': 'SHA-512' };

async function generateTOTP(secret, digits = 6, period = 30, algorithm = 'SHA-1') {
  const keyBytes = base32Decode(secret.replace(/\s/g, ''));
  const counter  = Math.floor(Date.now() / 1000 / period);

  const counterBuf = new ArrayBuffer(8);
  new DataView(counterBuf).setUint32(4, counter >>> 0, false);

  const algo = ALGO_MAP[algorithm] || 'SHA-1';
  const cryptoKey = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: algo }, false, ['sign']
  );
  const sig  = await crypto.subtle.sign('HMAC', cryptoKey, counterBuf);
  const hash = new Uint8Array(sig);

  const offset = hash[hash.length - 1] & 0x0f;
  const code = (
    ((hash[offset]     & 0x7f) << 24) |
    ((hash[offset + 1] & 0xff) << 16) |
    ((hash[offset + 2] & 0xff) << 8)  |
     (hash[offset + 3] & 0xff)
  ) % Math.pow(10, digits);

  return code.toString().padStart(digits, '0');
}

function getCountdown(period = 30) {
  const elapsed = Math.floor(Date.now() / 1000) % period;
  return period - elapsed;
}

// ============================================================
// 加密 — PBKDF2 + AES-256-GCM
// ============================================================
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const raw = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' },
    raw,
    { name: 'AES-GCM', length: KEY_LEN },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptData(data, key) {
  const iv   = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const enc  = new TextEncoder();
  const ct   = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(data))
  );
  const result = new Uint8Array(IV_LEN + ct.byteLength);
  result.set(iv, 0);
  result.set(new Uint8Array(ct), IV_LEN);
  return bytesToBase64(result);
}

async function decryptData(b64, key) {
  const buf = base64ToBytes(b64);
  const iv  = buf.slice(0, IV_LEN);
  const ct  = buf.slice(IV_LEN);
  const dec = new TextDecoder();
  const pt  = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return JSON.parse(dec.decode(pt));
}

async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const km  = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' },
    km, 256
  );
  return bytesToBase64(new Uint8Array(bits));
}

// ============================================================
// localStorage 读写
// ============================================================
function loadStorageRaw() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

function saveStorageRaw(obj) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(obj));
}

async function persistAccounts() {
  const raw = loadStorageRaw() || {};
  raw.data = await encryptData(state.accounts, state.masterKey);
  saveStorageRaw(raw);
}

// ============================================================
// 密码强度
// ============================================================
function passwordStrength(pw) {
  let s = 0;
  if (pw.length >= 8)  s += 1;
  if (pw.length >= 12) s += 1;
  if (/[A-Z]/.test(pw)) s += 1;
  if (/[a-z]/.test(pw)) s += 1;
  if (/[0-9]/.test(pw)) s += 1;
  if (/[^A-Za-z0-9]/.test(pw)) s += 1;
  return s; // 0-6
}

function updateStrengthBar(inputId, barId) {
  const input = $(inputId), bar = $(barId);
  if (!input || !bar) return;
  input.addEventListener('input', () => {
    const s = passwordStrength(input.value);
    const pct = Math.round((s / 6) * 100) + '%';
    const color = s <= 1 ? 'var(--red)' : s <= 3 ? 'var(--yellow)' : 'var(--green)';
    bar.style.setProperty('--strength-width', pct);
    bar.style.setProperty('--strength-color', color);
  });
}

// ============================================================
// Toast 通知
// ============================================================
function toast(message, type = 'info', duration = 3000) {
  const icons = {
    success: '<polyline points="20 6 9 17 4 12"/>',
    error:   '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
    info:    '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  };
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  t.innerHTML = `<svg class="toast-icon" viewBox="0 0 24 24">${icons[type] || icons.info}</svg><span>${message}</span>`;
  $('toast-container').appendChild(t);
  setTimeout(() => {
    t.classList.add('removing');
    setTimeout(() => t.remove(), 300);
  }, duration);
}

// ============================================================
// 确认对话框
// ============================================================
function confirm(title, message) {
  return new Promise(resolve => {
    $('confirm-title').textContent = title;
    $('confirm-message').textContent = message;
    show('confirm-overlay');
    state.confirmResolve = resolve;
  });
}

// ============================================================
// 视图切换
// ============================================================
function showView(view) {
  hide('loading-screen');
  hide('lock-screen');
  hide('app');
  if (view === 'lock')    show('lock-screen');
  else if (view === 'app') show('app');
  else if (view === 'loading') show('loading-screen');
}

// ============================================================
// 主题
// ============================================================
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  state.theme = theme;
  const moon = document.querySelector('.icon-moon');
  const sun  = document.querySelector('.icon-sun');
  if (theme === 'dark') { show(moon); hide(sun); }
  else                  { hide(moon); show(sun); }
  try { localStorage.setItem(SETTINGS_KEY, JSON.stringify({ theme })); } catch {}
}

function loadTheme() {
  try {
    const s = localStorage.getItem(SETTINGS_KEY);
    if (s) { const { theme } = JSON.parse(s); if (theme) return theme; }
  } catch {}
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

// ============================================================
// OTP URI 解析
// ============================================================
function parseOtpAuth(uri) {
  try {
    if (!uri.startsWith('otpauth://')) throw new Error('非 otpauth URI');
    const url       = new URL(uri);
    const type      = url.host;   // totp / hotp
    const rawLabel  = decodeURIComponent(url.pathname.slice(1));
    const params    = url.searchParams;

    const secret    = params.get('secret') || '';
    const issuer    = params.get('issuer') || '';
    const digits    = parseInt(params.get('digits') || '6');
    const period    = parseInt(params.get('period') || '30');
    const algorithm = (params.get('algorithm') || 'SHA1').replace('SHA', 'SHA-');

    // 解析 label -> issuer:account  or  just account
    let name = rawLabel, labelIssuer = '';
    if (rawLabel.includes(':')) {
      [labelIssuer, name] = rawLabel.split(':').map(s => s.trim());
    }

    return {
      id: generateId(),
      type,
      name:      name || rawLabel,
      issuer:    issuer || labelIssuer,
      secret:    secret.replace(/\s/g, '').toUpperCase(),
      digits:    [6, 8].includes(digits) ? digits : 6,
      period:    [30, 60].includes(period) ? period : 30,
      algorithm: ['SHA-1','SHA-256','SHA-512'].includes(algorithm) ? algorithm : 'SHA-1',
      addedAt:   Date.now(),
    };
  } catch (e) {
    throw new Error('无法解析二维码内容：' + e.message);
  }
}

// ============================================================
// 渲染 Token 列表
// ============================================================
async function renderAccounts(filter = '') {
  const grid = $('token-grid');
  const empty = $('empty-state');
  const count = $('account-count');

  count.textContent = state.accounts.length;

  const filtered = filter
    ? state.accounts.filter(a =>
        a.name.toLowerCase().includes(filter) ||
        a.issuer?.toLowerCase().includes(filter))
    : state.accounts;

  if (state.accounts.length === 0) {
    show(empty); hide(grid); return;
  }
  hide(empty); show(grid);

  grid.innerHTML = '';
  for (const acct of filtered) {
    const card = await createTokenCard(acct);
    grid.appendChild(card);
  }
}

async function createTokenCard(acct) {
  const color = getCardColor(acct.id);
  const remaining = getCountdown(acct.period || 30);
  const pct = (remaining / (acct.period || 30)) * 100;
  const expiring = remaining <= 5;

  let code = '------';
  try { code = await generateTOTP(acct.secret, acct.digits, acct.period, acct.algorithm); }
  catch {}

  const displayCode = code.length === 6
    ? code.slice(0, 3) + ' ' + code.slice(3)
    : code.slice(0, 4) + ' ' + code.slice(4);

  const card = document.createElement('div');
  card.className = 'token-card';
  card.id = `card-${acct.id}`;
  card.style.setProperty('--card-accent', color);
  card.dataset.id = acct.id;

  card.innerHTML = `
    <div class="token-card-header">
      <div class="token-card-info">
        ${acct.issuer ? `<div class="token-issuer">${escHtml(acct.issuer)}</div>` : ''}
        <div class="token-name">${escHtml(acct.name)}</div>
      </div>
      <div class="token-actions">
        <button class="token-action-btn edit-btn" title="编辑" data-id="${acct.id}">
          <svg viewBox="0 0 24 24"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
        </button>
        <button class="token-action-btn delete delete-btn" title="删除" data-id="${acct.id}">
          <svg viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>
        </button>
      </div>
    </div>
    <div class="token-code-row">
      <span class="token-code mono ${expiring ? 'expiring' : ''}" id="code-${acct.id}">${displayCode}</span>
      <button class="copy-btn" title="复制验证码" data-id="${acct.id}" data-code="${code}">
        <svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
      </button>
    </div>
    <div class="token-progress-row">
      <div class="progress-bar-track">
        <div class="progress-bar-fill ${expiring ? 'expiring' : ''}"
             id="prog-${acct.id}"
             style="width:${pct}%"></div>
      </div>
      <span class="token-timer mono ${expiring ? 'expiring' : ''}" id="timer-${acct.id}">${remaining}s</span>
    </div>
  `;

  // 复制按钮
  card.querySelector('.copy-btn').addEventListener('click', e => {
    e.stopPropagation();
    handleCopy(acct.id, code);
  });
  // 编辑
  card.querySelector('.edit-btn').addEventListener('click', e => {
    e.stopPropagation();
    openEditModal(acct.id);
  });
  // 删除
  card.querySelector('.delete-btn').addEventListener('click', e => {
    e.stopPropagation();
    handleDeleteAccount(acct.id);
  });

  return card;
}

function escHtml(str) {
  const d = document.createElement('div');
  d.appendChild(document.createTextNode(str));
  return d.innerHTML;
}

// ============================================================
// 实时更新 (每秒 Tick)
// ============================================================
async function tick() {
  for (const acct of state.accounts) {
    const remaining = getCountdown(acct.period || 30);
    const pct       = (remaining / (acct.period || 30)) * 100;
    const expiring  = remaining <= 5;

    const timerEl = $(`timer-${acct.id}`);
    const progEl  = $(`prog-${acct.id}`);
    const codeEl  = $(`code-${acct.id}`);

    if (!timerEl) continue;

    timerEl.textContent = remaining + 's';
    timerEl.classList.toggle('expiring', expiring);

    progEl.style.width = pct + '%';
    progEl.classList.toggle('expiring', expiring);
    codeEl.classList.toggle('expiring', expiring);

    // 在周期切换时刷新验证码
    if (remaining === acct.period || remaining === 30) {
      try {
        const code = await generateTOTP(acct.secret, acct.digits, acct.period, acct.algorithm);
        const display = code.length === 6
          ? code.slice(0, 3) + ' ' + code.slice(3)
          : code.slice(0, 4) + ' ' + code.slice(4);
        codeEl.textContent = display;
        const copyBtn = document.querySelector(`[data-id="${acct.id}"].copy-btn`);
        if (copyBtn) copyBtn.dataset.code = code;
      } catch {}
    }
  }
}

function startTick() {
  stopTick();
  state.tickInterval = setInterval(tick, 1000);
}
function stopTick() {
  if (state.tickInterval) clearInterval(state.tickInterval);
}

// ============================================================
// 复制到剪贴板
// ============================================================
async function handleCopy(id, code) {
  try {
    await navigator.clipboard.writeText(code);
    const btn = document.querySelector(`[data-id="${id}"].copy-btn`);
    if (btn) {
      btn.classList.add('copied');
      btn.innerHTML = `<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>`;
      setTimeout(() => {
        btn.classList.remove('copied');
        btn.innerHTML = `<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
      }, 2000);
    }
    toast('验证码已复制到剪贴板', 'success');
  } catch {
    toast('复制失败，请手动选择', 'error');
  }
}

// ============================================================
// 初始化
// ============================================================
async function init() {
  applyTheme(loadTheme());
  show('loading-screen');

  // Service Worker 注册
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }

  // PWA 安装提示
  window.addEventListener('beforeinstallprompt', e => {
    e.preventDefault();
    state.deferredInstall = e;
    showPwaBanner();
  });

  await new Promise(r => setTimeout(r, 600)); // 加载动画

  const raw = loadStorageRaw();
  if (!raw || !raw.verifyHash) {
    // 首次使用，显示设置界面
    state.isSetup = false;
    $('lock-title').textContent = '创建 2FA 保险库';
    $('lock-subtitle').textContent = '设置主密码，您的 2FA 密钥将被加密保存在本地';
    show('setup-form'); hide('unlock-form');
    showView('lock');
  } else {
    state.isSetup = true;
    $('lock-title').textContent = '2FA Vault';
    $('lock-subtitle').textContent = '输入主密码以解锁您的 2FA 保险库';
    hide('setup-form'); show('unlock-form');
    showView('lock');
    $('unlock-password').focus();
  }
}

// ============================================================
// 首次设置
// ============================================================
async function handleSetup(password, confirm) {
  if (password !== confirm) { toast('两次密码不一致', 'error'); return; }
  if (password.length < 8)  { toast('密码至少 8 位', 'error'); return; }

  const btn = $('setup-btn');
  btn.disabled = true;
  btn.textContent = '正在创建加密保险库…';

  try {
    const salt      = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const verifySalt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const key       = await deriveKey(password, salt);
    const verifyHash = await hashPassword(password, verifySalt);

    state.masterKey  = key;
    state.salt       = salt;
    state.accounts   = [];
    state.isUnlocked = true;
    state.isSetup    = true;

    const raw = {
      salt:        bytesToBase64(salt),
      verifySalt:  bytesToBase64(verifySalt),
      verifyHash,
      data:        await encryptData([], key),
    };
    saveStorageRaw(raw);

    enterApp();
    toast('保险库创建成功！', 'success');
  } catch (e) {
    toast('创建失败：' + e.message, 'error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>创建加密保险库';
  }
}

// ============================================================
// 解锁
// ============================================================
async function handleUnlock(password) {
  const btn = $('unlock-btn');
  btn.disabled = true;
  btn.textContent = '解锁中…';
  hide('unlock-error');

  try {
    const raw = loadStorageRaw();
    if (!raw) throw new Error('无数据');

    const salt       = base64ToBytes(raw.salt);
    const verifySalt = base64ToBytes(raw.verifySalt);
    const verifyHash = await hashPassword(password, verifySalt);

    if (verifyHash !== raw.verifyHash) throw new Error('密码错误');

    const key      = await deriveKey(password, salt);
    const accounts = await decryptData(raw.data, key);

    state.masterKey  = key;
    state.salt       = salt;
    state.accounts   = accounts || [];
    state.isUnlocked = true;

    enterApp();
  } catch (e) {
    show('unlock-error');
    $('unlock-password').value = '';
    $('unlock-password').focus();
    toast('密码错误', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁';
  }
}

function enterApp() {
  showView('app');
  renderAccounts();
  startTick();
  $('unlock-password').value = '';
  $('setup-password').value = '';
  $('setup-confirm').value = '';
}

// ============================================================
// 锁定
// ============================================================
function lockApp() {
  stopTick();
  stopCamera();
  state.masterKey  = null;
  state.accounts   = [];
  state.isUnlocked = false;
  hide('setup-form'); show('unlock-form');
  $('lock-title').textContent = '2FA Vault';
  $('lock-subtitle').textContent = '输入主密码以解锁您的 2FA 保险库';
  showView('lock');
  $('unlock-password').focus();
}

// ============================================================
// 添加账号
// ============================================================
async function handleAddAccount(formData) {
  const { name, issuer, secret, digits, period, algorithm } = formData;

  // 验证 secret
  try { base32Decode(secret); } catch {
    toast('密钥格式无效，请检查 Base32 字符串', 'error'); return;
  }

  // 验证 TOTP 生成
  try { await generateTOTP(secret, digits, period, algorithm); } catch (e) {
    toast('验证码生成失败：' + e.message, 'error'); return;
  }

  const account = {
    id: generateId(),
    name: name.trim(),
    issuer: issuer.trim(),
    secret: secret.replace(/\s/g, '').toUpperCase(),
    digits,
    period,
    algorithm,
    addedAt: Date.now(),
  };

  state.accounts.unshift(account);
  await persistAccounts();
  await renderAccounts();
  closeAddModal();
  toast(`"${name}" 已添加`, 'success');
}

// ============================================================
// 删除账号
// ============================================================
async function handleDeleteAccount(id) {
  const acct = state.accounts.find(a => a.id === id);
  if (!acct) return;
  const ok = await confirm('删除账号', `确定要删除 "${acct.name}" 吗？此操作不可撤销。`);
  if (!ok) return;
  state.accounts = state.accounts.filter(a => a.id !== id);
  await persistAccounts();
  await renderAccounts();
  toast('账号已删除', 'success');
}

// ============================================================
// 编辑账号
// ============================================================
function openEditModal(id) {
  const acct = state.accounts.find(a => a.id === id);
  if (!acct) return;
  state.editingId = id;
  $('edit-account-id').value = id;
  $('edit-name').value   = acct.name;
  $('edit-issuer').value = acct.issuer || '';
  show('edit-modal');
  $('edit-name').focus();
}

async function handleEditSave(id, name, issuer) {
  const idx = state.accounts.findIndex(a => a.id === id);
  if (idx === -1) return;
  state.accounts[idx].name   = name.trim();
  state.accounts[idx].issuer = issuer.trim();
  await persistAccounts();
  await renderAccounts();
  hide('edit-modal');
  toast('账号信息已更新', 'success');
}

// ============================================================
// QR 图片识别
// ============================================================
async function scanQrFromImage(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = e => {
      const img = new Image();
      img.onload = () => {
        const canvas = $('qr-canvas');
        canvas.width  = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const result = jsQR(imageData.data, imageData.width, imageData.height);
        if (result) resolve(result.data);
        else reject(new Error('未能识别二维码，请确保图片清晰且包含 QR 码'));
      };
      img.onerror = () => reject(new Error('图片加载失败'));
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);
  });
}

// ============================================================
// 摄像头扫描
// ============================================================
async function startCamera() {
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment', width: { ideal: 1280 }, height: { ideal: 720 } }
    });
    state.cameraStream = stream;
    const video = $('camera-video');
    video.srcObject = stream;
    await video.play();

    hide('start-camera-btn');
    show('stop-camera-btn');

    const canvas = $('camera-canvas');
    state.cameraInterval = setInterval(async () => {
      if (video.readyState < video.HAVE_ENOUGH_DATA) return;
      canvas.width  = video.videoWidth;
      canvas.height = video.videoHeight;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(video, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const result = jsQR(imageData.data, imageData.width, imageData.height);
      if (result) {
        stopCamera();
        handleQrData(result.data, 'camera');
      }
    }, 250);
  } catch (e) {
    toast('无法访问摄像头：' + e.message, 'error');
  }
}

function stopCamera() {
  if (state.cameraInterval) { clearInterval(state.cameraInterval); state.cameraInterval = null; }
  if (state.cameraStream) {
    state.cameraStream.getTracks().forEach(t => t.stop());
    state.cameraStream = null;
    const video = $('camera-video');
    if (video) { video.srcObject = null; }
  }
  show('start-camera-btn');
  hide('stop-camera-btn');
}

function handleQrData(data, source) {
  const resultEl = $(source === 'camera' ? 'camera-result' : 'qr-result');
  try {
    const acct = parseOtpAuth(data);
    state.pendingQrData = acct;

    resultEl.className = 'qr-result success';
    resultEl.innerHTML = `
      <strong>✓ 识别成功！</strong><br>
      服务商：${escHtml(acct.issuer || '未知')}<br>
      账号：${escHtml(acct.name)}<br>
      <button class="btn btn-primary" id="confirm-qr-btn" style="margin-top:10px">确认添加此账号</button>
    `;
    show(resultEl);

    $('confirm-qr-btn').addEventListener('click', async () => {
      state.accounts.unshift(acct);
      await persistAccounts();
      await renderAccounts();
      closeAddModal();
      toast(`"${acct.name}" 已从二维码添加`, 'success');
    });
  } catch (e) {
    resultEl.className = 'qr-result error';
    resultEl.textContent = '✗ ' + e.message;
    show(resultEl);
  }
}

// ============================================================
// Add Modal 开关
// ============================================================
function openAddModal() {
  show('add-modal');
  resetAddModal();
  $('account-name').focus();
}

function closeAddModal() {
  hide('add-modal');
  stopCamera();
  resetAddModal();
  state.pendingQrData = null;
  // 停止预览 tick
  if (previewTickInterval) { clearInterval(previewTickInterval); previewTickInterval = null; }
  hide('secret-preview');
  hide('secret-error');
}

function resetAddModal() {
  $('manual-form').reset();
  hide('qr-result');
  hide('camera-result');
  $('add-modal-title').textContent = '添加 2FA 账号';
  switchTab('manual');
}

function switchTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.tab === tabName);
    b.setAttribute('aria-selected', b.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach(p => {
    p.classList.toggle('active', p.id === `tab-${tabName}`);
    if (p.id !== `tab-${tabName}`) hide(p); else show(p);
  });
  if (tabName !== 'camera') stopCamera();
}

// ============================================================
// 备份导出
// ============================================================
async function exportBackup() {
  try {
    const raw     = loadStorageRaw();
    const payload = {
      version: 1,
      exportedAt: new Date().toISOString(),
      app: '2FA Vault',
      ...raw,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `2fa-vault-backup-${new Date().toISOString().slice(0,10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast('备份文件已下载', 'success');
  } catch (e) {
    toast('导出失败：' + e.message, 'error');
  }
}

// ============================================================
// 备份导入
// ============================================================
async function importBackup(file, password) {
  try {
    const text = await file.text();
    const payload = JSON.parse(text);

    if (!payload.salt || !payload.verifyHash || !payload.data)
      throw new Error('备份文件格式不正确');

    const salt        = base64ToBytes(payload.salt);
    const verifySalt  = base64ToBytes(payload.verifySalt);
    const verifyHash  = await hashPassword(password, verifySalt);

    if (verifyHash !== payload.verifyHash) throw new Error('备份文件密码错误');

    const key      = await deriveKey(password, salt);
    const imported = await decryptData(payload.data, key);

    let added = 0;
    for (const acct of imported) {
      const exists = state.accounts.some(
        a => a.secret === acct.secret && a.issuer === acct.issuer
      );
      if (!exists) { state.accounts.push(acct); added++; }
    }

    await persistAccounts();
    await renderAccounts();

    const resultEl = $('import-result');
    resultEl.className = 'result-msg success';
    resultEl.textContent = `导入成功！新增 ${added} 个账号，跳过重复 ${imported.length - added} 个。`;
    show(resultEl);
    toast(`成功导入 ${added} 个账号`, 'success');
  } catch (e) {
    const resultEl = $('import-result');
    resultEl.className = 'result-msg error';
    resultEl.textContent = '导入失败：' + e.message;
    show(resultEl);
    toast('导入失败', 'error');
  }
}

// ============================================================
// 修改主密码
// ============================================================
async function handleChangePassword(oldPw, newPw, confirmPw) {
  const resultEl = $('change-password-result');
  hide(resultEl);

  if (newPw !== confirmPw) {
    resultEl.className = 'result-msg error';
    resultEl.textContent = '新密码两次输入不一致';
    show(resultEl); return;
  }
  if (newPw.length < 8) {
    resultEl.className = 'result-msg error';
    resultEl.textContent = '新密码至少 8 位';
    show(resultEl); return;
  }

  try {
    // 验证旧密码
    const raw = loadStorageRaw();
    const verifySalt = base64ToBytes(raw.verifySalt);
    const oldHash    = await hashPassword(oldPw, verifySalt);
    if (oldHash !== raw.verifyHash) throw new Error('当前密码错误');

    // 用新密码重新加密
    const newSalt      = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const newVerifySalt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
    const newKey       = await deriveKey(newPw, newSalt);
    const newVerifyHash = await hashPassword(newPw, newVerifySalt);

    state.masterKey = newKey;
    state.salt      = newSalt;

    const newRaw = {
      salt:        bytesToBase64(newSalt),
      verifySalt:  bytesToBase64(newVerifySalt),
      verifyHash:  newVerifyHash,
      data:        await encryptData(state.accounts, newKey),
    };
    saveStorageRaw(newRaw);

    resultEl.className = 'result-msg success';
    resultEl.textContent = '主密码已成功更改';
    show(resultEl);
    $('change-password-form').reset();
    toast('主密码已更新', 'success');
  } catch (e) {
    resultEl.className = 'result-msg error';
    resultEl.textContent = '更改失败：' + e.message;
    show(resultEl);
  }
}

// ============================================================
// 清除数据
// ============================================================
async function handleClearVault() {
  const ok = await confirm(
    '⚠️ 清除所有数据',
    '此操作将永久删除所有 2FA 账号，无法恢复！请确保已导出备份。'
  );
  if (!ok) return;
  localStorage.removeItem(STORAGE_KEY);
  localStorage.removeItem(SETTINGS_KEY);
  location.reload();
}

// ============================================================
// PWA 安装横幅
// ============================================================
function showPwaBanner() {
  const banner = document.createElement('div');
  banner.className = 'pwa-banner';
  banner.innerHTML = `
    <p>📱 安装 2FA Vault 到桌面，支持离线使用</p>
    <button class="btn btn-primary" id="pwa-install-btn">安装</button>
    <button class="btn btn-ghost" id="pwa-dismiss-btn">稍后</button>
  `;
  document.body.appendChild(banner);
  $('pwa-install-btn').addEventListener('click', async () => {
    if (state.deferredInstall) {
      await state.deferredInstall.prompt();
      banner.remove();
    }
  });
  $('pwa-dismiss-btn').addEventListener('click', () => banner.remove());
}

// ============================================================
// 快速生码（锁屏页，无需登录）
// ============================================================
let quickTickInterval = null;
let previewTickInterval = null;

function startQuickTool() {
  const input    = $('quick-secret');
  const result   = $('quick-result');
  const errorEl  = $('quick-error');
  const codeEl   = $('quick-code');
  const progEl   = $('quick-prog');
  const timerEl  = $('quick-timer');
  const clearBtn = $('quick-clear');
  const copyBtn  = $('quick-copy-btn');

  async function updateQuick() {
    const secret = input.value.replace(/\s/g, '').toUpperCase();
    if (!secret) {
      hide(result); hide(errorEl); hide(clearBtn); stopQuickTick(); return;
    }
    show(clearBtn);
    try {
      const code = await generateTOTP(secret);
      const display = code.slice(0, 3) + ' ' + code.slice(3);
      const remaining = getCountdown(30);
      const pct = (remaining / 30) * 100;

      codeEl.textContent = display;
      progEl.style.width = pct + '%';
      timerEl.textContent = remaining + 's';
      copyBtn.dataset.code = code;

      hide(errorEl);
      show(result);
    } catch (e) {
      hide(result);
      errorEl.textContent = '密钥格式无效：' + e.message;
      show(errorEl);
      stopQuickTick();
    }
  }

  function stopQuickTick() {
    if (quickTickInterval) { clearInterval(quickTickInterval); quickTickInterval = null; }
  }

  function startQuickTick() {
    stopQuickTick();
    quickTickInterval = setInterval(async () => {
      const secret = input.value.replace(/\s/g, '').toUpperCase();
      if (!secret) { stopQuickTick(); return; }
      try {
        const code = await generateTOTP(secret);
        const display = code.slice(0, 3) + ' ' + code.slice(3);
        const remaining = getCountdown(30);
        codeEl.textContent = display;
        progEl.style.width = (remaining / 30 * 100) + '%';
        timerEl.textContent = remaining + 's';
        copyBtn.dataset.code = code;
      } catch {}
    }, 1000);
  }

  input.addEventListener('input', async () => {
    await updateQuick();
    if (input.value.trim()) startQuickTick();
  });

  // 支持粘贴后立即触发
  input.addEventListener('paste', async () => {
    await new Promise(r => setTimeout(r, 10)); // 等粘贴完成
    await updateQuick();
    if (input.value.trim()) startQuickTick();
  });

  $('quick-clear').addEventListener('click', () => {
    input.value = '';
    hide(result); hide(errorEl); hide(clearBtn);
    stopQuickTick();
    input.focus();
  });

  copyBtn.addEventListener('click', async () => {
    const code = copyBtn.dataset.code;
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      copyBtn.classList.add('copied');
      copyBtn.innerHTML = `<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>`;
      setTimeout(() => {
        copyBtn.classList.remove('copied');
        copyBtn.innerHTML = `<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
      }, 2000);
      toast('验证码已复制', 'success');
    } catch { toast('复制失败', 'error'); }
  });
}

// ============================================================
// 手动添加 Modal — 密钥实时预览
// ============================================================
function startSecretPreview() {
  const secretInput = $('account-secret');
  const preview     = $('secret-preview');
  const codeEl      = $('preview-code');
  const barEl       = $('preview-bar');
  const timerEl     = $('preview-timer');
  const errorEl     = $('secret-error');

  async function updatePreview() {
    const secret = secretInput.value.replace(/\s/g, '').toUpperCase();
    if (secret.length < 8) {
      hide(preview); hide(errorEl); stopPreviewTick(); return;
    }
    try {
      const code = await generateTOTP(secret);
      const display = code.slice(0, 3) + ' ' + code.slice(3);
      const remaining = getCountdown(30);

      codeEl.textContent = display;
      barEl.style.width = (remaining / 30 * 100) + '%';
      timerEl.textContent = remaining + 's';

      hide(errorEl); show(preview);
      startPreviewTick();
    } catch (e) {
      hide(preview);
      errorEl.textContent = '密钥无效：' + e.message;
      show(errorEl);
      stopPreviewTick();
    }
  }

  function stopPreviewTick() {
    if (previewTickInterval) { clearInterval(previewTickInterval); previewTickInterval = null; }
  }

  function startPreviewTick() {
    if (previewTickInterval) return;
    previewTickInterval = setInterval(async () => {
      const secret = secretInput.value.replace(/\s/g, '').toUpperCase();
      if (secret.length < 8) { stopPreviewTick(); return; }
      try {
        const code = await generateTOTP(secret);
        codeEl.textContent = code.slice(0, 3) + ' ' + code.slice(3);
        const remaining = getCountdown(30);
        barEl.style.width = (remaining / 30 * 100) + '%';
        timerEl.textContent = remaining + 's';
      } catch {}
    }, 1000);
  }

  secretInput.addEventListener('input', updatePreview);
  secretInput.addEventListener('paste', async () => {
    await new Promise(r => setTimeout(r, 10));
    await updatePreview();
  });
}

// ============================================================
// 搜索
// ============================================================
function handleSearch(query) {
  const q = query.toLowerCase().trim();
  const clearBtn = $('search-clear');
  if (q) show(clearBtn); else hide(clearBtn);
  renderAccounts(q);
}

// ============================================================
// 事件绑定
// ============================================================
document.addEventListener('DOMContentLoaded', () => {
  // 主题
  $('theme-toggle').addEventListener('click', () => {
    applyTheme(state.theme === 'dark' ? 'light' : 'dark');
  });

  // 密码显示/隐藏
  document.querySelectorAll('.eye-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const input = $(btn.dataset.target);
      if (!input) return;
      input.type = input.type === 'password' ? 'text' : 'password';
    });
  });

  // 密码强度
  updateStrengthBar('setup-password', 'password-strength');

  // 首次设置表单
  $('setup-form').addEventListener('submit', e => {
    e.preventDefault();
    handleSetup($('setup-password').value, $('setup-confirm').value);
  });

  // 解锁表单
  $('unlock-form').addEventListener('submit', e => {
    e.preventDefault();
    handleUnlock($('unlock-password').value);
  });

  // 重置保险库
  $('reset-vault-btn').addEventListener('click', async () => {
    const ok = await confirm('重置保险库', '这将清除所有数据，确定继续吗？');
    if (ok) { localStorage.removeItem(STORAGE_KEY); location.reload(); }
  });

  // 锁定
  $('lock-btn').addEventListener('click', lockApp);

  // 添加账号
  $('add-btn').addEventListener('click', openAddModal);
  $('empty-add-btn').addEventListener('click', openAddModal);
  $('add-modal-close').addEventListener('click', closeAddModal);
  $('manual-cancel').addEventListener('click', closeAddModal);

  // 手动添加表单
  $('manual-form').addEventListener('submit', e => {
    e.preventDefault();
    handleAddAccount({
      name:      $('account-name').value,
      issuer:    $('account-issuer').value,
      secret:    $('account-secret').value,
      digits:    parseInt($('account-digits').value),
      period:    parseInt($('account-period').value),
      algorithm: $('account-algorithm').value,
    });
  });

  // Tab 切换
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // QR 拖拽上传
  const dropZone = $('qr-drop-zone');
  dropZone.addEventListener('click', () => $('qr-file-input').click());
  dropZone.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') $('qr-file-input').click(); });
  dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('drag-over'); });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
  dropZone.addEventListener('drop', async e => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
    const file = e.dataTransfer.files[0];
    if (file) await processQrFile(file);
  });
  $('qr-file-input').addEventListener('change', async e => {
    const file = e.target.files[0];
    if (file) await processQrFile(file);
    e.target.value = '';
  });

  async function processQrFile(file) {
    const resultEl = $('qr-result');
    resultEl.className = 'qr-result';
    resultEl.textContent = '识别中…';
    show(resultEl);
    try {
      const data = await scanQrFromImage(file);
      handleQrData(data, 'qr');
    } catch (e) {
      resultEl.className = 'qr-result error';
      resultEl.textContent = '✗ ' + e.message;
    }
  }

  // 摄像头
  $('start-camera-btn').addEventListener('click', startCamera);
  $('stop-camera-btn').addEventListener('click', stopCamera);

  // 设置 Modal
  $('settings-btn').addEventListener('click', () => show('settings-modal'));
  $('settings-modal-close').addEventListener('click', () => hide('settings-modal'));

  // 导出备份
  $('export-btn').addEventListener('click', exportBackup);

  // 导入备份
  $('import-select-btn').addEventListener('click', () => $('import-file').click());
  $('import-file').addEventListener('change', e => {
    const file = e.target.files[0];
    if (!file) return;
    state.importFile = file;
    $('import-filename').textContent = file.name;
    show('import-password-group');
    show('import-confirm-btn');
    e.target.value = '';
  });
  $('import-confirm-btn').addEventListener('click', () => {
    if (!state.importFile) { toast('请先选择备份文件', 'error'); return; }
    const pw = $('import-password').value;
    if (!pw) { toast('请输入备份文件的主密码', 'error'); return; }
    importBackup(state.importFile, pw);
  });

  // 修改密码
  $('change-password-form').addEventListener('submit', e => {
    e.preventDefault();
    handleChangePassword($('old-password').value, $('new-password').value, $('confirm-new-password').value);
  });

  // 清除数据
  $('clear-vault-btn').addEventListener('click', handleClearVault);

  // 编辑 Modal
  $('edit-modal-close').addEventListener('click', () => hide('edit-modal'));
  $('edit-cancel').addEventListener('click', () => hide('edit-modal'));
  $('edit-form').addEventListener('submit', e => {
    e.preventDefault();
    handleEditSave($('edit-account-id').value, $('edit-name').value, $('edit-issuer').value);
  });

  // 搜索
  $('search-input').addEventListener('input', e => handleSearch(e.target.value));
  $('search-clear').addEventListener('click', () => {
    $('search-input').value = '';
    handleSearch('');
    $('search-input').focus();
  });

  // 确认对话框
  $('confirm-ok').addEventListener('click', () => {
    hide('confirm-overlay');
    if (state.confirmResolve) { state.confirmResolve(true); state.confirmResolve = null; }
  });
  $('confirm-cancel').addEventListener('click', () => {
    hide('confirm-overlay');
    if (state.confirmResolve) { state.confirmResolve(false); state.confirmResolve = null; }
  });

  // 点击遮罩关闭 Modal
  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    overlay.addEventListener('click', e => {
      if (e.target === overlay) {
        if (overlay.id === 'confirm-overlay') return;
        overlay.classList.add('hidden');
        if (overlay.id === 'add-modal') { stopCamera(); state.pendingQrData = null; }
      }
    });
  });

  // ESC 关闭
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal-overlay:not(.hidden)').forEach(m => {
        if (m.id !== 'confirm-overlay') { m.classList.add('hidden'); stopCamera(); }
      });
    }
  });

  // 快速生码工具（锁屏页）
  startQuickTool();

  // 手动添加密钥实时预览
  startSecretPreview();

  // 打开添加 Modal 时清空预览状态
  const origOpenAdd = openAddModal;

  // 启动
  init();
});
