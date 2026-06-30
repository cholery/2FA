/* ============================================================
   2FA Vault — 简洁版
   顶部：粘贴密钥 → 立即显示验证码
   底部：可选隐私账号管理（AES-256 加密）
   多语言：中文 / English
   ============================================================ */
'use strict';

// ============================================================
// 多语言
// ============================================================
const LANGS = {
  zh: {
    title:'2FA Vault',secretLabel:'* 2FA Secret',generateBtn:'Submit',
    codeLabel:'* 2FA Code',codePlaceholder:'6位验证码 / 6-digit code',
    validCode:'验证码有效',copyBtn:'Copy',
    privacyTitle:'隐私账号管理',
    introTitle:'🔒 什么是隐私账号管理？',
    step1Title:'设置主密码',step1Desc:'创建一个只有您知道的主密码，用于加密存储所有 2FA 密钥',
    step2Title:'添加账号',step2Desc:'输入账号名称和密钥，数据用 AES-256 加密后保存在本机浏览器，不上传任何服务器',
    step3Title:'随时查看',step3Desc:'下次打开页面输入主密码解锁，所有账号验证码实时显示，无需重复输入密钥',
    step4Title:'零知识安全',step4Desc:'主密码从不上传，数据永不离开您的设备，完全离线可用',
    setupTitle:'首次使用 · 设置主密码',setupDesc:'主密码用于加密您的 2FA 密钥，请务必牢记，无法找回',
    unlockTitle:'解锁保险库',unlockDesc:'输入主密码解锁，查看和管理已保存的 2FA 账号',
    passwordLabel:'主密码',confirmLabel:'确认密码',
    createVaultBtn:'创建加密保险库',unlockBtn:'解锁',
    alreadyHave:'已有保险库？',unlockLink:'点此解锁',
    wrongPw:'密码错误，请重试',resetLink:'重置保险库（清除所有数据）',
    encBadge:'AES-256 加密',
    addAccountBtn:'添加账号',exportBtn:'导出备份',importBtn:'导入备份',lockBtn:'锁定',
    addAccountTitle:'添加新账号',accountNameLabel:'账号名称 *',issuerLabel:'服务商（可选）',
    secretLabel2:'密钥 (Secret Key) *',previewLabel:'预览：',
    cancelBtn:'取消',saveBtn:'保存账号',confirmBtn:'确认',
    importPwTitle:'备份文件主密码',importPwDesc:'此备份已加密，请输入备份时使用的主密码（无加密则留空）',
    vaultEmpty:'还没有保存任何账号，点击"添加账号"开始',
    footerNote:'数据仅保存在本机浏览器 · 完全离线 · 不收集任何信息',
    coffeeBtn:'请我喝杯咖啡',
    copied:'已复制',invalidKey:'密钥格式无效',genFailed:'生成失败：',
    saved:'已保存',deleted:'已删除',lockTip:'已锁定',
    exportOk:'备份已下载',importOk:'导入成功',importFail:'导入失败：',
    pwMismatch:'两次密码不一致',pwShort:'密码至少 8 位',
    encEnabled:'加密保护已开启 🔐',encDisabled:'加密已关闭',
    confirmDelete:'确认删除',confirmDeleteMsg:'确定删除这个账号？',
    confirmReset:'重置保险库',confirmResetMsg:'这将永久删除所有数据，无法恢复！',
    pwChanged:'密码已更新',
  },
  en: {
    title:'2FA Vault',secretLabel:'* 2FA Secret',generateBtn:'Submit',
    codeLabel:'* 2FA Code',codePlaceholder:'6-digit code',
    validCode:'Code Valid',copyBtn:'Copy',
    privacyTitle:'Privacy Account Manager',
    introTitle:'🔒 What is Privacy Account Manager?',
    step1Title:'Set Master Password',step1Desc:'Create a master password only you know, used to encrypt all your 2FA secrets.',
    step2Title:'Add Accounts',step2Desc:'Enter account name and secret key. Data is AES-256 encrypted and stored locally — never sent to any server.',
    step3Title:'Access Anytime',step3Desc:'Next time, enter your master password to unlock. All codes are shown in real time — no need to re-enter keys.',
    step4Title:'Zero-Knowledge Security',step4Desc:'Your master password is never uploaded. Data never leaves your device. Works fully offline.',
    setupTitle:'First Time · Set Master Password',setupDesc:'Master password encrypts your 2FA secrets. Please memorize it — it cannot be recovered.',
    unlockTitle:'Unlock Vault',unlockDesc:'Enter master password to unlock and manage your saved 2FA accounts.',
    passwordLabel:'Master Password',confirmLabel:'Confirm Password',
    createVaultBtn:'Create Encrypted Vault',unlockBtn:'Unlock',
    alreadyHave:'Already have a vault?',unlockLink:'Unlock here',
    wrongPw:'Wrong password, please try again',resetLink:'Reset vault (delete all data)',
    encBadge:'AES-256 Encrypted',
    addAccountBtn:'Add Account',exportBtn:'Export Backup',importBtn:'Import Backup',lockBtn:'Lock',
    addAccountTitle:'Add New Account',accountNameLabel:'Account Name *',issuerLabel:'Issuer (optional)',
    secretLabel2:'Secret Key *',previewLabel:'Preview: ',
    cancelBtn:'Cancel',saveBtn:'Save Account',confirmBtn:'Confirm',
    importPwTitle:'Backup Password',importPwDesc:'This backup is encrypted. Enter the master password used when exporting (leave blank if unencrypted).',
    vaultEmpty:'No accounts saved yet. Click "Add Account" to get started.',
    footerNote:'Data stored locally only · Fully offline · No data collection',
    coffeeBtn:'Buy Me a Coffee',
    copied:'Copied!',invalidKey:'Invalid secret key format',genFailed:'Generation failed: ',
    saved:'Saved',deleted:'Deleted',lockTip:'Locked',
    exportOk:'Backup downloaded',importOk:'Import successful',importFail:'Import failed: ',
    pwMismatch:'Passwords do not match',pwShort:'Password must be at least 8 characters',
    encEnabled:'Encryption enabled 🔐',encDisabled:'Encryption disabled',
    confirmDelete:'Confirm Delete',confirmDeleteMsg:'Delete this account permanently?',
    confirmReset:'Reset Vault',confirmResetMsg:'This will permanently delete all data. Cannot be undone!',
    pwChanged:'Password updated',
  },
  vi: {
    title:'2FA Vault',secretLabel:'* Khóa bí mật 2FA',generateBtn:'Tạo mã',
    codeLabel:'* Mã 2FA',codePlaceholder:'Mã 6 chữ số',
    validCode:'Mã hợp lệ',copyBtn:'Sao chép',
    privacyTitle:'Quản lý tài khoản riêng tư',
    introTitle:'🔒 Quản lý tài khoản riêng tư là gì?',
    step1Title:'Đặt mật khẩu chính',step1Desc:'Tạo mật khẩu chính chỉ bạn biết, dùng để mã hóa toàn bộ khóa 2FA của bạn.',
    step2Title:'Thêm tài khoản',step2Desc:'Nhập tên tài khoản và khóa bí mật. Dữ liệu được mã hóa AES-256 và lưu cục bộ — không gửi lên máy chủ nào.',
    step3Title:'Xem bất cứ lúc nào',step3Desc:'Lần sau mở trang, nhập mật khẩu chính để mở khóa. Tất cả mã hiển thị thời gian thực, không cần nhập lại khóa.',
    step4Title:'Bảo mật không kiến thức',step4Desc:'Mật khẩu chính không bao giờ được tải lên. Dữ liệu không rời khỏi thiết bị của bạn. Hoạt động hoàn toàn ngoại tuyến.',
    setupTitle:'Lần đầu sử dụng · Đặt mật khẩu chính',setupDesc:'Mật khẩu chính mã hóa khóa 2FA của bạn. Hãy ghi nhớ — không thể khôi phục.',
    unlockTitle:'Mở khóa kho',unlockDesc:'Nhập mật khẩu chính để mở khóa và quản lý tài khoản 2FA đã lưu.',
    passwordLabel:'Mật khẩu chính',confirmLabel:'Xác nhận mật khẩu',
    createVaultBtn:'Tạo kho mã hóa',unlockBtn:'Mở khóa',
    alreadyHave:'Đã có kho?',unlockLink:'Mở khóa tại đây',
    wrongPw:'Sai mật khẩu, vui lòng thử lại',resetLink:'Đặt lại kho (xóa toàn bộ dữ liệu)',
    encBadge:'Mã hóa AES-256',
    addAccountBtn:'Thêm tài khoản',exportBtn:'Xuất bản sao lưu',importBtn:'Nhập bản sao lưu',lockBtn:'Khóa',
    addAccountTitle:'Thêm tài khoản mới',accountNameLabel:'Tên tài khoản *',issuerLabel:'Nhà cung cấp (tùy chọn)',
    secretLabel2:'Khóa bí mật *',previewLabel:'Xem trước: ',
    cancelBtn:'Hủy',saveBtn:'Lưu tài khoản',confirmBtn:'Xác nhận',
    importPwTitle:'Mật khẩu tệp sao lưu',importPwDesc:'Bản sao lưu này đã được mã hóa. Nhập mật khẩu chính khi xuất (để trống nếu không mã hóa).',
    vaultEmpty:'Chưa có tài khoản nào. Nhấn "Thêm tài khoản" để bắt đầu.',
    footerNote:'Dữ liệu chỉ lưu trên trình duyệt · Hoàn toàn ngoại tuyến · Không thu thập dữ liệu',
    coffeeBtn:'Mời tôi một ly cà phê',
    copied:'Đã sao chép!',invalidKey:'Định dạng khóa không hợp lệ',genFailed:'Tạo mã thất bại: ',
    saved:'Đã lưu',deleted:'Đã xóa',lockTip:'Đã khóa',
    exportOk:'Đã tải xuống bản sao lưu',importOk:'Nhập thành công',importFail:'Nhập thất bại: ',
    pwMismatch:'Hai mật khẩu không khớp',pwShort:'Mật khẩu phải có ít nhất 8 ký tự',
    encEnabled:'Đã bật mã hóa 🔐',encDisabled:'Đã tắt mã hóa',
    confirmDelete:'Xác nhận xóa',confirmDeleteMsg:'Xóa vĩnh viễn tài khoản này?',
    confirmReset:'Đặt lại kho',confirmResetMsg:'Thao tác này sẽ xóa vĩnh viễn toàn bộ dữ liệu. Không thể hoàn tác!',
    pwChanged:'Đã cập nhật mật khẩu',
  }
};

let lang = 'zh';
const t = k => LANGS[lang][k] || LANGS.zh[k] || k;

function applyLang(l) {
  lang = l;
  document.querySelectorAll('[data-lang]').forEach(b => b.classList.toggle('active', b.dataset.lang === l));
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.dataset.i18n;
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') el.placeholder = t(key);
    else el.textContent = t(key);
  });
  document.documentElement.lang = l === 'zh' ? 'zh-CN' : l === 'vi' ? 'vi' : 'en';
}

// ============================================================
// 常量 & 状态
// ============================================================
const CRYPTO_KEY   = '2fa_vault_encrypted';
const STORAGE_KEY  = '2fa_vault_accounts';
const SETTINGS_KEY = '2fa_vault_settings';
const PBKDF2_ITER  = 310000;
const RING_CIRC    = 113.1; // 2π×18

const COLORS = ['#3b82f6','#10b981','#f59e0b','#ef4444','#8b5cf6','#06b6d4','#f97316','#84cc16'];

let state = {
  lang: 'zh', theme: 'light',
  mainCode: '', mainSecret: '',
  mainTickId: null, previewTickId: null, vaultTickId: null,
  isUnlocked: false, masterKey: null,
  accounts: [],
  confirmResolve: null, importPendingFile: null,
};

const $ = id => document.getElementById(id);
const show = el => { if (typeof el==='string') el=$(el); el?.classList.remove('hidden'); };
const hide = el => { if (typeof el==='string') el=$(el); el?.classList.add('hidden'); };
const generateId = () => Date.now().toString(36)+Math.random().toString(36).slice(2,7);
const escHtml = s => { const d=document.createElement('div'); d.appendChild(document.createTextNode(s)); return d.innerHTML; };
const b64enc = b => btoa(String.fromCharCode(...b));
const b64dec = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const getColor = id => { let h=0; for(const c of id) h=(h*31+c.charCodeAt(0))|0; return COLORS[Math.abs(h)%COLORS.length]; };
const loadSettings = () => { try{return JSON.parse(localStorage.getItem(SETTINGS_KEY)||'{}');}catch{return{};} };
const saveSettings = o => localStorage.setItem(SETTINGS_KEY, JSON.stringify({...loadSettings(),...o}));

// ============================================================
// BASE32 & TOTP
// ============================================================
function base32Decode(s) {
  const a='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const c=s.toUpperCase().replace(/\s|=/g,'');
  let bits=0,val=0,i=0; const out=new Uint8Array(Math.ceil(c.length*5/8));
  for(const ch of c){const idx=a.indexOf(ch);if(idx<0)throw new Error(`invalid char: ${ch}`);val=(val<<5)|idx;bits+=5;if(bits>=8){out[i++]=(val>>>(bits-8))&0xff;bits-=8;}}
  return out.slice(0,i);
}
async function totp(secret,digits=6,period=30,algo='SHA-1'){
  const key=base32Decode(secret.replace(/\s/g,''));
  const counter=Math.floor(Date.now()/1000/period);
  const buf=new ArrayBuffer(8); new DataView(buf).setUint32(4,counter>>>0,false);
  const ck=await crypto.subtle.importKey('raw',key,{name:'HMAC',hash:algo},false,['sign']);
  const sig=new Uint8Array(await crypto.subtle.sign('HMAC',ck,buf));
  const off=sig[sig.length-1]&0xf;
  const code=(((sig[off]&0x7f)<<24)|((sig[off+1]&0xff)<<16)|((sig[off+2]&0xff)<<8)|(sig[off+3]&0xff))%(10**digits);
  return code.toString().padStart(digits,'0');
}
const cd = (p=30) => p-(Math.floor(Date.now()/1000)%p);
const fmt = c => c.length===6?`${c.slice(0,3)} ${c.slice(3)}`:`${c.slice(0,4)} ${c.slice(4)}`;

// ============================================================
// 加密
// ============================================================
async function deriveKey(pw,salt){
  const r=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:PBKDF2_ITER,hash:'SHA-256'},r,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function encData(data,key){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(data)));
  const r=new Uint8Array(12+ct.byteLength); r.set(iv); r.set(new Uint8Array(ct),12); return b64enc(r);
}
async function decData(b64,key){
  const buf=b64dec(b64);
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:buf.slice(0,12)},key,buf.slice(12));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function hashPw(pw,salt){
  const km=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:PBKDF2_ITER,hash:'SHA-256'},km,256);
  return b64enc(new Uint8Array(bits));
}

// ============================================================
// Toast
// ============================================================
let toastTimer=null;
function showToast(msg,dur=2200){
  const el=$('toast'); el.textContent=msg; show(el);
  if(toastTimer) clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>hide(el),dur);
}

// ============================================================
// 确认对话框
// ============================================================
const confirm=(title,msg)=>new Promise(res=>{
  $('confirm-title').textContent=title; $('confirm-msg').textContent=msg;
  show('confirm-overlay'); state.confirmResolve=res;
});

// ============================================================
// 主题
// ============================================================
function applyTheme(th){
  document.documentElement.setAttribute('data-theme',th); state.theme=th;
  const m=document.querySelector('.icon-moon'),s=document.querySelector('.icon-sun');
  th==='dark'?(show(m),hide(s)):(hide(m),show(s));
  saveSettings({theme:th});
}

// ============================================================
// 主工具：生成验证码
// ============================================================
async function handleGenerate(){
  const secret=$('secret-input').value.trim();
  if(!secret){showToast(t('invalidKey'));return;}
  try{
    const code=await totp(secret);
    state.mainCode=code; state.mainSecret=secret;
    showCode(code); startMainTick(secret);
  }catch(e){showToast(t('genFailed')+e.message);}
}

function showCode(code){
  const rem=cd();
  $('code-display').textContent=fmt(code);
  $('ring-sec').textContent=rem;
  updateRing(rem,30);
  updateStatusText(rem);
  hide('code-placeholder'); show('code-result');
}

function updateRing(rem,period=30){
  const pct=rem/period;
  const offset=RING_CIRC*(1-pct);
  const ring=$('ring-progress');
  ring.style.strokeDashoffset=offset;
  ring.style.stroke=rem<=5?'var(--red)':'var(--accent)';
  $('ring-sec').style.color=rem<=5?'var(--red)':'var(--accent)';
}

function updateStatusText(rem){
  $('status-timer').textContent=`· ${rem}s ${lang==='zh'?'后刷新':'left'}`;
  const dot=$('status-dot');
  dot.style.background=rem<=5?'var(--red)':'var(--green)';
}

function startMainTick(secret){
  if(state.mainTickId) clearInterval(state.mainTickId);
  state.mainTickId=setInterval(async()=>{
    const rem=cd();
    $('ring-sec').textContent=rem;
    updateRing(rem,30);
    updateStatusText(rem);
    if(rem===30){
      try{
        const c=await totp(secret);
        state.mainCode=c;
        $('code-display').textContent=fmt(c);
        $('copy-btn').dataset.code=c;
      }catch{}
    }
  },1000);
}

// ============================================================
// 复制
// ============================================================
async function handleCopy(btn,code){
  if(!code){showToast(t('invalidKey'));return;}
  try{
    await navigator.clipboard.writeText(code);
    btn.classList.add('copied');
    const orig=btn.innerHTML;
    btn.innerHTML=`<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>${btn.dataset.copyLabel||t('copied')}`;
    setTimeout(()=>{btn.classList.remove('copied');btn.innerHTML=orig;},2000);
    showToast(t('copied'));
  }catch{showToast('Copy failed');}
}

// ============================================================
// 密码强度
// ============================================================
function updatePwStrength(pw,barId){
  const bar=$(barId); if(!bar) return;
  let s=0;
  if(pw.length>=8)s++;if(pw.length>=12)s++;
  if(/[A-Z]/.test(pw))s++;if(/[a-z]/.test(pw))s++;
  if(/[0-9]/.test(pw))s++;if(/[^A-Za-z0-9]/.test(pw))s++;
  bar.style.setProperty('--sw',Math.round(s/6*100)+'%');
  bar.style.setProperty('--sc',s<=1?'var(--red)':s<=3?'var(--orange)':'var(--green)');
}

// ============================================================
// 隐私区：折叠
// ============================================================
function togglePrivacy(){
  const panel=$('privacy-panel'), btn=$('privacy-toggle');
  const open=panel.style.display!=='none';
  panel.style.display=open?'none':'flex';
  panel.style.flexDirection='column';
  panel.style.gap='16px';
  btn.setAttribute('aria-expanded',String(!open));
}

// ============================================================
// 保险库初始化
// ============================================================
function initVaultUI(){
  const s=loadSettings();
  const hasVault=!!localStorage.getItem(CRYPTO_KEY);
  if(hasVault){
    hide('setup-card'); show('unlock-card');
  } else {
    show('setup-card'); hide('unlock-card');
  }
}

// ============================================================
// 设置主密码
// ============================================================
async function handleSetup(pw,pw2){
  hide('setup-error');
  if(pw!==pw2){$('setup-error').textContent=t('pwMismatch');show('setup-error');return;}
  if(pw.length<8){$('setup-error').textContent=t('pwShort');show('setup-error');return;}
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const vs=crypto.getRandomValues(new Uint8Array(16));
  const key=await deriveKey(pw,salt);
  const vh=await hashPw(pw,vs);
  state.masterKey=key; state.isUnlocked=true; state.accounts=[];
  localStorage.setItem(CRYPTO_KEY,JSON.stringify({salt:b64enc(salt),verifySalt:b64enc(vs),verifyHash:vh,data:await encData([],key)}));
  saveSettings({encrypted:true});
  showToast(t('encEnabled'));
  enterVault();
}

// ============================================================
// 解锁
// ============================================================
async function handleUnlock(pw){
  hide('unlock-error');
  try{
    const raw=JSON.parse(localStorage.getItem(CRYPTO_KEY)||'{}');
    if(!raw.verifyHash) throw 0;
    if(await hashPw(pw,b64dec(raw.verifySalt))!==raw.verifyHash) throw 0;
    const key=await deriveKey(pw,b64dec(raw.salt));
    state.masterKey=key; state.isUnlocked=true;
    state.accounts=await decData(raw.data,key);
    enterVault();
  }catch{show('unlock-error');}
}

// ============================================================
// 进入保险库
// ============================================================
function enterVault(){
  hide('auth-area'); show('vault-area');
  renderVaultAccounts();
  startVaultTick();
}

function lockVault(){
  state.isUnlocked=false; state.masterKey=null; state.accounts=[];
  if(state.vaultTickId){clearInterval(state.vaultTickId);state.vaultTickId=null;}
  show('auth-area'); hide('vault-area');
  initVaultUI();
  showToast(t('lockTip'));
}

// ============================================================
// 持久化
// ============================================================
async function persist(){
  if(state.isUnlocked&&state.masterKey){
    const raw=JSON.parse(localStorage.getItem(CRYPTO_KEY)||'{}');
    raw.data=await encData(state.accounts,state.masterKey);
    localStorage.setItem(CRYPTO_KEY,JSON.stringify(raw));
  }
}

// ============================================================
// 渲染账号
// ============================================================
async function renderVaultAccounts(){
  const container=$('vault-accounts'), empty=$('vault-empty');
  container.innerHTML='';
  if(!state.accounts.length){show(empty);return;}
  hide(empty);
  for(const a of state.accounts){
    const item=await makeVaultItem(a);
    container.appendChild(item);
  }
}

async function makeVaultItem(acct){
  const color=getColor(acct.id);
  const rem=cd(acct.period||30);
  const pct=(rem/(acct.period||30))*100;
  const exp=rem<=5;
  let code='------';
  try{code=await totp(acct.secret,acct.digits,acct.period,acct.algorithm);}catch{}

  const div=document.createElement('div');
  div.className='vault-item'; div.dataset.id=acct.id;
  div.innerHTML=`
    <div class="vault-item-color" style="background:${color}"></div>
    <div class="vault-item-info">
      ${acct.issuer?`<div class="vault-item-issuer">${escHtml(acct.issuer)}</div>`:''}
      <div class="vault-item-name">${escHtml(acct.name)}</div>
    </div>
    <span class="vault-item-code mono ${exp?'exp':''}" id="vc-${acct.id}" style="color:${exp?'var(--red)':color}">${fmt(code)}</span>
    <div class="vault-item-bar-wrap">
      <div class="vault-item-bar-track">
        <div class="vault-item-bar-fill" id="vb-${acct.id}" style="width:${pct}%;background:${exp?'var(--red)':color}"></div>
      </div>
    </div>
    <span class="vault-item-timer mono ${exp?'exp':''}" id="vt-${acct.id}">${rem}s</span>
    <button class="vault-copy-btn" data-code="${code}" title="${t('copyBtn')}">
      <svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
    </button>
    <button class="vault-del-btn" title="${t('deleted')}">
      <svg viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
    </button>`;

  div.querySelector('.vault-copy-btn').addEventListener('click',e=>{
    handleCopy(e.currentTarget,e.currentTarget.dataset.code);
  });
  div.querySelector('.vault-del-btn').addEventListener('click',()=>handleVaultDelete(acct.id));
  return div;
}

// ============================================================
// 保险库 Tick
// ============================================================
function startVaultTick(){
  if(state.vaultTickId) clearInterval(state.vaultTickId);
  state.vaultTickId=setInterval(async()=>{
    for(const acct of state.accounts){
      const rem=cd(acct.period||30);
      const pct=(rem/(acct.period||30))*100;
      const exp=rem<=5;
      const color=getColor(acct.id);
      const ce=$(`vc-${acct.id}`),be=$(`vb-${acct.id}`),te=$(`vt-${acct.id}`);
      if(!ce) continue;
      te.textContent=rem+'s'; te.classList.toggle('exp',exp);
      be.style.width=pct+'%'; be.style.background=exp?'var(--red)':color;
      ce.classList.toggle('exp',exp); ce.style.color=exp?'var(--red)':color;
      if(rem===(acct.period||30)){
        try{
          const c=await totp(acct.secret,acct.digits,acct.period,acct.algorithm);
          ce.textContent=fmt(c);
          const cb=document.querySelector(`[data-id="${acct.id}"] .vault-copy-btn`);
          if(cb) cb.dataset.code=c;
        }catch{}
      }
    }
  },1000);
}

// ============================================================
// 删除账号
// ============================================================
async function handleVaultDelete(id){
  const a=state.accounts.find(x=>x.id===id); if(!a) return;
  if(!await confirm(t('confirmDelete'),t('confirmDeleteMsg'))) return;
  state.accounts=state.accounts.filter(x=>x.id!==id);
  await persist(); await renderVaultAccounts();
  showToast(t('deleted'));
}

// ============================================================
// 添加账号
// ============================================================
function toggleAddForm(show_){
  show_?show('add-account-form'):hide('add-account-form');
  if(show_) setTimeout(()=>$('add-name').focus(),50);
}

async function handleAddAccount(){
  const name=$('add-name').value.trim(), issuer=$('add-issuer').value.trim(), secret=$('add-secret').value.replace(/\s/g,'').toUpperCase();
  if(!name||!secret){showToast(t('invalidKey'));return;}
  try{base32Decode(secret);}catch{showToast(t('invalidKey'));return;}
  try{await totp(secret);}catch(e){showToast(t('genFailed')+e.message);return;}
  const acct={id:generateId(),name,issuer,secret,digits:6,period:30,algorithm:'SHA-1',addedAt:Date.now()};
  state.accounts.unshift(acct);
  await persist(); await renderVaultAccounts();
  toggleAddForm(false);
  $('add-name').value=''; $('add-issuer').value=''; $('add-secret').value='';
  hide('add-preview');
  showToast(t('saved'));
}

// ============================================================
// 添加表单密钥预览
// ============================================================
function initAddPreview(){
  const input=$('add-secret'), preview=$('add-preview');
  const codeEl=$('add-preview-code'), timerEl=$('add-preview-timer');
  let ptId=null;
  const stop=()=>{if(ptId){clearInterval(ptId);ptId=null;}};
  async function update(){
    const s=input.value.replace(/\s/g,'').toUpperCase();
    if(s.length<8){hide(preview);stop();return;}
    try{
      const c=await totp(s), rem=cd();
      codeEl.textContent=fmt(c); timerEl.textContent=rem+'s';
      show(preview);
      if(!ptId) ptId=setInterval(async()=>{
        const s2=input.value.replace(/\s/g,'').toUpperCase();
        if(s2.length<8){stop();return;}
        try{const c2=await totp(s2),r2=cd();codeEl.textContent=fmt(c2);timerEl.textContent=r2+'s';}catch{}
      },1000);
    }catch{hide(preview);stop();}
  }
  input.addEventListener('input',update);
  input.addEventListener('paste',()=>setTimeout(update,10));
  $('add-cancel-btn').addEventListener('click',()=>{stop();toggleAddForm(false);});
}

// ============================================================
// 导出备份
// ============================================================
async function exportBackup(){
  const raw=JSON.parse(localStorage.getItem(CRYPTO_KEY)||'{}');
  const payload={version:2,exportedAt:new Date().toISOString(),app:'2FA Vault',encrypted:true,...raw};
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:'application/json'}));
  a.download=`2fa-backup-${new Date().toISOString().slice(0,10)}.json`;
  a.click(); showToast(t('exportOk'));
}

// ============================================================
// 导入备份
// ============================================================
async function importBackup(file,pw){
  try{
    const payload=JSON.parse(await file.text());
    let imported=[];
    if(payload.encrypted||payload.verifyHash){
      if(!pw) throw new Error(t('wrongPw'));
      if(await hashPw(pw,b64dec(payload.verifySalt))!==payload.verifyHash) throw new Error(t('wrongPw'));
      imported=await decData(payload.data,await deriveKey(pw,b64dec(payload.salt)));
    } else { imported=payload.accounts||[]; }
    let added=0;
    for(const a of imported){if(!state.accounts.some(x=>x.secret===a.secret&&x.issuer===a.issuer)){state.accounts.push(a);added++;}}
    await persist(); await renderVaultAccounts();
    showToast(`${t('importOk')} +${added}`);
  }catch(e){showToast(t('importFail')+e.message);}
}

// ============================================================
// 初始化
// ============================================================
function init(){
  const s=loadSettings();
  lang=s.lang||'zh';
  applyTheme(s.theme||'light');
  applyLang(lang);

  if('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(()=>{});
}

// ============================================================
// 事件绑定
// ============================================================
document.addEventListener('DOMContentLoaded',()=>{

  // 语言
  document.querySelectorAll('[data-lang]').forEach(b=>b.addEventListener('click',()=>{
    lang=b.dataset.lang; applyLang(lang); saveSettings({lang});
  }));

  // 主题
  $('theme-toggle').addEventListener('click',()=>applyTheme(state.theme==='dark'?'light':'dark'));

  // 显示密码
  document.querySelectorAll('.eye-btn').forEach(btn=>btn.addEventListener('click',()=>{
    const el=$(btn.dataset.target); if(el) el.type=el.type==='password'?'text':'password';
  }));

  // 密钥输入：实时生成（输入 tab/enter 或粘贴后自动）
  $('secret-input').addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();handleGenerate();}});
  $('secret-input').addEventListener('paste',()=>setTimeout(handleGenerate,50));
  $('secret-input').addEventListener('input',()=>{
    const v=$('secret-input').value.replace(/\s/g,'');
    if(v.length>=16) setTimeout(handleGenerate,300);
  });

  // 生成按钮
  $('generate-btn').addEventListener('click',handleGenerate);

  // 复制按钮
  const copyBtn=$('copy-btn');
  copyBtn.dataset.copyLabel=t('copied');
  copyBtn.innerHTML=`<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><span>${t('copyBtn')}</span>`;
  copyBtn.addEventListener('click',()=>handleCopy(copyBtn,state.mainCode));

  // 密码强度
  $('setup-pw').addEventListener('input',e=>updatePwStrength(e.target.value,'pw-strength'));

  // 折叠隐私区
  $('privacy-toggle').addEventListener('click',()=>{togglePrivacy();initVaultUI();});

  // 设置主密码
  $('setup-form').addEventListener('submit',e=>{e.preventDefault();handleSetup($('setup-pw').value,$('setup-pw2').value);});

  // 解锁
  $('unlock-form').addEventListener('submit',e=>{e.preventDefault();handleUnlock($('unlock-pw').value);});

  // 切换设置/解锁
  $('go-unlock-btn').addEventListener('click',()=>{hide('setup-card');show('unlock-card');setTimeout(()=>$('unlock-pw').focus(),50);});

  // 重置
  $('reset-vault-btn').addEventListener('click',async()=>{
    if(await confirm(t('confirmReset'),t('confirmResetMsg'))){localStorage.clear();location.reload();}
  });

  // 锁定
  $('vault-lock-btn').addEventListener('click',lockVault);

  // 添加账号
  $('vault-add-btn').addEventListener('click',()=>toggleAddForm(true));
  $('add-save-btn').addEventListener('click',handleAddAccount);
  initAddPreview();

  // 导出
  $('vault-export-btn').addEventListener('click',exportBackup);

  // 导入
  $('vault-import-btn').addEventListener('click',()=>{
    state.importPendingFile=null;
    $('import-file').click();
  });
  $('import-file').addEventListener('change',e=>{
    const f=e.target.files[0]; if(!f) return;
    state.importPendingFile=f;
    e.target.value='';
    show('import-pw-modal');
    $('import-pw-input').value='';
    setTimeout(()=>$('import-pw-input').focus(),50);
  });
  $('import-pw-ok').addEventListener('click',()=>{
    if(!state.importPendingFile) return;
    importBackup(state.importPendingFile,$('import-pw-input').value);
    hide('import-pw-modal');
  });
  $('import-pw-cancel').addEventListener('click',()=>hide('import-pw-modal'));

  // 确认对话框
  $('confirm-yes').addEventListener('click',()=>{hide('confirm-overlay');if(state.confirmResolve){state.confirmResolve(true);state.confirmResolve=null;}});
  $('confirm-no').addEventListener('click',()=>{hide('confirm-overlay');if(state.confirmResolve){state.confirmResolve(false);state.confirmResolve=null;}});

  // 遮罩关闭迷你弹窗
  ['import-pw-modal','confirm-overlay'].forEach(id=>{
    $(id).addEventListener('click',e=>{if(e.target===$(id))hide(id);});
  });

  // ESC
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape') ['import-pw-modal','confirm-overlay'].forEach(id=>hide(id));
  });

  init();
});
