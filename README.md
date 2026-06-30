<div align="center">

<img src="icon.svg" width="80" height="80" alt="2FA Vault Logo" />

# 2FA Vault · 本地加密验证�?

**零知�?· AES-256-GCM · 纯前�?· 离线可用**

[🌐 在线体验](https://cholery.github.io/2fa-vault/) · [📖 使用说明](#-使用说明) · [🔐 安全架构](#-安全架构zero-knowledge)

[![GitHub Stars](https://img.shields.io/github/stars/cholery/2fa-vault?style=flat-square&color=58a6ff)](https://github.com/cholery/2fa-vault)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![PWA Ready](https://img.shields.io/badge/PWA-Ready-blueviolet?style=flat-square)](https://web.dev/progressive-web-apps/)

</div>

---

## �?特性一�?

| 功能 | 说明 |
|------|------|
| 🔐 **AES-256-GCM 本地加密** | 所有密钥用主密码加密后才存入浏览器，明文永不落�?|
| 🕐 **实时 TOTP 验证�?* | 符合 RFC 6238�?/8位，30s/60s 均支持，精准倒计�?|
| 📷 **二维码扫�?* | 支持拖拽/上传截图 + 调用电脑摄像头实时扫�?|
| 💾 **加密备份还原** | 导出加密 JSON，换电脑一键导入，密码验证后解�?|
| 🌙 **深色/浅色模式** | 自动跟随系统，手动切换，状态持久化 |
| 📱 **PWA · 离线可用** | 一键安装到桌面，完全离线使用，无需任何网络 |
| 🚫 **零服务器** | GitHub Pages 仅托管静态文件，无后端，无数据库 |

---

## 🔐 安全架构（Zero-Knowledge�?

```
用户主密�?
    �?
    ├── PBKDF2-SHA256 (310,000 次迭�?  ──�?验证哈希（只用于验证密码�?
    �?        �?
    �?     随机 Salt (128-bit)
    �?
    └── AES-256-GCM 密钥  ──�?加密所�?2FA 密钥
              �?
           随机 IV (96-bit，每次加密重新生�?
              �?
              �?
    ┌─────────────────────────────────────�?
    �? localStorage["2fa_vault_v1"]       �?
    �? {                                  �?
    �?   salt: "<base64>",                �?
    �?   verifySalt: "<base64>",          �?
    �?   verifyHash: "<base64>",          �?
    �?   data: "<IV + AES-GCM 密文>"     �?
    �? }                                  �?
    └─────────────────────────────────────�?
```

### 关键设计决策

- **主密码零存储**：主密码本身从不写入任何存储，仅存于内存中用于派生密�?
- **310,000 PBKDF2 迭代**：符�?NIST SP 800-132 建议�?2023 年标准，暴力破解极其困难
- **AES-256-GCM**：经过认证的加密（AEAD），可同时防止数据篡改和窃取
- **随机 Salt + IV**：每次加密生成全新随机值，防止重放攻击
- **零网络请�?*：页面加载完成后，所有操作均在浏览器内完成，无任何外部请�?

---

## 🚀 快速开�?

### 在线使用
直接访问 [GitHub Pages 链接](https://cholery.github.io/2fa-vault/)，无需安装�?

### 本地运行
```bash
git clone https://github.com/cholery/2fa-vault.git
cd 2fa-vault
# 用任意静态服务器打开（需�?HTTPS 才能使用摄像头）
npx serve .
# �?
python -m http.server 8080
```

### 安装为桌�?PWA
访问页面后，浏览器地址栏会显示安装图标，点击即可安装到桌面，支持完全离线使用�?

---

## 📖 使用说明

### 1. 首次设置
打开页面后，设置一�?*主密�?*（至�?8 位，建议包含大小写字母和数字）。主密码用于派生加密密钥�?*请务必记住，无法找回**�?

### 2. 添加 2FA 账号
- **手动输入**：填写账号名�?+ Base32 密钥（通常由服务商提供�?
- **上传二维�?*：将网站给的 2FA 二维码截图拖拽到上传区，自动识别
- **摄像头扫�?*：开启摄像头，将二维码对准扫描框，自动识别并添加

### 3. 使用验证�?
每个账号卡片显示 6 位验证码 + 倒计时进度条，点击验证码旁边的复制按钮一键复制�?

### 4. 备份与恢�?
- **导出**：点击设�?�?导出备份，下�?`.json` 文件到安全位�?
- **恢复**：点击设�?�?导入备份，选择文件并输入备份时的主密码

---

## �?支持项目

如果这个工具对你有帮助，欢迎请作者喝杯咖�?😊

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/cholery)

---

<div align="center">

---

# 2FA Vault · Local Encrypted Authenticator

**Zero-Knowledge · AES-256-GCM · Pure Frontend · Works Offline**

</div>

## �?Features

| Feature | Description |
|---------|-------------|
| 🔐 **AES-256-GCM Local Encryption** | All secrets encrypted with master password before storage �?never stored in plaintext |
| 🕐 **Real-time TOTP Codes** | RFC 6238 compliant, supports 6/8 digits, 30s/60s periods with live countdown |
| 📷 **QR Code Scanning** | Drag-and-drop screenshot upload + live webcam scanning |
| 💾 **Encrypted Backup & Restore** | Export encrypted JSON, one-click restore on any device |
| 🌙 **Dark / Light Mode** | Follows system preference, manual toggle, state persisted |
| 📱 **PWA · Offline Ready** | Install to desktop, works completely offline |
| 🚫 **Zero Server** | GitHub Pages serves static files only �?no backend, no database, no tracking |

## 🔐 Security Architecture (Zero-Knowledge)

```
Master Password
    �?
    ├── PBKDF2-SHA256 (310,000 iterations) ──�?Verification hash (password check only)
    �?        �?
    �?     Random Salt (128-bit)
    �?
    └── AES-256-GCM Key ──�?Encrypts all 2FA secrets
              �?
           Random IV (96-bit, regenerated on every write)
              �?
              �?
    localStorage["2fa_vault_v1"] �?stays in YOUR browser only
```

### Key Security Principles

- **Master password never stored**: Only used in-memory to derive the encryption key
- **310,000 PBKDF2 iterations**: Following NIST SP 800-132 2023 recommendations
- **AES-256-GCM (AEAD)**: Authenticated encryption prevents both tampering and eavesdropping
- **Random Salt + IV**: Fresh random values per encryption operation
- **Zero network calls**: After page load, all operations run inside the browser with no external requests

## 🚀 Quick Start

```bash
git clone https://github.com/cholery/2fa-vault.git
cd 2fa-vault
npx serve .
```

Or visit the live demo: [GitHub Pages](https://cholery.github.io/2fa-vault/)

---

## 📄 License

MIT © 2024 �?Free to use, fork, and self-host.

---

<div align="center">
<sub>Built with ❤️ · Pure HTML/CSS/JS · No frameworks · No build tools · No tracking</sub>
</div>
