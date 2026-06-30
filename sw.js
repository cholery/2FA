/* ============================================================
   Service Worker �?2FA Vault PWA
   离线缓存策略：Cache First for static assets
   ============================================================ */

const CACHE_NAME = '2fa-vault-v1.0.0';
const STATIC_ASSETS = [
  '/cholery_2FA/',
  '/cholery_2FA/index.html',
  '/cholery_2FA/style.css',
  '/cholery_2FA/app.js',
  '/cholery_2FA/manifest.json',
  '/cholery_2FA/icon.svg',
  '/cholery_2FA/icons/icon-192.png',
  '/cholery_2FA/icons/icon-512.png',
  'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js',
];

// 安装：预缓存所有静态资�?
self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => {
      return Promise.allSettled(
        STATIC_ASSETS.map(url =>
          cache.add(url).catch(err => console.warn(`[SW] 缓存失败: ${url}`, err))
        )
      );
    }).then(() => self.skipWaiting())
  );
});

// 激活：清除旧缓�?
self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

// 请求拦截：Cache First 策略
self.addEventListener('fetch', event => {
  // 只处�?GET 请求
  if (event.request.method !== 'GET') return;

  // 跳过 chrome-extension 等非 http 请求
  if (!event.request.url.startsWith('http')) return;

  event.respondWith(
    caches.match(event.request).then(cached => {
      if (cached) return cached;

      return fetch(event.request).then(response => {
        // 只缓存成功的响应
        if (!response || response.status !== 200 || response.type === 'error') {
          return response;
        }
        const toCache = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put(event.request, toCache));
        return response;
      }).catch(() => {
        // 离线时返回主�?
        if (event.request.mode === 'navigate') {
          return caches.match('/cholery_2FA/index.html');
        }
      });
    })
  );
});

// 接收消息（如强制更新�?
self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});
