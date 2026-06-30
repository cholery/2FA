/* ============================================================
   Service Worker ?2FA Vault PWA
   ???????Cache First for static assets
   ============================================================ */

const CACHE_NAME = '2fa-vault-v3.1.0';
const STATIC_ASSETS = [
  '/cholery_2FA/',
  '/cholery_2FA/index.html',
  '/cholery_2FA/style.css',
  '/cholery_2FA/app.js',
  '/cholery_2FA/manifest.json',
  '/cholery_2FA/icon.svg',
  '/cholery_2FA/logo.png',
  '/cholery_2FA/icons/icon-192.png',
  '/cholery_2FA/icons/icon-512.png',
  'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js',
];

// ????????????
self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => {
      return Promise.allSettled(
        STATIC_ASSETS.map(url =>
          cache.add(url).catch(err => console.warn(`[SW] ????: ${url}`, err))
        )
      );
    }).then(() => self.skipWaiting())
  );
});

// ????????
self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

// ?????Cache First ??
self.addEventListener('fetch', event => {
  // ???GET ??
  if (event.request.method !== 'GET') return;

  // ?? chrome-extension ?? http ??
  if (!event.request.url.startsWith('http')) return;

  event.respondWith(
    caches.match(event.request).then(cached => {
      if (cached) return cached;

      return fetch(event.request).then(response => {
        // ????????
        if (!response || response.status !== 200 || response.type === 'error') {
          return response;
        }
        const toCache = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put(event.request, toCache));
        return response;
      }).catch(() => {
        // ???????
        if (event.request.mode === 'navigate') {
          return caches.match('/cholery_2FA/index.html');
        }
      });
    })
  );
});

// ???????????
self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});
