/* ============================================================
   Service Worker - 2FA Vault PWA
   Cache First for static assets
   ============================================================ */

const CACHE_NAME = '2fa-vault-v4.0.0';
const STATIC_ASSETS = [
  '/2FA/',
  '/2FA/index.html',
  '/2FA/style.css',
  '/2FA/app.js',
  '/2FA/manifest.json',
  '/2FA/icon.svg',
  '/2FA/logo.png',
  '/2FA/favicon.png',
  '/2FA/icons/icon-192.png',
  '/2FA/icons/icon-512.png',
  '/2FA/jsqr.min.js',
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => {
      return Promise.allSettled(
        STATIC_ASSETS.map(url =>
          cache.add(url).catch(err => console.warn(`[SW] cache miss: ${url}`, err))
        )
      );
    }).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  if (!event.request.url.startsWith('http')) return;

  event.respondWith(
    caches.match(event.request).then(cached => {
      if (cached) return cached;

      return fetch(event.request).then(response => {
        if (!response || response.status !== 200 || response.type === 'error') {
          return response;
        }
        const toCache = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put(event.request, toCache));
        return response;
      }).catch(() => {
        if (event.request.mode === 'navigate') {
          return caches.match('/2FA/index.html');
        }
      });
    })
  );
});

self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});
