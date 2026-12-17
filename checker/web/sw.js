'use strict';
// Only public assets belong in Cache Storage. Never cache API or metrics.
const cacheName = 'vpn-monitor-v1';
const shell = ['/', '/app.js', '/app.css', '/analytics.js', '/analytics.css', '/controls.js',
  '/controls.css', '/world.json', '/favicon.svg', '/manifest.webmanifest',
  '/icon-192.png', '/icon-512.png', '/icon-180.png'];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(cacheName).then(cache => cache.addAll(shell)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys
    .filter(k => k.startsWith('vpn-monitor-') && k !== cacheName)
    .map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin ||
      url.search || !shell.includes(url.pathname)) return;
  event.respondWith((async () => {
    const cache = await caches.open(cacheName);
    try {
      const response = await fetch(event.request);
      if (response.ok && !response.redirected) await cache.put(url.pathname, response.clone());
      return response;
    } catch {
      return (await cache.match(url.pathname)) || Response.error();
    }
  })());
});
