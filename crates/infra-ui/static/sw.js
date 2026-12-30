// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
// Notifications seulement. Rien n'est mis en cache : l'interface vient toujours
// du dashboard.
self.addEventListener('push', (e) => {
  let m = {};
  try { m = e.data.json(); } catch { /* message illisible */ }
  e.waitUntil(self.registration.showNotification(String(m.title ?? 'Infra'), { body: String(m.body ?? ''), icon: '/icon-192.png', badge: '/icon-192.png', data: { link: String(m.link ?? '/') } }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  // Jamais une autre origine que la nôtre.
  const u = new URL(e.notification.data.link, self.location.origin);
  const url = u.origin === self.location.origin ? u.href : '/';
  e.waitUntil(self.clients.matchAll({ type: 'window' }).then((c) => (c[0] ? c[0].focus().then((w) => w.navigate(url)) : self.clients.openWindow(url))));
});
