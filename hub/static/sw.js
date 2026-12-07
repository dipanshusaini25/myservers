'use strict';

self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch (e) {
    data = { body: event.data ? event.data.text() : 'Action requires approval.' };
  }
  const title = data.title || 'My Servers';
  const options = {
    body: data.body || 'Open the app to review.',
    tag: data.tag || (data.approval_id ? 'approval-' + data.approval_id : 'myservers'),
    renotify: true,
    requireInteraction: Boolean(data.approval_id),
    data: {
      url: data.url || './',
      approval_id: data.approval_id || null,
    },
  };
  if (data.approval_id) {
    options.actions = [
      { action: 'allow', title: 'Allow' },
      { action: 'deny', title: 'Deny' },
    ];
  }
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  // Never approve or deny directly from the notification: always open the app at
  // the approval sheet so the owner can inspect the full command and any warnings.
  const payload = event.notification.data || {};
  const targetUrl = payload.url || './';
  const resolved = new URL(targetUrl, self.registration.scope).href;
  event.waitUntil((async () => {
    const allClients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of allClients) {
      if (client.url.startsWith(self.registration.scope) && 'focus' in client) {
        await client.focus();
        if ('navigate' in client) {
          try { await client.navigate(resolved); } catch (e) { /* ignore */ }
        }
        client.postMessage({ type: 'open-approval', approval_id: payload.approval_id || null });
        return;
      }
    }
    if (self.clients.openWindow) {
      await self.clients.openWindow(resolved);
    }
  })());
});
