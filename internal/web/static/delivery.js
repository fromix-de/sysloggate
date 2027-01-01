// Updates the transmission state of the messages on the page that are still
// on their way to a target.
'use strict';

const interval = 10000;
const maxIDs = 200; // the limit of the server

async function refresh() {
  const open = [...document.querySelectorAll('[data-delivery]')].slice(0, maxIDs);
  if (open.length === 0 || document.hidden) {
    return;
  }
  const ids = open.map((element) => element.dataset.delivery).join(',');
  const response = await fetch(`/log/delivery?ids=${ids}`, { credentials: 'same-origin', headers: { 'X-Background': '1' } });
  if (!response.ok) {
    return;
  }
  const template = document.createElement('template');
  template.innerHTML = await response.text();
  for (const update of template.content.querySelectorAll('.delivery')) {
    const current = document.getElementById(update.id);
    if (current && current.innerHTML !== update.innerHTML) {
      current.replaceWith(update);
    }
  }
}

setInterval(() => refresh().catch(() => {}), interval);
