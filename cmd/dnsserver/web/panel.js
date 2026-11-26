'use strict';
const el = id => document.getElementById(id);
const statuses = {RCodeSuccess: 'NOERROR', RCodeNameError: 'NXDOMAIN', RCodeServerFailure: 'SERVFAIL', RCodeRefused: 'REFUSED', RCodeFormatError: 'FORMERR', RCodeNotImplemented: 'NOTIMP'};

function drawHistory(recent) {
  const rows = recent.slice().reverse().map(event => {
    const row = document.createElement('tr');
    for (const value of [event.Time, event.Name, event.Type.replace(/^Type/, ''), event.Transport, statuses[event.Status] || event.Status]) {
      row.insertCell().textContent = value || '—';
    }
    const source = document.createElement('span');
    source.className = event.Source === 'кэш' ? 'source cached' : 'source';
    source.textContent = event.Source;
    row.insertCell().append(source);
    return row;
  });
  el('history').replaceChildren(...rows);
  el('empty').hidden = rows.length > 0;
}

let revision = 0;
async function refresh() {
  const id = ++revision;
  try {
    const response = await fetch('/api/state');
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (id !== revision) return;
    for (const key of ['Entries', 'Hits', 'Misses', 'Errors']) {
      el(key.toLowerCase()).textContent = data.stats[key];
    }
    for (const key of ['address', 'denied', 'limited']) el(key).textContent = data[key];
    drawHistory(data.recent);
    el('status').textContent = 'На связи';
    el('status').className = 'online';
  } catch {
    if (id !== revision) return;
    el('status').textContent = 'Связь потеряна';
    el('status').className = '';
  }
}

async function action(path, body) {
  const buttons = document.querySelectorAll('button');
  buttons.forEach(button => button.disabled = true);
  el('notice').textContent = '';
  const querying = path === 'query';
  if (querying) el('answer').textContent = 'Ожидание ответа…';
  try {
    const response = await fetch('/api/' + path, {method:'POST', body});
    const message = await response.text();
    if (!response.ok) throw new Error(message);
    if (querying) {
      el('answer').textContent = message.replace(/^(".*?"\s+)(RCode\w+)/, (_, name, code) => name + (statuses[code] || code));
    } else {
      el('notice').textContent = 'Кэш очищен.';
    }
  } catch (error) {
    el(querying ? 'answer' : 'notice').textContent = 'Не удалось выполнить действие. ' + error.message;
  } finally {
    buttons.forEach(button => button.disabled = false);
    await refresh();
  }
}

el('query').addEventListener('submit', event => {
  event.preventDefault();
  action('query', el('name').value.trim());
});
el('clear').addEventListener('click', () => action('clear'));
refresh();
setInterval(() => { if (!document.hidden) refresh(); }, 2000);
