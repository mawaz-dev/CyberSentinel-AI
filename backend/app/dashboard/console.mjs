import {request, summarize, filterEvents, utc, latestOperation, anomalyMessage, renderRows} from './client.mjs';
import {createWorkflow} from './workflow.mjs';
const el = id => document.getElementById(id);
const set = (id, text) => { el(id).textContent = String(text); };
let token = '';
let events = [];
const overview = latestOperation();
const triage = latestOperation();
const workflow = createWorkflow(document, window, () => token);

function drawEvents() {
  renderRows(el('event-rows'), filterEvents(events, el('outcome').value).map(e =>
    [utc(e.created_at), e.actor, e.action, e.outcome]));
}
function resetData() {
  events = [];
  drawEvents();
  for (const id of ['total', 'success', 'failure']) set(id, '—');
  el('failure-share').value = 0;
  set('share-text', '—');
  renderRows(el('anomaly-rows'), []);
  el('signals').replaceChildren();
}
function clearSession() {
  overview.clear();
  triage.clear();
  workflow.clear();
  token = '';
  el('token').value = '';
  el('url').value = '';
  el('assess').disabled = true;
  resetData();
  set('session-status', 'Session cleared.');
  set('event-status', 'Connect to load events.');
  set('anomaly-status', 'Connect to analyze recent logins.');
  set('triage-status', 'Connect with a reader token to assess a URL.');
}
async function loadPanel(operation, path, statusId, render) {
  try {
    const data = await request(token, path, {signal: operation.signal});
    if (operation.active()) render(data);
    return true;
  } catch (err) {
    if (operation.active()) set(statusId, err instanceof SyntaxError ? 'Unexpected API response.' : err.message);
    return false;
  }
}

el('connect-form').addEventListener('submit', async event => {
  event.preventDefault();
  const value = el('token').value.trim() || token;
  if (!value) { clearSession(); return; }
  clearSession();
  token = value;
  const operation = overview.begin();
  set('session-status', 'Checking dashboard access…');
  set('event-status', 'Loading events…');
  set('anomaly-status', 'Loading anomaly findings…');
  const results = await Promise.all([
    loadPanel(operation, '/api/v1/events?limit=100', 'event-status', data => {
      events = data;
      const s = summarize(events);
      for (const id of ['total', 'success', 'failure']) set(id, s[id]);
      el('failure-share').value = s.percent;
      set('share-text', s.total ? s.percent + '%' : 'No events');
      set('event-status', s.total ? 'Loaded recent sample.' : 'No events available.');
      drawEvents();
    }),
    loadPanel(operation, '/api/v1/analytics/anomalies', 'anomaly-status', data => {
      renderRows(el('anomaly-rows'), data.findings.map(f => [
        f.actor, `${f.observed_failures} / ${f.observed_logins}`, f.expected_failures,
        f.baseline_source, Number(f.tail_probability).toExponential(2),
      ]));
      set('anomaly-status', anomalyMessage(data));
    }),
  ]);
  if (operation.active()) {
    const ok = results.some(Boolean);
    set('session-status', ok ? 'Read access confirmed. Refresh uses the in-memory token.' :
      'Overview unavailable. Check credentials and server configuration.');
    el('assess').disabled = false; // URL triage can work even when event storage is unavailable.
    await workflow.start();
  }
});
el('clear').addEventListener('click', clearSession);
el('outcome').addEventListener('change', drawEvents);
el('triage-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!token) return;
  const url = el('url').value;
  el('url').value = '';
  const operation = triage.begin();
  el('signals').replaceChildren();
  set('triage-status', 'Assessing offline…');
  try {
    const result = await request(token, '/api/v1/analytics/phishing-url', {
      body: {url}, signal: operation.signal,
    });
    if (!operation.active()) return;
    set('triage-status', `${result.risk} triage level · ${result.score}/100. ${result.disclaimer}`);
    for (const signal of result.signals) {
      const item = document.createElement('li');
      item.textContent = `${signal.explanation} (+${signal.points})`;
      el('signals').append(item);
    }
  } catch (err) {
    if (operation.active()) set('triage-status', err instanceof SyntaxError ? 'Unexpected API response.' : err.message);
  }
});
window.addEventListener('pagehide', clearSession);
