import {request, utc, latestOperation, renderRows} from './client.mjs';

// Application-only notifications. No external delivery, storage, or client-side authority.
export function createWorkflow(document, window, getToken) {
  const el = id => document.getElementById(id);
  const set = (id, value) => { el(id).textContent = String(value); };
  const operation = latestOperation();
  let analyst = false, busy = false, connected = false, timer, epoch = 0;
  let alerts = [], incidents = [];

  function clear() {
    epoch++;
    operation.clear();
    if (timer !== undefined) window.clearInterval(timer);
    timer = undefined;
    analyst = busy = connected = false;
    alerts = []; incidents = [];
    for (const id of ['alert-rows', 'incident-rows', 'history-rows']) el(id).replaceChildren();
    el('workflow-refresh').disabled = true;
    set('alert-status', 'Connect to load the alert feed.');
    set('incident-status', 'Connect to load incidents.');
    set('workflow-status', '');
    set('history-status', 'Select an incident to view review history.');
  }

  function row(tbody, values) {
    const tr = document.createElement('tr');
    for (const value of values) {
      const td = document.createElement('td');
      td.textContent = String(value);
      tr.append(td);
    }
    tbody.append(tr);
    const controls = document.createElement('td');
    tr.append(controls);
    return controls;
  }

  function button(cell, text, handler, enabled = true) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = text;
    b.disabled = !enabled || busy;
    b.addEventListener('click', handler);
    cell.append(b);
  }

  function draw() {
    const alertRows = el('alert-rows'), incidentRows = el('incident-rows');
    alertRows.replaceChildren();
    incidentRows.replaceChildren();
    for (const a of alerts) {
      const cell = row(alertRows, [a.id, a.actor, utc(a.bucket_start), a.failed_logins,
        a.threshold, a.evidence_event_ids.join(', ')]);
      if (analyst && Number.isSafeInteger(a.id) && a.id > 0) {
        button(cell, 'Register incident', () => mutate('/api/v1/incidents',
          {actor:a.actor, bucket_start:a.bucket_start}, 'POST', 'Incident registered or already exists.'));
        button(cell, 'Acknowledge', () => mutate('/api/v1/alerts/' + a.id + '/acknowledge',
          undefined, 'POST', 'Alert acknowledged.'));
      } else cell.textContent = 'Read only';
    }
    for (const i of incidents) {
      const cell = row(incidentRows, [i.id, i.actor, utc(i.bucket_start), i.failed_logins, i.status,
        i.version, i.evidence_event_ids.join(', ')]);
      if (!Number.isSafeInteger(i.id) || i.id <= 0) { cell.textContent = 'Unsupported record ID'; continue; }
      button(cell, 'History', () => history(i.id));
      const actions = [];
      if (analyst && i.status === 'open') actions.push(['investigating','triage_started','Investigate']);
      if (analyst && i.status === 'investigating') actions.push(['resolved','confirmed_reviewed','Resolve']);
      if (analyst && ['open','investigating'].includes(i.status)) {
        actions.push(['dismissed','benign','Dismiss: benign'], ['dismissed','insufficient_evidence','Dismiss: insufficient evidence']);
      }
      for (const [status,reason,label] of actions) {
        button(cell,label,() => mutate('/api/v1/incidents/' + i.id + '/status',
          {expected_version:i.version,status,reason}, 'PATCH', 'Review updated.'));
      }
    }
    el('workflow-refresh').disabled = !connected || busy;
  }

  async function reload(op) {
    const token = getToken();
    const results = await Promise.allSettled([
      request(token, '/api/v1/alerts?limit=50&unacknowledged=true', {signal:op.signal}),
      request(token, '/api/v1/incidents?limit=50', {signal:op.signal}),
      request(token, '/api/v1/alerts/analyst-access', {signal:op.signal}),
    ]);
    if (!op.active()) return;
    const [a,i,permission] = results;
    analyst = permission.status === 'fulfilled' && permission.value.can_review === true;
    alerts = a.status === 'fulfilled' ? a.value.alerts : [];
    incidents = i.status === 'fulfilled' ? i.value.incidents : [];
    set('alert-status', a.status === 'fulfilled' ?
      (alerts.length ? alerts.length + ' unacknowledged alerts shown (newest 50 at most).' : 'No unacknowledged alerts in the feed.') :
      'Alert feed unavailable. Check credentials and server.');
    set('incident-status', i.status === 'fulfilled' ?
      (incidents.length ? incidents.length + ' incidents shown (newest 50 at most).' : 'No incidents registered.') :
      'Incident list unavailable. Check credentials and server.');
  }

  // A single operation prevents polling from overwriting reviews and stale session callbacks.
  async function run(work) {
    if (!connected || busy || !getToken()) return;
    const op = operation.begin();
    busy = true;
    draw();
    try { await work(op); }
    catch (err) { if (op.active()) set('workflow-status', err instanceof SyntaxError ? 'Unexpected API response.' : err.message); }
    finally {
      if (op.active()) { busy = false; draw(); }
    }
  }

  async function refresh() { await run(reload); }
  async function start() {
    clear();
    connected = true;
    const session = epoch;
    await refresh();
    if (session === epoch && connected && getToken() && timer === undefined) {
      timer = window.setInterval(refresh, 30_000);
    }
  }
  async function mutate(path, body, method, success) {
    if (!analyst) return;
    await run(async op => {
      set('workflow-status','Submitting…');
      try {
        await request(getToken(), path, {method,body,signal:op.signal});
        if (op.active()) set('workflow-status',success);
      } catch (err) {
        if (op.active()) set('workflow-status',err.message);
      }
      if (op.active()) {
        el('history-rows').replaceChildren();
        set('history-status','Select an incident to view review history.');
        await reload(op);
      }
    });
  }
  async function history(id) {
    await run(async op => {
      el('history-rows').replaceChildren();
      set('history-status','Loading history…');
      try {
        const entries = await request(getToken(), '/api/v1/incidents/' + id + '/history', {signal:op.signal});
        if (!op.active()) return;
        renderRows(el('history-rows'), entries.map(e => [utc(e.recorded_at), e.principal,
          e.from_status ?? '—', e.to_status, e.reason ?? '—', e.version]), document);
        set('history-status','Review history for incident #' + id);
      } catch (err) {
        if (op.active()) set('history-status',err.message);
      }
    });
  }
  el('workflow-refresh').addEventListener('click', refresh);
  return {clear,start,refresh};
}
