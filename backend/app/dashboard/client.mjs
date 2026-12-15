// Explicit same-origin paths only; URLs under assessment are never navigated.
export async function request(token, path, {body, method = body === undefined ? 'GET' : 'POST', signal, fetcher = fetch} = {}) {
  const reads = ['/api/v1/events?limit=100', '/api/v1/analytics/anomalies',
    '/api/v1/alerts?limit=50&unacknowledged=true', '/api/v1/incidents?limit=50',
    '/api/v1/alerts/analyst-access'];
  const allowed = (method === 'GET' && body === undefined && (reads.includes(path) ||
    /^\/api\/v1\/incidents\/[1-9][0-9]{0,18}\/history$/.test(path))) ||
    (method === 'POST' && ((body !== undefined &&
      ['/api/v1/analytics/phishing-url', '/api/v1/incidents'].includes(path)) ||
      (body === undefined && /^\/api\/v1\/alerts\/[1-9][0-9]{0,18}\/acknowledge$/.test(path)))) ||
    (method === 'PATCH' && body !== undefined &&
      /^\/api\/v1\/incidents\/[1-9][0-9]{0,18}\/status$/.test(path));
  if (!allowed) throw new Error('Unsupported endpoint.');
  const headers = {Authorization: 'Bearer ' + token, Accept: 'application/json'};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetcher(path, {
    method, headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal, cache: 'no-store', credentials: 'omit', redirect: 'error',
    referrerPolicy: 'no-referrer',
  });
  if (!response.ok) {
    const messages = {401: 'Reader credentials rejected.', 403: 'Reader permission required.',
      404: 'Record no longer found.', 409: 'Incident changed. Refresh and review again.',
      422: 'Invalid input.', 503: 'Service or storage unavailable.'};
    throw new Error(messages[response.status] || 'API request failed.');
  }
  return response.json();
}

export function summarize(events) {
  const failure = events.filter(event => event.outcome === 'failure').length;
  const success = events.filter(event => event.outcome === 'success').length;
  return {total: events.length, success, failure,
    percent: events.length ? Math.round(100 * failure / events.length) : 0};
}

export function filterEvents(events, outcome) {
  return events.filter(event => outcome === 'all' || event.outcome === outcome);
}

export function utc(value) {
  const instant = new Date(value);
  return Number.isFinite(instant.getTime()) ? instant.toISOString() : 'Unknown';
}

// Only the latest operation may update UI. Clearing invalidates queued callbacks.
export function latestOperation() {
  let controller;
  return {
    begin() {
      controller?.abort();
      controller = new AbortController();
      const current = controller;
      return {signal: current.signal, active: () => controller === current && !current.signal.aborted};
    },
    clear() { controller?.abort(); controller = undefined; },
  };
}

export function anomalyMessage(result) {
  const counts = `Baseline: ${result.baseline_login_count} logins; evaluation: ${result.evaluation_login_count}.`;
  if (result.status === 'insufficient_baseline') return 'Insufficient baseline. ' + counts;
  if (result.status === 'no_recent_logins') return 'No recent login events. ' + counts;
  return `${result.findings.length} findings. ${counts} No findings does not establish safety.`;
}

// Every untrusted field is inserted as a text node, never HTML.
export function renderRows(tbody, rows, document = tbody.ownerDocument) {
  tbody.replaceChildren();
  for (const values of rows) {
    const row = document.createElement('tr');
    for (const value of values) {
      const cell = document.createElement('td');
      cell.textContent = String(value);
      row.append(cell);
    }
    tbody.append(row);
  }
}
