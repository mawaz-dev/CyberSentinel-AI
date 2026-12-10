import test from 'node:test';
import assert from 'node:assert/strict';
import {request, summarize, filterEvents, utc, latestOperation, anomalyMessage, renderRows} from '../../app/dashboard/client.mjs';

test('sample counts, failure proportion, and filtering', () => {
  const events = [{outcome: 'failure'}, {outcome: 'success'}, {outcome: 'success'}];
  assert.deepEqual(summarize(events), {total:3, success:2, failure:1, percent:33});
  assert.deepEqual(filterEvents(events, 'failure'), [events[0]]);
  assert.deepEqual(filterEvents(events, 'all'), events);
  assert.deepEqual(summarize([]), {total:0, success:0, failure:0, percent:0});
});
test('UTC conversion and invalid timestamps', () => {
  assert.equal(utc('2026-12-08T18:30:00+05:00'), '2026-12-08T13:30:00.000Z');
  assert.equal(utc('invalid'), 'Unknown');
});
test('request has fixed same-origin API path and ephemeral bearer header', async () => {
  let seen;
  const data = await request('test-secret', '/api/v1/events?limit=100', {
    fetcher: async (path, options) => { seen = {path, options}; return {ok:true,json:async()=>[]}; },
  });
  assert.deepEqual(data, []);
  assert.equal(seen.path, '/api/v1/events?limit=100');
  assert.equal(seen.options.headers.Authorization, 'Bearer test-secret');
  assert.equal(seen.options.cache, 'no-store');
  assert.equal(seen.options.redirect, 'error');
  assert.equal(seen.options.credentials, 'omit');
  assert.equal(seen.options.method, 'GET');
});
test('URL is submitted only as JSON to the fixed triage API', async () => {
  const url = 'https://example.test/?q=demo';
  await request('secret', '/api/v1/analytics/phishing-url', {
    body:{url}, fetcher:async(path, options)=>{
      assert.equal(path,'/api/v1/analytics/phishing-url');
      assert.equal(options.method,'POST');
      assert.deepEqual(JSON.parse(options.body), {url});
      assert.equal(options.headers['Content-Type'],'application/json');
      return {ok:true,json:async()=>({score:0})};
    },
  });
});
test('unknown or cross-origin endpoint rejected before fetch', async () => {
  await assert.rejects(request('secret', 'https://example.test/', {
    fetcher:()=>{assert.fail('must not fetch');},
  }), /Unsupported endpoint/);
});
for (const [status,message] of [[401,'Reader credentials rejected.'],[403,'Reader permission required.'],
  [422,'Invalid input.'],[503,'Service or storage unavailable.'],[500,'API request failed.']]) {
  test(`sanitized API error ${status}`, async () => {
    await assert.rejects(request('secret','/api/v1/analytics/anomalies',{
      fetcher:async()=>({ok:false,status,json:()=>assert.fail('must not read error body')}),
    }), {message});
  });
}
test('new request and clearing invalidate stale callbacks', () => {
  const operations = latestOperation();
  const first = operations.begin();
  const next = operations.begin();
  assert.equal(first.active(),false);
  assert.equal(first.signal.aborted,true);
  assert.equal(next.active(),true);
  operations.clear();
  assert.equal(next.active(),false);
  assert.equal(next.signal.aborted,true);
});
test('insufficient history and empty findings are distinguished', () => {
  const base = {baseline_login_count:3,evaluation_login_count:5,findings:[]};
  assert.match(anomalyMessage({...base,status:'insufficient_baseline'}),/Insufficient baseline/);
  assert.match(anomalyMessage({...base,status:'no_recent_logins'}),/No recent login events/);
  assert.match(anomalyMessage({...base,status:'ok'}),/No findings does not establish safety/);
});
test('untrusted actor is rendered as text rather than executable markup', () => {
  const createElement = tag => ({tag, children:[], append(child){this.children.push(child);},
    set innerHTML(value){assert.fail('HTML injection sink');}});
  const tbody = {children:[], replaceChildren(){this.children=[];},append(child){this.children.push(child);}};
  const actor = '<img src=x onerror=alert(1)>';
  renderRows(tbody, [[actor,'failure']], {createElement});
  assert.equal(tbody.children[0].children[0].textContent,actor);
  assert.equal(tbody.children[0].children[0].tag,'td');
  renderRows(tbody, [], {createElement});
  assert.equal(tbody.children.length,0);
});
