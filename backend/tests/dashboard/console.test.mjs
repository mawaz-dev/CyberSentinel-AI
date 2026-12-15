import test from 'node:test';
import assert from 'node:assert/strict';

// Exercise actual event handlers in a minimal DOM harness, not a browser.
test('connect, filter, refresh, triage, clear and deny writer access', async () => {
  function element() {
    return {
      value: '', textContent: '', disabled: false, children: [], listeners: {},
      addEventListener(type, callback) { this.listeners[type] = callback; },
      append(child) { this.children.push(child); },
      replaceChildren() { this.children = []; },
      async fire(type) { await this.listeners[type]({preventDefault(){}}); },
    };
  }
  const nodes = new Map();
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, element());
    return nodes.get(id);
  };
  globalThis.document = {getElementById:get, createElement:element};
  globalThis.window = {...element(), setInterval:()=>1, clearInterval:()=>{}};
  for (const name of ['event-rows','anomaly-rows']) get(name).ownerDocument = globalThis.document;
  get('outcome').value = 'all';
  const calls = [];
  globalThis.fetch = async (path, options) => {
    calls.push({path, options});
    if (options.headers.Authorization !== 'Bearer reader') return {ok:false,status:403};
    let data;
    if (path.startsWith('/api/v1/events')) data = [
      {created_at:'2026-12-08T00:00:00Z',actor:'<img>',action:'login',outcome:'failure'},
      {created_at:'2026-12-08T00:00:00Z',actor:'demo',action:'login',outcome:'success'},
    ];
    else if (path.endsWith('/anomalies')) data = {
      status:'ok',baseline_login_count:40,evaluation_login_count:8,findings:[
        {actor:'demo',observed_failures:8,observed_logins:8,expected_failures:.2,baseline_source:'actor',tail_probability:1e-8},
      ],
    };
    else if (path.startsWith('/api/v1/alerts?')) data = {alerts:[],next_before_id:null};
    else if (path.startsWith('/api/v1/incidents?')) data = {incidents:[],next_before_id:null};
    else if (path.endsWith('/analyst-access')) return {ok:false,status:403};
    else data = {score:40,risk:'medium',disclaimer:'Triage only.',signals:[{explanation:'Plain HTTP',points:15}]};
    return {ok:true,json:async()=>data};
  };
  await import('../../app/dashboard/console.mjs');
  get('token').value = 'reader';
  await get('connect-form').fire('submit');
  assert.equal(get('total').textContent,'2');
  assert.equal(get('failure').textContent,'1');
  assert.equal(get('share-text').textContent,'50%');
  assert.equal(get('token').value,'');
  assert.equal(get('event-rows').children[0].children[1].textContent,'<img>');
  assert.equal(get('anomaly-rows').children.length,1);
  get('outcome').value = 'failure';
  await get('outcome').fire('change');
  assert.equal(get('event-rows').children.length,1);
  await get('connect-form').fire('submit'); // memory token, empty input
  assert.equal(calls.length,10);
  get('url').value = 'http://example.test/';
  await get('triage-form').fire('submit');
  assert.match(get('triage-status').textContent,/40\/100/);
  assert.equal(get('url').value,'');
  assert.equal(get('signals').children.length,1);
  await get('clear').fire('click');
  assert.equal(get('event-rows').children.length,0);
  assert.equal(get('anomaly-rows').children.length,0);
  assert.equal(get('signals').children.length,0);
  assert.equal(get('assess').disabled,true);
  get('token').value = 'writer';
  await get('connect-form').fire('submit');
  assert.equal(get('event-status').textContent,'Reader permission required.');
  assert.equal(get('anomaly-status').textContent,'Reader permission required.');
});
