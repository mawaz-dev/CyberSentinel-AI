import test from 'node:test';
import assert from 'node:assert/strict';
import {request} from '../../app/dashboard/client.mjs';
import {createWorkflow} from '../../app/dashboard/workflow.mjs';

function harness() {
  const element = () => ({
    textContent:'', children:[], listeners:{}, disabled:false,
    addEventListener(type,handler){this.listeners[type]=handler;},
    append(child){this.children.push(child);},
    replaceChildren(){this.children=[];},
    fire(type){return this.listeners[type]();},
  });
  const nodes = new Map();
  const get = id => {
    if (!nodes.has(id)) nodes.set(id,element());
    return nodes.get(id);
  };
  let poll, cleared = 0;
  const window = {setInterval(fn,ms){assert.equal(ms,30000);poll=fn;return 1;},
    clearInterval(){cleared++;poll=undefined;}};
  const document = {getElementById:get, createElement:element};
  return {get,window,document,poll:()=>poll,cleared:()=>cleared};
}

const bucket = '2002-01-02T12:00:00Z';
const alert = {id:4,actor:'<img onerror=alert(1)>',bucket_start:bucket,
  failed_logins:6,threshold:5,evidence_event_ids:[1,2,3,4,5,6]};
const incident = {id:8,actor:alert.actor,bucket_start:bucket,failed_logins:6,status:'open',version:1,evidence_event_ids:[1,2,3,4,5,6]};
const ok = data => ({ok:true,json:async()=>data});

test('allowlist rejects wrong methods, redirects or arbitrary URLs', async () => {
  const fetcher=()=>assert.fail('must not fetch');
  for (const path of ['https://example.test/api/v1/incidents','/api/v1/incidents/1/history?x=1',
    '/api/v1/incidents/0/history','/api/v1/alerts/7/acknowledge/../']) {
    await assert.rejects(request('x',path,{fetcher}), /Unsupported endpoint/);
  }
  await assert.rejects(request('x','/api/v1/incidents/1/status',{body:{},fetcher}), /Unsupported endpoint/);
  await request('x','/api/v1/incidents/1/status',{method:'PATCH',body:{expected_version:1},fetcher:async(path,options)=>{
    assert.equal(options.method,'PATCH');
    assert.equal(options.headers.Authorization,'Bearer x');
    return ok({});
  }});
});

test('reader can read history; analyst can register, acknowledge and review', async () => {
  const h = harness();
  let token = 'reader', state = {...incident}, feed = [alert], calls = [];
  globalThis.fetch = async (path,opts) => {
    calls.push([path,opts.method,opts.body ? JSON.parse(opts.body) : undefined]);
    if (path.endsWith('/analyst-access')) return token === 'analyst' ? ok({can_review:true}) : {ok:false,status:403};
    if (path.startsWith('/api/v1/alerts?')) return ok({alerts:feed});
    if (path.startsWith('/api/v1/incidents?')) return ok({incidents:[state]});
    if (path.endsWith('/history')) return ok([{recorded_at:bucket,principal:'identity:reviewer',to_status:'open',version:1}]);
    if (path.endsWith('/acknowledge')) {feed=[];return ok(alert);}
    if (path.endsWith('/status')) {state={...state,status:'investigating',version:2};return ok(state);}
    if (path === '/api/v1/incidents') return ok(state);
    assert.fail(path);
  };
  const workflow = createWorkflow(h.document,h.window,()=>token);
  await workflow.start();
  const ac = () => h.get('alert-rows').children[0].children.at(-1);
  const ic = () => h.get('incident-rows').children[0].children.at(-1);
  assert.equal(h.get('alert-rows').children[0].children[1].textContent,alert.actor);
  assert.equal(ac().textContent,'Read only');
  assert.deepEqual(ic().children.map(b=>b.textContent),['History']);
  await ic().children[0].fire('click');
  assert.equal(h.get('history-rows').children.length,1);
  token='analyst';
  await workflow.start();
  assert.deepEqual(ac().children.map(b=>b.textContent),['Register incident','Acknowledge']);
  await ac().children[0].fire('click');
  assert.ok(calls.some(([path,method,body])=>path==='/api/v1/incidents' && method==='POST' && body.actor===alert.actor));
  await ic().children.find(b=>b.textContent==='Investigate').fire('click');
  assert.ok(calls.some(([path,method,body])=>path==='/api/v1/incidents/8/status' && method==='PATCH' && body.expected_version===1));
  assert.ok(ic().children.some(b=>b.textContent==='Resolve'));
  await ac().children[1].fire('click');
  assert.equal(h.get('alert-rows').children.length,0);
  assert.ok(h.poll());
  await h.poll()();
  workflow.clear();
  assert.equal(h.get('incident-rows').children.length,0);
  assert.equal(h.get('history-rows').children.length,0);
  assert.equal(h.poll(),undefined);
  assert.equal(h.get('workflow-refresh').disabled,true);
});

test('clearing session invalidates an outstanding alert refresh', async () => {
  const h=harness();
  let resolve;
  globalThis.fetch = (path) => path.startsWith('/api/v1/alerts?') ?
    new Promise(r=>{resolve=r;}) : Promise.resolve(path.endsWith('/analyst-access') ?
      {ok:false,status:403} : ok({incidents:[]}));
  const workflow=createWorkflow(h.document,h.window,()=> 'reader');
  const pending=workflow.start();
  workflow.clear();
  resolve(ok({alerts:[alert]}));
  await pending;
  assert.equal(h.get('alert-rows').children.length,0);
  assert.equal(h.poll(),undefined);
});
