// Check private Routes bootstrap retries and revision-bound warm snapshots.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const script = await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/source_session.js', import.meta.url), 'utf8');
const sid = 'ab'.repeat(16);
const commands = [];
const rpcCalls = [];
const createResults = [];
const readResults = [];
const renewedSID = 'cd'.repeat(16);
let snapshot;
let sourceReply = {status:'ok'};
let current = {route:{name:'Initial route'}};
const fs = {
 async exec(path, args) {
  commands.push([path, args]);
  const result = createResults.shift();
  if (result instanceof Error) throw result;
  return result || {code:0,stdout:JSON.stringify({session:sid})};
 },
 async exec_direct(path, args, format) {
  commands.push([path, args, format]);
  assert.notEqual(args[0], 'create');
  if (args[0] === 'snapshot') return snapshot;
  if (args.length) return sourceReply;
  return {session:sid};
 }
};
const rpc = {getBaseURL: () => '/ubus/'};
class Uci {
 constructor() {this.state = {store:new Map()}; this.loaded = {};}
 get store() {return this.state.store;}
 async load(config) {
  if (!this.store.has(config)) this.store.set(config, await this.callLoad(config));
 }
 unload(config) {this.store.delete(config);}
}
const uci = new Uci();
const fetch = async (_url, payload) => {
 const {id, params} = JSON.parse(payload.body);
 rpcCalls.push(params);
 assert.ok([sid,renewedSID].includes(params[0]));
 if (params[1]==='uci' && params[2]==='get' && readResults.length) {
  return {ok:true, json:async () => ({id, result:[readResults.shift()]})};
 }
 return {ok:true, json:async () => ({id, result:[0,{values:current}]})};
};
let pageHide;
const sourceSession = new Function('baseclass','fs','rpc','uci','L','fetch','window','_', script)(
 {extend: value => value}, fs, rpc, uci,
 {isObject: value => Boolean(value) && typeof value === 'object' && !Array.isArray(value)},
 fetch, {addEventListener(type, callback) { if (type === 'pagehide') pageHide = callback; }, removeEventListener() {}}, key => key
);
const {create, applyChanges} = sourceSession;

const routes = await create('route');
assert.deepEqual(commands.at(-1), ['/usr/libexec/resproxy-route-session',['create']]);
await routes.load('resproxy');
assert.equal(rpcCalls.length, 1);
assert.equal(routes.store.get('resproxy').route.name, 'Initial route');

// A second transaction commits before the next plain get. Keep the snapshot
// already bound to the freshly returned private session revision.
snapshot = {values:{route:{name:'Revision checked by the helper'}}};
current = {route:{name:'Newer than the bound revision'}};
assert.equal(await routes.refreshRoute(), 'clean');
assert.equal(routes.store.get('resproxy').route.name, 'Revision checked by the helper');
assert.equal(rpcCalls.length, 1, 'refresh issued another UCI read after receiving revision-bound values');
assert.deepEqual(commands.at(-1), ['/usr/libexec/resproxy-route-session',['snapshot',sid],'json']);

snapshot = {status:'dirty'};
assert.equal(await routes.refreshRoute(), 'dirty');
assert.equal(routes.store.get('resproxy').route.name, 'Revision checked by the helper');
assert.equal(rpcCalls.length, 1);
routes.unload('resproxy');
await routes.load('resproxy');
assert.equal(routes.store.get('resproxy').route.name, 'Newer than the bound revision');
assert.equal(rpcCalls.length, 2, 'one-shot values survived a later ordinary load');

snapshot = {values:[]};
await assert.rejects(routes.refreshRoute(), /Could not access route settings/);
assert.equal(routes.store.get('resproxy').route.name, 'Newer than the bound revision');

const subscriptions = await create('subscription');
const provisionalPageHide = pageHide;
assert.equal(subscriptions.refreshRoute, undefined);
let subscriptionCount = commands.length;
createResults.push({code:1,stderr:'Command failed: Busy'});
const afterSourceBusy = await create();
assert.deepEqual(commands.slice(subscriptionCount), Array(2).fill(['/usr/libexec/resproxy-source-session',[]]));
subscriptionCount = rpcCalls.length;
readResults.push(7);
await afterSourceBusy.load('resproxy');
assert.deepEqual(rpcCalls.slice(subscriptionCount), Array(2).fill([sid,'uci','get',{config:'resproxy'}]));
createResults.push({code:1,stderr:'Command failed: Permission denied'});
subscriptionCount = commands.length;
await assert.rejects(create(), /Could not access subscription settings/);
assert.equal(commands.length - subscriptionCount, 1, 'a denied source session was retried');
let finishReload, reloadStarted;
const loading = new Promise(resolve => { reloadStarted = resolve; });
subscriptions.changes = async () => ({resproxy:[['set']]});
const applying = applyChanges(subscriptions, () => new Promise(resolve => {
 finishReload = resolve;
 reloadStarted();
}));
await loading;
let destroyed = rpcCalls.filter(params => params[1] === 'session').length;
provisionalPageHide({persisted:false});
assert.equal(rpcCalls.filter(params => params[1] === 'session').length, destroyed, 'pagehide destroyed a provisional source SID');
finishReload();
assert.equal(await applying, true);
provisionalPageHide({persisted:false});
assert.equal(rpcCalls.filter(params => params[1] === 'session').length, destroyed + 1);

const stale = await create('subscription');
stale.changes = subscriptions.changes;
sourceReply = {status:'conflict'};
await assert.rejects(applyChanges(stale, () => assert.fail('reloaded a stale draft')), {name:'SourceSessionConflict'});
assert.deepEqual(commands.at(-1), ['/usr/libexec/resproxy-source-session',['apply',sid],'json']);
sourceReply = {status:'ok'};

let count = commands.length;
createResults.push(Object.assign(new Error('Request timed out'), {name:'TimeoutError'}));
const afterTimeout = await create('route');
assert.equal(commands.length - count, 2, 'temporary create failure did not retry exactly once');
count = rpcCalls.length;
readResults.push(7);
await afterTimeout.load('resproxy');
assert.deepEqual(rpcCalls.slice(count), Array(2).fill([sid,'uci','get',{config:'resproxy'}]));

count = commands.length;
createResults.push({code:1,stderr:'Command failed: Permission denied'});
await assert.rejects(create('route'), /Could not access route settings/);
assert.equal(commands.length - count, 1, 'a denied capability was retried');
count = commands.length;
createResults.push({code:0,stdout:''});
await assert.rejects(create('route'), /Could not open the route editor/);
assert.equal(commands.length - count, 1, 'invalid helper output was retried');
count = commands.length;
createResults.push(...Array(2).fill({code:1,stderr:'Command failed: Request timed out\n'}));
await assert.rejects(create('route'), {name:'TemporaryRouteSessionError'});
assert.equal(commands.length - count, 2, 'repeated temporary failure was unbounded');

const noRead = await create('route');
count = rpcCalls.length;
readResults.push(7,7);
await assert.rejects(noRead.load('resproxy'), {name:'TemporaryRouteSessionError'});
await noRead.closeSources();
assert.deepEqual(rpcCalls.slice(count).map(params => params.slice(0,3)), [
 [sid,'uci','get'],[sid,'uci','get'],[sid,'session','destroy']
]);
const draft = await create('route');
const draftPageHide = pageHide;
assert.equal(draft.routeSessionId,sid);
draft.retainRouteDraft(true);
count = rpcCalls.length;
draftPageHide({persisted:false});
assert.equal(rpcCalls.length,count,'pagehide destroyed the staged route session');
count = commands.length;
const resumed = await create('route',sid);
assert.equal(commands.length,count,'reloading a staged route allocated a second SID');
await resumed.load('resproxy');
assert.equal(resumed.store.get('resproxy'),current);
count = rpcCalls.length;
pageHide({persisted:false});
assert.equal(rpcCalls.length,count,'restored route session was not retained');
resumed.retainRouteDraft(false);
pageHide({persisted:false});
assert.deepEqual(rpcCalls.at(-1).slice(0,3),[sid,'session','destroy']);

const unavailableResume = await create('route',sid);
count = rpcCalls.length;
readResults.push(7,7);
await assert.rejects(unavailableResume.load('resproxy'), {name:'TemporaryRouteSessionError'});
assert.deepEqual(rpcCalls.slice(count).map(params => params.slice(0,3)),Array(2).fill([sid,'uci','get']));

const editor = await create('route');
const editorPageHide = pageHide;
await editor.load('resproxy');
createResults.push({code:0,stdout:JSON.stringify({session:renewedSID})});
const replacement = await create('route');
current = {route:{name:'Recovered route'}};
await replacement.load('resproxy');
editor.adoptSession(replacement);
assert.equal(editor.routeSessionId,renewedSID);
assert.deepEqual(rpcCalls.at(-1),[sid,'session','destroy',{}]);
assert.equal(editor.store.get('resproxy').route.name,'Recovered route');
assert.equal(pageHide,editorPageHide,'Adoption did not retain the active document handler');
await editor.changes();
assert.deepEqual(rpcCalls.at(-1),[renewedSID,'uci','changes',{}]);
await editor.applySources('revision');
assert.deepEqual(commands.at(-1),['/usr/libexec/resproxy-route-session',['apply',renewedSID,'revision'],'json']);
editor.retainRouteDraft(true);
count=rpcCalls.length;
pageHide({persisted:false});
assert.equal(rpcCalls.length,count,'pagehide discarded a recovered draft');
await editor.closeSources();
assert.deepEqual(rpcCalls.at(-1),[renewedSID,'session','destroy',{}]);
console.log('Private Routes bootstrap and revision-bound snapshot passed');
