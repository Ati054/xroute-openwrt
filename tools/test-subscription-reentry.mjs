import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const source = await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/subscription.js', import.meta.url), 'utf8');
const calls = [];
const notices = [];
function editor(name, changes = {}) {
 return {
  changes: async () => changes,
  load: async config => calls.push(['load', name, config]),
  unload: config => calls.push(['unload', name, config]),
  closeSources: async () => calls.push(['close', name]),
  sections: () => []
 };
}
let fresh = editor('fresh');
const guardInstalled = new Error('navigation guard installed');
class FormMap {
 section() { throw guardInstalled; }
}
const view = new Function('Page','safeDOM','L','sourceSession','systemUci','ui','_','form','locationPicker',source)(
 {create: definitions => definitions}, {create: (_tag,_attr,text) => text}, {hasViewPermission: () => true},
 {create: async () => fresh}, null, {addNotification: (_title,text) => notices.push(text)}, text => text,
 {Map:FormMap}, {deferredInventory: () => ({})}
);
const old = editor('stale clean');
const page = {state:{sourceSession:Promise.resolve(old),sourceDraft:false}};
await view.load.call(page);
assert.equal(page.sourceData, fresh);
assert.equal(await page.state.sourceSession, fresh);
assert.deepEqual(calls.splice(0), [['unload','fresh','resproxy'],['load','fresh','resproxy'],['close','stale clean']]);

const dirty = editor('private draft', {resproxy:[['set','subscription','name']]});
page.state = {sourceSession:Promise.resolve(dirty),sourceDraft:false};
await view.load.call(page);
assert.equal(page.sourceData, dirty);
assert.equal(page.state.sourceDraft, true);
assert.deepEqual(calls.splice(0), [['unload','private draft','resproxy'],['load','private draft','resproxy']]);

const expired = editor('expired');
expired.changes = async () => { throw Object.assign(new Error('expired'), {name:'SourceSessionExpired'}); };
page.state = {sourceSession:Promise.resolve(expired),sourceDraft:false};
await view.load.call(page);
assert.equal(page.sourceData, fresh);
assert.deepEqual(calls.splice(0), [['load','fresh','resproxy'],['close','expired']]);

const typed = {'existing.url':{value:'https://fixture.example.test/feed'}};
page.state = {sourceSession:Promise.resolve(expired),sourceDraft:true,fields:typed};
await view.load.call(page);
assert.equal(page.sourceData,fresh);
assert.deepEqual(page.state.fields,typed);
assert.equal(page.state.sourceDraft,false);
assert.equal(notices.length,0);

// A wizard remount or tab switch can happen while the daemon still owns
// the source refresh ticket. Exercise the actual render's navigation guard.
page.state.sourceRefresh = {pending:{source:'manual',ticket:'fixture',started:Date.now()},manual:[]};
assert.throws(() => view.render.call(page), error => error === guardInstalled);
assert.equal(page.canLeave(),true);
page.state.sourceRefresh.pending = null;
assert.equal(page.canLeave(),false, 'A local operation without a background ticket must still block leaving');
console.log('Clean source reentry renews its revision and preserves staged source sessions');
