// Run with node tools/test-workspace-navigation.mjs and the configured Playwright Chromium.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const source = await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/workspace.js', import.meta.url), 'utf8');
const prefix = '/admin/services/resproxy/';
const server = createServer((_request, response) => {
 response.setHeader('Content-Type', 'text/html');
 response.end('<!doctype html><body><main id="view"></main></body>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}${prefix}`;

function bootstrap({source, prefix}) {
 document.addEventListener('DOMContentLoaded', () => {
  const E = (tag, attributes = {}, children = []) => {
   const node = document.createElement(tag);
   for (const [key, value] of Object.entries(attributes)) {
    if (key === 'click') node.addEventListener('click', value);
    else node.setAttribute(key, value);
   }
   node.append(...(Array.isArray(children) ? children : [children]));
   return node;
  };
  const links = ['overview', 'routes', 'dns'];
  const header = () => E('nav', {class:'xroute-routing-header'}, links.map(name => E('a', {href:prefix+name}, name)));
  const appearance = {decorate(node, name) {
   node.dataset.screen = name;
   return node;
  }};

  function formPage(name) {
   return class {
    load() {
     if (name === 'routes' && window.deferFixtureRefresh)
      return new Promise(resolve => { window.releaseFixtureRefresh=resolve; });
    }
    render() {
     this.input = name === 'routes' ? E('input', {'aria-label':'Rule draft'}) : null;
     if (name === 'overview') window.checkPrivateRouteDraft = this.privateRouteDraft;
     if (this.input) {
      this.input.value = this.state.routeDraft || '';
      window.resetFixtureRoute=() => this.remount(() => {
       delete this.state.routeDraft;
       window.fixtureResetForm=this.input;
      });
      window.refreshFixtureRoute=() => this.remount(() => {}, node => { window.fixtureRefreshed=node; });
     }
     return appearance.decorate(E('section', {'data-ready':name,style:window.tallFixtureRoute ? 'min-height:2500px' : ''}, this.input ? [
      header(), this.input, E('a', {href:'#xroute-routing-advanced'}, 'Advanced routing'),
      E('div', {id:'xroute-routing-advanced'})
     ] : [header()]), name);
    }
    beforeLeave() {
     if (!this.input) return;
     if (this.input.value) this.state.routeDraft = this.input.value;
     else delete this.state.routeDraft;
    }
    dispose() {}
    addFooter() {return E('div');}
   };
  }

  const L = {
   url: (...parts) => '/'+parts.join('/'),
   resource: () => '/assets/workspace.js',
   require: async mod => {
    const name = mod.split('.').at(-1);
    if (window.fixtureMissingModule === name) throw Error('Fixture module disappeared');
    return {constructor:formPage(name),resumeRouteDraft:async state=>{
     window.fixtureRouteResumes=(window.fixtureRouteResumes || 0)+1;
     state.routeDraft=true;
     state.routeSession=Promise.resolve('staged route');
     return state.routeSession;
    }};
   }
  };
  const names = ['view','uci','ui','appearance','Drafts','safeDOM','L','_'];
  const dependencies = [{extend: value => value}, {unload: () => {}}, {addNotification() {}}, appearance,
   {hasRoutingDrafts: () => !!window.fixtureStoredRoute,readRouteSession: () => window.fixtureStoredRoute}, {create: E}, L, value => value];
  const workspace = new Function(...names, source)(...dependencies);
  document.getElementById('view').append(workspace.render());
 });
}

async function fixture(browser) {
 const page = await browser.newPage();
 await page.addInitScript(bootstrap, {source, prefix});
 const heads = [];
 const navigations = [];
 const errors = [];
 page.on('request', request => {if (request.isNavigationRequest()) navigations.push(request.url());});
 page.on('pageerror', error => errors.push(error.message));
 await page.route('**/assets/workspace.js', route => {
  assert.equal(route.request().method(), 'HEAD');
  return new Promise(resolve => heads.push(resolve)).then(status => route.fulfill({status})).catch(error => {
   if (!/cancel|closed/i.test(error.message)) throw error;
  });
 });
 await page.goto(base+'overview');
 const goto = target => page.getByRole('link', {name:target, exact:true}).click();
 const ready = (target, timeout = 2000) => page.locator(`[data-ready="${target}"]`).waitFor({timeout});
 await ready('overview');
 return {page, heads, navigations, errors, goto, ready};
}

const browser = await chromium.launch({headless:true, executablePath:process.env.SBG_CHROMIUM_PATH});
try {
 const legacy = await browser.newPage();
 await legacy.addInitScript(bootstrap, {source, prefix});
 await legacy.goto(base+'rulesets');
 await legacy.locator('[data-ready="routes"]').waitFor();
 assert.equal(legacy.url(), base+'routes', 'The pre-upgrade Rulesets link must open the current Routes page');
 await legacy.close();

 const retained = await fixture(browser);
 await retained.page.evaluate(() => { window.fixtureStoredRoute='a'.repeat(32); });
 assert.equal(await retained.page.evaluate(() => window.checkPrivateRouteDraft()),'staged route');
 assert.equal(await retained.page.evaluate(() => window.checkPrivateRouteDraft()),'staged route');
 assert.equal(await retained.page.evaluate(() => window.fixtureRouteResumes),1,'the source deletion guard reopened the same private draft twice');
 assert.deepEqual(retained.errors, []);
 await retained.page.close();

 const refresh = await fixture(browser);
 await refresh.page.evaluate(() => { window.tallFixtureRoute=true; });
 await refresh.goto('routes');
 await refresh.ready('routes');
 await refresh.page.evaluate(() => {
  window.scrollTo(0,1500);
  window.deferFixtureRefresh=true;
  window.refreshFixtureRoute();
 });
 await refresh.page.waitForFunction(() => window.releaseFixtureRefresh);
 assert.equal(await refresh.page.evaluate(() => window.scrollY),1500,'a pending refresh jumped to the top');
 assert.equal(await refresh.page.locator('[data-ready="routes"]').evaluate(node=>node.parentElement.inert),true);
 await refresh.page.evaluate(() => window.releaseFixtureRefresh());
 await refresh.page.waitForFunction(() => window.fixtureRefreshed?.isConnected);
 assert.equal(await refresh.page.evaluate(() => window.scrollY),1500,'a completed refresh moved the viewport');
 assert.equal(await refresh.page.locator('[data-ready="routes"]').evaluate(node=>node.parentElement.inert),false);
 assert.deepEqual(refresh.errors,[]);
 await refresh.page.close();

 const reset = await fixture(browser);
 await reset.goto('routes');
 await reset.ready('routes');
 await reset.page.getByRole('textbox',{name:'Rule draft'}).fill('Discard on Reset');
 await reset.page.evaluate(() => {
  const spinner=document.createElement('button');
  spinner.className='spinning';
  document.querySelector('[data-ready="routes"]').append(spinner);
  window.resetFixtureRoute();
 });
 await reset.page.waitForFunction(() => window.fixtureResetForm && !window.fixtureResetForm.isConnected);
 await reset.ready('routes');
 assert.equal(await reset.page.getByRole('textbox',{name:'Rule draft'}).inputValue(),'');
 assert.equal(reset.navigations.length,1,'Reset reloaded the whole document');
 assert.deepEqual(reset.errors, []);
 await reset.page.close();

 const live = await fixture(browser);
 const probe = live.page.waitForRequest('**/assets/workspace.js');
 await live.goto('routes');
 await probe;
 await live.ready('routes');
 assert.equal(live.heads.length, 1);
 await live.goto('overview');
 await live.ready('overview');
 await live.goto('routes');
 await live.ready('routes');
 assert.equal(live.heads.length, 1, 'a running version check was duplicated');
 await live.page.getByRole('textbox', {name:'Rule draft'}).fill('Retain this rule draft');
 const retired = live.page.waitForResponse('**/assets/workspace.js');
 live.heads[0](404);
 assert.equal((await retired).status(), 404);
 await live.goto('overview');
 await live.ready('overview');
 assert.equal(live.navigations.length, 1, 'retired assets caused an unsafe reload with a draft');
 await live.goto('routes');
 await live.ready('routes');
 assert.equal(await live.page.getByRole('textbox', {name:'Rule draft'}).inputValue(), 'Retain this rule draft');
 await live.page.getByRole('textbox', {name:'Rule draft'}).fill('');
 const safeReload = live.page.waitForRequest(request => request.isNavigationRequest() && request.url() === base+'overview');
 await live.goto('overview');
 await safeReload;
 await live.ready('overview');
 assert.deepEqual(live.errors, []);
 await live.page.close();

 const fragment = await fixture(browser);
 await fragment.goto('routes');
 await fragment.ready('routes');
 await fragment.page.getByRole('textbox', {name:'Rule draft'}).fill('Draft on the advanced section');
 await fragment.page.getByRole('link', {name:'Advanced routing'}).click();
 await fragment.page.waitForURL(base+'routes#xroute-routing-advanced');
 await fragment.page.evaluate(() => { window.advancedDraft = document.querySelector('[aria-label="Rule draft"]'); });
 await fragment.goto('routes');
 assert.equal(fragment.page.url(), base+'routes#xroute-routing-advanced');
 assert.equal(await fragment.page.evaluate(() => window.advancedDraft === document.querySelector('[aria-label="Rule draft"]')), true);
 await fragment.goto('dns');
 await fragment.ready('dns');
 await fragment.page.goBack();
 await fragment.ready('routes');
 assert.equal(fragment.page.url(), base+'routes#xroute-routing-advanced');
 assert.equal(await fragment.page.getByRole('textbox', {name:'Rule draft'}).inputValue(), 'Draft on the advanced section');
 assert.equal(fragment.navigations.length, 1, 'fragment history reloaded the workspace');
 assert.deepEqual(fragment.errors, []);
 await fragment.page.close();

 const missing = await fixture(browser);
 await missing.page.evaluate(() => {window.fixtureMissingModule = 'dns';});
 const version = missing.page.waitForRequest('**/assets/workspace.js');
 await missing.goto('dns');
 await version;
 assert.equal(missing.navigations.length, 1);
 const recovery = missing.page.waitForRequest(request => request.isNavigationRequest() && request.url() === base+'dns');
 missing.heads[0](410);
 await recovery;
 await missing.ready('dns');
 assert.deepEqual(missing.errors, []);
 await missing.page.close();

 const timed = await fixture(browser);
 await timed.page.evaluate(() => {window.fixtureMissingModule = 'dns';});
 const stalled = timed.page.waitForRequest('**/assets/workspace.js');
 const began = performance.now();
 await timed.goto('dns');
 await stalled;
 await timed.page.getByRole('alert').filter({hasText:'Fixture module disappeared'}).waitFor({timeout:4500});
 assert(performance.now() - began < 4500, 'a stalled recovery probe never returned the module error');
 assert.equal(timed.navigations.length, 1);
 timed.heads[0](200);
 assert.deepEqual(timed.errors, []);
 await timed.page.close();
 console.log('Workspace navigation and retired assets Chromium regressions passed');
} finally {
 await browser.close();
 await new Promise(resolve => server.close(resolve));
}
