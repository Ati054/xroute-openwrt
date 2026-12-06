import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';
const require = createRequire(import.meta.url);
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const source = await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/drafts.js', import.meta.url), 'utf8');
const server = createServer((_request,response) => {
 response.setHeader('content-type','text/html');
 response.end('<!doctype html><title>Draft tab regression</title>');
});
await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
const browser = await chromium.launch({headless:true,executablePath:process.env.SBG_CHROMIUM_PATH,
 ignoreDefaultArgs:['--disable-back-forward-cache']});
try {
 const context = await browser.newContext();
 await context.addInitScript(source => {
  if (location.pathname.startsWith('/status')) return;
  window.drafts = new Function('baseclass','safeDOM','L',source)(
   {extend: definitions => definitions}, {create() {}}, {env:{sessionid:'fixture'}}
  );
 },source);
 const parent = await context.newPage();
 const origin = 'http://127.0.0.1:'+server.address().port;
 await parent.goto(origin+'/routes');
 const sid = 'a'.repeat(32);
 await parent.evaluate(sid => {
  drafts.write('routes',{name:'parent draft'});
  drafts.writeRouteSession(sid);
 }, sid);
 await parent.reload();
 assert.equal(await parent.evaluate(() => drafts.readRouteSession()), sid);
 const revision = await parent.evaluate(() => drafts.routeRevision());
 await parent.goto(origin+'/status');
 assert.equal(await parent.evaluate(() => typeof drafts), 'undefined');
 await parent.goto(origin+'/routes');
 assert.equal(await parent.evaluate(() => performance.getEntriesByType('navigation')[0].type), 'navigate');
 assert.equal(await parent.evaluate(() => drafts.readRouteSession()), sid);
 assert.equal(await parent.evaluate(() => drafts.routeRevision()), revision);
 await parent.goBack();
 await parent.goBack();
 assert.equal(await parent.evaluate(() => drafts.readRouteSession()), sid);
 await parent.goForward();
 await parent.goForward();
 assert.equal(await parent.evaluate(() => drafts.readRouteSession()), sid);

 const popup = parent.waitForEvent('popup');
 await parent.evaluate(() => { window.open(location.href); });
 const child = await popup;
 await child.waitForLoadState();
 assert.equal(await child.evaluate(() => sessionStorage.length), 2, 'the popup did not clone the parent storage');
 assert.equal(await child.evaluate(() => drafts.read('routes')), null);
 assert.equal(await child.evaluate(() => drafts.readRouteSession()), null);
 const childSID = 'b'.repeat(32);
 await child.evaluate(sid => {
  drafts.write('routes',{name:'child draft'});
  drafts.writeRouteSession(sid);
 }, childSID);
 await child.reload();
 assert.equal(await child.evaluate(() => drafts.readRouteSession()), childSID);
 await child.goto(origin+'/status/dhcp');
 await child.goto(origin+'/routes');
 assert.equal(await child.evaluate(() => drafts.readRouteSession()), childSID);
 assert.equal(await child.evaluate(() => drafts.read('routes')?.name), 'child draft');
 assert.equal(await parent.evaluate(() => drafts.read('routes')?.name), 'parent draft');
 assert.equal(await parent.evaluate(() => drafts.readRouteSession()), sid);
 await parent.evaluate(() => drafts.write('routes',{name:'newer draft'}));
 assert.notEqual(await parent.evaluate(() => drafts.routeRevision()), revision);
 await parent.evaluate(() => drafts.discardRouting());
 await parent.reload();
 assert.equal(await parent.evaluate(() => drafts.readRouteSession()), null);
 console.log('Route drafts survive reload, same-tab LuCI navigation and history without leaking into an opener clone');
} finally {
 await browser.close();
 await new Promise(resolve => server.close(resolve));
}
