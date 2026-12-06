// Usage: node tools/test-settings-dom.mjs luci.js form.js ui.js
// Uses real LuCI forms/widgets with isolated UCI and RPC fixtures.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {createServer} from 'node:http';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const dir=new URL('../htdocs/luci-static/resources/view/resproxy/',import.meta.url);
const names=['rulesets','drafts','safe_dom','interval','dns','routes','route_apply','location_picker','name_filter','static_clients','monitor','subscription','source_session','connection_input','connection_forms','unicode_text','entity_names','overview','plugins','node_health','page','routing_screen','workspace','upgrade','warp_setup','xdrive_setup','wizard_dialog'];
const sources=Object.fromEntries(await Promise.all(names.map(async n=>[n,await readFile(new URL(n+'.js',dir),'utf8')])));
const stock=await readFile(process.argv[2],'utf8');
const formSource=await readFile(process.argv[3],'utf8');
const uiSource=await readFile(process.argv[4],'utf8');
const beta202Regression=process.argv.includes('--beta202-regressions');
const disclosureRegression=process.argv.includes('--beta213-subscription-disclosures');
const sourceCardsRegression=process.argv.includes('--source-cards');
const beta210Regression=process.argv.includes('--beta210-regressions') || disclosureRegression;
const serviceRuleRegression=process.argv.includes('--beta212-service-rules');
const cascadeRegression=process.argv.includes('--cascade-exit-capability');
const packageSourceRegression=process.argv.includes('--package-source-guard');
const workspaceNavigation=process.argv.includes('--workspace-navigation');
const routeApplyRegression=process.argv.includes('--route-apply');
const routeDeviceDiscovery=process.argv.includes('--route-device-discovery');
const routeCardActions=process.argv.includes('--route-card-actions');
const updateCheckRegression=process.argv.includes('--update-check');
const vpnDNSValidation=process.argv.indexOf('--system-vpn-dns-validation');
const validationSource=vpnDNSValidation<0 ? '' : await readFile(process.argv[vpnDNSValidation+1],'utf8');
const statusLocale=process.argv.indexOf('--localized-status');
const localeCatalogues=statusLocale<0 ? null : Object.fromEntries(await Promise.all(['ru','fa','zh-cn','zh-tw'].map(async locale=>{
 const lmo=await readFile(new URL(`../files/resproxy.${locale}.lmo`,import.meta.url));
 const end=lmo.length-4, result={};
 for(let row=lmo.readUInt32BE(end);row<end;row+=16){
  const key=lmo.readUInt32BE(row).toString(16).padStart(8,'0'), start=lmo.readUInt32BE(row+8);
  result[key]=lmo.toString('utf8',start,start+lmo.readUInt32BE(row+12));
 }
 return [locale,result];
})));
const routeStyles=workspaceNavigation || beta210Regression || serviceRuleRegression || sourceCardsRegression || routeCardActions ? await readFile(new URL('style.css',dir),'utf8') : '';
const classStart=stock.search(/const\s+toCamelCase\s*=/),classEnd=stock.search(/const\s+Headers\s*=/);
const domStart=stock.search(/const\s+DOM\s*=/),domEnd=stock.search(/const\s+Session\s*=/);
assert(classStart>=0&&classEnd>classStart&&domStart>=0&&domEnd>domStart,'stock LuCI module boundaries changed');
const classSource=stock.slice(classStart,classEnd),domSource=stock.slice(domStart,domEnd);
const server=createServer((req,res)=>res.end('<!doctype html><body>'));
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,executablePath:process.env.SBG_CHROMIUM_PATH});
try {
 const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.stack || e.message));
 if(routeCardActions)await page.setViewportSize({width:360,height:800});
 await page.goto('http://127.0.0.1:'+server.address().port);
 if(localeCatalogues)await page.addScriptTag({path:process.argv[statusLocale+1]});
 const result=await page.evaluate(async({sources,classSource,domSource,formSource,uiSource,validationSource,beta202Regression,beta210Regression,serviceRuleRegression,disclosureRegression,sourceCardsRegression,workspaceNavigation,cascadeRegression,packageSourceRegression,routeApplyRegression,routeDeviceDiscovery,routeCardActions,updateCheckRegression,routeStyles,localeCatalogues})=>{
  const LuCI={prototype:{isArguments:v=>Object.prototype.toString.call(v)==='[object Arguments]'}};
  const Class=new Function('LuCI',classSource+';return Class;')(LuCI);
  const dom=new Function('Class','domParser',domSource+';return DOM;')(Class,new DOMParser());
  const baseclass=Class;
  const _=v=>v; const E=dom.create.bind(dom);
  String.prototype.format=function(...args){let i=0;return this.replace(/%[sdh]/g,()=>String(args[i++]));};
  const L=window.L={bind:(fn,obj,...args)=>fn.bind(obj,...args),isObject:v=>v!==null&&typeof v==='object',toArray:v=>v==null?[]:Array.isArray(v)?v:[v],env:{sessionid:'fixture'},error:(t,m)=>{throw Error(t+': '+m);},resolveDefault:(p,d)=>Promise.resolve(p).catch(()=>d),resource:x=>x,url:(...parts)=>'/'+parts.join('/'),naturalCompare:(a,b)=>String(a).localeCompare(String(b))};
  const config={main:{'.name':'main','.type':'main',ipv6_mode:'direct'},geo:{'.name':'geo','.type':'rule',id:'geo',name:'Geo',preset_key:'geoip:ru',preset_variant:'ru',preset_variant_name:'RU',action:'direct',proxy_outage_action:'wan'},pack:{'.name':'pack','.type':'rule',id:'pack',name:'Pack',preset_key:'group:ru-government',preset_variant:'ru',preset_variant_name:'RU',action:'direct',proxy_outage_action:'wan'},torrent:{'.name':'torrent','.type':'rule',id:'torrent',name:'Torrent',preset_key:'traffic:bittorrent',preset_variant:'ru',preset_variant_name:'RU',action:'direct',proxy_outage_action:'wan'}};
  let uciSaves=0;
  const uci={loadPackage:async()=>{},load:async()=>{},get:(_c,s,o)=>o?config[s]?.[o]:config[s],sections:(_c,t)=>Object.values(config).filter(s=>!t||s['.type']===t),resolveSID:(_c,s)=>s,set:(_c,s,o,v)=>{config[s][o]=v;},unset:(_c,s,o)=>{delete config[s][o];},remove:(_c,s)=>{delete config[s];},save:async()=>{uciSaves++;}};
  let validationReply={code:0,stdout:JSON.stringify({valid:true})};const validationCalls=[];
  let writable=true;
  const rpc={declare:()=>async()=>writable}; const fs={exec:async(path,args)=>{
   if(path==='/usr/libexec/resproxy-validate-rule'){validationCalls.push(JSON.parse(args[0]));return validationReply;}
   return {code:0,stdout:JSON.stringify({choices:[{id:'ru-government',name:'Government',country:'ru'},{id:'youtube',name:'YouTube',country:'ww'},{id:'discord',name:'Discord',country:'ww'},
    {id:'google-gemini',name:'Google Gemini',country:'ww',description:'Gemini, NotebookLM, AI Studio and Antigravity'},
    {id:'meta',name:'Meta',country:'ww',description:'WhatsApp, Instagram, Facebook, Messenger and Threads.'},
    {id:'whatsapp',name:'WhatsApp',country:'ww',legacy:true}, {id:'facebook',name:'Facebook',country:'ww',legacy:true}],automatic_ips:[]})};
  }};
  const poll={add:()=>{},remove:()=>{}};
  const findParent=(node,selector)=>node.closest(selector);
  const validation=validationSource ? new (new Function('baseclass','_','findParent',validationSource)(baseclass,_,findParent))() : {
   create:()=>({validate:()=>true}),types:{},
   parseIPv4(value) {
    const octets=value.split('.');
    return octets.length===4 && octets.every(octet=>/^\d{1,3}$/.test(octet) && +octet<=255) ? octets.map(Number) : null;
   },
   parseIPv6(value) {
    if(!value.includes(':'))return null;
    try {
     const address=new URL('http://['+value+']').hostname.slice(1,-1);
     const [start,end]=address.split('::');
     const head=start.split(':').filter(Boolean), tail=(end||'').split(':').filter(Boolean);
     const words=end===undefined ? head : [...head,...Array(8-head.length-tail.length).fill('0'),...tail];
     return words.map(word=>parseInt(word,16));
    } catch (_) { return null; }
   }
  };
  const ui=new (new Function('validation','baseclass','request','session','poll','dom','rpc','uci','fs','L','E','_','findParent',uiSource)(validation,baseclass,{}, {},poll,dom,rpc,uci,fs,L,E,_,findParent))();
  if(!validationSource)ui.addValidator=()=>()=>true;
  ui.tabs.initTabGroup=()=>{};ui.tabs.updateTabs=()=>{};ui.showTooltip=()=>{};
  const form=new (new Function('ui','uci','rpc','dom','baseclass','L','E','_',formSource)(ui,uci,rpc,dom,baseclass,L,E,_))();
  const safeDOM=new (new Function('baseclass','dom',sources.safe_dom)(baseclass,dom))();
  const unicodeText=new (new Function('baseclass',sources.unicode_text)(baseclass))();
  const entityNames=new (new Function('baseclass','uci','unicodeText','_',sources.entity_names)(baseclass,uci,unicodeText,_))();
  const Drafts=new (new Function('baseclass','ui','safeDOM','L','_',sources.drafts)(baseclass,ui,safeDOM,L,_))();
  let ruleMap,routeMap;const attachDraft=Drafts.attach;
  Drafts.attach=function(map,page){if(page==='routes')ruleMap=routeMap=map;return attachDraft.apply(this,arguments);};
  const IntervalValue=new (new Function('baseclass','form','safeDOM','_',sources.interval)(baseclass,form,safeDOM,_))();
  const instantiate=(source,deps)=>{
   const instance=new (new Function(...Object.keys(deps),source)(...Object.values(deps)))();
   if(instance.lifecycle)instance.state={};
   return instance;
  };
  const productionConnectionInput=instantiate(sources.connection_input,{baseclass,fs,ui,rpc,_});
  const rawProxyInput={isRawProxy:productionConnectionInput.isRawProxy.bind(productionConnectionInput),
   proxyLink:productionConnectionInput.proxyLink.bind(productionConnectionInput)};
  if(validationSource) {
   const forms=instantiate(sources.connection_forms,{baseclass,fs,form,rpc,systemUci:uci,ui,validation,entityNames,safeDOM,_});
   config.vpn={'.name':'vpn','.type':'system_vpn',id:'vpn-fixture',name:'Fixture VPN',network:'wg_corp'};
   const map=new form.Map('resproxy');
   forms.addSystemVPNs(map,{names:['wg_corp']});
   document.body.append(await map.render());
   const option=map.lookupOption('dns','vpn')[0];
   const input=document.getElementById('widget.'+option.cbid('vpn'));
   const set=value=>{
    input.value=value;
    input.dispatchEvent(new KeyboardEvent('keyup',{bubbles:true}));
    return input.classList.contains('cbi-input-invalid');
   };
   for(const ip of ['169.254.1.1','::ffff:169.254.1.1','127.0.0.1','::ffff:127.0.0.1','0.0.0.0','::',
       '::1','1.1.1.1/24','224.0.0.1','ff02::53','fe80::53%wg_corp','010.0.0.1','server.example',
       '255.255.255.255','::ffff:255.255.255.255','::ffff:ffff:ffff']) {
    if(!set(ip)||option.validate('vpn',ip)===true)throw Error('Invalid VPN DNS accepted: '+ip);
   }
   for(const ip of ['', '10.0.0.53','169.253.1.1','2001:db8::53','fe80::53','::ffff:10.0.0.53']) {
    if(set(ip))throw Error('Usable VPN DNS rejected: '+ip);
   }
   set('');
   const widget=option.getUIElement('vpn');
   widget.setValue(['10.0.0.53','2001:db8::53','fe80::53']);
   if(!set('1.1.1.1'))throw Error('Fourth VPN DNS address accepted');
   set('');
   await option.parse('vpn');
   if(config.vpn.dns?.length!==3)throw Error('Valid VPN DNS list was not written');
   widget.setValue(['169.254.1.1']);
   let rejected=false;
   try{await option.parse('vpn');}catch(_){rejected=true;}
   if(!rejected||config.vpn.dns?.length!==3)throw Error('Invalid saved VPN DNS was accepted');
   widget.setValue([]);
   await option.parse('vpn');
   if(config.vpn.dns!=null)throw Error('Clearing VPN DNS did not restore inheritance');
   return {vpnDNSValidation:true};
  }
  const Page=instantiate(sources.page,{baseclass,view:baseclass,poll});
  const routeScreen=instantiate(sources.routing_screen,{baseclass});
  const sbgTheme={decorate:n=>n,header:()=>E('div')};
  const request={get:async()=>({ok:false})};
  const ruleEditor=instantiate(sources.rulesets,{baseclass,Drafts,form,IntervalValue,uci,fs,ui,validation,request,safeDOM,_,unicodeText,entityNames});
  const nameFilter=instantiate(sources.name_filter,{baseclass,unicodeText,_});
  const wizardDialog=instantiate(sources.wizard_dialog,{baseclass,ui});
  const locationPicker=instantiate(sources.location_picker,{baseclass,form,fs,uci,safeDOM,nameFilter,entityNames,_});
  const staticClients=instantiate(sources.static_clients,{baseclass,validation});
  const sharedMonitor=instantiate(sources.monitor,{baseclass,form,uci,_});
  const routeRPC={declare:()=>async()=>config};
  fs.read_direct=(...args)=>fs.exec_direct(...args);
  fs.exec_direct=async()=>({nodes:[],locations:[],regions:{}});
  const runtimeStatus={routeCards:async()=>null};
  L.hasViewPermission=()=>true;
  const routeApply=instantiate(sources.route_apply,{baseclass,fs,_});
  const routerWizardDialog=instantiate(sources.wizard_dialog,{baseclass,ui});
  const fixtureSourceSession={create:async kind=>{
   if(kind!=='route')throw Error('Wrong route session kind');
   return Object.assign(Object.create(uci),{
    save:(...args)=>uci.save(...args),changes:async()=>({}),closeSources:async()=>{},
    refreshRoute:async()=>{await uci.load('resproxy');return 'clean';}
   });
  }};
  const newRoutesPage=(sourceSession=fixtureSourceSession, browserWindow=window)=>instantiate(sources.routes,{sbgTheme,sharedMonitor,ruleEditor,Page,routeScreen,Drafts,form,validation,locationPicker,staticClients,
   systemUci:uci,sourceSession,fs,ui,rpc:routeRPC,safeDOM,entityNames,unicodeText,runtimeStatus,routeApply,wizardDialog:routerWizardDialog,window:browserWindow,_});
  if(updateCheckRegression) {
   const old={remote_phase:'checked',remote_check:'old',release:'{"tag":"v0.1.26","available":false}'};
   const checking={remote_phase:'checking',remote_check:'new',busy:'yes'};
   for(const state of ['slow','response-lost','already-completed','failed','not-started']) {
    let status=old,tick,checks=0;
    const exec=async(path,[action])=>{
     if(path!=='/usr/libexec/sb-gateway-upgrade')throw Error('Wrong update helper');
     if(action==='status')return {code:0,stdout:Object.entries({version:'0.1.32_rc2',phase:'idle',busy:'no',...status}).map(row=>row.join('=')).join('\n')};
     if(action!=='check')throw Error('Unexpected command: '+action);
     checks++;
     if(state==='slow') {status=checking;return {code:0,stdout:'started=pending\n'};}
     if(state==='response-lost')status=checking;
     if(state==='already-completed')status={...old,remote_check:'new'};
     if(state==='failed')status={remote_phase:'failed',remote_check:'new',remote_error:'Fixture fetch failed'};
     throw Error('XHR request timed out');
    };
    poll.add=fn=>{tick=fn;};
    const upgrade=instantiate(sources.upgrade,{sbgTheme,Page,fs:{exec},ui,uci,safeDOM,_});
    const panel=upgrade.render();
    document.body.append(panel);
    for(let attempt=0;!tick && attempt<10;attempt++)await new Promise(resolve=>setTimeout(resolve,0));
    const button=[...panel.querySelectorAll('button')].find(node=>node.textContent==='Check for updates');
    const detail=panel.querySelector('[role=status]');
    if(!tick || !button || button.disabled)throw Error('Update check control unavailable');
    button.click();
    for(let attempt=0;attempt<10;attempt++)await new Promise(resolve=>setTimeout(resolve,0));
    if(checks!==1 || panel.textContent.includes('XHR request timed out'))throw Error('Transport error leaked in '+state);
    if(state==='slow' || state==='response-lost') {
     if(detail.textContent!=='Checking GitHub…' || !button.disabled)throw Error('Active check did not stay pending: '+state);
     status={...old,remote_check:'new'};
     await tick();
    }
    if(state==='not-started' && detail.textContent!=='Could not confirm the update check. Try again.')
     throw Error('Old release was treated as a new check');
    if(state==='failed' && detail.textContent!=='Fixture fetch failed')throw Error('Worker failure hidden');
    if(state!=='not-started' && state!=='failed' && (!panel.textContent.includes('Latest version is installed.') || detail.textContent))
     throw Error('Completed result retained an error: '+state);
    if(button.disabled)throw Error('Finished check disabled retry: '+state);
    upgrade.dispose();
    panel.remove();
   }
   return {updateCheckRegression:true};
  }
  if(localeCatalogues) {
   config.route={'.name':'route','.type':'policy',id:'home',connection_target:'wan'};
   config.main.enabled='0';
   uci.unload=()=>{};
   const expected={
    ru:['Применяются настройки XRoute…','Установка…'],
    fa:['در حال اعمال تنظیمات XRoute…','در حال نصب…'],
    'zh-cn':['正在应用 XRoute 设置…','安装中…'],
    'zh-tw':['正在套用 XRoute 設定…','安裝中…']
   };
   for(const [locale,catalogue] of Object.entries(localeCatalogues)) {
    window.TR=catalogue;
    for(const label of ['Service network database is unavailable or too large.','Could not confirm the update check. Try again.'])
     if(window._(label)===label)throw Error('Installed catalogue is missing the RC2 message: '+locale);
    let finishApply;
    const pending=new Promise(resolve=>{finishApply=resolve;});
    const sourceSession={create:async()=>({...uci,set:()=>{},closeSources:async()=>{}}),applyChanges:()=>pending};
    const overview=instantiate(sources.overview,{sbgTheme,Page,healthUI:{create:()=>({node:E('div'),update:()=>{}}),latency:()=>'—'},
     form,fs,uci,ui,safeDOM,monitor:{snapshot:async()=>({})},entityNames,sourceSession,_:window._});
    const view=await overview.render();
    document.body.append(view);
    view.querySelector('.cbi-value[data-name="enabled"] input').click();
    const applying=view.querySelector('.sbg-overview-apply-status');
    const fixture={source:'fixture',supported:true,state:{phase:'installing',name:'v2ray-plugin'}};
    const pluginFS={exec:async()=>({code:0,stdout:JSON.stringify(fixture)})};
    let pollPlugins;
    const plugins=instantiate(sources.plugins,{baseclass,fs:pluginFS,safeDOM,_:window._});
    const pluginView=plugins.render({watch:fn=>{pollPlugins=fn;}});
    document.body.append(pluginView);
    pluginView.open=true;
    await pollPlugins();
    if(applying.textContent!==expected[locale][0]||pluginView.querySelector('.sbg-plugin-row span').textContent!==expected[locale][1])
     throw Error('Installed translation catalogue did not localize the live status widgets: '+locale);
    finishApply();
    for(let attempt=0;attempt<10&&applying.textContent;attempt++)await new Promise(resolve=>setTimeout(resolve,0));
    overview.dispose();view.remove();pluginView.remove();
   }
   return {localizedStatus:true};
  }
  if(routeCardActions) {
   const policy=(sid,id,address)=>({'.name':sid,'.type':'policy',id,name:id,source_cidrs:[address],selection_order:['all:*']});
   config.home={'.name':'home','.type':'policy',id:'home',name:'Home',default_egress:'proxy',selection_order:['all:*']};
   config.reserve={'.name':'reserve','.type':'subscription',id:'reserve',name:'Reserve subscription'};
   config.single={'.name':'single','.type':'subscription',id:'single',name:'Single node',kind:'manual'};
   config.vpn={'.name':'vpn','.type':'system_vpn',id:'vpn-local',name:'Local VPN',network:'wg0'};
   const nodes=[['reserve','Albania','AL','a'],['reserve','Germany','DE','b'],['single','Single','FR','c']].map(([subscription,label,country,hex])=>
    ({id:hex,subscription,label,country,protocol:'vless',value:'location:'+hex.repeat(24)}));
   fs.read_direct=async()=>({nodes,locations:[],regions:{europe:{AL:true,DE:true,FR:true}}});
   config.device={...policy('device','tv','192.0.2.30/32'),device_rules:'1',connection_target:'vpn-local',backup_connection:'subscription:reserve',default_egress:'proxy',rule_refs:['pack@wan'],
    route_cards:'{"@device":{"id":"device","target":"proxy","pool":""},"@default":{"id":"device"},"pack":{"id":"wan:device"}}'};
   config.existing=policy('existing','existing','198.51.100.0/24');
   for(let idx=0;idx<5;idx++)config['extra'+idx]=policy('extra'+idx,'extra'+idx,'203.0.113.'+(idx+1)+'/32');
   uci.unload=()=>{};
   uci.add=()=>{throw Error('Invalid device choice created a section');};
   const routes=newRoutesPage();
   const view=await routes.render(await routes.load());
   view.classList.add('sbg-page');
   document.body.append(view);
   const button=(root,label)=>[...root.querySelectorAll('button')].find(node=>node.textContent.trim()===label);
   const until=async(test,message)=>{
    for(let i=0;i<100;i++) {
     const value=test();
     if(value)return value;
     await new Promise(resolve=>setTimeout(resolve,20));
    }
    throw Error(message);
   };
   const device=()=>view.querySelector('[data-policy="tv"]');
   const styles=E('style',{},routeStyles+'.cbi-value{display:flex}.cbi-button{display:inline-block}'); document.head.append(styles);
   const defaultRoute=()=>device().querySelector('[data-rule-exit="device"] .sbg-default-route-field input');
   const proxyBadge=()=>[...device().querySelectorAll('.sbg-egress-badge:not([role="status"])')].some(node=>node.textContent==='Proxy');
   const deviceStatus=device().querySelector('[data-profile-egress-status]');
   if(!deviceStatus?.hidden || deviceStatus.getClientRects().length || deviceStatus.textContent)
    throw Error('The device card displayed a status placeholder before the first result');
   const sheet=()=>view.querySelector('.sbg-rule-sheet-dialog #xroute-rules[open][data-editor]');
   const serviceChip=device().querySelector('.sbg-device-wan a.sbg-assigned-rule-name');
   serviceChip.click();
   const services=await until(()=>sheet()?.querySelector('.sbg-service-toolbar'),'The WAN chip did not open the shared editor at 360px');
   const serviceDialog=services.closest('.sbg-rule-sheet-dialog');
   if(!sheet().querySelector('[data-region="ru"][aria-pressed="true"]') || sheet().querySelector('[data-name="_preset_outage_action"]') ||
      serviceDialog.scrollWidth>serviceDialog.clientWidth+1)throw Error('The narrow service editor opened the wrong region, duplicated settings or overflowed');
   serviceDialog.querySelector('button[aria-label="Close"]').click();
   await until(()=>!sheet(),'The service editor close button left the modal open');
   if(document.activeElement!==serviceChip || config.device.rule_refs.join()!=='pack@wan')
    throw Error('Closing the editor changed the route or lost focus on its chip');
   async function toggleDefault(enabled) {
    const checkbox=defaultRoute();
    if(!checkbox || checkbox.checked===enabled)throw Error('Wrong default route in the device card');
    checkbox.closest('details').open=true;
    checkbox.click();
    if(defaultRoute().checked!==enabled)throw Error('Default route was stale after editing');
    if(proxyBadge()!==enabled || !device().querySelector('[data-profile-egress-status]'))
     throw Error('Proxy badge did not follow the device default, or connection status was lost');
    await routeMap.parse();
    const marker=JSON.parse(config.device.route_cards)['@default'];
    if(enabled ? config.device.default_egress!=='proxy'||marker?.id!=='device' : config.device.default_egress!=='wan'||marker)
     throw Error('Device default route was not recorded in UCI: '+JSON.stringify({enabled,egress:config.device.default_egress,marker}));
    // A real save remounts the form and loads these as its new saved values.
    for(const field of ['route_cards','default_egress','default_pool_failure'])
     routeMap.lookupOption(field,'device')[0].cfgvalue('device',config.device[field]);
   }
   if(!defaultRoute().checked || !proxyBadge())throw Error('Migrated public device lost its checked default or proxy badge');
   await toggleDefault(false);
   await toggleDefault(true);
   if([...device().querySelectorAll('.sbg-egress-badge')].some(node=>node.textContent==='Default route'))
    throw Error('Device showed a default route badge');
   if(![...view.querySelectorAll('[data-policy="home"] .sbg-egress-badge')].some(node=>node.textContent==='Default route'))
    throw Error('Main profile lost its default route badge');
   if(device().textContent.includes('All other traffic'))throw Error('Redundant device traffic chip was displayed');
   const fields=device().querySelector('[data-profile-settings="device"]');
   fields.closest('details').open=true;
   const isHidden=node=>getComputedStyle(node).display==='none' || !node.getClientRects().length;
   const field=name=>fields.querySelector(`[data-name="${name}"]`);
   const primary=field('connection_target').querySelector('select'), mainNodes=fields.querySelector('.sbg-primary-nodes');
   const backup=field('backup_connection').querySelector('select'), reserve=fields.querySelector('.sbg-backup-nodes');
   const change=(input,value)=>{input.value=value;input.dispatchEvent(new Event('change',{bubbles:true}));};
   await until(()=>isHidden(mainNodes),'Local VPN exposed server selection');
   if([...device().querySelectorAll('[data-name="backup_selection_order"],[data-name="selection_order"]')].some(node=>!isHidden(node)))
    throw Error('A LuCI theme exposed an internal selection field');
   await until(()=>reserve.textContent==='All nodes (2)','A migrated reserve did not retain all nodes');
   reserve.click();
   const modal=()=>document.querySelector('.sbg-backup-dialog');
   const groupChoice=()=>modal().querySelector('summary input[value="subscription:reserve"]');
   if(!groupChoice()?.checked || button(modal(),'Use all nodes') || button(modal(),'Apply'))throw Error('Whole subscription needs only its group checkbox and Save');
   groupChoice().click();
   if(!button(modal(),'Save').disabled)throw Error('Removing all checked nodes left Save enabled');
   const alNode=async()=>{
    change(modal().querySelector('[aria-label="Node selection"]'),'manual');
    change(modal().querySelector('[aria-label="Display order"]'),'countries');
    const region=await until(()=>modal()?.querySelector('[data-group="region:europe"]'),'Backup picker was not populated');
    region.open=true;
    return until(()=>modal()?.querySelector('summary input[value="country:AL"]'),'Backup countries did not open');
   };
   const al=await alNode();
   if(modal().querySelector('summary input[value="country:FR"]'))throw Error('Backup picker included another subscription');
   al.click();
   const region=modal().querySelector('[data-group="region:europe"]');
   region.open=false;
   if(!region.querySelector('summary input').indeterminate || !region.querySelector('summary').textContent.includes('1 of 2'))
    throw Error('A collapsed partially selected group did not show its count and mixed state');
   modal().querySelector('button[aria-label="Close"]').click();
   if(reserve.textContent!=='All nodes (2)' || config.device.backup_selection_order)throw Error('Cancelling changed the backup filter');
   reserve.click();
   change(modal().querySelector('[aria-label="Node selection"]'),'filter');
   const mask=modal().querySelector('input[aria-label="Include names"]');
   mask.value='Albania'; mask.dispatchEvent(new Event('input',{bubbles:true}));
   change(modal().querySelector('select[aria-label="Selection mode"]'),'priority');
   button(modal(),'Save').click();
   if(reserve.textContent!=='Backup nodes: 1 of 2')throw Error('Backup count does not reflect the selected country');
   await routeMap.parse();
   if(config.device.backup_selection_order?.join()!=='all:*'||config.device.backup_selection_include!=='Albania'||
      config.device.backup_mode!=='priority'||config.device.selection_order.join()!=='all:*')
    throw Error('The backup filter was not staged independently');
   reserve.click();
   change(modal().querySelector('[aria-label="Node selection"]'),'manual');
   change(modal().querySelector('[aria-label="Display order"]'),'subscription');
   if(!groupChoice().checked)groupChoice().click();
   button(modal(),'Save').click();
   await routeMap.parse();
   if(config.device.backup_selection_include || reserve.textContent!=='All nodes (2)')throw Error('Restoring all backup nodes retained the restriction');
   change(backup,'');
   if(!isHidden(reserve))throw Error('No reserve displayed an active server picker');
   change(backup,'subscription:single');
   if(!isHidden(reserve))throw Error('Single-node reserve displayed an active server picker');
   change(backup,'');
   change(primary,'subscription:reserve');
   await until(()=>!isHidden(mainNodes),'Multi-node main source did not restore the selection button');
   mainNodes.click();
   const mainModal=document.querySelector('.sbg-primary-dialog');
   change(mainModal.querySelector('[aria-label="Node selection"]'),'filter');
   const primaryName=mainModal.querySelector('input[aria-label="Include names"]');
   primaryName.value='Germany';primaryName.dispatchEvent(new Event('input',{bubbles:true}));
   if(!mainModal.querySelector('button[aria-label="Close"]'))throw Error('Primary editor is missing its close button');
   button(mainModal,'Save').click();
   await routeMap.parse();
   if(config.device.selection_include!=='Germany')throw Error('Primary filter was lost');
   change(primary,'subscription:single');
   await until(()=>isHidden(mainNodes),'Single-node primary displayed an active server picker');
   await routeMap.parse();
   if(config.device.selection_order.join()!=='all:*'||config.device.selection_include)throw Error('Switching sources left a stale primary filter');
   change(primary,'vpn-local');
   change(backup,'subscription:reserve');
   const customMenu=device().querySelector('.xroute-exit-body .xroute-custom-rule-menu');
   customMenu.querySelector('summary').click();
   customMenu.querySelector('.sbg-add-menu-options').click();
   if(!customMenu.open)throw Error('Clicking inside the rules menu closed it');
   view.click();
   if(customMenu.open)throw Error('Clicking outside did not close the rules menu');
   customMenu.querySelector('summary').click();
   button(customMenu,'Add custom rule').click();
   const customDraft=await until(()=>sheet()?.querySelector('.sbg-rule-local-draft'),'The custom-rule dialog did not open');
   const legend=customDraft.querySelector('legend');
   const fieldLabel=customDraft.querySelector('.sbg-rule-targets > span');
   if(getComputedStyle(legend).fontSize!==getComputedStyle(fieldLabel).fontSize ||
      ![...customDraft.querySelectorAll('.sbg-draft-protocol > label')].some(label=>label.textContent==='BitTorrent'))
    throw Error('The protocol legend did not use the form typography or BitTorrent name');
   customDraft.closest('.sbg-rule-sheet-dialog').querySelector('.sbg-rule-sheet-close').click();
   await until(()=>!sheet(),'Closing the custom editor left a draft open');
   const chooseServices=device().querySelector('.xroute-exit-body .xroute-exit-service-action');
   const actions=chooseServices.parentElement;
   const textNode=chooseServices.firstChild, label=textNode.data;
   const theme=E('style',{},'button{overflow-wrap:anywhere;word-break:break-word}');
   document.head.append(theme);
   textNode.data='Выбрать сервисы';
   for(const inlineSize of ['', 'min(100%, 8.5rem)']) {
    actions.style.inlineSize=inlineSize;
    const word=document.createRange();
    word.setStart(textNode,'Выбрать '.length);
    word.setEnd(textNode,textNode.length);
    const buttonBox=chooseServices.getBoundingClientRect();
    const [wordBox]=word.getClientRects();
    if(word.getClientRects().length!==1 || wordBox.left<buttonBox.left || wordBox.right>buttonBox.right ||
       actions.scrollWidth>actions.clientWidth)
     throw Error('The Russian service button split a word or overflowed at 360px');
   }
   actions.style.removeProperty('inline-size');
   textNode.data=label;
   theme.remove();
   chooseServices.click();
   const dialog=await until(()=>sheet()?.querySelector('.sbg-preset-fields'),'Services did not open');
   if(dialog.textContent.includes('All other traffic'))throw Error('Services picker duplicated the default route checkbox');
   dialog.querySelector('.sbg-cancel-rule').click();
   await until(()=>!sheet(),'Cancel did not close services');
   if(!defaultRoute().checked || config.device.default_egress!=='proxy')throw Error('Cancel changed the default route');
   await toggleDefault(false);
   view.querySelector('.sbg-global-add summary').click();
   button(view.querySelector('.sbg-global-add'),'Add rule for a device').click();
   const draft=view.querySelector('.sbg-device-card-draft');
   const manual=draft.querySelector('.sbg-rule-device-manual input');
   const done=button(draft,'Done');
   const message=draft.querySelector('[role=alert]');
   for(const [value,error] of [
    ['198.51.100.6/24','This address or subnet is already used by another device profile.'],
    ['192.0.2.99','The device limit has been reached.']
   ]) {
    const profiles=()=>JSON.stringify(uci.sections('resproxy','policy').map(item=>[item.id,item.source_cidrs,item.route_cards]));
    const before=profiles();
    manual.value=value;
    done.click();
    await until(()=>!done.disabled && message.textContent===error,'Device error was not reported inline: '+error);
    if(document.body.classList.contains('modal-overlay-active'))throw Error('Invalid device input opened an extra modal: '+error);
    if(manual.value!==value || !draft.isConnected)throw Error('Invalid device input altered or closed the draft: '+error);
    if(profiles()!==before)throw Error('Invalid device input changed the route layout or device assignment: '+error);
   }
   const previousCards=Object.keys(JSON.parse(config.device.route_cards)).length;
   manual.value='192.0.2.30';
   done.click();
   await until(()=>!draft.isConnected,'Valid retry did not close the device draft');
   if(Object.keys(JSON.parse(config.device.route_cards)).length!==previousCards+1 || document.body.classList.contains('modal-overlay-active'))
    throw Error('Valid retry failed to add a card to the existing device');
   delete config.extra4;
   uci.add=(_package,type)=>{
    config.newDevice={'.name':'newDevice','.type':type};
    return 'newDevice';
   };
   uci.move=()=>{};
   view.querySelector('.sbg-global-add summary').click();
   button(view.querySelector('.sbg-global-add'),'Add rule for a device').click();
   const newDraft=view.querySelector('.sbg-device-card-draft');
   const newManual=newDraft.querySelector('.sbg-rule-device-manual input');
   const footer=routes.addFooter();
   document.body.append(footer);
   newManual.value='invalid device';
   button(footer,'Save & Apply').click();
   await until(()=>!routes.routeApplyBusy,'Invalid device save did not finish');
   if(!newDraft.isConnected || newManual.value!=='invalid device' || newDraft.querySelector('[role=alert]').hidden)
    throw Error('Save & Apply lost the unfinished device draft');
   newManual.value='192.0.2.45';
   button(footer,'Save').click();
   await until(()=>config.newDevice && !newDraft.isConnected && !routes.routeApplyBusy,'Footer Save did not stage the selected device');
   if(config.newDevice.default_egress!=='wan' || JSON.parse(config.newDevice.route_cards)['@default'])
    throw Error('New device inherited the main exit');
   view.querySelector('.sbg-rule-order-edit').click();
   const added=view.querySelector('[data-route="newDevice"]');
   const deleteButtons=[...added.querySelectorAll('.sbg-source-delete')].filter(button=>!isHidden(button));
   if(deleteButtons.length!==1)throw Error('A single device card exposed duplicate delete buttons');
   deleteButtons[0].click();
   document.querySelector('.modal .cbi-button-negative').click();
   await until(()=>!view.querySelector('[data-route="newDevice"]'),'Deleting the last card left a detached device profile');
   if(config.newDevice || !device())throw Error('Removing the last card did not remove exactly its device profile');
   routes.dispose();view.remove();footer.remove();
   for(const key of Object.keys(config)) if(config[key]['.type']==='policy') delete config[key];
   const clean=newRoutesPage();
   const cleanView=await clean.render(await clean.load());
   const cleanFooter=clean.addFooter();
   document.body.append(cleanView,cleanFooter);
   const addMain=button(cleanView.querySelector('.sbg-global-actions'),'+ Add');
   if(!addMain || cleanView.querySelector('.sbg-global-add'))throw Error('Empty routing page opened a menu before creating the main profile');
   uci.add=(_package,type)=>{
    const sid=config.newMain ? 'newDevice' : 'newMain';
    config[sid]={'.name':sid,'.type':type};
    return sid;
   };
   addMain.click();
   await until(()=>cleanView.querySelector('.sbg-main-profile[data-route="newMain"]'),'Empty routing page did not create the main profile');
   if(config.newMain.source_cidrs?.length || config.newMain.device_rules==='1' || config.newMain.default_egress!=='wan')
    throw Error('Main profile did not use its all-devices scope and safe default');
   let applied,confirmed;
   clean.routeData.changes=async()=>({resproxy:[['add','newMain','policy'],...(config.newDevice ? [['add','newDevice','policy']] : [])]});
   clean.routeData.applySources=async id=>{
    applied=structuredClone(config.newDevice);
    if(config.main.route_apply_id!==id)throw Error('Apply used a different revision');
    return 'ok';
   };
   clean.routeData.confirmSources=async()=>{confirmed=true;};
   fs.exec_direct=async(path,[command,id]=[])=>path==='/usr/libexec/resproxy-route-apply' ? {status:'applied',id} : {};
   let rendered, reopenedRoutes;
   clean.remount=discard=>{
    discard();
    reopenedRoutes=newRoutesPage();
    rendered=reopenedRoutes.load().then(result=>reopenedRoutes.render(result));
   };
   cleanView.querySelector('.sbg-global-add summary').click();
   button(cleanView.querySelector('.sbg-global-add'),'Add rule for a device').click();
   cleanView.querySelector('.sbg-device-card-draft .sbg-rule-device-manual input').value='192.0.2.46';
   button(cleanFooter,'Save & Apply').click();
   await until(()=>!clean.routeApplyBusy,'Save & Apply with a device draft did not finish');
   if(!confirmed || applied?.source_cidrs?.join()!=='192.0.2.46/32' || Object.keys(JSON.parse(applied.route_cards)).length!==1 || !rendered)
    throw Error('Save & Apply did not commit the first device card');
   const fresh=await rendered;
   if(!fresh.querySelector('[data-route="newDevice"]') || !fresh.querySelector('.sbg-main-profile[data-route="newMain"]'))
    throw Error('The applied cards disappeared on remount');
   clean.dispose();cleanView.remove();cleanFooter.remove();
   document.body.append(fresh);
   async function removeMain(screen, sid) {
    if(screen.querySelector('.sbg-rule-order-edit').getAttribute('aria-pressed')!=='true')
     screen.querySelector('.sbg-rule-order-edit').click();
    const trash=[...screen.querySelectorAll('[data-route="'+sid+'"] .sbg-source-delete')].filter(button=>!isHidden(button));
    if(trash.length!==1)throw Error('The main profile did not expose exactly one delete action');
    trash[0].click();
    const cancel=button(document.querySelector('.modal'),'Cancel');
    cancel.click();
    if(!config[sid])throw Error('Cancelling removed the main profile');
    trash[0].click();
    document.querySelector('.modal .cbi-button-negative').click();
    await until(()=>!screen.querySelector('[data-route="'+sid+'"]'),'Deleting the main profile left an empty card');
    if(config[sid] || !screen.querySelector('[data-route="newDevice"]'))throw Error('Deleting the main profile affected the wrong UCI section');
   }
   await removeMain(fresh,'newMain');
   reopenedRoutes.dispose();fresh.remove();
   config.orphan={'.name':'orphan','.type':'policy',id:'orphan',name:'Orphaned main profile',default_egress:'wan'};
   const orphanRoutes=newRoutesPage();
   const orphanView=await orphanRoutes.render(await orphanRoutes.load());
   document.body.append(orphanView);
   await removeMain(orphanView,'orphan');
   orphanRoutes.dispose();orphanView.remove();
   return {routeCardActions:true};
  }
  if(routeDeviceDiscovery) {
   const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
   const frame=()=>new Promise(requestAnimationFrame);
   async function waitForDevice(find,message) {
    const end=performance.now()+2500;
    for(let value;performance.now()<end;await frame())if((value=find()))return value;
    throw Error(message);
   }
   const hosts=[{'.name':'desk','.type':'host',name:'Saved desk',ip:'192.0.2.30'}];
   const sections=uci.sections;
   uci.sections=(pkg,type)=>pkg==='dhcp'&&type==='host'?hosts:sections(pkg,type);
   config.home={'.name':'home','.type':'policy',id:'home',name:'Home',default_egress:'wan'};
   config['desk-route']={'.name':'desk-route','.type':'policy',id:'desk',name:'Desk route',source_cidrs:['192.0.2.30/32'],device_rules:'1'};
   let dhcp=deferred(),leases=deferred(),started=deferred(),dhcpReads=0,leaseReads=0;
   let readyTime,dhcpTime;
   uci.load=async pkg=>{
    if(pkg!=='dhcp')return;
    dhcpReads++;
    dhcpTime=performance.now();
    started.resolve();
    await dhcp.promise;
   };
   routeRPC.declare=({method})=>async()=>{
    if(method!=='getDHCPLeases')return config;
    leaseReads++;
    return leases.promise;
   };
   const navigate=async()=>{
    const routes=newRoutesPage();
    const payload=await Promise.race([
     routes.load(),
     started.promise.then(()=>{throw Error('Route opening awaited optional saved DHCP hosts');})
    ]);
    const panel=await routes.render(payload);
    document.body.append(panel);
    return {routes,panel};
   };
   const openChooser=panel=>{
    panel.querySelector('.sbg-global-add summary').click();
    Array.from(panel.querySelectorAll('.sbg-global-add button')).find(button=>button.textContent==='Add rule for a device').click();
    const chooser=panel.querySelector('.sbg-device-card-draft');
    return {chooser,manual:chooser.querySelector('.sbg-rule-device-manual input')};
   };
   const {routes,panel}=await navigate();
   readyTime=performance.now();
   const deviceCard=panel.querySelector('[data-policy="desk"]');
   const summary=deviceCard?.querySelector('.sbg-device-summary');
   const dropdown=deviceCard?.querySelector('[data-name="source_cidrs"] .cbi-dropdown');
   if(summary?.textContent!=='192.0.2.30'||!dropdown||dhcpReads||routes.routeData===uci)throw Error('Private cards not usable before DHCP discovery');
   const {chooser,manual}=openChooser(panel);
   manual.value='192.0.2.0/28';
   manual.focus();
   await started.promise;
   if(dhcpTime<readyTime||dhcpReads!==1||leaseReads!==1||!chooser.isConnected)throw Error('DHCP and lease suggestions started before readiness or were duplicated');
   dhcp.resolve();
   await waitForDevice(()=>summary.textContent==='Saved desk · 192.0.2.30'&&chooser.querySelector('input[value="192.0.2.30"]'),'Saved host did not populate the mounted card and chooser while live leases were still pending');
   leases.resolve({dhcp_leases:[{ipaddr:'192.0.2.30',hostname:'Other name'},{ipaddr:'192.0.2.31',hostname:'Live lease'}]});
   await waitForDevice(()=>chooser.querySelector('input[value="192.0.2.31"]'),'Live lease choice did not arrive');
   if(dropdown!==deviceCard.querySelector('[data-name="source_cidrs"] .cbi-dropdown')||
      dropdown.querySelector('li[data-value="192.0.2.31/32"]')?.textContent.trim()!=='Live lease · 192.0.2.31'||
      chooser.querySelectorAll('input[value="192.0.2.30"]').length!==1||chooser.textContent.includes('Other name')||
      document.activeElement!==manual||manual.value!=='192.0.2.0/28'||summary.textContent!=='Saved desk · 192.0.2.30')
    throw Error('Asynchronous suggestions overwrote static labels or the manual IP draft');
   routes.dispose();panel.remove();

   delete config['desk-route'];
   dhcp=deferred();leases=deferred();started=deferred();dhcpReads=leaseReads=0;
   const home=await navigate();
   await frame();await frame();
   if(dhcpReads||leaseReads)throw Error('A global-only page started device discovery without opening the chooser');
   const blank=openChooser(home.panel);
   await started.promise;
   dhcp.reject(Error('Fixture DHCP read unavailable'));
   leases.resolve({dhcp_leases:[{ipaddr:'192.0.2.34',hostname:'Lease after settings failure'}]});
   await waitForDevice(()=>blank.chooser.querySelector('input[value="192.0.2.34"]'),'Saved DHCP failure blocked live lease fallback');
   if(blank.manual.disabled||!blank.manual.isConnected||dhcpReads!==1||leaseReads!==1)throw Error('Manual IP entry was unavailable following a DHCP read failure');
   home.routes.dispose();home.panel.remove();
   return {routeDeviceDiscovery:true};
  }
  if(routeApplyRegression) {
   const events=[], sessions=[], refreshes=[], closed=[];
   let releaseReceipt,active,revision=0,failing=false,expiredSID;
   const committed=structuredClone(config);
   committed.route={'.name':'route','.type':'policy',id:'main',name:'Home',selection_order:['all:*'],
    default_egress:'proxy',rule_refs:['geo@proxy']};
   config.route={...committed.route,name:'Foreign route draft'};
   const foreign={network:[['set','wan','proto','none']],resproxy:[['set','route','name','Foreign route draft']]};
   const foreignChanges=()=>structuredClone(foreign);
   uci.changes=async()=>foreignChanges();
   uci.save=async()=>{throw Error('Route form saved through the ordinary LuCI session');};
   const routeOnlySession={create:async kind=>{
    if(kind!=='route')throw Error('Route form did not open a private session');
    let base=revision, baseline=structuredClone(committed), draft=structuredClone(committed);
    const sid='route-sid-'+String(sessions.length+1);
    const expired=()=>Object.assign(Error('The route editing session expired.'),{name:'SourceSessionExpired'});
    const dirty=()=>JSON.stringify(draft)!==JSON.stringify(baseline);
    const data={
     load:async pkg=>{if(pkg!=='resproxy')throw Error('Private route session loaded another package');},
     unload:pkg=>{if(pkg!=='resproxy')throw Error('Private route session lost an unrelated package');},
     refreshRoute:async()=>{
      refreshes.push(sid);
      if(expiredSID===sid)throw expired();
      if(dirty())return 'dirty';
      base=revision;
      baseline=structuredClone(committed);
      draft=structuredClone(committed);
      return 'clean';
     },
     sections:(_pkg,type)=>Object.values(draft).filter(row=>!type||row['.type']===type),
     get:(_pkg,section,key)=>key ? draft[section]?.[key] : draft[section],
     add:(_pkg,type,section)=>{
      section ||= 'new-'+Object.keys(draft).length;
      draft[section]={'.name':section,'.type':type};
      return section;
     },
     callAdd:async(_pkg,type,section,values)=>{
      section ||= 'new-'+Object.keys(draft).length;
      draft[section]={'.name':section,'.type':type,...structuredClone(values)};
      return section;
     },
     remove:(_pkg,section)=>{delete draft[section];},
     set:(_pkg,section,key,value)=>{draft[section][key]=value;},
     unset:(_pkg,section,key)=>{delete draft[section][key];},
     resolveSID:(_pkg,section)=>section,
     save:async()=>{
      if(expiredSID===sid)throw expired();
     },
     changes:async()=>{
      if(expiredSID===sid)throw expired();
      return {resproxy:dirty() ? [['set','route','name',draft.route.name]] : []};
     },
     applySources:async id=>{
      if(draft.main.route_apply_id!==id||active)throw Error('Unexpected provisional apply');
      events.push('apply:'+sid);
      if(base!==revision)return 'conflict';
      active={id,sid};
      return 'ok';
     },
     confirmSources:async id=>{
      if(active?.id!==id||active.sid!==sid||failing)throw Error('No approved transaction for this session');
      events.push('confirm:'+sid);
      revision++;base=revision;
      Object.assign(committed,structuredClone(draft));
      baseline=structuredClone(draft);
      active=null;
     },
     rollbackSources:async id=>{
      if(active?.id!==id||active.sid!==sid)throw Error('No transaction for this session to roll back');
      events.push('rollback:'+sid);
      active=null;
     },
     routeRestoreStatus:async()=>{
      events.push('restored:'+sid);
      return revision===base ? 'applied' : 'superseded';
     },
     revertSources:async()=>{
      events.push('revert:'+sid);
      if(expiredSID===sid)throw expired();
      draft=structuredClone(committed);
     },
     closeSources:async()=>{closed.push(sid);}
    };
    sessions.push(data);
    return data;
   }};
   fs.exec_direct=async(path,[command,id]=[])=>{
    if(path!=='/usr/libexec/resproxy-route-apply')return {nodes:[],locations:[],regions:{}};
    if(id&&id!==active?.id)throw Error('Receipt used the wrong nonce');
    events.push(command+(id ? ':id' : ':current'));
    if(command==='queue')return 'queued';
    if(!id)return {id:'',status:'applied'};
    if(failing)return {id,status:'failed'};
    return new Promise(resolve=>{releaseReceipt=()=>resolve({id,status:'applied'});});
   };
   const notices=[];
   ui.addNotification=(_title,node,level)=>notices.push({message:node.textContent,level});
   ui.changes.apply=()=>{throw Error('Route footer delegated to ordinary LuCI Apply');};
   ui.changes.revert=()=>{throw Error('Route footer delegated to ordinary LuCI Revert');};
   const routePage=newRoutesPage(routeOnlySession),otherTab=newRoutesPage(routeOnlySession), cleanTab=newRoutesPage(routeOnlySession);
   const [payload,otherPayload]=await Promise.all([routePage.load(),otherTab.load(),cleanTab.load()]);
   Drafts.write('routes',{dirty:true,fields:{'main.bypass_cidrs':{
    value:'203.0.113.8 # Detected subscription\n192.0.2.40',base:''
   }}});
   const panel=await routePage.render(payload);
   const bypassDraft=panel.querySelector('[data-name="bypass_cidrs"] textarea');
   if (bypassDraft?.value !== '192.0.2.40') throw Error('An older browser draft reinserted detected addresses');
   bypassDraft.value='';
   const footer=routePage.addFooter();
   document.body.append(panel,footer);
   const apply=footer.querySelector('button.cbi-button-apply');
   const status=footer.querySelector('[role=status]');
   if(panel.querySelector('.sbg-route-name').textContent!=='Home'||sessions.length!==3||new Set(sessions).size!==3)
    throw Error('Routes shared a session or opened a foreign ordinary draft');
   if(footer.textContent.includes('Apply unchecked'))throw Error('Routing exposed an unverified Apply path');
   const wait=async(predicate,message)=>{
    for(let attempt=0;attempt<100;attempt++){
     if(predicate())return;
     await new Promise(resolve=>setTimeout(resolve,10));
    }
    throw Error(message);
   };
   function rename(panel,name) {
    panel.querySelector('.sbg-route-rename').click();
    const field=panel.querySelector('input[aria-label="Route list name"]');
    field.value=name;
    field.dispatchEvent(new Event('input',{bubbles:true}));
    field.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
   }
   rename(panel,'Home updated');
   await routePage.handleSave();
   if(committed.route.name!=='Home'||events.length||status.textContent!=='Route draft saved in this tab.')
    throw Error('Ordinary Save committed a route or failed to show its private draft');
   apply.click();
   await wait(()=>releaseReceipt,'The route Apply did not reach the receipt endpoint');
   if(status.textContent!=='Applying route settings…'||routePage.canLeave()||committed.route.name!=='Home'||notices.length)throw Error('Routing reported success or permitted navigation with an unverified receipt');
   if(window.dispatchEvent(new Event('beforeunload',{cancelable:true})))throw Error('Reload was allowed during provisional Apply');
   await routePage.handleSaveApply();
   if(events.filter(event=>event==='apply:route-sid-1').length!==1)throw Error('Duplicate Apply created a second transaction');
   releaseReceipt();
   await wait(()=>routePage.canLeave(),'Successful Apply did not unblock the page');
   if(committed.route.name!=='Home updated'||status.textContent!=='Route settings applied.'||apply.disabled||notices.length)throw Error('Verified Apply did not settle the user-facing state');
   if(!window.dispatchEvent(new Event('beforeunload',{cancelable:true})))throw Error('Reload stayed blocked after confirmed Apply');

   const cleanReturn=newRoutesPage(routeOnlySession);
   cleanReturn.state=cleanTab.state;
   const cleanPanel=await cleanReturn.render(await cleanReturn.load());
   if(sessions.length!==3||cleanReturn.routeData!==sessions[2]||refreshes.join()!=='route-sid-3'||
      cleanPanel.querySelector('.sbg-route-name').textContent!=='Home updated'||cleanReturn.state.routeDraft)
    throw Error('Clean return did not refresh another tab’s committed changes in the same session');
   cleanReturn.dispose();
   expiredSID='route-sid-3';
   const reopened=newRoutesPage(routeOnlySession);
   reopened.state=cleanTab.state;
   await reopened.load();
   if(reopened.routeData!==sessions[3]||!closed.includes('route-sid-3')||reopened.state.routeDraft)
    throw Error('Expired clean session did not reopen');
   reopened.routeData.set('resproxy','route','name','Discovered private draft');
   const recoveredDraft=newRoutesPage(routeOnlySession);
   recoveredDraft.state=reopened.state;
   const recoveredPanel=await recoveredDraft.render(await recoveredDraft.load());
   if(sessions.length!==4||recoveredDraft.routeData!==sessions[3]||!recoveredDraft.state.routeDraft||
      recoveredPanel.querySelector('.sbg-route-name').textContent!=='Discovered private draft')
    throw Error('An unexpected private delta was lost or refreshed against newer settings');
   recoveredDraft.dispose();
   cleanTab.dispose();

   failing=true;
   rename(panel,'Rejected route draft');
   apply.click();
   await wait(()=>routePage.canLeave(),'Failed Apply did not settle');
   if(committed.route.name!=='Home updated'||sessions[0].get('resproxy','route','name')!=='Rejected route draft'||
      panel.querySelector('.sbg-route-name').textContent!=='Rejected route draft'||apply.disabled||
      notices.at(-1)?.level==='info'||!notices.at(-1)?.message.includes('Previous settings restored')||
      events.slice(-3).join()!=='rollback:route-sid-1,queue:current,restored:route-sid-1')throw Error('Failed Apply lost the draft, produced a success, or failed to restore the previous configuration');
   if (!Drafts.read('routes')?.dirty)
    throw Error('Failed Apply erased the browser snapshot needed after a reload');
   routePage.dispose();panel.remove();footer.remove();
   const returningPage=newRoutesPage(routeOnlySession);
   returningPage.state=routePage.state;
   const returningPanel=await returningPage.render(await returningPage.load());
   document.body.append(returningPanel);
   if(sessions.length!==4||returningPage.routeData!==sessions[0]||!refreshes.includes('route-sid-1')||
      returningPanel.querySelector('.sbg-route-name').textContent!=='Rejected route draft')
    throw Error('Returning to Routes discarded the private draft or used a new session');
   returningPage.dispose();returningPanel.remove();

   const secondPanel=await otherTab.render(otherPayload);
   document.body.append(secondPanel);
   rename(secondPanel,'Stale other-tab draft');
   await otherTab.handleSaveApply();
   if(committed.route.name!=='Home updated'||events.at(-1)!=='apply:route-sid-2'||
      !notices.at(-1)?.message.includes('Route settings changed in another tab')||
      sessions[1].get('resproxy','route','name')!=='Stale other-tab draft')
    throw Error('The stale second SID lost its draft, applied or rolled back the first SID');
   document.dispatchEvent(new Event('uci-reverted'));
   if(!otherTab.state.routeDraft)throw Error('Global LuCI Revert discarded a private draft');
   expiredSID='route-sid-2';
   await otherTab.handleSave();
   if(!notices.at(-1)?.message.includes('editing session expired')||
      !otherTab.state.routeDraft||secondPanel.querySelector('.sbg-route-name').textContent!=='Stale other-tab draft')
    throw Error('Session expiry hid the retained private draft or was reported as successful Save');
   let reset=false;
   const secondFooter=otherTab.addFooter();
   document.body.append(secondFooter);
   otherTab.remount=discard=>{
    if(!otherTab.canLeave()||secondFooter.querySelector('.spinning'))throw Error('Reset blocked its own remount');
    discard();
    otherTab.dispose();
    reset=true;
   };
   secondFooter.querySelector('.cbi-button-reset').click();
   await wait(()=>reset,'The route footer did not remount after Reset');
   if(!reset||otherTab.state.routeDraft||events.at(-1)!=='revert:route-sid-2'||committed.route.name!=='Home updated'||
      config.route.name!=='Foreign route draft'||JSON.stringify(await uci.changes())!==JSON.stringify(foreign))
    throw Error('Private Reset changed committed or ordinary LuCI drafts');
   if(!closed.includes('route-sid-2')||otherTab.state.routeSession)throw Error('Reset kept the revoked private session');
   secondPanel.remove();
   secondFooter.remove();
   const afterReset=newRoutesPage(routeOnlySession);
   afterReset.state=otherTab.state;
   const afterResetPanel=await afterReset.render(await afterReset.load());
   document.body.append(afterResetPanel);
   rename(afterResetPanel,'First edit after Reset');
   await afterReset.handleSave();
   if(afterReset.routeData.get('resproxy','route','name')!=='First edit after Reset'||!afterReset.state.routeDraft)
    throw Error('A new edit could not be saved after route Reset');
   afterReset.dispose();
   afterResetPanel.remove();
   Drafts.discardRouting();

   const mutationPage=newRoutesPage(routeOnlySession);
   const mutationPanel=await mutationPage.render(await mutationPage.load());
   document.body.append(mutationPanel);
   const refOption=routeMap.children.find(section=>section.sectiontype==='policy').children.find(field=>field.option==='rule_refs');
   const [bypassOption]=routeMap.lookupOption('bypass_cidrs','main');
   const fixtureSave=mutationPage.routeData.save;
   let rawSaveStarted,releaseRawSave,writes=0;
   const rawSave=new Promise(resolve=>{rawSaveStarted=resolve;});
   const delayedRawSave=new Promise(resolve=>{releaseRawSave=resolve;});
   mutationPage.routeData.save=async function() {
    if(++writes===2) { rawSaveStarted();await delayedRawSave; }
    return fixtureSave.apply(this,arguments);
   };
   const mutationSave=routeMap.save(()=>mutationPage.routeData.set('resproxy','route','rule_refs',['geo@proxy','torrent']),true);
   await Promise.race([rawSave,mutationSave.then(()=>{throw Error('The route save bypassed the delayed mutation fixture');})]);
   const lockedDuringMutation=mutationPanel.querySelector('[data-name="bypass_cidrs"] textarea').disabled;
   releaseRawSave();
   await mutationSave;
   mutationPage.routeData.save=fixtureSave;
   if(!lockedDuringMutation)throw Error('The routing editor accepted changes during the mutation save');
   const stagedRefs=mutationPage.routeData.get('resproxy','route','rule_refs');
   if(Drafts.read('routes')?.fields['route.rule_refs']?.staged!==JSON.stringify(stagedRefs))
    throw Error('A route mutation retained its pre-save draft baseline');
   const unfinished=mutationPanel.querySelector('[data-name="bypass_cidrs"] textarea');
   validation.types.ipaddr=function() { return !!validation.parseIPv4(this.value); };
   bypassOption.isValid=sid=>bypassOption.validate(sid,bypassOption.formvalue(sid))===true;
   unfinished.value='192.0.2.';
   unfinished.dispatchEvent(new Event('input',{bubbles:true}));
   refOption.getUIElement('route').setValue('["geo@proxy"]');
   mutationPanel.querySelector('[data-name="rule_refs"] input').dispatchEvent(new Event('input',{bubbles:true}));
   await mutationPage.beforeLeave();
   mutationPage.dispose();
   mutationPanel.remove();
   // The RPC fixture writes mutations in memory. Reopening the private UCI
   // session reloads the last successful save after the parse rejection.
   mutationPage.routeData.set('resproxy','route','rule_refs',stagedRefs);
   const mutationReturn=newRoutesPage(routeOnlySession);
   mutationReturn.state=mutationPage.state;
   const noticesBefore=notices.length;
   const reentered=await mutationReturn.render(await mutationReturn.load());
   document.body.append(reentered);
   if(notices.length!==noticesBefore||Drafts.read('routes-conflicts'))
    throw Error('Returning to a local incomplete draft reported a foreign route conflict');
   if(reentered.querySelector('[data-name="rule_refs"] input')?.value!=='["geo@proxy"]'||
      reentered.querySelector('[data-name="bypass_cidrs"] textarea')?.value!=='192.0.2.')
    throw Error('Returning to an incomplete local draft lost its edited fields');
   mutationReturn.dispose();
   reentered.remove();

   Drafts.discardRouting();
   const routeSid='b'.repeat(32);
   let retainedData, retained, resumed=0, expireOnResume=false;
   const resumableSession={create:async(kind,saved)=>{
    if(saved) {
     if(saved!==routeSid||!retained)throw Error('Reload resumed the wrong tab’s capability');
     if(expireOnResume)throw Object.assign(Error('The route editing session expired.'),{name:'SourceSessionExpired'});
     resumed++;
    } else {
     retainedData=await routeOnlySession.create(kind);
    }
    return {...retainedData,routeSessionId:routeSid,retainRouteDraft:value=>{retained=value;}};
   }};
   const structural=newRoutesPage(resumableSession);
   const structuralPanel=await structural.render(await structural.load());
   document.body.append(structuralPanel);
   await routeMap.save(()=>{
    const data=structural.routeData;
    const key=data.add('resproxy','rule','qa-telegram');
    for(const [option,value] of Object.entries({name:'Telegram',id:'qa-telegram',action:'proxy',service_packs:['telegram']}))
     data.set('resproxy',key,option,value);
    data.set('resproxy','route','rule_refs',['geo@proxy','qa-telegram@proxy']);
   },true);
   if(Drafts.readRouteSession()!==routeSid||!retained||!Drafts.read('routes')?.dirty)
    throw Error('A structural mutation did not preserve the saved draft and its private session');
   if(!window.dispatchEvent(new Event('beforeunload',{cancelable:true})))
    throw Error('A retained route draft unnecessarily prevented full-document navigation');
   structural.dispose();
   structuralPanel.remove();
   const afterReload=newRoutesPage(resumableSession);
   const afterReloadPanel=await afterReload.render(await afterReload.load());
   document.body.append(afterReloadPanel);
   if(resumed!==1||afterReload.routeData.get('resproxy','qa-telegram','name')!=='Telegram'||!afterReloadPanel.textContent.includes('Telegram'))
    throw Error('Reload lost the new rule or its assignment to the route');
   failing=false;
   // rpcd renumbers anonymous sections after a structural commit. A second
   // edit must use a fresh form in the same workspace and private session.
   const routeChanges=afterReload.routeData.changes;
   const routeConfirm=afterReload.routeData.confirmSources;
   afterReload.routeData.changes=async()=>({resproxy:[['add','qa-telegram','rule'],['reorder','route','3']]});
   afterReload.routeData.confirmSources=async id=>{
    await routeConfirm(id);
    const rule=committed['qa-telegram'];
    delete committed['qa-telegram'];
    committed['cfg-renumbered']={...rule,'.name':'cfg-renumbered'};
   };
   let remounted=false;
   afterReload.remount=discard=>{
    if(typeof discard!=='function')throw Error('A confirmed Apply is blocked by its own LuCI spinner');
    discard();
    remounted=true;
   };
   releaseReceipt=null;
   const publish=afterReload.handleSaveApply();
   await wait(()=>releaseReceipt,'Reloaded structural changes did not reach Apply');
   releaseReceipt();
   await publish;
   if(!remounted||committed['cfg-renumbered']?.name!=='Telegram'||Drafts.readRouteSession()||retained||
      afterReload.beforeLeave!==null||afterReload.state.routeApplyMessage!=='Route settings applied.')
    throw Error('Structural Apply retained stale widgets or lost the confirmed status');
   afterReload.routeData.changes=routeChanges;
   afterReload.routeData.confirmSources=routeConfirm;
   afterReload.dispose();
   afterReloadPanel.remove();
   const committedPage=newRoutesPage(resumableSession);
   committedPage.state=afterReload.state;
   const committedPanel=await committedPage.render(await committedPage.load());
   const committedFooter=committedPage.addFooter();
   document.body.append(committedPanel,committedFooter);
   if(committedPage.routeData.get('resproxy','cfg-renumbered','name')!=='Telegram'||
      committedFooter.querySelector('[role=status]')?.textContent!=='Route settings applied.')
    throw Error('Remounted route form did not read the new section IDs');
   rename(committedPanel,'Second edit after structural Apply');
   releaseReceipt=null;
   const secondApply=committedPage.handleSaveApply();
   await wait(()=>releaseReceipt,'The second Apply stopped at stale section IDs');
   releaseReceipt();
   await secondApply;
   if(committed.route.name!=='Second edit after structural Apply')
    throw Error('The second Apply did not update the right route');
   committedPage.dispose();
   committedPanel.remove();
   committedFooter.remove();

   retained=true;
   expireOnResume=true;
   Drafts.writeRouteSession(routeSid);
   Drafts.write('routes',{dirty:true,fields:{'route.rule_refs':{value:'["obsolete"]',base:'["geo@proxy"]'}}});
   const expiredReload=newRoutesPage(resumableSession);
   await expiredReload.load();
   if(Drafts.readRouteSession()||Drafts.read('routes')||expiredReload.state.routeDraft||
      !notices.at(-1)?.message.includes('router discarded the expired route draft'))
    throw Error('An expired structural draft was silently replaced or reused');
   expiredReload.dispose();

   Drafts.write('routes',{dirty:true,fields:{
    'route.rule_refs':{value:'["geo@proxy","obsolete@proxy"]',base:'["geo@proxy"]'},
    'route.card_names':{value:'{"obsolete":"Ghost"}',base:''},
    'route.name':{value:'Retained draft name',base:'Main'}
   }});
   Drafts.write('routes-conflicts',{'route.rule_refs':{value:'["obsolete"]',base:'["geo@proxy"]'}});
   const withoutSID=newRoutesPage(resumableSession);
   const withoutSIDPanel=await withoutSID.render(await withoutSID.load());
   document.body.append(withoutSIDPanel);
   const remaining=Drafts.read('routes')?.fields;
   if(remaining?.['route.rule_refs']||remaining?.['route.card_names']||remaining?.['route.name']?.value!=='Retained draft name'||
      Drafts.read('routes-conflicts')?.['route.rule_refs']||withoutSIDPanel.textContent.includes('Rule no longer exists'))
    throw Error('A fresh private session restored a detached rule or lost unrelated fields');
   withoutSID.dispose();
   withoutSIDPanel.remove();

   Drafts.discardRouting();
   let bfcacheReloads=0;
   const browserWindow={addEventListener:window.addEventListener.bind(window),location:{reload:()=>bfcacheReloads++}};
   const cached=newRoutesPage(resumableSession,browserWindow);
   const cachedPanel=await cached.render(await cached.load());
   document.body.append(cachedPanel);
   const pageEvent=type=>window.dispatchEvent(new PageTransitionEvent(type,{persisted:true}));
   pageEvent('pagehide');
   pageEvent('pageshow');
   if(bfcacheReloads)throw Error('An unchanged history return needlessly reloaded the route editor');
   pageEvent('pagehide');
   const newer={dirty:true,fields:{'route.name':{base:'Main',value:'Newer cached document'}}};
   Drafts.write('routes',newer);
   pageEvent('pageshow');
   pageEvent('pagehide');
   if(bfcacheReloads!==1||JSON.stringify(Drafts.read('routes'))!==JSON.stringify(newer))
    throw Error('A cached routing document carried stale values back into the current draft');
   cached.dispose();
   cachedPanel.remove();
   Drafts.discardRouting();
   expireOnResume=false;
   const beforeExpiry=newRoutesPage(resumableSession);
   const beforeExpiryPanel=await beforeExpiry.render(await beforeExpiry.load());
   document.body.append(beforeExpiryPanel);
   await routeMap.save(()=>{
    const data=beforeExpiry.routeData;
    const key=data.add('resproxy','rule','renewal-qa');
    for (const [option,value] of Object.entries({id:key,name:'Retained service',action:'proxy',domains:'retained.example'}))
     data.set('resproxy',key,option,value);
    data.set('resproxy','route','rule_refs',['geo@proxy',key+'@proxy']);
   },true);
   const journal=Drafts.read('route-recovery');
   if(journal?.session!==routeSid || !journal.rows.some(row=>row[0]==='renewal-qa'))
    throw Error('A staged rule was not journaled for session recovery');
   expireOnResume=true;
   beforeExpiry.dispose();beforeExpiryPanel.remove();
   const renewed=newRoutesPage(resumableSession);
   await renewed.load();
   if(renewed.routeData.get('resproxy','renewal-qa','name')!=='Retained service' ||
      !renewed.routeData.get('resproxy','route','rule_refs').includes('renewal-qa@proxy') ||
      committed['renewal-qa'] || !renewed.state.routeDraft)
    throw Error('An expired session lost, committed, or detached its staged rule');
   renewed.dispose();
   Drafts.discardRouting();
   expireOnResume=false;
   let deviceView=newRoutesPage(resumableSession), devicePanel, deviceRemount;
   const showDevice=async()=>{
    devicePanel=await deviceView.render(await deviceView.load());
    document.body.append(devicePanel);
    deviceView.remount=(discard,after)=>{deviceRemount=(async()=>{
     await deviceView.beforeLeave?.();
     discard();
     const state=deviceView.state;
     deviceView.dispose();
     devicePanel.remove();
     deviceView=newRoutesPage(resumableSession);
     deviceView.state=state;
     await showDevice();
     await after?.(devicePanel,deviceView);
    })();};
   };
   await showDevice();
   const manualDevice=()=>devicePanel.querySelector('.sbg-device-card-draft .sbg-rule-device-manual input');
   Array.from(devicePanel.querySelectorAll('.sbg-global-add button')).find(button=>button.textContent==='Add rule for a device').click();
   manualDevice().value='192.0.2.';
   expiredSID='route-sid-'+sessions.length;
   await deviceView.handleSaveApply();
   await deviceRemount;
   if(manualDevice()?.value!=='192.0.2.' || devicePanel.querySelector('.sbg-device-card-draft [role=alert]').hidden)
    throw Error('Session renewal removed unfinished device input or its validation');
   manualDevice().value='192.0.2.77';
   expiredSID='route-sid-'+sessions.length;
   releaseReceipt=null;
   const applyBefore=events.filter(event=>event.startsWith('apply:')).length;
   await deviceView.handleSaveApply();
   await wait(()=>releaseReceipt,'A valid device draft did not reach Apply after session renewal');
   releaseReceipt();
   await deviceRemount;
   if(Object.values(committed).filter(row=>row.source_cidrs?.includes('192.0.2.77/32')).length!==1 ||
      events.filter(event=>event.startsWith('apply:')).length!==applyBefore+1 || manualDevice())
    throw Error('One Save & Apply did not commit exactly one recovered device');
   deviceView.dispose();
   devicePanel.remove();
   return {routeApplyRegression:true};
  }
  const routes=newRoutesPage();
  const rulesets=routes;
  if(serviceRuleRegression) {
   const check=(condition,message)=>{if(!condition)throw Error(message);};
   const until=async(predicate,description)=>{
    for(let count=0;count<150;count++){
     if(predicate())return;
     await new Promise(resolve=>setTimeout(resolve,10));
    }
    throw Error(description);
   };
   const snapshot=()=>JSON.stringify(config);
   document.body.append(E('style',{},routeStyles));
   const legacy=(id,key)=>({'.name':id,'.type':'rule',id,name:'Antigravity',preset_key:key,preset_variant:id,
    preset_variant_name:'Fixture '+id,action:'proxy',service_packs:['antigravity']});
   config.oldPack=legacy('oldPack','pack:antigravity');
   config.oldGroup=legacy('oldGroup','group:ww-antigravity');
   config.vpn={'.name':'vpn','.type':'system_vpn',id:'qa-vpn',name:'QA VPN connection',network:'wg_corp'};
   config.route={'.name':'route','.type':'policy',id:'main',name:'QA route',selection_order:['all:*'],default_egress:'proxy',
    rule_refs:['oldPack@proxy','oldGroup@proxy'],route_cards:'{"oldPack":{"id":"profile"},"oldGroup":{"id":"profile"}}'};
   uci.changes=async()=>({});
   let serial=0;
   uci.add=(_package,type)=>{
    const sid='created'+(++serial);
    config[sid]={'.name':sid,'.type':type};
    return sid;
   };
   const view=await routes.render(await routes.load());
   document.body.append(view);
   const panel=()=>view.querySelector('#xroute-rules[open][data-editor]');
   const current=()=>panel()?.querySelector('.sbg-preset-editor[open] .sbg-preset-fields');
   const setting=()=>current()?.querySelector('.sbg-service-torrent input[type=checkbox]');
   const ruleRoot=()=>view.querySelector('[data-policy="main"]');
   const submit=()=>current()?.querySelector('[data-name="_preset_add"] .cbi-button-action');
   const close=async()=>{
    current().querySelector('.sbg-cancel-rule').click();
    await until(()=>!panel(),'Cancel did not close the services editor');
   };
   const open=async(selector)=>{
    ruleRoot().querySelector(selector).click();
    await until(()=>current(),'Services editor did not open');
   };
   const main='.xroute-exit-card > .xroute-exit-body .xroute-exit-service-action';
   const chooseRegion=(region)=>current().querySelector('[data-region="'+region+'"]').click();
   const checkRegion=(region)=>{
    const browsers=current().querySelectorAll('.sbg-service-browser');
    check(browsers.length===1,'The editor rendered more than one service browser');
    const panels=Array.from(browsers[0].querySelectorAll('[data-service-region]'));
    check(panels.length===4 && panels.filter(panel=>panel.getClientRects().length)
     .map(panel=>panel.dataset.serviceRegion).join()===region,'The visible service list did not switch to '+region);
    check(Array.from(current().querySelectorAll('[data-region][aria-pressed="true"]')).map(tab=>tab.dataset.region).join()===region,
     'The region button does not reflect the visible list');
   };
   const browseRegions=(initial)=>{
    checkRegion(initial);
    for (const region of ['ru','cn','ir','ww']) {
     chooseRegion(region);
     checkRegion(region);
    }
   };
   const selectOption=(field,value)=>{
    field.value=value;
    field.dispatchEvent(new Event('change',{bubbles:true}));
   };
   const rulesFor=key=>Object.values(config).filter(rule=>rule.preset_key===key);
   const original=snapshot();
   check(Array.from(ruleRoot().querySelectorAll('a.sbg-assigned-rule-name')).filter(link=>link.textContent==='Google Gemini').length===2,
    'Legacy pack or group rendered an obsolete label');
   await open(main);
   browseRegions('ww');
   check(current().querySelector('input[value="pack:google-gemini"]').checked,'Restored Gemini aliases were not selected');
   check(current().querySelectorAll('.sbg-service-torrent input').length===1 && !current().querySelector('.sbg-torrent-card') &&
    !current().querySelector('.sbg-service-results').contains(setting()),'BitTorrent remains a service card');
   check(setting().labels[0].textContent.trim()==='BitTorrent' && setting().getClientRects().length,
    'BitTorrent checkbox is hidden or missing its accessible name');
   check(current().querySelector('.sbg-service-results').compareDocumentPosition(setting()) & Node.DOCUMENT_POSITION_FOLLOWING,
    'BitTorrent appears before the service results');
   check(setting().compareDocumentPosition(submit()) & Node.DOCUMENT_POSITION_FOLLOWING,'BitTorrent appears after submission controls');
   setting().click();
   const previousToggle=setting();
   const search=current().querySelector('.sbg-service-search');
   const emptyResult=search.parentElement.querySelector('.sbg-muted');
   const government=()=>current().querySelector('input[value="pack:ru-government"]');
   check(government() && !government().getClientRects().length,'Regional services appeared before searching');
   search.value='Government';
   search.dispatchEvent(new Event('input',{bubbles:true}));
   check(emptyResult.hidden && government().getClientRects().length &&
    current().querySelector('[data-region="ww"]').getAttribute('aria-pressed')==='true','Searching global services did not find the Russian service');
   search.value='';
   search.dispatchEvent(new Event('input',{bubbles:true}));
   check(!government().getClientRects().length,'Clearing search did not restore the selected region');
   search.value='BiTtOrReNt';
   search.dispatchEvent(new Event('input',{bubbles:true}));
   check(emptyResult.hidden && setting().getClientRects().length,'BitTorrent search falsely reported no matches');
   search.value='no such service';
   search.dispatchEvent(new Event('input',{bubbles:true}));
   check(!emptyResult.hidden && setting().checked && setting().getClientRects().length,'Service search hid or reset BitTorrent');
   chooseRegion('ir');
   checkRegion('ir');
   check(search.value==='' && emptyResult.hidden,'Switching regions retained the previous search');
   check(setting()===previousToggle && setting().checked && setting().getClientRects().length,'Region change recreated or reset BitTorrent');
   check(current().querySelector('.sbg-service-count').textContent==='Selected: 2','BitTorrent was not counted separately from Gemini');
   await close();
   check(snapshot()===original,'Cancel changed rule definitions or route assignments');

   await open(main);
   check(!setting().checked && current().querySelector('input[value="pack:google-gemini"]').checked,'Reopening retained the cancelled checkbox or lost Gemini');
   setting().click();
   check(snapshot()===original,'Toggling BitTorrent staged changes before Add');
   submit().click();
   await until(()=>!panel(),'Proxy service submission did not close');
   const proxyTorrent=rulesFor('traffic:bittorrent').find(rule=>rule.id!=='torrent');
   check(proxyTorrent?.action==='proxy' && proxyTorrent.protocols.join()==='bittorrent' &&
    config.route.rule_refs.some(ref=>ref===proxyTorrent.id || ref.startsWith(proxyTorrent.id+'@')),
    'BitTorrent was not assigned to selected proxy route');
   check(rulesFor('pack:google-gemini').length===0 && config.route.rule_refs.includes('oldPack@proxy') && config.route.rule_refs.includes('oldGroup@proxy'),
    'Saving preselected Gemini aliases added a duplicate or rewrote existing route refs');

   await open(main);
   check(setting().checked,'Existing attached BitTorrent was not preselected');
   setting().click();
   await close();
   check(config.route.rule_refs.some(ref=>ref===proxyTorrent.id || ref.startsWith(proxyTorrent.id+'@')),'Cancel detached BitTorrent');

   await open('.sbg-device-wan .xroute-exit-service-action');
   check(!setting().checked && current().querySelector('.sbg-service-count').textContent==='Selected: 0','WAN borrowed proxy selections');
   setting().click();
   submit().click();
   await until(()=>!panel(),'WAN BitTorrent-only submission did not close');
   const wanTorrent=rulesFor('traffic:bittorrent').find(rule=>rule.action==='direct' && rule.id!=='torrent');
   check(wanTorrent && config.route.rule_refs.includes(wanTorrent.id+'@wan@inherit'),'WAN BitTorrent-only rule did not use WAN');

   const customMenu=ruleRoot().querySelector('.xroute-exit-card > .xroute-exit-body .xroute-custom-rule-menu');
   customMenu.open=true;
   Array.from(customMenu.querySelectorAll('button')).find(item=>item.textContent==='Add custom route').click();
   await until(()=>current()?.querySelector('.sbg-custom-route-fields'),'Custom connection service editor did not open');
   browseRegions('ww');
   selectOption(current().querySelector('.sbg-custom-route-fields select'),'connection:qa-vpn');
   setting().click();
   check(current().querySelector('.sbg-service-count').textContent==='Selected: 1','Custom connection did not count BitTorrent');
   submit().click();
   await until(()=>!panel(),'Custom connection BitTorrent-only submission did not close');
   const createdPool=Object.values(config).find(row=>row['.type']==='pool' && row.connection_target==='qa-vpn');
   check(createdPool && config.route.rule_refs.some(ref=>ref.endsWith('@'+createdPool.id) &&
    rulesFor('traffic:bittorrent').some(rule=>ref.startsWith(rule.id+'@'))),
    'BitTorrent-only custom route did not keep its chosen connection');

   const connectionChip='.xroute-custom-traffic a.sbg-assigned-rule-name';
   await open(connectionChip);
   check(setting().checked && !current().querySelector('input[value="pack:google-gemini"]').checked &&
    !current().querySelector('[data-name="_preset_outage_action"], .sbg-service-destination'),
    'A custom connection chip opened the wrong service list or exposed route settings');
   current().querySelector('input[value="pack:youtube"]').click();
   submit().click();
   await until(()=>!panel(),'Saving from the custom connection chip did not close');
   const youtube=rulesFor('pack:youtube')[0];
   check(youtube.proxy_outage_action==='inherit' && config.route.rule_refs.includes(youtube.id+'@'+createdPool.id),
    'Saving from a chip lost its chosen connection or route failure settings');

   await open('.sbg-device-wan a.sbg-assigned-rule-name');
   check(setting().checked && !current().querySelector('input[value="pack:youtube"]').checked,
    'The WAN chip opened another connection’s service list');
   await close();

   await open('.sbg-device-wan .xroute-exit-service-action');
   chooseRegion('ru');
   checkRegion('ru');
   current().querySelector('input[value="geoip:ru"]').click();
   chooseRegion('cn');
   checkRegion('cn');
   check(current().querySelector('input[value="geoip:ru"]').checked,'Switching regions discarded the Russian selection');
   submit().click();
   await until(()=>!panel(),'Saving a regional WAN rule did not close');
   const ruGeo=rulesFor('geoip:ru').find(rule=>rule.id!=='geo');
   check(ruGeo && config.route.rule_refs.some(ref=>ref.startsWith(ruGeo.id+'@wan')),'Russian rule was not saved to WAN');
   await open('.sbg-device-wan [data-anchor="'+ruGeo.id+'"] a.sbg-assigned-rule-name');
   browseRegions('ru');
   await close();

   const oldRule=ruleRoot().querySelector('[data-anchor="oldPack"] a.sbg-assigned-rule-name');
   const beforeChip=snapshot();
   oldRule.click();
   await until(()=>current()?.querySelector('input[value="pack:google-gemini"]')?.checked,'Opening a legacy Gemini chip did not recognize the existing rule');
   check(submit().textContent==='Save changes' && !current().querySelector('[data-name="_preset_outage_action"]'),
    'The chip opened the old variant editor');
   submit().click();
   await until(()=>!panel(),'Editing a restored Gemini preset did not close');
   check(snapshot()===beforeChip,'Saving a service chip without changes rewrote the route or a shared legacy definition');

   await open(main);
   check(!current().querySelector('input[value="pack:whatsapp"], input[value="pack:facebook"]'),
    'Legacy Meta services were offered for new rules');
   const meta=current().querySelector('input[value="pack:meta"]');
   const metaSearch=current().querySelector('.sbg-service-search');
   metaSearch.value='WhatsApp';
   metaSearch.dispatchEvent(new Event('input',{bubbles:true}));
   check(meta?.getClientRects().length,'Searching for a Meta service did not find the combined card');
   meta.click();
   submit().click();
   await until(()=>!panel(),'Meta service submission did not close');
   const combined=rulesFor('pack:meta')[0];
   check(combined?.service_packs.join()==='meta' && config.route.rule_refs.some(ref=>ref===combined.id || ref.startsWith(combined.id+'@')),
    'Meta did not create a single service rule');

   config.legacyWA={'.name':'legacyWA','.type':'rule',id:'legacyWA',name:'WhatsApp',preset_key:'pack:whatsapp',action:'proxy',service_packs:['whatsapp']};
   config.legacyFB={'.name':'legacyFB','.type':'rule',id:'legacyFB',name:'Facebook',preset_key:'group:ww-facebook',action:'proxy',service_packs:['facebook']};
   config.route.rule_refs.push('legacyFB@wan');
   config.source={'.name':'source','.type':'subscription',id:'warp-test',name:'Cloudflare WARP · MASQUE',kind:'manual'};
   config.main.package_policy='path:subscription:warp-test';
   config.device={'.name':'device','.type':'policy',id:'device',name:'Lab devices',source_cidrs:['192.0.2.7/32','192.0.2.8/32'],
    device_rules:'1',selection_order:['all:*'],rule_refs:['oldPack@proxy','oldGroup@proxy','legacyWA@proxy'],
    route_cards:'{"oldPack":{"id":"one"},"oldGroup":{"id":"two"},"legacyWA":{"id":"one"}}'};
   const devices=await routes.render(await routes.load());document.body.append(devices);
   const packageChoice=devices.querySelector('[data-name="package_policy"] select');
   check(packageChoice?.selectedOptions[0]?.textContent==='Cloudflare WARP · MASQUE',
    'Router package downloads did not restore the source by name');
   const device=()=>devices.querySelector('[data-policy="device"]');
   check(device()?.querySelectorAll('.xroute-exit-card').length>=2,'Device delete fixture did not exercise multiple top-level cards');
   const deviceEditor=()=>devices.querySelector('#xroute-rules[open][data-editor]');
   const deviceOption=id=>deviceEditor()?.querySelector('input[value="pack:'+id+'"]');
   const showDeviceServices=async()=>{
    const service=device().querySelector('[data-anchor="legacyWA"]');
    service.closest('.xroute-exit-card').querySelector('.xroute-exit-service-action').click();
    await until(()=>deviceOption('whatsapp')?.checked,'Legacy WhatsApp was not selected in its original card');
   };
   const originalReferences=config.device.rule_refs.slice();
   await showDeviceServices();
   deviceOption('meta').click();
   check(!deviceOption('whatsapp').checked,'Selecting Meta left its legacy WhatsApp box checked');
   deviceEditor().querySelector('.sbg-cancel-rule').click();
   await until(()=>!deviceEditor(),'Cancelling the Meta replacement did not close');
   check(JSON.stringify(config.device.rule_refs)===JSON.stringify(originalReferences),'Cancel modified legacy routing');
   await showDeviceServices();
   deviceOption('meta').click();
   deviceEditor().querySelector('[data-name="_preset_add"] .cbi-button-action').click();
   await until(()=>!deviceEditor(),'Saving the Meta replacement did not close');
   check(!config.device.rule_refs.includes('legacyWA@proxy') && config.route.rule_refs.includes('legacyFB@wan') &&
    rulesFor('pack:meta').some(rule=>config.device.rule_refs.some(ref=>ref===rule.id || ref.startsWith(rule.id+'@'))),
    'Meta did not replace the old attachment or changed the separate WAN rule');
   const deleteDevice=()=>device()?.querySelector('.sbg-route-item .sbg-profile-actions button[aria-label="Delete route"]');
   check(deleteDevice()?.closest('[hidden]'),'Profile deletion appeared outside reorder mode');
   devices.querySelector('.sbg-rule-order-edit').click();
   check(deleteDevice() && !deleteDevice().closest('[hidden]'),'Multi-card device profile did not have a header delete action');
   const mainProfile=devices.querySelector('[data-policy="main"]');
   check(!mainProfile.querySelector('.sbg-profile-actions button[aria-label="Move up"], .sbg-profile-actions button[aria-label="Move down"]'),
    'The global profile could be moved with the device profiles');
   deleteDevice().click();
   const modal=()=>document.querySelector('body.modal-overlay-active .modal');
   modal().querySelector('.cbi-button:not(.cbi-button-negative)').click();
   check(config.device && document.activeElement===deleteDevice(),'Cancel removed the device profile or lost focus');
   deleteDevice().click();
   modal().querySelector('.cbi-button-negative').click();
   await until(()=>!config.device && !modal(),'Deleting a multi-card device profile did not remove it');
   check(config.route.id==='main' && config.oldPack && config.oldGroup,'Deleting device rules affected shared rules or the global profile');
   return {serviceRuleRegression:true};
  }
  if(sourceCardsRegression) {
   const check=(ok,message)=>{if(!ok)throw Error(message);};
   const until=async(fn,message)=>{
    for(let n=0;n<200;n++){
     if(fn())return;
     await new Promise(resolve=>setTimeout(resolve,10));
    }
    throw Error(message+' '+(document.querySelector('.sbg-source-feedback:not([hidden])')?.textContent || ''));
   };
   const originalRef='a'.repeat(64), nextRef='b'.repeat(64);
   let live={
    main:{'.name':'main','.type':'main',enabled:'0'},
    remote:{'.name':'remote','.type':'subscription',id:'sub-remote',name:'Remote',kind:'subscription',
     url:'https://remote.example/old',update_mode:'manual',fetch_via:'direct-only'},
    file:{'.name':'file','.type':'subscription',id:'sub-local',name:'Local file',kind:'manual',update_mode:'manual',input_ref:originalRef},
    route:{'.name':'route','.type':'policy',id:'main',backup_connection:'subscription:sub-local',backup_mode:'priority'}
   };
   const applied=[], requests=[], states={'sub-local':{nodes:1,state:'success'},'sub-remote':{nodes:2,state:'success'}};
   let sequence=0;
   const clone=value=>structuredClone(value);
   function session() {
    let base=clone(live), staged=clone(live), data=clone(live), rollback;
    let expired=false;
    function checkSession() {
     if(expired) throw Object.assign(Error('The subscription editing session expired.'),{name:'SourceSessionExpired'});
    }
    const changes=()=>Object.keys({...base,...staged}).filter(sid=>JSON.stringify(base[sid])!==JSON.stringify(staged[sid]))
     .map(sid=>[base[sid] ? (staged[sid] ? 'set' : 'remove') : 'add',sid,'name']);
    function loadCurrent() {
     data=clone(live);
     for(const [,sid] of changes()) {
      if(staged[sid])data[sid]=clone(staged[sid]);
      else delete data[sid];
     }
    }
    return {
     loadPackage:async()=>{}, load:async()=>{}, unload:loadCurrent,
     callLoad:async()=>{checkSession();return clone(staged);},
     get:(_package,sid,option)=>option ? data[sid]?.[option] : data[sid],
     sections:(_package,type)=>Object.values(data).filter(row=>!type||row['.type']===type),
     resolveSID:(_package,sid)=>sid,
     set:(_package,sid,key,value)=>{data[sid][key]=value;},
     unset:(_package,sid,key)=>{delete data[sid][key];},
     remove:(_package,sid)=>{delete data[sid];},
     add:(_package,type,named)=>{
      const sid=named||('draft'+ ++sequence);
      data[sid]={'.name':sid,'.type':type,'.anonymous':!named};
      return sid;
     },
     callAdd:async(_package,type,named,values)=>{
      const sid=named||('moved'+ ++sequence);
      staged[sid]=data[sid]={'.name':sid,'.type':type,'.anonymous':!named,...clone(values)};
      return sid;
     },
     callSet:async(_package,sid,values)=>Object.assign(staged[sid],values),
     save:async()=>{
      for(const [sid,draft] of Object.entries(data)) {
       if(draft['.type']!=='cascade' || !sid.startsWith('draft'))continue;
       draft['.name']='cfg'+ ++sequence;
       data[draft['.name']]=draft;
       delete data[sid];
      }
      staged=clone(data);
     },
     changes:async()=>{checkSession();return {resproxy:changes()};},
     expire:()=>{expired=true;},
     applySources:async()=>{rollback=clone(live); live=clone(staged); applied.push(clone(live));},
     confirmSources:async()=>{base=clone(live);},
     rollbackSources:async()=>{live=rollback;},
     closeSources:async()=>{}
    };
   }
   const primary=session(), ordinary=session();
   await primary.load('resproxy');
   primary.sourceBaseline=clone(primary.sections('resproxy'));
   const sourceSession=instantiate(sources.source_session,{baseclass});
   sourceSession.create=async()=>session();
   fs.exec=async(path,args)=>{
    if(path==='/usr/libexec/resproxy-refresh'){
     requests.push(args[0]);
     states[args[0]]={nodes:2,state:'success',requests:[{id:args[1],state:'success'}]};
     return {code:0};
    }
    return {code:0};
   };
   const connectionInput={...rawProxyInput,file:async()=>({ref:nextRef,nodes:2,skipped:0}),text:async()=>({ref:nextRef,nodes:2,skipped:0})};
   const connectionForms=instantiate(sources.connection_forms,{baseclass,fs,form,rpc,systemUci:ordinary,ui,validation,entityNames,safeDOM,locationPicker,wizardDialog,_});
   connectionForms.systemVPNs=async()=>null;
   connectionForms.addSystemVPNs=()=>null;
   const choices=['c','d'].map((digit,index)=>({id:digit,subscription:'sub-remote',label:'Test '+index,protocol:'vless',value:'location:'+digit.repeat(24)}));
   fs.read_direct=async()=>({nodes:choices,locations:[],regions:{}});
   let wizardWrite;
   const warpModule=instantiate(sources.warp_setup,{baseclass,fs,safeDOM,wizardDialog:routerWizardDialog,_});
   const warpSetup={description:warpModule.description,
    settings:async()=>({[originalRef]:{transport:'h2',endpoint:'162.159.198.2:443',sni:'edge.example.test',fragment:true}}),
    open(_opener,save){wizardWrite=save({ref:'e'.repeat(64),mode:'masque'});}};
   L.hasViewPermission=()=>true;
   document.documentElement.dir='rtl';
   document.body.append(E('style',{},routeStyles));
   sbgTheme.decorate=(node)=>{node.classList.add('sbg-page');node.style.maxWidth='320px';return node;};
   const lookupPage=()=>instantiate(sources.subscription,{sbgTheme,Page,Drafts,plugins:{render:()=>E('div')},form,IntervalValue,fs,
    systemUci:ordinary,sourceSession,ui,monitor:{sources:async()=>states},safeDOM,entityNames,unicodeText,connectionInput,
    connectionForms,locationPicker,warpSetup,xdriveSetup:{},_});
   let view=lookupPage(), element, mounts=0;
   view.state={sourceSession:Promise.resolve(primary),sourceDraft:true,openSources:{file:true,remote:true}};
   // Stage the neighbor on the server, then type a further change in its widget.
   primary.set('resproxy','remote','url','https://remote.example/staged');
   await primary.save();
   async function render(){
    element?.remove();
    element=await view.render(await view.load());
    document.body.append(element);
    await view.updateSourceStatus?.();
    mounts++;
   }
   const remount=(callback,afterRender)=>{void Promise.resolve(view.beforeLeave()).then(async()=>{
    callback();
    const saved=view.state;
    view.dispose();
    view=lookupPage();
    view.state=saved;
    view.remount=remount;
    await render();
    await afterRender?.(element,view);
   });};
   view.remount=remount;
   await render();
   const row=sid=>element.querySelector('.cbi-section-node[data-section-id="'+sid+'"]');
   const field=(sid,name)=>row(sid).querySelector('[data-name="'+name+'"]');
   const text=(sid,name)=>field(sid,name).querySelector('input,textarea');
   const click=(sid,selector)=>row(sid).querySelector(selector).click();
   const enter=(input,value)=>{input.value=value;input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));};
   const save=sid=>click(sid,'[data-name="_save_load"] button');
   await until(()=>row('file').querySelector('.sbg-source-status').textContent.includes('HTTP/2 (TCP) · 162.159.198.2:443 · SNI edge.example.test · TLS fragmentation'),
    'The collapsed WARP source did not show its saved MASQUE settings');
   await until(()=>!field('remote','_refresh').hidden,'URL refresh action did not appear');
   check(!field('file','kind').checkVisibility() && !field('file','_manual_input').checkVisibility(),'Saved manual source shows blank connection fields');
   check(!field('remote','kind').checkVisibility() && field('remote','url').checkVisibility(),'Saved URL source settings are incorrect');
   check(row('remote').querySelector('.sbg-source-heading .sbg-source-refresh[aria-label="Refresh subscription"]') &&
    row('remote').querySelector('.sbg-source-heading .sbg-source-delete[aria-label="Delete source"]'),'Header actions are missing accessible labels');
   click('file','.sbg-source-replace');
   click('file','[data-name="_manual_file"] button');
   await until(()=>row('file').querySelector('.sbg-source-file-ready').textContent.includes('2'),'File readiness did not appear inline');
   click('file','.sbg-source-cancel-replace');
   await until(()=>!field('file','_manual_input').checkVisibility(),'Cancel did not close replacement');
   check(live.file.input_ref===originalRef && view.sourceData.get('resproxy','file','input_ref')===originalRef,'Cancel changed the active input reference');
   enter(text('remote','url'),'https://remote.example/unsaved');
   enter(text('file','name'),'Renamed file');
   primary.expire();
   save('file');
   await until(()=>mounts===2,'Scoped save failed');
   check(applied.length===1 && live.file.name==='Renamed file' && live.file.input_ref===originalRef &&
    live.remote.url==='https://remote.example/old' && requests.length===0,'Rename applied a neighbor or reloaded the file');
   check(text('remote','url').value==='https://remote.example/unsaved' &&
    view.sourceData.get('resproxy','remote','url')==='https://remote.example/staged','Scoped save lost a browser or server draft');
   click('file','.sbg-source-replace');
   click('file','[data-name="_manual_file"] button');
   await until(()=>!row('file').querySelector('.sbg-source-file-ready').hidden,'Replacement upload failed');
   save('file');
   await until(()=>mounts===3,'Scoped replacement failed');
   check(live.file.id==='sub-local' && live.file.input_ref===nextRef && requests.join()==='sub-local','Replacement changed identity or refreshed another source');
   await until(()=>!row('file').querySelector('.sbg-source-delete').disabled,'Loading state did not finish');
   click('file','.sbg-source-delete');
   const modal=()=>document.querySelector('body.modal-overlay-active .modal');
   await until(modal,'Delete did not ask for confirmation');
   check(modal().textContent.includes('Renamed file'),'Delete dialog does not name the source');
   modal().querySelector('button:not(.cbi-button-negative)').click();
   await until(()=>!modal()&&!row('file').querySelector('.sbg-source-delete').disabled,'Delete cancellation did not finish');
   check(live.file.id==='sub-local','Cancel removed the source');
   click('file','.sbg-source-delete');
   await until(modal,'Delete confirmation did not reopen');
   modal().querySelector('.cbi-button-negative').click();
   await until(()=>!row('file'),'Confirmed deletion was not staged');
   check(live.file.id==='sub-local','Deletion was applied before the footer action');
   Array.from(element.querySelectorAll('button')).find(button=>button.textContent==='Add a subscription or server').click();
   await until(()=>element.querySelector('[data-section-id^="draft"] [data-name="kind"] select'),'New source did not open');
   const next=element.querySelector('[data-section-id^="draft"] [data-name="kind"] select').closest('[data-section-id]').dataset.sectionId;
   check(field(next,'kind').checkVisibility(),'New card does not let the user choose a source type');
   enter(text(next,'name'),'New manual');
   const selector=field(next,'kind').querySelector('select');
   enter(selector,'manual');
   await until(()=>text(next,'_manual_input').checkVisibility(),'Selecting manual did not show the import controls');
   enter(text(next,'_manual_input'),'socks://198.51.100.20:1080#Fixture');
   save(next);
   await until(()=>mounts===5,'Creating a source in its own transaction failed');
   check(Object.values(live).some(item=>item.name==='New manual' && item.input_ref===nextRef &&
    item.kind==='manual' && item.id) && live.file.id==='sub-local' && !view.sourceData.get('resproxy','file'),
    'Adding a source lost or applied the independently staged removal');
   Array.from(element.querySelectorAll('button')).find(button=>button.textContent==='Add a subscription or server').click();
   await until(()=>element.querySelector('[data-section-id^="draft"] [data-name="kind"] select'),'New file draft did not open');
   const pending=element.querySelector('[data-section-id^="draft"] [data-name="kind"] select').closest('[data-section-id]').dataset.sectionId;
   enter(field(pending,'kind').querySelector('select'),'manual');
   await until(()=>text(pending,'_manual_input').checkVisibility(),'Manual link did not appear before file selection');
   click(pending,'[data-name="_manual_file"] button');
   await until(()=>!row(pending).querySelector('.sbg-source-file-ready').hidden,'File did not validate without a source name');
   check(!field(pending,'_manual_input').checkVisibility(),'A successful file upload kept its alternative link field visible');
   save(pending);
   await until(()=>!row(pending).querySelector('.sbg-source-feedback').hidden,'A missing file source name was not validated');
   check(row(pending).querySelector('.sbg-source-feedback').textContent==='Enter a name of up to 120 characters.' &&
    !field(pending,'_manual_input').checkVisibility(),'The uploaded file still required a connection link');
   const beforeWizard=mounts;
   Array.from(element.querySelectorAll('button')).find(button=>button.textContent==='Connect Cloudflare WARP').click();
   check(wizardWrite,'An uploaded source draft blocked registration');
   await wizardWrite;
   await until(()=>mounts>beforeWizard,'The wizard did not reopen the source editor');
   check(live.remote.url==='https://remote.example/old' && live.file.id==='sub-local' &&
    Object.values(live).some(source=>source.input_ref==='e'.repeat(64)) && view.state.uploads.has(pending),
    'Saving WARP applied or lost a neighboring draft');
   await until(()=>row(pending)?.querySelector('.sbg-source-delete:not(:disabled)'),'The wizard left draft deletion disabled');
   const published=applied.length;
   click(pending,'.sbg-source-delete');
   await until(()=>!row(pending),'Deleting the unfinished upload left its source visible');
   check(applied.length===published && !view.state.uploads.has(pending) && !view.sourceData.get('resproxy',pending),
    'Deleting an uploaded draft applied it or kept its reference');
   const cascade=()=>element.querySelector('.sbg-cascade-editor .cbi-section-node');
   const cascadeSettings=()=>cascade()?.querySelector('.sbg-cascade-settings');
   const disclosures=element.querySelector('.sbg-cascade-editor').closest('details');
   disclosures.open=true;
   Array.from(disclosures.querySelectorAll('button')).find(button=>button.textContent==='Add cascade').click();
   await until(cascade,'Creating a cascade did not add an editable card');
   check(cascade().closest('details').open && cascadeSettings()?.open && document.activeElement===cascade().querySelector('[data-name="name"] input'),
    'Adding a cascade did not open and focus the new card');
   enter(cascade().querySelector('[data-name="name"] input'),'Scoped cascade');
   enter(cascade().querySelector('[data-name="transit"] select'),choices[0].value);
   enter(cascade().querySelector('[data-name="exit"] select'),choices[1].value);
   const beforeCascade=mounts;
   const cascadeSave=cascade().querySelector('.sbg-cascade-save');
   check(cascadeSave && cascade().querySelectorAll('.sbg-cascade-save').length===1,'Cascade card did not have a single Save action');
   cascadeSave.click();
   await until(()=>mounts>beforeCascade,'The cascade was not saved');
   check(cascade()?.closest('details').open && !cascadeSettings()?.open && document.activeElement===cascade().querySelector('h4') &&
    cascade().querySelector('.sbg-connection-heading .sbg-source-delete')?.checkVisibility() &&
    !cascade().querySelector('[data-name="name"] input').checkVisibility({contentVisibilityAuto:true}),
    'Saving a cascade did not leave a compact card with a visible title and delete button');
   check(Object.values(live).some(item=>item['.type']==='cascade' && item.id && item.transit===choices[0].value &&
    item.exit===choices[1].value) && live.remote.url==='https://remote.example/old' && live.file.id==='sub-local',
    'Saving a cascade did not isolate its changes');
   const reopened=lookupPage();
   const reopenedView=await reopened.render(await reopened.load());
   document.body.append(reopenedView);
   check(reopenedView.querySelector('.sbg-cascade-editor').closest('details').open &&
    !reopenedView.querySelector('.sbg-cascade-settings').open,
    'Reopening Subscriptions did not show the saved cascade as a compact card');
   reopened.dispose();reopenedView.remove();
   cascadeSettings().querySelector('summary').click();
   check(cascadeSettings().open && cascade().querySelector('[data-name="transit"] select').value===choices[0].value,
    'Opening cascade settings did not restore its configured entry');
   enter(cascade().querySelector('[data-name="name"] input'),'Renamed cascade');
   const beforeLocalSave=mounts;
   view.sourceData.expire();
   await view.handleSave();
   await until(()=>mounts>beforeLocalSave && !cascadeSettings().open && cascade().querySelector('h4').textContent==='Renamed cascade',
    'The footer Save did not finish in its renewed session');
   check(!cascadeSettings().open && cascade().querySelector('h4').textContent==='Renamed cascade' &&
    Object.values(live).some(item=>item.name==='Scoped cascade'),
    'The footer Save did not collapse the edited cascade or applied it prematurely');
   cascadeSettings().querySelector('summary').click();
   const beforeApply=applied.length;
   view.sourceData.expire();
   await view.handleSaveApply();
   await until(()=>applied.length>beforeApply && !cascadeSettings().open,
    'The footer Save & Apply did not finish in its renewed session');
   check(!cascadeSettings().open && Object.values(live).some(item=>item.name==='Renamed cascade'),
    'The footer Save & Apply did not apply and collapse the edited cascade');
   check(applied.length===beforeApply+1 && !live.file && !live.route.backup_connection && !live.route.backup_mode,
    'Renewal applied more than once or restored a deleted source reference');
   for (const [label, amount, unit, seconds] of [
    ['Default interval', null, '60', '1800'], ['Minutes interval', '25', '60', '1500'],
    ['Hours interval', '1', '3600', '3600'], ['Maximum interval', '24', '3600', '86400']
   ]) {
    const addSource=()=>Array.from(element.querySelectorAll('button')).find(button=>button.textContent==='Add a subscription or server' && !button.disabled);
    await until(addSource,'Adding a URL source stayed disabled');
    const sourceKinds=()=>Array.from(element.querySelectorAll('.sbg-source-settings [data-name="kind"] select'));
    const sourceID=select=>select.closest('[data-section-id]').dataset.sectionId;
    const existing=new Set(sourceKinds().map(sourceID));
    addSource().click();
    const draftKind=()=>sourceKinds().find(select=>!existing.has(sourceID(select)));
    await until(draftKind,'New URL source did not open');
    const card=sourceID(draftKind());
    enter(draftKind(),'subscription');
    enter(field(card,'update_mode').querySelector('select'),'automatic');
    check(text(card,'update_interval_seconds') && !field(card,'update_interval_seconds').classList.contains('hidden'),
     'Automatic interval was inactive. Source '+card+' kind '+draftKind().value+' mode '+field(card,'update_mode').querySelector('select').value+
     ' interval '+field(card,'update_interval_seconds').className);
    enter(text(card,'name'),label);
    enter(text(card,'url'),'https://interval.example/'+seconds);
    const units=field(card,'update_interval_seconds').querySelector('select');
    if (amount === null) check(units.value===unit && text(card,'update_interval_seconds').value==='30','The default URL interval changed');
    else {
     enter(units,unit);
     enter(text(card,'update_interval_seconds'),amount);
    }
    await until(()=>row(card)?.querySelector('[data-name="_save_load"] button:not(:disabled)'),'URL save remained disabled');
    save(card);
    const savedInterval=()=>Object.values(live).find(item=>item.name===label);
    await until(()=>savedInterval() || view.state.sourceErrors.get(card),'URL save did not settle for '+label);
    check(!view.state.sourceErrors.get(card),'The URL card rejected '+label+': '+view.state.sourceErrors.get(card));
    check(savedInterval().update_interval_seconds===seconds,
     'The URL card did not save '+label+' in seconds: '+JSON.stringify(savedInterval()));
    await until(()=>!row(card),'The saved URL editor was not reopened');
   }
   const cascadeRows=()=>[...element.querySelectorAll('.sbg-cascade-editor .cbi-section-node')];
   const addCascade=()=>Array.from(element.querySelectorAll('.sbg-cascade-editor button')).find(button=>button.textContent==='Add cascade');
   addCascade().click();
   await until(()=>cascadeRows().length===2,'Second cascade did not open');
   const [savedCascade,unsavedCascade]=cascadeRows();
   enter(unsavedCascade.querySelector('[data-name="name"] input'),'Other cascade draft');
   const savedSettings=savedCascade.querySelector('.sbg-cascade-settings');
   savedSettings.querySelector('summary').click();
   enter(savedSettings.querySelector('[data-name="name"] input'),'Final cascade');
   const beforeRename=mounts;
   view.sourceData.expire();
   savedSettings.querySelector('.sbg-cascade-save').click();
   await until(()=>mounts>beforeRename,'Editing the saved cascade did not finish after private session expiry');
   const [updatedCascade,retainedCascade]=cascadeRows();
   check(updatedCascade.querySelector('h4').textContent==='Final cascade' && !updatedCascade.querySelector('.sbg-cascade-settings').open &&
    retainedCascade.querySelector('.sbg-cascade-settings').open && retainedCascade.querySelector('[data-name="name"] input').value==='Other cascade draft' &&
    !Object.values(live).some(item=>item.name==='Other cascade draft'),
    'Saving one cascade hid, changed or applied the neighboring cascade draft');
   return {sourceCards:true};
  }
  if(beta210Regression) {
   const until=async(predicate,description)=>{
    for(let attempt=0;attempt<150;attempt++){
     if(predicate())return;
     await new Promise(resolve=>setTimeout(resolve,10));
    }
    throw Error(description);
   };
   const check=(condition,message)=>{if(!condition)throw Error(message);};
   document.body.append(E('style',{},routeStyles));
   L.hasViewPermission=()=>writable;
   uci.unload=()=>{};
   uci.changes=async()=>({});
   let serial=0;
   uci.add=(_package,type)=>{
    const key='added'+(++serial);
    config[key]={'.name':key,'.type':type};
    return key;
   };
   config.custom={'.name':'custom','.type':'rule',id:'custom',name:'First custom',action:'proxy',domains:'qa.example'};
   config.other={'.name':'other','.type':'rule',id:'other',name:'Second custom',action:'proxy',domains:'another.example'};
   config.route={'.name':'route','.type':'policy',id:'clients',name:'QA route',source_cidrs:['192.0.2.20/32'],
    selection_order:['all:*'],default_egress:'proxy',rule_refs:['geo@proxy','custom@proxy','other@proxy'],
    route_cards:JSON.stringify({'@undefined':{id:'card-ghost',target:'proxy'},'@card-lab':{id:'card-lab',target:'proxy'},
     custom:{id:'card-lab'},other:{id:'card-lab'}})};
   runtimeStatus.routeCards=async()=>({running:true,policies:{'resproxy-clients':{runtime_confirmed:true,selected:'manual',
    node:{available:false,label:'Manual WireGuard',latest_delay_ms:null}},
    'resproxy-clients:geo':{runtime_confirmed:true,runtime_selected:'block',wan_fallback_active:true}}});
   const routeView=await routes.render(await routes.load());
   document.body.append(routeView);
   const route=routeView.querySelector('[data-policy="clients"]');
   await until(()=>route.textContent.includes('Manual WireGuard · Active'),'Confirmed manual node waited for probes');
   const panel=()=>routeView.querySelector('#xroute-rules[open][data-editor]');
   const openRule=async(name)=>{
    routeView.querySelector('.sbg-rule-unit[data-anchor="'+name+'"] a.sbg-assigned-rule-name').click();
    await until(()=>panel()?.dataset.ruleId===name,'Could not open '+name);
   };
   await openRule('custom');
   check(panel().querySelector('[data-rule-section="custom"]').closest('[data-sbg-independent]')?.classList.contains('sbg-custom-rule-card'),
    'First custom editor did not set its own draft boundary');
   await openRule('other');
   const markers=Array.from(panel().querySelectorAll('.sbg-custom-rule-card[data-sbg-independent]'));
   check(markers.length===1 && markers[0].querySelector('[data-rule-section="other"]'),'Previous custom editor retained its draft boundary');
   panel().querySelector('.sbg-close-rule-editor').click();
   await until(()=>!panel(),'Custom editor did not close');
   routeView.querySelector('[data-policy="clients"] .sbg-start-custom').click();
   await until(()=>panel()?.querySelector('.sbg-rule-local-draft'),'Scoped custom editor did not open');
   const draft=panel().querySelector('.sbg-rule-local-draft');
   draft.querySelector('input[type=text]').value='Custom route card audit';
   draft.querySelector('textarea').value='card.example';
   draft.querySelector('.sbg-custom-rule-save button').click();
   await until(()=>!panel(),'Saving custom rule did not close the editor');
   const cards=JSON.parse(config.route.route_cards);
   check(!cards['@undefined'] && cards['@card-lab'] && config.route.rule_refs.some(ref=>ref.startsWith('rule-added')),
    'Adding a custom rule lost the route layout or retained @undefined: '+JSON.stringify({cards,refs:config.route.rule_refs}));
   routeView.remove();
   writable=false;
   const readonlyView=await routes.render(await routes.load());
   document.body.append(readonlyView);
   check(routeMap.readonly,'Read-only rendering fixture had write rights');
   for (const id of ['geo','other']) {
    const unit=readonlyView.querySelector('.sbg-rule-unit[data-anchor="'+id+'"]');
    check(unit?.querySelector('span.sbg-assigned-rule-name') && !unit.querySelector('a.sbg-assigned-rule-name, .sbg-rule-chip-remove'),
     'Read-only rule '+id+' exposed edit or remove actions');
   }
   check(!readonlyView.querySelector('#xroute-rules[open]'),'Read-only routing opened a rule editor');
   readonlyView.remove();
   writable=true;
   config.main.enabled='1';
   const warpSetup=instantiate(sources.warp_setup,{baseclass,fs,safeDOM,wizardDialog,_});
   const xdriveSetup=instantiate(sources.xdrive_setup,{baseclass,safeDOM,wizardDialog,_});
   const connectionForms=instantiate(sources.connection_forms,{baseclass,fs,form,rpc,uci,ui,validation,entityNames,safeDOM,locationPicker,wizardDialog,_});
   const sourceSession=instantiate(sources.source_session,{baseclass});
   let applyCount=0, rollbackCount=0, confirmCount=0, registerCount=0, imports=0;
   let failImport=false, failReload=false, failRefresh=false, releaseRegistration, warpArgs;
   uci.applySources=async()=>{applyCount++;};
   uci.rollbackSources=async()=>{
    rollbackCount++;
    for(const section of Object.values(config))if(section['.type']==='subscription' && section.kind==='manual')delete config[section['.name']];
   };
   uci.confirmSources=async()=>{confirmCount++;};
   sourceSession.create=async()=>uci;
   const execFixture=fs.exec;
   const statusState={};
   fs.exec=async(path,args)=>{
    if(path==='/usr/libexec/resproxy-warp'){
     registerCount++;
     warpArgs=args;
     if(releaseRegistration)await new Promise(resolve=>{releaseRegistration=resolve;});
     return {code:0,stdout:JSON.stringify({ref:'b'.repeat(64),nodes:1})};
    }
    if(path==='/etc/init.d/resproxy'){
     const code=Number(failReload);
     failReload=false;
     return {code};
    }
    if(path==='/usr/libexec/resproxy-refresh'){
     if(failRefresh)return {code:1};
     statusState[args[0]]={state:'success',nodes:1,requests:[{id:args[1],state:'success'}]};
     return {code:0};
    }
    return execFixture(path,args);
   };
   const connectionInput={...rawProxyInput,text:async()=>{
    imports++;
    if(failImport)throw Error('private profile details');
    return {ref:'a'.repeat(64),nodes:1,skipped:0};
   }};
   const subPage=instantiate(sources.subscription,{baseclass,sbgTheme,Page,Drafts,plugins:{render:()=>E('div')},form,IntervalValue,fs,
    systemUci:uci,sourceSession,ui,monitor:{sources:async()=>statusState},safeDOM,entityNames,connectionInput,connectionForms,locationPicker,warpSetup,xdriveSetup,_});
   subPage.remount=()=>{};
   document.documentElement.lang='fa';
   sbgTheme.decorate=(node)=>{node.classList.add('sbg-app-page');node.dir='rtl';return node;};
   let subMap;
   const rememberDraft=Drafts.remember;
   Drafts.remember=(map,...args)=>{subMap=map;return rememberDraft(map,...args);};
   config.cascadeA={'.name':'cascadeA','.type':'cascade',id:'c-first',name:'First cascade',transit:'c-second',exit:'node-one'};
   config.cascadeB={'.name':'cascadeB','.type':'cascade',id:'c-second',name:'Second cascade',transit:'c-first',exit:'node-two'};
   const subView=await subPage.render(await subPage.load());
   document.body.append(subView);
   uci.changes=async()=>({});
   sourceSession.create=async()=>Object.assign(Object.create(uci),{
    changes:async()=>({resproxy:[['add','subscription']]})
   });
   const wizard=(label)=>Array.from(subView.querySelectorAll('.sbg-source-wizard')).find(button=>button.textContent===label);
   const dialog=(mode)=>document.querySelector('body.modal-overlay-active .sbg-'+mode+'-dialog');
   const action=(parent,label)=>Array.from(parent.querySelectorAll('button')).find(button=>button.textContent===label);
   const escape=(target)=>target.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));
   const xdrive=wizard('Set up XDRIVE'),warp=wizard('Connect Cloudflare WARP');
   const cloud=xdrive.closest('.sbg-cloud-connection');
   const cascades=subView.querySelector('.sbg-cascade-editor')?.closest('details');
   if(disclosureRegression) {
    check(cloud && !cloud.open && !xdrive.checkVisibility({contentVisibilityAuto:true}),'XDRIVE appeared before opening Cloud storage');
    check(cascades && cascades.open && cascades.querySelector('[data-section-id]').checkVisibility({contentVisibilityAuto:true}),
     'Saved cascades were hidden on opening Subscriptions');
    const addSource=Array.from(subView.querySelectorAll('button')).find(button=>button.textContent==='Add a subscription or server');
    check(addSource?.getClientRects().length && warp.getClientRects().length,'The first screen hides Add or WARP');
    check(!subView.querySelector('.sbg-system-vpn-editor'),'An unusable VPN section appeared without any retained settings');
    cascades.querySelector('summary').click();
    check(!cascades.open && !cascades.querySelector('[data-section-id]').checkVisibility({contentVisibilityAuto:true}),
     'Collapsing Cascades kept its fields visible');
    cascades.querySelector('summary').click();
    check(cascades.open && cascades.querySelector('[data-section-id]').getClientRects().length,
     'Cascades needed more than one click to show its fields');
    cascades.querySelector('summary').click();
   }
   if(cloud && !cloud.open) cloud.querySelector('summary').click();
   if(disclosureRegression) check(cloud.open && xdrive.getClientRects().length,'Cloud storage did not reveal XDRIVE with one click');
   subPage.state.sourceDraft=true;
   warp.click();
   check(dialog('warp') && registerCount===0,'An unrelated draft blocked the WARP wizard');
   escape(document.activeElement);
   xdrive.click();
   check(dialog('xdrive') && imports===0,'An unrelated draft blocked the XDRIVE wizard');
   escape(document.activeElement);
   subPage.state.sourceDraft=false;
   xdrive.click();
   check(getComputedStyle(dialog('xdrive')).direction==='rtl','XDRIVE modal layout was LTR for fa');
   escape(document.activeElement);
   check(!dialog('xdrive') && document.activeElement===xdrive,'Escape did not close XDRIVE or restore focus');
   warp.click();
   check(getComputedStyle(dialog('warp')).direction==='rtl','WARP modal layout was LTR for fa');
   if(disclosureRegression) check(!dialog('warp').textContent.includes('WARP is free.') &&
    !dialog('warp').querySelector('.cbi-value-description'), 'WARP wizard displays usage tips');
   document.activeElement.blur();
   check(document.activeElement===document.body,'WARP did not lose focus');
   escape(document.body);
   check(!dialog('warp') && document.activeElement===warp,'Escape did not close WARP or restore focus');
   warp.click();
   const terms=dialog('warp').querySelector('input[type=checkbox]');
   const advanced=dialog('warp').querySelector('details');
   const options=label=>Array.from(advanced.querySelectorAll('label')).find(item=>Array.from(item.childNodes).some(node=>node.nodeType===Node.TEXT_NODE&&node.textContent.trim()===label))?.querySelector('input,select');
   const transport=options('MASQUE transport');
   const serverName=options('TLS server name (SNI, optional)');
   const fragment=options('Fragment TLS ClientHello');
   const noise=options('Send UDP noise before tunnel packets');
   const ports=options('UDP ports for new connections (optional)');
   check(!advanced.open && transport.value==='h3' && fragment.disabled && !noise.disabled,
    'WARP changed its default transport or exposed inactive settings');
   advanced.open=true;
   noise.checked=true;
   ports.value='443, 8443';
   transport.value='h2';
   transport.dispatchEvent(new Event('change'));
   serverName.value='edge.example.test';
   check(fragment.checked && !fragment.disabled && noise.disabled && ports.disabled,
    'HTTP/2 did not enable the tested TLS option or kept UDP-only options enabled');
   terms.click();
   releaseRegistration=true;
   await until(()=>!action(dialog('warp'),'Create connection')?.disabled,'WARP settings were still loading');
   action(dialog('warp'),'Create connection').click();
   await until(()=>typeof releaseRegistration==='function','WARP registration did not start');
   check(JSON.stringify(warpArgs)===JSON.stringify(['masque','--accept-terms','--route','wan','--transport','h2','--sni','edge.example.test','--tls-fragment']),
    'WARP lost HTTP/2 options or leaked stale UDP options into registration');
   escape(terms);
   check(dialog('warp'),'Escape closed WARP while registration was pending');
   failReload=true;
   releaseRegistration();
   releaseRegistration=null;
   await until(()=>dialog('warp').textContent.includes('Could not apply subscription settings.'),'WARP blamed registration for failed reload');
   check(rollbackCount===1 && registerCount===1 && !dialog('warp').textContent.includes('Try adding it to your sources again'),
    'WARP failed reload skipped rollback or duplicated registration');
   escape(action(dialog('warp'),'Add connection'));
   check(!dialog('warp'),'WARP failed apply could not be dismissed');
   warpSetup.open(warp,()=>{},Promise.resolve([{name:'Existing MASQUE',settings:{transport:'h3',endpoint:'162.159.198.1:443',sni:'consumer-masque.cloudflareclient.com'}}]));
   await until(()=>dialog('warp')?.textContent.includes('A saved connection has similar MASQUE settings: Existing MASQUE'),
    'The default MASQUE settings did not find an existing saved connection before registration');
   check(action(dialog('warp'),'Create another connection') && registerCount===1,'The duplicate warning registered another device');
   const endpointInput=dialog('warp').querySelector('input[placeholder="162.159.198.1:443"]');
   endpointInput.value='162.159.198.7:443';
   endpointInput.dispatchEvent(new Event('input'));
   check(action(dialog('warp'),'Create connection') && dialog('warp').querySelector('[role="status"][hidden]'),
    'A different explicit endpoint was incorrectly treated as the same settings');
   action(dialog('warp'),'Cancel').click();
   warpSetup.open(warp,()=>{});
   const second=dialog('warp');
   const secondAdvanced=second.querySelector('details');
   const mode=second.querySelector('select[aria-label="Protocol"]');
   secondAdvanced.open=true;
   const tcpOptions=secondAdvanced.querySelector('select');
   tcpOptions.value='h2';
   tcpOptions.dispatchEvent(new Event('change'));
   secondAdvanced.querySelector('input[type=text]').value='stale.example.test';
   mode.value='wireguard';
   mode.dispatchEvent(new Event('change'));
   const udpInputs=secondAdvanced.querySelectorAll('input');
   udpInputs[2].checked=true;
   udpInputs[3].value='2408, 443';
   second.querySelector('input[type=checkbox]').click();
   action(second,'Create connection').click();
   await until(()=>!dialog('warp'),'WireGuard advanced registration did not complete');
   check(JSON.stringify(warpArgs)===JSON.stringify(['wireguard','--accept-terms','--route','wan','--udp-noise','--udp-ports','2408, 443']),
    'WireGuard lost UDP options or inherited stale MASQUE options');
   xdrive.click();
   const storage=dialog('xdrive').querySelector('select');
   storage.value='webdav';
   storage.dispatchEvent(new Event('change',{bubbles:true}));
   const field=(label)=>Array.from(dialog('xdrive').querySelectorAll('label')).find(row=>row.firstElementChild?.textContent===label).querySelector('input');
   field('VLESS UUID').value='bcb54ce0-9b83-4483-9244-eab6447c8720';
   field('VLESS client encryption').value='mlkem768x25519plus.native.0rtt.'+'Ag'.padEnd(43,'A');
   field('Folder or object prefix').value='xroute';
   field('HTTPS endpoint').value='https://storage.example.test/';
   field('WebDAV username').value='fixture';
   field('WebDAV application password').value='synthetic-application-password';
   failImport=true;
   action(dialog('xdrive'),'Use connection').click();
   const alert=()=>dialog('xdrive')?.querySelector('[role=alert]')?.textContent;
   await until(()=>alert()==='Could not import the XDRIVE connection. Check its settings and try again.',
    'XDRIVE profile failure lost its validation message');
   check(applyCount===1 && imports===1 && !alert().includes('private profile details'),'Failed XDRIVE import reached configuration apply');
   failImport=false;failReload=true;
   action(dialog('xdrive'),'Use connection').click();
   await until(()=>alert()==='Could not apply subscription settings.','XDRIVE blamed a valid profile for reload failure');
   failRefresh=true;
   action(dialog('xdrive'),'Use connection').click();
   await until(()=>alert()==='Could not start subscription loading.','XDRIVE did not distinguish refresh failure from import or apply');
   check(confirmCount===1 && rollbackCount===2,'XDRIVE stage/refresh affected the rollback order');
   escape(action(dialog('xdrive'),'Cancel'));
   check(!dialog('xdrive') && document.activeElement===xdrive,'Escape did not close XDRIVE after a problem');
   check(!document.querySelector('#modal_overlay .sbg-xdrive-dialog').hasAttribute('dir'),'Wizard leaked RTL state to other modals');
   const entry=subMap.children.find(section=>section.sectiontype==='cascade').children.find(option=>option.option==='transit');
   const widget=entry.getUIElement('cascadeA');
   const validationError=entry.validate('cascadeA','c-first');
   check(validationError==='Choose a different entry and exit.','Fixture failed to exercise the production cascade validator');
   // The stock widget's validation events set these before CBIMap.parse runs.
   widget.validState=false;
   widget.validationError=validationError;
   widget.node.classList.add('cbi-input-invalid');
   await subPage.handleSaveApply();
   check(applyCount===3,'Invalid form reached configuration apply');
   if(disclosureRegression) check(cascades.open && widget.node.closest('.sbg-cascade-settings').open &&
    widget.node.getClientRects().length,'Invalid field stayed hidden in the collapsed Cascades form');
   widget.validState=true;
   const saveMap=subMap.save;
   subMap.save=async function(onParsed) {
    onParsed();
    throw new TypeError('Fixture RPC failure');
   };
   const previousNotice=ui.addNotification;
   const saveErrors=[];
   ui.addNotification=(_title,node)=>saveErrors.push(node.textContent);
   await subPage.handleSaveApply();
   ui.addNotification=previousNotice;
   check(saveErrors.includes('Fixture RPC failure'),'A real RPC error disappeared when an invalid field was still marked');
   widget.node.classList.remove('cbi-input-invalid');
   subMap.save=saveMap;
   const footer=subPage.addFooter();
   document.body.append(footer);
   const reset=footer.querySelector('.cbi-button-reset');
   let resetCompleted=false;
   uci.revertSources=async()=>{};
   subPage.state.fields={saved:'fixture'};
   subPage.remount=discard=>{
    check(typeof discard==='function' && subPage.state.fields.saved==='fixture','Reset lost its retained draft before the remount was accepted');
    discard();
    resetCompleted=!reset.classList.contains('spinning') && subPage.canLeave() && !Object.keys(subPage.state.fields).length;
   };
   reset.click();
   await until(()=>resetCompleted,'Reset blocked its own remount');
   footer.remove();
   subPage.dispose();
   subView.remove();
   if(disclosureRegression) {
    const originalRead=fs.read_direct, originalExec=fs.exec, originalCreate=sourceSession.create, originalChanges=uci.changes;
    const savedConfig=structuredClone(config);
    const oldNode={value:'location:old',label:'Old seed',subscription:'seed',protocol:'vless'};
    const keptNode={value:'location:kept',label:'Retained choice',subscription:'seed',protocol:'vless'};
    const retiredNode={value:'location:retired',label:'Retired unused',subscription:'seed',protocol:'vless'};
    const catalog=(...nodes)=>({nodes,locations:[],regions:{}});
    let releaseOld;
    fs.read_direct=()=>new Promise(resolve=>{releaseOld=resolve;});
    const lazy=locationPicker.deferredInventory();
    const stale=lazy.load();
    lazy.invalidate();
    fs.read_direct=async()=>catalog(keptNode);
    await lazy.load();
    releaseOld(catalog(oldNode));
    await stale;
    check(lazy.nodes[0]===keptNode,'A superseded response overwrote the fresh cascade inventory');

    let snapshot=catalog(oldNode,keptNode,retiredNode), inventoryReads=0;
    fs.read_direct=async()=>{inventoryReads++;return structuredClone(snapshot);};
    config.main.enabled='0';
    delete config.cascadeB;
    Object.values(config).filter(section=>section['.type']==='subscription').forEach(section=>delete config[section['.name']]);
    config.cascadeA.transit=oldNode.value;
    config.cascadeA.exit=keptNode.value;
    for(const id of ['seed','new-first','new-second']) {
     config[id]={'.name':id,'.type':'subscription',id,name:id,kind:'manual',input_ref:'c'.repeat(64)};
    }
    const staged=[['set','new-first','input_ref','c'.repeat(64)],['add','new-second','subscription'],['set','seed','name','seed']];
    uci.changes=async()=>({resproxy:staged});
    sourceSession.create=async()=>uci;
    const requested=[], states={seed:{nodes:3,updated_at:'2026-01-01T00:00:00Z'}};
    fs.exec=async(path,args)=>{
     if(path==='/etc/init.d/resproxy')throw Error('Disabled subscription Apply tried to start the service');
     if(path==='/usr/libexec/resproxy-refresh') {requested.push(args);return {code:0};}
     return originalExec(path,args);
    };
    let tick;
    const inventoryPage=instantiate(sources.subscription,{baseclass,sbgTheme,Page,Drafts,plugins:{render:()=>E('div')},form,IntervalValue,fs,
     systemUci:uci,sourceSession,ui,monitor:{sources:async()=>structuredClone(states)},safeDOM,entityNames,connectionInput,connectionForms,locationPicker,warpSetup,xdriveSetup,_});
    inventoryPage.watch=task=>{tick=task;};
    const invView=await inventoryPage.render(await inventoryPage.load());
    document.body.append(invView,inventoryPage.addFooter());
    subMap.checkDepends();
    await tick();
    const invCascade=()=>invView.querySelector('.sbg-cascade-editor').closest('details');
    invCascade().open=true;
    const importErrors=[];
    const importNotice=ui.addNotification;
    ui.addNotification=(_title,node)=>importErrors.push(node.textContent);
    await inventoryPage.handleSaveApply();
    ui.addNotification=importNotice;
    check(requested.length===1 && requested[0][0]==='new-first','Footer Apply did not queue only edited manual sources while disabled: '+
     JSON.stringify({requested:requested.map(args=>args[0]),importErrors,applyCount,invalid:invView.querySelectorAll('.cbi-input-invalid').length}));
    const select=(key)=>invCascade().querySelector(`[data-name="${key}"] select`);
    const oldEntry=select('transit'), oldExit=select('exit');
    const first={value:'location:first',label:'First imported',subscription:'new-first',protocol:'vless'};
    const entryOnly={value:'location:transit-only',label:'Entry only',subscription:'new-first',has_transit:true};
    const firstReceipt=requested[0];
    snapshot=catalog(keptNode,first,entryOnly);
    states.seed={nodes:1};
    states[firstReceipt[0]]={nodes:2,updated_at:'2026-01-01T00:00:01Z',requests:[{id:firstReceipt[1],state:'success'}]};
    await tick();
    await until(()=>requested.length===2 && [...oldEntry.options].some(item=>item.value===first.value),'Completed source did not refresh the open cascade or start the next manual source');
    const values=widget=>Array.from(widget.options,option=>option.value);
    check(requested[1][0]==='new-second' && select('transit')===oldEntry && select('exit')===oldExit &&
     oldEntry.value===oldNode.value && oldEntry.selectedOptions[0].textContent==='Saved connection unavailable' &&
     oldExit.value===keptNode.value && values(oldExit).includes(first.value) && values(oldEntry).includes(entryOnly.value) &&
     !values(oldEntry).includes(retiredNode.value) && !values(oldExit).includes(entryOnly.value),
     'Existing cascades lost their selection or exposed a removed or unsupported choice');
    const second={value:'location:second',label:'Second imported',subscription:'new-second',protocol:'vless'};
    const secondReceipt=requested[1];
    snapshot=catalog(keptNode,first,entryOnly,second);
    states[secondReceipt[0]]={nodes:1,updated_at:'2026-01-01T00:00:02Z',requests:[{id:secondReceipt[1],state:'success'}]};
    await tick();
    await tick();
    await until(()=>values(oldExit).includes(second.value),'Second manual input did not appear in the cascade');
    check(config.main.enabled==='0' && inventoryReads>=2,'Manual Apply changed the service state or never reloaded the catalog');
    inventoryPage.dispose();
    inventoryPage.subscriptionFooter.remove();
    invView.remove();
    Object.keys(config).forEach(key=>delete config[key]);
    Object.assign(config,savedConfig);
    fs.read_direct=originalRead;
    fs.exec=originalExec;
    sourceSession.create=originalCreate;
    uci.changes=originalChanges;
    const vpnFixture=()=>instantiate(sources.subscription,{baseclass,sbgTheme,Page,Drafts,plugins:{render:()=>E('div')},form,IntervalValue,fs,
     systemUci:uci,sourceSession,ui,monitor:{sources:async()=>statusState},safeDOM,entityNames,connectionInput,connectionForms,locationPicker,warpSetup,xdriveSetup,_});
    connectionForms.systemVPNs=async()=>({names:['wg_corp'],kernelOnly:new Set()});
    const detectedPage=vpnFixture();
    const detectedView=await detectedPage.render(await detectedPage.load());
    document.body.append(detectedView);
    const vpn=()=>detectedView.querySelector('.sbg-system-vpn-editor')?.closest('details');
    await until(()=>vpn(),'Available VPN did not appear after deferred discovery');
    check(!vpn().open && !vpn().hidden && vpn().querySelector('summary').textContent==='OpenWrt VPN',
     'Available VPN did not render with a closed, visible summary');
    vpn().querySelector('summary').click();
    check(vpn().open && vpn().querySelector('.cbi-section-create button').getClientRects().length,'OpenWrt VPN needed more than one click');
    detectedPage.dispose();
    detectedView.remove();
    config.retained={'.name':'retained','.type':'system_vpn',id:'vpn-old',network:'old_tun',name:'Retained tunnel'};
    connectionForms.systemVPNs=async()=>({names:[],kernelOnly:new Set()});
    const retainedPage=vpnFixture();
    const retainedView=await retainedPage.render(await retainedPage.load());
    document.body.append(retainedView);
    const retained=retainedView.querySelector('.sbg-system-vpn-editor').closest('details');
    check(!retained.open && !retained.hidden && retained.textContent.includes('Retained tunnel') &&
     !retained.querySelector('.cbi-section-create button'),'Saved unavailable VPN disappeared or exposed an unusable add button');
    retainedPage.dispose();
    retainedView.remove();
   }
   const tr=(key)=>key==='Package installed, but configured DNS is unavailable (%s).' ? 'Пакет установлен, но настроенный DNS недоступен (%s).' : key;
   const upgrade=instantiate(sources.upgrade,{sbgTheme,Page,fs,ui,uci,connectionInput,sourceSession,safeDOM,_:tr});
   fs.exec=async()=>({code:0,stdout:'version=0.1.27\nphase=failed\nerror=Package installed, but configured DNS is unavailable: firewall-inspection-failed\n'});
   const upgradeView=upgrade.render();
   document.body.append(upgradeView);
   await until(()=>upgradeView.textContent.includes('Пакет установлен, но настроенный DNS недоступен (firewall-inspection-failed).'),
    'Package update did not translate the DNS failure prefix or preserve its reason');
   return {beta210Regression:true};
  }
  if(workspaceNavigation) {
   const prefix='/admin/services/resproxy/';
   const workspaceHost=E('main',{id:'view'});
   document.body.append(E('style',{},routeStyles),workspaceHost);
   const header=()=>E('nav',{'class':'xroute-routing-header'},['overview','dns','routes'].map(name=>E('a',{href:prefix+name},name)));
   sbgTheme.header=header;
   sbgTheme.decorate=(node,name)=>{node.classList.add('sbg-page');node.dataset.screen=name;return node;};
   const simplePage=name=>new (Page.create({load:async()=>null,render:()=>sbgTheme.decorate(E('section',{},[header()]),name)}))();
   const pages={overview:simplePage('overview'),dns:simplePage('dns'),routes};
   for(const value of Object.values(pages))value.constructor.prototype.addFooter=()=>E('div');
   L.require=async name=>pages[name.split('.').at(-1)];
   uci.unload=()=>{};
   config.route={'.name':'route','.type':'policy',id:'clients',name:'QA route',source_cidrs:['192.0.2.20/32'],
    selection_order:['all:*'],default_egress:'proxy',rule_refs:['geo@proxy','custom@proxy']};
   config.geo.preset_variant='qa-preset';
   config.custom={'.name':'custom','.type':'rule',id:'custom',name:'Existing QA custom',action:'proxy',domains:'qa.example'};
   let decision=true,prompts=0;
   window.confirm=()=>{prompts++;return decision;};
   history.replaceState(null,'',prefix+'overview');
   const workspace=instantiate(sources.workspace,{view:baseclass,uci,ui,poll,rpc,appearance:sbgTheme,Drafts,safeDOM,L,_});
   const outlet=workspace.render();workspaceHost.append(outlet);
   const screen=()=>outlet.firstElementChild?.dataset.screen;
   const mounted=name=>screen()===name && location.pathname===prefix+name && !outlet.hasAttribute('aria-busy');
   const until=async(predicate,description)=>{
    for(let attempt=0;attempt<200;attempt++){
     if(predicate())return;
     await new Promise(resolve=>setTimeout(resolve,10));
    }
    throw Error(description+' ('+location.pathname+', mounted '+screen()+', editor '+panel()?.dataset.editor+')');
   };
   const panel=()=>outlet.querySelector('#xroute-rules[open][data-editor]');
   const go=name=>outlet.querySelector('.xroute-routing-header a[href="'+prefix+name+'"]').click();
   const click=selector=>{
    const target=outlet.querySelector(selector);
    if(!target)throw Error('Missing workspace fixture control '+selector);
    target.click();
   };
   const edit=async(kind,selector)=>{
    click(selector);
    await until(()=>panel()?.dataset.editor===kind && !outlet.querySelector('button.spinning'),'Editor did not open: '+kind);
   };
   const expectBack=async()=>{
    const previousPrompts=prompts;
    history.back();
    await until(()=>mounted('dns'),'Back did not finish closing the editor');
    if(prompts!==previousPrompts+1 || panel())throw Error('Back did not confirm exactly one editor');
    history.forward();
    await until(()=>mounted('routes'),'Forward did not reopen the routes page');
    if(panel())throw Error('Forward restored a discarded editor');
   };
   await until(()=>mounted('overview'),'Workspace initial load failed');
   go('dns');await until(()=>mounted('dns'),'DNS did not mount');
   go('routes');await until(()=>mounted('routes'),'Routes did not mount');
   const presetOpener='.sbg-start-rule';
   const customOpener='.sbg-start-custom';
   const presetRow='.sbg-rule-unit[data-anchor="geo"] a.sbg-assigned-rule-name';
   const customRow='.sbg-rule-unit[data-anchor="custom"] a.sbg-assigned-rule-name';

   await edit('preset',presetRow);
   const overlay=panel().closest('.sbg-rule-sheet');
   if(!overlay || getComputedStyle(overlay).position!=='fixed')throw Error('Assigned service did not open in the overlay');
   const geoSelection=()=>panel().querySelector('input[value="geoip:ru"]');
   if(!geoSelection().checked)throw Error('The assigned GeoIP service was not selected');
   geoSelection().click();
   const oldPrompts=prompts;
   decision=false;history.back();
   await until(()=>mounted('routes') && prompts===oldPrompts+1,'Declining editor discard did not restore browser history');
   if(!panel() || geoSelection().checked)throw Error('Declining Back discarded the service selection');
   decision=true;await expectBack();
   await edit('preset',presetRow);
   if(!geoSelection().checked)throw Error('Discarded service selection was restored');
   panel().querySelector('.sbg-cancel-rule').click();
   await until(()=>!panel(),'Cancel did not close the assigned-service editor');

   await edit('edit-custom',customRow);
   const customName=panel().querySelector('input[id$=".custom.name"]');
   customName.value='Unsaved custom name';
   customName.dispatchEvent(new Event('input',{bubbles:true}));
   await new Promise(resolve=>setTimeout(resolve,750));
   if(config.custom.name!=='Existing QA custom')throw Error('Editing a custom rule staged it before Save');
   const customSection=routeMap.children.find(section=>section.sectiontype==='rule');
   const customRender=customSection.render;
   const notify=ui.addNotification;
   let closeFailed=false;
   ui.addNotification=(_node,message)=>{closeFailed=message.textContent==='fixture discard failed';};
   customSection.render=()=>Promise.reject(Error('fixture discard failed'));
   history.back();
   await until(()=>mounted('routes') && closeFailed,'A failed discard did not restore the history entry and report the error');
   if(customName.value!=='Unsaved custom name' || !panel())throw Error('A failed discard closed the editor');
   customSection.render=customRender;ui.addNotification=notify;
   await expectBack();
   await edit('edit-custom',customRow);
   if(panel().querySelector('input[id$=".custom.name"]').value!=='Existing QA custom')throw Error('Back retained discarded custom changes');
   panel().querySelector('.sbg-close-rule-editor').click();
   await until(()=>!panel(),'Existing custom Close did not discard the editor');
   await edit('custom',customOpener);await expectBack();
   await routeMap.children.find(section=>section.sectiontype==='rule').handleAdd();
   await until(()=>document.querySelector('body.modal-overlay-active .sbg-rule-local-draft'),'Unassigned custom modal did not open');
   await expectBack();
   if(document.body.classList.contains('modal-overlay-active'))throw Error('Back left the custom modal open');

   await edit('preset',presetOpener);
   const settings=routeMap.children.find(section=>section.children.some(option=>option.option==='_preset_add'));
   const render=settings.render;
   let release, entered=false;
   settings.render=function(...args) {
    entered=true;
    return new Promise(resolve=>{release=resolve;}).then(()=>render.apply(this,args));
   };
   const beforeRace=prompts;
   history.back();
   await until(()=>entered && outlet.hasAttribute('aria-busy'),'Workspace did not await asynchronous Cancel');
   if(screen()!=='routes' || location.pathname!==prefix+'dns')throw Error('Pending Back discarded browser intent');
   history.forward();
   await until(()=>location.pathname===prefix+'routes','Browser ignored Forward during editor closing');
   settings.render=render;release();
   await until(()=>mounted('routes')&&!panel(),'Latest Forward lost to pending Back');
   if(prompts!==beforeRace+1)throw Error('Rapid Back/Forward confirmed more than once');

   await edit('preset',presetOpener);
   entered=false;
   settings.render=function(...args) {
    entered=true;
    return new Promise(resolve=>{release=resolve;}).then(()=>render.apply(this,args));
   };
   history.back();
   await until(()=>entered && outlet.hasAttribute('aria-busy'),'Second async discard did not start');
   history.back();
   await until(()=>location.pathname===prefix+'overview','Second Back did not update the browser URL');
   settings.render=render;release();
   await until(()=>mounted('overview'),'A newer Back was lost during async discard');
   history.forward();await until(()=>mounted('dns'),'Forward after rapid Back skipped DNS');
   history.forward();await until(()=>mounted('routes'),'Forward after rapid Back skipped routes');

   await edit('preset',presetOpener);
   const currentSettings=routeMap.children.find(section=>section.children.some(option=>option.option==='_preset_add'));
   const currentRender=currentSettings.render;
   entered=false;
   currentSettings.render=function(...args) {
    entered=true;
    return new Promise(resolve=>{release=resolve;}).then(()=>currentRender.apply(this,args));
   };
   history.back();
   await until(()=>entered && outlet.hasAttribute('aria-busy'),'Back did not start before same-tab click');
   go('routes');
   currentSettings.render=currentRender;release();
   await until(()=>mounted('routes')&&!panel(),'Clicking the active tab during Back left its URL out of sync');

   config.pending={'.name':'pending','.type':'rule',id:'pending',name:'Restored unsaved rule',action:'proxy',domains:'pending.example'};
   Drafts.write('route-rule-editor',{policy:'clients',rule:'pending'});
   history.back();await until(()=>mounted('dns'),'Unable to prepare a restored pending editor');
   history.forward();await until(()=>mounted('routes'),'Unable to mount the pending editor fixture');
   await edit('custom',customOpener);
   if(!panel().querySelector('.sbg-custom-rule-card.sbg-scoped-rule'))throw Error('Did not exercise the restored pending editor');
   await expectBack();
   if(config.pending || Drafts.read('route-rule-editor'))throw Error('Navigation left the cancelled pending rule or draft');
   return {workspaceNavigation:true};
  }
  // Custom rules show outage behavior for proxy actions. Its stored default
  // is WAN even when a new direct rule initially hides the dropdown.
  const existingRules=Object.fromEntries(Object.entries(config).filter(([,v])=>v['.type']==='rule'));
  for(const key of Object.keys(existingRules))delete config[key];
  let defaultsView=await rulesets.render(await rulesets.load());document.body.append(defaultsView);
  if(defaultsView.querySelector('select[id$="._preset_outage_action"]').value!=='wan')throw Error('New preset did not default to WAN');
  const groups=ruleMap.children.find(s=>s.sectiontype==='rule');
  const outageOption=groups.children.find(o=>o.option==='proxy_outage_action');
  if(outageOption.default!=='wan')throw Error('New custom rule did not default to WAN');
  if(!outageOption.deps?.some(dependency=>dependency.action==='proxy'))throw Error('Custom outage dropdown lost its proxy-action dependency');
  uci.add=(_package,type)=>{config.new_default={'.name':'new_default','.type':type};return 'new_default';};
  await groups.handleAdd();
  const customDraft=document.querySelector('.sbg-rule-local-draft');
  customDraft.querySelector('input[type=text]').value='Default WAN test';
  customDraft.querySelector('textarea').value='example.net';
  customDraft.querySelector('.sbg-custom-rule-save button').click();
  for(let wait=0;!config.new_default && wait<15;wait++)await new Promise(resolve=>setTimeout(resolve,20));
  if(config.new_default.proxy_outage_action!=='wan')throw Error('Creating a custom rule did not persist its WAN default');
  delete config.new_default;delete uci.add;
  defaultsView.remove();
  Object.assign(config,existingRules);
  config.strict={'.name':'strict','.type':'rule',id:'strict',name:'Strict',action:'proxy',domains:'strict.test',proxy_outage_action:'block'};
  defaultsView=await rulesets.render(await rulesets.load());document.body.append(defaultsView);
  const strictChoice=defaultsView.querySelector('select[id$=".strict.proxy_outage_action"]');
  if(!strictChoice || strictChoice.value!=='block')throw Error('Saved explicit block replaced with WAN');
  const actionChoice=defaultsView.querySelector('select[id$=".strict.action"]');
  const strictOutage=ruleMap.children.find(s=>s.sectiontype==='rule').children.find(o=>o.option==='proxy_outage_action');
  actionChoice.value='direct';ruleMap.checkDepends();
  if(strictOutage.isActive('strict'))throw Error('Direct custom rule displays proxy outage behavior');
  actionChoice.value='proxy';ruleMap.checkDepends();
  if(!strictOutage.isActive('strict') || strictChoice.value!=='block')throw Error('Returning to proxy lost the custom outage choice');
  await ruleMap.save();
  if(config.strict.proxy_outage_action!=='block')throw Error('Saving the form changed explicit block');
  defaultsView.remove();delete config.strict;
  const view=await rulesets.render(await rulesets.load());document.body.append(view);
  const turn=()=>new Promise(r=>setTimeout(r,30));
  const read=()=>({geo:view.querySelector('input[value="geoip:ru"]').checked,torrent:view.querySelector('[data-name="_preset_traffic"] input')?.checked,outage:view.querySelector('select[id$="._preset_outage_action"]')?.value,storage:Drafts.read('preset-editor')});
  const before=read();view.querySelector('.sbg-ready-variant').open=true;await turn();const after=read();await turn();
  const normal={before,after,later:read()};
  // A read-only visit may capture local form values on pagehide, but opening
  // them again must not stage defaults into the rpcd UCI session.
  window.dispatchEvent(new Event('pagehide'));view.remove();
  const savesBeforeViewing=uciSaves;
  const unchanged=await rulesets.render(await rulesets.load());document.body.append(unchanged);
  await new Promise(resolve=>setTimeout(resolve,800));
  if(uciSaves!==savesBeforeViewing)throw Error('Reopening unchanged stock form staged default settings');
  window.dispatchEvent(new Event('pagehide'));unchanged.remove();
  // Restore an open variant before any user edit has created its local draft.
  // A legacy page-wide draft must not override the per-variant editor.
  Drafts.write('rulesets',{fields:{'main._preset_outage_action':{value:'block',base:'wan'}}});
  const reloaded=await rulesets.render(await rulesets.load());document.body.append(reloaded);await turn();
  const restore={geo:reloaded.querySelector('input[value="geoip:ru"]').checked,torrent:reloaded.querySelector('[data-name="_preset_traffic"] input').checked,outage:reloaded.querySelector('select[id$="._preset_outage_action"]').value};
  const changedGeo=reloaded.querySelector('input[value="geoip:ru"]');changedGeo.checked=false;changedGeo.dispatchEvent(new Event('change',{bubbles:true}));
  const changedOutage=reloaded.querySelector('select[id$="._preset_outage_action"]');changedOutage.value='block';changedOutage.dispatchEvent(new Event('change',{bubbles:true}));
  const changedIPv6=reloaded.querySelector('select[id$=".ipv6_mode"]');changedIPv6.value='block';changedIPv6.dispatchEvent(new Event('change',{bubbles:true}));
  window.dispatchEvent(new Event('pagehide'));reloaded.remove();
  const withDraft=await rulesets.render(await rulesets.load());document.body.append(withDraft);
  const edited={geo:withDraft.querySelector('input[value="geoip:ru"]').checked,torrent:withDraft.querySelector('[data-name="_preset_traffic"] input').checked,outage:withDraft.querySelector('select[id$="._preset_outage_action"]').value};
  if(withDraft.querySelector('select[id$=".ipv6_mode"]').value!=='block')throw Error('Generic settings draft was lost');
  if(config.geo.proxy_outage_action!=='wan')throw Error('Viewing or drafting changed saved UCI rules');
  // Rules from UCI or older versions need not carry the preset-editor marker.
  // Saving an unrelated interval must keep their real match conditions.
  withDraft.remove();window.dispatchEvent(new Event('pagehide'));
  config.legacygeo={'.name':'legacygeo','.type':'rule',id:'legacy-geo',name:'Legacy country',action:'direct',country:'cn',geo_mode:'geoip'};
  config.legacypack={'.name':'legacypack','.type':'rule',id:'legacy-pack',name:'Legacy service',action:'direct',service_packs:['ru-government']};
  config.legacydomain={'.name':'legacydomain','.type':'rule',id:'legacy-domain',name:'Legacy domain',action:'direct',domains:['example.com']};
  config.legacycidr={'.name':'legacycidr','.type':'rule',id:'legacy-cidr',name:'Legacy network',action:'direct',cidrs:['203.0.113.0/24']};
  const legacyView=await rulesets.render(await rulesets.load());document.body.append(legacyView);
  await ruleMap.parse();
  if(config.legacygeo.country!=='cn'||config.legacygeo.geo_mode!=='geoip'||config.legacypack.service_packs[0]!=='ru-government')throw Error('Saving erased a legacy rule condition');
  // Exercise the asynchronous native validation boundary before UCI save.
  // Native grammar and response serialization are tested in Go; these fixtures
  // deliberately do not implement a second regex/IP parser in JavaScript.
  const ruleInput=(sid,key)=>ruleMap.root.querySelector('textarea[id$=".'+sid+'.'+key+'"]');
  const refreshedRules={
   remoteDomains:{domains:['one.concurrent.test','two.concurrent.test']},
   remoteCIDRs:{cidrs:['192.0.2.0/24','2001:db8::/32']},
   remoteProtocol:{protocols:['bittorrent']},
   remoteNetwork:{network:'udp'},
   remotePorts:{ports:'853'}
  };
  for(const [sid,conditions] of Object.entries(refreshedRules)) {
   config[sid]={'.name':sid,'.type':'rule',id:sid,name:sid,action:'direct',...conditions};
   if(ruleInput(sid,'domains'))throw Error('Concurrent rule unexpectedly has rendered fields');
  }
  config.remoteDevice={'.name':'remoteDevice','.type':'policy',id:'remote-device',name:'Concurrent device',
   routing_mode:'custom',device_rules:'1',source_cidrs:['192.0.2.83/32'],selection_order:['all:*'],
   default_egress:'remote-pool',rule_refs:['remoteDomains']};
  config.remotePool={'.name':'remotePool','.type':'pool',id:'remote-pool',name:'Concurrent pool',
   connection_target:'subscription:remote-qa',selection_order:['all:*'],mode:'fallback'};
  const refreshedIDs=[...Object.keys(refreshedRules),'remoteDevice','remotePool'];
  const refreshedBefore=JSON.stringify(refreshedIDs.map(sid=>config[sid]));
  const validatedBefore=validationCalls.length;
  await ruleMap.parse();
  if(JSON.stringify(refreshedIDs.map(sid=>config[sid]))!==refreshedBefore)
   throw Error('Parsing erased a refreshed rule, profile or pool without widgets');
  const refreshedValidation=validationCalls.slice(validatedBefore);
  if(!refreshedValidation.some(call=>refreshedRules.remoteDomains.domains.every(value=>call.domains?.includes(value))) ||
     !refreshedValidation.some(call=>refreshedRules.remoteCIDRs.cidrs.every(value=>call.cidrs?.includes(value))))
   throw Error('Refreshed UCI lists lost separate entries during native validation');
  const domainWidget=ruleInput('legacydomain','domains');
  domainWidget.value='';
  let rejectedCleared=false;
  try { await ruleMap.parse(); } catch(error) { rejectedCleared=/Add a domain/.test(error.message); }
  if(!rejectedCleared)throw Error('An empty rendered field was replaced by its old saved condition');
  domainWidget.value='example.com';
  for(const sid of refreshedIDs)delete config[sid];
  const inputCIDR=ruleInput('legacycidr','cidrs');
  if(inputCIDR.value!=='203.0.113.0/24')throw Error('UCI list did not reopen as one expression per line');
  inputCIDR.value='195.82.146.214\n2001:db8::1';
  ruleInput('legacydomain','domains').value='full:ПРИМЕР.РФ\nregexp:(?i)^Google\\.com$';
  await ruleMap.save();
  if(!validationCalls.some(c=>c.cidrs?.includes('195.82.146.214')&&c.cidrs.includes('2001:db8::1'))||!validationCalls.some(c=>c.domains?.includes('regexp:(?i)^Google\\.com$')))throw Error('Save skipped native validation of IP or Go regex');
  const expectBlockedSave=async(value,reply)=>{
   ruleInput('legacydomain','domains').value=value;validationReply=reply;
   const before=uciSaves;let rejected=false;try{await ruleMap.save();}catch(_){rejected=true;}
   if(!rejected||uciSaves!==before)throw Error('Invalid or unverified rule reached UCI save: '+value);
  };
  await expectBlockedSave('https://example.com',{code:0,stdout:JSON.stringify({valid:false,field:'domains',index:0,error:'invalid expression'})});
  await expectBlockedSave('regexp:(?=google)',{code:0,stdout:JSON.stringify({valid:false,field:'domains',index:0,error:'unsupported syntax'})});
  await expectBlockedSave('keyword:яндекс',{code:0,stdout:'{}'});
  await expectBlockedSave('unverified.test',{code:1,stdout:''});
  await expectBlockedSave('malformed-reply.test',{code:0,stdout:'{}'});
  // A value (or the set of custom rows) may change while the real RPC is
  // pending. The checked snapshot must still be the one reaching UCI save.
  for(const mutation of ['domain','cidr','add-row','remove-row']) {
   ruleInput('legacydomain','domains').value='regexp:^pending-'+mutation+'$';
   ruleInput('legacycidr','cidrs').value='195.82.146.214\n2001:db8::1';
   let releaseValidation;validationReply=new Promise(resolve=>{releaseValidation=resolve;});
   const callsBefore=validationCalls.length,savesBefore=uciSaves;
   const pending=ruleMap.save().then(()=>null,error=>error);
   for(let wait=0;validationCalls.length===callsBefore&&wait<10;wait++)await turn();
   if(validationCalls.length===callsBefore)throw Error('Delayed validation fixture did not reach native RPC');
   const savedCIDR=config.legacycidr;
   if(mutation==='domain')ruleInput('legacydomain','domains').value='regexp:[';
   if(mutation==='cidr')ruleInput('legacycidr','cidrs').value='195.82.146.214/99';
   if(mutation==='add-row')config.pendingrule={'.name':'pendingrule','.type':'rule',id:'pending-rule',name:'Pending',action:'direct',domains:'regexp:['};
   if(mutation==='remove-row')delete config.legacycidr;
   releaseValidation({code:0,stdout:JSON.stringify({valid:true})});
   const error=await pending;
   delete config.pendingrule;config.legacycidr=savedCIDR;
   if(!error||uciSaves!==savesBefore)throw Error('Async native validation saved an unchecked '+mutation);
   if(mutation==='domain'&&ruleInput('legacydomain','domains').value!=='regexp:[')throw Error('Rejected validation race discarded the current domain edit');
   if(mutation==='cidr'&&ruleInput('legacycidr','cidrs').value!=='195.82.146.214/99')throw Error('Rejected validation race discarded the current IP edit');
  }
  validationReply={code:0,stdout:JSON.stringify({valid:true})};
  ruleInput('legacycidr','cidrs').value='195.82.146.214\n2001:db8::1';
  ruleInput('legacydomain','domains').value='domain:яндекс.рф';await ruleMap.save();
  legacyView.remove();window.dispatchEvent(new Event('pagehide'));
  config.unnamedLegacy={'.name':'unnamedLegacy','.type':'rule',id:'legacy-rule',action:'direct',cidrs:'192.0.2.8/32'};
  const unnamedView=await rulesets.render(await rulesets.load());document.body.append(unnamedView);
  if(unnamedView.querySelector('input[id$=".unnamedLegacy.name"]').value!=='legacy-rule')throw Error('Valid legacy rule without a name blocked rule editing');
  await ruleMap.parse();
  config.emptyDraft={'.name':'emptyDraft','.type':'rule',id:'rule-new',action:'direct'};
  const emptyDraftView=await rulesets.render(await rulesets.load());document.body.append(emptyDraftView);
  if(emptyDraftView.querySelector('input[id$=".emptyDraft.name"]').value)throw Error('Empty new rule became a named legacy rule');
  delete config.emptyDraft;emptyDraftView.remove();
  delete config.unnamedLegacy;unnamedView.remove();window.dispatchEvent(new Event('pagehide'));
  config.emptyrule={'.name':'emptyrule','.type':'rule',id:'empty-rule',name:'Empty rule',action:'direct'};
  const emptyView=await rulesets.render(await rulesets.load());document.body.append(emptyView);
  let rejectedEmpty=false;try{await ruleMap.parse();}catch(error){rejectedEmpty=/Add a domain/.test(error.message);}
  if(!rejectedEmpty)throw Error('A genuinely empty custom rule passed validation');
  delete config.emptyrule;emptyView.remove();window.dispatchEvent(new Event('pagehide'));
  let installedDNS=false,runningDNS=false;
  const monitor={externalDNS:async()=>runningDNS?'https-dns-proxy':'',dnsInterop:async()=>null,sources:async()=>({}),snapshot:async()=>({status:{},health:[]})};
  config.main.dns_proxy_provider='quad9'; config.main.dns_direct_provider='yandex';config.main.dns_direct_protocol='doh';config.main.dns_port='1153';
  let dnsMap;
  const dnsForm=Object.assign(Object.create(form),{Map:function(...args){dnsMap=new form.Map(...args);return dnsMap;}});
  const dnsOperations=[];
  let dnsRejectReload=false;
  const dnsFS={stat:async path=>{
    if(path!=='/etc/init.d/https-dns-proxy')throw Error('Unexpected DNS service probe');
    if(!installedDNS)throw Object.assign(Error('Missing service'),{name:'NotFoundError'});
    return {type:'file'};
  },exec:async(_,args)=>{
    dnsOperations.push(args[0]);
    if(dnsRejectReload){dnsRejectReload=false;return {code:1};}
    return {code:0};
  }};
  const dnsUI={addNotification:(_,node)=>dnsOperations.push(node.textContent),changes:{init:async()=>{}}};
  let dnsChanges={};
  const dnsUCI=Object.assign(Object.create(uci),{changes:async()=>dnsChanges,unload:()=>dnsOperations.push('unload')});
  const dnsSessions=instantiate(sources.source_session,{baseclass,_});
  let raceOnPrivateSave=false, expireDNS=false;
  dnsSessions.create=async()=>{
   let previous, candidate={};
   return Object.assign(Object.create(uci),{
    unload:()=>{},
    load:async()=>{if(expireDNS)throw Object.assign(Error('subscription editor expired'),{name:'SourceSessionExpired'});},
    set:(_config,_section,key,value)=>{candidate[key]=value;},
    unset:(_config,_section,key)=>{candidate[key]=undefined;},
    save:async()=>{if(raceOnPrivateSave)dnsChanges={system:[['set','system','description','concurrent']]};},
    changes:async()=>({resproxy:Object.keys(candidate)}),
    applySources:async()=>{dnsOperations.push('apply');previous={...config.main};Object.assign(config.main,candidate);},
    rollbackSources:async()=>{dnsOperations.push('rollback');config.main=previous;},
    confirmSources:async()=>{dnsOperations.push('confirm');},
    closeSources:async()=>{dnsOperations.push('close-private');}
   });
  };
  for(const [installed,running,confirmed,show] of [
   [false,false,true,false],[false,true,true,false],[true,true,false,true],[true,false,true,true],[true,false,false,false]
  ]) {
   installedDNS=installed;runningDNS=running;config.main.dns_handoff_confirmed=confirmed?'1':'0';
   const fixture=instantiate(sources.dns,{sbgTheme,Page,Drafts,form:dnsForm,uci:dnsUCI,monitor,fs:dnsFS,ui:dnsUI,sourceSession:dnsSessions,safeDOM,_});
   const panel=await fixture.render(await fixture.load());
   document.body.append(panel);
   const handoff=panel.querySelector('[data-name="dns_handoff_confirmed"] input');
   if(!!handoff!==show || handoff && handoff.checked!==confirmed)
    throw Error('DNS confirmation did not match installation, ownership and saved consent');
   await dnsMap.parse();
   if(config.main.dns_handoff_confirmed!==(confirmed?'1':'0'))throw Error('Rendering DNS changed the previous confirmation');
   fixture.dispose();panel.remove();
  }
  installedDNS=false;runningDNS=false;delete config.main.dns_handoff_confirmed;
  const dns=instantiate(sources.dns,{sbgTheme,Page,Drafts,form:dnsForm,uci:dnsUCI,monitor,fs:dnsFS,ui:dnsUI,sourceSession:dnsSessions,safeDOM,_});
  const dnsView=await dns.render(await dns.load()); document.body.append(dnsView);
  const dnsResult={proxy:dnsView.querySelector('select[id$=".dns_proxy_provider"]').value,direct:dnsView.querySelector('select[id$=".dns_direct_provider"]').value,port:dnsView.querySelector('input[id$=".dns_port"]').value};
  const enabledBeforeDNS=config.main.enabled;
  config.main.enabled='1';
  const dnsPort=()=>dnsView.querySelector('input[id$=".dns_port"]');
  dnsPort().value='12153';
  await dns.handleSave();
  if(dnsOperations.join('|')!=='DNS draft saved.|close-private'||config.main.dns_port!=='1153'||
     Object.keys(dnsChanges).length||Drafts.read('dns-saved')?.['main.dns_port']?.value!=='12153')
   throw Error('Saving DNS must retain a tab draft without modifying the running or shared configuration');
  const savedDNS=instantiate(sources.dns,{sbgTheme,Page,Drafts,form:dnsForm,uci:dnsUCI,monitor,fs:dnsFS,ui:dnsUI,sourceSession:dnsSessions,safeDOM,_});
  const reopenedDNS=await savedDNS.render(await savedDNS.load());
  if(reopenedDNS.querySelector('input[id$=".dns_port"]').value!=='12153')throw Error('Explicit DNS draft did not survive reopen');
  savedDNS.dispose();
  dnsOperations.length=0;
  await dns.handleSaveApply();
  if(dnsOperations.join('|')!=='apply|reload|confirm|unload|DNS settings applied.|close-private'||
     config.main.dns_port!=='12153'||Drafts.read('dns-saved'))throw Error('Private DNS Apply did not confirm the retained draft: '+dnsOperations.join('|')+' / '+config.main.dns_port);
  dnsOperations.length=0;
  dnsPort().value='12154';
  dnsRejectReload=true;
  await dns.handleSaveApply();
  if(dnsOperations.join('|')!=='apply|reload|rollback|reload|close-private|DNS configuration was not applied'||
     config.main.dns_port!=='12153')throw Error('Rejected private DNS changes were not rolled back');
  dnsOperations.length=0;
  for(const pending of [{resproxy:[['set','main','dns_proxy_url']]}, {system:[['set','system','description','pending']]}]) {
   dnsChanges=pending;
   await dns.handleSaveApply();
   if(dnsOperations.pop()!=='Apply your other OpenWrt changes before applying DNS settings.'||dnsChanges!==pending||dnsOperations.length)
    throw Error('DNS Apply must preserve older or unrelated drafts in the login SID');
  }
  dnsChanges={};
  raceOnPrivateSave=true;
  await dns.handleSaveApply();
  if(dnsOperations.join('|')!=='close-private|Apply your other OpenWrt changes before applying DNS settings.'||
     config.main.dns_port!=='12153')throw Error('DNS Apply lost isolation when another tab staged during validation');
  dnsChanges={};
  raceOnPrivateSave=false;expireDNS=true;
  dnsOperations.length=0;
  await dns.handleSaveApply();
  if(dnsOperations.join('|')!=='close-private|Session expired')throw Error('DNS reported an unrelated subscription session');
  expireDNS=false;
  const beforeParallelDNS={...config.main};
  installedDNS=true;runningDNS=true;
  Object.assign(config.main,{dns_proxy_provider:'cloudflare',dns_handoff_confirmed:'0'});
  const parallelDNS=instantiate(sources.dns,{sbgTheme,Page,Drafts,form:dnsForm,uci:dnsUCI,monitor,fs:dnsFS,ui:dnsUI,sourceSession:dnsSessions,safeDOM,_});
  const parallelView=await parallelDNS.render(await parallelDNS.load());document.body.append(parallelView);
  const outsideURL='https://other-tab.example/dns-query';
  Object.assign(config.main,{dns_proxy_provider:'custom',dns_proxy_url:outsideURL,dns_handoff_confirmed:'1'});
  parallelView.querySelector('input[id$=".dns_port"]').value='12531';
  dnsOperations.length=0;
  await parallelDNS.handleSaveApply();
  if(config.main.dns_proxy_provider!=='custom'||config.main.dns_proxy_url!==outsideURL||
     config.main.dns_handoff_confirmed!=='1'||config.main.dns_port!=='12531'||!dnsOperations.includes('confirm'))
   throw Error('A stale port-only DNS change rewrote the other tab\'s resolver or takeover consent');
  const editProxy=parallelView.querySelector('select[id$=".dns_proxy_provider"]');
  editProxy.value='quad9';editProxy.dispatchEvent(new Event('change',{bubbles:true}));
  config.main.dns_proxy_url='https://newer-tab.example/dns-query';
  dnsOperations.length=0;
  await parallelDNS.handleSaveApply();
  if(dnsOperations.includes('apply')||config.main.dns_proxy_provider!=='custom'||
     config.main.dns_proxy_url!=='https://newer-tab.example/dns-query'||
     Drafts.read('dns-saved')?.['main.dns_proxy_provider']?.value!=='quad9'||
     !dnsOperations.includes('DNS settings changed in another tab. Reopen this page to review your saved draft.'))
   throw Error('Conflicting DNS provider changes were applied silently or the local draft was lost');
  parallelDNS.dispose();parallelView.remove();Drafts.write('dns-saved',null);
  config.main=beforeParallelDNS;
  installedDNS=false;runningDNS=false;
  dnsMap=dns.dnsMap;
  if(enabledBeforeDNS==null) delete config.main.enabled;
  else config.main.enabled=enabledBeforeDNS;
  if(Array.from(dnsView.querySelectorAll('option')).some(option=>option.textContent.includes('Plain DNS')))throw Error('DNS protocol choices still contain extra labels');
  if(Array.from(dnsView.querySelector('select[id$=".dns_proxy_provider"]').options).some(option=>option.value==='isp'))throw Error('ISP DNS was offered for the proxy path');
  const proxyAddress=dnsMap.children[0].children.find(option=>option.option==='dns_proxy_url');
  const wanAddress=dnsMap.children[0].children.find(option=>option.option==='dns_direct_url');
  if(proxyAddress.validate('main','https://dns.example/dns-query')!==true ||
     proxyAddress.validate('main','https://dns.example')===true ||
     proxyAddress.validate('main','https://user:pass@dns.example/dns-query')===true ||
     proxyAddress.validate('main','tls://dns.example:853')===true)throw Error('DoH input accepted an invalid URL or the wrong protocol');
  const wanChoice=dnsView.querySelector('select[id$=".dns_direct_protocol"]');
  wanChoice.value='dns';
  if(wanAddress.validate('main','tcp://192.0.2.1:5353')!==true ||
     wanAddress.validate('main','dns://[2001:db8::53]')!==true ||
     wanAddress.validate('main','dns://dns.example')===true)throw Error('WAN DNS validation lost valid addresses or accepted a hostname for plain DNS');
  wanChoice.value='doh';
  const ispChoice=dnsView.querySelector('select[id$=".dns_direct_provider"]');
  ispChoice.value='isp';ispChoice.dispatchEvent(new Event('change',{bubbles:true}));dnsMap.checkDepends();await turn();
  const wanProtocol=dnsView.querySelector('[data-name="dns_direct_protocol"]');
  if(!wanProtocol?.classList.contains('hidden'))throw Error('ISP DNS still asks for an incompatible encryption protocol');
  await dnsMap.parse();
  if(config.main.dns_direct_provider!=='isp'||config.main.dns_direct_protocol!=='doh')throw Error('Saving ISP DNS lost its selection or previous protocol');
  dnsView.remove();
  const ispView=await dns.render(await dns.load());document.body.append(ispView);await turn();
  if(ispView.querySelector('select[id$=".dns_direct_provider"]').value!=='isp'||!ispView.querySelector('[data-name="dns_direct_protocol"]').classList.contains('hidden'))throw Error('Saved ISP DNS did not reopen correctly');
  const restoreProvider=ispView.querySelector('select[id$=".dns_direct_provider"]');restoreProvider.value='yandex';restoreProvider.dispatchEvent(new Event('change',{bubbles:true}));dnsMap.checkDepends();await turn();
  if(ispView.querySelector('[data-name="dns_direct_protocol"]').classList.contains('hidden')||ispView.querySelector('select[id$=".dns_direct_protocol"]').value!=='doh')throw Error('Returning from ISP DNS lost the selected protocol');
  const plainProtocol=ispView.querySelector('select[id$=".dns_direct_protocol"]');
  if(Array.from(plainProtocol.options).filter(option=>option.value==='dns'&&option.textContent==='DNS (UDP/TCP)').length!==1||Array.from(plainProtocol.options).some(option=>option.value==='udp'||option.value==='tcp'))throw Error('WAN plain DNS was not combined into one automatic choice');
  plainProtocol.value='dns';plainProtocol.dispatchEvent(new Event('change',{bubbles:true}));await dnsMap.parse();
  if(config.main.dns_direct_protocol!=='dns')throw Error('Automatic WAN DNS choice was not saved');
  ispView.remove();
  for(const legacy of ['tcp','udp']){
   config.main.dns_direct_protocol=legacy;
   const legacyDNS=await dns.render(await dns.load());document.body.append(legacyDNS);await turn();
   if(legacyDNS.querySelector('select[id$=".dns_direct_protocol"]').value!=='dns')throw Error('Saved plain DNS did not reopen with automatic transport: '+legacy);
   legacyDNS.remove();
  }
  let subMap;
  const subForm=Object.assign(Object.create(form),{Map:function(...args){subMap=new form.Map(...args);return subMap;}});
  const manualInputs=[];let importFailure=false,importGate=null;
  const connectionInput={...rawProxyInput,text:async text=>{manualInputs.push(text);if(importFailure)throw Error('invalid input');if(importGate)await importGate;return {ref:'a'.repeat(64),nodes:1,skipped:1};},file:async()=>({ref:'b'.repeat(64),nodes:2,skipped:3})};
  const sourceOperations=[];
  let lostApplyReply=false, sourceConflict=false;
  uci.changes=async()=>({});
  uci.unload=()=>{};
  ['apply','confirm','rollback','revert'].forEach(method=>{
   uci[method+'Sources']=async()=>{
    sourceOperations.push(method);
    if (method==='apply' && lostApplyReply) throw Error('RPC connection interrupted');
    if (method==='apply' && sourceConflict)
     throw Object.assign(Error('Fixture conflicting subscription draft'),{name:'SourceSessionConflict'});
   };
  });
  const foreignUCI=Object.create(uci);
  foreignUCI.changes=async()=>({});
  const connectionForms=instantiate(sources.connection_forms,{baseclass,fs,form,rpc,systemUci:foreignUCI,ui,validation,entityNames,safeDOM,locationPicker,wizardDialog,_});
  L.hasViewPermission=()=>true;
  const sourceSession=instantiate(sources.source_session,{baseclass});
  sourceSession.create=async()=>uci;
  const subscription=instantiate(sources.subscription,{sbgTheme,Page,Drafts,plugins:{render:()=>E('div')},form:subForm,IntervalValue,fs,systemUci:foreignUCI,sourceSession,ui,monitor,safeDOM,entityNames,connectionInput,connectionForms,locationPicker,_});
  config.sub={'.name':'sub','.type':'subscription',name:'Test',url:'https://example.com/sub',fetch_via:'direct-only',update_mode:'daily',update_time:'12:34',max_nodes:'321'};
  const subView=await subscription.render(await subscription.load());document.body.append(subView);
  const subResult={mode:subView.querySelector('select[id$=".update_mode"]').value,time:subView.querySelector('input[id$=".update_time"]').value,via:subView.querySelector('select[id$=".fetch_via"]').value,countCap:!!subView.querySelector('input[id$=".max_nodes"]')};
  for(const copy of ['All supported nodes are imported','Choose it in a route list or egress pool.','Passwall ·'])
   if(subView.textContent.includes(copy))throw Error('Removed subscription copy is still visible: '+copy);
  const sourceSection=subMap.children.find(s=>s.sectiontype==='subscription');
  async function confirmSourceRemoval(section,sid) {
   const removal=section.handleRemove(sid);
   for(let i=0;i<50;i++){
    await turn();
    const button=document.querySelector('body.modal-overlay-active .modal .cbi-button-negative');
    if(button){button.click();break;}
   }
   return removal;
  }
  const sourceKind=sourceSection.children.find(o=>o.option==='kind');
  const manualField=sourceSection.children.find(o=>o.option==='_manual_input');
  if(sourceKind.formvalue('sub')!=='subscription'||manualField.isActive('sub'))throw Error('Existing URL source changed mode');
  const typeSelect=subView.querySelector('select[id$=".sub.kind"]');
  typeSelect.value='manual';subMap.checkDepends();
  if(!manualField.isActive('sub')||sourceSection.children.find(o=>o.option==='url').isActive('sub')||sourceSection.children.find(o=>o.option==='update_mode').isActive('sub'))throw Error('Manual input did not replace remote-download fields');
  let emptyFailed=false;try{await subMap.save();}catch(error){emptyFailed=true;}
  if(!emptyFailed||config.sub.kind==='manual')throw Error('Empty manual source was staged');
  const rawLink=subView.querySelector('textarea[id$=".sub._manual_input"]');
  rawLink.value='203.0.113.30:1080:alice:p@ss';
  rawLink.dispatchEvent(new Event('input',{bubbles:true}));
  const protocolButtons=subView.querySelector('.sbg-raw-proxy-protocols');
  if(protocolButtons.hidden)throw Error('Raw proxy input did not offer a protocol');
  protocolButtons.querySelector('button').click();
  if(rawLink.value!=='socks5://alice:p%40ss@203.0.113.30:1080'||!protocolButtons.hidden)
   throw Error('Choosing SOCKS5 did not convert the credentials or dismiss the controls');
  const manualURI='https://user:PRIVATE@proxy.example.test:443#DE';
  const priorNotification=ui.addNotification, importNotifications=[];
  ui.addNotification=(_section,element)=>{importNotifications.push(element.textContent);};
  manualField.getUIElement('sub').setValue(manualURI);
  await subMap.save();
  if(manualInputs[0]!==manualURI||config.sub.kind!=='manual'||config.sub.input_ref!=='a'.repeat(64)||config.sub.url||config.sub.update_mode!=='manual'||JSON.stringify(config.sub).includes('PRIVATE'))throw Error('Manual input leaked into UCI or kept remote URL');
  if(!importNotifications.includes('1 nodes ready to import. 1 invalid or unsupported entries skipped.'))throw Error('Partial paste was saved without its skip count');
  const savedManualRef=config.sub.input_ref;
  if(manualField.getUIElement('sub').getValue()!==manualURI)throw Error('Staging cleared the manual connection before Apply');
  await subscription.handleSave();
  if(manualInputs.length!==1||importNotifications.length!==1||manualField.getUIElement('sub').getValue()!==manualURI)
   throw Error('Saving the same manual draft imported or announced it twice, or cleared the text');
  manualField.getUIElement('sub').setValue('INVALID PRIVATE');importFailure=true;
  let manualFailed=false;try{await subMap.save();}catch(error){manualFailed=true;}
  importFailure=false;
  if(!manualFailed||config.sub.input_ref!==savedManualRef)throw Error('Failed manual edit replaced the saved input');
  manualField.getUIElement('sub').setValue('');await subMap.save();
  if(config.sub.input_ref!==savedManualRef)throw Error('Blank editor erased the private input reference');
  manualField.getUIElement('sub').setValue('http://DELAYED@proxy.example.test:8080');
  let finishImport;importGate=new Promise(resolve=>{finishImport=resolve;});
  const delayedSave=subMap.save();
  if(subMap.save()!==delayedSave)throw Error('Concurrent save duplicated manual import');
  await turn();manualField.getUIElement('sub').setValue('http://NEW@proxy.example.test:8080');finishImport();
  let changedFailed=false;try{await delayedSave;}catch(error){changedFailed=true;}
  importGate=null;
  if(!changedFailed||config.sub.input_ref!==savedManualRef||!manualField.getUIElement('sub').getValue().includes('NEW'))throw Error('Editing during import lost the new input or applied stale input');
  const saveUci=uci.save;
  let saveStarted,releaseSave;
  const waitingForSave=new Promise(resolve=>{saveStarted=resolve;});
  const delayedUciSave=new Promise(resolve=>{releaseSave=resolve;});
  uci.save=async()=>{saveStarted();await delayedUciSave;return saveUci();};
  const stagedText='http://STAGED@proxy.example.test:8080';
  const laterText='http://LATER@proxy.example.test:8080';
  manualField.getUIElement('sub').setValue(stagedText);
  const waitingForRPC=subMap.save();
  await waitingForSave;
  const savingEditor=subMap.root.querySelector('textarea[id$=".sub._manual_input"]');
  const editableDuringSave=!savingEditor.disabled;
  if(editableDuringSave) {
   savingEditor.value=laterText;
   savingEditor.dispatchEvent(new Event('input',{bubbles:true}));
  }
  releaseSave();
  await waitingForRPC;
  uci.save=saveUci;
  if(editableDuringSave&&manualField.getUIElement('sub').getValue()!==laterText)
   throw Error('Editing a manual connection during the save RPC silently lost the new text');
  if(subMap.root.querySelector('textarea[id$=".sub._manual_input"]').disabled)
   throw Error('Completing a save did not release the connection input');
  uci.save=async()=>{throw Error('Fixture write failure');};
  manualField.getUIElement('sub').setValue(laterText);
  let writeFailed=false;
  try { await subMap.save(null,true); } catch(error) { writeFailed=error.message==='Fixture write failure'; }
  uci.save=saveUci;
  if(!writeFailed||manualField.getUIElement('sub').getValue()!==laterText||subMap.root.querySelector('textarea[id$=".sub._manual_input"]').disabled)
   throw Error('A rejected save kept the manual input locked or erased its text');
  manualField.getUIElement('sub').setValue('');
  await sourceSection.children.find(o=>o.option==='_manual_file').onclick(null,'sub');
  if(config.sub.input_ref!=='b'.repeat(64))throw Error('Uploaded file did not become the selected private input');
  if(!subMap.root.querySelector('.sbg-source-file-ready')?.textContent.includes('2 nodes ready to import. 3 invalid or unsupported entries skipped.'))
   throw Error('Partial file was saved without its inline skip count');
  if(importNotifications.some(text=>/PRIVATE|proxy\.example\.test/.test(text)))throw Error('Import notification included private input');
  ui.addNotification=priorNotification;
  await subMap.save();
  subMap.root.querySelector('select[id$=".sub.kind"]').value='subscription';subMap.checkDepends();
  sourceSection.children.find(o=>o.option==='url').getUIElement('sub').setValue('https://example.com/sub');
  await subMap.save();
  if(config.sub.input_ref||config.sub.kind!=='subscription'||config.sub.url!=='https://example.com/sub')throw Error('Switching back to a remote source retained private input');
  config.main.enabled='1';
  uci.changes=async()=>({resproxy:[['set','sub','kind','subscription']]});
  uci.unload=()=>{};
  const execBeforeSource=fs.exec;
  let refuseSourceApply=true;
  let finishedSource;
  const originalSourceStatus=monitor.sources;
  monitor.sources=async()=>finishedSource || {};
  fs.exec=async(path,args)=>{
   if(path==='/etc/init.d/resproxy'){
    sourceOperations.push('reload');
    const code=refuseSourceApply?1:0;
    refuseSourceApply=false;
    return {code};
   }
   if(path==='/usr/libexec/resproxy-refresh'){
    sourceOperations.push('refresh');
    finishedSource={[args[0]]:{state:'success',nodes:1,requests:[{id:args[1],state:'success'}]}};
    return {code:0};
   }
   return execBeforeSource(path,args);
  };
  const refreshSource=sourceSection.children.find(o=>o.option==='_refresh');
  config.sub.id='Test';
  await subscription.handleSaveApply();
  if(sourceOperations.join(',')!=='apply,reload,rollback,reload')throw Error('Failed subscription apply did not roll back before restoring the runtime');
  sourceOperations.length=0;
  await subscription.handleSaveApply();
  await refreshSource.onclick(null,'sub');
  if(sourceOperations.join(',')!=='apply,reload,confirm,refresh')throw Error('Subscription loading started before acknowledged apply');
  sourceOperations.length=0;
  await refreshSource.onclick(null,'sub');
  if(sourceOperations.join(',')!=='refresh')throw Error('Refreshing a committed source applied the local source draft');
  sourceOperations.length=0;
  lostApplyReply=true;
  await subscription.handleSaveApply();
  lostApplyReply=false;
  if(sourceOperations.join(',')!=='apply,rollback,reload')throw Error('A lost apply response skipped the scoped rollback');
  sourceOperations.length=0;
  uci.sourceBaseline=[];
  subMap.root.querySelector('select[id$=".sub.kind"]').value='manual';
  subMap.checkDepends();
  manualField.getUIElement('sub').setValue(manualURI);
  sourceConflict=true;
  await subscription.handleSaveApply();
  if(sourceOperations.join(',')!=='apply' || manualField.getUIElement('sub').getValue()!==manualURI)
   throw Error('Source conflict cleared the connection text, kept polling or hid its reason');
  const footerErrors=[];
  ui.addNotification=(_title,node)=>footerErrors.push(node.textContent);
  const importsAfterConflict=manualInputs.length;
  await subscription.handleSaveApply();
  ui.addNotification=priorNotification;
  if(!footerErrors.includes('Fixture conflicting subscription draft')||manualInputs.length!==importsAfterConflict||
     footerErrors.some(text=>text.includes('nodes ready to import')))
   throw Error('The subscription footer hid a conflict or re-imported an acknowledged manual draft');
  sourceConflict=false;
  await subscription.handleSaveApply();
  if(manualInputs.length!==importsAfterConflict||manualField.getUIElement('sub').getValue()!=='')
   throw Error('Successful Apply parsed the same staged manual draft again or retained its text');
  uci.sourceBaseline=[];
  subMap.root.querySelector('select[id$=".sub.kind"]').value='subscription';
  subMap.checkDepends();
  sourceSection.children.find(o=>o.option==='url').getUIElement('sub').setValue('https://example.com/sub');
  await subMap.save();
  sourceOperations.length=0;
  const sourceChanges=uci.changes;
  const pendingRoute=['set','route','default_egress','wan'];
  const foreignChanges={resproxy:[pendingRoute],network:[['set','wan','mtu','1400']]};
  foreignUCI.changes=async()=>foreignChanges;
  uci.changes=async()=>({resproxy:[['set','sub','url','https://example.test/new']]});
  await subscription.handleSaveApply();
  await refreshSource.onclick(null,'sub');
  if(sourceOperations.join(',')!=='apply,reload,confirm,refresh' || foreignChanges.resproxy[0]!==pendingRoute)
   throw Error('The scoped subscription apply did not complete with foreign drafts still pending');
  sourceOperations.length=0;
  config.retired={'.name':'retired','.type':'subscription',id:'retired',url:'https://old.example.test/sub'};
  config.route={'.name':'route','.type':'policy',id:'clients',selection_order:['subscription:retired','subscription:Test']};
  const cleanup=['set','route','selection_order',['subscription:Test']];
  const cascadeChange=['set','cascade','name','New name'];
  const vpnChange=['set','vpn','name','New VPN name'];
  uci.changes=async()=>({resproxy:config.retired ? [] : [['remove','retired'],cleanup,
   ['add','cascade','cascade'],cascadeChange,['add','vpn','system_vpn'],vpnChange]});
  await confirmSourceRemoval(sourceSection,'retired');
  if(config.retired||config.route.selection_order.join(',')!=='subscription:Test')throw Error('Removing a source retained its route selection or removed the other source');
  await refreshSource.onclick(null,'sub');
  if(sourceOperations.join(',')!=='refresh')throw Error('Owned source cleanup was applied during refresh or blocked loading: '+sourceOperations.join(','));
  monitor.sources=originalSourceStatus;
  uci.changes=sourceChanges;
  fs.exec=execBeforeSource;
  delete config.main.enabled;
  config.route={'.name':'route','.type':'policy',id:'clients',mode:'priority',source_cidrs:['192.0.2.20/32'],selection_order:['all:*'],rule_refs:['geo']};
  fs.exec_direct=async()=>({nodes:[],locations:[],regions:{}});
  const routeView=await routes.render(await routes.load());document.body.append(routeView);await turn();
  const wanArea=routeView.querySelector('[data-policy="clients"] .sbg-device-wan');
  const routeResult={
   mode:JSON.parse(routeView.querySelector('input[id$=".selection_order"]').value).mode,
   scope:routeView.querySelector('[data-policy="clients"] .sbg-route-devices')?'selected':'',
   wanRule:wanArea?.querySelector('[data-anchor="geo"] .sbg-assigned-rule-name')?.textContent,
   wanAction:wanArea?.querySelector('button[aria-label="Choose WAN services"]')?.getAttribute('aria-label')
  };
  const findOption=(map,type,key)=>map.children.find(s=>s.sectiontype===type).children.find(o=>o.option===key);
  const initialRouteMap=routeMap;
  config.cascade={'.name':'cascade','.type':'cascade',id:'cascade-fixture',name:'Cascade'};
  config.savedPluginCascade={'.name':'savedPluginCascade','.type':'cascade',id:'saved-plugin',name:'Saved plugin',transit:'location:de:first',exit:'location:de:plugin'};
  config.savedMissingCascade={'.name':'savedMissingCascade','.type':'cascade',id:'saved-missing',name:'Saved missing',transit:'location:de:ghost-entry',exit:'location:de:ghost-exit'};
  config.poolSource={'.name':'poolSource','.type':'subscription',id:'Test',name:'Entry feed',url:'https://example.com/entry'};
  config.singleSource={'.name':'singleSource','.type':'subscription',id:'single',name:'Single node',kind:'manual'};
  config.oldPool={'.name':'oldPool','.type':'cascade',id:'cascade-pool',name:'Saved one-node pool',transit:'subscription:single',exit:'location:de:second'};
  config.downstream={'.name':'downstream','.type':'cascade',id:'cascade-downstream',name:'Downstream',transit:'cascade-fixture',exit:'location:de:second'};
  fs.exec_direct=async()=>({nodes:[
   {id:'n1',value:'location:de:first',label:'First',subscription:'Test',protocol:'vless',country:'DE'},
   {id:'n2',value:'location:de:second',label:'Second',subscription:'Test',protocol:'vless',country:'DE'},
   {id:'single',value:'location:de:single',label:'Single',subscription:'single',protocol:'wireguard',country:'DE'},
   {id:'plugin',value:'location:de:plugin',label:'Berlin SIP003',subscription:'Test',protocol:'shadowsocks',country:'DE',cascade_exit_unsupported:true},
   {id:'chained',value:'location:de:chained',label:'Chained',subscription:'Test',protocol:'vless',country:'DE',has_transit:true}
  ],locations:[],regions:{}});
  const initialSubMap=subMap;
  const cascadeView=await subscription.render(await subscription.load());document.body.append(cascadeView);
  const entryField=cascadeView.querySelector('select[id$=".cascade.transit"]');
  const exitField=cascadeView.querySelector('select[id$=".cascade.exit"]');
  const exitOption=findOption(subMap,'cascade','exit');
  if(!entryField || !exitField || entryField.value || exitField.value)throw Error('New cascade silently selected its entry or exit');
  if(!Array.from(entryField.options).some(option=>option.value==='location:de:chained') ||
     Array.from(exitField.options).some(option=>option.value==='location:de:chained'))throw Error('Chained node was offered as a standalone cascade exit');
  const field=(row,key)=>cascadeView.querySelector('select[id$=".'+row+'.'+key+'"]');
  const offered=(select,value)=>Array.from(select.options).find(option=>option.value===value);
  const savedPlugin=field('savedPluginCascade','exit'), savedMissing=field('savedMissingCascade','exit');
  if(!offered(entryField,'location:de:plugin') || offered(exitField,'location:de:plugin') || offered(exitField,'location:de:ghost-exit') ||
      offered(entryField,'location:de:ghost-entry'))throw Error('A cascade offered an unavailable connection from another card or rejected a valid entry');
  if(savedPlugin?.value!=='location:de:plugin' || !offered(savedPlugin,'location:de:plugin').textContent.includes('Berlin SIP003') ||
      !offered(savedPlugin,'location:de:plugin').textContent.includes('Saved connection unavailable') || savedMissing?.value!=='location:de:ghost-exit' ||
      field('savedMissingCascade','transit')?.value!=='location:de:ghost-entry')throw Error('A saved unavailable cascade reference was lost or mislabeled');
  if(exitOption.validate('savedPluginCascade',savedPlugin.value)!==true || exitOption.validate('savedMissingCascade',savedMissing.value)!==true ||
      exitOption.validate('cascade','location:de:plugin')===true || exitOption.validate('cascade','location:de:ghost-exit')===true ||
      exitOption.validate('savedPluginCascade','location:de:ghost-exit')===true)throw Error('Cascade validation accepted a new unavailable exit or cleared a saved one');
  entryField.value='location:de:first';
  if(exitOption.validate('cascade','location:de:first')===true || exitOption.validate('cascade','location:de:second')!==true)throw Error('Cascade exit did not check the chosen entry');
  if(cascadeRegression) {
   exitField.value='location:de:second';
   if(offered(entryField,'cascade-fixture') || offered(entryField,'cascade-downstream') || !offered(entryField,'cascade-pool'))
    throw Error('The cascade offered itself or a loop, or hid an independent cascade');
   if(!offered(entryField,'subscription:Test') || offered(entryField,'subscription:single') ||
      !offered(entryField,'location:de:single') || field('oldPool','transit').value!=='subscription:single')
    throw Error('The cascade duplicated a single node or lost a saved pool');
   entryField.value='subscription:Test';
   entryField.dispatchEvent(new Event('change',{bubbles:true}));
   subMap.checkDepends();
   const mode=field('cascade','transit_mode');
   const order=findOption(subMap,'cascade','transit_selection_order');
   if(!order.isActive('cascade')||mode.value!=='best')throw Error('A pooled entry did not show its node order and mode');
   if(order.validate('cascade','["location:de:first"]')!==true || order.validate('cascade','["location:de:second"]')===true ||
      order.validate('cascade','["location:de:chained"]')===true)throw Error('Entry ordering accepted the exit or a non-standalone node');
   const pickerButton=entryField.closest('.cbi-value-field').querySelector('.sbg-cascade-nodes');
   if(pickerButton.hidden || !pickerButton.textContent.includes('All nodes (2)'))throw Error('Cascade did not show its eligible node count');
   pickerButton.click();
   const dialog=document.querySelector('.sbg-primary-dialog');
   const picker=dialog.querySelector('.sbg-location-picker');
   const modeChoice=dialog.querySelector('select[aria-label="Selection mode"]');
   modeChoice.value='priority';modeChoice.dispatchEvent(new Event('change'));
   const group=picker.querySelector('input[value="subscription:Test"]');
   group.click();
   const search=picker.querySelector('input[type=search]');
   search.value='First';search.dispatchEvent(new Event('input'));
   picker.querySelector('input[value="location:de:first"]').click();
   dialog.querySelector('.cbi-button-action').click();
   if(mode.value!=='priority' || !pickerButton.textContent.includes('1 of 2'))throw Error('Cascade selector lost its settings or summary');
   await subMap.parse();
   if(config.cascade.transit!=='subscription:Test'||config.cascade.transit_mode!=='priority'||
      config.cascade.transit_selection_order?.[0]!=='location:de:first')throw Error('Cascade entry pool settings were not saved');
   if(config.savedPluginCascade.exit!=='location:de:plugin' || config.savedMissingCascade.exit!=='location:de:ghost-exit' ||
       config.savedMissingCascade.transit!=='location:de:ghost-entry')throw Error('Editing a cascade erased another card\'s retained settings');
   const editor=cascadeView.querySelector('.sbg-cascade-editor');
   const deleteIcon=sid=>editor.querySelector('.cbi-section-node[data-section-id="'+sid+'"] .sbg-connection-heading button.sbg-source-delete');
   if(editor.querySelector(':scope > .cbi-section-remove') || deleteIcon('cascade')?.getAttribute('aria-label')!=='Delete · Cascade' ||
       deleteIcon('savedMissingCascade')?.dataset.sectionId!=='savedMissingCascade')throw Error('Cascade delete icon is outside its own card');
   config.route.connection_target=config.cascade.id;
   deleteIcon('cascade').click();
   await turn();
   if(!config.cascade)throw Error('Cascade icon bypassed the route dependency guard');
   delete config.route.connection_target;
   deleteIcon('savedMissingCascade').click();
   for(let n=0;n<20 && config.savedMissingCascade;n++)await turn();
   if(config.savedMissingCascade || !config.cascade || !config.savedPluginCascade)throw Error('Cascade delete selected the wrong card');
   return {cascadeRegression:true};
  }
  cascadeView.remove();
  subMap=initialSubMap;
  routeMap=initialRouteMap;
  delete config.cascade;
  delete config.savedPluginCascade;
  delete config.savedMissingCascade;
  delete config.singleSource;delete config.oldPool;delete config.downstream;
  fs.exec_direct=async()=>({nodes:[],locations:[],regions:{}});
  const subName=findOption(subMap,'subscription','name'),routeName=findOption(routeMap,'policy','name');
  const labels=['Рабочая ПОДПИСКА','我的订阅','اشتراك المنزل','اشتراک خانه','मेरा नेटवर्क','Δίκτυο ΣΠΙΤΙ','Straße München','Café 🔒'];
  const subInput=subView.querySelector('input[id$=".name"]'),routeInput=routeView.querySelector('input[id$=".name"]');
  if(subView.querySelector('input[id$=".id"]') || routeView.querySelector('input[id$=".id"]'))throw Error('Technical ID is still exposed as an editable name');
  for(const label of labels) {
   if(subName.validate('sub',label)!==true || routeName.validate('route',label)!==true)throw Error('Human name rejected: '+label);
   subInput.value=label;await subMap.parse();routeInput.value=label;await routeMap.parse();
   if(config.sub.id!=='Test' || config.route.id!=='clients' || config.sub.name!==label || config.route.name!==label || config.route.rule_refs[0]!=='geo')throw Error('Renaming changed identity or references: '+label);
  }
  if(subName.validate('sub','🔒'.repeat(120))!==true || subName.validate('sub','🔒'.repeat(121))===true || subName.validate('sub','bad\u0085name')===true)throw Error('Unicode name length/control validation is inconsistent');
  config.newsub={'.name':'newsub','.type':'subscription',url:'https://example.com/new',name:'Новая подписка'};
  const newSourceView=await subscription.render(await subscription.load());document.body.append(newSourceView);
  const newInput=newSourceView.querySelector('input[id$="newsub.name"]');newInput.value='中国 🔒 Подписка';
  newSourceView.querySelector('input[id$="newsub.url"]').value='HTTPS://ПРИМЕР.РФ/Подписка';
  await subMap.parse();const generated=config.newsub.id;
  if(!/^[a-z][a-z0-9-]{0,31}$/.test(generated) || config.newsub.name!=='中国 🔒 Подписка' || new URL(config.newsub.url).hostname!=='xn--e1afmkfd.xn--p1ai')throw Error('New international source did not get a valid stable ID or URL');
  newInput.value='Другое ИМЯ';await subMap.parse();if(config.newsub.id!==generated)throw Error('New source ID changed on rename');
  const healthUI=instantiate(sources.node_health,{baseclass,safeDOM,nameFilter,entityNames,_});
  const healthView=healthUI.create([{id:'clients',nodes:[],candidate_count:0,healthy_reserves:0}]);
  if(healthView.node.querySelector('option').textContent!==config.route.name)throw Error('Node health exposed a route ID');
  config.route.name='Домашний маршрут';healthView.update([{id:'clients',nodes:[],candidate_count:0,healthy_reserves:0}]);
  if(healthView.node.querySelector('option').textContent!==config.route.name)throw Error('Node health did not update a renamed route');
  const reopenedRoute=await routes.render(await routes.load());document.body.append(reopenedRoute);
  if(reopenedRoute.querySelector('.sbg-route-name').textContent!=='Домашний маршрут' || reopenedRoute.querySelector('input[id$=".name"]').value!=='Домашний маршрут')throw Error('Human route name did not survive reopen');
  if(reopenedRoute.querySelector('.sbg-route-collapse')||reopenedRoute.querySelector('.sbg-route-card-body').hidden)throw Error('A single route requires opening a control');
  if(beta202Regression) {
   config.main.enabled='1';
   const overview=instantiate(sources.overview,{sbgTheme,Page,healthUI:{create:()=>({node:E('div'),update:()=>{}}),latency:()=>'—'},form,fs,uci,ui,safeDOM,monitor,entityNames,sourceSession,_});
   const panel=await overview.render(await overview.load());document.body.append(panel);
   const restartFixture=fs.exec_direct;
   const operations=[];
   let releaseRestart, waitForRestart=true, activation='failed', ticket;
   monitor.activationState=async enabled=>{
    operations.push(enabled ? 'start-ready' : 'stop-ready');
    return enabled ? 'ready' : activation;
   };
   sourceSession.create=async()=>{
    const staged=Object.create(null);
    return {
     load:async name=>{if(name!=='resproxy')throw Error('unexpected UCI package');},
     sections:uci.sections,
     get:uci.get,
     set(name,section,key,value) {
      if(name!=='resproxy' || section!=='main' || !['enabled','route_enabled'].includes(key))throw Error('Unexpected flag mutation');
      staged[key]=value;
     },
     save:async()=>{operations.push('save');},
     changes:async()=>({resproxy:Object.entries(staged)}),
     applySources:async()=>{operations.push('apply');},
     confirmSources:async()=>{operations.push('confirm');Object.assign(config.main,staged);},
     rollbackSources:async()=>{operations.push('rollback');},
     closeSources:async()=>{operations.push('close');}
    };
   };
   fs.exec_direct=async(path,args)=>{
    if(path!=='/usr/libexec/resproxy-overview-reload')return restartFixture(path,args);
    if(args[0]==='queue') {
     if(!/^[a-f0-9]{32}$/.test(args[1]) || args[1]===ticket)throw Error('Reload receipt did not have a fresh ticket');
     ticket=args[1];
     operations.push('queue');
     return 'queued\n';
    }
    if(args[0]!=='status' || args[1]!==ticket)throw Error('Overview checked the wrong reload receipt');
    operations.push('receipt');
    if(waitForRestart)return new Promise(resolve=>{releaseRestart=resolve;});
    return 'ready\n';
   };
   uci.changes=async()=>({resproxy:[pendingRoute]});
   const globalSaves=uciSaves;
   const toggle=panel.querySelector('.cbi-value[data-name="enabled"] input[type="checkbox"]');
   toggle.click();
   for(let count=0;count<10&&!releaseRestart;count++)await turn();
   const busy=panel.querySelector('.sbg-overview-apply-status');
   const unload=new Event('beforeunload',{cancelable:true});
   window.dispatchEvent(unload);
   if(!releaseRestart || !toggle.disabled || !busy.textContent || !unload.defaultPrevented || overview.canLeave())
    throw Error('Overview released the toggle or allowed navigation before confirmation');
   waitForRestart=false;
   releaseRestart('failed\n');
   for(let count=0;count<10&&toggle.dataset.applying;count++)await turn();
   if(toggle.disabled || !toggle.checked || busy.textContent || !overview.canLeave() ||
      operations.join()!=='save,apply,queue,receipt,rollback,queue,receipt,start-ready,close' || config.main.enabled!=='1')
    throw Error('Overview did not preserve its state after rolling back a failed activation');
   operations.length=0;
   toggle.click();
   for(let count=0;count<10&&toggle.dataset.applying;count++)await turn();
   if(toggle.disabled || !toggle.checked || config.main.enabled!=='1' ||
      operations.join()!=='save,apply,queue,receipt,stop-ready,rollback,queue,receipt,start-ready,close')
    throw Error('Overview confirmed a procd command without proving successful activation');
   operations.length=0;
   activation='ready';
   toggle.click();
   for(let count=0;count<10&&toggle.dataset.applying;count++)await turn();
   if(toggle.disabled || toggle.checked || busy.textContent || !overview.canLeave() ||
      operations.join()!=='save,apply,queue,receipt,stop-ready,confirm,close' || config.main.enabled!=='0' || config.main.route_enabled!=='0' ||
      uciSaves!==globalSaves || (await uci.changes()).resproxy[0]!==pendingRoute)
    throw Error('Overview used the foreign UCI session or did not confirm its own flags');
   overview.dispose();
   fs.exec_direct=restartFixture;
   uci.changes=sourceChanges;
   panel.remove();
   delete config.route.source_cidrs;
   config.route.default_egress='wan';
   config.route.rule_refs=['first@proxy','corp@wan','second@proxy'];
   config.route.route_cards=JSON.stringify({
    '@profile':{id:'profile',target:'proxy'},first:{id:'profile'},corp:{id:'wan:profile'},second:{id:'profile'}
   });
   config.first={'.name':'first','.type':'rule',id:'first',name:'First proxy match',action:'proxy',domains:'first.example'};
   config.corp={'.name':'corp','.type':'rule',id:'corp',name:'Corporate WAN',action:'direct',domains:'corp.example'};
   config.second={'.name':'second','.type':'rule',id:'second',name:'Second proxy match',action:'proxy',domains:'second.example'};
   const migrated=await routes.render(await routes.load());document.body.append(migrated);
   const cards=migrated.querySelectorAll('.xroute-exit-card');
   if(cards.length!==1 || !cards[0].querySelector('.sbg-device-wan')?.textContent.includes('Corporate WAN') ||
      !['First proxy match','Second proxy match'].every(label=>cards[0].querySelector('.xroute-exit-body')?.textContent.includes(label)))
    throw Error('Interleaved legacy WAN rule created a separate card or landed in the proxy section');
   if(config.route.rule_refs.join(',')!=='first@proxy,corp@wan,second@proxy')
    throw Error('Rendering legacy WAN changed the first-match order');
   return {pendingRouteProtected:true,mixedRouteLayout:true};
  }
  const sourceSelect=reopenedRoute.querySelector('[data-name="connection_target"] select');
  if(!sourceSelect || !Array.from(sourceSelect.options).some(o=>o.value==='subscription:'+generated && o.textContent==='Subscription: Другое ИМЯ'))throw Error('Subscription picker lost human names or used them as IDs');
  // Source deletion must not broaden a filtered route or alter strict policy.
  config.dep={'.name':'dep','.type':'policy',id:'dep',selection_order:['all:*'],selection_source:generated,source_cidrs:['192.0.2.42/32'],rule_refs:['strict'],proxy_outage_action:'block'};
  config.manual={'.name':'manual','.type':'policy',id:'manual',selection_order:['subscription:'+encodeURIComponent(generated),'subscription:Test','country:fr']};
  const unrelated=JSON.stringify(config.route);
  config.main.provider_id=generated;config.main.subscription_url=config.newsub.url;
  const duplicateView=await subscription.render(await subscription.load());document.body.append(duplicateView);
  if(!subMap.root.querySelector('input[id$=".main.subscription_url"]')?.value)throw Error('Duplicate legacy source fixture has no rendered field');
  config.main.package_policy=' path:subscription:'+generated+' ';
  await subMap.children.find(s=>s.sectiontype==='subscription').handleRemove('newsub');
  if(!config.newsub)throw Error('Source deletion removed the configured package egress');
  delete config.main.package_policy;
  const ordinaryChanges=foreignUCI.changes;
  foreignUCI.changes=async()=>({resproxy:[['set','main','package_policy','\tpath:subscription:'+generated+' ']]});
  await subMap.children.find(s=>s.sectiontype==='subscription').handleRemove('newsub');
  if(!config.newsub)throw Error('Source deletion ignored a staged package egress');
  foreignUCI.changes=ordinaryChanges;
  if(packageSourceRegression) {
   subscription.privateRouteDraft=async()=>({
    get:()=>'',
    sections:(_config,type)=>type==='pool' ? [{selection_source:generated}] : []
   });
   await subMap.children.find(s=>s.sectiontype==='subscription').handleRemove('newsub');
   if(!config.newsub)throw Error('Source deletion ignored the same-workspace private route draft');
   subscription.privateRouteDraft=undefined;
   const originalURL=config.main.subscription_url;
   for(const [sid,item] of Object.entries(config))if(item['.type']==='subscription')delete config[sid];
   const legacyView=await subscription.render(await subscription.load());document.body.append(legacyView);
   const legacyField=legacyView.querySelector('input[id$=".main.subscription_url"]');
   legacyField.value='';
   const dependencyMessage='Choose another connection for OpenWrt package downloads before deleting this source.';
   const rejected=async()=>{
    try{await subMap.parse();return false;}catch(error){return error.message.includes(dependencyMessage);}
   };
   config.main.package_policy=' path:subscription:'+generated+' ';
   if(!(await rejected()) || config.main.subscription_url!==originalURL)throw Error('Clearing the legacy URL broke its configured package egress');
   delete config.main.package_policy;
   foreignUCI.changes=async()=>({resproxy:[['set','main','package_policy','\tpath:subscription:'+generated]]});
   if(!(await rejected()) || config.main.subscription_url!==originalURL)throw Error('Clearing the legacy URL broke a staged package egress');
   foreignUCI.changes=ordinaryChanges;
   await subMap.parse();
   if(config.main.subscription_url)throw Error('An unreferenced legacy subscription URL could not be removed');
   config.main.package_policy='path:subscription:'+generated;
   config.main.subscription_url=originalURL;
   config.modern={'.name':'modern','.type':'subscription',id:generated,name:'Migrated source',kind:'subscription',url:originalURL};
   const migratedView=await subscription.render(await subscription.load());document.body.append(migratedView);
   migratedView.querySelector('input[id$=".main.subscription_url"]').value='';
   await subMap.parse();
   if(config.main.subscription_url || config.modern?.id!==generated)throw Error('A package egress using the modern source prevented legacy cleanup');
   return {packageSourceRegression:true};
  }
  await confirmSourceRemoval(subMap.children.find(s=>s.sectiontype==='subscription'),'newsub');
  if(config.newsub || config.main.subscription_url || config.dep.selection_source || config.dep.selection_order?.length || config.dep.proxy_outage_action!=='block' || config.dep.source_cidrs[0]!=='192.0.2.42/32' || config.dep.rule_refs[0]!=='strict')throw Error('Deleted source was retained, broadened, or changed strict policy');
  if(JSON.stringify(config.manual.selection_order)!==JSON.stringify(['subscription:Test','country:fr'])||JSON.stringify(config.route)!==unrelated)throw Error('Source deletion changed unrelated selectors or route');
  config.newsub={'.name':'newsub','.type':'subscription',id:generated,url:'https://example.com/modern'};
  config.main.subscription_url='https://example.com/different-legacy';
  const distinctView=await subscription.render(await subscription.load());document.body.append(distinctView);
  await confirmSourceRemoval(subMap.children.find(s=>s.sectiontype==='subscription'),'newsub');
  if(config.main.subscription_url!=='https://example.com/different-legacy')throw Error('Deleting a modern source erased a different legacy source');
  delete config.main.subscription_url;delete config.main.provider_id;delete config.dep;delete config.manual;
  await routes.beforeLeave();
  routes.dispose();
  routeView.remove();reopenedRoute.remove();
  let currentRoutesPage;
  const renderRoutes=async()=>{
   if(currentRoutesPage)throw Error('Unmount the previous Routes fixture before loading a new one');
   currentRoutesPage=newRoutesPage();
   const view=await currentRoutesPage.render(await currentRoutesPage.load());
   document.body.append(view);
   return view;
  };
  const unmountRoutes=async view=>{
   // Mirror workspace navigation so a detached form cannot autosave
   // against a later fixture's shared UCI data.
   await currentRoutesPage.beforeLeave();
   currentRoutesPage.dispose();
   currentRoutesPage=null;
   view.remove();
  };
  const waitFor=async(predicate,message)=>{
   for(let attempt=0;attempt<100;attempt++){
    const value=predicate();
    if(value)return value;
    await turn();
   }
   throw Error(message);
  };
  const findButton=(root,label)=>Array.from(root.querySelectorAll('button')).find(button=>button.textContent.trim()===label);
  const selectValue=(field,value)=>{
   field.value=value;
   field.dispatchEvent(new Event('change',{bubbles:true}));
  };
  const enter=(field,value)=>{
   field.value=value;
   field.dispatchEvent(new Event('input',{bubbles:true}));
  };
  const activeRules=view=>view.querySelector('#xroute-rules[open][data-editor]');
  const ruleRow=(view,id)=>view.querySelector('.sbg-rule-unit[data-anchor="'+id+'"]');
  const cardMenu=(card,label)=>{
   const menu=card.querySelector('.xroute-exit-body .xroute-custom-rule-menu');
   menu.querySelector('summary').click();
   findButton(menu,label).click();
  };

  config.media={'.name':'media','.type':'rule',id:'media',name:'Media',action:'proxy',domains:'media.example',proxy_outage_action:'block'};
  config.pool={'.name':'pool','.type':'pool',id:'pool-media',name:'Albania',mode:'best',selection_order:['country:AL']};
  config.route.rule_refs=['geo@proxy','media@pool-media@list'];
  config.route.route_cards='{"@profile":{"id":"profile","target":"proxy"},"geo":{"id":"profile"},"media":{"id":"media-card","pool":"pool-media"}}';
  let routingView=await renderRoutes();
  const routingTools=routingView.querySelector('#xroute-tools');
  const databases=routingTools.querySelector('details[data-route-tool="databases"]');
  if(activeRules(routingView)||routingTools.open||databases.open||!databases.querySelector('.sbg-rule-updates'))throw Error('Routing exposed secondary settings by default');
  const mediaCard=ruleRow(routingView,'media').closest('.xroute-exit-card');
  const mediaSettings=mediaCard.querySelector('details[data-rule-exit]');
  if(mediaSettings.open||mediaCard.textContent.includes('pool-media'))throw Error('The named exit exposed an ID or opened advanced settings');
  if(Array.from(mediaCard.querySelectorAll('.sbg-route-name')).every(label=>label.textContent!=='Albania'))throw Error('The named exit lost its human-readable title');
  await routeMap.parse();
  if(config.route.rule_refs.join()!=='geo@proxy,media@pool-media@list')throw Error('Displaying a legacy list fallback rewrote its routing');
  mediaSettings.querySelector('summary').click();
  const outage=mediaSettings.querySelector('.sbg-pool-failure select');
  if(outage.value!=='block')throw Error('The named exit did not show the saved failure policy');
  selectValue(outage,'wan');await routeMap.parse();
  if(config.route.rule_refs.join()!=='geo@proxy,media@proxy:pool-media@list@wan'||config.media.proxy_outage_action!=='block')throw Error('Changing the named exit failure policy modified the shared rule, order or list fallback');
  await unmountRoutes(routingView);routingView=await renderRoutes();
  const reopenedMedia=ruleRow(routingView,'media').closest('.xroute-exit-card');
  if(reopenedMedia.querySelector('.sbg-pool-failure select')?.value!=='wan')throw Error('The named exit failure policy did not survive reopening');

  const orderButton=routingView.querySelector('.sbg-rule-order-edit');
  if(orderButton.getAttribute('aria-pressed')!=='false'||routingView.querySelector('.sbg-rule-actions:not([hidden])'))throw Error('Removal controls are visible before entering reorder mode');
  orderButton.click();
  if(orderButton.getAttribute('aria-pressed')!=='true'||!routingView.querySelector('.sbg-rule-actions'))throw Error('The order and removal controls cannot be opened');
  orderButton.click();
  const presetLink=ruleRow(routingView,'geo').querySelector('a.sbg-assigned-rule-name');
  if(presetLink.textContent!=='GeoIP — IP networks (RU)')throw Error('The preset cannot be opened from its route row');
  presetLink.click();
  let rulePanel=await waitFor(()=>activeRules(routingView),'The route row did not open its preset editor');
  if(!rulePanel.querySelector('.sbg-preset-editor[open] input[value="geoip:ru"]')?.checked ||
     rulePanel.querySelector('.sbg-preset-fields [data-name="_preset_outage_action"]') ||
     !rulePanel.closest('.sbg-rule-sheet-dialog') || rulePanel.closest('.sbg-route-card')!==presetLink.closest('.sbg-route-card') ||
     presetLink.closest('.sbg-rule-unit').contains(rulePanel))throw Error('The assigned service did not open in its profile overlay');
  rulePanel.querySelector('.sbg-cancel-rule').click();
  await waitFor(()=>!activeRules(routingView),'Cancelling the preset edit did not close it');
  const assignedCustom=ruleRow(routingView,'media').querySelector('a.sbg-assigned-rule-name');
  assignedCustom.click();
  rulePanel=await waitFor(()=>activeRules(routingView),'The route row did not open its custom rule editor');
  if(!rulePanel.querySelector('.sbg-custom-rule-settings[data-rule-section="media"][open]'))throw Error('The custom rule details did not open');
  if(rulePanel.dataset.anchor!=='media'||rulePanel.closest('.sbg-route-card')!==assignedCustom.closest('.sbg-route-card'))throw Error('The custom editor opened outside the originating profile');
  rulePanel.querySelector('.sbg-close-rule-editor').click();
  await waitFor(()=>!activeRules(routingView),'Closing the custom edit did not close it');
  const poolSection=routeMap.children.find(section=>section.sectiontype==='pool');
  const notify=ui.addNotification;let refusedRemoval=false;
  ui.addNotification=()=>{refusedRemoval=true;};
  try{await poolSection.handleRemove('pool');}finally{ui.addNotification=notify;}
  if(!refusedRemoval||!config.pool)throw Error('An in-use egress pool could be deleted');

  const scopedRules=routeMap.children.find(section=>section.sectiontype==='rule');
  uci.add=(_package,type)=>{config.combined={'.name':'combined','.type':type};return 'combined';};
  await scopedRules.handleAdd();
  const draftModal=document.querySelector('body.modal-overlay-active .sbg-scoped-rule');
  enter(draftModal.querySelector('input[type="text"]'),'Combined');
  enter(draftModal.querySelector('.sbg-rule-target-input'),'domain:combined.example');
  if(config.combined)throw Error('Opening an unscoped rule editor staged a definition');
  findButton(draftModal,'Add rule').click();
  await waitFor(()=>config.combined?.name==='Combined'&&!document.body.classList.contains('modal-overlay-active'),'The unscoped custom rule did not save');
  delete uci.add;
  const activeMedia=ruleRow(routingView,'media').closest('.xroute-exit-card');
  activeMedia.querySelector('.xroute-exit-service-action').click();
  rulePanel=await waitFor(()=>activeRules(routingView),'Choosing services did not open the rule editor');
  const reuse=rulePanel.closest('.sbg-rule-sheet').querySelector('.sbg-rule-chooser');
  reuse.querySelector('summary').click();
  const choice=findButton(reuse,'Combined');
  if(!choice)throw Error('The reusable rule did not appear after adding it on the same page');
  choice.click();await routeMap.parse();
  if(config.route.rule_refs.join()!=='geo@proxy,media@proxy:pool-media@list@wan,rule-combined')throw Error('Adding the reusable rule changed the saved exit or rule order');
  activeRules(routingView)?.querySelector('.sbg-cancel-rule').click();
  await scopedRules.handleRemove('combined');
  if(config.combined||config.route.rule_refs.join()!=='geo@proxy,media@proxy:pool-media@list@wan')throw Error('Removing a custom rule left a route reference');

  await unmountRoutes(routingView);
  config.parallel={'.name':'parallel','.type':'policy',id:'independent',name:'Independent devices',
   source_cidrs:['198.51.100.22/32'],selection_order:['all:*'],rule_refs:['media@pool-media@list']};
  routingView=await renderRoutes();
  const owningProfile=routingView.querySelector('.sbg-route-card[data-route="route"]');
  ruleRow(owningProfile,'media').querySelector('a.sbg-assigned-rule-name').click();
  rulePanel=await waitFor(()=>activeRules(routingView),'Existing Media rule did not reopen');
  const ruleActions=rulePanel.querySelector('.sbg-custom-rule-settings[data-rule-section="media"] .sbg-rule-extra');
  ruleActions.querySelector('summary').click();
  selectValue(ruleActions.querySelector('select[id$=".media.action"]'),'direct');
  rulePanel.querySelector('.sbg-custom-rule-settings[data-rule-section="media"] .cbi-button-save').click();
  await waitFor(()=>!activeRules(routingView),'Editing the shared rule did not finish');
  if(config.media.action!=='direct'||config.parallel.rule_refs.join()!=='media'||
     config.route.rule_refs.join()!=='geo@proxy,media@proxy:pool-media@list@wan')throw Error('Editing the shared action failed to clear an inherited exit or changed an explicit one');
  await unmountRoutes(routingView);delete config.parallel;

  config.unnamedEgress={'.name':'unnamedEgress','.type':'rule',id:'legacy-egress',action:'proxy',cidrs:'203.0.113.20/32',proxy_outage_action:'block'};
  config.route.rule_refs=['geo@proxy','legacy-egress@pool-media@list','missing-rule-fixture'];
  config.route.route_cards='{"@profile":{"id":"profile","target":"proxy"},"geo":{"id":"profile"},"legacy-egress":{"id":"media-card","pool":"pool-media"}}';
  const oldRouteStatus=runtimeStatus.routeCards;
  const policyId=config.route.id;
  runtimeStatus.routeCards=async()=>({running:true,graph:true,policies:{
   ['resproxy-'+policyId]:{runtime_confirmed:true,runtime_selected:'block',wan_fallback_active:true,outage:'wan'},
   ['resproxy-'+policyId+':legacy-egress']:{runtime_confirmed:true,runtime_selected:'block',outage:'block'}
  }});
  const legacyRoute=await renderRoutes();
  const legacyChip=ruleRow(legacyRoute,'legacy-egress');
  if(legacyChip.querySelector('.sbg-assigned-rule-name').textContent!=='203.0.113.20/32'||
     legacyChip.textContent.includes('legacy-egress')||!legacyChip.closest('.xroute-exit-card').textContent.includes('Albania'))throw Error('An unnamed rule exposed its internal ID or lost its selected exit');
  await waitFor(()=>[...legacyRoute.querySelectorAll('[data-subroute-egress-status="pool-media"]')].some(badge=>badge.textContent==='Blocked'),
   'A named card did not show its own selector instead of the profile’s WAN fallback');
  runtimeStatus.routeCards=oldRouteStatus;
  const missingRow=ruleRow(legacyRoute,'missing-rule-fixture');
  if(!missingRow.textContent.includes('Rule no longer exists')||missingRow.textContent.includes('missing-rule-fixture')||!config.route.rule_refs.includes('missing-rule-fixture'))throw Error('Missing-rule message misidentifies or silently changes the row');
  missingRow.querySelector('.sbg-rule-chip-remove').click();
  await routeMap.save();
  if(config.route.rule_refs.join()!=='geo@proxy,legacy-egress@pool-media@list'||config.unnamedEgress.name)throw Error('Removing a missing reference affected an unnamed rule or its fallback');
  await unmountRoutes(legacyRoute);

  const legacyCards=config.route.route_cards;
  const cardsWithOldFailure=JSON.parse(legacyCards);
  cardsWithOldFailure['legacy-egress'].failure='block';
  config.route.route_cards=JSON.stringify(cardsWithOldFailure);
  config.unnamedEgress.proxy_outage_action='wan';
  runtimeStatus.routeCards=async()=>({running:true,graph:true,policies:{
   ['resproxy-'+policyId+':legacy-egress']:{runtime_confirmed:true,runtime_selected:'masque',outage:'wan',
    node:{label:'Cloudflare WARP',latest_delay_ms:502}}
  }});
  const confirmedRoute=await renderRoutes();
  const confirmedCard=ruleRow(confirmedRoute,'legacy-egress').closest('.xroute-exit-card');
  const badge=()=>confirmedCard.querySelector('[data-subroute-egress-status="pool-media"]');
  await waitFor(()=>badge()?.textContent==='Cloudflare WARP · Active · 502 ms' && !badge().hidden,
   'Saved card metadata hid an already confirmed rule status');
  const confirmProfileBadge=confirmedRoute.querySelector('[data-policy="'+policyId+'"] [data-profile-egress-status]');
  if(!confirmProfileBadge?.hidden || confirmProfileBadge.textContent)
   throw Error('A profile without a confirmed selector showed a placeholder beside an active route');
  const confirmedSettings=confirmedCard.querySelector('.sbg-pool-failure select');
  confirmedSettings.closest('details').open=true;
  selectValue(confirmedSettings,'wan');
  selectValue(ruleRow(confirmedRoute,'legacy-egress').closest('.xroute-exit-card').querySelector('.sbg-pool-failure select'),'block');
  await waitFor(()=>ruleRow(confirmedRoute,'legacy-egress').closest('.xroute-exit-card')
   .querySelector('[data-subroute-egress-status="pool-media"]')?.hidden,
   'A pending explicit Block change displayed the previously applied WAN behavior');
  await unmountRoutes(confirmedRoute);
  config.route.route_cards=legacyCards;
  config.route.rule_refs=['geo@proxy','legacy-egress@pool-media@list'];
  config.unnamedEgress.proxy_outage_action='block';
  runtimeStatus.routeCards=oldRouteStatus;

  const previousDefault=config.route.default_egress, previousCIDRs=config.route.source_cidrs;
  delete config.route.source_cidrs;
  config.route.default_egress='pool-media';
  const defaultView=await renderRoutes();
  const routeDefaults=Array.from(defaultView.querySelectorAll('.sbg-default-route-field input'));
  if(routeDefaults.length<2 || routeDefaults.filter(field=>field.checked).length!==1 ||
     !routeDefaults.find(field=>field.checked).closest('.xroute-exit-card').contains(ruleRow(defaultView,'legacy-egress')))
   throw Error('A named default exit selected more than one route card');
  await unmountRoutes(defaultView);
  if(previousDefault==null) delete config.route.default_egress; else config.route.default_egress=previousDefault;
  if(previousCIDRs!=null) config.route.source_cidrs=previousCIDRs;
  delete config.pool;delete config.media;delete config.unnamedEgress;delete config.route.route_cards;config.route.rule_refs=['geo'];

  delete config.route.source_cidrs;
  config.secondRoute={'.name':'secondRoute','.type':'policy',id:'guests',name:'Guests',source_cidrs:['192.0.2.30/32'],device_rules:'1',
   selection_order:['all:*'],default_egress:'test-egress',proxy_outage_action:'block',rule_refs:['geo@wan'],route_cards:'{"@default":{"id":"default","pool":"test-egress","target":"test-egress"},"geo":{"id":"wan:default"}}'};
  config.testPool={'.name':'testPool','.type':'pool',id:'test-egress',name:'Test exit',selection_order:['all:*']};
  config.pickerSource={'.name':'pickerSource','.type':'subscription',id:'picker-source',name:'Test provider',kind:'subscription'};
  const pickedServer={id:'node-1',value:'location:node-1',label:'Helsinki',country:'FI',city:'Helsinki',subscription:'picker-source',protocol:'vless'};
  fs.exec_direct=async()=>({nodes:[pickedServer,{...pickedServer,id:'node-2',value:'location:node-2',label:'Removed source',subscription:'removed'}],locations:[],regions:{}});
  const selectedView=await renderRoutes();
  const shownRoute=()=>selectedView.querySelector('[data-policy="guests"]').closest('.sbg-route-card');
  const guestRow=shownRoute();
  const home=()=>selectedView.querySelector('.sbg-route-card[data-route="route"]');
  const guestCard=()=>shownRoute().querySelector('.xroute-exit-card');
  if(!home()||!guestCard()||home().querySelector('.sbg-route-card-body').hidden||guestCard().closest('.sbg-route-card-body').hidden)throw Error('Routes do not have independently visible content');
  guestRow.querySelector('.sbg-route-name').click();
  const devices=guestRow.querySelector('.sbg-route-devices');
  const guestSettings=guestCard().querySelector('details[data-rule-exit]');
  if(devices.open||guestSettings.open||devices.closest('.sbg-route-card')!==guestRow||
     !devices.querySelector('summary').textContent.includes('192.0.2.30'))throw Error('The saved device and route settings are missing from the same card');
  devices.querySelector('summary').click();
  if(!devices.open||guestSettings.open||home().querySelector('.sbg-route-card-body').hidden)throw Error('Opening device settings changed another disclosure or profile');
  devices.querySelector('summary').click();
  if(!(guestRow.compareDocumentPosition(home()) & Node.DOCUMENT_POSITION_FOLLOWING)||home().querySelector('.sbg-profile-actions button[aria-label="Move up"], .sbg-profile-actions button[aria-label="Move down"]'))
   throw Error('The global profile can be reordered or precedes the device profile');
  const rename=guestRow.querySelector('.sbg-route-rename');
  if(rename.getAttribute('aria-expanded')!=='false')throw Error('The profile name is unexpectedly in edit mode');
  rename.click();
  const guestName=guestRow.querySelector('input[aria-label="Route list name"]');
  if(document.activeElement!==guestName||devices.querySelector('.cbi-section-remove'))throw Error('Route naming and device controls lost their scope');
  enter(guestName,'Test rename');
  guestName.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
  if(rename.getAttribute('aria-expanded')!=='false'||guestRow.querySelector('.sbg-route-name').textContent!=='Guests')throw Error('Cancelling the inline rename lost the original name');
  selectedView.querySelector('.sbg-rule-order-edit').click();
  const deleteGuest=()=>shownRoute().querySelector('.sbg-profile-actions button[aria-label="Delete route"]');
  deleteGuest().click();
  const modal=()=>document.querySelector('body.modal-overlay-active .modal');
  if(!modal()?.textContent.includes('Guests')||!config.secondRoute)throw Error('Route deletion did not require confirmation');
  findButton(modal(),'Cancel').click();
  if(modal()||!config.secondRoute)throw Error('Cancelling route deletion changed the selected profile');
  selectedView.querySelector('.sbg-rule-order-edit').click();

  let newRuleCount=0,poolCount=0;
  uci.add=(_package,type)=>{
   const sid=type==='pool'?'quick-exit-'+(++poolCount):'scoped-rule-'+(++newRuleCount);
   config[sid]={'.name':sid,'.type':type};return sid;
  };
  const scopedDraft=()=>activeRules(selectedView)?.querySelector('.sbg-scoped-rule');
  cardMenu(guestCard(),'Add custom rule');
  let draft=await waitFor(scopedDraft,'The device card did not open its own rule editor');
  const inherit=draft.querySelector('.sbg-custom-route-fields select');
  if(!inherit||inherit.value!=='inherit'||inherit.selectedOptions[0].textContent!=='Same as card'||newRuleCount)throw Error('A rule in the named device exit did not default to inheritance or staged before Add');
  enter(draft.querySelector('input[type="text"]'),'Guest rule');
  enter(draft.querySelector('.sbg-rule-target-input'),'domain:guest.example');
  findButton(draft,'Add rule').click();
  await waitFor(()=>!activeRules(selectedView)&&config['scoped-rule-1'],'Inherited rule did not save');
  if(!config.secondRoute.rule_refs.includes('rule-scoped-rule-1@test-egress')||
     config['scoped-rule-1'].proxy_outage_action!=='inherit'||config.geo.action!=='direct'||config.route.rule_refs.join()!=='geo')throw Error('An inherited custom rule was assigned outside its originating exit or changed a shared rule: '+JSON.stringify([config.secondRoute.rule_refs,config['scoped-rule-1'].proxy_outage_action,config.geo.action,config.route.rule_refs]));

  const presetFields=()=>activeRules(selectedView)?.querySelector('.sbg-preset-editor[open] .sbg-preset-fields');
  const openRoutePreset=async()=>{
   cardMenu(guestCard(),'Add custom route');
   return waitFor(presetFields,'The device card did not open the custom route editor');
  };
  let preset=await openRoutePreset();
  const serviceSearch=preset.querySelector('.sbg-service-search');
  enter(serviceSearch,'YouTube');
  const youtube=()=>preset.querySelector('input[value="pack:youtube"]');
  if(youtube().closest('.sbg-rule-category').hidden||!preset.querySelector('input[value="pack:discord"]').closest('.sbg-rule-category').hidden)throw Error('Service search did not filter the catalogue');
  youtube().click();
  if(preset.querySelector('.sbg-service-count').textContent!=='Selected: 1')throw Error('The footer did not count the selected service');
  const connection=()=>preset.querySelector('.sbg-custom-route-fields select');
  selectValue(connection(),'servers');
  const serverSearch=()=>preset.querySelector('input[aria-label="Find in list"]');
  await waitFor(serverSearch,'Server inventory did not load for the custom route');
  selectValue(preset.querySelector('select[aria-label="Display order"]'),'subscription');
  enter(serverSearch(),'Removed source');
  if(preset.querySelector('input[value="location:node-2"]')||preset.querySelector('.sbg-location-browser [data-group]'))throw Error('Server picker included a removed source');
  enter(serverSearch(),'Helsinki');
  preset.querySelector('input[value="location:node-1"]').click();
  if(!youtube().checked||poolCount||newRuleCount!==1)throw Error('Selecting a server wrote a premature pool or lost the selected service');
  preset.querySelector('.sbg-cancel-rule').click();
  await waitFor(()=>!activeRules(selectedView),'Cancelling custom route left its editor open');
  if(poolCount||newRuleCount!==1)throw Error('Cancelling custom route created a pool or rule');

  preset=await openRoutePreset();
  if(youtube().checked)throw Error('A cancelled custom route restored an unsaved selection');
  youtube().click();
  selectValue(connection(),'servers');
  await waitFor(serverSearch,'Server inventory did not reopen');
  selectValue(preset.querySelector('select[aria-label="Display order"]'),'subscription');
  enter(serverSearch(),'Helsinki');
  preset.querySelector('input[value="location:node-1"]').click();
  preset.querySelector('[data-name="_preset_add"] .cbi-button-action').click();
  await waitFor(()=>!activeRules(selectedView)&&config['scoped-rule-2'],'Custom route did not save');
  const createdExit=config['quick-exit-1'];
  const createdRule=config['scoped-rule-2'];
  if(createdExit.selection_order.join()!==pickedServer.value||createdExit.name!=='Helsinki'||poolCount!==1)throw Error('Custom route did not select the exact server');
  if(createdRule.preset_variant_name!=='YouTube'||createdRule.service_packs[0]!=='youtube'||
     !config.secondRoute.rule_refs.some(ref=>ref===createdRule.id+'@'+createdExit.id)||
     !config.secondRoute.rule_refs.includes('rule-scoped-rule-1@test-egress')||config.route.rule_refs.join()!=='geo')throw Error('The custom route lost its chosen node, service or originating profile');
  const nested=ruleRow(selectedView,createdRule.id).closest('.xroute-custom-traffic');
  if(!nested||!guestCard().contains(nested)||!nested.textContent.includes('Helsinki'))throw Error('The custom exit is not displayed within its originating device card');
  const poolSettings=nested.querySelector('details[data-inline-pool]');
  poolSettings.open=true;
  const poolSource=await waitFor(()=>poolSettings.querySelector('[data-name="connection_target"] select'),'The nested proxy source did not open');
  const nestedOutage=poolSettings.querySelector('[aria-label="On proxy failure"]');
  if(!nestedOutage || !(poolSource.compareDocumentPosition(nestedOutage) & Node.DOCUMENT_POSITION_FOLLOWING))
   throw Error('The failure action should follow the source in the nested route');
  cardMenu(guestCard(),'Add custom rule');
  draft=await waitFor(scopedDraft,'The card did not reopen its local rule editor');
  findButton(draft,'Cancel').click();
  await waitFor(()=>!activeRules(selectedView),'Cancelling a blank rule left an open editor');
  if(newRuleCount!==2)throw Error('Cancelling a blank rule staged another rule');
  await unmountRoutes(selectedView);
  delete uci.add;delete config.secondRoute;delete config.testPool;delete config.pickerSource;
  delete config['quick-exit-1'];delete config['scoped-rule-1'];delete config['scoped-rule-2'];
  monitor.snapshot=async()=>({status:{running:false},health:[]});
  const overview=instantiate(sources.overview,{sbgTheme,Page,healthUI:{create:()=>({node:E('div'),update:()=>{}}),latency:()=>'—'},form,fs,uci,ui,safeDOM,monitor,entityNames,sourceSession,_});
  const renderOverview=async()=>{const node=await overview.render(await overview.load());document.body.append(node);return node;};
  const checkbox=node=>node.querySelector('input[aria-label="Enable XRoute"]');
  const savedRoute=config.route;delete config.route;
  let overviewView=await renderOverview();
  const descriptionID=checkbox(overviewView).getAttribute('aria-describedby');
  const hint=descriptionID&&overviewView.querySelector('#'+CSS.escape(descriptionID));
  if(!checkbox(overviewView).disabled||hint?.textContent!=='Finish configuring route lists before enabling XRoute.')throw Error('First activation lacks a disabled toggle or accessible setup instructions');
  checkbox(overviewView).click();
  if(checkbox(overviewView).checked)throw Error('Disabled first activation remained clickable');
  overviewView.remove();
  config.route={...savedRoute,selection_order:[]};overviewView=await renderOverview();
  if(!checkbox(overviewView).disabled)throw Error('Unfinished route enabled activation');
  overviewView.remove();

  const originalSourceSession=sourceSession.create,originalExec=fs.exec_direct;
  let stopped=false;
  sourceSession.create=async()=>{
   const staged={};
   return {
    load:uci.load,sections:uci.sections,get:uci.get,
    set(_package,section,key,value){if(section==='main')staged[key]=value;},
    save:async()=>{},changes:async()=>({resproxy:Object.entries(staged)}),
    applySources:async()=>{},rollbackSources:async()=>{},
    confirmSources:async()=>Object.assign(config.main,staged),
    closeSources:async()=>{}
   };
  };
  const originalUnload=uci.unload;
  uci.unload=()=>{};
  monitor.activationState=async enabled=>{stopped=!enabled;return 'ready';};
  fs.exec_direct=async(path,args)=>path==='/usr/libexec/resproxy-overview-reload' ?
   (args[0]==='queue' ? 'queued\n' : 'ready\n') : originalExec(path,args);
  config.main.enabled='1';overviewView=await renderOverview();
  const activeToggle=checkbox(overviewView);
  if(activeToggle.disabled||!activeToggle.checked)throw Error('Unfinished setup prevented stopping an enabled service');
  activeToggle.click();
  await waitFor(()=>!activeToggle.dataset.applying,'Stopping XRoute did not settle its isolated change');
  if(activeToggle.checked||!stopped||config.main.enabled!=='0'||config.main.route_enabled!=='0')throw Error('Enabled service could not be stopped with an unfinished route');
  overviewView.remove();
  sourceSession.create=originalSourceSession;fs.exec_direct=originalExec;uci.unload=originalUnload;
  config.route=savedRoute;overviewView=await renderOverview();
  const readyToggle=checkbox(overviewView);
  if(readyToggle.disabled||readyToggle.getAttribute('aria-describedby')?.split(/\s+/).includes(descriptionID)||
     !overviewView.textContent.includes('Домашний маршрут'))throw Error('A ready named route kept the activation block or inaccessible-state description');
  overviewView.remove();
  // Every configuration view must wait for the real UCI read. Defaults may
  // never become an editable substitute while that read is still in flight.
  for(const model of [dns,subscription,routes]) {
   const loadOriginal=uci.load;let release,rendered=false;
   const gate=new Promise(resolve=>{release=resolve;});uci.load=()=>gate;
   const loading=model.load().then(data=>{rendered=true;return data;});
   await turn();if(rendered)throw Error('Settings loaded before UCI was ready');
   release();await loading;uci.load=loadOriginal;
   uci.load=async()=>{throw Error('fixture UCI read failed');};
   let failed=false;try{await model.load();}catch(_){failed=true;}
   uci.load=loadOriginal;if(!failed)throw Error('Failed UCI read was replaced with defaults');
  }
  window.dispatchEvent(new Event('pagehide'));
  return {normal,restore,edited,dnsResult,subResult,routeResult};
 },{sources,classSource,domSource,formSource,uiSource,validationSource,beta202Regression,beta210Regression,serviceRuleRegression,disclosureRegression,sourceCardsRegression,workspaceNavigation,cascadeRegression,packageSourceRegression,routeApplyRegression,routeDeviceDiscovery,routeCardActions,updateCheckRegression,routeStyles,localeCatalogues});
 assert.deepEqual(errors,[]);
 if(validationSource) {
  assert.deepEqual(result,{vpnDNSValidation:true});
  console.log('SYSTEM_VPN_DNS_LUCI_VALIDATION_PASS');
 } else if(localeCatalogues) {
  assert.deepEqual(result,{localizedStatus:true});
  console.log('LUCI_LMO_LOCALIZED_OVERVIEW_AND_PLUGIN_STATUS_PASS');
 } else if(updateCheckRegression) {
  assert.deepEqual(result,{updateCheckRegression:true});
  console.log('PACKAGE_UPDATE_CHECK_WORKER_STATUS_AND_TIMEOUT_PASS');
 } else if(routeCardActions) {
  assert.deepEqual(result,{routeCardActions:true});
  console.log('ROUTE_CARD_CATCH_ALL_AND_INLINE_DEVICE_VALIDATION_PASS');
 } else if(routeDeviceDiscovery) {
  assert.deepEqual(result,{routeDeviceDiscovery:true});
  console.log('ROUTE_DEVICE_DISCOVERY_OFF_CRITICAL_PATH_PASS');
 } else if(routeApplyRegression) {
  assert.deepEqual(result,{routeApplyRegression:true});
  console.log('ROUTE_CHECKED_APPLY_RECEIPT_ROLLBACK_AND_DRAFT_PASS');
 } else if(serviceRuleRegression) {
  assert.deepEqual(result,{serviceRuleRegression:true});
  console.log('BETA212_BITTORRENT_AND_LEGACY_GEMINI_RULES_PASS');
 } else if(packageSourceRegression) {
  assert.equal(result.packageSourceRegression,true);
  console.log('PACKAGE_SOURCE_DELETION_AND_LEGACY_GUARD_PASS');
 } else if(cascadeRegression) {
  assert.equal(result.cascadeRegression,true);
  console.log('CASCADE_EXIT_CAPABILITY_AND_RETAINED_REFERENCES_PASS');
 } else if(sourceCardsRegression) {
  assert.deepEqual(result,{sourceCards:true});
  console.log('SOURCE_CARDS_SCOPED_SAVE_REPLACEMENT_AND_DELETE_PASS');
 } else if(beta210Regression) {
  assert.deepEqual(result,{beta210Regression:true});
  console.log('BETA210_WIZARD_RULE_EDITOR_RUNTIME_AND_VALIDATION_PASS');
  if(disclosureRegression) console.log('BETA213_SUBSCRIPTION_DISCLOSURES_VPN_AND_WARP_HINT_PASS');
 } else if(workspaceNavigation) {
  assert.deepEqual(result,{workspaceNavigation:true});
  console.log('WORKSPACE_EDITOR_BACK_FORWARD_CANCEL_PASS');
 } else if(beta202Regression) {
  assert.deepEqual(result,{pendingRouteProtected:true,mixedRouteLayout:true});
  console.log('PENDING_ROUTES_AND_MIGRATED_MIXED_CARD_PASS');
 } else {
 assert.equal(result.normal.after.geo,true);assert.equal(result.normal.after.outage,'wan');
 assert.deepEqual(result.restore,{geo:true,torrent:true,outage:'wan'});
 assert.deepEqual(result.edited,{geo:false,torrent:true,outage:'block'});
 assert.deepEqual(result.dnsResult,{proxy:'quad9',direct:'yandex',port:'1153'});
 assert.deepEqual(result.subResult,{mode:'daily',time:'12:34',via:'direct-only',countCap:false});
 assert.equal(result.routeResult.mode,'priority');assert.equal(result.routeResult.scope,'selected');
 assert.equal(result.routeResult.wanRule,'GeoIP — IP networks (RU)');
 assert.equal(result.routeResult.wanAction,'Choose WAN services');
 console.log('SETTINGS_SAVED_VALUES_REOPEN_OWN_DRAFTS_DELAYED_UCI_PASS');
 }
}finally{await browser.close();await new Promise(r=>server.close(r));}
