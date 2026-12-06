'use strict';
'require view.resproxy.appearance as sbgTheme';
'require view.resproxy.node_health as healthUI';
'require view.resproxy.runtime_status as monitor';
'require view.resproxy.page as Page';
'require form';
'require fs';
'require uci';
'require ui';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.entity_names as entityNames';
'require view.resproxy.source_session as sourceSession';

var E = safeDOM.create;

function routesReady(data) {
 var policies=(data || uci).sections('resproxy','policy');
 return policies.length>0 && policies.every(function(policy) {
  return /^[a-z][a-z0-9-]{0,31}$/.test(policy.id || '') &&
   (policy.connection_target || (Array.isArray(policy.selection_order) ? policy.selection_order.length>0 : !!String(policy.selection_order || '').trim()));
 });
}

function validateEnabled(value, ready) {
 return value!=='1' || ready || _('Finish configuring route lists before enabling XRoute.');
}

function reloadService(enabled) {
 var deadline=performance.now()+60000;
 var helper='/usr/libexec/resproxy-overview-reload';
 var ticket=Array.from(crypto.getRandomValues(new Uint8Array(16)),function(byte) {
  return byte.toString(16).padStart(2,'0');
 }).join('');
 return fs.exec_direct(helper,['queue',ticket]).then(function(result) {
  if (result.trim()!=='queued') throw new Error(_('Could not restart XRoute.'));
  return awaitActivation(function() {
   return fs.exec_direct(helper,['status',ticket]).then(function(status) {
    return status.trim();
   });
  },deadline);
 }).then(function() {
  return awaitActivation(function() { return monitor.activationState(enabled); },deadline);
 });
}

function awaitActivation(state, deadline) {
 function check() {
  return state().then(function(result) {
   if (result==='ready') return;
   if (result!=='pending' || performance.now()>=deadline)
    throw new Error(_('Could not restart XRoute.'));
   return new Promise(function(resolve) { setTimeout(resolve,500); }).then(check);
  });
 }
 return check();
}

function snapshot(keys) {
 var requests=[monitor.snapshot().then(function(value) {
  return [{key:'status',value:value.status},{key:'health',value:value.health}];
 }).catch(function(error) {return [{key:'status',error:String(error)},{key:'health',error:String(error)}];})];
 if (!keys || keys.indexOf('rules')>=0) requests.push(fs.exec('/usr/libexec/resproxy-rulesets').then(function(result) {
  if (result.code!==0) throw new Error(result.stderr || 'Read failed');
  return [{key:'rules',value:JSON.parse(result.stdout)}];
 }).catch(function(error) {return [{key:'rules',error:String(error)}];}));
 return Promise.all(requests).then(function(result) {return [].concat.apply([],result);});
}
function displayTable(headers, body) {
 return E('div', { 'class': 'sbg-table-scroll', tabindex: '0' }, E('table', { 'class': 'table' }, [
  E('thead', {}, E('tr', { 'class':'tr' }, headers.map(function(title) { return E('th', { 'class':'th',scope:'col' }, title); }))),body
 ]));
}
function cell(value) { return E('td', { 'class':'td' }, value); }
function dnsMode(status) {
 var interop=status && status.dns_interop;
 if (!interop) return _('No data');
 return interop.effective_mode === 'off' ? _('LAN capture disabled') :
  interop.effective_mode === 'system' ? _('OpenWrt DNS') : _('Package DNS');
}

return Page.create({
 load: function() { return uci.load('resproxy'); },
 render: function() {
  var page=this;
  var values={}, failed={}, refreshing=false, nextRules=0;
  var health=healthUI.create([]);
  var info=E('dl', { 'class':'sbg-overview-info' }), routes=E('tbody'), dns=E('dl', { 'class':'sbg-overview-counters' });
  var memoryWarning=E('p', { 'class':'alert-message warning', hidden:'', role:'status' });
  var configurationWarning=E('p', { 'class':'alert-message warning', hidden:'', role:'status' });
  var dnsWarning=E('p', { 'class':'alert-message warning', hidden:'' });
  var errors=E('p', { 'class':'alert-message warning', hidden:'', role:'status' });
  var checked=E('span', { 'class':'sbg-muted', 'aria-live':'off' });
  var dbSummary=E('p', {role:'status'}), dbBody=E('tbody');
  var dbError=E('p', { 'class':'alert-message warning', hidden:'', role:'status' });
  function addPair(list, title, value) { list.appendChild(E('div', {}, [E('dt', {}, title),E('dd', {}, value)])); }
  function paint(result) {
   result.forEach(function(item) {
    if (item.error) failed[item.key]=true;
    else { values[item.key]=item.value; delete failed[item.key]; }
   });
   var labels={status:_('Service'),health:_('Node health'),rules:_('Rule databases')};
   errors.hidden=!Object.keys(failed).length;
   errors.textContent=_('No fresh data: %s').format(Object.keys(failed).map(function(key) { return labels[key]; }).join(', '));
   info.replaceChildren(); dns.replaceChildren();
   var routeRows=document.createDocumentFragment();
   var status=values.status, policies=values.health || [];
   addPair(info,_('Service'),status ? status.running ? status.runtime_pending ? _('Starting') : status.runtime_stale ? _('Status data is stale') : _('Running') : _('Stopped') : _('No data'));
   configurationWarning.textContent=status && status.configuration_recovered ? _('New settings could not be applied. The last working configuration is active. Check the journal.') : '';
   configurationWarning.hidden=!configurationWarning.textContent;
   addPair(info,_('Active catalog'),status ? _('%d nodes').format(status.nodes) : '—');
   addPair(info,_('DNS mode'),dnsMode(status));
   var resources=status && status.resources;
   var resourceFresh=status && status.resources_fresh && resources;
   function ram(process) {
    if (!resourceFresh || !process) return '—';
    return E('span', { title:_('RssAnon: %s · Files: %s / %s').format((process.anon_kib/1024).toFixed(1)+' MiB',process.fds,process.fd_limit || '—') },(process.rss_kib/1024).toFixed(1)+' MiB');
   }
   addPair(info,_('Controller RAM'),ram(resources && resources.controller));
   addPair(info,_('Xray RAM'),ram(resources && resources.core));
   var sessions=resourceFresh && resources.tcp_sessions != null && resources.udp_sessions != null;
   addPair(info,_('Xray sessions'),sessions ? E('span',{dir:'ltr'},_('%s TCP · %s UDP').format(resources.tcp_sessions,resources.udp_sessions)) : '—');
   addPair(info,_('Available RAM'),resourceFresh ? (resources.available_kib/1024).toFixed(1)+' MiB' : '—');
   var memoryMessages=[];
   if (resourceFresh && resources.low_memory) memoryMessages.push(_('Low available router memory. Reduce connection load or selected rule sets.'));
   if (resourceFresh && resources.core && resources.core.fd_limit>0 && resources.core.fds>=resources.core.fd_limit*0.8) memoryMessages.push(_('Xray is near its open-file limit.'));
   if (resources && resources.last_oom && status.now-Date.parse(resources.last_oom)>=0 && status.now-Date.parse(resources.last_oom)<600000) memoryMessages.push(_('Xray was stopped by the kernel for lack of memory. See the journal.'));
   memoryWarning.hidden=!memoryMessages.length; memoryWarning.textContent=memoryMessages.join(' ');
   var pools=new Map(uci.sections('resproxy','pool').map(function(pool) { return [pool.id,pool]; }));
   var routeLists=uci.sections('resproxy','policy').flatMap(function(profile) {
    var id=profile.id || profile['.name'], owner=profile.name || id, seen=new Set(), cards;
    try { cards=JSON.parse(profile.route_cards || '{}') || {}; } catch (_) { cards={}; }
    var refs=Array.isArray(profile.rule_refs) ? profile.rule_refs : String(profile.rule_refs || '').split(/\s+/).filter(Boolean);
    var routes=[{id:id,label:owner,mode:profile.mode,outage:profile.proxy_failure}];
    var defaultPool=pools.get(profile.default_egress);
    if (defaultPool) routes.push({id:id+':xroute-default-pool',legacy:defaultPool.id,mode:defaultPool.mode,
     label:[owner,_('Default route'),entityNames.poolTitle(defaultPool,uci)].join(' · '),outage:profile.default_pool_failure || 'block'});
    return routes.concat(refs.flatMap(function(ref) {
     var rule=entityNames.ruleID(ref), configured=entityNames.ruleBinding(ref), pool=pools.get(configured.pool);
     if (!pool) return [];
     var key=JSON.stringify([cards[rule]?.id || pool.id,configured.outage,configured.tryRoute]);
     var routeID=id+':'+rule;
     var runtime=entityNames.routeRuntime(status,routeID,pool.id,configured.outage);
     if (runtime?.runtime_confirmed) key+=JSON.stringify([runtime.runtime_selected,runtime.wan_fallback_active]);
     if (seen.has(key)) return [];
     seen.add(key);
     return [{id:routeID,legacy:pool.id,label:[owner,entityNames.poolTitle(pool,uci)].join(' · '),mode:pool.mode,outage:configured.outage}];
    }));
   });
   var measured=new Map(policies.map(function(policy) { return [policy.id,policy]; }));
   // Saved lists remain selectable before the controller's first measurement.
   policies=routeLists.map(function(config) {
    var policy=measured.get(config.id) || (!status?.graph && !config.outage && measured.get(config.legacy)) ||
     {mode:config.mode || 'best',pending:true,candidate_count:0,healthy_reserves:0,nodes:[]};
    return Object.assign({},policy,{id:config.id,label:config.label});
   });
   routeLists.forEach(function(config,index) {
    var state=entityNames.routeRuntime(status,config.id,config.legacy,config.outage);
    var policy=policies[index];
    var selected=state && (state.runtime_selected || state.selected);
    var node=policy && policy.nodes.find(function(n) { return n.id === selected; });
    var ruleWAN=state && state.runtime_confirmed && state.wan_fallback_active && selected === 'block';
    var label=state?.node?.label || (node ? node.label : ruleWAN ? _('WAN by rules') : selected === 'block' ? _('Blocked') : '—');
    var routeState=!status ? _('No data') : !status.running ? _('Stopped') : !state ? status.runtime_stale ? _('Status data is stale') : _('Starting') :
     state.runtime_error ? _('Error') : ruleWAN ? _('Fallback WAN') : selected === 'block' ? _('Blocked') :
     state.runtime_confirmed ? _('Active') : _('Not confirmed');
    var active=state?.runtime_confirmed && selected && selected!=='block';
    var row=E('tr', { 'class':'tr' }, [cell(config.label),cell(label),cell(routeState),
     cell(healthUI.latency(node || state?.node,active && status.graph)),cell(policy ? String(policy.healthy_reserves) : '—')]);
    if (state && state.runtime_error) row.children[2].appendChild(E('small', { 'class':'sbg-runtime-error' },state.runtime_error));
    routeRows.appendChild(row);
   });
   if (!routeLists.length) routeRows.appendChild(E('tr', {'class':'tr'},E('td',{'class':'td',colspan:5},_('No route lists.'))));
   routes.replaceChildren(routeRows);
   var counters=status && status.dns;
   [[_('Queries'),'queries'],[_('Through proxy'),'proxy'],[_('Direct WAN'),'direct'],[_('Fallback WAN'),'fallback'],
    [_('Cache'),'cache_hits'],[_('Local'),'local']].forEach(function(pair) {
     addPair(dns,pair[0],counters ? String(counters[pair[1]] || 0) : '—');
    });
   var rejected=counters && counters.failure_invalid_query;
   var dnsFailed=counters && counters.dns_failures;
   if (counters && dnsFailed == null) dnsFailed=Math.max(0,(counters.failures || 0)-(rejected || 0));
   var dnsErrors=dnsFailed != null ? String(dnsFailed) : '—';
   var dnsHelp=_('DNS errors: %s. Failed DNS resolution or routing.').format(dnsErrors);
   if (rejected != null) dnsHelp+='\n'+_('Rejected input: %s.').format(String(rejected));
   addPair(dns,E('span',{title:dnsHelp,tabindex:'0','aria-label':_('Errors')+'. '+dnsHelp},_('Errors')),dnsErrors);
   var interop=status && status.dns_interop;
   var warning={
    'https-dns-proxy-running':interop && interop.handoff_confirmed ? _('DNS takeover failed; previous DNS restored. See the journal.') : _('https-dns-proxy is running. Configure DNS takeover on the DNS page.'),
    'wan-dns-preflight-failed':_('WAN DNS is unavailable. OpenWrt DNS remains active.'),
    'other-dns-service':_('Another DNS service is running; DNS capture is disabled.'),
    'other-dns-redirect':_('Another DNS redirect is present; DNS capture is disabled.'),
    'firewall-inspection-failed':_('Unable to inspect firewall; DNS capture is disabled.'),
    'dns-service-inspection-failed':_('Unable to inspect DNS services; OpenWrt DNS remains active.'),
    'listener-failed':_('DNS listener failed. See the journal.'),
    'router-dns-handoff-failed':_('DNS takeover failed; previous DNS restored. See the journal.')
   };
   dnsWarning.hidden=!(interop && interop.reason);
   dnsWarning.textContent=interop && interop.reason ? warning[interop.reason] || interop.reason : '';
   health.update(policies);
   var catalog=values.rules, database=status && status.rulesets || catalog && catalog.status;
   if (catalog || database) {
    dbBody.replaceChildren();
    var packs=database && database.packs || [], names=catalog?.database_names || {};
    var countries={ru:_('Russia (RU)'),cn:_('China (CN)'),ir:_('Iran (IR)')};
    function databaseName(id) {
     if (Object.hasOwn(names,id)) return _(names[id]);
     var geo=/^(geoip|geosite):(ru|cn|ir)$/.exec(id);
     if (geo) return '%s · %s'.format(countries[geo[2]], geo[1]==='geoip' ? _('GeoIP — IP networks') : _('GeoSite — domains'));
     var choice=catalog?.choices?.find(function(item) { return item.id===id; });
     return choice ? _(choice.name) : id;
    }
    var loaded=packs.filter(function(p) { return p.state==='updated' || p.state==='unchanged'; }).length;
    var stale=packs.filter(function(p) { return p.state==='stale' || p.state==='cached'; }).length;
    var unavailable=packs.filter(function(p) { return p.state==='unavailable'; }).length;
    var phase=database && database.phase;
    var progress={
     starting:_('Waiting for service startup to load rule databases.'),
     scheduled:_('Automatic rule database check is scheduled.'),
     queued:_('Rule database update is waiting for its turn.'),
     downloading:_('Downloading rule databases...'),
     applying:_('Applying rule databases...'),
     unused:_('No downloadable rule databases are used by route lists.'),
     error:_('Rule database update finished with errors.')
    }[phase];
    var summary=phase==='unused' ? progress : status && !status.running ? _('Start XRoute to load rule databases.') : progress;
    summary=summary || (!database ? _('Waiting for automatic rule database loading.') :
     _('%d downloaded · %d cached · %d unavailable').format(loaded,stale,unavailable) +
      (database.checked_at ? ' · '+new Date(database.checked_at).toLocaleString((document.documentElement.lang || 'en').replace(/_/g, '-'), {calendar:'gregory'}) : ''));
    if (dbSummary.textContent!==summary) dbSummary.textContent=summary;
    packs.forEach(function(p) {
     var state={ updated:_('Updated'),unchanged:_('Unchanged'),stale:_('Last good copy'),unavailable:_('Not loaded'),cached:_('Cached'),pending:_('Waiting for download') }[p.state] || p.state;
     var unavailableNetwork=p.error==='service-network catalog unavailable or oversized' ||
      p.error?.endsWith(': service-network source unavailable or oversized');
     var error=unavailableNetwork ? _('Service network database is unavailable or too large.') : p.error;
     dbBody.appendChild(E('tr', {},[cell(databaseName(p.id)),cell(state),cell(String(p.entries || 0)),cell(error || '—')]));
    });
    var failedPacks=packs.filter(function(p) { return !!p.error; }).length;
    dbError.hidden=!(database && database.error) && !failedPacks;
    dbError.textContent=database && database.error ?
     _('Rule database update was not applied; previous rules remain active. %s').format(database.error) :
     failedPacks ? _('Some rule databases could not be updated. See Rule databases for details.') : '';
   }
   if (result.some(function(item) { return !item.error; })) checked.textContent=_('Updated at %s').format(new Date().toLocaleTimeString((document.documentElement.lang || 'en').replace(/_/g, '-')));
  }
  var refresh=E('button', { type:'button', 'class':'cbi-button cbi-button-action', click:function() { return update(true); } },_('Refresh'));
  var restart=E('button',{type:'button','class':'cbi-button',click:function() {
   restart.disabled=true;
   return fs.exec('/etc/init.d/resproxy',['restart']).then(function(result) {
    if (result.code!==0) throw new Error(_('Could not restart XRoute.'));
    return update(true);
   }).catch(function(error) { ui.addNotification(null,E('p',{},error.message)); }).finally(function() { restart.disabled=false; });
  }},_('Restart'));
  restart.hidden=!(values.status && values.status.running);
  function update(force) {
   if (refreshing) return Promise.resolve();
   refreshing=true; refresh.disabled=true;
   var keys=['status','health'];
   if (databases.open && (force || failed.rules || Date.now() >= nextRules)) {
    keys.push('rules'); nextRules=Date.now()+60000;
   }
   return snapshot(keys).then(function(result) {
    paint(result); restart.hidden=!(values.status && values.status.running);
   }).finally(function() { refreshing=false; refresh.disabled=false; });
  }
  var databases=E('details',{ 'class':'sbg-overview-detail xroute-panel' },[E('summary',{},_('Rule databases')),dbSummary,
   displayTable([_('List'),_('Status'),_('Rules'),_('Error')],dbBody)]);
  databases.addEventListener('toggle',function() { if (databases.open) update(); });
  var dashboard=E('div', { 'class':'sbg-overview' },[
   E('div', { 'class':'sbg-overview-toolbar' },[refresh,restart,checked]),errors,dbError,
   E('section', { 'class':'xroute-panel' }, [info,configurationWarning,memoryWarning]),
   E('section', { 'class':'xroute-panel' }, [
    E('h3',{},_('Route lists')),
    displayTable([_('Route list'),_('Selected node'),_('Status'),_('Latency'),_('Healthy reserves')],routes),
    health.node
   ]),
   E('section', { 'class':'xroute-panel' }, [
    E('h3',{},_('DNS requests')),E('small', { 'class':'sbg-muted' },_('Since service start')),dns,dnsWarning
   ]),
   databases
  ]);
  var map=new form.Map('resproxy');
  var service=map.section(form.NamedSection,'main','main');
  service.addremove=false;
  var activationHint=E('p',{id:'sbg-overview-activation-hint',hidden:routesReady() ? '' : null},
   _('Finish configuring route lists before enabling XRoute.'));
  function describeActivation(toggle, ready) {
   activationHint.hidden=ready;
   var descriptions=(toggle.getAttribute('aria-describedby') || '').split(/\s+/).filter(function(id) {
    return id && id!==activationHint.id;
   });
   if (!ready && !toggle.checked) descriptions.push(activationHint.id);
   if (descriptions.length) toggle.setAttribute('aria-describedby',descriptions.join(' '));
   else toggle.removeAttribute('aria-describedby');
  }
  var OverviewFlag=form.Flag.extend({
   renderWidget:function() {
    var widget=this.super('renderWidget',arguments);
    var input=widget.querySelector('input[type=checkbox]');
    input.setAttribute('aria-label',this.title);
    var ready=routesReady();
    if (!ready) {
     input.disabled=input.disabled || !input.checked;
    }
    describeActivation(input,ready);
    return widget;
   }
  });
  var enabled=service.option(OverviewFlag,'enabled',_('Enable XRoute'));
  enabled.default='0'; enabled.rmempty=false;
  enabled.validate=function(section,value) { return validateEnabled(value,routesReady()); };
  paint([]);
  restart.hidden=!(values.status && values.status.running);
  return map.render().then(function(formNode) {
   page.canLeave=function() { return !formNode.querySelector('[data-applying]'); };
   function autoRefresh() { return document.hidden ? Promise.resolve() : update(); }
   page.watch(autoRefresh,5,true);
   function resume() { if (!document.hidden) autoRefresh(); }
   page.listen(document,'visibilitychange',resume);
   page.listen(window,'pageshow',function(event) { if (event.persisted) resume(); });
   formNode.classList.add('sbg-overview-settings');
   var applyStatus=E('span',{'class':'sbg-muted sbg-overview-apply-status',role:'status'});
   var flagRow=formNode.querySelector('.cbi-value[data-name="enabled"]');
   (flagRow?.querySelector('.cbi-value-field') || flagRow || formNode).appendChild(applyStatus);
   page.listen(window,'beforeunload',function(event) {
    if (page.canLeave()) return;
    event.preventDefault();
    event.returnValue='';
   });
   formNode.addEventListener('change',function(event) {
    var toggle=event.target;
    if (toggle.type!=='checkbox' || !toggle.closest('.cbi-value[data-name="enabled"]') || toggle.dataset.applying) return;
    var previous=!toggle.checked, desired=toggle.checked ? '1' : '0', session, wasEnabled;
    var ready=routesReady();
    toggle.dataset.applying='1';
    toggle.disabled=true;
    applyStatus.textContent=_('Applying XRoute settings…');
    sourceSession.create().then(function(data) {
     session=data;
     return data.load('resproxy').then(function() {
      ready=routesReady(data);
      wasEnabled=data.get('resproxy','main','enabled')==='1';
      var valid=validateEnabled(desired,ready);
      if (valid!==true) throw new Error(valid);
      // Both flags belong to this action and its own UCI transaction.
      data.set('resproxy','main','enabled',desired);
      data.set('resproxy','main','route_enabled',desired);
      return data.save();
     }).then(function() {
      return sourceSession.applyChanges(data,function() {
       return reloadService(desired==='1');
      },_('Could not restore the previous XRoute settings.'),function() {
       return reloadService(wasEnabled);
      });
     });
    }).then(function() {
     uci.unload('resproxy');
     void update(true);
    }).catch(function(error) {
     toggle.checked=previous;
     ui.addNotification(null,E('p',{},error.message));
    }).finally(function() {
     void session?.closeSources();
     toggle.disabled=!toggle.checked && !ready;
     describeActivation(toggle,ready);
     applyStatus.textContent='';
     delete toggle.dataset.applying;
    });
   });
   return sbgTheme.decorate(E('div',{},[
    formNode,activationHint,routesReady() ? dashboard : null
   ]), 'overview');
  });
 },handleSaveApply:null,handleSave:null,handleReset:null
});
