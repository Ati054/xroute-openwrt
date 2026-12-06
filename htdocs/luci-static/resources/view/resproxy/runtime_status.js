'use strict';
'require baseclass';
'require fs';
'require rpc';

var root='/var/run/resproxy/';
var services=rpc.declare({object:'service',method:'list',params:['name'],expect:{'':{}},reject:true});
function read(name,large) {
 var request=large ? fs.read_direct(root+name,'json') : fs.read(root+name).then(JSON.parse);
 return request.catch(function(error) {
  if (error.name==='NotFoundError') return null;
  throw error;
 });
}
function uptime() {
 return fs.read('/proc/uptime').then(function(body) {
  var value=parseFloat(body);
  return Number.isFinite(value) && value>=0 ? value : null;
 }).catch(function() { return null; });
}
function snapshotAge(snapshot,boot) {
 if (!snapshot) return Infinity;
 if (boot!=null && Number.isFinite(snapshot.updated_uptime_seconds) && snapshot.updated_uptime_seconds>0)
  return (boot-snapshot.updated_uptime_seconds)*1000;
 return Date.now()-Date.parse(snapshot.updated_at);
}
function serviceRunning(result) {
 var instances=result.resproxy && result.resproxy.instances || {};
 return Object.keys(instances).some(function(id) { return instances[id].running===true; });
}

function activationState(enabled) {
 var process=services('resproxy');
 if (!enabled) return process.then(function(result) { return serviceRunning(result) ? 'pending' : 'ready'; });
 var pid=fs.read(root+'daemon.pid').catch(function(error) {
  if (error.name==='NotFoundError') return '';
  throw error;
 });
 return Promise.all([process,pid,read('configuration-recovery.json')]).then(function(data) {
  var instance=data[0].resproxy?.instances?.gateway;
  if (instance?.running && String(instance.pid)===data[1].trim() && !data[2]?.active) return 'ready';
  if (instance && !instance.running && (instance.crashloop || instance.exit_code>0)) return 'failed';
  return 'pending';
 });
}
function runtimeState(runtime, health, services, boot) {
 var running=serviceRunning(services);
 var age=snapshotAge(runtime,boot);
 var lease=runtime?.display_lease_seconds || health.reduce(function(seconds,policy) {
  return Math.max(seconds,((policy.probe_limits || {}).liveness_seconds || 0)+5);
 },20);
 var valid=running && age>=-1000 && age<=lease*1000;
 return {running:running,age:age,valid:valid,policies:valid ? runtime.policies : {}};
}
function deltas(policies,now) {
 policies.forEach(function(policy) {
  var limits=policy.probe_limits || {}, active=limits.active_seconds>0 ? limits.active_seconds : 60;
  var window=Math.max(active*2,120);
  if (limits.backup_seconds>0) window=Math.min(window,limits.backup_seconds);
  function fresh(node) {
   var age=now-node.latest_quality_at;
   return node.available && node.latest_delay_ms!=null && node.latest_delay_ms>=0 && node.latest_quality_at>0 && age>=0 && age<=window;
  }
  var selected=policy.nodes.find(function(node) {return node.selected;});
  policy.nodes.forEach(function(node) {
   node.latency_delta_percent=null;
   if (policy.delta_version>=1) {
    var pair=node.latency_comparison;
    if (pair && selected && pair.active===selected.id && pair.active_delay_ms>0 && node.available && selected.available) {
     node.latency_delta_percent=100*(pair.candidate_delay_ms-pair.active_delay_ms)/pair.active_delay_ms;
     node.latency_delta_reason='';
    } else node.latency_delta_reason='paired-measurement-missing';
    return;
   }
   if (!selected || !fresh(selected) || selected.latest_delay_ms<=0) node.latency_delta_reason='active-measurement-missing-or-stale';
   else if (!fresh(node)) node.latency_delta_reason='node-measurement-missing-or-stale';
   else if (Math.abs(node.latest_quality_at-selected.latest_quality_at)>10) node.latency_delta_reason='measurements-too-far-apart';
   else {node.latency_delta_percent=100*(node.latest_delay_ms-selected.latest_delay_ms)/selected.latest_delay_ms;node.latency_delta_reason='';}
  });
 });
 return policies;
}
// A disabled service after a cold boot has no RAM summary yet. Preserve its
// persisted catalog count with one lazy read per page lifetime, never per poll.
var coldCatalog;
function catalog(summary) {
 if (summary) return Promise.resolve(summary);
 if (!coldCatalog) coldCatalog=fs.exec('/usr/libexec/resproxy-status').then(function(result) {
  if (result.code!==0) throw new Error(result.stderr || 'Status unavailable');
  var status=JSON.parse(result.stdout),counts={};
  Object.keys(status.subscriptions || {}).forEach(function(id) {counts[id]=status.subscriptions[id].nodes || 0;});
  return {nodes:status.nodes || 0,counts:counts};
 });
 return coldCatalog;
}
function sources(summary,updates,usage) {
 var result=updates || Object.create(null),counts=summary && summary.counts || {};
 Object.keys(result).forEach(function(id) {
  var update=result[id], nodes=counts[id] || 0;
  // A restore can replace the catalog independently of a previous refresh.
  if (update.nodes !== nodes || (summary?.revisions && update.revision !== summary.revisions[id]))
   update.added=update.removed=0;
  update.nodes=nodes;
 });
 Object.keys(counts).forEach(function(id) {if (!Object.prototype.hasOwnProperty.call(result,id)) result[id]={};result[id].nodes=counts[id];});
 Object.keys(result).forEach(function(id) { if (usage && Object.prototype.hasOwnProperty.call(usage,id)) result[id].usage=usage[id]; });
 return result;
}
return baseclass.extend({
 activationState:activationState,
 // Routine polling reads only prepared RAM views; procd supplies liveness.
 snapshot:function() {
  var graph=read('health-state/graph-monitor.json',true);
  return Promise.all([graph.then(function(data) { return data || read('health-state/monitor.json',true); }),
   graph.then(function(data) { return data || read('health-state/selector-runtime.json'); }),
   read('catalog-summary.json'),read('subscription-status.json'),read('resources.json'),
   read('dns-status.json'),read('dns-interop.json'),services('resproxy'),uptime(),read('rulesets-status.json'),read('configuration-recovery.json'),read('subscription-usage.json'),graph]).then(function(data) {
   return catalog(data[2]).then(function(summary) {data[2]=summary;return data;});
  }).then(function(data) {
   var view=data[0],runtime=data[1],now=Date.now();
   var health=view && view.health || [];
   var state=runtimeState(runtime,health,data[7],data[8]);
   var running=state.running, age=state.age, valid=state.valid;
   var resourceAge=snapshotAge(data[4],data[8]);
   var resourceFresh=running && resourceAge>=-1000 && resourceAge<30000;
   // Keep measurement freshness in the router's clock domain. Browser clocks
   // and NTP adjustments must not hide a live selector or fresh process data.
   var clock=runtime && Number.isFinite(age) ? Date.parse(runtime.updated_at)+age :
    resourceFresh ? Date.parse(data[4].updated_at)+resourceAge : now;
   // Runtime publication precedes history/view publication. Use the newest
   // confirmed selector even when a view read straddles an atomic replacement.
   health.forEach(function(policy) {
    var state=valid && runtime.policies['resproxy-'+policy.id];
    policy.nodes.forEach(function(node) {node.selected=!!(state && state.runtime_confirmed && state.runtime_selected===node.id);});
   });
   return {status:{running:running,configuration_recovered:running && !!(data[10] && data[10].active),nodes:data[2] ? data[2].nodes : 0,
    policies:state.policies,graph:!!data[12],subscriptions:sources(data[2],data[3],data[11]),
    resources:data[4],resources_fresh:resourceFresh,now:clock,
    runtime_pending:!runtime || !Object.keys(runtime.policies || {}).length,
    runtime_stale:running && !!runtime && !valid,
    dns:data[5],dns_interop:data[6],rulesets:data[9]},health:deltas(health,Math.floor(clock/1000))};
  });
 },
 routeCards:function() {
  var graph=read('health-state/graph-monitor.json',true);
  var runtime=graph.then(function(data) {
   return data || read('health-state/selector-runtime.json');
  });
  return Promise.all([runtime,services('resproxy'),uptime(),graph]).then(function(data) {
   var state=runtimeState(data[0],[],data[1],data[2]);
   return {running:state.running,policies:state.policies,graph:!!data[3]};
  });
 },
 sources:function() {return Promise.all([read('catalog-summary.json').then(catalog),read('subscription-status.json'),read('subscription-usage.json')]).then(function(data) {return sources(data[0],data[1],data[2]);});},
 dnsInterop:function() { return read('dns-interop.json'); },
 externalDNS:function(name) {
  var candidates = name ? [name] : ['https-dns-proxy','smartdns','mosdns','adguardhome','AdGuardHome','unbound','dnscrypt-proxy','dnscrypt-proxy2'];
  return services(name).then(function(result) {
   return candidates.find(function(name) {
    var item=result[name],instances=item && item.instances || {};
    return Object.keys(instances).some(function(id) {return instances[id].running===true;});
   }) || '';
  });
 },
 freshDeltas:deltas
});
