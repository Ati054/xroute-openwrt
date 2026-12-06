'use strict';
'require baseclass';
'require validation';

function values(value) { return Array.isArray(value) ? value : String(value || '').trim().split(/\s+/); }
function choices(hosts, leases) {
 var seen = Object.create(null), result = [];
 leases=leases || {};
 var staticCount=(hosts || []).length;
 hosts=(hosts || []).concat((leases.dhcp_leases || []).concat(leases.dhcp6_leases || []).map(function(lease) {
  return {ip:lease.ipaddr,ip6_addr:lease.ip6addrs || lease.ip6addr,mac:lease.macaddr,name:lease.hostname};
 }));
 hosts.forEach(function(host, position) {
  if (String(host.disabled || '0') === '1') return;
  values(host.ip).concat(values(host.ip6_addr)).forEach(function(ip) {
   ip = String(ip).trim();
   var ipv4 = validation.parseIPv4(ip), ipv6 = !ipv4 && validation.parseIPv6(ip);
   if ((!ipv4 && !ipv6) || ip === '0.0.0.0' || (ipv6 && ip.indexOf('::') === 0) || seen[ip]) return;
   seen[ip] = true;
   var mac=values(host.mac).filter(Boolean).join(', ');
   result.push({ip:ip, cidr:ip+(ipv4 ? '/32' : '/128'), name:host.name || mac || ip, mac:mac, fixed:position<staticCount});
  });
 });
 return result.sort(function(a, b) { return a.name.localeCompare(b.name) || a.ip.localeCompare(b.ip); });
}
return baseclass.extend({ choices:choices });
