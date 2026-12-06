'use strict';
'require view.resproxy.appearance as sbgTheme';
'require view.resproxy.page as Page';
'require fs';
'require ui';
'require uci';
'require view.resproxy.connection_input as connectionInput';
'require view.resproxy.source_session as sourceSession';
'require view.resproxy.safe_dom as safeDOM';

var E = safeDOM.create;

var helper = '/usr/libexec/sb-gateway-upgrade';
function values(stdout) {
 var result = {};
 (stdout || '').split('\n').forEach(function(line) {
  var split = line.indexOf('=');
  if (split > 0) result[line.slice(0, split)] = line.slice(split + 1);
 });
 return result;
}
function translateUpdateError(message) {
 var dnsPrefix='Package installed, but configured DNS is unavailable:';
 if (message?.startsWith(dnsPrefix)) {
  var reason=message.slice(dnsPrefix.length).trim();
  return reason ? _('Package installed, but configured DNS is unavailable (%s).').format(reason) :
   _('Package installed, but configured DNS is unavailable.');
 }
 switch (message) {
 case 'GitHub request limit reached; try again later':
 case 'resproxyd: GitHub request limit reached; try again later':
  return _('GitHub request limit reached. Try again later.');
 case 'APK integrity check failed': return _('APK integrity check failed');
 case 'APK version is not newer': return _('APK version is not newer');
 case 'This APK is not xroute-openwrt': return _('This APK is not xroute-openwrt');
 case 'APK architecture differs from installed package': return _('APK architecture differs from installed package');
 case 'Not enough overlay space for package update': return _('Not enough overlay space for package update');
 case 'Not enough reclaimable overlay space for package update': return _('Not enough reclaimable overlay space for package update');
 case 'Not enough RAM for compact update recovery snapshot': return _('Not enough RAM for compact update recovery snapshot');
 default: return message;
 }
}
function command(action, args) {
 return fs.exec(helper, [action].concat(args || [])).then(function(result) {
  if (result.code !== 0) {
   var message=(result.stderr || result.stdout || _('Package update failed.')).trim();
   throw new Error(translateUpdateError(message));
  }
  return values(result.stdout);
 });
}
function checkRestoreDrafts(page) {
 return uci.changes().then(function(changes) {
  if (changes.resproxy?.length || page.hasWorkspaceDrafts?.())
   throw new Error(_('Apply or discard your pending XRoute changes first.'));
 });
}
function restoreBackup(page, sections) {
 function reload() {
  return fs.exec('/etc/init.d/resproxy',['reload']).then(function(reply) {
   if (reply.code!==0) throw new Error(_('Could not activate the restored XRoute settings.'));
  });
 }
 var config='resproxy';
 return checkRestoreDrafts(page).then(function() { return sourceSession.create(); }).then(function(data) {
  return data.load(config).then(function() {
   data.sections(config).forEach(function(section) {
    if (section['.name']!=='main') data.remove(config,section['.name']);
    else Object.keys(section).forEach(function(key) {
     if (key[0]!=='.' && !Object.hasOwn(sections.main,key)) data.unset(config,'main',key);
    });
   });
   // Persist deletions in the private draft before recreating any named sections.
   return data.save();
  }).then(function() {
   Object.entries(sections).sort(function(a,b) { return a[1]['.index']-b[1]['.index']; }).forEach(function(entry) {
    var [name, section]=entry;
    var sid=name==='main' ? 'main' : data.add(config,section['.type'],section['.anonymous']===false ? name : undefined);
    Object.keys(section).forEach(function(key) { if (key[0]!=='.') data.set(config,sid,key,section[key]); });
   });
   return data.save();
  }).then(function() { return checkRestoreDrafts(page); }).then(function() {
   return sourceSession.applyChanges(data,reload,_('Could not restore the previous XRoute settings.'));
  }).finally(function() { return data.closeSources(); });
 }).then(function() {
  uci.unload(config);
  Promise.resolve().then(function() { return ui.changes.init(); }).catch(function() {});
 });
}
function backupControls(page, packageBusy, setRestoring) {
 var message=E('p',{role:'status',hidden:''});
 var reading=false, restoring=false;
 function update() { restore.disabled=download.disabled=reading || restoring || packageBusy(); }
 function report(text) { message.textContent=text; message.hidden=!text; }
 var download=E('button',{type:'button','class':'cbi-button',click:function() {
  reading=true;
  update();
  report('');
  return fs.exec('/usr/libexec/resproxy-backup',['export']).then(function(reply) {
   if (reply.code!==0) throw new Error(_('Could not create the backup.'));
   var url=URL.createObjectURL(new Blob([reply.stdout],{type:'application/json'}));
   var link=E('a',{href:url,download:'xroute-backup.json'});
   document.body.appendChild(link); link.click(); link.remove();
   setTimeout(function() { URL.revokeObjectURL(url); },1000);
  }).catch(function(error) { report(error.message); }).finally(function() { reading=false; update(); });
 }},_('Download configuration'));
 var restore=E('button',{type:'button','class':'cbi-button',click:function() {
  report('');
  reading=true;
  update();
  return checkRestoreDrafts(page).then(function() {
   return connectionInput.uploadBackup(function() {
    return new Promise(function(resolve, reject) {
     var cancel=E('button',{type:'button','class':'cbi-button',click:function() {
      ui.hideModal();
      resolve(false);
     }},_('Cancel'));
     var confirm=E('button',{type:'button','class':'cbi-button cbi-button-action',click:function() {
      if (restoring || packageBusy()) return;
      restoring=true;
      setRestoring(true);
      ui.hideModal();
      report(_('Restoring XRoute settings…'));
      checkRestoreDrafts(page).then(function() { resolve(true); },reject);
     }},_('Restore configuration'));
     ui.showModal(_('Restore configuration'),[E('p',{},_('Replace the current XRoute settings with this backup?')),
      E('div',{'class':'right'},[cancel,' ',confirm])]);
    });
   });
  }).then(function(sections) {
   if (sections) return restoreBackup(page,sections).then(function() {
     var restored = _('XRoute settings restored.');
     report(restored);
     if (!Object.values(sections).some(function(section) {
      return section['.type']==='subscription' && section.kind==='manual' && section.input_ref;
     })) return;
     return fs.exec('/usr/libexec/resproxy-refresh',['@manual']).then(function(reply) {
      if (reply.code!==0) throw new Error();
     }).catch(function() {
      report(restored+' '+_('Could not start subscription loading.'));
     });
   });
  }).catch(function(error) { report(error.message || _('Could not open the backup.')); }).finally(function() {
   restoring=reading=false;
   setRestoring(false);
   update();
  });
 }},_('Restore configuration'));
 return {
  node:E('details',{'class':'xroute-panel sbg-overview-detail'},[E('summary',{},_('Configuration backup')),E('div',{'class':'sbg-overview-toolbar'},[download,restore]),message]),
  update:update
 };
}
return Page.create({
 render: function() {
  var page=this;
  var initial = {};
  var status = E('dl', { 'class':'cbi-section' });
  var detail = E('p', { 'aria-live':'polite', 'role':'status', 'style':'overflow-wrap:anywhere' });
  var releaseLine = E('div');
  var pending = true, pendingLabel = _('Loading…'), offered = null, actionError = '', showResult = false, installBaseline = '';
  var changingPackage = false, restoringBackup = false;
  function packageBusy() { return changingPackage || pending || initial.busy === 'yes'; }
  page.canLeave = function() { return !restoringBackup && !changingPackage && initial.busy !== 'yes'; };
  var checkButton, installButton, uploadButton, manualPanel, retryButton, backup;
  function display(info) {
   if (!info.version) info.version = initial.version;
   if (showResult && info.phase === 'completed' && info.version !== installBaseline) actionError = '';
   initial = info;
   try { offered = info.release ? JSON.parse(info.release) : null; } catch(e) { offered = null; }
   var busy = pending || restoringBackup || info.busy === 'yes';
   backup?.update();
   checkButton.disabled = busy || !L.hasViewPermission();
   uploadButton.disabled = busy || !L.hasViewPermission();
   manualPanel.hidden = !info.version || info.package_format === 'ipk';
   manualPanel.style.display = manualPanel.hidden ? 'none' : '';
   installButton.disabled = busy || !offered || !offered.available || !L.hasViewPermission();
   installButton.hidden = !offered || !offered.available;
   installButton.style.display = installButton.hidden ? "none" : "";
   retryButton.hidden = info.retry_activation !== 'yes' || !L.hasViewPermission();
   retryButton.disabled = busy;
   retryButton.style.display = retryButton.hidden ? 'none' : '';
   status.replaceChildren(E('dt', {}, _('Installed version')), E('dd', {}, info.version || '\u2014'));
   releaseLine.replaceChildren();
   if (offered && offered.tag) {
    var label = offered.available ? _('Available: %s').format(offered.tag) : _('Latest version is installed.');
    releaseLine.appendChild(E('span', {}, label + ' '));
    releaseLine.appendChild(E('a', { href:'https://github.com/Ati054/xroute-openwrt/releases/tag/'+encodeURIComponent(offered.tag), target:'_blank', rel:'noopener noreferrer' }, _('Release notes')));
    if (offered.available && typeof offered.notes==='string' && offered.notes.trim()) {
     var notes=offered.notes.split('\n').map(function(line) { return line.trim(); });
     var bullets=notes.filter(function(line) { return /^[-*] /.test(line); });
     var summary=(bullets.length ? bullets : notes.filter(Boolean)).slice(0,4);
     releaseLine.appendChild(E('ul',{'class':'sbg-release-notes'},summary.map(function(line) {
      return E('li',{},line.replace(/^[-*] /,'').replace(/\*\*|`/g,''));
     })));
    }
   } else if (info.remote_phase === 'checked') releaseLine.textContent = _('No updates available.');
   var progress = { checking:_('Checking GitHub…'), downloading:info.package_format === 'ipk' ? _('Preparing update') : _('Downloading APK…') }[info.remote_phase];
   if (!progress && info.phase === 'activating') progress = _('Starting service');
   if (!progress && info.busy === 'yes') progress = ({ staged:_('Preparing update'), preparing:_('Preparing update'), installing:_('Installing package') })[info.phase] || _('Preparing update');
   if (!progress && pending) progress = pendingLabel;
   if (progress) detail.textContent = progress;
   else if (actionError) detail.textContent = actionError;
   else if (info.remote_phase === 'failed') detail.textContent = translateUpdateError(info.remote_error) || _('Package update failed.');
   else if (info.phase === 'failed') detail.textContent = translateUpdateError(info.error) || _('Update failed. Check the system log for details.');
   else if (showResult && info.phase === 'completed' && info.version !== installBaseline) detail.textContent = _('Package updated successfully.');
   else detail.textContent = '';
   if (showResult && !busy && installBaseline && info.version && info.version !== installBaseline && info.phase === 'completed') {
    installBaseline = '';
    window.location.reload();
   }
  }
  function refresh() { return command('status').then(display).catch(function(error) { if (!pending && initial.busy !== 'yes') detail.textContent = String(error); }); }
  function act(fn, label) {
   if (restoringBackup) return;
   changingPackage = true;
   pending = true; pendingLabel = label || _('Preparing update'); actionError = ''; showResult = false; display(initial);
   return fn().then(refresh).catch(function(error) { actionError = error.message || String(error); })
    .finally(function() { changingPackage = pending = false; display(initial); });
  }
  checkButton = E('button', { type:'button', 'class':'btn cbi-button cbi-button-action', click:function() {
   var previousCheck=initial.remote_check;
   return act(function() {
    return command('check').catch(function(error) {
     if (error.message !== 'XHR request timed out') throw error;
     return command('status').catch(function() { return {}; }).then(function(info) {
      if (info.remote_check && info.remote_check !== previousCheck &&
          ['checking','checked','failed'].includes(info.remote_phase)) return display(info);
      throw new Error(_('Could not confirm the update check. Try again.'));
     });
    });
   }, _('Checking GitHub…'));
  } }, _('Check for updates'));
  installButton = E('button', { type:'button', 'class':'btn cbi-button cbi-button-positive', click:function() { return act(function() { installBaseline = initial.version; showResult = true; return command('github-start'); }); } }, _('Update from GitHub'));
  uploadButton = E('button', { type:'button', 'class':'btn cbi-button cbi-button-action', click:function() {
   return act(function() { return ui.uploadFile('/tmp/sb-gateway-upgrade.apk').then(function() { return command('fingerprint'); }).then(function(info) { installBaseline = initial.version; showResult = true; return command('start', [info.sha256]); }); });
  } }, _('Choose APK and update'));
  manualPanel = E('details', { 'class':'xroute-panel' }, [
   E('summary', {}, _('Install OpenWrt package manually (.apk)')), E('div', { 'class':'xroute-update-actions' }, uploadButton)
  ]);
  retryButton = E('button', { type:'button', 'class':'btn cbi-button cbi-button-action', click:function() {
   return act(function() { installBaseline = ''; showResult = true; return command('retry-activation'); }, _('Starting service'));
  } }, _('Retry activation'));
  if (L.hasViewPermission()) backup=backupControls(page,packageBusy,function(value) { restoringBackup=value; display(initial); });
  display(initial);
  command('status').then(function(info) {
   pending = false;
   display(info);
  }, function(error) {
   pending = false;
   actionError = String(error);
   display(initial);
  }).finally(function() { page.watch(refresh,3); });
  return sbgTheme.decorate(E('div', {}, [
   E('h2', {}, _('Package update')),
   E('section', { 'class':'xroute-panel' }, [
    status, E('div', { 'class':'xroute-update-actions' }, [checkButton, installButton, retryButton]), releaseLine, detail
   ]),
   manualPanel,
   backup?.node
  ]), 'upgrade');
 }, handleSaveApply:null, handleSave:null, handleReset:null
});
