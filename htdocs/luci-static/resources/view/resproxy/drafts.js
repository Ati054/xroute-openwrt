'use strict';
'require baseclass';
'require ui';
'require view.resproxy.safe_dom as safeDOM';

var E = safeDOM.create;

var lifetime = 6 * 60 * 60 * 1000;
var tabPattern = /^xroute-tab-[a-f0-9]{32}$/;
var tab = window.name;
var sameTab = tabPattern.test(tab);
if (sameTab && window.opener) {
 try { sameTab = window.opener.name !== tab; } catch (_) { /* A foreign origin cannot copy our storage. */ }
}
var migrateUnscopedDraft = !sameTab && !window.opener &&
 performance.getEntriesByType('navigation')[0]?.type === 'reload';
if (!sameTab) {
 tab = 'xroute-tab-' + Array.from(window.crypto.getRandomValues(new Uint8Array(16)), function(value) {
  return value.toString(16).padStart(2,'0');
 }).join('');
 window.name = tab;
}
var activeSession = L.env.sessionid;
function storagePrefix() { return 'resproxy.draft.' + activeSession + '.'; }
function storageKey(page) { return storagePrefix() + tab + '.' + page; }
function renewSession(sid) {
 var previous=storagePrefix()+tab+'.';
 var next='resproxy.draft.'+sid+'.'+tab+'.';
 try {
  var keys=Object.keys(sessionStorage).filter(key => key.startsWith(previous));
  keys.forEach(function(key) {
   sessionStorage.setItem(next+key.slice(previous.length),sessionStorage.getItem(key));
   sessionStorage.removeItem(key);
  });
 } catch (_) { return; }
 activeSession=sid;
}
function routeRevision() {
 try {
  return ['route-session','route-recovery','routes','routes-conflicts'].map(function(page) {
   return sessionStorage.getItem(storageKey(page)) || '';
  }).join('\n');
 } catch (_) { return null; }
}
function read(page) {
 try {
  var key = storageKey(page);
  var stored = sessionStorage.getItem(key);
  if (stored == null && migrateUnscopedDraft) {
   var legacy = storagePrefix() + page;
   stored = sessionStorage.getItem(legacy);
   if (stored != null) {
    sessionStorage.setItem(key,stored);
    sessionStorage.removeItem(legacy);
   }
  }
  var item = JSON.parse(stored || 'null');
  return item && Date.now() - item.at < lifetime ? item.value : null;
 } catch (_) { return null; }
}
function write(page, value) {
 if (value == null) { sessionStorage.removeItem(storageKey(page)); return; }
 var text = JSON.stringify({ at: Date.now(), value: value });
 if (text.length > 1024 * 1024) throw new Error(_('The draft is too large. Save the form before continuing.'));
 sessionStorage.setItem(storageKey(page), text);
}

// LuCI can return through a new document in the same named tab. A new tab
// with copied sessionStorage gets its own namespace, even with an opener.
var canResumeRoute = sameTab;
function readRouteSession() {
 var sid=canResumeRoute && read('route-session');
 return typeof sid === 'string' && /^[a-f0-9]{32}$/.test(sid) ? sid : null;
}
function writeRouteSession(sid) {
 canResumeRoute=false;
 write('route-session',sid);
 canResumeRoute=!!sid;
}

function discardRouting() {
 ['routes','routes-conflicts','rulesets','rulesets-conflicts','preset-editor','route-rule-editor','route-recovery'].forEach(function(page) { write(page, null); });
 writeRouteSession(null);
}

function fieldsOf(map, fn) {
 map.children.forEach(function(section) {
  section.cfgsections().forEach(function(sid) {
   section.children.forEach(function(field) {
    if (!field._sbgOwnDraft && typeof field.formvalue === 'function' && typeof field.renderWidget === 'function') fn(field, sid);
   });
  });
 });
}

function comparable(value) {
 return JSON.stringify((Array.isArray(value) ? value : [value]).filter(function(item) { return item != null && item !== ''; }).map(String));
}

function hasRoutingDrafts() {
 if (readRouteSession()) return true;
 if (Object.keys(read('routes-conflicts') || {}).length) return true;
 return ['routes','rulesets'].some(function(page) {
  var draft=read(page);
  return draft && draft.dirty!==false && Object.values(draft.fields || {}).some(function(field) {
   return comparable(field.value)!==comparable(field.base);
  });
 });
}

// Keep unchecked DNS and subscription input within this document. In
// particular, an unsubmitted subscription URL never goes into browser storage
// or becomes a server-side configuration change during navigation.
function remember(map, page) {
 var saved=page.state.fields || {};
 var wrapped=new Set();
 var loaded=new Set();
 var conflictReported=false;
 fieldsOf(map,function(field) {
  if (wrapped.has(field)) return;
  wrapped.add(field);
  var render=field.renderWidget;
  field.renderWidget=function(sid,index,value) {
   var key=sid+'.'+this.option, entry=saved[key];
   if (entry && !loaded.has(key)) {
    loaded.add(key);
    var base=comparable(value==null ? this.default : value);
    if (!conflictReported && comparable(entry.base)!==base && comparable(entry.value)!==base) {
     conflictReported=true;
     ui.addNotification(null,E('p',{},_('A setting changed in another tab. Your draft is still open. Saving it replaces the other value.')),'warning');
    }
    return render.call(this,sid,index,entry.value);
   }
   return render.apply(this,arguments);
  };
 });
 page.beforeLeave=function() {
  var next={};
  if (!map.readonly) fieldsOf(map,function(field,sid) {
   if (!map.findElement('id',field.cbid(sid))) return;
   var value=field.formvalue(sid);
   var base=field.cfgvalue(sid);
   if (base==null) base=field.default;
   if (value!=null && comparable(value)!==comparable(base)) next[sid+'.'+field.option]={value:value,base:base};
  });
  page.state.fields=next;
 };
}

// Changes arriving during a write get a subsequent write. Failed saves retain
// their version and reject Flush, preventing Apply from publishing stale data.
function queue(save, onError) {
 var version = 0, saved = 0, timer = null, flight = null, disposed = false, suspended = false;
 function discard() {
  saved = version;
  if (timer != null) { clearTimeout(timer); timer = null; }
 }
 function flush() {
  if (timer != null) { clearTimeout(timer); timer = null; }
  if (flight) return flight.then(flush);
  if (disposed || suspended || version === saved) return Promise.resolve();
  var writing = version;
  flight = Promise.resolve().then(save).then(function() { saved = writing; }, function(error) { onError(error); throw error; });
  return flight.then(function() { flight = null; return flush(); }, function(error) { flight = null; throw error; });
 }
 return {
  mark: function() {
   if (disposed) return;
   version++;
   if (timer != null) clearTimeout(timer);
   timer = setTimeout(function() { timer = null; flush().catch(function() {}); }, 700);
  },
  flush: flush,
  pending: function() { return version !== saved; },
  discard: discard,
  quiesce: function() {
   suspended = true;
   discard();
   return Promise.resolve(flight).catch(function() {}).finally(function() {
    discard();
    suspended = false;
   });
  },
  dispose: function() { disposed = true; if (timer != null) clearTimeout(timer); timer = null; }
 };
}
function attach(map, page, previousPage, remount, isolated) {
 var snapshot = read(page) || { fields: {}, dirty: false }, root = null, explicit = false, saving = false, saveFlight = null;
 var conflictPage=page+'-conflicts', conflicts=read(conflictPage) || {};
 var conflictNotice;
 var previous = previousPage && read(previousPage);
 if (previous) {
  snapshot.fields = Object.assign({}, previous.fields, snapshot.fields);
  snapshot.dirty = snapshot.dirty || previous.dirty;
 }
 var legacySnapshot = snapshot.dirty == null || previous && previous.dirty == null;
 var lastError = '', saveOriginal = map.save, parseOriginal = map.parse;
 var parsing = false, lastStaged = {};
 function report(error) {
  var message = error.message || String(error);
  if (message !== lastError) ui.addNotification(null, E('p', {}, [_('Draft not saved. Apply was not started.'), ' ', message]), 'error');
  lastError = message;
  if(root && explicit) root.dispatchEvent(new CustomEvent('sbg-form-error'));
 }
 function fields(fn) { fieldsOf(map,fn); }
 function capture(acknowledged) {
  if (!root || map.readonly || saving) return;
  var next = {};
  fields(function(field, sid) {
   if (!map.findElement('id', field.cbid(sid))) return;
   var value = field.formvalue(sid);
   if (value == null) return;
   var key = sid + '.' + field.option, previous = snapshot.fields[key];
   var configured = acknowledged || !previous ? field.cfgvalue(sid) : undefined;
   next[key] = { value: value, base: previous ? previous.base : configured, staged: acknowledged ? configured : previous && previous.staged };
   if (acknowledged && comparable(value)!==comparable(next[key].base == null ? field.default : next[key].base)) snapshot.dirty=true;
   if (field._sbgDraftSchema) next[key].schema = field._sbgDraftSchema;
  });
  snapshot.fields = next;
  write(page, snapshot);
  if (previous) { write(previousPage, null); previous = null; }
 }
 function freeze(selector) {
  if (!root) return function() {};
  var elements = Array.from(root.querySelectorAll(selector)).filter(function(element) {
   return !element.closest?.('[data-sbg-independent]');
  }).map(function(element) { var state = element.disabled; element.disabled = true; return [element, state]; });
  return function() { elements.forEach(function(pair) { if (pair[0].isConnected) pair[0].disabled = pair[1]; }); };
 }
 var saves = queue(function() {
  var release = freeze('button');
  map._sbgDraftStage = !explicit;
  map.checkDepends();
  // Save to the existing rpcd UCI session (RAM). Do not commit, reload the
  // form or collapse its cards while the user is typing.
  var staged = {};
  return Promise.resolve().then(function() { return map.parse(); }).then(function() {
   fields(function(field, sid) { staged[sid + '.' + field.option] = field.formvalue(sid); });
   return map.data.save();
  }).then(function() {
   Object.keys(staged).forEach(function(key) { if (snapshot.fields[key]) snapshot.fields[key].staged = staged[key]; });
   lastStaged = staged; write(page, snapshot); lastError = '';
  }).finally(function() { map._sbgDraftStage=false; release(); });
 }, function(error) { if (explicit) report(error); });
 function flush(strict) {
  if (map.readonly) return Promise.resolve();
  capture(); explicit = strict !== false; saves.mark();
  return saves.flush().finally(function() { explicit = false; });
 }
 // Native fields cache their initial cfgvalue. During parsing compare with
 // the acknowledged RAM draft, so a revert is saved without rewriting every
 // unchanged field on every keystroke. Rendering retains native UCI values.
 map.parse = function() {
  var args = arguments; parsing = true;
  return Promise.resolve().then(function() { return parseOriginal.apply(map, args); }).finally(function() { parsing = false; });
 };
 // Inject the local value only into initial rendering.
 fields(function(field, sid) {
  if (field._sbgDraftWrapped) return;
  field._sbgDraftWrapped = true;
  var cfgvalue = field.cfgvalue;
  field.cfgvalue = function(section) {
   var key = section + '.' + this.option;
   if (parsing && Object.prototype.hasOwnProperty.call(lastStaged, key)) return lastStaged[key];
   return cfgvalue.apply(this, arguments);
  };
  var render = field.renderWidget;
  field.renderWidget = function(section, index, value) {
   var args = Array.prototype.slice.call(arguments), stored = snapshot.fields[section + '.' + this.option];
   if (!root && stored) {
    this._sbgMigrateDraft?.(stored,section,value,snapshot.fields);
    if (JSON.stringify(value) === JSON.stringify(stored.base) || JSON.stringify(value) === JSON.stringify(stored.staged)) {
     args[2] = stored.value;
     // Older drafts have no edit marker. Preserve real edits, while an
     // unchanged rendered default is still only a read-only visit.
     if (legacySnapshot && comparable(stored.value) !== comparable(stored.base == null ? this.default : stored.base)) snapshot.dirty = true;
    }
    else {
     var key=section+'.'+this.option;
     if (snapshot.dirty && comparable(stored.value)!==comparable(value) &&
         comparable(stored.value)!==comparable(stored.base))
      conflicts[key]={value:stored.value,base:value,schema:stored.schema};
     delete snapshot.fields[key];
    }
   }
   return render.apply(this, args);
  };
 });
 map.save = function() {
  var args = arguments;
  if (saveFlight) return saveFlight;
  var recover = isolated && map.data.adoptSession;
  // The native save parses the form and runs its structural callback before
  // persisting. An expired session must replay the whole action just once.
  if (recover) capture();
  saveFlight = (recover ? saves.quiesce() : flush()).then(function() {
   saving = true;
   if (recover) map.data.recoverExpiredRouteSave = {
    state: structuredClone(map.data.state), loaded: Object.assign({}, map.data.loaded)
   };
   var release = freeze('input,select,textarea,button');
   return Promise.resolve().then(function() { return saveOriginal.apply(map, args); }).then(function(node) {
    saves.discard(); lastStaged = {};
    if (!isolated) clearSnapshot();
    else {
     saving = false;
     capture(true);
    }
    return node;
   }).finally(function() {
    if (recover) delete map.data.recoverExpiredRouteSave;
    saving = false;
    release();
   });
  }).finally(function() { saveFlight = null; });
  return saveFlight;
 };
 function clearSnapshot() {
  snapshot = { fields: {}, dirty: false };
  write(page, null);
 }
 var applyOriginal = ui.changes.apply;
 function apply() {
  var args = arguments;
  return Promise.resolve(saveFlight).then(flush).then(function() { return applyOriginal.apply(ui.changes, args); });
 }
 if (!isolated) ui.changes.apply = apply;
 var revertOriginal = ui.changes.revert;
 function revertChanges() {
  var args = arguments;
  // A pending draft write must finish before rpcd discards the changes.
  return quiesce().then(function() {
   return revertOriginal.apply(ui.changes, args);
  });
 }
 function quiesce() {
  return Promise.resolve(saveFlight).catch(function() {}).then(saves.quiesce);
 }
 if (!isolated) ui.changes.revert = revertChanges;
 function navigate(event) {
  var link = event.target.closest && event.target.closest('a[href]');
  if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || link.target || link.hasAttribute('download')) return;
  var url = new URL(link.href, window.location.href);
  if (url.origin !== window.location.origin || url.pathname === window.location.pathname || (!saveFlight && !saves.pending())) return;
  event.preventDefault();
  // Incomplete forms remain in sessionStorage. Navigation must never trap
  // the user on an editor; only Save/Apply requires a valid complete form.
  beforeLeave().catch(function() {}).then(function() { window.location.assign(url.href); });
 }
 function leave(event) {
  try { capture(); } catch (error) { report(error); }
  if (!event?.persisted) saves.dispose();
 }
 function revert() {
  saves.discard(); saves.dispose();
  // LuCI reloads after reverting. The pagehide handler must not capture the
  // superseded values still present in the old DOM during that navigation.
  root = null;
  snapshot = { fields: {}, dirty: false };
  write(page, null);
  write(conflictPage, null);
  if (previous) { write(previousPage, null); previous = null; }
 }
 function beforeLeave() {
  return Promise.resolve(saveFlight).catch(function() {}).then(function() {
   if (saves.pending()) return flush(false).catch(function() {});
   capture();
  });
 }
 document.addEventListener('click', navigate);
 if (!isolated) document.addEventListener('uci-reverted', revert);
 window.addEventListener('pagehide', leave);
 return {
  bind: function(node) {
   root = node;
   if (remount && Object.keys(conflicts).length) {
    try {
     write(conflictPage, conflicts);
     conflictNotice=E('div',{},[
      E('p',{},_('Route settings changed in another tab. Your conflicting draft is available to restore.')),
      E('button',{type:'button','class':'btn cbi-button',click:function(event) {
       var button=event.currentTarget;
       button.disabled=true;
       return quiesce().then(function() {
        if (!root) return;
        capture();
        write(page,{fields:Object.assign({},snapshot.fields,conflicts),dirty:true});
        write(conflictPage,null);
        root=null;
        saves.dispose();
        remount();
       }).catch(report).finally(function() { button.disabled=false; });
      }},_('Restore route draft')),
      ' ',
      E('button',{type:'button','class':'btn cbi-button',click:function() {
       write(conflictPage,null);
       conflicts={};
       conflictNotice.closest('.alert-message')?.remove();
      }},_('Keep saved changes'))
     ]);
     ui.addNotification(null,conflictNotice,'warning');
    } catch (error) { report(error); }
   }
   function changed(event) {
    if (!root || saving || map.readonly || event?.target?.closest?.('[data-sbg-independent]')) return;
    try { snapshot.dirty = true; capture(); saves.mark(); } catch (error) { report(error); }
   }
   ['input', 'change', 'widget-change'].forEach(function(type) { node.addEventListener(type, changed); });
   // Restored invalid values remain local and visible until corrected.
   if (snapshot.dirty && Object.keys(snapshot.fields).length) saves.mark();
   return node;
  },
  flush: flush,
  clearSnapshot: clearSnapshot,
  beforeLeave: beforeLeave,
  quiesce: quiesce,
  saving: function() { return !!saveFlight; },
  discard: revert,
  dispose: function(skipCapture) {
   if (skipCapture) saves.dispose();
   else leave();
   root=null;
   conflictNotice?.closest('.alert-message')?.remove();
   document.removeEventListener('click', navigate);
   document.removeEventListener('uci-reverted', revert);
   window.removeEventListener('pagehide', leave);
   if (ui.changes.apply === apply) ui.changes.apply = applyOriginal;
   if (ui.changes.revert === revertChanges) ui.changes.revert = revertOriginal;
  }
 };
}
function parseRenderedRows(section, anchor) {
 // LuCI treats absent widgets as inactive and unsets their values. A session
 // refresh can load committed rows whose controls do not belong to this form.
 return Promise.all(section.cfgsections().filter(function(sid) { return anchor.getUIElement(sid); }).flatMap(function(sid) {
  return section.children.map(function(field) { return field.parse(sid); });
 }));
}
return baseclass.extend({ read: read, write: write, renewSession:renewSession, readRouteSession: readRouteSession, writeRouteSession: writeRouteSession, routeRevision: routeRevision,
 discardRouting: discardRouting, hasRoutingDrafts: hasRoutingDrafts, queue: queue, attach: attach, remember: remember, parseRenderedRows:parseRenderedRows });
