'use strict';
'require baseclass';
'require fs';
'require uci';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.name_filter as nameFilter';
'require view.resproxy.entity_names as entityNames';

var E = safeDOM.create;

function deferredInventory() {
 var inventory = {}, request;
 inventory.invalidate = function() { request = null; };
 inventory.load = function() {
  if (request) return request;
  var pending = fs.read_direct('/var/run/resproxy/location-inventory-v2.json', 'json').catch(function() {
   return fs.exec_direct('/usr/libexec/resproxy-locations', [], 'json');
  }).then(function(data) {
   if (request !== pending) return inventory.load();
   return Object.assign(inventory, {nodes:data.nodes || [], locations:data.locations || [], regions:data.regions || {}});
  }, function(error) {
   if (request !== pending) return inventory.load();
   request = null;
   throw error;
  });
  return request = pending;
 };
 return inventory;
}

function whenInventoryVisible(inventory, renderPicker) {
 if (!inventory.load || inventory.nodes) return renderPicker();
 var message = E('p', { role:'status' }, _('Loading…')), loading;
 var retry = E('button', { type:'button', 'class':'cbi-button', hidden:'', click:load }, _('Refresh'));
 var content = E('div', { 'class':'sbg-location-picker' }, [message,retry]);
 function load() {
  if (loading) return loading;
  message.textContent = _('Loading…');
  retry.hidden = true;
  loading = inventory.load().then(function() { if (content.isConnected) content.replaceWith(renderPicker()); }).catch(function() {
   message.textContent = _('Catalog read failed.');
   retry.hidden = false;
  }).finally(function() { loading = null; });
  return loading;
 }
 var observer = new IntersectionObserver(function(entries) {
  if (!content.isConnected) { observer.disconnect(); return; }
  if (!entries.some(function(entry) { return entry.isIntersecting; })) return;
  observer.disconnect();
  load();
 });
 observer.observe(content);
 content.addEventListener('sbg-load-inventory', function() { observer.disconnect(); load(); });
 return content;
}

function list(value) { return Array.isArray(value) ? value.slice() : (value ? String(value).trim().split(/\s+/) : []); }
function name(value) { return String(value || '').toLowerCase().trim().replace(/[\uFE0E\uFE0F]/g, ''); }
function city(value) { return String(value || '').trim().replace(/\s+/g, ' ').replace(/^[^\p{L}\p{N}]+/u, '').toLowerCase(); }
function nodeLabel(node, sourceTitle) {
 var title = String(node.label || ''), protocol = String(node.protocol || '').toLowerCase();
 var mentioned = protocol === 'hysteria2' ? /(?:^|[^a-z0-9])(?:hysteria[\s_-]*2|hy[\s_-]*2)(?:$|[^a-z0-9])/i.test(title) :
  name(title).split(/[^a-z0-9]+/).indexOf(protocol) >= 0;
 var parts = [title, sourceTitle || node.subscription];
 if (protocol && !mentioned) parts.push(protocol === 'hysteria2' ? 'Hysteria 2' : protocol.toUpperCase());
 if (node.transport === 'xdrive' && name(title).split(/[^a-z0-9]+/).indexOf('xdrive') < 0) parts.push('XDRIVE');
 return parts.filter(Boolean).join(' · ');
}
function matches(token, node, regions) {
 var split = token.indexOf(':'), kind = token.slice(0, split), value = token.slice(split + 1);
 if (kind === 'all') return value === '*';
 if (kind === 'country') return node.country === value;
 if (kind === 'subscription') return node.subscription === decodeURIComponent(value);
 if (kind === 'location') return node.value.slice(9).indexOf(value) === 0;
 if (kind === 'city') {
  var colon = value.indexOf(':');
  return (value.slice(0, colon) === '*' || value.slice(0, colon) === node.country) && city(decodeURIComponent(value.slice(colon + 1))) === city(node.city);
 }
 if (kind === 'region') {
  if (value !== 'other') return !!((regions[value] || {})[node.country]);
  return !Object.keys(regions).some(function(key) { return !!regions[key][node.country]; });
 }
 return false;
}
function eligible(state, node, parsed, managedSource) {
 if (managedSource && state.source !== '*' && state.source !== node.subscription) return false;
 if (state.kind !== 'filter') return true;
 if (state.source !== '*' && state.source !== node.subscription) return false;
 if (state.countries.length && state.countries.indexOf(node.country) < 0) return false;
 if (state.protocols.length && state.protocols.indexOf(node.protocol) < 0 &&
     (node.transport !== 'xdrive' || state.protocols.indexOf('xdrive') < 0)) return false;
 parsed = parsed || { include:nameFilter.parse(state.include), exclude:nameFilter.parse(state.exclude) };
 return !parsed.include.error && !parsed.exclude.error && nameFilter.matches(node.label, parsed.include, true) &&
  !nameFilter.matches(node.label, parsed.exclude, false);
}
function candidates(state, inventory, managedSource) {
 var claimed = {}, result = [];
 var parsed = { include:nameFilter.parse(state.include), exclude:nameFilter.parse(state.exclude) };
 var order = state.kind === 'filter' ? ['all:*'] : state.order;
 order.forEach(function(token) {
  inventory.nodes.forEach(function(node) {
   if (!claimed[node.id] && matches(token, node, inventory.regions) && eligible(state, node, parsed, managedSource)) {
    claimed[node.id] = true; result.push(node);
   }
  });
 });
 return result;
}
function configuredSourceNames(data) {
 var config=data || uci;
 var allSourceNames=entityNames.labels('subscription',config), sourceNames=Object.create(null);
 var configuredSources=config.sections('resproxy','subscription');
 configuredSources.forEach(function(source) { if(source.id) sourceNames[source.id]=allSourceNames[source.id]; });
 // The older single-source setting is a fallback only when no modern source
 // exists, matching the backend's source-selection contract.
 if(!configuredSources.length && config.get('resproxy','main','subscription_url')) {
  var legacyID=config.get('resproxy','main','provider_id') || 'primary';sourceNames[legacyID]=allSourceNames[legacyID];
 }
 return sourceNames;
}
function countCandidates(state, inventory, source, data) {
 var configured=configuredSourceNames(data);
 var nodes=(inventory?.nodes || []).filter(function(node) { return Object.hasOwn(configured,node.subscription); });
 state=state || {kind:'filter',countries:[],protocols:[],include:'',exclude:''};
 return candidates(Object.assign({},state,{source:source || '*'}),{nodes:nodes,regions:inventory?.regions || {}},true).length;
}
function hasCandidates(state, inventory, source, data) {
 return countCandidates(state,inventory,source,data)>0;
}
function picker(state, inventory, selectionMode, onChange, managedSource, data, manualOnly) {
 var config=data || uci;
 var sourceNames = configuredSourceNames(config);
 function sourceTitle(id) { return sourceNames[id] || _('Unavailable subscription'); }
 var regions = inventory.regions || {}, nodes = (inventory.nodes || []).filter(function(node) {
  return Object.prototype.hasOwnProperty.call(sourceNames,node.subscription);
 }), locations = inventory.locations || [];
 inventory = { regions: regions, nodes: nodes, locations: locations };
 var regionTitles = { europe:_('Europe'), asia:_('Asia'), america:_('Americas'), africa:_('Africa'), oceania:_('Oceania'), other:_('Other regions') };
 var regionOrder = ['europe', 'asia', 'america', 'africa', 'oceania', 'other'];
 function countryRegion(code) { return regionOrder.find(function(key) { return key !== 'other' && (regions[key] || {})[code]; }) || 'other'; }
 function groupedCountries(codes) {
  return regionOrder.map(function(key) { return { key:key, countries:codes.filter(function(code) { return countryRegion(code) === key; }).sort(function(a, b) { return countryLabel(a).localeCompare(countryLabel(b), languages); }) }; }).filter(function(group) { return group.countries.length; });
 }
 var languages = (document.documentElement.lang || 'en').replace(/_/g, '-');
 var displayNames = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames([languages], { type: 'region' }) : null;
 function countryLabel(code) { return code ? (displayNames ? displayNames.of(code) : code) + ' (' + code + ')' : _('Without country'); }
 var sourceIDs = [];
 nodes.forEach(function(node) { if (sourceIDs.indexOf(node.subscription) < 0) sourceIDs.push(node.subscription); });
 config.sections('resproxy', 'subscription').forEach(function(source) { if (source.id && sourceIDs.indexOf(source.id) < 0) sourceIDs.push(source.id); });
 if (state.source !== '*' && sourceIDs.indexOf(state.source) < 0) sourceIDs.push(state.source);
 var countries = Array.from(new Set(nodes.map(function(node) { return node.country; }).filter(Boolean))).sort();
 state.countries.forEach(function(code) { if (countries.indexOf(code) < 0) countries.push(code); });
 var root = E('div', { 'class': 'sbg-location-picker', 'data-kind':state.kind });
 var browser = E('div', { 'class': 'sbg-location-browser' });
 var chosen = E('div', { 'class': 'sbg-location-chosen' });
 var preview = E('div', { 'class': 'sbg-location-preview', 'aria-live': 'polite' });
 var search = E('input', { type: 'search', placeholder: _('Country, city or node name'), 'aria-label': _('Find in list') });
 var query = '', queryFilter = nameFilter.parse(''), expanded = {};
 root.addEventListener('sbg-selection-mode', function(event) { selectionMode = event.detail; renderChosen(); });
 root.addEventListener('sbg-selection-source', function(event) {
  if (state.source === event.detail) return;
  state.source = event.detail;
  refresh();
 });
 function sync() {
  if (onChange) {
   onChange(state);
   root.dispatchEvent(new CustomEvent('widget-change', { bubbles: true }));
  }
  renderChosen(); renderPreview();
  if (!manualOnly) renderFilterSummaries();
 }
 function refresh(token) {
  var scrollTop = browser.scrollTop;
  Array.prototype.forEach.call(browser.querySelectorAll('details'), function(detail) { expanded[detail.dataset.group] = detail.open; });
  renderBrowser(); sync();
  browser.scrollTop = scrollTop;
  if (token) Array.prototype.some.call(browser.querySelectorAll('input[type=checkbox]'), function(input) {
   if (input.value === token) { input.focus({preventScroll:true}); return true; } return false;
  });
 }
 function label(token) {
  if (token.indexOf('country:') === 0) return countryLabel(token.slice(8));
  if (token.indexOf('region:') === 0) return regionTitles[token.slice(7)] || token;
  if (token.indexOf('subscription:') === 0) return _('Subscription: %s').format(sourceTitle(decodeURIComponent(token.slice(13))));
  var place = locations.find(function(item) { return item.value === token; });
  if (place) return countryLabel(place.country) + ' / ' + place.city;
  var node = nodes.find(function(item) { return matches(token, item, regions); });
  return node ? nodeLabel(node,sourceTitle(node.subscription)) : _('Unavailable selection');
 }
 function button(text, title, action, disabled) {
  return E('button', { type: 'button', 'class': 'cbi-button', 'aria-label': title, disabled: disabled ? '' : null, click: action }, text);
 }
 function renderChosen() {
  chosen.replaceChildren();
  chosen.hidden = state.kind !== 'manual';
  if (chosen.hidden) return;
  chosen.appendChild(E('strong', {}, selectionMode === 'priority' ? _('Selected — top to bottom') : _('Selected')));
  if (!state.order.length) chosen.appendChild(E('p', {}, _('Nothing selected. Choose countries, cities or nodes below.')));
  var rows = E('ol');
  state.order.forEach(function(token, index) {
   var title = label(token);
   var actions = [];
   if (selectionMode === 'priority') actions.push(
    button('↑', _('Move up: %s').format(title), function() { state.order.splice(index, 1); state.order.splice(index - 1, 0, token); refresh(); }, index === 0),
    button('↓', _('Move down: %s').format(title), function() { state.order.splice(index, 1); state.order.splice(index + 1, 0, token); refresh(); }, index === state.order.length - 1)
   );
   actions.push(button('×', _('Remove: %s').format(title), function() { state.order.splice(index, 1); refresh(); }));
   rows.appendChild(E('li', {}, [E('span', {}, title), E('span', { 'class':'sbg-location-actions' }, actions)]));
  });
  chosen.appendChild(rows);
 }
 var previewQuery = '', previewOpen = false;
 function renderPreview() {
  var found = candidates(state, inventory, managedSource);
  preview.replaceChildren(E('strong', {}, _('Matching nodes: %d').format(found.length)));
  if (!found.length) {
   preview.appendChild(E('p', {}, _('No matching nodes. This list will not use another location automatically.'))); return;
  }
  function table() {
   var lookup = E('input', { type:'search', value:previewQuery, placeholder:_('Find a node'), 'aria-label':_('Find a node') });
   var count=E('p',{'class':'sbg-muted',role:'status',hidden:''});
   var body = E('tbody'), scroll = E('div', { 'class':'sbg-matching-scroll', tabindex:'0', 'aria-label':_('Matching nodes') },
    E('table', { 'class':'sbg-matching-table' }, [
     E('thead', {}, E('tr', {}, [_('Node'), _('Subscription'), _('Protocol')].map(function(title) { return E('th', { scope:'col' }, title); }))), body
    ]));
   function rows() {
    var query = nameFilter.parse(lookup.value);
    body.replaceChildren();
    var matching=found.filter(function(node) {
     return nameFilter.matches(node.label, query, true, [sourceTitle(node.subscription), node.protocol].join(' '));
    });
    for (var node of matching.slice(0,50)) {
     body.appendChild(E('tr', { 'data-node-id':node.id }, [E('td', {dir:'auto'}, node.label), E('td', {dir:'auto'}, sourceTitle(node.subscription)),
      E('td', {}, node.protocol === 'hysteria2' ? 'Hysteria 2' : String(node.protocol || '').toUpperCase())]));
    }
    count.hidden=matching.length<=50;
    count.textContent=count.hidden ? '' : _('Showing %d of %d nodes').format(50,matching.length);
    if (!body.children.length) body.appendChild(E('tr', {}, E('td', { colspan:'3' }, _('No matching nodes.'))));
    scroll.scrollTop = 0;
   }
   lookup.addEventListener('input', function() { previewQuery = lookup.value; rows(); });
   rows(); return E('div', { 'class':'sbg-matching-list' }, [lookup,count,scroll]);
  }
  if (state.kind === 'filter') preview.appendChild(table());
  else {
   var detail = E('details', { open:previewOpen ? '' : null }, [E('summary', {}, _('View matching nodes'))]);
   function populate() { if (detail.open && detail.children.length === 1) detail.appendChild(table()); }
   detail.addEventListener('toggle', function() { previewOpen = detail.open; populate(); });
   populate(); preview.appendChild(detail);
  }
 }
 function checkbox(token, title, members, group) {
  var selected = state.order.indexOf(token) >= 0;
  var parent = !selected && state.order.some(function(other) { return members.length && members.every(function(node) { return matches(other, node, regions); }); });
  var input = E('input', { type: 'checkbox', value: token, checked: selected || parent ? '' : null, disabled: parent ? '' : null, 'aria-label': title });
  var matched = selected || parent ? members.length : members.filter(function(node) {
   return state.order.some(function(other) { return matches(other, node, regions); });
  }).length;
  input.indeterminate = !selected && !parent && matched > 0;
  if (input.indeterminate) {
   title += ' (' + _('%d of %d').format(matched, members.length) + ')';
   input.setAttribute('aria-label', title);
  } else if (group) {
   title += ' (' + members.length + ')';
   input.setAttribute('aria-label', title);
  }
  input.addEventListener('click', function(event) { event.stopPropagation(); });
  input.addEventListener('change', function() {
   if (input.checked) {
    var memberIDs = new Set(members.map(function(member) { return member.id; }));
    state.order = state.order.filter(function(other) {
     var otherMembers = nodes.filter(function(node) { return matches(other, node, regions); });
     return !otherMembers.length || !otherMembers.every(function(node) { return memberIDs.has(node.id); });
    });
    state.order.push(token);
   } else state.order = state.order.filter(function(value) { return value !== token; });
   refresh(token);
  });
  return E('label', {}, [input, E('span', {}, title)]);
 }
 function detail(key, title, children) {
  var disclosure = E('details', { 'data-group': key, open: expanded[key] || query ? '' : null }, E('summary', {}, title));
  function populate() {
   if (disclosure.open && disclosure.childElementCount === 1) disclosure.append(...children());
  }
  disclosure.addEventListener('toggle', function() { if (!query) expanded[key] = disclosure.open; populate(); });
  populate();
  return disclosure;
 }
 function visible(node) { return nameFilter.matches(node.label, queryFilter, true, [node.country, countryLabel(node.country), regionTitles[countryRegion(node.country)], node.city, sourceTitle(node.subscription)].join(' ')); }
 function nodeOption(node) { return checkbox(node.value, nodeLabel(node,sourceTitle(node.subscription)), [node]); }
 function renderBrowser() {
  browser.replaceChildren(); browser.hidden = state.kind !== 'manual'; search.parentNode.hidden = browser.hidden; view.parentNode.hidden = browser.hidden;
  if (browser.hidden) return;
  var scope = managedSource && state.source !== '*';
  var visibleNodes = scope ? nodes.filter(function(node) { return node.subscription === state.source; }) : nodes;
  if (state.view === 'subscription') {
   sourceIDs.forEach(function(source) {
    if (scope && source !== state.source) return;
    var members = visibleNodes.filter(function(node) { return node.subscription === source; });
    var shown = members.filter(visible);
    if (shown.length || managedSource && !query && Object.hasOwn(sourceNames,source)) {
     var group = checkbox('subscription:' + encodeURIComponent(source), sourceTitle(source), members, true);
     browser.appendChild(shown.length ? detail('source:' + source, group, function() { return shown.map(nodeOption); }) : group);
    }
   });
  } else {
   var codes = Array.from(new Set(visibleNodes.map(function(node) { return node.country; })));
   groupedCountries(codes).forEach(function(group) {
    var regionMembers = visibleNodes.filter(function(node) { return countryRegion(node.country) === group.key; });
    var countryRows = [];
    group.countries.forEach(function(country) {
     var members = regionMembers.filter(function(node) { return node.country === country; });
     var shown = members.filter(visible);
     if (!shown.length) return;
     countryRows.push(detail('country:' + country, country ? checkbox('country:' + country, countryLabel(country), members, true) : countryLabel(''), function() {
      var memberTowns = new Map(), shownTowns = new Map();
      function addTown(index, node) {
       if (!index.has(node.city)) index.set(node.city, []);
       index.get(node.city).push(node);
      }
      members.forEach(function(node) { addTown(memberTowns, node); });
      shown.forEach(function(node) { addTown(shownTowns, node); });
      return Array.from(shownTowns.keys()).sort().flatMap(function(town) {
       var townNodes = memberTowns.get(town);
       var location = locations.find(function(item) { return item.country === country && item.city === town; });
       var children = function() { return shownTowns.get(town).map(nodeOption); };
       return town && location ? [detail('city:' + location.value, checkbox(location.value, town, townNodes, true), children)] : children();
      });
     }));
    });
    if (countryRows.length) browser.appendChild(detail('region:' + group.key,
     checkbox('region:' + group.key, regionTitles[group.key], regionMembers, true), function() { return countryRows; }));
   });
  }
  if (!visibleNodes.length && !browser.childElementCount)
   browser.appendChild(E('p', {}, _('No subscription nodes loaded. Add or update a subscription first.')));
 }
 function control(title, node, hint) { return E('label', { 'class': 'sbg-location-control' }, [E('span', {}, title), node].concat(hint ? [E('small', {}, hint)] : [])); }
 function select(title, choices, current, change) {
  var input = E('select', { 'aria-label': title }, choices.map(function(item) { return E('option', { value: item[0], selected: item[0] === current ? '' : null }, item[1]); }));
  input.addEventListener('change', function() { change(input.value); refresh(); }); return input;
 }
 var view = select(_('Display order'), [['countries', _('By country')], ['subscription', managedSource ? _('Subscriptions') : _('As in subscription')]], state.view, function(value) { state.view = value; });
 var toolbar = E('div', { 'class': 'sbg-location-toolbar' });
 if (!manualOnly) {
  var kind = select(_('Node selection'), [['manual', _('Choose locations')], ['filter', _('By filter')]], state.kind, function(value) { state.kind = value; root.dataset.kind = value; filterBox.hidden = value !== 'filter'; });
  toolbar.appendChild(control(_('Node selection'), kind));
 }
 toolbar.append(control(_('Display order'), view), control(_('Find in list'), search));
 root.appendChild(toolbar);
 root.appendChild(chosen);
 root.appendChild(browser);
 search.addEventListener('input', function() { query = name(search.value); queryFilter = nameFilter.parse(search.value); renderBrowser(); });
 if (manualOnly) {
  root.appendChild(preview);
  renderChosen(); renderBrowser(); renderPreview();
  return root;
 }
 var filterBox = E('div', { 'class': 'sbg-location-filter', hidden: state.kind !== 'filter' ? '' : null });
 var filterPrimary = E('div', { 'class':'sbg-location-filter-primary' });
 if (managedSource) filterPrimary.classList.add('sbg-location-filter-managed');
 else filterPrimary.appendChild(E('fieldset', { 'class':'sbg-location-filter-section' }, [E('legend', {}, _('Subscription')),
  select(_('Filter subscription'), [['*', _('All subscriptions')]].concat(sourceIDs.map(function(id) { return [id, sourceTitle(id)]; })), state.source, function(value) { state.source = value; })]));
 filterBox.appendChild(filterPrimary);
 function checkList(choices, key) {
  return E('div', { 'class':'sbg-location-checks' }, choices.map(function(choice) {
   var input = E('input', { type:'checkbox', value:choice[0], 'aria-label':choice[1], checked:state[key].indexOf(choice[0]) >= 0 ? '' : null });
   input.addEventListener('change', function() { state[key] = state[key].filter(function(value) { return value !== choice[0]; }); if (input.checked) state[key].push(choice[0]); sync(); });
   return E('label', {}, [input, E('span', {}, choice[1])]);
  }));
 }
 var filterSummaries = [], regionFilters = [];
 function renderFilterSummaries() {
  regionFilters.forEach(function(group) {
   var selected = group.countries.filter(function(code) { return state.countries.indexOf(code) >= 0; }).length;
   group.input.checked = selected === group.countries.length;
   group.input.indeterminate = selected > 0 && selected < group.countries.length;
   group.content.querySelectorAll('input[type=checkbox]').forEach(function(input) { input.checked = state.countries.indexOf(input.value) >= 0; });
  });
  filterSummaries.forEach(function(item) {
   var values = state[item.key].map(item.label);
   item.summary.textContent = !values.length ? item.all : values.length <= 2 ? values.join(', ') : _('Selected: %d').format(values.length);
   item.summary.title = item.summary.textContent;
   item.reset.hidden = !values.length;
  });
 }
 function filterSection(title, all, key, label, content) {
  var summary = E('summary');
  var reset = button(all, all, function() {
   state[key] = [];
   Array.prototype.forEach.call(content.querySelectorAll('input[type=checkbox]'), function(input) { input.checked = false; });
   sync();
  });
  filterSummaries.push({ key:key, label:label, all:all, summary:summary, reset:reset });
  var detail = E('details', { 'class':'sbg-location-filter-options' }, [summary,
   E('div', { 'class':'sbg-filter-dropdown' }, [reset, content])]);
  detail.addEventListener('toggle', function() {
   if (detail.open) filterPrimary.querySelectorAll('details').forEach(function(other) { if (other !== detail) other.open = false; });
  });
  detail.addEventListener('keydown', function(event) { if (event.key === 'Escape') { detail.open = false; summary.focus(); } });
  root.addEventListener('click', function(event) { if (!detail.contains(event.target)) detail.open = false; });
  root.addEventListener('focusin', function(event) { if (!detail.contains(event.target)) detail.open = false; });
  return E('fieldset', { 'class':'sbg-location-filter-section' }, [E('legend', {}, title), detail]);
 }
 var countrySearch = E('input', { type:'search', placeholder:_('Find a country'), 'aria-label':_('Find a country') });
 var countryList = E('div', { 'class':'sbg-country-list' });
 groupedCountries(countries).forEach(function(group) {
  var input = E('input', { type:'checkbox', 'aria-label':regionTitles[group.key] });
  var content = checkList(group.countries.map(function(code) { return [code, countryLabel(code)]; }), 'countries');
  regionFilters.push({ countries:group.countries, input:input, content:content });
  input.addEventListener('change', function() {
   state.countries = state.countries.filter(function(code) { return group.countries.indexOf(code) < 0; });
   if (input.checked) state.countries = state.countries.concat(group.countries);
   sync();
  });
  countryList.appendChild(E('section', {}, [E('label', { 'class':'sbg-country-region' }, [input, E('strong', {}, regionTitles[group.key])]), content]));
 });
 countrySearch.addEventListener('input', function() {
  var query = name(countrySearch.value);
  countryList.querySelectorAll('section').forEach(function(group) {
   var shown = 0, regionMatch = name(group.querySelector('.sbg-country-region').textContent).indexOf(query) >= 0;
   group.querySelectorAll('.sbg-location-checks label').forEach(function(label) {
    label.hidden = query && !regionMatch && name(label.textContent).indexOf(query) < 0;
    if (!label.hidden) shown++;
   });
   group.hidden = !shown;
  });
 });
 var countryFilters = E('div', { 'class':'sbg-country-picker' }, [countrySearch, countryList]);
 filterPrimary.appendChild(filterSection(_('Countries'), _('All countries'), 'countries', countryLabel, countryFilters));
 var protocolKeys = new Set(state.protocols);
 nodes.forEach(function(node) {
  if (node.protocol) protocolKeys.add(node.protocol);
  if (node.transport === 'xdrive') protocolKeys.add('xdrive');
 });
 var protocolChoices = Array.from(protocolKeys).sort().map(function(protocol) { return [protocol, protocol === 'hysteria2' ? 'Hysteria 2' : protocol.toUpperCase()]; });
 filterPrimary.appendChild(filterSection(_('Protocols'), _('All protocols'), 'protocols', function(value) {
  var choice = protocolChoices.find(function(item) { return item[0] === value; }); return choice ? choice[1] : value;
 }, checkList(protocolChoices, 'protocols')));
 [['include', _('Include names'), _('Any comma-separated fragment may match. Double quotes require the full name: Sweden, "Amsterdam Premium 01".')], ['exclude', _('Exclude names'), _('Same syntax as inclusion. Any match excludes the node, even if it matches inclusion.')]].forEach(function(item) {
  var input = E('input', { type: 'text', maxlength: 512, value: state[item[0]], 'aria-label': item[1] });
  input.addEventListener('input', function() { state[item[0]] = input.value; sync(); });
  filterBox.appendChild(control(item[1], input, item[2]));
 });
 filterBox.appendChild(E('p', {}, _('Filter membership is recalculated when subscriptions update. Matching nodes keep their subscription order.')));
 root.appendChild(filterBox);
 root.appendChild(preview);
 renderChosen(); renderBrowser(); renderPreview(); renderFilterSummaries();
 return root;
}
function selectionError(state) {
 return state.kind === 'manual' && !state.order.length ? _('Select at least one country, city or node, or configure a filter.') :
  state.kind === 'filter' ? nameFilter.errorMessage(nameFilter.parse(state.include).error || nameFilter.parse(state.exclude).error) : '';
}
var selectionFields=['selection_order','selection_view','selection_countries','selection_protocols','selection_include','selection_exclude'];
function readSelection(section, data, prefix) {
 var config=data || uci, backup=prefix==='backup_';
 function read(key) { return config.get('resproxy',section,(prefix || '')+key); }
 var order=list(read('selection_order'));
 return {order:order.filter(function(value) { return value!=='all:*'; }),
  kind:order.includes('all:*') || backup && !order.length ? 'filter' : 'manual',
  view:read('selection_view') || (Object.keys(configuredSourceNames(config)).length>1 ? 'subscription' : 'countries'),
  source:backup ? '*' : read('selection_source') || '*', countries:list(read('selection_countries')),
  protocols:list(read('selection_protocols')), include:read('selection_include') || '', exclude:read('selection_exclude') || ''};
}
function writeSelection(section, state, managedSource, data, prefix) {
 var config=data || uci;
 prefix=prefix || '';
 var filtered = state.kind === 'filter';
 config.set('resproxy', section, prefix+'selection_order', filtered ? ['all:*'] : state.order);
 config.set('resproxy', section, prefix+'selection_view', state.view);
 var fields = { selection_countries: filtered ? state.countries : [],
  selection_protocols: filtered ? state.protocols : [], selection_include: filtered ? state.include.trim() : '', selection_exclude: filtered ? state.exclude.trim() : '' };
 if (!managedSource) fields.selection_source = filtered ? state.source : '';
 Object.keys(fields).forEach(function(key) { if (fields[key].length) config.set('resproxy', section, prefix+key, fields[key]); else config.unset('resproxy', section, prefix+key); });
}
return baseclass.extend({ deferredInventory:deferredInventory, whenInventoryVisible:whenInventoryVisible, configuredSourceNames: configuredSourceNames, hasCandidates:hasCandidates, countCandidates:countCandidates, matches:matches, nodeLabel: nodeLabel, picker: picker, selectionError: selectionError, selectionFields:selectionFields, readSelection:readSelection, writeSelection:writeSelection });
