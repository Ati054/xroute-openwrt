'use strict';
'require baseclass';
'require view.resproxy.drafts as Drafts';
'require form';
'require view.resproxy.interval as IntervalValue';
'require fs';
'require ui';
'require validation';
'require request';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.unicode_text as unicodeText';
'require view.resproxy.entity_names as entityNames';

var E = safeDOM.create;

function values(value) {
	if (!value)
		return [];
	return Array.isArray(value) ? value.slice() : String(value).trim().split(/\s+/);
}

// Fixed choices stay visible as checkboxes, including on LuCI versions whose
// MultiValue widget always renders a dropdown.
var CheckboxList = form.MultiValue.extend({
 renderWidget: function(section, index, cfgvalue) {
  var selected = values(cfgvalue), field = this;
  return E('div', { id: this.cbid(section), style: 'display:flex;flex-wrap:wrap;gap:.5rem 1rem' }, this.keylist.map(function(key, i) {
   return E('label', { style: 'display:flex;align-items:center;gap:.35rem;cursor:pointer' }, [
    E('input', { type: 'checkbox', value: key, checked: selected.indexOf(key) >= 0 ? '' : null,
     disabled: field.map.readonly ? '' : null,
     change: function(event) { event.currentTarget.parentElement.parentElement.dispatchEvent(new CustomEvent('widget-change', { bubbles: true })); }
    }), E('span', {}, field.vallist[i])
   ]);
  }));
 },
 formvalue: function(section) {
  var node = this.map.findElement('id', this.cbid(section));
  return node ? Array.prototype.map.call(node.querySelectorAll('input:checked'), function(input) { return input.value; }) : null;
 }
});

var countries = { ww: _('Services'), ru: _('Russia (RU)'), cn: _('China (CN)'), ir: _('Iran (IR)') };
var metaComponents = ['pack:whatsapp', 'pack:instagram', 'pack:facebook', 'pack:threads'];

// UI sections combine the reviewed source categories without changing their IDs.
var categorySections = {
 ru: [
  { id: 'government', name: _('Government services'), packs: ['ru-government'] },
  { id: 'finance', name: _('Finance'), packs: ['ru-banks'] },
  { id: 'shopping', name: _('Shopping and travel'), packs: ['ru-marketplaces', 'ru-travel'] },
  { id: 'platforms', name: _('Communication and ecosystems'), packs: ['yandex', 'mailru-group', 'ru-telecom'] },
  { id: 'media', name: _('Media and entertainment'), packs: ['ru-media'] },
  { id: 'learning', name: _('Education, work and IT'), packs: ['ru-education-work-it'] },
  { id: 'all', name: _('All Russian services'), packs: ['ru-all'] }
 ],
 cn: [
  { id: 'finance', name: _('Finance'), packs: ['cn-banks', 'cn-securities'] },
  { id: 'learning', name: _('Education and science'), packs: ['cn-education', 'cn-mooc', 'cn-scholar', 'cn-wiki'] },
  { id: 'media', name: _('Media and communication'), packs: ['cn-media', 'cn-social', 'cn-entertainment', 'cn-blog'] },
  { id: 'games', name: _('Games'), packs: ['cn-games', 'cn-game-accelerator'] },
  { id: 'work', name: _('Work and IT'), packs: ['cn-ai', 'cn-dev', 'cn-documents', 'cn-collaborate', 'cn-outsource', 'cn-enterprise-query-platform'] },
  { id: 'network', name: _('Internet and networks'), packs: ['cn-cdn', 'cn-httpdns', 'cn-ntp', 'cn-netdisk', 'cn-network-security', 'cn-number-verification'] },
  { id: 'daily', name: _('Everyday services'), packs: ['cn-food', 'cn-logistics', 'cn-hospital', 'cn-marketplaces'] },
  { id: 'devices', name: _('Electronics and cars'), packs: ['cn-electronic', 'cn-automobile'] },
  { id: 'all', name: _('All Chinese services'), packs: ['cn-all'] }
 ],
 ir: [
  { id: 'finance', name: _('Finance'), packs: ['ir-banks', 'ir-bourse', 'ir-payment', 'ir-insurance'] },
  { id: 'learning', name: _('Education and science'), packs: ['ir-education', 'ir-scholar'] },
  { id: 'media', name: _('Media and communication'), packs: ['ir-media', 'ir-news', 'ir-social-media', 'ir-forums'] },
  { id: 'government', name: _('Government services'), packs: ['ir-government'] },
  { id: 'shopping', name: _('Shopping and travel'), packs: ['ir-shopping', 'ir-travel'] },
  { id: 'tech', name: _('Technology'), packs: ['ir-tech'] },
  { id: 'ads', name: _('Advertising'), packs: ['ir-ads'] },
  { id: 'all', name: _('All Iranian services'), packs: ['ir-all'] }
 ]
};
function countrySections(country, catalog) {
 if (country === 'ww') return (catalog.choices || []).filter(function(item) { return item.country === 'ww'; }).map(function(item) { return {key:'group:ww-' + item.id,label:item.name,packs:[item.id]}; });
 return (categorySections[country] || []).map(function(group) {
  return { key: 'group:' + country + '-' + group.id, label: group.name,
   packs: group.packs.filter(function(id) { return (catalog.choices || []).some(function(item) { return item.id === id && item.country === country; }); }) };
 }).filter(function(group) { return group.packs.length > 0; });
}

function presetChoices(country, catalog) {
	var choices = [
		...(country === 'ww' ? [] : [{ key: 'geoip:' + country, label: _('GeoIP — IP networks'), mode: 'geoip' }]),

	];
	(catalog.choices || []).forEach(function(pack) {
		if (pack.country === country)
			choices.push({ key: 'pack:' + pack.id, label: pack.name, pack: pack.id, description: pack.description,
				legacy: pack.legacy,
				wideCountry: (pack.id === 'ru-all' || pack.id === 'cn-all' || pack.id === 'ir-all') ? country : null });
	});
	return choices.concat(countrySections(country, catalog));
}

function canonicalPresetKey(key) {
	if (key === 'pack:antigravity' || key === 'group:ww-antigravity' || key === 'group:ww-google-gemini')
		return 'pack:google-gemini';
	return key;
}

function presetName(key, catalog) {
	key = canonicalPresetKey(key);
	if (key === 'traffic:bittorrent') return _('BitTorrent');
	if (key.indexOf('group:') === 0) {
		var country = key.slice(6, 8), group = countrySections(country, catalog).filter(function(item) { return item.key === key; })[0];
		return group ? '%s · %s'.format(countries[country], group.label) : key;
	}
	if (key.indexOf('pack:') === 0) {
		var pack = (catalog.choices || []).filter(function(item) { return item.id === key.slice(5); })[0];
		return pack ? '%s · %s'.format(countries[pack.country] || pack.country, pack.name) : key;
	}
	var country = key.split(':')[1];
	var choice = presetChoices(country === 'ru' || country === 'cn' || country === 'ir' ? country : 'ru', catalog)
		.filter(function(item) { return item.key === key; })[0];
	return choice ? '%s · %s'.format(countries[country] || countries.ru, choice.label) : key;
}

function presetID(key, action, uci) {
	var suffix = action === 'direct' ? '-wan' : '-proxy';
	var base = ('preset-' + key.replace(/[^a-z0-9]+/g, '-')).slice(0, 32 - suffix.length);
	var id = base + suffix, index = 2;
	var used = {};
	uci.sections('resproxy', 'rule').forEach(function(rule) { used[rule.id] = true; });
	while (used[id]) {
		var numberedSuffix = suffix + '-' + index++;
		id = base.slice(0, 32 - numberedSuffix.length) + numberedSuffix;
	}
	return id;
}

function hasConditions(rule) {
	return ['domains', 'cidrs', 'list_url', 'protocols', 'inbounds', 'network', 'ports', 'country', 'service_packs'].some(function(field) {
		var value = rule[field];
		return Array.isArray(value) ? value.length > 0 : !!String(value || '').trim();
	});
}

function isReusable(rule) { return !rule.preset_key && hasConditions(rule); }

function displayName(rule) {
	var name = String(rule.name || '').trim();
	if ((!name || name === rule.id) && Object.hasOwn(countries, rule.country) && rule.country !== 'ww') {
		var geoLabel = {
			geosite: _('GeoSite — domains'),
			geoip: _('GeoIP — IP networks'),
			both: _('GeoSite and GeoIP')
		}[rule.geo_mode];
		if (typeof geoLabel === 'string') return '%s · %s'.format(countries[rule.country], geoLabel);
	}
	if (name) return name;
	if (!hasConditions(rule) && !rule.preset_key) return '';
	var domain = values(rule.domains)[0];
	if (domain) return domain.replace(/^(?:domain|full):/, '');
	return values(rule.cidrs)[0] || _('Unnamed rule');
}

function presetDisplayName(rule, catalog) {
	var key=canonicalPresetKey(rule.preset_key);
	var liveName=key && catalog && presetName(key,catalog);
	var variant=rule.preset_variant_name && rule.preset_variant_name+' · ';
	var saved=String(rule.name || '');
	var name=liveName && liveName!==key ? liveName :
		variant && saved.startsWith(variant) ? saved.slice(variant.length) : saved;
	var region=Object.values(countries).find(function(label) { return name.startsWith(label+' · '); });
	if (region) name=name.slice(region.length+3);
	var country=/^(?:geoip:|group:)(ru|cn|ir)(?:-|$)/.exec(key || '')?.[1];
	return country ? '%s (%s)'.format(name,country.toUpperCase()) : name;
}

var ruleEditorOpeners = new WeakMap();
var ruleEditorCancel = new WeakMap();
var pendingEditorCancel = new WeakMap();

function cancelRuleButton(attributes, action, label) {
	var button=E('button',Object.assign({type:'button'},attributes),label);
	ruleEditorCancel.set(button,function(editor) {
		if (pendingEditorCancel.has(editor)) return pendingEditorCancel.get(editor);
		if (button.disabled) return Promise.resolve(false);
		button.disabled=true;
		button.classList.add('spinning');
		var pending=Promise.resolve().then(action).finally(function() {
			pendingEditorCancel.delete(editor);
			button.classList.remove('spinning');
			button.disabled=false;
		});
		pendingEditorCancel.set(editor,pending);
		return pending;
	});
	button.addEventListener('click',function() {
		var editor=button.closest('#xroute-rules[open][data-editor]') || button.closest('.sbg-rule-local-draft') || button;
		ruleEditorCancel.get(button)(editor).catch(reportEditorError);
	});
	return button;
}

function reportEditorError(error) {
	ui.addNotification(null,E('p',{},String(error.message || error)),'error');
}

function activeRuleEditor(root) {
	var modal=document.querySelector('body.modal-overlay-active #modal_overlay');
	var local=modal?.querySelector('.sbg-rule-local-draft');
	var editor=local || root?.querySelector('#xroute-rules[open][data-editor]');
	if (!editor) return null;
	return {discard:modal && !local ? null : editorDiscard(editor)};
}

function editorDiscard(editor) {
	if (!editor) return null;
	var pending=pendingEditorCancel.get(editor);
	if (pending) return function() { return pending; };
	var button=Array.from(editor.querySelectorAll('button:not(:disabled)')).find(function(button) {
		return ruleEditorCancel.has(button) && button.getClientRects().length;
	});
	return button && function() { return ruleEditorCancel.get(button)(editor); };
}

function dismissRuleEditor(editor) {
	var discard=editorDiscard(editor);
	if (!discard) return false;
	discard().catch(reportEditorError);
	return true;
}

function ruleEditorMessage(node, message) {
	var alert=node?.querySelector('.sbg-inline-rule-editor > [open] .sbg-rule-editor-alert');
	if (!alert) {
		if (message) ui.addNotification(null,E('p',{},message),'error');
		return;
	}
	alert.textContent=message || '';
	alert.hidden=!message;
	if (message) alert.scrollIntoView({block:'nearest'});
}

function routeEditorSlot(owner, anchor) {
	if (anchor && !owner.querySelector('.sbg-rule-unit[data-anchor="'+CSS.escape(anchor)+'"]')) return null;
	return owner.querySelector('.sbg-inline-rule-editor');
}

function closeRouteEditor(node, panel) {
	panel=panel || node.querySelector('#xroute-rules');
	var owner=panel && panel.closest('.sbg-route-card');
	var anchor=panel?.dataset.anchor;
	var unit=anchor && owner?.querySelector('.sbg-rule-unit[data-anchor="'+CSS.escape(anchor)+'"]');
	var opener=ruleEditorOpeners.get(panel);
	if (panel) {
		panel.querySelector('.sbg-rule-local-draft')?.remove();
		panel.querySelectorAll('.sbg-custom-rule-card[data-sbg-independent]').forEach(function(card) {
			card.removeAttribute('data-sbg-independent');
		});
		ruleEditorOpeners.delete(panel);
		panel.open=false;
		delete panel.dataset.editor;
		delete panel.dataset.owner;
		delete panel.dataset.anchor;
		delete panel.dataset.ruleId;
		panel.querySelector('summary').textContent=_('Routing rules');
		node.querySelector('#xroute-rule-library-home')?.appendChild(panel);
	}
	var button=unit ? unit.querySelector('a.sbg-assigned-rule-name') :
		owner && owner.querySelector('.sbg-start-rule');
	if (button && !unit) button.setAttribute('aria-expanded','false');
	var menu=owner?.classList.contains('sbg-main-profile') ?
		owner.closest('.sbg-routing-profiles')?.querySelector('.sbg-global-add > summary') : null;
	var focusTarget=opener?.getClientRects().length ? opener : button?.getClientRects().length ? button : menu;
	focusTarget?.focus({preventScroll:true});
}

function openRouteEditor(node, kind, policy, anchor, opener) {
	var panel=node.querySelector('#xroute-rules');
	var owner=Array.from(node.querySelectorAll('.sbg-route-card')).find(function(card) { return card.dataset.policy===policy; });
	if (!owner) throw new Error(_('Route list is no longer available.'));
	var slot=routeEditorSlot(owner,anchor);
	if (!slot) throw new Error(_('Rule no longer exists'));
	if (opener) ruleEditorOpeners.set(panel,opener);
	else ruleEditorOpeners.delete(panel);
	slot.appendChild(panel);
	if (!anchor) owner.querySelector('.sbg-start-rule')?.setAttribute('aria-expanded','true');
	panel.dataset.editor=kind;
	panel.dataset.owner=policy;
	delete panel.dataset.ruleId;
	if (anchor) panel.dataset.anchor=anchor;
	else delete panel.dataset.anchor;
	panel.querySelector('summary').textContent=kind==='custom' ? _('Add custom rule') : kind==='preset' ?
		_('Choose services') : kind==='edit-custom' ? _('Edit rule') : _('Edit');
	if (!panel.querySelector('.sbg-rule-editor-alert'))
		panel.querySelector('summary').after(E('p',{'class':'alert-message error sbg-rule-editor-alert',role:'alert',hidden:''}));
	panel.open=true;
	ruleEditorMessage(node, '');
}

function lines(value) { return String(value || '').split(/\r?\n/).map(function(v) { return v.trim(); }).filter(Boolean); }

function looksLikeIP(entry) {
	return /^(?:\d+(?:\.\d+){3}|[a-f0-9]*:[a-f0-9]*:[a-f0-9:.]*)(?:\/\d+)?$/i.test(entry);
}

function expandCustomFields(details) {
	details.open=true;
	details.querySelector('.sbg-rule-extra').open=true;
}

function newCustomRoute(card, before, exit) {
	return {
		id:'card-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,9),
		card:card, before:before, exit:exit, mode:'best',
		selection:{kind:'manual',view:'subscription',source:'*',order:[],countries:[],protocols:[],include:'',exclude:''}
	};
}

function groupHeaders(section, map, openStates, pendingRule, cancelRule, closeCustomEdit, connectionFields) {
	var uci=map.data;
	var rows = section.querySelectorAll(':scope > .cbi-section-node');
	var actions = section.querySelectorAll(':scope > .cbi-section-remove');
	rows.forEach(function(row, index) {
		var sectionID = row.getAttribute('data-section-id');
		var rule = uci.get('resproxy', sectionID) || {};
		var scoped=!!(pendingRule && pendingRule.rule===rule.id);
		var title = displayName(rule);
		var domainField=row.querySelector('[data-name="domains"]'), networkField=row.querySelector('[data-name="cidrs"]');
		if (domainField && networkField) {
			var domains=domainField.querySelector('textarea'), networks=networkField.querySelector('textarea');
			var combined=E('textarea',{'class':'cbi-input-textarea sbg-rule-target-input',rows:'5',disabled:map.readonly ? '' : null,
				'aria-label':_('Domains and IP addresses'),placeholder:'example.com\n*.example.net\n203.0.113.20/32'});
			combined.value=[domains.value,networks.value].filter(Boolean).join('\n');
			combined.addEventListener('input',function() {
				var byType={domains:[],networks:[]};
				lines(combined.value).forEach(function(entry) {
					var isIP=looksLikeIP(entry);
					byType[isIP ? 'networks' : 'domains'].push(entry);
				});
				domains.value=byType.domains.join('\n'); networks.value=byType.networks.join('\n');
				domains.dispatchEvent(new Event('input',{bubbles:true})); networks.dispatchEvent(new Event('input',{bubbles:true}));
			});
			domainField.before(E('label',{'class':'sbg-rule-targets'},[E('span',{},_('Domains and IP addresses')),combined]));
			domainField.classList.add('sbg-native-target'); networkField.classList.add('sbg-native-target');
		}
		var linked = uci.sections('resproxy', 'policy').filter(function(policy) { return values(policy.rule_refs).map(entityNames.ruleID).indexOf(rule.id) >= 0; });
		var metadata = title ? [rule.action === 'proxy' ? _('Proxy through this route list') : _('Direct WAN'),
			linked.length ? linked.map(function(policy) { return policy.name || policy.id; }).join(', ') : _('Not used')] : [];
		var trafficFields=Array.from(row.children).filter(function(field) {
			return ['protocols','network','ports'].includes(field.dataset.name);
		});
		var actionField=row.querySelector('[data-name="action"]');
		var outageField=row.querySelector('[data-name="proxy_outage_action"]');
		var traffic=E('div',{'class':'sbg-custom-traffic'},trafficFields);
		if (scoped) {
			var native=[outageField];
			if (pendingRule.target) native.push(actionField,row.querySelector('[data-name="_route_custom_pool"]'));
			row.appendChild(E('div',{'class':'sbg-custom-native','hidden':''},native));
			row.appendChild(traffic);
			if (pendingRule.route) row.appendChild(connectionFields(pendingRule.route));
		} else {
			row.appendChild(E('details',{'class':'sbg-rule-extra'},[
				E('summary',{},_('Advanced settings')),title ? actionField : null,outageField,traffic
			]));
		}
		var save=E('button', {
			type:'button', 'class':'cbi-button cbi-button-save', disabled:map.readonly ? '' : null,
			click:ui.createHandlerFn(map, function() {
				var inline=!!row.closest('.sbg-rule-library[data-editor="edit-custom"]');
				if (scoped || inline) ruleEditorMessage(map.root, '');
				return this.save(null,scoped || inline).then(function(node) {
					if(scoped || inline) { closeRouteEditor(node); return node; }
					var saved = Array.from(node.querySelectorAll('.sbg-custom-rule-settings')).find(function(item) {
						return item.getAttribute('data-rule-section') === uci.resolveSID('resproxy', sectionID);
					});
					if (saved) { saved.querySelector('summary').focus(); saved.scrollIntoView({block:'nearest'}); }
					return node;
				}).catch(function(error) {
					if (!scoped && !inline) throw error;
					ruleEditorMessage(map.root,error.message || String(error));
				});
			})
		}, scoped ? _('Add rule') : _('Save'));
		var buttons=[save];
		if (scoped) buttons.push(cancelRuleButton({'class':'cbi-button sbg-cancel-rule'},
			function() { return cancelRule(sectionID).then(function(node) { closeRouteEditor(node); }); },_('Cancel')));
		else buttons.push(cancelRuleButton({'class':'cbi-button sbg-close-rule-editor'},
			function() { return closeCustomEdit(rule.id); },_('Close')));
		row.appendChild(E('div', { 'class':'sbg-custom-rule-save' }, buttons));
		var details = E('details', {
			'class':'sbg-custom-rule-settings', 'data-rule-section':sectionID,
			open:(openStates[sectionID] !== undefined ? openStates[sectionID] : !title) ? '' : null
		}, [ E('summary', {}, [E('strong', {}, title || _('New rule group')),
			E('small', {}, metadata.map(function(text) { return E('span', {}, text); }))]), row ]);
		var active=rule.id && map.root?.querySelector('#xroute-rules[data-editor="edit-custom"]')?.dataset.ruleId===rule.id;
		if (active) expandCustomFields(details);
		details.addEventListener('toggle', function() { openStates[sectionID] = details.open; });
		var card = E('div', { 'class':'sbg-custom-rule-card'+(scoped ? ' sbg-scoped-rule' : ''),
			'data-assigned':linked.length ? 'true' : null, 'data-sbg-independent':active ? '' : null }, details);
		var action = actions[index];
		if (action) {
			action.classList.remove('right'); action.style.cssText = 'float:none;margin:0';
			section.insertBefore(card, action); card.appendChild(action);
		} else section.insertBefore(card, section.querySelector('.cbi-section-create'));
	});
	return section;
}


return baseclass.extend({
	displayName: displayName,
	isReusable: isReusable,
	presetDisplayName: presetDisplayName,
	routeEditorSlot: routeEditorSlot,
	closeInline: closeRouteEditor,
	activeRuleEditor: activeRuleEditor,
	dismissRuleEditor: dismissRuleEditor,
	load: function() {
		return request.get(L.resource('view/resproxy/service-catalog.json'), { cache: true }).then(function(response) {
			if (!response.ok) throw new Error(_('Catalog read failed.'));
			return response.json();
		}).catch(function() {
			return fs.exec('/usr/libexec/resproxy-rulesets').then(function(result) {
				if (result.code !== 0) throw new Error(_('Catalog read failed.'));
				return JSON.parse(result.stdout).choices;
			});
		}).then(function(choices) {
			if (!Array.isArray(choices)) throw new Error(_('Catalog read failed.'));
			choices.forEach(function(pack) {
				pack.name = _(pack.name);
				if (pack.description) pack.description = _(pack.description);
			});
			return { choices: choices };
		}).catch(function() { return {}; });
	},

	addTo: function(map, catalog, servers) {
		var uci=map.data;
		var customOpenStates = {};
		var pendingRule = Drafts.read('route-rule-editor');
		if (pendingRule && !uci.sections('resproxy','rule').some(function(rule) { return rule.id===pendingRule.rule; })) {
			pendingRule=null;
			Drafts.write('route-rule-editor',null);
		}
		function targetPolicy(id) {
			return uci.sections('resproxy','policy').find(function(policy) { return policy.id===id; });
		}
		function readCardLayout(policy) {
			try { return Object.assign(Object.create(null),JSON.parse(policy.route_cards || '{}')); }
			catch (_) { return Object.create(null); }
		}
		function attachRules(policy, ids, pool, after, card, before, parent, parentCard) {
			var refs=values(policy.rule_refs);
			var existing=refs.map(entityNames.ruleID);
			var additions=ids.filter(function(id) { return existing.indexOf(id)<0; });
			if (!additions.length) return;
			var wan=card?.startsWith('wan:');
			var index=after ? existing.indexOf(after) : wan ? -1 : refs.length-1;
			if (after && index<0) throw new Error(_('Rule no longer exists'));
			if (before) {
				var following=existing.indexOf(before);
				if (following<0) throw new Error(_('Rule no longer exists'));
				index=after ? Math.max(index,following-1) : following-1;
			}
			var cards=readCardLayout(policy);
			var staleParent=Object.hasOwn(cards,'@undefined');
			if (staleParent) delete cards['@undefined'];
			var parentID=parent || parentCard?.id;
			if (parentCard && parentID && !cards['@'+parentID]?.target)
				cards['@'+parentID]=Object.assign({},cards['@'+parentID],parentCard);
			var member=Object.values(cards).find(function(item) { return item?.id===card && (item.parent || item.failure); });
			var failure=cards['@'+card]?.failure || member?.failure;
			var suffix=wan ? '@wan@inherit' : pool ? failure ? '@proxy:'+pool+'@'+failure : '@'+pool : '';
			refs.splice(index+1,0,...additions.map(function(id) { return id+suffix; }));
			uci.set('resproxy',policy['.name'],'rule_refs',refs);
			if (card) {
				var layout={id:card,pool:pool || cards['@'+card]?.pool || ''};
				if (parent || member?.parent) layout.parent=parent || member.parent;
				if (failure) layout.failure=failure;
				additions.forEach(function(id) { cards[id]=layout; });
			}
			if (card || staleParent) uci.set('resproxy',policy['.name'],'route_cards',JSON.stringify(cards));
		}
		function poolField(section, key, action, scoped) {
			var field=section.option(form.ListValue, key, _('Egress'));
			var load=field.load;
			field.load=function(sid) {
				this.keylist=[];
				this.vallist=[];
				this.value('',_('List proxy'));
				var groups=entityNames.labels('pool',uci);
				Object.keys(groups).forEach(function(id) { field.value(id,groups[id]); });
				return load.apply(this,arguments);
			};
			field.depends(action,'proxy');
			field.write=field.remove=function() {};
			field.validate=function(sid, value) { return !value || !!entityNames.labels('pool',uci)[value] || _('Unavailable group'); };
			var render=field.render;
			field.render=function(index,sid) { return scoped(sid) ? render.apply(this,arguments) : Promise.resolve(E('span')); };
			return field;
		}
		var saveMap = map.save;
		map.save = function() {
			return saveMap.apply(this, arguments).then(function(node) {
				var target=pendingRule && targetPolicy(pendingRule.policy);
				if(target && values(target.rule_refs).map(entityNames.ruleID).indexOf(pendingRule.rule)>=0) {
					pendingRule=null;
					Drafts.write('route-rule-editor',null);
				}
				node.querySelectorAll('.sbg-custom-rule-settings').forEach(function(details) {
					var sectionID = details.getAttribute('data-rule-section');
					if (uci.get('resproxy', sectionID, 'name')) {
						customOpenStates[sectionID] = false; details.open = false;
					}
				});
				return node;
			}).catch(function(error) {
				if (map.root) map.root.querySelectorAll('.cbi-input-invalid').forEach(function(input) {
					var details = input.closest('.sbg-custom-rule-settings');
					if (details) { details.open = true; customOpenStates[details.getAttribute('data-rule-section')] = true; }
					var advanced=input.closest('.sbg-rule-extra');
					if(advanced) advanced.open=true;
					var panel=input.closest('.sbg-rule-library');
					if(panel) panel.open=true;
				});
				throw error;
			});
		};
		var settings = map.section(form.NamedSection, 'main', 'main', _('Ready-made rules'));
		settings.addremove = false;
        var creatorOpen = false, reverted = false;
        var savedEditor=Drafts.read('preset-editor') || {};
        var creating = false, editingVariant = null, settingsNode = null, drafts = savedEditor.drafts || Object.create(null);
        var presetRoute=savedEditor.policy || '', presetAfter=savedEditor.after || '', presetBefore=savedEditor.before || '',
            presetTarget=savedEditor.target || '', presetCard=savedEditor.card || '';
        var presetLayout=savedEditor.layout || null;
        var customRoute=savedEditor.customRoute || null;
        var presetMembers=savedEditor.members || null;
        var draftName = '', draftCountry = 'ru', draftAction = 'direct', draftOutage = 'wan', draftPool='', draftServer='', retainedPresets = [];
        function presetDraftKey() {
            if (editingVariant) return editingVariant.key;
            return presetRoute ? 'route:'+presetRoute+(customRoute ? ':custom:'+customRoute.card :
                presetMembers ? ':services:'+presetCard : '') : '_new';
        }
        function persistDrafts() {
            if (reverted) return;
            Drafts.write('preset-editor', { drafts:drafts, active:editingVariant && editingVariant.key || '_new', open:creatorOpen, policy:presetRoute, after:presetAfter, before:presetBefore, target:presetTarget, card:presetCard, customRoute:customRoute, members:presetMembers, layout:presetLayout });
        }
        function resetDraft() {
            editingVariant = null; presetRoute=''; presetAfter=''; presetBefore=''; presetTarget=''; presetCard=''; draftName = ''; draftCountry = 'ru'; draftAction = 'direct'; draftOutage = 'wan'; draftPool=''; draftServer=''; retainedPresets = [];
            presetLayout=null;
            customRoute=null;
            presetMembers=null;
            Object.keys(presetSelections).forEach(function(code) { presetSelections[code].geoip = false; presetSelections[code].packs = {}; });
            torrentSelected = false; creatorOpen = false;
            presetOutage.keylist = ['block', 'wan', 'inherit'];
            presetOutage.vallist = [_('Block'), _('Through WAN'), _('Use profile settings')];
            presetAction.keylist = ['direct', 'proxy'];
            presetAction.vallist = [_('Direct WAN'), _('Proxy through this route list')];
            addPreset.inputtitle = _('Create selected rules');
            persistDrafts();
        }
        function rememberDraft() {
            if (reverted || !settingsNode) return;
            drafts[presetDraftKey()] = {
                name:variantName.formvalue('main') || '', country:presetCountry.formvalue('main') || draftCountry,
                action:presetAction.formvalue('main') || draftAction,
                outage:presetOutage.formvalue('main') || draftOutage,
                selections:JSON.parse(JSON.stringify(presetSelections)), torrent:torrentSelected,
                retained:retainedPresets.map(function(item) { return {rule:item.rule, selected:item.selected}; }),
                pool:presetPool.formvalue('main') || '', server:draftServer, customRoute:customRoute
            };
            persistDrafts();
        }
        function restoreDraft(key) {
            var draft = drafts[key];
            if (!draft) return false;
            draftName = draft.name; draftCountry = draft.country; draftAction = draft.action; draftOutage = draft.outage || 'wan';
            draftPool=draft.pool || ''; draftServer=draft.server || '';
            if (customRoute && draft.customRoute) Object.assign(customRoute,draft.customRoute);
            Object.keys(presetSelections).forEach(function(code) {
                var saved=draft.selections?.[code];
                var packs=Object.create(null);
                Object.entries(saved?.packs || {}).forEach(function(entry) {
                    var key=canonicalPresetKey(entry[0]);
                    packs[key]=Boolean(packs[key] || entry[1]);
                });
                presetSelections[code]={geoip:!!saved?.geoip,packs:packs};
            });
            torrentSelected = draft.torrent; retainedPresets = draft.retained.map(function(item) { return {rule:item.rule, selected:item.selected}; });
            if (draftAction === 'keep') presetAction.value('keep', _('Keep existing actions'));
            if (draftOutage === 'keep') presetOutage.value('keep', _('Keep existing behavior'));
            return true;
        }
        function refreshEditor(focus, summaryKey) {
            var previous = settingsNode;
            return settings.render().then(function(node) {
                if (previous && previous.parentNode) {
                    Array.prototype.forEach.call(previous.attributes, function(attribute) { if (attribute.name !== 'class') node.setAttribute(attribute.name, attribute.value); });
                    previous.replaceWith(node);
                }
                map.checkDepends();
                if (summaryKey != null) {
                    var card = Array.prototype.find.call(node.querySelectorAll('.sbg-ready-card'), function(item) { return item.dataset.variant === summaryKey; });
                    if (card) card.querySelector('summary').focus({preventScroll:true});
                }
                if (focus) {
                    var input = presetRoute ? Array.from(node.querySelectorAll('.sbg-service-search')).find(function(search) {
                        return search.getClientRects().length>0;
                    }) : node.querySelector('input[id$="._preset_variant_name"]');
                    if (input) { input.focus(); input.scrollIntoView({block:'nearest'}); }
                }
            });
        }
        function allPresetChoices() {
            return Object.keys(countries).reduce(function(choices, country) {
                return choices.concat(presetChoices(country, catalog).map(function(choice) { return Object.assign({ country:country }, choice); }));
            }, [{ key:'traffic:bittorrent', protocols:['bittorrent'] }]);
        }
        function checkedKeys(choice) {
            return choice.packs ? choice.packs.map(function(pack) { return 'pack:'+pack; }) : [choice.key];
        }
        function checkPreset(choice) {
            if (choice.protocols) { torrentSelected=true; return; }
            var selection=presetSelections[choice.country];
            if (choice.mode) selection.geoip=true;
            else checkedKeys(choice).forEach(function(key) { selection.packs[key]=true; });
        }
        function assignedPresets(choices) {
            if (!presetMembers) return [];
            var rules=new Map(uci.sections('resproxy','rule').map(function(rule) { return [rule.id,rule]; }));
            var byKey=new Map(choices.map(function(choice) { return [choice.key,choice]; }));
            return presetMembers.map(function(ref) {
                return {ref:ref,choice:byKey.get(canonicalPresetKey(rules.get(entityNames.ruleID(ref))?.preset_key))};
            }).filter(function(member) { return member.choice; });
        }
        function loadVariant(key, variant) {
            editingVariant = { key:key, rules:variant.rules };
            draftName = variant.name;
            var actions = Array.from(new Set(variant.rules.map(function(rule) { return rule.action; })));
            draftAction = actions.length === 1 ? actions[0] : 'keep';
            var outages = Array.from(new Set(variant.rules.map(function(rule) { return rule.proxy_outage_action || 'block'; })));
            draftOutage = outages.length > 1 ? 'keep' : outages[0] || 'block';
            if (draftOutage === 'keep') presetOutage.value('keep', _('Keep existing behavior'));
            if (draftAction === 'keep') presetAction.value('keep', _('Keep existing actions'));
            var choices = allPresetChoices(), firstCountry = null;
            variant.rules.forEach(function(rule) {
                var choice = choices.find(function(item) { return item.key === canonicalPresetKey(rule.preset_key); });
                if (!choice) { retainedPresets.push({ rule:rule, selected:true }); return; }
                firstCountry = firstCountry || choice.country;
                checkPreset(choice);
            });
            draftCountry = firstCountry || 'ru'; restoreDraft(key); creatorOpen = true; addPreset.inputtitle = _('Save changes');
        }
        function editVariant(key, variant) {
            if (creating || map.readonly) return;
            rememberDraft(); resetDraft(); loadVariant(key, variant); persistDrafts();
            return refreshEditor(false, key);
        }
        function updateRouteReferences(oldRules, newIDs, addedIDs) {
            var oldIDs = oldRules.map(function(rule) { return rule.id; });
            var direct = new Set(uci.sections('resproxy', 'rule').filter(function(rule) { return rule.action === 'direct'; }).map(function(rule) { return rule.id; }));
            uci.sections('resproxy', 'policy').forEach(function(route) {
                var refs = values(route.rule_refs), last = -1;
                refs.forEach(function(ref, index) { if (oldIDs.indexOf(entityNames.ruleID(ref)) >= 0) last = index; });
                if (last < 0) return;
                var next = [];
                var existing = refs.map(entityNames.ruleID);
                var lastID=existing[last];
                var cards=readCardLayout(route);
                var layout=cards[lastID];
                var suffix=refs[last].slice(lastID.length);
                refs.forEach(function(ref, index) {
                    var id = entityNames.ruleID(ref);
                    if (oldIDs.indexOf(id) < 0 || newIDs.indexOf(id) >= 0)
                        next.push(direct.has(id) && !entityNames.ruleBinding(ref).action ? id : ref);
                    if (index === last) addedIDs.forEach(function(added) {
                        if (existing.indexOf(added) >= 0) return;
                        next.push(added+suffix);
                        if (layout) cards[added]=layout;
                    });
                });
                if (layout) {
                    oldIDs.filter(function(id) { return !newIDs.includes(id); }).forEach(function(id) { delete cards[id]; });
                    uci.set('resproxy',route['.name'],'route_cards',JSON.stringify(cards));
                }
                if (next.length) uci.set('resproxy', route['.name'], 'rule_refs', next); else uci.unset('resproxy', route['.name'], 'rule_refs');
            });
        }
        var renderSettings = settings.renderContents;
        settings.renderContents = function() {
            var node = renderSettings.apply(this, arguments), row = node.querySelector('.cbi-section-node');
            node.classList.add('sbg-ready-rule-section');
            var fields = Array.prototype.filter.call(row.children, function(field) { return !field.classList.contains('sbg-ready-variants'); });
            if (presetRoute && !editingVariant) {
                fields = fields.filter(function(field) {
                    if (!presetRegionFields.has(field.dataset.name)) return true;
                    field.remove();
                    return false;
                });
                var region=fields.find(function(field) { return field.dataset.name==='_preset_country'; });
                var selector=region && region.querySelector('select');
                if (selector) {
                    var regionButtons=Object.keys(countries).map(function(code) {
                        return E('button',{type:'button','class':'cbi-button','aria-pressed':String(code===selector.value),
                            'data-region':code,click:function() {
                                selector.value=code;
                                selector.dispatchEvent(new Event('change',{bubbles:true}));
                            }},countries[code]);
                    });
                    region.classList.add('sbg-service-region-select');
                    var tabs=E('div',{'class':'sbg-service-regions',role:'group','aria-label':_('Preset section')},regionButtons);
                    fields.splice(fields.indexOf(region),1,tabs,region,renderPresetBrowser(selector,regionButtons));
                }
                var nameField=fields.find(function(field) { return field.dataset.name==='_preset_variant_name'; });
                var submit=fields.find(function(field) { return field.dataset.name==='_preset_add'; });
                var actionField=fields.find(function(field) { return field.dataset.name==='_preset_action'; });
                var poolField=fields.find(function(field) { return field.dataset.name==='_route_preset_pool'; });
                var outageField=fields.find(function(field) { return field.dataset.name==='_preset_outage_action'; });
                var trafficField=fields.find(function(field) { return field.dataset.name==='_preset_traffic'; });
                var actionControl=actionField && actionField.querySelector('select');
                var poolControl=poolField && poolField.querySelector('select');
                if (nameField && submit && actionControl && poolControl && outageField) {
                    var path;
                    if (!presetTarget) {
                        var groups=entityNames.labels('pool',uci);
                        var destination=E('select',{'class':'sbg-service-destination','aria-label':_('Egress'),disabled:map.readonly ? '' : null},[
                            E('option',{value:'wan'},_('Direct WAN')),E('option',{value:'proxy'},_('Through proxy'))
                        ].concat(Object.keys(groups).map(function(id) { return E('option',{value:id},groups[id]); })));
                        var serverChoice=E('option',{value:'__selected_server',hidden:''});
                        servers.availablePaths().forEach(function(available) { destination.append(E('option',{value:'connection:'+available[0]},available[1])); });
                        destination.append(serverChoice,E('option',{value:'__server'},_('Choose a country or server')));
                        function syncDestination() {
                            serverChoice.hidden=!draftServer;
                            if (draftServer) serverChoice.textContent=servers.label(draftServer);
                            destination.value=actionControl.value==='direct' ? 'wan' : draftServer ? '__selected_server' : poolControl.value || 'proxy';
                        }
                        syncDestination();
                        destination.addEventListener('change',function() {
                            var value=destination.value;
                            if (value==='__selected_server') return;
                            if (value==='__server' || value.startsWith('connection:')) {
                                syncDestination();
                                function useExit(server) {
                                    draftServer=server;
                                    actionControl.value='proxy'; poolControl.value='';
                                    actionControl.dispatchEvent(new Event('change',{bubbles:true}));
                                    poolControl.dispatchEvent(new Event('change',{bubbles:true}));
                                    rememberDraft();
                                }
                                if (value==='__server') servers.choose(destination,useExit,draftServer);
                                else useExit(value);
                                return;
                            }
                            draftServer='';
                            actionControl.value=value==='wan' ? 'direct' : 'proxy';
                            poolControl.value=groups[value] ? value : '';
                            actionControl.dispatchEvent(new Event('change',{bubbles:true}));
                            poolControl.dispatchEvent(new Event('change',{bubbles:true}));
                        });
                        [actionControl,poolControl].forEach(function(control) {
                            control.addEventListener('change',syncDestination);
                        });
                        path=E('label',{'class':'sbg-service-path'},[E('span',{},_('Egress')),destination]);
                    }
                    var count=E('span',{'class':'sbg-service-count','aria-live':'polite'});
                    function updateCount() {
                        var selected=Object.values(presetSelections).reduce(function(total,item) {
                            return total+Number(item.geoip)+Object.values(item.packs).filter(Boolean).length;
                        },Number(torrentSelected));
                        count.textContent=_('Selected: %d').format(selected);
                    }
                    updateCount();
                    row.addEventListener('change',updateCount);
                    var native=E('div',{'class':'sbg-service-native',hidden:''},[actionField,poolField]);
                    var tray=E('div',{'class':'sbg-service-toolbar'},[
                        count,path,submit
                    ]);
                    var relocated=[nameField,submit,actionField,poolField,outageField,trafficField];
                    fields=fields.filter(function(field) { return relocated.indexOf(field)<0; });
                    if (trafficField) {
                        trafficField.classList.add('sbg-service-torrent');
                        fields.push(trafficField);
                    }
                    nameField.remove();
                    outageField.remove();
                    if (customRoute) fields.push(servers.newRouteFields(customRoute,rememberDraft));
                    fields.push(native,tray);
                }
            }
            var content = E('div', { 'class':'sbg-preset-fields' }, fields);
            var activeCard = editingVariant && Array.prototype.find.call(row.querySelectorAll('.sbg-ready-card'), function(card) { return card.dataset.variant === editingVariant.key; });
            if (activeCard) {
                var activeDetails = activeCard.querySelector('.sbg-ready-variant');
                activeDetails.open = creatorOpen;
                activeDetails.querySelector('.sbg-ready-variant-rules').remove();
                activeDetails.appendChild(content);
            }
            var editor = E('details', { 'class':'sbg-preset-editor', open:!editingVariant && creatorOpen ? '' : null }, [E('summary', {}, presetRoute ? _('Services') : _('Add a variant'))]);
            if (!activeCard) editor.appendChild(content);
            editor.addEventListener('toggle', function() {
                if (!editor.isConnected || creating) return;
                if (editor.open && editingVariant) {
                    rememberDraft(); resetDraft(); restoreDraft('_new'); creatorOpen = true;
                    refreshEditor(true).catch(function(error) { ui.addNotification(null, E('p', {}, error.message)); });
                } else if (!editingVariant) creatorOpen = editor.open;
            });
            row.appendChild(editor);
            // This form saves only through its own Add/Save action. Changing
            // a service or server here must not stage the outer routing map.
            node.setAttribute('data-sbg-independent', '');
            settingsNode = node;
            return node;
        };
        var variantName = settings.option(form.Value, '_preset_variant_name', _('Variant name'));
        variantName.placeholder = _('Enter a name');
        variantName.cfgvalue = function() { return draftName; };
        variantName.write = variantName.remove = function() {};
        variantName.validate = function(section, value) { value = unicodeText.normalize(value); return Array.from(value).length <= 40 && !/[\x00-\x1f\x7f-\x9f]/.test(value) || _('Enter a name of up to 40 characters.'); };
		var presetCountry = settings.option(form.ListValue, '_preset_country', _('Preset section'));
		Object.keys(countries).forEach(function(code) { presetCountry.value(code, countries[code]); });
		presetCountry.cfgvalue = function() { return countries[draftCountry] ? draftCountry : 'ww'; };
		presetCountry.description = _('Choose a country or services.');
		presetCountry.write = presetCountry.remove = function() {};
        var presetSelections = {};
        var presetRegionFields = new Set(Object.keys(countries).map(function(code) { return '_preset_' + code; }));
        Object.keys(countries).forEach(function(code) { presetSelections[code] = { geoip:false, packs:{} }; });

		function presetOption(code, choice, selection, onChange) {
			var isGeo = !!choice.mode;
			var input = {
				'type': 'checkbox',
				'name': isGeo ? 'resproxy-preset-geo-' + code : 'resproxy-preset-pack-' + code,
				'value': choice.key,
                'checked': (isGeo ? !!selection[choice.mode] : !!selection.packs[choice.key]) ? '' : null,
                'disabled': map.readonly ? '' : null,
				'change': function(event) {
					if (isGeo)
						selection[choice.mode] = event.target.checked;
				else {
					selection.packs[choice.key] = event.target.checked;
					// Only replace attachments in the card being edited. Other
					// cards can still route individual legacy services elsewhere.
					if (presetMembers && choice.key === 'pack:meta' && event.target.checked) {
						metaComponents.forEach(function(key) { selection.packs[key] = false; });
						event.target.closest('fieldset').querySelectorAll('input').forEach(function(input) {
							if (metaComponents.includes(input.value)) input.checked = false;
						});
					} else if (presetMembers && metaComponents.includes(choice.key) && event.target.checked && selection.packs['pack:meta']) {
						selection.packs['pack:meta'] = false;
						event.target.closest('fieldset').querySelector('input[value="pack:meta"]').checked = false;
					}
				}
					if (onChange) onChange();
				}
			};
			return E('label', { 'class':'sbg-service-option' }, [E('input', input), E('span', {}, choice.label)]);
		}
		function presetRegionSections(code) {
			var selection = presetSelections[code];
			var choices = presetChoices(code, catalog);
			var geo = choices.filter(function(item) {
				return item.mode === 'geoip';
			});
			var sections = geo.length ? [E('fieldset', { 'style': 'border:0;padding:0;margin:0 0 1rem' }, [
				E('legend', { 'style': 'font-weight:600;margin-bottom:.35rem' }, _('Country data')),
				E('div', { 'style': 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr));gap:0 .75rem' },
					geo.map(function(choice) { return presetOption(code, choice, selection); }))
			])] : [];
			var packs = choices.filter(function(item) { return item.pack && (!item.legacy || selection.packs[item.key]); });
			if (packs.length) {
			    var byPack = new Map(packs.map(function(item) { return [item.pack,item]; }));
			    var groups = countrySections(code, catalog).filter(function(group) {
			        return code !== 'ww' || byPack.has(group.packs[0]);
			    });
			    var content;
			    if (groups.length) {
			        content = groups.map(function(group) {
			            if (code === 'ww' && group.packs.length === 1) {
			                var single = byPack.get(group.packs[0]);
			                return E('div', { 'class':'sbg-rule-category sbg-service-card', style:'padding:.25rem .6rem;font-weight:600', title:single.description || null }, presetOption(code,single,selection));
			            }

			            var count = E('span', { 'class': 'sbg-category-count' });
			            var bulk = E('input', { type: 'checkbox', disabled:map.readonly ? '' : null, 'aria-label': _('Select all: %s').format(group.label) });
			            function sync() {
			                var selected = group.packs.filter(function(id) { return !!selection.packs['pack:' + id]; }).length;
			                bulk.checked = selected === group.packs.length;
			                bulk.indeterminate = selected > 0 && selected < group.packs.length;
			                count.textContent = selected ? _('%d of %d selected').format(selected, group.packs.length) : _('%d lists').format(group.packs.length);
			            }
			            var body = E('div', { 'class': 'sbg-category-lists' }, group.packs.map(function(id) {
			                var choice = packs.filter(function(item) { return item.pack === id; })[0];
			                return presetOption(code, choice, selection, sync);
			            }));
			            bulk.addEventListener('click', function(event) { event.stopPropagation(); });
			            bulk.addEventListener('change', function() {
			                group.packs.forEach(function(id) { selection.packs['pack:' + id] = bulk.checked; });
			                Array.prototype.forEach.call(body.querySelectorAll('input'), function(input) { input.checked = bulk.checked; });
			                sync();
			            });
			            sync();
			            return E('details', { 'class': 'sbg-rule-category' }, [
			                E('summary', {}, [bulk, E('strong', {}, group.label), count]), body
			            ]);
			        });
			    } else {
			        content = packs.map(function(choice) { return presetOption(code, choice, selection); });
			    }
			    sections.push(E('fieldset', { style: 'border:0;padding:0;margin:0' }, [
			        E('legend', { style: 'font-weight:600;margin-bottom:.35rem' }, _('Thematic lists')),
			        E('div', { 'class': 'sbg-category-grid' }, content)
			    ]));
			}
			return sections;
		}
		Object.keys(countries).forEach(function(code) {
			var field = settings.option(form.DummyValue, '_preset_' + code, _('Available presets'));
			field.depends('_preset_country', code);
			field.renderWidget = function() {
				return E('div', {}, presetRoute && !editingVariant ? [] : presetRegionSections(code));
			};
		});
		function renderPresetBrowser(selector, regionButtons) {
			var region = selector.value;
			var results=E('div',{'class':'sbg-service-results'},Object.keys(countries).map(function(key) {
				return E('div',{'data-service-region':key},presetRegionSections(key));
			}));
			var empty=E('p',{'class':'sbg-muted',hidden:''},_('No matching services'));
			var search=E('input',{type:'search','class':'sbg-service-search','aria-label':_('Find a service'),placeholder:_('Find a service'),input:filter});
			function filter() {
				var query=unicodeText.fold(search.value);
				var found=false;
				results.querySelectorAll('[data-service-region]').forEach(function(panel) {
					panel.hidden=!query && panel.dataset.serviceRegion!==region;
				});
				results.querySelectorAll('fieldset').forEach(function(group) {
					var groupFound=false;
					group.querySelectorAll('.sbg-rule-category').forEach(function(category) {
						if (category.tagName==='DETAILS') {
							if (query && category.dataset.wasOpen==null) category.dataset.wasOpen=String(category.open);
							var title=unicodeText.fold(category.querySelector('strong').textContent);
							var matched=false;
							category.querySelectorAll('.sbg-service-option').forEach(function(label) {
								label.hidden=!!query && !title.includes(query) && !unicodeText.fold(label.textContent).includes(query);
								matched=matched || !label.hidden;
							});
							category.hidden=!matched;
							if (query) category.open=matched;
							else if (category.dataset.wasOpen!=null) { category.open=category.dataset.wasOpen==='true'; delete category.dataset.wasOpen; }
							} else category.hidden=!!query && !unicodeText.fold(category.textContent+' '+category.title).includes(query);
						groupFound=groupFound || !category.hidden;
					});
					group.querySelectorAll('.sbg-service-option').forEach(function(label) {
						if (label.closest('.sbg-rule-category')) return;
						label.hidden=!!query && !unicodeText.fold(label.textContent).includes(query);
						groupFound=groupFound || !label.hidden;
					});
					group.hidden=!groupFound;
					found=found || groupFound && !group.parentElement.hidden;
				});
				var matchesTorrent=query && (unicodeText.fold(_('BitTorrent')).includes(query) || 'bittorrent'.includes(query));
				empty.hidden=found || matchesTorrent;
			}
			selector.addEventListener('change',function() {
				region=selector.value;
				regionButtons.forEach(function(button) { button.setAttribute('aria-pressed',String(button.dataset.region===region)); });
				search.value='';
				filter();
				results.scrollTop=0;
			});
			filter();
			return E('div',{'class':'sbg-service-browser'},[search,results,empty]);
		}
		var torrentSelected = false;
		function torrentOption() {
			return E('label',{'class':'sbg-service-option'},[
				E('input',{type:'checkbox',checked:torrentSelected ? '' : null,disabled:map.readonly ? '' : null,
					change:function(event) { torrentSelected=event.target.checked; }}),
				E('span',{},_('BitTorrent'))
			]);
		}
		var traffic = settings.option(form.DummyValue, '_preset_traffic', _('Traffic rules'));
		traffic.renderWidget = torrentOption;
		traffic.description = _('Matches traffic detected by Xray as BitTorrent.');
		var presetAction = settings.option(form.ListValue, '_preset_action', _('Action'));
		presetAction.value('direct', _('Direct WAN'));
		presetAction.value('proxy', _('Proxy through this route list'));
		presetAction.cfgvalue = function() { return draftAction; };
		presetAction.write = presetAction.remove = function() {};
        var presetPool=poolField(settings,'_route_preset_pool','_preset_action',function() { return !!presetRoute; });
        presetPool.cfgvalue=function() { return draftPool; };
        var presetOutage = settings.option(form.ListValue, '_preset_outage_action', _('On proxy failure'));
        presetOutage.value('block', _('Block'));
        presetOutage.value('wan', _('Through WAN'));
        presetOutage.value('inherit', _('Use profile settings'));
        presetOutage.cfgvalue = function() { return draftOutage; };
        presetOutage.write = presetOutage.remove = function() {};
        presetOutage.depends('_preset_action','proxy');
        presetOutage.depends('_preset_action','keep');
        var retained = settings.option(form.DummyValue, '_preset_retained', _('Other presets'));
        var renderRetained = retained.render;
        retained.render = function() { return Promise.resolve(renderRetained.apply(this, arguments)).then(function(node) { if (!retainedPresets.length) node.style.display = 'none'; return node; }); };
        retained.renderWidget = function() {
            return E('div', {}, retainedPresets.map(function(item) {
                return E('label', {'class':'sbg-retained-preset'}, [E('input', {type:'checkbox', checked:item.selected ? '' : null, disabled:map.readonly ? '' : null,
                    change:function(event) { item.selected = event.target.checked; }}), E('span', {}, item.rule.name || item.rule.preset_key)]);
            }));
        };
        var addPreset = settings.option(form.Button, '_preset_add', _('Selected presets'));
        addPreset.inputtitle = _('Create selected rules');
        addPreset.inputstyle = 'action';
        var renderAddPreset = addPreset.renderWidget;
        addPreset.renderWidget = function() {
            var button = renderAddPreset.apply(this, arguments);
            return E('div', {'class':'sbg-preset-form-actions'}, [button,
                cancelRuleButton({'class':'cbi-button sbg-cancel-rule'},function() {
                    if (creating) return;
                    var scoped=settingsNode.closest('#xroute-rules[open][data-editor="preset"]');
                    delete drafts[presetDraftKey()]; resetDraft();
                    return refreshEditor().then(function() { if (scoped) closeRouteEditor(map.root); });
                }, _('Cancel'))]);
        };
        addPreset.onclick = function() {
			ruleEditorMessage(map.root,'');
            if (creating || map.readonly) return;
            var keys = [];
            Object.keys(presetSelections).forEach(function(country) {
                var selection = presetSelections[country];
                if (selection.geoip) keys.push('geoip:' + country);
                keys = keys.concat(Object.keys(selection.packs).filter(function(key) { return selection.packs[key]; }));
            });
            if (presetMembers && keys.includes('pack:meta'))
                keys = keys.filter(function(key) { return !metaComponents.includes(key); });
            if (torrentSelected) keys.push('traffic:bittorrent');
            var choices = allPresetChoices();
            var checked=new Set(keys), covered=new Set(), detached=new Set();
            assignedPresets(choices).forEach(function(member) {
                var represented=checkedKeys(member.choice);
                if (represented.every(function(key) { return checked.has(key); }))
                    represented.forEach(function(key) { covered.add(key); });
                else detached.add(member.ref);
            });
            keys=keys.filter(function(key) { return !covered.has(key); });
            Object.keys(countries).forEach(function(country) {
                countrySections(country, catalog).forEach(function(group) {
                    var oldGroup = editingVariant && editingVariant.rules.some(function(rule) { return canonicalPresetKey(rule.preset_key) === group.key; });
                    if (group.packs.length > 1 && (!editingVariant || oldGroup) && group.packs.every(function(id) { return keys.indexOf('pack:' + id) >= 0; })) {
                        keys = keys.filter(function(key) { return key.indexOf('pack:') !== 0 || group.packs.indexOf(key.slice(5)) < 0; });
                        keys.push(group.key);
                    }
                });
            });
            var action = presetTarget ? (presetTarget==='wan' ? 'direct' : 'proxy') : presetAction.formvalue('main');
            var policy=presetRoute && targetPolicy(presetRoute);
            var addingToProfile=Boolean(policy) && !editingVariant;
            var outage = addingToProfile ? 'inherit' : presetOutage.formvalue('main') || draftOutage;
            var pool=policy && action==='proxy' ? presetPool.formvalue('main') : '';
            var server=policy && action==='proxy' && !presetTarget ? draftServer : '';
            if (presetRoute && !policy) throw new Error(_('Route list is no longer available.'));
            if (presetTarget && presetTarget!=='wan' && presetTarget!=='proxy') {
                if (!Object.hasOwn(entityNames.labels('pool',uci),presetTarget)) throw new Error(_('Unavailable group'));
                pool=presetTarget;
            }
            var additions = keys.map(function(key) { return choices.find(function(item) { return item.key === key; }); }).filter(Boolean);
            var kept = retainedPresets.filter(function(item) { return item.selected; }).map(function(item) { return item.rule; });
            if (presetMembers && !additions.length && !detached.size && covered.size) {
                delete drafts[presetDraftKey()]; resetDraft();
                return refreshEditor().then(function() { closeRouteEditor(map.root); });
            }
            if ((!additions.length && !kept.length && !detached.size) || (action !== 'direct' && action !== 'proxy' && !(editingVariant && action === 'keep'))) {
                ruleEditorMessage(map.root,_('Select at least one preset.')); return;
            }
            var route=customRoute && JSON.parse(JSON.stringify(customRoute));
            var exitError=route && servers.customExitError(route);
            if (exitError) {
                var message=settingsNode.querySelector('.sbg-custom-route-message');
                message.textContent=exitError;
                message.hidden=false;
                message.scrollIntoView({block:'nearest'});
                return;
            }
            var oldRules = editingVariant ? editingVariant.rules : [];
            var resultingCount = kept.length + additions.reduce(function(count, choice) { return count + Math.max(1, oldRules.filter(function(rule) { return canonicalPresetKey(rule.preset_key) === choice.key; }).length); }, 0);
            if (uci.sections('resproxy', 'rule').length - oldRules.length + resultingCount > 128) {
                ruleEditorMessage(map.root,_('The limit of 128 rules has been reached.')); return;
            }
            var requestedName = addingToProfile ? '' : unicodeText.normalize(variantName.formvalue('main'));
            var usedNames = Object.create(null);
            uci.sections('resproxy', 'rule').forEach(function(rule) { if (!oldRules.some(function(existing) { return existing['.name'] === rule['.name']; })) usedNames[unicodeText.fold(rule.preset_variant_name)] = true; });
            var title = requestedName, n = 1;
            if (addingToProfile) title=unicodeText.cut(additions.map(function(choice) { return choice.label || _('BitTorrent'); }).join(', '),40);
            if (!title) { do { title = _('Variant %d').format(n++); } while (usedNames[unicodeText.fold(title)]); }
            else { var base = title; n = 2; while (usedNames[unicodeText.fold(title)]) { var suffix = ' (' + n++ + ')'; title = unicodeText.cut(base,40 - suffix.length) + suffix; } }
            var variantID = editingVariant && editingVariant.key !== 'legacy' ? editingVariant.key : 'variant-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,8);
            creating = true;
            return map.save(function() {
                if (policy) {
                    policy=targetPolicy(policy.id);
                    if (!policy) throw new Error(_('Route list is no longer available.'));
                    if (route) {
                        var refs=values(policy.rule_refs).map(entityNames.ruleID);
                        if ([route.before,presetAfter].some(function(id) { return id && !refs.includes(id); }))
                            throw new Error(_('Rule no longer exists'));
                    }
                    if (presetLayout) uci.set('resproxy',policy['.name'],'route_cards',JSON.stringify(presetLayout));
                }
                if (route) pool=servers.ensureCustomExit(route);
                else if (server) pool=servers.ensureExit(server,variantID);
                var newIDs = [], addedIDs = [];
                function setName(sid, label) {
                    uci.set('resproxy', sid, 'name', unicodeText.cut(title + ' · ' + label,120));
                    uci.set('resproxy', sid, 'preset_variant', variantID);
                    uci.set('resproxy', sid, 'preset_variant_name', title);
                }
                additions.forEach(function(selected) {
                    var matches = oldRules.filter(function(rule) { return canonicalPresetKey(rule.preset_key) === selected.key; });
                    (matches.length ? matches : [null]).forEach(function(existing) {
                        var nextAction = action === 'keep' ? existing && existing.action || 'direct' : action;
                        var sid = existing ? existing['.name'] : uci.add('resproxy', 'rule');
                        var id = existing ? existing.id : presetID(selected.key, nextAction, uci);
                        if (!existing) addedIDs.push(id);
                        newIDs.push(id);
                        uci.set('resproxy', sid, 'id', id);
                        uci.set('resproxy', sid, 'action', nextAction);
                        uci.set('resproxy', sid, 'proxy_outage_action', outage === 'keep' ? existing ? existing.proxy_outage_action || 'block' : 'wan' : outage);
                        uci.unset('resproxy', sid, 'outage_action');
                        uci.set('resproxy', sid, 'preset_key', selected.key);
                        setName(sid, presetName(selected.key, catalog));
                        if (existing) return;
                        if (selected.wideCountry) { uci.set('resproxy', sid, 'country', selected.wideCountry); uci.set('resproxy', sid, 'geo_mode', 'geosite'); }
                        if (selected.protocols) uci.set('resproxy', sid, 'protocols', selected.protocols);
                        else if (selected.pack || selected.packs) uci.set('resproxy', sid, 'service_packs', selected.packs || [selected.pack]);
                        else { uci.set('resproxy', sid, 'country', selected.country); uci.set('resproxy', sid, 'geo_mode', selected.mode); }
                    });
                });
                kept.forEach(function(rule) {
                    newIDs.push(rule.id);
                    var prefix = (rule.preset_variant_name || '') + ' · ', label = rule.name || rule.preset_key;
                    if (rule.preset_variant_name && label.indexOf(prefix) === 0) label = label.slice(prefix.length);
                    setName(rule['.name'], label);
                    if (action !== 'keep') uci.set('resproxy', rule['.name'], 'action', action);
                    if (outage !== 'keep') uci.set('resproxy', rule['.name'], 'proxy_outage_action', outage);
                    uci.unset('resproxy', rule['.name'], 'outage_action');
                });
                updateRouteReferences(oldRules, newIDs, addedIDs);
                if (policy) {
                    attachRules(targetPolicy(policy.id),newIDs,pool,presetAfter,presetCard,route?.before || presetBefore,route?.card);
                    if (detached.size) {
                        var sid=policy['.name'];
                        var current=uci.get('resproxy',sid);
                        var refs=values(current.rule_refs);
                        var remaining=refs.filter(function(ref) { return !detached.has(ref); });
                        var layout=readCardLayout(current);
                        refs.filter(function(ref) { return detached.has(ref); }).forEach(function(ref) { delete layout[entityNames.ruleID(ref)]; });
                        uci.set('resproxy',sid,'route_cards',JSON.stringify(layout));
                        if (remaining.length) uci.set('resproxy',sid,'rule_refs',remaining);
                        else uci.unset('resproxy',sid,'rule_refs');
                    }
                }
                oldRules.forEach(function(rule) { if (newIDs.indexOf(rule.id) < 0) uci.remove('resproxy', rule['.name']); });
            },Boolean(policy)).then(function(node) {
                delete drafts[presetDraftKey()]; resetDraft();
                return refreshEditor().then(function() { if(policy) closeRouteEditor(node); return node; });
            }).catch(function(error) {
                // Keep staged IDs on retry, even if rpcd acknowledged only part
                // of a failed save. Never create a duplicate variant on retry.
                rememberDraft();
                var priorKey = presetDraftKey(), priorDraft = drafts[priorKey];
                var stagedRules = uci.sections('resproxy', 'rule').filter(function(rule) { return rule.preset_variant === variantID; });
                if (presetMembers && policy && stagedRules.length) {
                    var staged=new Set(stagedRules.map(function(rule) { return rule.id; }));
                    var refs=values(targetPolicy(policy.id)?.rule_refs);
                    presetMembers=refs.filter(function(ref) { return presetMembers.includes(ref) || staged.has(entityNames.ruleID(ref)); });
                    if (presetAfter && !refs.some(function(ref) { return entityNames.ruleID(ref)===presetAfter; }))
                        presetAfter=presetMembers.length ? entityNames.ruleID(presetMembers.at(-1)) : '';
                } else if (stagedRules.length && priorDraft) {
                    editingVariant = {key:variantID,rules:stagedRules}; drafts[variantID] = priorDraft; restoreDraft(variantID);
                }
                creatorOpen = true; persistDrafts();
                ruleEditorMessage(map.root,error.message || String(error));
            }).finally(function() { creating = false; });
        };

        var assigned = settings.option(form.DummyValue, '_preset_assigned', '');
        var renderAssigned = assigned.render;
        assigned.render = function() { return Promise.resolve(renderAssigned.apply(this, arguments)).then(function(node) {
            node.classList.add('sbg-ready-variants');
            var label = node.querySelector('.cbi-value-title'); if (label) label.remove();
            return node;
        }); };
        assigned.renderWidget = function() {
            var variants = {};
            uci.sections('resproxy', 'rule').forEach(function(rule) {
                if (!rule.preset_key || !rule.id) return;
                var key = rule.preset_variant || 'legacy';
                if (!variants[key]) variants[key] = { name:rule.preset_variant_name || _('Ready-made rules'), rules:[] };
                variants[key].rules.push(rule);
            });
            var assignments=uci.sections('resproxy','policy').map(function(policy) {
                return { name:policy.name || policy.id, ids:values(policy.rule_refs).map(entityNames.ruleID) };
            });
            var assignedIDs=new Set(assignments.flatMap(function(policy) { return policy.ids; }));
            var cards = Object.keys(variants).map(function(key) {
                var variant = variants[key], actions = Array.from(new Set(variant.rules.map(function(rule) { return rule.action; })));
                var ids = variant.rules.map(function(rule) { return rule.id; });
                var linked = assignments.filter(function(policy) { return policy.ids.some(function(id) { return ids.includes(id); }); });
                var metadata = [_('%d rules').format(variant.rules.length)];
                if (actions.length === 1) metadata.push(actions[0] === 'direct' ? _('Direct WAN') : _('Proxy through this route list'));
                metadata.push(linked.length ? linked.map(function(policy) { return policy.name; }).join(', ') : _('Not used'));
                var details = E('details', {'class':'sbg-ready-variant'}, [E('summary', {}, [E('strong', {}, variant.name), E('small', {}, metadata.join(' · '))]),
                        E('ul', {'class':'sbg-ready-variant-rules'}, variant.rules.map(function(rule) {
                            var label = presetDisplayName(rule, catalog) || presetName(rule.preset_key, catalog);
                            if (actions.length > 1) label += ' · ' + (rule.action === 'direct' ? _('Direct WAN') : _('Proxy through this route list'));
                            return E('li', {}, label);
                        }))]);
                details.addEventListener('toggle', function() {
                    if (!details.isConnected || creating) return;
                    if (editingVariant && editingVariant.key === key) { creatorOpen = details.open; return; }
                    if (details.open && !map.readonly)
                        editVariant(key, variant).catch(function(error) { ui.addNotification(null, E('p', {}, error.message)); });
                });
                return E('article', {'class':'sbg-ready-card', 'data-variant':key,
                    'data-assigned':ids.every(function(id) { return assignedIDs.has(id); }) ? 'true' : null}, [details,
                    E('div', {'class':'sbg-ready-card-actions'}, [
                        E('button', {type:'button', 'class':'cbi-button cbi-button-negative', disabled:map.readonly ? '' : null,
                            click:function() {
                                if (creating || map.readonly) return;
                                rememberDraft(); delete drafts[key]; resetDraft(); creating = true;
                                return refreshEditor().then(function() { return map.save(function() {
                                    updateRouteReferences(variant.rules, [], []);
                                    variant.rules.forEach(function(rule) { uci.remove('resproxy', rule['.name']); });
                                }); }).finally(function() { creating = false; });
                            }}, _('Delete'))
                    ])
                ]);
            });
            return E('div', {}, cards);
        };
		var groups = map.section(form.TypedSection, 'rule', _('Custom rules'));
		groups.anonymous = true;
		groups.addremove = true;
		groups.addbtntitle = _('Add custom rule');
		groups.max_count = 128;
		var removing;
		function activeCustom() { return map.root?.querySelector('#xroute-rules[open][data-editor="edit-custom"]'); }
		groups.filter = function(section) {
			var rule=uci.get('resproxy',section);
			return section!==removing && rule && !rule.preset_key &&
				!(map._sbgDraftStage && rule.id && activeCustom()?.dataset.ruleId===rule.id);
		};
		function closeCustomEdit(id) {
			var panel=activeCustom();
			if (!panel || panel.dataset.ruleId!==id) return closeRouteEditor(map.root);
			// Edits in the sheet belong to its own Save button. Re-render from
			// the staged configuration before workspace navigation captures fields.
			return groups.render().then(function(node) {
				panel.querySelector('.sbg-custom-rule-section').replaceWith(node);
				map.checkDepends();
				closeRouteEditor(map.root,panel);
			});
		}
		var renderGroups = groups.renderContents;
		groups.renderContents = function() {
			var node = groupHeaders(renderGroups.apply(this, arguments), map, customOpenStates, pendingRule,
				groups.handleRemove.bind(groups),closeCustomEdit,function(route) {
					return servers.newRouteFields(route,function() { Drafts.write('route-rule-editor',pendingRule); },true);
				});
			node.classList.add('sbg-custom-rule-section');
			var title = node.querySelector('h3');
			if (title) {
				title.id = 'xroute-custom-rules';
				title.tabIndex = -1;
			}
			return node;
		};
		groups.handleRemove = function(section) {
			if (removing) return Promise.resolve(map.root);
			var id = uci.get('resproxy', section, 'id');
			removing = section;
			return map.save(function() {
				updateRouteReferences([{id:id}], [], []);
				uci.remove('resproxy', section);
				if(pendingRule && pendingRule.rule===id) { pendingRule=null; Drafts.write('route-rule-editor',null); }
			}, true).finally(function() { removing = null; });
		};
		function addCustomRule(policyID,preference,opener) {
			if (uci.sections('resproxy', 'rule').length >= 128) {
				ruleEditorMessage(map.root,_('The limit of 128 rules has been reached.'));
				return;
			}
			var scope=preference || {}, separate=scope.separate;
			var route=separate && newCustomRoute(separate.parent.id,separate.before,'inherit');
			var title=E('input',{type:'text','class':'cbi-input-text',placeholder:_('For example: Work services through WAN')});
			var targets=E('textarea',{'class':'sbg-rule-target-input',rows:'5',placeholder:'example.com\n*.example.net\n203.0.113.20/32'});
			var protocols=['http','tls','quic','bittorrent'].map(function(key) {
				return E('input',{type:'checkbox',value:key});
			});
			var networkInput=E('select',{},[E('option',{value:''},_('TCP and UDP')),
				E('option',{value:'tcp'},'TCP'),E('option',{value:'udp'},'UDP')]);
			var portInput=E('input',{type:'text','class':'cbi-input-text',placeholder:ports.placeholder});
			var actionInput=E('select',{},[E('option',{value:'direct'},_('Direct WAN')),
				E('option',{value:'proxy'},_('Proxy through this route list'))]);
			var localAlert=E('p',{'class':'alert-message error sbg-rule-editor-alert',role:'alert',hidden:''});
			function message(value) {
				localAlert.textContent=value || '';
				localAlert.hidden=!value;
				if (value) localAlert.scrollIntoView({block:'nearest'});
			}
			function close() {
				if (policyID) closeRouteEditor(map.root);
				else ui.hideModal();
			}
			var cancel=cancelRuleButton({'class':'cbi-button sbg-cancel-rule'},close,_('Cancel'));
			var save=E('button',{type:'button','class':'cbi-button cbi-button-save',click:function() {
				message('');
				save.disabled=cancel.disabled=true;
				Promise.resolve().then(function() {
					var ruleName=unicodeText.normalize(title.value), domainLines=[], ipLines=[];
					var protocolValues=protocols.filter(function(input) { return input.checked; }).map(function(input) { return input.value; });
					var transport=networkInput.value, portValue=portInput.value;
					if (!ruleName || Array.from(ruleName).length>120 || /[\x00-\x1f\x7f-\x9f]/.test(title.value))
						throw new Error(_('Enter a name of up to 120 characters.'));
					if (uci.sections('resproxy','rule').some(function(rule) { return unicodeText.fold(rule.name)===unicodeText.fold(ruleName); }))
						throw new Error(_('This rule name already exists.'));
					lines(targets.value).forEach(function(entry) { (looksLikeIP(entry) ? ipLines : domainLines).push(entry); });
					if (!domainLines.length && !ipLines.length && !protocolValues.length && !transport && !portValue.trim())
						throw new Error(_('Add a domain, IP network or traffic condition.'));
					if (domainLines.length+ipLines.length>4096) throw new Error(_('Maximum: 4096 domain and IP entries per rule.'));
					var portError=ports.validate(null,portValue);
					if (portError!==true) throw new Error(portError);
					var requests=[];
					[['domains',domainLines],['cidrs',ipLines]].forEach(function(entry) {
						var error=inputError(entry[0],entry[1].join('\n'));
						if (error!==true) throw new Error(error);
						entry[1].forEach(function(value) {
							if (inputCache[inputKey(entry[0],value)]!==true) requests.push({kind:entry[0],value:value});
						});
					});
					var ownRoute=route?.exit!=='inherit' && route ? JSON.parse(JSON.stringify(route)) : null;
					var routeError=ownRoute && servers.customExitError(ownRoute);
					if (routeError) throw new Error(routeError);
					return checkInputBatches(requests).then(function() {
						return map.save(function() {
							var policy=policyID && targetPolicy(policyID), pool='';
							if (policyID && !policy) throw new Error(_('Route list is no longer available.'));
							if (uci.sections('resproxy','rule').length>=128) throw new Error(_('The limit of 128 rules has been reached.'));
							var after=scope.after, before=ownRoute ? ownRoute.before : scope.before;
							if (policy && [after,before].filter(Boolean).some(function(id) {
								return !values(policy.rule_refs).map(entityNames.ruleID).includes(id);
							})) throw new Error(_('Rule no longer exists'));
							if (ownRoute) pool=servers.ensureCustomExit(ownRoute);
							else if (scope.target && scope.target!=='wan' && scope.target!=='proxy') {
								if (!Object.hasOwn(entityNames.labels('pool',uci),scope.target)) throw new Error(_('Unavailable group'));
								pool=scope.target;
							}
							if (scope.layout) uci.set('resproxy',policy['.name'],'route_cards',JSON.stringify(scope.layout));
							var sid=uci.add('resproxy','rule'), id=('rule-'+sid).slice(0,32);
							var fields={id:id,name:ruleName,action:ownRoute ? 'proxy' : policy ? (scope.target==='wan' ? 'direct' : 'proxy') : actionInput.value,
								proxy_outage_action:policy ? 'inherit' : 'wan',domains:domainLines,cidrs:ipLines,
								protocols:protocolValues,network:transport,ports:portParts(portValue).join(',')};
							Object.entries(fields).forEach(function(entry) { if (entry[1].length) uci.set('resproxy',sid,entry[0],entry[1]); });
							if (policy) attachRules(targetPolicy(policyID),[id],pool,after,ownRoute?.id || scope.card,before,ownRoute?.card,separate?.parent);
						},true);
					});
				}).then(close).catch(function(error) { message(error.message || String(error)); })
					.finally(function() { save.disabled=cancel.disabled=false; });
			}},_('Add rule'));
			function field(label,input) { return E('label',{'class':'sbg-rule-targets'},[E('span',{},label),input]); }
			var draft=E('div',{'class':'sbg-rule-local-draft sbg-scoped-rule','data-sbg-independent':''},[
				localAlert,field(_('Rule name'),title),field(_('Domains and IP addresses'),targets),
				E('fieldset',{'class':'sbg-draft-protocol'},[E('legend',{},_('Protocol'))].concat(protocols.map(function(input) {
					return E('label',{},[input,input.value === 'bittorrent' ? 'BitTorrent' : input.value.toUpperCase()]);
				}))),
				E('div',{'class':'sbg-custom-traffic'},[field(_('Network'),networkInput),field(_('Destination ports'),portInput)]),
				policyID ? null : field(_('Action'),actionInput), route ? servers.newRouteFields(route,function() { message(''); },true) : null,
				E('div',{'class':'sbg-custom-rule-save'},[save,cancel])
			]);
			if (policyID) {
				openRouteEditor(map.root,'custom',policyID,null,opener);
				map.root.querySelector('#xroute-rules').appendChild(draft);
			} else ui.showModal(_('Add custom rule'),[draft]);
			title.focus({preventScroll:true});
		}
		groups.handleAdd=function() { return addCustomRule(''); };
		var name = groups.option(form.Value, 'name', _('Rule name'));
		name.rmempty = false;
		name.placeholder = _('For example: Work services through WAN');
		name.write = function(section, value) { uci.set('resproxy', section, 'name', unicodeText.normalize(value)); };
		name.cfgvalue = function(section) {
			var rule = uci.get('resproxy', section) || {};
			return rule.name || (displayName(rule) ? rule.id : '');
		};
		name.validate = function(section, value) {
			if (!unicodeText.normalize(value) || Array.from(unicodeText.normalize(value)).length > 120 || /[\x00-\x1f\x7f-\x9f]/.test(value)) return _('Enter a name of up to 120 characters.');
			if (groups.cfgsections().some(function(other) { return other !== section && unicodeText.fold(name.formvalue(other)) === unicodeText.fold(value); })) return _('This rule name already exists.');
			return true;
		};
		var action = groups.option(form.ListValue, 'action', _('Action'));
		action.value('direct', _('Direct WAN'));
		action.value('proxy', _('Proxy through this route list'));
		action.default = 'direct';
		action.rmempty = false;
		var customPool=poolField(groups,'_route_custom_pool','action',function(sid) {
			return pendingRule && uci.get('resproxy',sid,'id')===pendingRule.rule;
		});
		customPool.cfgvalue=function(sid) {
			return pendingRule && uci.get('resproxy',sid,'id')===pendingRule.rule ? pendingRule.pool || '' : '';
		};
		var directChanges = new Set();
		action.write = function(section, value) {
			var id = uci.get('resproxy', section, 'id');
			if (value === 'direct') directChanges.add(id);
			else directChanges.delete(id);
			uci.set('resproxy', section, 'action', value);
		};
		var parseMap = map.parse;
		map.parse = function() {
			return parseMap.apply(this, arguments).then(function() {
				if (directChanges.size) uci.sections('resproxy', 'policy').forEach(function(policy) {
					var refs = values(policy.rule_refs);
					var normalized = refs.map(function(ref) {
						var id = entityNames.ruleID(ref);
						return directChanges.has(id) && !entityNames.ruleBinding(ref).action ? id : ref;
					});
					if (normalized.some(function(ref, index) { return ref !== refs[index]; }))
						uci.set('resproxy', policy['.name'], 'rule_refs', normalized);
				});
				var rule=!map._sbgDraftStage && pendingRule && uci.sections('resproxy','rule').find(function(item) { return item.id===pendingRule.rule; });
				if(rule && rule['.name']!==removing) {
					var policy=targetPolicy(pendingRule.policy);
					if(!policy) throw new Error(_('Route list is no longer available.'));
					var route=pendingRule.route;
					if (route && route.exit!=='inherit') {
						var error=servers.customExitError(route);
						if (error) {
							var message=map.root?.querySelector('.sbg-scoped-rule .sbg-custom-route-message');
							if (message) {
								message.textContent=error;
								message.hidden=false;
								message.scrollIntoView({block:'nearest'});
							}
							throw new Error(error);
						}
						var separate=pendingRule.separate;
						var refs=values(policy.rule_refs).map(entityNames.ruleID);
						if (refs.includes(rule.id)) return;
						if ([separate.after,route.before].some(function(id) { return id && !refs.includes(id); }))
							throw new Error(_('Rule no longer exists'));
					var pool=servers.ensureCustomExit(route);
						uci.set('resproxy',rule['.name'],'action','proxy');
						attachRules(policy,[rule.id],pool,separate.after,route.id,route.before,route.card,separate.parent);
						return;
					}
					var poolID=rule.action==='proxy' ? customPool.formvalue(rule['.name']) : '';
					if (pendingRule.target) {
						poolID=pendingRule.pool;
						if (poolID && !Object.hasOwn(entityNames.labels('pool',uci),poolID)) throw new Error(_('Unavailable group'));
						uci.set('resproxy',rule['.name'],'action',pendingRule.target==='wan' ? 'direct' : 'proxy');
					}
					attachRules(policy,[rule.id],poolID,pendingRule.after,pendingRule.card,pendingRule.before);
				}
			});
		};
        var outage = groups.option(form.ListValue, 'proxy_outage_action', _('On proxy failure'));
        outage.depends('action', 'proxy');
        outage.value('block', _('Block'));
        outage.value('wan', _('Through WAN'));
        outage.value('inherit', _('Use profile settings'));
        outage.default = 'wan';
        outage.rmempty = false;
        outage.retain = true;
        outage.write = function(section, value) { uci.set('resproxy', section, 'proxy_outage_action', value); uci.unset('resproxy', section, 'outage_action'); };
		var protocol = groups.option(CheckboxList, 'protocols', _('Protocol'));
		['http', 'tls', 'quic', 'bittorrent'].forEach(function(value) { protocol.value(value, value.toUpperCase()); });
		protocol.rmempty = true;
		var network = groups.option(form.ListValue, 'network', _('Network'));
		network.value('', _('TCP and UDP'));
		network.value('tcp', 'TCP'); network.value('udp', 'UDP'); network.rmempty = true;
		var ports = groups.option(form.Value, 'ports', _('Destination ports'));
		ports.placeholder = '80,443,1000-2000'; ports.rmempty = true;
		function portParts(value) {
			return value.split(',').map(function(part) { return part.trim(); });
		}
		ports.write = function(section, value) { uci.set('resproxy', section, 'ports', portParts(value).join(',')); };
		ports.validate = function(section, value) {
			if (!value) return true;
			return value.length <= 512 && portParts(value).every(function(part) {
				if (!/^\d+(-\d+)?$/.test(part)) return false;
				var range = part.split('-').map(Number);
				return range[0] >= 1 && range[0] <= 65535 && (range.length === 1 || range[1] >= range[0] && range[1] <= 65535);
			}) || _('Use ports 1–65535 separated by commas, or ranges such as 1000-2000.');
		};
		var domains = groups.option(form.TextValue, 'domains', _('Domains — one per line'));
		domains.rows = 6;
		domains.placeholder = 'example.com\nfull:login.example.com';
		domains.rmempty = true;
		domains.description = _('Domain names may use any language. keyword: matches ASCII text; regexp: keeps its own flags.');
		var cidrs = groups.option(form.TextValue, 'cidrs', _('IP networks — one per line'));
		cidrs.rows = 6;
		cidrs.placeholder = '203.0.113.0/24';
		cidrs.rmempty = true;
		cidrs.description = _('Optional. A rule may match only ports or a detected protocol. Leave domains and IP empty in that case.');
		[domains,cidrs].forEach(function(field) { field.cfgvalue=function(sid) {
			var saved=uci.get('resproxy',sid,field.option);return Array.isArray(saved) ? saved.join('\n') : saved;
		}; });
		var inputCache = Object.create(null);
		function inputKey(kind, value) { return JSON.stringify([kind, value]); }
		function inputError(kind, value) {
			var entries = lines(value);
			if (entries.length > 4096) return _('Maximum: 4096 domain and IP entries per rule.');
			for (var i=0; i<entries.length; i++) {
				var entry=entries[i];
				if (new TextEncoder().encode(entry).length > 1032 || /\s/.test(entry)) return _('Use one domain or IP expression per line.');
				if (kind==='domains' && /^keyword:/i.test(entry) && /[^\x00-\x7f]/.test(entry.slice(8)))
					return _('Use full: or domain: for international names; keyword: uses ASCII.');
				var cached=inputCache[inputKey(kind,entry)];
				if (typeof cached==='string') return cached;
			}
			return true;
		}
		domains.validate = function(section,value) { return inputError('domains',value); };
		cidrs.validate = function(section,value) { return inputError('cidrs',value); };
		function checkInputBatches(requests) {
			if (!requests.length) return Promise.resolve();
			var first=requests[0], batch=[], items=[], bytes=0;
			while (requests.length && requests[0].kind===first.kind && batch.length<256 && bytes+requests[0].value.length*3<16000) {
				var item=requests.shift();items.push(item);batch.push(item.value);bytes+=item.value.length*3+8;
			}
			var request={};request[first.kind]=batch;
			return fs.exec('/usr/libexec/resproxy-validate-rule',[JSON.stringify(request)]).then(function(reply) {
				if (reply.code!==0) throw new Error(_('Rule input could not be validated. Retry saving.'));
				var result=JSON.parse(reply.stdout);
				if (result.valid===true) {
					batch.forEach(function(value) { inputCache[inputKey(first.kind,value)]=true; });
					return checkInputBatches(requests);
				}
				if (result.field!==first.kind || !Number.isInteger(result.index) || result.index<0 || result.index>=batch.length)
					throw new Error(_('Rule input could not be validated. Retry saving.'));
				inputCache[inputKey(first.kind,batch[result.index])]=first.kind==='domains' ? _('Invalid domain expression.') : _('Enter IPv4, IPv6 or CIDR networks, one per line.');
				var bad=items[result.index], widget=bad.field?.getUIElement(bad.section);
				if (widget && widget.triggerValidation) widget.triggerValidation();
				throw new Error(inputCache[inputKey(first.kind,batch[result.index])]);
			});
		}
		var matchFields = [domains, cidrs, protocol, network, ports];
		function ruleMatchValue(rule, field) {
			var current = field.formvalue(rule['.name']);
			if (current != null) return current;
			// A session refresh can load committed rows before their widgets exist.
			var saved = rule[field.option];
			return Array.isArray(saved) && (field === domains || field === cidrs) ? saved.join('\n') : saved;
		}
		function ruleInputSnapshot() {
			return JSON.stringify(uci.sections('resproxy','rule').filter(function(rule) { return groups.filter(rule['.name']); }).map(function(rule) {
				var sid=rule['.name'];
				return [sid, matchFields.map(function(field) { return ruleMatchValue(rule, field); }), rule.country, rule.service_packs, rule.list_url, rule.inbounds];
			}));
		}
		groups.parse = function() {
			var checkedSnapshot=ruleInputSnapshot();
			var invalid = uci.sections('resproxy', 'rule').find(function(saved) {
				var section = saved['.name'];
				var savedCondition = String(saved.country || '').trim() || values(saved.service_packs).length
					|| String(saved.list_url || '').trim() || values(saved.inbounds).length;
				return groups.filter(section) && !savedCondition && !matchFields.some(function(field) {
					var current = ruleMatchValue(saved, field); return Array.isArray(current) ? current.length > 0 : !!String(current || '').trim();
				});
			});
			if (invalid) {
				customOpenStates[invalid['.name']] = true;
				if (map.root) Array.from(map.root.querySelectorAll('.sbg-custom-rule-settings')).forEach(function(details) {
					if (details.getAttribute('data-rule-section') === invalid['.name']) {
						details.open = true;
						var panel = details.closest('.sbg-routing-panel');
						if (panel) panel.open = true;
					}
				});
				return Promise.reject(new Error(_('Add a domain, IP network or traffic condition.')));
			}
			var section=this, requests=[];
			uci.sections('resproxy','rule').filter(function(rule) { return groups.filter(rule['.name']); }).forEach(function(rule) {
				var sid=rule['.name'], domainValue=ruleMatchValue(rule, domains), ipValue=ruleMatchValue(rule, cidrs);
				var domainLines=lines(domainValue), ipLines=lines(ipValue);
				if (domainLines.length+ipLines.length>4096) throw new Error(_('Maximum: 4096 domain and IP entries per rule.'));
				[ ['domains',domains,domainLines,domainValue],['cidrs',cidrs,ipLines,ipValue] ].forEach(function(field) {
					var localError=inputError(field[0],field[3]);
					if (localError!==true) {
						var widget=field[1].getUIElement(sid);if(widget && widget.triggerValidation)widget.triggerValidation();
						throw new Error(localError);
					}
					field[2].forEach(function(value) { if (inputCache[inputKey(field[0],value)]!==true) requests.push({kind:field[0],value:value,section:sid,field:field[1]}); });
				});
			});
			return checkInputBatches(requests).then(function() {
				// Native validation may yield to edits or Add/Remove actions. Stock
				// LuCI parses live fields synchronously below; reject a changed
				// snapshot before any unchecked value or new row can reach Save.
				if (ruleInputSnapshot()!==checkedSnapshot) throw new Error(_('Rule changed during validation. Save again.'));
				return Drafts.parseRenderedRows(section, name);
			});
		};
        var common = map.section(form.NamedSection, 'main', 'main', _('Global exceptions and IPv6'));
        common.addremove = false;
        common.description = _('Applies to network-device traffic in all route lists.');
        var renderCommon = common.renderContents;
        common.renderContents = function() {
            var node = renderCommon.apply(this, arguments);
            node.classList.add('sbg-capture-settings');
            node.querySelector('.cbi-section-node').id = 'cbi-resproxy-capture-settings';
            return node;
        };
        var ipv6 = common.option(form.ListValue, 'ipv6_mode', _('IPv6 handling'));
        ipv6.value('proxy', _('Through proxy'));
        ipv6.value('direct', _('Direct — without proxy'));
        ipv6.value('block', _('Block internet access'));
        ipv6.default = 'proxy';
        ipv6.rmempty = false;
        ipv6.description = _('Blocking TCP/UDP preserves local IPv6. Ping follows its separate setting.');
        var ping = common.option(form.Flag, 'block_ping', _('Block WAN ping'));
        ping.default = '0';
        ping.rmempty = false;
        var bypass = common.option(form.TextValue, 'bypass_cidrs', _('Direct IP addresses and networks'));
        bypass.rows = 13;
        bypass.rmempty = true;

        var detection;
        function userEntries(value) {
            return String(value || '').split(/\r?\n/).map(function(line) { return line.split('#')[0].trim(); }).filter(Boolean);
        }
        bypass._sbgDraftSchema = 2;
        bypass._sbgMigrateDraft = function(stored) {
            if (stored.schema === this._sbgDraftSchema) return;
            // Old versions could save detected rows before a baseline had been captured.
            ['value','base','staged'].forEach(function(key) {
                if (typeof stored[key] === 'string')
                    stored[key] = stored[key].split(/\r?\n/).filter(function(line) { return !line.includes(' # '); }).join('\n');
            });
            stored.schema = this._sbgDraftSchema;
        };
        bypass.cfgvalue = function(section) {
            return values(uci.get('resproxy', section, 'bypass_cidrs')).join('\n');
        };
        function refreshDetected() {
            var textarea = map.root?.querySelector('[data-name="bypass_cidrs"] textarea');
            if (!textarea?.isConnected || textarea.closest('details:not([open])')) return;
            if (!detection) detection=fs.exec('/usr/libexec/resproxy-rulesets').then(function(result) {
                if (result.code !== 0 || !textarea.isConnected) return;
                var next = JSON.parse(result.stdout).automatic_ips;
                if (!Array.isArray(next)) return;
                var list = textarea.parentElement.querySelector('.sbg-detected-ips');
                if (!list && next.length) {
                    list = E('div', {'class':'sbg-detected-ips'});
                    textarea.after(list);
                }
                if (list) {
                    list.hidden = !next.length;
                    list.replaceChildren(E('p',{},_('Automatically detected addresses')),
                        E('ul',{},next.map(function(item) { return E('li',{dir:'auto'},item.ip + ' · ' + item.source); })));
                }
            }).catch(function() {}).finally(function() { detection=null; });
            return detection;
        }
        bypass.write = function(section, value) {
            var entries = userEntries(value);
            if (entries.length) uci.set('resproxy', section, 'bypass_cidrs', entries);
            else uci.unset('resproxy', section, 'bypass_cidrs');
        };
        bypass.validate = function(section, value) {
            var entries = userEntries(value);
            if (entries.length > 256) return _('Maximum: 256 IP addresses or networks.');
            var validator = {
                factory: validation,
                apply: function(type, value, args) { if (value != null) this.value = value; return validation.types[type].apply(this, args); },
                assert: function(condition) { return !!condition; }
            };
            return entries.every(function(entry) {
                return !/[%;]/.test(entry) && !/^::ffff:/i.test(entry) &&
                    (entry.includes('/') ? /\/\d+$/.test(entry) && validator.apply('cidr', entry) : validator.apply('ipaddr', entry, ['nomask']));
            }) ||
                _('Enter IPv4, IPv6 or CIDR networks, one per line.');
        };
        bypass.description = _('Enter IPv4, IPv6 or CIDR networks, one per line.');
		var updates = map.section(form.NamedSection, 'main', 'main', _('Rule database updates'));
		updates.addremove = false;
		var renderUpdates = updates.renderContents;
		updates.renderContents = function() {
			var node = renderUpdates.apply(this, arguments);
			node.classList.add('sbg-rule-updates');
			node.querySelector('.cbi-section-node').id = 'cbi-resproxy-rule-updates';
			return node;
		};
		var interval = updates.option(IntervalValue.Value, 'ruleset_update_interval_seconds', _('Automatic update interval'));
		interval.datatype = 'ufloat';
		interval.description = _('Applies to all loaded rule databases. Minimum: 1 hour; maximum: 7 days.');
		interval.default = '86400';
		interval.rmempty = false;
		var refresh = updates.option(form.Button, '_rulesets_refresh', _('Update now'));
		refresh.inputtitle = _('Update rules');
		refresh.inputstyle = 'action';
		refresh.onclick = function() {
			return fs.exec('/usr/libexec/resproxy-rulesets-refresh').then(function(result) {
				if (result.code !== 0)
					throw new Error(result.stderr || _('Catalog update request failed.'));
				ui.addNotification(null, E('p', {}, _('Catalog update requested. Current routes remain active.')));
			}).catch(function(error) {
				ui.addNotification(null, E('p', {}, String(error)));
			});
		};
        var cachedEditor = savedEditor;
        if (cachedEditor && cachedEditor.open) {
            var activeKey = cachedEditor.active;
            if (activeKey !== '_new') {
                var activeRules = uci.sections('resproxy', 'rule').filter(function(rule) { return rule.preset_key && (rule.preset_variant || 'legacy') === activeKey; });
                if (activeRules.length) loadVariant(activeKey, {name:activeRules[0].preset_variant_name || _('Ready-made rules'),rules:activeRules});
                else activeKey = '_new';
            }
            if (activeKey === '_new' && (restoreDraft(presetDraftKey()) || presetRoute)) creatorOpen = true;
            if (presetMembers) addPreset.inputtitle=assignedPresets(allPresetChoices()).length ? _('Save changes') : _('Add');
        }
        // This editor owns a draft per variant. A second, page-wide snapshot
        // must not restore virtual fields from another variant over that state.
        settings.children.forEach(function(field) { field._sbgOwnDraft = true; });
        function focusCustomDraft() {
            openRouteEditor(map.root,'custom',pendingRule.policy);
            var input=map.root.querySelector('.sbg-scoped-rule input[id$=".name"]');
            if (input) input.focus();
        }
        return {
            editors: [settings, groups],
            common: common,
            updates: updates,
            refreshDetected: refreshDetected,
            editExisting: function(id, policy, anchor, opener) {
                if (pendingRule && targetPolicy(pendingRule.policy)) return focusCustomDraft();
                var rule=uci.sections('resproxy','rule').find(function(item) { return item.id===id; });
                if (!rule) throw new Error(_('Rule no longer exists'));
                var panel=map.root.querySelector('#xroute-rules');
                if (panel.open && panel.dataset.owner===policy && panel.dataset.anchor===anchor && panel.dataset.ruleId===id) {
                    return editorDiscard(panel)?.();
                }
                var details=Array.from(map.root.querySelectorAll('.sbg-custom-rule-settings'));
                panel.querySelectorAll('.sbg-custom-rule-card[data-sbg-independent]').forEach(function(card) {
                    card.removeAttribute('data-sbg-independent');
                });
                openRouteEditor(map.root,'edit-custom',policy,anchor,opener);
                panel.dataset.ruleId=id;
                var selected=details.find(function(item) {
                    return item.dataset.ruleSection===rule['.name'];
                });
                if (!selected) throw new Error(_('Rule no longer exists'));
                settingsNode.querySelectorAll('.sbg-ready-variant[open], .sbg-preset-editor[open]').forEach(function(card) { card.open=false; });
                details.forEach(function(card) { card.open=card===selected; });
                expandCustomFields(selected);
                selected.closest('.sbg-custom-rule-card').setAttribute('data-sbg-independent','');
                var input=selected.querySelector('input[id$=".name"]');
                var dialog=selected.closest('.sbg-rule-sheet-dialog');
                if (dialog) dialog.scrollTop=0;
                if (input) input.focus({preventScroll:true});
            },
            startForRoute: function(sid, kind, preference, opener) {
                function start(node) {
                    var policy=uci.get('resproxy',uci.resolveSID('resproxy',sid) || sid,'id');
                    if (!policy) throw new Error(_('Route list is no longer available.'));
                    if (kind==='custom') return addCustomRule(policy,preference,opener);
                    rememberDraft(); resetDraft(); presetRoute=policy; draftCountry='ww';
                    presetLayout=preference?.layout || null;
                    var members=[];
                    if (kind==='preset' && preference?.refs) {
                        presetMembers=preference.refs.slice();
                        presetCard=preference.card;
                        members=assignedPresets(allPresetChoices());
                        members.forEach(function(member) { checkPreset(member.choice); });
                        var selectedKey=canonicalPresetKey(preference.presetKey);
                        var focused=members.find(function(member) { return member.choice.key===selectedKey; });
                        draftCountry=focused?.choice.country || members.find(function(member) { return member.choice.country; })?.choice.country || 'ww';
                    }
                    if (kind==='route') customRoute=newCustomRoute(preference.card,preference.before,'');
                    if (!presetMembers) restoreDraft(presetDraftKey());
                    draftOutage='inherit';
                    if (customRoute) {
                        customRoute.before=preference.before;
                        presetTarget='proxy';
                        presetAfter=preference.after;
                        presetCard=customRoute.id;
                        draftAction='proxy';
                        draftPool=draftServer='';
                    } else if (preference) {
                        presetTarget=preference.target;
                        presetAfter=preference.after;
                        presetBefore=preference.before || '';
                        presetCard=preference.card;
                        draftAction=preference.target==='wan' ? 'direct' : 'proxy';
                        draftPool=entityNames.labels('pool',uci)[preference.target] ? preference.target : '';
                        draftServer='';
                    }
                    creatorOpen=true; persistDrafts();
                    addPreset.inputtitle=members.length ? _('Save changes') : _('Add');
                    openRouteEditor(node,'preset',policy,null,opener);
                    return refreshEditor(true);
                }
                if (pendingRule && targetPolicy(pendingRule.policy)) return Promise.resolve().then(focusCustomDraft);
                return uci.get('resproxy',sid,'id') ? Promise.resolve().then(function() { return start(map.root); }) : map.save().then(start);
            },
            bind: function(node, page) {
                ['input', 'change', 'widget-change'].forEach(function(type) {
                    node.addEventListener(type, function(event) {
                        if (settingsNode && settingsNode.contains(event.target)) rememberDraft();
                    });
                });
                page.onLeave(rememberDraft);
                var prepare=page.beforeLeave;
                page.beforeLeave=function() {
                    rememberDraft();
                    return prepare?.();
                };
                page.listen(map.root, 'sbg-routes-reverted', function() { reverted=true; });
            }
        };
	}
});
