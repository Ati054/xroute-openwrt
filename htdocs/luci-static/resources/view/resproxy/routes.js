'use strict';
'require view.resproxy.appearance as sbgTheme';
'require view.resproxy.monitor as sharedMonitor';
'require view.resproxy.routing_screen as routeScreen';
'require view.resproxy.rulesets as ruleEditor';
'require view.resproxy.page as Page';
'require view.resproxy.drafts as Drafts';
'require form';
'require validation';
'require view.resproxy.location_picker as locationPicker';
'require view.resproxy.static_clients as staticClients';
'require uci as systemUci';
'require view.resproxy.source_session as sourceSession';
'require fs';
'require ui';
'require rpc';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.entity_names as entityNames';
'require view.resproxy.unicode_text as unicodeText';
'require view.resproxy.runtime_status as runtimeStatus';
'require view.resproxy.route_apply as routeApply';
'require view.resproxy.wizard_dialog as wizardDialog';

var E = safeDOM.create;
var readLeases=rpc.declare({object:'luci-rpc',method:'getDHCPLeases',expect:{'':{}}});

function values(value) {
	if (!value)
		return [];
	return Array.isArray(value) ? value.slice() : String(value).trim().split(/\s+/);
}

function readRouteCards(value) {
	try {
		return new Map(Object.entries(JSON.parse(value || '{}')).filter(function(entry) {
			return entry[0]!=='@undefined' && typeof entry[1]?.id==='string' && entry[1].id;
		}));
	} catch (_) { return new Map(); }
}

function routePools(refs, cards) {
	var reserved=Array.from(cards).filter(function(entry) { return entry[0].startsWith('@'); }).map(function(entry) { return entry[1].pool; });
	return reserved.concat(refs.flatMap(function(ref) {
		return [entityNames.rulePool(ref),cards.get(entityNames.ruleID(ref))?.pool].filter(Boolean);
	})).filter(Boolean);
}

function scopedPolicy(policy) {
	return values(policy.source_cidrs).length > 0 || values(policy.source_macs).length > 0;
}

function clientCIDR(value) {
	var parts=value.trim().toLowerCase().split('/'), address=parts[0];
	if (parts.length>2 || (parts.length===2 && !/^\d{1,3}$/.test(parts[1]))) return null;
	var ipv4=validation.parseIPv4(address), ipv6=!ipv4 && validation.parseIPv6(address);
	if (!ipv4 && !ipv6) return null;
	var limit=ipv4 ? 32 : 128, prefix=parts.length===2 ? Number(parts[1]) : limit;
	if (prefix>limit) return null;
	var words=ipv4 || ipv6, width=ipv4 ? 8 : 16;
	var mask=(1 << width)-1;
	for (var i=0;i<words.length;i++) {
		var bits=Math.max(0,Math.min(width,prefix-i*width));
		words[i]&=mask << (width-bits);
	}
	if (ipv4) return words.join('.')+'/'+prefix;
	return new URL('http://['+words.map(function(word) { return word.toString(16); }).join(':')+']').hostname.slice(1,-1)+'/'+prefix;
}

function targetLabel(target, names) {
	if (target==='wan') return _('Direct WAN');
	if (target==='proxy') return _('Through proxy');
	if (target==='block') return _('Block');
	return names[target] || _('Unavailable group');
}

function serverPicker(inventory, limit, uci) {
	function paths() { return Object.assign({},entityNames.labels('cascade',uci),entityNames.labels('system_vpn',uci)); }
	function availablePaths() {
		var used=new Set(uci.sections('resproxy','pool').map(function(pool) { return pool.connection_target; }));
		return Object.entries(paths()).filter(function(entry) { return !used.has(entry[0]); });
	}
	function servers() {
		var sources=locationPicker.configuredSourceNames(uci), result=new Map();
		(inventory.nodes || []).forEach(function(node) {
			if (node.value && sources[node.subscription]) result.set(node.value,node);
		});
		return result;
	}
	var countryNames;
	try { countryNames=new Intl.DisplayNames([document.documentElement.lang || 'en'],{type:'region'}); } catch (_) {}
	function countryLabel(code) { return countryNames ? countryNames.of(code) : code; }
	function ensureExit(value, owner) {
		var path=value.startsWith('connection:') ? value.slice('connection:'.length) : '';
		var country=value.startsWith('country:') ? value.slice('country:'.length) : '';
		var catalog=!path && servers();
		var label=path ? paths()[path] : country ?
			Array.from(catalog.values()).some(function(node) { return node.country===country; }) && countryLabel(country) :
			catalog.get(value)?.label;
		if (!label) throw new Error(_('Unavailable selection'));
		function write(sid) {
			if (owner) uci.set('resproxy',sid,'route_creator',owner);
			if (path) {
				uci.set('resproxy',sid,'connection_target',path);
				uci.unset('resproxy',sid,'selection_order');
			} else {
				uci.unset('resproxy',sid,'connection_target');
				uci.set('resproxy',sid,'selection_order',[value]);
			}
		}
		var pools=uci.sections('resproxy','pool');
		var existing=owner && pools.find(function(pool) { return pool.route_creator===owner; });
		if (!existing) return addExit(label,'best',write);
		var sid=existing['.name'];
		uci.set('resproxy',sid,'name',exitName(label,pools.filter(function(pool) { return pool.id!==existing.id; })));
		write(sid);
		return existing.id;
	}
	function exitName(label, pools) {
		var base=unicodeText.cut(String(label || '').replace(/[\u0000-\u001f\u007f-\u009f]/g,''),120) || _('Server');
		var used=new Set(pools.map(function(pool) { return unicodeText.fold(pool.name || pool.id); }));
		var name=base;
		for (var i=2; used.has(unicodeText.fold(name)); i++) {
			var suffix=' ('+i+')';
			name=unicodeText.cut(base,120-suffix.length)+suffix;
		}
		return name;
	}
	function addExit(label, mode, write) {
		var pools=uci.sections('resproxy','pool');
		if (pools.length>=limit) throw new Error(_('Up to %d separate exits can be saved.').format(limit));
		var sid=uci.add('resproxy','pool');
		var id=entityNames.ensureID(sid,'pool','',uci);
		uci.set('resproxy',sid,'name',exitName(label,pools));
		uci.set('resproxy',sid,'mode',mode);
		write(sid);
		return id;
	}
	function routeConnections() {
		var choices=Object.create(null);
		var sourceNames=locationPicker.configuredSourceNames(uci);
		uci.sections('resproxy','subscription').forEach(function(source) {
			if (source.kind==='manual' && Object.hasOwn(sourceNames,source.id))
				choices[subscriptionTarget+source.id]=sourceNames[source.id];
		});
		Object.entries(paths()).forEach(function(entry) {
			choices['connection:'+entry[0]]=entry[1];
		});
		return choices;
	}
	function newRouteFields(state, onChange, useCardRoute) {
		var control=E('select',{},[
			useCardRoute ? E('option',{value:'inherit'},_('Same as card')) :
				E('option',{value:'',disabled:''},_('Choose a connection')),
			E('option',{value:'servers'},_('Servers from subscriptions')),
			...Object.entries(routeConnections()).map(function(entry) { return E('option',{value:entry[0]},entry[1]); })
		]);
		control.value=state.exit;
		if (control.selectedIndex<0) {
			if (useCardRoute && state.exit) {
				control.appendChild(E('option',{value:state.exit,disabled:''},_('Unavailable selection')));
				control.value=state.exit;
			} else control.value=useCardRoute ? 'inherit' : '';
		}
		state.exit=control.value;
		var mode=E('select',{},[E('option',{value:'best'},_('Best available')),
			E('option',{value:'priority'},_('Priority / reserve'))]);
		mode.value=state.mode;
		var message=E('p',{'class':'sbg-custom-route-message',role:'alert',hidden:''});
		function changed() { message.hidden=true; onChange(); }
		var picker=locationPicker.whenInventoryVisible(inventory,function() {
			return locationPicker.picker(state.selection,inventory,state.mode,changed,false,uci);
		});
		var serverFields=E('div',{'class':'sbg-custom-route-servers',hidden:control.value==='servers' ? null : ''},[
			E('label',{'class':'sbg-service-path'},[E('span',{},_('Selection mode')),mode]),picker
		]);
		control.addEventListener('change',function() {
			state.exit=control.value;
			serverFields.hidden=state.exit!=='servers';
			if (state.exit==='servers') picker.dispatchEvent(new Event('sbg-load-inventory'));
			changed();
		});
		mode.addEventListener('change',function() {
			state.mode=mode.value;
			serverFields.querySelector('.sbg-location-picker')?.dispatchEvent(new CustomEvent('sbg-selection-mode',{detail:state.mode}));
			changed();
		});
		return E('div',{'class':'sbg-custom-route-fields'},[
			E('label',{'class':'sbg-service-path'},[E('span',{},_('Connection')),control]),serverFields,message
		]);
	}
	function customExitError(state) {
		if (state.exit==='servers') {
			if (inventory.load && !inventory.nodes) return _('Loading…');
			var source=state.selection.kind==='filter' ? state.selection.source : '*';
			return locationPicker.selectionError(state.selection) ||
				(!locationPicker.hasCandidates(state.selection,inventory,source,uci) ? _('Unavailable selection') : '');
		}
		if (Object.hasOwn(routeConnections(),state.exit)) return '';
		return state.exit ? _('Unavailable selection') : _('Choose a connection');
	}
	function ensureCustomExit(state) {
		var error=customExitError(state);
		if (error) throw new Error(error);
		var target=state.exit.startsWith('connection:') ? state.exit.slice('connection:'.length) : '';
		var source=state.exit.startsWith(subscriptionTarget) ? state.exit.slice(subscriptionTarget.length) : '';
		var mode=state.exit==='servers' ? state.mode : 'best';
		var selection=state.selection;
		var label=routeConnections()[state.exit];
		if (state.exit==='servers') {
			var locations=selection.kind==='filter' ? selection.countries.map(function(code) { return 'country:'+code; }) : selection.order;
			var first=locations[0] || '';
			var country=/^country:([A-Z]{2})$/i.exec(first)?.[1];
			var firstLabel=country ? countryLabel(country.toUpperCase()) : servers().get(first)?.label;
			label=firstLabel || _('Servers from subscriptions');
			if (firstLabel && locations.length>1) label=_('%s and %d more').format(firstLabel,locations.length-1);
		}
		function write(sid) {
			uci.set('resproxy',sid,'route_creator',state.id);
			if (target) uci.set('resproxy',sid,'connection_target',target);
			else uci.unset('resproxy',sid,'connection_target');
			if (!source && !target) return locationPicker.writeSelection(sid,selection,false,uci);
			['selection_countries','selection_protocols','selection_include','selection_exclude','selection_view'].forEach(function(option) {
				uci.unset('resproxy',sid,option);
			});
			if (source) {
				uci.set('resproxy',sid,'selection_source',source);
				uci.set('resproxy',sid,'selection_order',['all:*']);
			} else {
				uci.unset('resproxy',sid,'selection_source');
				uci.unset('resproxy',sid,'selection_order');
			}
		}
		var pools=uci.sections('resproxy','pool');
		var staging=pools.find(function(pool) { return pool.route_creator===state.id; });
		if (!staging) return addExit(label,mode,write);
		uci.set('resproxy',staging['.name'],'name',exitName(label,pools.filter(function(pool) { return pool.id!==staging.id; })));
		uci.set('resproxy',staging['.name'],'mode',mode);
		write(staging['.name']);
		return staging.id;
	}
	function choose(trigger, onChoose, current) {
		if (inventory.load && !inventory.nodes)
			return inventory.load().then(function() { return choose(trigger,onChoose,current); }).catch(function() {
				ui.addNotification(null,E('p',{},_('Catalog read failed.')));
			});
		var sources=locationPicker.configuredSourceNames(uci);
		var catalog=Array.from(servers().values());
		var countries=Array.from(new Set(catalog.map(function(node) { return node.country; }).filter(function(code) {
			return /^[A-Z]{2}$/i.test(code);
		}))).map(function(code) {
			var label=countryLabel(code);
			return {value:'country:'+code,label:label,search:unicodeText.fold(label+' '+code)};
		}).sort(function(a,b) { return a.label.localeCompare(b.label); });
		var entries=catalog.map(function(node) {
			var label=locationPicker.nodeLabel(node,sources[node.subscription]);
			return { value:node.value,label:label,search:unicodeText.fold([label,node.country,node.city].join(' ')) };
		});
		var selected=current || '', saving=false;
		var kind=E('select',{'aria-label':_('Choose a country or server')},[
			E('option',{value:'countries'},_('Countries')),E('option',{value:'servers'},_('Servers'))
		]);
		kind.value=(!current || current.startsWith('country:')) && countries.length ? 'countries' : 'servers';
		var search=E('input',{type:'search',placeholder:_('Search'),'aria-label':_('Search')});
		var list=E('select',{size:'7','aria-label':_('Servers'),dir:'auto'});
		var empty=E('p',{role:'status'},_('No matching nodes.'));
		var message=E('p',{role:'alert',hidden:''});
		var cancel=E('button',{type:'button','class':'cbi-button',click:function() {
			ui.hideModal(); trigger.focus({preventScroll:true});
		}},_('Cancel'));
		var confirm=E('button',{type:'button','class':'cbi-button cbi-button-action',click:function() {
			if (saving || !list.value) return;
			saving=true;
			var value=list.value;
			[kind,search,list,cancel,confirm].forEach(function(control) { control.disabled=true; });
			message.hidden=true;
			return Promise.resolve().then(function() { return onChoose(value); }).then(function(focus) {
				ui.hideModal();
				(focus || trigger).focus({preventScroll:true});
			}).catch(function(error) {
				saving=false;
				[kind,search,list,cancel,confirm].forEach(function(control) { control.disabled=false; });
				message.textContent=error.message || String(error);
				message.hidden=false;
			});
		}},_('Use selection'));
		function render() {
			var query=unicodeText.fold(search.value);
			var matches=(kind.value==='countries' ? countries : entries).filter(function(entry) { return entry.search.includes(query); });
			var options=document.createDocumentFragment();
			matches.forEach(function(entry) { options.appendChild(E('option',{value:entry.value},entry.label)); });
			list.replaceChildren(options);
			list.value=selected;
			list.hidden=matches.length===0;
			empty.hidden=!list.hidden;
			confirm.disabled=!list.value;
		}
		search.addEventListener('input',render);
		kind.addEventListener('change',function() { search.value=''; render(); });
		list.addEventListener('change',function() { selected=list.value; confirm.disabled=!selected; });
		render();
		ui.showModal(_('Choose a country or server'),[kind,search,list,empty,message,
			E('div',{'class':'right'},[cancel,' ',confirm])], 'sbg-server-dialog');
		search.focus();
	}
	function connectionLabel(value) {
		if (value.startsWith('connection:')) return paths()[value.slice('connection:'.length)] || _('Unavailable selection');
		if (value.startsWith('country:')) return countryLabel(value.slice('country:'.length));
		var node=servers().get(value);
		return node ? node.label : _('Unavailable selection');
	}
	return {choose:choose,ensureExit:ensureExit,availablePaths:availablePaths,label:connectionLabel,
		newRouteFields:newRouteFields,customExitError:customExitError,ensureCustomExit:ensureCustomExit};
}

function revealInvalid(root) {
	var invalid=root && root.querySelector('.cbi-input-invalid');
	if(!invalid) return;
	var settings=invalid.closest('[data-profile-settings]');
	var card=invalid.closest('.sbg-route-card') || settings;
	if (card) {
		if (invalid.closest('.sbg-route-tools[hidden]')) {
			var rename=card.querySelector('.sbg-route-rename');
			if (rename) rename.click();
		}
	}
	for(var panel=invalid.parentElement;panel && panel!==root;panel=panel.parentElement) {
		if(panel.tagName==='DETAILS') panel.open=true;
	}
}

var subscriptionTarget = 'subscription:';

function connectionPaths(withSources,uci) {
	var names = Object.create(null);
	if (withSources) {
		var sources = locationPicker.configuredSourceNames(uci);
		Object.keys(sources).forEach(function(id) { names[subscriptionTarget + id] = _('Subscription: %s').format(sources[id]); });
	}
	return Object.assign(names, entityNames.labels('cascade',uci), entityNames.labels('system_vpn',uci));
}

function connectionPathChoices(option, defaultLabel, withSources) {
	var uci=option.map.data;
	var load = option.load;
	option.load = function(sid) {
		this.keylist = [];
		this.vallist = [];
		this.value('', defaultLabel || _('Server selection'));
		var names = connectionPaths(withSources,uci);
		Object.keys(names).forEach(function(id) { option.value(id, names[id]); });
		this.section.cfgsections().forEach(function(section) {
			var saved = uci.get('resproxy', section, option.option);
			if (saved && option.keylist.indexOf(saved) < 0)
				option.value(saved, saved.startsWith(subscriptionTarget) ? _('Unavailable subscription') : _('Saved connection unavailable'));
		});
		return load.apply(this, arguments);
	};
	option.rmempty = true;
	return option;
}

function profileConnectionValue(policy) {
	var source = policy?.selection_source;
	return policy?.connection_target || (source && source !== '*' ? subscriptionTarget + source : '');
}

function profileConnectionChoices(option) {
	var uci=option.map.data;
	option.load = function(sid) {
		this.keylist = [];
		this.vallist = [];
		var names = connectionPaths(true,uci);
		this.value('', Object.keys(names).some(function(id) { return id.startsWith(subscriptionTarget); }) ? _('All subscriptions') : _('Servers from subscriptions'));
		Object.keys(names).forEach(function(id) { option.value(id, names[id]); });
		this.section.cfgsections().forEach(function(section) {
			var saved = profileConnectionValue(uci.get('resproxy', section));
			if (saved && option.keylist.indexOf(saved) < 0)
				option.value(saved, saved==='wan' ? _('Direct WAN') :
					saved.startsWith(subscriptionTarget) ? _('Unavailable subscription') : _('Saved connection unavailable'));
		});
		return profileConnectionValue(uci.get('resproxy', sid));
	};
	option.write = function(sid, value) {
		if (value === '' || value.startsWith(subscriptionTarget)) {
			var source = value.slice(subscriptionTarget.length);
			if (source) uci.set('resproxy', sid, 'selection_source', source);
			else uci.unset('resproxy', sid, 'selection_source');
			uci.unset('resproxy', sid, 'connection_target');
		} else {
			uci.set('resproxy', sid, 'connection_target', value);
		}
	};
	option.remove = function(sid) { this.write(sid, ''); };
	option.rmempty = true;
	return option;
}

function configureServerSelection(target, option, inventory, backup) {
	var editors=new Map();
	var prefix=backup ? 'backup_' : '';
	var title=backup ? _('Backup nodes') : _('Primary nodes');
	function selectable(value) { return value.startsWith(subscriptionTarget) || !backup && value===''; }
	function scope(value) { return value.slice(subscriptionTarget.length) || '*'; }
	function allNodes(state) {
		return Object.assign({},state,{kind:'filter',order:[],countries:[],protocols:[],include:'',exclude:''});
	}
	function unrestricted(state) {
		return state.kind==='filter' && !state.countries.length && !state.protocols.length && !state.include.trim() && !state.exclude.trim();
	}

	option.rmempty=false;
	option.cfgvalue=function(section) {
		var config=this.map.data, values=config.get('resproxy',section);
		var connection=backup ? values?.backup_connection || '' : profileConnectionValue(values);
		return JSON.stringify({target:connection,mode:config.get('resproxy',section,prefix+'mode') || 'best',
			selection:locationPicker.readSelection(section,config,prefix)});
	};
	option._sbgMigrateDraft=function(stored,section,value,fields) {
		var current=JSON.parse(value);
		['base','staged','value'].forEach(function(key) {
			if (typeof stored[key]!=='string') return;
			var legacy;
			try { legacy=JSON.parse(stored[key]); } catch { return; }
			if (!Array.isArray(legacy?.order) || legacy.selection) return;
			var selection=backup ? Object.assign(allNodes(current.selection),{kind:legacy.order.length ? 'manual' : 'filter',order:legacy.order}) : legacy;
			stored[key]=JSON.stringify({target:backup ? legacy.target : fields[section+'.connection_target']?.[key] ?? current.target,
				mode:backup ? current.mode : fields[section+'.mode']?.[key] || current.mode,selection:selection});
		});
	};
	option.write=function(section,value) {
		var config=this.map.data, state=JSON.parse(value);
		if (selectable(state.target)) {
			config.set('resproxy',section,prefix+'mode',state.mode);
			locationPicker.writeSelection(section,state.selection,true,config,prefix);
		} else if (backup) {
			locationPicker.selectionFields.concat('mode').forEach(function(key) { config.unset('resproxy',section,prefix+key); });
		}
	};
	var parse=option.parse;
	option.parse=function(section) {
		return Promise.resolve(editors.get(section)?.pending).then(()=>parse.call(this,section));
	};
	var render=target.render;
	target.render=function(index,section) {
		return render.apply(this,arguments).then(function(node) {
			var field=node.querySelector('.cbi-value-field');
			var select=field.querySelector('select');
			var row=editors.get(section) || {};
			row.field=field;
			editors.set(section,row);
			field.classList.add('sbg-node-source-controls');
			select.addEventListener('change',function() { row.update?.(select.value,true); });
			attach(row,select);
			return node;
		});
	};
	function attach(row,select) {
		if (!row.button || !select) return;
		row.field.appendChild(row.button);
		row.update(select.value,false);
	}
	option.renderWidget=function(section,index,value) {
		var config=this.map.data, state=JSON.parse(value), revision=0, observer;
		var input=form.Value.prototype.renderWidget.call(this,section,index,value);
		var row=editors.get(section) || {};
		editors.set(section,row);
		var caption=E('span',{},title);
		var button=row.button=E('button',{type:'button','class':'cbi-button sbg-node-button '+(backup ? 'sbg-backup-nodes' : 'sbg-primary-nodes'),
			'aria-haspopup':'dialog',disabled:this.map.readonly ? '' : null,click:edit},caption);
		function scopedInventory() {
			var names=locationPicker.configuredSourceNames(config), source=scope(state.target);
			return {nodes:(inventory.nodes || []).filter(function(node) {
				return Object.hasOwn(names,node.subscription) && (source==='*' || source===node.subscription);
			}),locations:inventory.locations,regions:inventory.regions};
		}
		function paint() {
			var total=scopedInventory().nodes.length;
			var count=inventory.nodes && locationPicker.countCandidates(state.selection,inventory,scope(state.target),config);
			button.hidden=!selectable(state.target) || inventory.nodes && (total===1 && count===1 || backup && !total && unrestricted(state.selection));
			caption.textContent=!inventory.nodes ? title : unrestricted(state.selection) ? _('All nodes (%d)').format(total) :
				(backup ? _('Backup nodes: %d of %d') : _('%d of %d')).format(count,total);
			button.dataset.compactLabel=inventory.nodes ? _('%d of %d').format(count,total) : '…';
			button.setAttribute('aria-label',caption.textContent===title ? title : title+' · '+caption.textContent);
		}
		function commit(next,announce) {
			state=next;
			input.querySelector('input').value=JSON.stringify(state);
			paint();
			if (announce) button.dispatchEvent(new CustomEvent('widget-change',{bubbles:true}));
		}
		function resolveSingleton(value, sequence) {
			if (revision===sequence && state.target===value && scopedInventory().nodes.length===1 && !unrestricted(state.selection))
				commit(Object.assign({},state,{selection:allNodes(state.selection)}),true);
		}
		row.update=function(value,changed) {
			if (value!==state.target) {
				var sequence=++revision;
				var next=Object.assign({},state,{target:value});
				if (backup) Object.assign(next,{mode:'best',selection:allNodes(state.selection)});
				else if (changed && selectable(value) && !state.selection.order.length && state.selection.kind==='manual')
					next.selection=allNodes(state.selection);
				commit(next,false);
				if (!backup && changed && value.startsWith(subscriptionTarget)) {
					if (inventory.nodes) resolveSingleton(value,sequence);
					else if (inventory.load) {
						row.pending=inventory.load().then(function() { resolveSingleton(value,sequence); paint(); },function() {});
					}
				}
			} else paint();
			if (!button.hidden && !inventory.nodes && inventory.load && !observer) {
				observer=new IntersectionObserver(function(entries) {
					if (button.isConnected && !entries.some(function(entry) { return entry.isIntersecting; })) return;
					observer.disconnect(); observer=null;
					if (button.isConnected) inventory.load().then(paint,function() {});
				});
				observer.observe(button);
			}
		};
		function edit() {
			if (button.hidden || !selectable(state.target)) return;
			var connection=state.target, pending=structuredClone(state.selection);
			pending.source=scope(connection);
			var sourceGroup=pending.source==='*' ? '' : subscriptionTarget+encodeURIComponent(pending.source);
			if (sourceGroup && unrestricted(pending)) Object.assign(pending,{kind:'manual',view:'subscription',order:[sourceGroup]});
			if (pending.kind==='manual' && !pending.order.length) pending=allNodes(pending);
			var choice=E('select',{'aria-label':_('Selection mode')},[
				E('option',{value:'best'},_('Best available')),E('option',{value:'priority'},_('Priority / reserve'))
			]);
			choice.value=state.mode;
			var cancel=E('button',{type:'button','class':'cbi-button',click:function() { close(); }},_('Cancel'));
			var dismiss=E('button',{type:'button','class':'sbg-rule-sheet-close sbg-setup-close',
				'aria-label':_('Close'),click:function() { cancel.click(); }},'×');
			var save=E('button',{type:'button','class':'cbi-button cbi-button-action',disabled:'',click:function() {
				var wholeSource=sourceGroup && pending.kind==='manual' && pending.order.length===1 && pending.order[0]===sourceGroup;
				accept(wholeSource ? allNodes(pending) : pending);
			}},_('Save'));
			var message=E('p',{role:'alert',hidden:'','class':'sbg-node-selection-error'});
			function validate() {
				var error=locationPicker.selectionError(pending);
				message.hidden=!error;
				message.textContent=error;
				save.disabled=!!error;
			}
			function accept(selection) {
				if (button.isConnected && state.target===connection)
					commit({target:connection,mode:choice.value,selection:selection},true);
				close();
			}
			var panel=E('div',{'class':'sbg-page sbg-node-picker'},[
				E('label',{'class':'sbg-location-control'},[E('span',{},_('Selection mode')),choice]),
				locationPicker.whenInventoryVisible(inventory,function() {
					validate();
					return locationPicker.picker(pending,scopedInventory(),choice.value,validate,true,config);
				}),message
			]);
			choice.addEventListener('change',function() {
				panel.querySelector('.sbg-location-picker')?.dispatchEvent(new CustomEvent('sbg-selection-mode',{detail:choice.value}));
			});
			var close=wizardDialog.open(title,[dismiss,panel,
				E('div',{'class':'sbg-backup-actions'},[cancel,save])],backup ? 'sbg-backup-dialog' : 'sbg-primary-dialog',button,cancel);
			panel.querySelector('.sbg-location-picker')?.dispatchEvent(new Event('sbg-load-inventory'));
			cancel.focus();
		}
		attach(row,row.field?.querySelector('select'));
		return input;
	};
	var renderState=option.render;
	option.render=function() {
		return renderState.apply(this,arguments).then(function(node) {
			node.classList.add('sbg-node-state');
			node.hidden=true;
			return node;
		});
	};
}


function availableRules(rules) {
 return rules.filter(function(rule) { return rule['.type'] === 'rule' && rule.id; })
  .map(function(rule) { return Object.assign({}, rule, {name:ruleEditor.displayName(rule)}); })
  .filter(function(rule) { return !!rule.name; })
  .sort(function(a,b) { return (a['.index'] || 0)-(b['.index'] || 0); });
}

var RulePicker = form.Value.extend({
 load: function(section) {
  var policy=this.map.data.get('resproxy',section);
  return JSON.stringify(values(policy?.rule_refs));
 },
 renderWidget: function(section, index, value) {
  var option=this, uci=this.map.data, selected=JSON.parse(value || '[]'), rules=availableRules(uci.sections('resproxy', 'rule'));
  var hidden=form.Value.prototype.renderWidget.call(this, section, index, value);
  var rows=E('ol', { 'class':'sbg-rule-order' });
  var root=E('div', { 'class':'sbg-rule-picker' });
  var profileTarget, createPoolEditor, profileHeading;
  var deviceRules=uci.get('resproxy',section,'device_rules')==='1';
  var openRouteEditors=option.openRouteEditors;
  var poolEditors=new Map();
  var renderedGroups=[];
  function readCardNames(value) {
   try {
    return new Map(Object.entries(JSON.parse(value || '{}')).filter(function(entry) {
     return typeof entry[1]==='string' && entry[1].trim();
    }));
   } catch (_) { return new Map(); }
  }
  var cardNames=readCardNames(uci.get('resproxy',section,'card_names'));
  var routeCards=readRouteCards(uci.get('resproxy',section,'route_cards'));
  var draftBase=(Drafts.read('routes')?.fields || {})[section+'.rule_refs']?.base;
  var recoveredCards=new Map();
  if (draftBase) {
   try {
    var oldRefs=JSON.parse(draftBase).filter(function(ref) { return ruleFor(ref); });
    var oldTargets=new Map(oldRefs.map(function(ref) { return [entityNames.ruleID(ref),targetFor(ref)]; }));
    var knownPools=entityNames.labels('pool',uci);
    var relabeled=selected.some(function(ref,index) {
     var prev=selected[index-1];
     var old=oldTargets.get(entityNames.ruleID(ref));
     var oldPrev=prev && oldTargets.get(entityNames.ruleID(prev));
     return old && oldPrev && old!==oldPrev && ruleFor(ref) && ruleFor(prev) && targetFor(ref)===targetFor(prev);
    });
    if (relabeled) {
     var card, previous;
     oldRefs.forEach(function(ref) {
      var key=entityNames.ruleID(ref), target=targetFor(ref);
      if (target!==previous) card={id:key,pool:Object.hasOwn(knownPools,target) ? target : ''};
      recoveredCards.set(key,Object.assign({},card,target==='wan' || target==='block' ? {} : {proxy:ref}));
      previous=target;
     });
    }
   } catch (_) { /* A malformed or expired draft has no recoverable card layout. */ }
  }
  var loadedCardNames=false;
  root.addEventListener('sbg-route-order',render);
  root.addEventListener('sbg-profile-connection',function(event) {
   if (event.detail) profileTarget=event.detail;
   render();
  });
  root.addEventListener('sbg-profile-heading',function(event) {
   profileHeading=event.detail;
   var firstHeading=!loadedCardNames && profileHeading?.cardNames;
   if (firstHeading) {
    cardNames=readCardNames(profileHeading.cardNames.value);
    if (profileHeading.routeCards) routeCards=readRouteCards(profileHeading.routeCards.value);
    loadedCardNames=true;
   }
   render();
   if (firstHeading && profileHeading.routeCards && recoveredCards.size && !option.map.readonly) {
    routeCards=snapshotRouteCards();
    // The new form is still detached from the LuCI map at this point.
    profileHeading.routeCards.value=JSON.stringify(Object.fromEntries(routeCards));
   }
  });
  root.addEventListener('sbg-pool-settings',function(event) { createPoolEditor=event.detail; render(); });
  function ruleFor(ref) { return rules.find(function(rule) { return rule.id === entityNames.ruleID(ref); }); }
  function hasRule(id) { return selected.some(function(ref) { return entityNames.ruleID(ref) === id; }); }
  function targetFor(ref) {
   var binding=entityNames.ruleBinding(ref);
   if (binding.action==='block' || !binding.action && ruleFor(ref).action==='block') return 'block';
   return binding.pool || ((binding.action || ruleFor(ref).action)==='direct' ? 'wan' : 'proxy');
  }
  function destinationCell(group, showStatus, showPoolHeading, namedPool) {
   var target=group.target;
   if (target==='proxy' && profileTarget?.value==='wan') {
    target='wan';
    showStatus=false;
   }
   var kind=target==='wan' ? 'wan' : target==='block' ? 'block' : target ? 'proxy' : 'mixed';
   var proxyBadge=kind==='proxy' && (target==='proxy' || showPoolHeading);
   var name=target==='wan' ? 'WAN' : proxyBadge ? _('Proxy') :
    target ? targetLabel(target,entityNames.labels('pool',uci)) : _('Multiple exits');
   var hideProxy=proxyBadge && profileHeading?.isMain===false && !group.isDefault;
   var label=group.main || hideProxy ? null : E('span',{'class':'sbg-egress-badge'},name);
   var status;
   if (showStatus && !group.hideWan) {
    var attributes={'class':'sbg-egress-badge',role:'status',title:_('Status'),hidden:''};
    if (namedPool) {
     attributes['data-subroute-egress-status']=group.target;
     attributes['data-rule-refs']=group.refs.join(' ');
     if (group.isDefault && group.target===defaultExit())
      attributes['data-default-pool-failure']=defaultPoolFailure() || 'block';
    } else attributes['data-profile-egress-status']='';
    status=E('span',attributes);
   }
   var marker=group.isDefault && profileHeading?.isMain ?
    E('span',{'class':'sbg-egress-badge'},_('Default route')+(group.hideWan ? ' · WAN' : '')) : null;
   if (!label && !status && !marker) return null;
   return E('div',{'class':'sbg-rule-direction sbg-rule-card-outlet','data-egress-kind':kind},
    E('div',{'class':'sbg-custom-direction'},[label,marker,status]));
  }
  function ruleLink(text, open) {
   return E('a',{href:'#xroute-rules','class':'sbg-assigned-rule-name','aria-haspopup':'dialog',click:function(event) {
    event.preventDefault();
    var opener=event.currentTarget;
    return Promise.resolve().then(function() { return open(opener); }).catch(function(error) {
     ui.addNotification(null,E('p',{},error.message));
    });
   }},text);
  }
  function action(text, label, fn, disabled) { return E('button', { type:'button', 'class':'cbi-button', 'aria-label':label, disabled:disabled || option.map.readonly ? '' : null, click:fn }, text); }
  function sync(redraw) {
   var ui=option.getUIElement(section); if(ui) { ui.setValue(JSON.stringify(selected)); ui.triggerValidation(); }
   root.dispatchEvent(new CustomEvent('widget-change', { bubbles:true }));
   if (redraw!==false) render();
  }
  function snapshotRouteCards() {
   var cards=new Map(Array.from(routeCards).filter(function(entry) { return entry[0].startsWith('@'); }));
   renderedGroups.forEach(function(group) {
    if (group.legacyWanCard) {
     if (group.legacyWanCard!==group.wanParent.card.id) cards.delete('@'+group.legacyWanCard);
     keepRouteCard(cards,group.wanParent);
    }
    if (group.routeParent) keepRouteCard(cards,group.routeParent);
    group.refs.forEach(function(ref) {
     var id=entityNames.ruleID(ref);
     var saved=routeCards.get(id) || recoveredCards.get(id);
     var card={id:group.card.id,pool:group.card.pool};
     var parent=group.routeParent?.card.id || group.card.parent;
     if (parent) card.parent=parent;
     var failure=saved?.failure || group.card.failure;
     if (failure) card.failure=failure;
     if (group.target==='proxy' || group.target===card.pool && card.pool) card.proxy=ref;
     else if (saved?.id===card.id && saved.proxy) card.proxy=saved.proxy;
     cards.set(id,card);
    });
   });
   return cards;
  }
  function keepRouteCard(cards,group) {
   var marker='@'+group.card.id;
   if (cards.get(marker)?.target!==group.target)
    cards.set(marker,Object.assign({},cards.get(marker),{id:group.card.id,target:group.target,pool:group.card.pool}));
  }
  function setTrafficActions(traffic,preference,prepare) {
   function open(kind,opener,presetKey) {
    var cards=prepare?.();
    var draft=Object.assign({},preference,{presetKey:presetKey});
    if (cards) draft.layout=Object.fromEntries(cards);
    return option.createRule(section,kind,draft,opener);
   }
   traffic.openServices=function(opener,presetKey) { return open('preset',opener,presetKey); };
   traffic.services=ui.createHandlerFn(option.map,function(event) { return traffic.openServices(event.currentTarget); });
   traffic.custom=ui.createHandlerFn(option.map,function(event) {
    return open('custom',event.currentTarget.closest('.xroute-custom-rule-menu')?.querySelector('summary') || event.currentTarget);
   });
  }
  function saveRouteCards(cards) {
   routeCards=cards;
   var widget=option.routeCards.getUIElement(section);
   if (widget) widget.setValue(cards.size ? JSON.stringify(Object.fromEntries(cards)) : '');
  }
  function selectionUnits() {
   var units=[];
   var pools=entityNames.labels('pool',uci);
   selected.forEach(function(id) {
    var rule=ruleFor(id);
    var key=rule && rule.preset_key ? rule.preset_variant || 'legacy' : null;
    var target=rule ? targetFor(id) : '';
    var last=units[units.length-1];
    var ruleID=entityNames.ruleID(id);
    var stored=routeCards.get(ruleID) || recoveredCards.get(ruleID);
    var card=stored || (target && last?.target===target ? last.card : {id:ruleID,pool:''});
    if (Object.hasOwn(pools,target) && card.pool!==target) card=Object.assign({},card,{pool:target});
    // Use card membership as well as the exit, without changing rule evaluation order.
    if (key && last && last.key===key && last.target===target && last.card.id===card.id) last.ids.push(id);
    else units.push({key:key,target:target,card:card,ids:[id]});
   });
   return units;
  }
  function moveCard(groups,index,direction) {
   var next=index+direction;
   var card=groups[index];
   groups[index]=groups[next];groups[next]=card;
   saveRouteCards(snapshotRouteCards());
   var exceptions=renderedGroups.filter(function(group) { return group.wanParent; });
   var ordered=groups.flatMap(function(group) {
    var members=new Set(group.refs.concat((group.routeChildren || []).flatMap(function(child) { return child.refs; })));
    return selected.filter(function(ref) { return members.has(ref); });
   });
   var first=exceptions.filter(function(group) { return !group.wanParent.hideWan; });
   var last=exceptions.filter(function(group) { return group.wanParent.hideWan; });
   selected=first.flatMap(function(group) { return group.refs; }).concat(ordered,last.flatMap(function(group) { return group.refs; }));
   sync();
   rows.querySelector('[data-route-key="'+CSS.escape(card.key)+'"]')
    ?.querySelector('.xroute-exit-header .sbg-rule-actions button:not(:disabled)')?.focus();
  }
  function cardName(group) {
   return group.refs.map(entityNames.ruleID).map(function(id) { return cardNames.get(id); }).find(Boolean) ||
    cardNames.get(group.card.id) || cardNames.get(group.key) || cardNames.get('default:'+group.target);
  }
  function saveCardNames() {
   var widget=option.cardNames.getUIElement(section);
   if (widget) widget.setValue(cardNames.size ? JSON.stringify(Object.fromEntries(cardNames)) : '');
  }
  function removeBindings(refs, group, opener, removeCard) {
   if (removeCard) refs=refs.concat((group.wanChildren || []).concat(group.routeChildren || []).flatMap(function(child) { return child.refs; }));
   var savedWan=opener?.closest('.sbg-saved-wan-rules');
   var chips=Array.from((savedWan || rows).querySelectorAll('.sbg-rule-chip-remove'));
   var index=chips.indexOf(opener);
   var name=group && cardName(group);
   var removed=new Set(refs);
   var namesChanged=false;
   if (name) group.refs.forEach(function(ref) {
    if (!removed.has(ref)) { cardNames.set(entityNames.ruleID(ref),name); namesChanged=true; }
   });
   refs.forEach(function(ref) { if (cardNames.delete(entityNames.ruleID(ref))) namesChanged=true; });
   if (namesChanged) saveCardNames();
   var cards=snapshotRouteCards();
   var affectedPools=routePools(selected,cards);
   refs.forEach(function(ref) { cards.delete(entityNames.ruleID(ref)); });
   if (removeCard) {
    cards.delete('@'+group.card.id);
    if (group.isDefault) {
     cards.delete('@default');
     setDefaultExit('wan');
    }
    cardNames.delete(group.card.id);
    saveCardNames();
   }
   saveRouteCards(cards);
   selected=selected.filter(function(ref) { return !removed.has(ref); });
   sync(false);
   option.removeUnusedPools(affectedPools);
   render();
   var scope=savedWan ? rows.querySelector('.sbg-saved-wan-rules') : rows;
   var remaining=scope?.querySelectorAll('.sbg-rule-chip-remove') || [];
   var next=index<0 ? null : remaining[Math.min(index,remaining.length-1)];
   if (savedWan && !next) next=rows.querySelector('[data-rule-exit="'+CSS.escape(group.wanParent.key)+'"] .sbg-rule-exit-field select');
   (next || root.closest('.sbg-routing-profiles')?.querySelector('.sbg-rule-order-edit'))?.focus({preventScroll:true});
  }
  function ruleChip(ref, label, unit, open) {
   var title=open && !option.map.readonly ? ruleLink(label,open) :
    E('span',{'class':'sbg-assigned-rule-name'},label);
   var removeLabel=_('Remove: %s').format(label);
   var remove=option.map.readonly ? null : E('button',{
    type:'button','class':'sbg-rule-chip-remove',title:removeLabel,'aria-label':removeLabel,
    click:function(event) { removeBindings([ref],unit.group,event.currentTarget); }
   },'×');
   return E('span',{'class':'sbg-rule-chip'},[title,remove]);
  }
  function defaultExit() {
   return profileHeading?.defaultExit?.value ?? option.defaultExit.formvalue(section) ?? option.defaultExit.cfgvalue(section) ?? '';
  }
  function defaultPoolFailure() {
   return profileHeading?.defaultPoolFailure?.value ?? option.defaultPoolFailure.formvalue(section) ??
    option.defaultPoolFailure.cfgvalue(section) ?? '';
  }
  function setDefaultExit(target, failure) {
   var widget=option.defaultExit.getUIElement(section);
   widget.setValue(target);
   widget.triggerValidation();
   option.defaultPoolFailure.getUIElement(section)?.setValue(failure || '');
  }
  function poolFailure(group) {
   var stored=routeCards.get('@'+group.card.id)?.failure || group.card.failure;
   if (group.main && group.isDefault && Object.hasOwn(entityNames.labels('pool',uci),defaultExit()))
    return stored || defaultPoolFailure() || 'block';
   if (stored) return stored;
   if (group.main) return option.proxyFailure.formvalue(section) || 'block';
   var failures=new Set(group.refs.map(function(ref) {
    var binding=entityNames.ruleBinding(ref), rule=ruleFor(ref);
    if (binding.outage) return binding.outage;
    if (binding.inheritOutage || rule?.proxy_outage_action==='inherit')
     return option.proxyFailure.formvalue(section) || 'block';
    return rule?.outage_action || rule?.proxy_outage_action || 'block';
   }));
   if (group.isDefault) failures.add(defaultPoolFailure() || 'block');
   return failures.size>1 ? '' : failures.values().next().value || 'block';
  }
  function failureControl(group, namedPool) {
   var title=_('On proxy failure');
   var choices=[E('option',{value:'block'},_('Block')),E('option',{value:'wan'},_('Fallback WAN'))];
   var value=namedPool ? poolFailure(group) : option.proxyFailure.formvalue(section) || 'block';
   var input=E('select',{'aria-label':title,disabled:option.map.readonly ? '' : null},choices);
   input.value=value;
   input.addEventListener('change',function() {
    openRouteEditors.add(section+':'+group.card.id);
    if (group.main || !namedPool) {
     var widget=option.proxyFailure.getUIElement(section);
     widget.setValue(input.value);
    }
    if (!namedPool) {
     sync();
     return;
    }
    var cards=snapshotRouteCards();
    var refs=new Set(group.refs);
    if (!refs.size) {
     keepRouteCard(cards,group);
    }
    var marker=cards.get('@'+group.card.id);
    if (marker) marker.failure=input.value;
    selected=selected.map(function(ref) {
     if (!refs.has(ref)) return ref;
     var id=entityNames.ruleID(ref);
     var suffix=entityNames.ruleBinding(ref).tryRoute ? '@list' : '';
     var updated=id+'@proxy:'+group.target+suffix+'@'+input.value;
     var card=cards.get(id);
     card.failure=input.value;
     card.proxy=updated;
     return updated;
    });
    if (group.isDefault && defaultExit()!=='wan') option.defaultPoolFailure.getUIElement(section)?.setValue(input.value);
    saveRouteCards(cards);
    sync();
    rows.querySelector(':is([data-rule-exit="'+CSS.escape(group.key)+'"],[data-service-proxy="'+CSS.escape(group.key)+'"]) .sbg-pool-failure select')
     ?.focus({preventScroll:true});
   });
   return E('label',{'class':'sbg-rule-exit-field sbg-pool-failure'},[E('span',{},title),input]);
  }
  function routeEditor(group, sharedSettings, poolEditor, names) {
   var editorKey=section+':'+group.card.id;
   function settingsPanel(content) {
    return E('details',{'class':'sbg-routing-editor'},[
     E('summary',{},_('Route settings')),
     E('div',{'class':'sbg-routing-tool-form xroute-exit-form'},content)
    ]);
   }
   function trackOpen(panel,key) {
    panel.open=openRouteEditors.has(key);
    panel.ontoggle=function() {
     if (!panel.isConnected) return;
     if (panel.open) openRouteEditors.add(key);
     else openRouteEditors.delete(key);
    };
   }
   var proxyPanel=poolEditor?.node || settingsPanel(sharedSettings);
   var proxyForm=proxyPanel.querySelector('.xroute-exit-form');
   proxyForm.querySelectorAll(':scope > .sbg-rule-exit-field').forEach(function(node) { node.remove(); });
   var panel=group.hideWan ? settingsPanel() : proxyPanel;
   var form=panel.querySelector('.xroute-exit-form');
   proxyPanel.classList.toggle('sbg-rule-exit-editor',!group.hideWan);
   proxyPanel.hidden=group.hideWan && !group.refs.length;
   proxyPanel.querySelector(':scope > summary').textContent=group.hideWan ? _('Proxy for selected services') : _('Route settings');
   if (group.hideWan) {
    delete proxyPanel.dataset.ruleExit;
    proxyPanel.dataset.serviceProxy=group.key;
    group.proxySettings=proxyPanel;
    trackOpen(proxyPanel,editorKey+':service-proxy');
    var savedWanUnits=(group.wanChildren || []).flatMap(function(child) { return child.units; });
    if (savedWanUnits.length) {
     form.appendChild(E('div',{'class':'sbg-saved-wan-rules'},[
      E('strong',{},_('Saved WAN rules')),
      E('ul',{'class':'xroute-exit-members'},savedWanUnits)
     ]));
    }
   } else delete proxyPanel.dataset.serviceProxy;
   panel.classList.add('sbg-rule-exit-editor');
   var namedPool=Object.hasOwn(names,group.target);
   var outage=namedPool || group.target==='proxy' && !sharedSettings ? failureControl(group,namedPool) : null;
   var controls=[];
   var defaultChoice;
   if (group.main) {
    var name=_('Exit');
    defaultChoice=E('select',{'aria-label':name,disabled:option.map.readonly ? '' : null},[
     E('option',{value:'wan'},'WAN'),E('option',{value:'proxy'},_('Proxy'))
    ]);
    defaultChoice.value=group.hideWan || routeCards.get('@'+group.card.id)?.defaultTarget==='wan' ? 'wan' : 'proxy';
    controls.push(E('label',{'class':'sbg-rule-exit-field'},[E('span',{},name),defaultChoice]));
   }
   if (group.canBeDefault) {
    var label=_('Default route');
    var mode=E('input',{type:'checkbox','aria-label':label,checked:group.isDefault ? '' : null,
     disabled:option.map.readonly ? '' : null});
    controls.push(E('label',{'class':'sbg-rule-exit-field sbg-default-route-field'},[E('span',{},label),mode]));
    function changeDefault(fromExit) {
     var cards=snapshotRouteCards();
     if (deviceRules && !group.main) {
      if (mode.checked) {
       keepRouteCard(cards,group);
       cards.set('@default',{id:group.card.id});
       setDefaultExit(group.target,namedPool ? poolFailure(group) : '');
      } else if (cards.get('@default')?.id===group.card.id) {
       cards.delete('@default');
       setDefaultExit('wan');
      }
     } else {
      changeProfileDefault(cards,fromExit);
     }
     saveRouteCards(cards);
     openRouteEditors.add(editorKey);
     sync();
     rows.querySelector('[data-rule-exit="'+CSS.escape(group.key)+'"] '+(fromExit ? 'select' : '.sbg-default-route-field input'))
      ?.focus({preventScroll:true});
    }
    function changeProfileDefault(cards,fromExit) {
     var savedCard;
     if (defaultChoice) {
      keepRouteCard(cards,group);
      savedCard=cards.get('@'+group.card.id);
      savedCard.defaultTarget=defaultChoice.value;
      if (namedPool) savedCard.failure=poolFailure(group);
      var current=defaultExit() || (group.isDefault ? 'proxy' : '');
      if (current && current!=='wan') savedCard.defaultProxy=current;
     }
     if (mode.checked || !fromExit) {
      var wan=mode.checked && defaultChoice?.value==='wan';
      if (wan && !group.hideWan) openRouteEditors.delete(editorKey+':service-proxy');
      if (wan) cards.set('@default',{id:group.card.id});
      else cards.delete('@default');
      if (wan || group.hideWan) {
       var exceptions=new Set((group.wanChildren || []).flatMap(function(child) { return child.refs; }));
       var other=selected.filter(function(ref) { return !exceptions.has(ref); });
       var direct=selected.filter(function(ref) { return exceptions.has(ref); });
       selected=wan ? other.concat(direct) : direct.concat(other);
      }
      var oldExit=savedCard?.defaultProxy;
      var proxy=oldExit==='proxy' || Object.hasOwn(names,oldExit) ? oldExit : group.target;
      var egress=mode.checked && !wan ? proxy : 'wan';
      var fallback=Object.hasOwn(names,egress) ? poolFailure(group) : '';
      setDefaultExit(egress,fallback);
     }
    }
    mode.addEventListener('change',function() { changeDefault(false); });
    defaultChoice?.addEventListener('change',function() { changeDefault(true); });
   }
   if (outage) proxyForm.appendChild(outage);
   form.prepend(...controls);
   panel.dataset.ruleExit=group.key;
   trackOpen(panel,editorKey);
   return panel;
  }
  function cardHeading(group, name, editor) {
   var caption=profileHeading?.caption();
   var customName=cardName(group);
   var poolNameEditor=customName ? null : editor;
   var label=customName || editor?.name() || name;
   var id=poolNameEditor ? group.target : null;
   var title=E('h4',{'class':'sbg-route-name','data-route-pool-name':id,title:label},label);
   var renameLabel=_('Rename route');
   var rename=!option.map.readonly && (!poolNameEditor || poolNameEditor.canRename) ? E('button',{
    type:'button','class':'sbg-route-icon sbg-route-rename',
    title:renameLabel,'aria-label':renameLabel
   }) : null;
   var input;
   if (rename && poolNameEditor) rename.addEventListener('click',poolNameEditor.rename);
   else if (rename) {
    input=E('input',{type:'text',maxlength:'120','aria-label':_('Route list name'),hidden:''});
    var finish=function(save, focus) {
     var value=unicodeText.normalize(input.value);
     if (save && value && value!==label) {
      (group.refs.length ? group.refs.map(entityNames.ruleID) : [group.key]).forEach(function(key) { cardNames.set(key,value); });
      label=value;
      title.textContent=title.title=label;
      saveCardNames();
      sync(false);
     }
     input.hidden=true;
     title.hidden=false;
     rename.title=renameLabel;
     rename.setAttribute('aria-label',renameLabel);
     rename.setAttribute('aria-expanded','false');
     if (focus) rename.focus({preventScroll:true});
    };
    rename.addEventListener('click',function() {
     if (!input.hidden) return finish(true,true);
     input.value=label;
     title.hidden=true;
     input.hidden=false;
     rename.title=_('Done');
     rename.setAttribute('aria-label',rename.title);
     rename.setAttribute('aria-expanded','true');
     input.focus({preventScroll:true});
     input.select();
    });
    input.addEventListener('keydown',function(event) {
     if (event.isComposing || event.key!=='Enter' && event.key!=='Escape') return;
     event.preventDefault();
     finish(event.key==='Enter',true);
    });
    input.addEventListener('blur',function(event) {
     if (!input.hidden && event.relatedTarget!==rename) finish(true,false);
    });
   }
   return E('div',{'class':'sbg-route-item'},[
    E('div',{'class':'sbg-route-item-name'},[
     E('div',{'class':'sbg-route-title-line'},[title,input,rename]),
     caption ? E('small',{},caption) : null
    ])
   ]);
  }
  function render() {
   var editing=option.orderState.reordering;
   var names=entityNames.labels('pool',uci), configured=new Set();
   function canChooseServices(group) {
    return !group.missing && (group.target==='wan' || group.target==='proxy' || Object.hasOwn(names,group.target));
   }
   function displayUnit(unit, refs) {
    var content;
    if(unit.key) {
     var presetRules=refs.map(ruleFor);
     var serviceNames=presetRules.map(function(rule) { return ruleEditor.presetDisplayName(rule,option.ruleCatalog); });
     var title=E('div',{'class':'sbg-rule-services',title:serviceNames.join(', ')},refs.map(function(ref,index) {
      var group=unit.group;
      return ruleChip(ref,serviceNames[index],unit,canChooseServices(group) ? function(opener) {
       return group.openServices(opener,presetRules[index].preset_key);
      } : null);
     }));
     content=E('div',{'class':'sbg-rule-content sbg-rule-card-content'},
      E('div',{'class':'sbg-rule-traffic sbg-rule-card-traffic'},title));
    } else {
     var ref=refs[0], rule=ruleFor(ref);
     content=ruleChip(ref,rule ? ruleEditor.displayName(rule) : _('Rule no longer exists'),unit,rule ? function(opener) {
      var policy=uci.get('resproxy',section,'id');
      return option.editRule(rule.id,policy,opener.closest('.sbg-rule-unit').dataset.anchor,opener);
     } : null);
    }
    var anchor=entityNames.ruleID(refs[0]);
    return E('li',{'class':'sbg-rule-unit','data-anchor':anchor},content);
   }
   var groups=[];
   selectionUnits().forEach(function(unit) {
    var missing=unit.ids.some(function(ref) { return !ruleFor(ref); });
    var anchor=entityNames.ruleID(unit.ids[0]);
    var target=unit.target;
    var group=groups[groups.length-1];
    if (unit.card.id==='profile' || unit.card.id==='wan:profile') {
     group=groups.find(function(candidate) { return candidate.card.id===unit.card.id && candidate.target===target; }) || group;
    }
    if (!target || !group || group.target!==target || group.card.id!==unit.card.id) {
     group={key:anchor,target:target,card:unit.card,units:[],displayUnits:[],refs:[],missing:missing};
     groups.push(group);
    }
    unit.group=group;
    Array.prototype.push.apply(group.refs,unit.ids);
    group.displayUnits.push(unit);
   });
   routeCards.forEach(function(card,key) {
    if (!key.startsWith('@') || !card.target || groups.some(function(group) { return group.card.id===card.id; })) return;
    var marker={key:card.id,target:card.target,card:card,units:[],refs:[]};
    var firstChild=groups.findIndex(function(group) { return group.card.id==='wan:'+card.id || group.card.parent===card.id; });
    groups.splice(firstChild<0 ? groups.length : firstChild,0,marker);
   });
   var savedDefault=defaultExit();
   var effectiveDefault=savedDefault || 'proxy';
   var legacyRoutes=new Set(groups.filter(function(group) {
    return !group.card.parent && !group.missing && group.refs.length && group.card.id.startsWith('card-') &&
     !routeCards.has('@'+group.card.id) && routeCards.get('@default')?.id!==group.card.id &&
     group.target!==savedDefault && Object.hasOwn(names,group.target) &&
     group.refs.every(function(ref) { return ruleFor(ref)?.preset_key; });
   }));
   if (!deviceRules && (savedDefault==='proxy' || Object.hasOwn(names,savedDefault)) &&
       !groups.some(function(group) { return group.target===savedDefault && !group.card.parent; })) {
    var key='default:'+savedDefault;
    groups.push({key:key,target:savedDefault,card:{id:key,pool:Object.hasOwn(names,savedDefault) ? savedDefault : ''},units:[],refs:[]});
   }
   renderedGroups=groups;
   function linkWan(wan,proxy) {
    (proxy.wanChildren ||= []).push(wan);
    wan.wanParent=proxy;
   }
   groups.forEach(function(group) {
    if (!group.card.id.startsWith('wan:') || group.target!=='wan') return;
    var parent=groups.find(function(candidate) { return 'wan:'+candidate.card.id===group.card.id; });
    if (parent) linkWan(group,parent);
   });
   var baseGroups=groups.filter(function(group) { return !group.card.parent && !legacyRoutes.has(group); });
   if (baseGroups.length===2 && !deviceRules) {
    var wan=baseGroups[0], proxy=baseGroups[1];
    // The simple legacy layout can share one card without changing rule order.
    if (wan.target==='wan' && wan.refs.length && !wan.wanParent && !wan.missing && !proxy.missing &&
        !routeCards.has('@'+wan.card.id) &&
        (proxy.target==='proxy' || Object.hasOwn(names,proxy.target))) {
     wan.legacyWanCard=wan.card.id;
     wan.card={id:'wan:'+proxy.card.id,pool:''};
     linkWan(wan,proxy);
    }
   }
   var parents=baseGroups.filter(function(group) { return !group.wanParent && !group.missing && group.target!=='block'; });
   groups.forEach(function(group) {
    // Older versions did not store the originating card. Only recover a unique parent in the same policy.
    var parent=group.card.parent ? parents.find(function(candidate) { return candidate.card.id===group.card.parent; }) :
     legacyRoutes.has(group) && parents.length===1 ? parents[0] : null;
    if (parent) {
     group.routeParent=parent;
     (parent.routeChildren ||= []).push(group);
    }
   });
   groups.slice().forEach(function(wan) {
    if (wan.target!=='wan' || wan.missing || wan.wanParent || wan.routeParent) return;
    var card=wan.card;
    var target=Object.hasOwn(names,card.pool) ? card.pool : 'proxy';
    var parent={key:card.id,target:target,card:card,refs:[],units:[],routeChildren:wan.routeChildren};
    groups.splice(groups.indexOf(wan),1,parent,...(wan.refs.length ? [wan] : []));
    (parent.routeChildren || []).forEach(function(child) { child.routeParent=parent; });
    (wan.wanChildren || []).forEach(function(child) { linkWan(child,parent); });
    if (wan.refs.length) {
     wan.legacyWanCard=card.id;
     wan.card={id:'wan:'+card.id,pool:''};
     linkWan(wan,parent);
    }
   });
   groups.forEach(function(group) {
    var geoUnits=[];
    (group.displayUnits || []).forEach(function(unit) {
     unit.card=group.card;
     var services=[], geo=[];
     unit.ids.forEach(function(ref) {
      var key=ruleFor(ref)?.preset_key;
      (key?.startsWith('geoip:') ? geo : services).push(ref);
     });
     if (services.length) group.units.push(displayUnit(unit,services));
     if (geo.length) geoUnits.push(displayUnit(unit,geo));
    });
    group.units.push(...geoUnits);
   });
   groups=groups.filter(function(group) { return !group.wanParent && !group.routeParent; });
   var main=profileHeading?.isMain && groups[0];
   if (main) {
    main.main=!main.missing && (main.target==='proxy' || Object.hasOwn(names,main.target));
    main.hideWan=main.main && savedDefault==='wan' && routeCards.get('@default')?.id===main.card.id;
   }
   var hiddenWan=main?.hideWan ? main.wanChildren?.[0]?.refs[0] : null;
   root.dataset.routePools=JSON.stringify(renderedGroups.map(function(group) { return group.card?.pool; }).filter(Boolean));
   var ordered=groups.filter(function(group) { return group.refs.length || group.routeChildren?.length; });
   var deviceProfile=scopedPolicy(uci.get('resproxy',section) || {});
   function deleteCard(group,title) {
    var label=_('Remove: %s').format(title);
    return E('button',{type:'button','class':'sbg-source-icon sbg-source-delete',title:label,'aria-label':label,
     click:function(event) {
      if (groups.length===1 && groups[0]===group)
       return option.deleteProfile(section,event);
      removeBindings(group.refs,group,null,true);
     }});
   }
   var profileGroup=groups.find(function(group) { return group.target==='proxy' && !group.missing; });
   var defaultGroup=groups.find(function(group) {
    return group.hideWan || !group.missing && group.target===effectiveDefault;
   });
   function poolSettings(group) {
    if (!createPoolEditor || !Object.hasOwn(names,group.target)) return null;
    var key=group.card.id+':'+group.target;
    if (!poolEditors.has(key)) poolEditors.set(key,createPoolEditor(group.target,section));
    return poolEditors.get(key);
   }
   groups.forEach(function(group,index) {
    group.name=_('Rule no longer exists');
    if (index===0 && profileHeading) group.heading=profileHeading.node;
    var namedPool=!group.missing && Object.hasOwn(names,group.target);
    var poolEditor=namedPool ? poolSettings(group) : null;
    var showPoolHeading=namedPool && !group.heading;
    if (!group.heading && !group.missing) {
     var title=names[group.card?.pool] || (routeCards.has('@'+group.card.id) ? _('New rule') : group.target==='proxy' ? _('List proxy') : targetLabel(group.target,names));
     group.heading=cardHeading(group,title,poolEditor);
    }
    poolEditor?.setNameVisible(false);
    group.canBeDefault=group.main || !group.missing && (deviceRules ? group.target==='wan' || group.target==='proxy' || namedPool :
     !configured.has(group.target) && (namedPool || group.target==='proxy' && profileTarget?.value!=='wan'));
    group.isDefault=group.canBeDefault && (deviceRules ? routeCards.get('@default')?.id===group.card.id && group.target===savedDefault :
     group===defaultGroup);
    if (!group.missing && (group.target==='wan' || group.target==='proxy' || namedPool))
     group.settings=routeEditor(group,group===profileGroup ? profileHeading?.settings : null,poolEditor,names);
    var deviceSettings=index===0 ? profileHeading?.devices : null;
    if (deviceSettings) group.settings=E('div',{},[deviceSettings,group.settings]);
    var wanChildren=group.wanChildren || [];
    var parentCard={id:group.card.id,target:group.target,pool:group.card.pool};
    var firstRule=group.refs[0], hiddenWanRule=group.hideWan ? hiddenWan : '';
    var lastWan=hiddenWanRule ? '' : wanChildren.at(-1)?.refs.at(-1);
    var separateRoute={parent:parentCard,
     before:entityNames.ruleID(firstRule || hiddenWanRule || ''),
     after:entityNames.ruleID(lastWan || '')};
    group.customRoutes=(group.routeChildren || []).map(function(child) {
     var editor=poolSettings(child);
     editor?.setNameVisible(false);
     var id=child.card.pool || child.target;
     var pool=uci.sections('resproxy','pool').find(function(item) { return item.id===id; });
     var title=cardName(child) || (pool ? entityNames.poolTitle(pool,uci) : targetLabel(child.target,names));
     var status=pool && !child.missing ? E('span',{'class':'sbg-egress-badge',hidden:'',role:'status',
      'data-subroute-egress-status':id,'data-rule-refs':child.refs.join(' ')}) : null;
     var traffic={key:child.key,name:title,throughWan:child.target==='wan',units:child.units,status:status};
     if (canChooseServices(child)) {
      traffic.settings=routeEditor(child,null,editor,names);
      var last=child.refs.at(-1);
      if (!option.map.readonly) {
       setTrafficActions(traffic,{
        target:child.target,after:last ? entityNames.ruleID(last) : '',card:child.card.id,refs:child.refs,
        separate:{parent:parentCard,before:entityNames.ruleID(child.refs[0] || '')}
       },snapshotRouteCards);
       child.openServices=traffic.openServices;
      }
     }
     if (editing && !option.map.readonly) {
      traffic.actions=E('div',{'class':'sbg-rule-actions'},deleteCard(child,title));
     }
     return traffic;
    });
    if (!group.missing && (group.target==='proxy' || namedPool || wanChildren.length)) {
     var wanGroup={target:'wan',card:{id:'wan:'+group.card.id,pool:''},wanParent:group,
      refs:wanChildren.flatMap(function(child) { return child.refs; })};
     var wanTraffic={units:wanChildren.flatMap(function(child) { return child.units; })};
     if (!group.hideWan) group.wanTraffic=wanTraffic;
     if (!option.map.readonly) {
      var wanLast=wanGroup.refs.at(-1);
      var wanPreference={target:'wan',card:wanGroup.card.id,after:wanLast ? entityNames.ruleID(wanLast) : '',
       refs:wanGroup.refs,separate:separateRoute};
      setTrafficActions(wanTraffic,wanPreference,function() {
        if (!routeCards.has('@'+group.card.id) || wanChildren.some(function(child) { return child.legacyWanCard; })) {
         var cards=snapshotRouteCards();
         keepRouteCard(cards,group);
         return cards;
        }
      });
      wanChildren.forEach(function(child) { child.openServices=wanTraffic.openServices; });
     }
    }
    if (!group.missing) group.direction=destinationCell(group,namedPool || group.target==='proxy' && !configured.has('proxy'),showPoolHeading,namedPool);
    if (editing && (groups.length===1 || deviceProfile || group.refs.length || group.routeChildren?.length || routeCards.has('@'+group.card.id))) {
     var title=group.missing ? group.name : targetLabel(group.target,names);
     var controls=[];
     var position=ordered.indexOf(group);
     var up=position>0 ? function() { moveCard(ordered,position,-1); } : null;
     var down=position>=0 && position<ordered.length-1 ? function() { moveCard(ordered,position,1); } : null;
     if (up || down) {
      controls.push(action('↑',_('Move up: %s').format(title),up,!up));
      controls.push(action('↓',_('Move down: %s').format(title),down,!down));
     }
     controls.push(deleteCard(group,title));
     group.actions=E('div',{'class':'sbg-rule-actions'},controls);
    }
    configured.add(group.target);
    if (!option.map.readonly && canChooseServices(group)) {
     var last=group.refs.at(-1);
     var preference={target:group.target,after:last ? entityNames.ruleID(last) : '',
      before:!last && hiddenWanRule ? entityNames.ruleID(hiddenWanRule) : '',card:group.card.id,
      refs:group.refs,separate:separateRoute};
     setTrafficActions(group,preference,function() {
      if (wanChildren.some(function(child) { return child.legacyWanCard; })) return snapshotRouteCards();
     });
     group.addRoute=ui.createHandlerFn(option.map,function(event) {
      var opener=event.currentTarget.closest('.xroute-custom-rule-menu').querySelector('summary');
      var cards=snapshotRouteCards();
      keepRouteCard(cards,group);
      return option.createRule(section,'route',{
       card:group.card.id,before:separateRoute.before,after:separateRoute.after,layout:Object.fromEntries(cards)
      },opener);
     });
    }
   });
   if (profileHeading) {
    if (!groups.length && profileHeading.node.parentNode!==profileHeading.home)
     profileHeading.home.insertBefore(profileHeading.node,profileHeading.emptySettings);
    if (!profileGroup) {
     var settingsHome=groups.length ? profileHeading.parking : profileHeading.emptySettings;
     if (profileHeading.settings.parentNode!==settingsHome) settingsHome.appendChild(profileHeading.settings);
    }
    profileHeading.emptySettings.hidden=groups.length>0;
    var profileDelete=profileHeading.actions?.querySelector('.sbg-profile-delete');
    if (profileDelete) profileDelete.hidden=groups.length===1;
   }
   routeScreen.renderGroups(rows,groups,{throughWan:_('Through WAN'),wanServices:_('Choose WAN services'),
    services:_('Choose services'),custom:_('Add custom rule'),
    customMenu:_('Custom rules'),addRoute:_('Add custom route')});
   root.dispatchEvent(new CustomEvent('sbg-routing-cards',{bubbles:true}));
   poolEditors.forEach(function(editor) { if (editor && !rows.contains(editor.node)) editor.restore(); });
   var openEditor=editorSlot.querySelector('#xroute-rules[open][data-anchor]');
   if (openEditor && !rows.querySelector('[data-anchor="'+CSS.escape(openEditor.dataset.anchor)+'"]'))
    ruleEditor.closeInline(option.map.root,openEditor);
   renderChoices();
   rows.hidden=!groups.length;
   createCustom.hidden=Boolean(groups.length);
   if (profileHeading?.actions) profileHeading.actions.hidden=!editing;
  }
  function renderChoices() {
   var choices=rules.filter(function(rule) { return ruleEditor.isReusable(rule) && !hasRule(rule.id); });
   chooser.hidden=!!option.map.readonly || !choices.length;
   search.hidden=choices.length<=8;
   var query=search.hidden ? '' : search.value.trim().toLocaleLowerCase();
   var matches=choices.filter(function(choice) { return choice.name.toLocaleLowerCase().includes(query); });
   choicesBox.replaceChildren();
   matches.forEach(function(choice) {
    choicesBox.appendChild(action(choice.name, choice.name, function() {
     if (!hasRule(choice.id)) selected.push(choice.id);
     chooser.open=false;
     search.value='';
     sync();
     (chooser.hidden ? sheet.querySelector('.sbg-rule-sheet-close') : chooserSummary).focus();
    }));
   });
   if(!matches.length && query) choicesBox.appendChild(E('p',{},_('No matching rules')));
  }
  var chooserSummary=E('summary',{},_('Use an existing rule'));
  var search=E('input',{type:'search','aria-label':_('Find a rule'),placeholder:_('Find a rule'),input:renderChoices});
  var choicesBox=E('div',{'class':'sbg-rule-choices'});
 var create=E('button',{type:'button','class':'cbi-button cbi-button-action sbg-start-rule',
  'aria-expanded':'false',click:ui.createHandlerFn(option.map,function(event) {
   if (root.querySelector('.sbg-inline-rule-editor > [open]')) return;
   return option.createRule(section,'preset',null,event.currentTarget);
  })},_('Add rule'));
 var createCustom=E('button',{type:'button','class':'cbi-button sbg-start-custom',
  click:ui.createHandlerFn(option.map,function(event) {
   return option.createRule(section,'custom',null,event.currentTarget);
  })},_('Add custom rule'));
 var createActions=E('div',{'class':'sbg-rule-create-actions',hidden:option.map.readonly ? '' : null},[create,createCustom]);
  var chooser=E('details',{'class':'sbg-rule-chooser'},[chooserSummary,search,choicesBox]);
  var toolbar=E('div',{'class':'sbg-rule-toolbar'},createActions);
  var editorSlot=E('div',{'class':'sbg-inline-rule-editor'});
  function cancelEditor() {
   return ruleEditor.dismissRuleEditor(editorSlot.querySelector('#xroute-rules[open][data-editor]'));
  }
  var titleID='sbg-rule-sheet-title-'+section;
  var sheet=E('div',{'class':'sbg-rule-sheet'},[
   E('div',{'class':'sbg-rule-sheet-dialog',role:'dialog','aria-modal':'true','aria-labelledby':titleID},[
    E('div',{'class':'sbg-rule-sheet-head'},[
     E('h3',{id:titleID},[
      E('span',{'class':'sbg-rule-sheet-preset-title'},_('Choose services')),
      E('span',{'class':'sbg-rule-sheet-route-title'},_('Add custom route')),
      E('span',{'class':'sbg-rule-sheet-custom-title'},_('Add custom rule')),
      E('span',{'class':'sbg-rule-sheet-edit-title'},_('Edit rule'))
     ]),
     E('button',{type:'button','class':'sbg-rule-sheet-close','aria-label':_('Close'),title:_('Close'),click:cancelEditor},'×')
    ]),editorSlot,chooser
   ])
  ]);
  sheet.addEventListener('keydown',function(event) {
   if (event.key==='Escape' && event.target.tagName!=='SELECT' && cancelEditor()) event.preventDefault();
   if (event.key!=='Tab') return;
   var controls=Array.from(sheet.querySelectorAll('button,input,select,textarea,a[href],summary')).filter(function(item) {
    return !item.disabled && item.getClientRects().length && item.tabIndex>=0;
   });
   var edge=event.shiftKey ? controls[0] : controls[controls.length-1];
   if (event.target===edge) {
    event.preventDefault();
    (event.shiftKey ? controls[controls.length-1] : controls[0]).focus();
   }
  });
  root.appendChild(rows);
  root.appendChild(toolbar);
  root.appendChild(sheet);
  render();return E('div', {}, [E('div', { style:'display:none' }, hidden),root]);
 },
 write: function(section,value) { var uci=this.map.data, selected=JSON.parse(value || '[]');if(selected.length)uci.set('resproxy',section,'rule_refs',selected);else uci.unset('resproxy',section,'rule_refs'); }
});


function field(section, group, type, name, title) {
 var option = section.option(type, name, title);
 var render = option.render;
 option.render = function() {
  return Promise.resolve(render.apply(this, arguments)).then(function(node) {
   node.setAttribute('data-sbg-group', group);
   return node;
  });
 };
 return option;
}

function inlinePoolForms(catalog, previous, usedPools, uci) {
	var entries=new Map();
	var removeActions=catalog.querySelectorAll('.cbi-section-remove');
	catalog.querySelectorAll('.cbi-section-node[data-section-id]').forEach(function(row,index) {
		var id=uci.get('resproxy',row.dataset.sectionId,'id');
		if (!id) return;
		var home=E('div',{hidden:usedPools.has(id) ? '' : null});
		row.before(home);
		home.appendChild(row);
		if (usedPools.has(id) && removeActions[index]) removeActions[index].hidden=true;
		var input=row.querySelector('input[id$=".name"]');
		input?.addEventListener('input',function() {
			var name=input.value.trim() || uci.get('resproxy',row.dataset.sectionId,'name') || id;
			catalog.getRootNode().querySelectorAll('[data-route-pool-name="'+CSS.escape(id)+'"]').forEach(function(title) {
				title.textContent=title.title=name;
			});
		});
		entries.set(id,{home:home,row:row,active:null,input:input,nameField:input?.closest('[data-name="name"]')});
	});
	function restore(entry) {
		if (!entry.active) return;
		entry.active.open=false;
		entry.active=null;
		if (entry.nameField) entry.nameField.hidden=false;
		entry.home.appendChild(entry.row);
	}
	catalog.addEventListener('toggle',function() {
		if (catalog.open) entries.forEach(restore);
	});
	return function(id, policy) {
		var entry=entries.get(id);
		if (!entry) return null;
		var former=previous?.querySelector('.sbg-route-card[data-route="'+CSS.escape(policy)+'"] [data-inline-pool="'+CSS.escape(id)+'"]');
		var nameField=entry.nameField;
		var showName=true;
		var host=E('div',{'class':'sbg-routing-tool-form xroute-exit-form'});
		var editor=E('details',{'class':'sbg-routing-editor','data-inline-pool':id,open:former?.open ? '' : null},[
			E('summary',{},_('Route settings')),host
		]);
		function activate() {
			if (entry.active===editor) return;
			restore(entry);
			catalog.open=false;
			entry.active=editor;
			if (nameField) nameField.hidden=!showName;
			host.insertBefore(entry.row,host.querySelector(':scope > .sbg-pool-failure'));
		}
		editor.addEventListener('toggle',function() {
			if (!editor.open || !editor.isConnected) {
				if (entry.active===editor) restore(entry);
				return;
			}
			activate();
		});
		return {
			node:editor,
			name:function() { return entry.input?.value.trim(); },
			canRename:!!entry.input && !entry.input.disabled,
			setNameVisible:function(visible) {
				showName=visible;
				if (entry.active===editor && nameField && document.activeElement!==entry.input) nameField.hidden=!showName;
			},
			rename:function() {
				editor.open=true;
				activate();
				if (nameField) nameField.hidden=false;
				entry.input.focus();
				entry.input.select();
			},
			restore:function() { if (entry.active===editor) restore(entry); }
		};
	};
}

function groupActions(section, editor, addCard, moveProfile, removeProfile, allowAdd, clients, uci) {
	function profileAction(text,label,run) {
		return E('button',{type:'button','class':'cbi-button','aria-label':label,disabled:run ? null : '',click:run},text);
	}
	section.classList.add('sbg-routing-profiles');
	var rows = section.querySelectorAll(':scope > .cbi-section-node');
	var actions = section.querySelectorAll(':scope > .cbi-section-remove');
	var scoped = Array.from(rows).map(function(row) { return row.dataset.sectionId; }).filter(function(sid) {
		return scopedPolicy(uci.get('resproxy',sid) || {});
	});
	var availableBackups = connectionPaths(true,uci);
	var deviceByAddress=new Map();
	function indexDevices() {
		deviceByAddress.clear();
		clients.forEach(function(client) {
			deviceByAddress.set(client.ip.toLowerCase(),client);
			deviceByAddress.set(client.cidr.toLowerCase(),client);
			client.mac.toLowerCase().split(/,\s*/).filter(Boolean).forEach(function(mac) {
				if (!deviceByAddress.has(mac) || client.ip.includes('.') && !deviceByAddress.get(mac).ip.includes('.'))
					deviceByAddress.set(mac,client);
			});
		});
	}
	indexDevices();
	section.addEventListener('sbg-devices-loaded',indexDevices);
	var macPattern=/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
	var mainCard;
	rows.forEach(function(row, index) {
		var sectionID = row.getAttribute('data-section-id');
		var policy=uci.get('resproxy',sectionID) || {};
		var isMain=policy.id && !scopedPolicy(policy);
		var name = policy.name || policy.id || _('New route list');
		function fields(group) { return Array.from(row.querySelectorAll(':scope > [data-sbg-group="'+group+'"]')); }
		var deviceFields=fields('devices'), ruleFields=fields('direct'), exitFields=fields('selection'), modes=fields('profile');
		var failure=modes.find(function(field) { return field.dataset.name==='proxy_failure'; });
		var targetField=exitFields.find(function(field) { return field.dataset.name==='connection_target'; });
		var target=targetField && targetField.querySelector('select');
		var backupField=exitFields.find(function(field) { return field.dataset.name==='backup_connection'; });
		var backup=backupField.querySelector('select');
		var backupState=exitFields.find(function(field) { return field.dataset.name==='backup_selection_order'; });
		var primaryState=exitFields.find(function(field) { return field.dataset.name==='selection_order'; });
		var nameField=fields('route-name')[0];
		var deviceValue=E('span',{'class':'sbg-device-summary'});
		var deviceCaption;
		var devices=E('details',{'class':'sbg-route-devices sbg-route-disclosure',open:policy.id ? null : ''}, [
			E('summary',{},[E('span',{'class':'sbg-device-disclosure-label'},_('Devices')),deviceValue]), E('div',{'class':'sbg-route-fields'},deviceFields)
		]);
		var proxyFields=E('div',{'class':'sbg-route-proxy-fields'},[backupField,failure]);
		var exit=E('div',{'class':'sbg-route-default','data-profile-settings':sectionID},[targetField,proxyFields]);
		var parking=E('div',{hidden:''},fields('default-exit').concat(primaryState,backupState));
		var savedCardNames=parking.querySelector('[data-name="card_names"] input');
		var savedRouteCards=parking.querySelector('[data-name="route_cards"] input');
		// During LuCI's rerender, map.root still contains the previous form.
		var savedDefaultExit=parking.querySelector('[data-name="default_egress"] input');
		var savedDefaultPoolFailure=parking.querySelector('[data-name="default_pool_failure"] input');
		var rules=E('section',{'class':'sbg-route-direct','aria-label':_('Routing rules')},ruleFields);
		function updateSummary() {
			var labels=new Map();
			var addresses=Array.from(devices.querySelectorAll('.cbi-dynlist .item > input[type="hidden"]'),function(entry) {
				return entry.value.trim();
			});
			addresses.concat(values(policy.source_macs)).forEach(function(value) {
				var client=deviceByAddress.get(value.toLowerCase());
				var ip=client?.ip || (macPattern.test(value) ? '' : value.replace(value.includes(':') ? /\/128$/ : /\/32$/,''));
				var name=client?.name;
				if (name===ip || macPattern.test(name || '')) name='';
				var label=[name,ip].filter(Boolean).join(' · ') || _('Device');
				labels.set(ip || name || value,label);
			});
			if (!labels.size) labels.set('',isMain ? _('All devices') : _('Select devices'));
			deviceCaption=Array.from(labels.values()).join(', ');
			deviceValue.replaceChildren(...Array.from(labels.values(),function(label) {
				return E('span',{'class':'sbg-device-summary-item'},label);
			}));
		}
		function scopeCaption() {
			return isMain ? _('All devices') : deviceCaption;
		}
		updateSummary();
		section.addEventListener('sbg-devices-loaded',updateSummary);
		row.addEventListener('change',updateSummary);
		row.addEventListener('cbi-dynlist-change',updateSummary);
		var proxyKey=policy.id || sectionID;
		var emptySettings=E('details',{'class':'sbg-profile-options sbg-routing-editor xroute-exit-form',
			open:editor.openProxy.has(proxyKey) ? '' : null},[
			E('summary',{},_('Route settings'))
		]);
		emptySettings.addEventListener('toggle',function() {
			if (emptySettings.open) editor.openProxy.add(proxyKey);
			else editor.openProxy.delete(proxyKey);
		});
		if (isMain) devices.hidden=true;
		row.appendChild(devices);
		row.appendChild(rules);
		var picker=rules.querySelector('.sbg-rule-picker');
		var toolbar=picker?.querySelector('.sbg-rule-toolbar');
		proxyFields.hidden=target.value==='wan';
		Array.from(target.options).forEach(function(choice) {
			if (choice.value==='wan' && target.value!=='wan') choice.hidden=choice.disabled=true;
		});
		var profileActions=E('div',{'class':'sbg-route-actions'});
		if (toolbar && !isMain && policy.device_rules!=='1') profileActions.appendChild(toolbar);
		else toolbar?.remove();
		if (picker) picker.dispatchEvent(new CustomEvent('sbg-profile-connection',{detail:target}));
		row.classList.add('sbg-route-card-body');
		var action = actions[index];
		var controls=E('div',{'class':'sbg-route-tools','data-route-tools':sectionID,id:'sbg-route-name-'+sectionID,hidden:''},nameField);
		var input=controls.querySelector('input[id$=".name"]');
		var shownName=input?.value.trim() || name;
		var title=E(isMain ? 'h3' : 'h4',{id:'sbg-route-label-'+sectionID,'class':'sbg-route-name',title:shownName},shownName);
		var profileOrder=scoped.indexOf(sectionID);
		var management=allowAdd ? {
			up:profileOrder>0 ? function() { return moveProfile(sectionID,scoped[profileOrder-1],false); } : null,
			down:profileOrder>=0 && profileOrder<scoped.length-1 ? function() { return moveProfile(sectionID,scoped[profileOrder+1],true); } : null,
			remove:function(event) { return removeProfile(sectionID,event); }
		} : null;
		if (input && !input.disabled) {
			input.setAttribute('aria-label',_('Route list name'));
			var original=input.value;
			var rename=E('button',{type:'button','class':'sbg-route-icon sbg-route-rename',
				'aria-controls':controls.id,'aria-describedby':title.id,click:function() {
					if (!controls.hidden) finishRename();
					else {
						original=input.value;
						showNameEditor(true);
						input.focus({preventScroll:true});
						input.select();
					}
				}});
			function showNameEditor(editing) {
				if (editing) editor.renaming.add(sectionID);
				else editor.renaming.delete(sectionID);
				title.hidden=editing;
				controls.hidden=!editing;
				rename.setAttribute('aria-expanded',String(editing));
				rename.title=editing ? _('Done') : _('Rename route');
				rename.setAttribute('aria-label',rename.title);
			}
			function finishRename() {
				showNameEditor(false);
				rename.focus();
			}
			showNameEditor(editor.renaming.has(sectionID));
			input.addEventListener('input',function() { title.textContent=title.title=input.value.trim() || name; });
			input.addEventListener('keydown',function(event) {
				if (event.isComposing || event.key!=='Enter' && event.key!=='Escape') return;
				event.preventDefault();
				if (event.key==='Escape') {
					input.value=original;
					input.dispatchEvent(new Event('input',{bubbles:true}));
				}
				finishRename();
			});
		}
		var headerActions=management ? E('div',{'class':'sbg-rule-actions sbg-profile-actions',hidden:editor.reordering ? null : ''},[
			isMain ? null : profileAction('↑',_('Move up'),management.up),
			isMain ? null : profileAction('↓',_('Move down'),management.down),
			E('button',{type:'button','class':'sbg-source-icon sbg-source-delete sbg-profile-delete',
				title:_('Delete route'),'aria-label':_('Delete route'),click:management.remove})
		]) : null;
		var header=E('div',{'class':'sbg-route-item'},[E('div',{'class':'sbg-route-item-name'},[
				E('div',{'class':'sbg-route-title-line'},[title,controls,rename]),
				isMain ? E('small',{title:scoped.length ? _('Selected-device lists take precedence. If selected lists overlap, the first list wins.') : null},scopeCaption()) : null
			]),headerActions]);
		var headingHome=E('div',{'class':'sbg-route-scope'+(isMain ? ' sbg-profile-panel' : '')});
		var card=E('article',{'class':'sbg-route-card'+(isMain ? ' sbg-main-profile' : ''),'data-route':sectionID,'data-policy':policy.id || null,
			'aria-labelledby':title.id},[headingHome,profileActions]);
		section.insertBefore(card,row);
		card.append(row,parking);
		function placeHeading() {
			if (!picker) {
				headingHome.appendChild(header);
				parking.appendChild(exit);
			}
			if (emptySettings.parentNode!==headingHome) headingHome.appendChild(emptySettings);
			if (picker) picker.dispatchEvent(new CustomEvent('sbg-profile-heading',{
				detail:{node:header,home:headingHome,parking:parking,emptySettings:emptySettings,
					settings:exit,devices:isMain ? null : devices,caption:scopeCaption,isMain:isMain,cardNames:savedCardNames,routeCards:savedRouteCards,
					defaultExit:savedDefaultExit,defaultPoolFailure:savedDefaultPoolFailure,
					actions:headerActions}
			}));
		}
		placeHeading();
		function paintBackupChoices() {
			var primary = target.value;
			var selected = backup.value;
			// Keep a saved backup editable even when it is no longer offered
			// for a new configuration of this primary connection.
			var keepSaved = primary===profileConnectionValue(policy) && selected===policy.backup_connection;
			var clear = false;
			var count = 0;
			Array.from(backup.options).forEach(function(choice) {
				var value = choice.value;
				var offered = Object.hasOwn(availableBackups,value) && (primary!=='' || !value.startsWith(subscriptionTarget));
				choice.hidden = choice.disabled = Boolean(value) && (value===primary || !offered && !(keepSaved && value===selected));
				if (value && !choice.disabled) count++;
				if (value===selected && choice.disabled) clear = true;
			});
			backupField.hidden = count===0;
			if (clear) {
				backup.value='';
				backup.dispatchEvent(new Event('change',{bubbles:true}));
			}
		}
		paintBackupChoices();
		backup.addEventListener('change',paintBackupChoices);
		target.addEventListener('change',function() {
			paintBackupChoices();
			proxyFields.hidden=target.value==='wan';
			if (target.value!=='wan') {
				var directChoice=Array.from(target.options).find(function(choice) { return choice.value==='wan'; });
				if (directChoice) directChoice.hidden=directChoice.disabled=true;
			}
			if (picker) picker.dispatchEvent(new Event('sbg-profile-connection'));
		});
		if (isMain) mainCard=card;
		if (action && action.parentNode===section) action.remove();
	});
	var add=section.querySelector(':scope > .cbi-section-create');
	var heading=section.querySelector(':scope > h3');
	if (!rows.length) section.querySelector(':scope > em')?.remove();
	if (heading) {
		var deviceCards=Array.from(section.querySelectorAll(':scope > .sbg-route-card')).filter(function(card) {
			return card!==mainCard;
		});
		var devices=E('section',{'class':'sbg-device-profiles','aria-label':_('Device profiles')},deviceCards);
		var addOpener;
		function openDeviceDraft(snapshot) {
			if (devices.parentNode!==section) section.insertBefore(devices,mainCard || null);
			return addCard(devices,addOpener,snapshot);
		}
		heading.remove();
		if (deviceCards.length) section.appendChild(devices);
		add?.remove();
		if (allowAdd && !rows.length) {
			addOpener=E('button',{type:'button','class':'cbi-button cbi-button-action',click:ui.createHandlerFn(section,function() {
				return addCard(false);
			})},['+ ',_('Add')]);
			section.prepend(E('div',{'class':'sbg-route-actions sbg-global-actions'},
				addOpener));
		} else if (allowAdd) {
			var createRule=E('button',{type:'button','class':'cbi-button cbi-button-action',click:function() {
				return addCard(false,addMenu.firstElementChild);
			}},_('Add rule'));
			var deviceRule=E('button',{type:'button','class':'cbi-button',click:function() {
				return openDeviceDraft();
			}},_('Add rule for a device'));
			var addOptions=E('div',{'class':'sbg-add-menu-options'},[mainCard ? null : createRule,deviceRule]);
			var addMenu=E('details',{'class':'sbg-global-add sbg-add-menu'},[
				E('summary',{'class':'cbi-button cbi-button-action'},['+ ',_('Add')]),addOptions
			]);
			addOpener=addMenu.firstElementChild;
			addOptions.addEventListener('click',function(event) {
				if (event.target.closest('button')) addMenu.open=false;
			});
			addMenu.addEventListener('keydown',function(event) {
				if (event.key==='Escape' && addMenu.open) {
					addMenu.open=false;
					addMenu.firstElementChild.focus();
				}
			});
			var order=E('button',{type:'button','class':'cbi-button sbg-rule-order-edit',
				'aria-pressed':String(editor.reordering),click:function() {
					editor.reordering=!editor.reordering;
					order.setAttribute('aria-pressed',String(editor.reordering));
					order.textContent=editor.reordering ? _('Done') : _('Reorder or remove');
					section.querySelectorAll('.sbg-rule-picker').forEach(function(picker) {
						picker.dispatchEvent(new CustomEvent('sbg-route-order'));
					});
				}},editor.reordering ? _('Done') : _('Reorder or remove'));
			section.prepend(E('div',{'class':'sbg-route-actions sbg-global-actions'},[order,addMenu]));
		}
		if (allowAdd) editor.restoreDeviceDraft=openDeviceDraft;
		if (mainCard) section.appendChild(mainCard);
	}
	return section;
}

function rememberRouteDraft(state,data,dirty) {
	state.routeDraft=dirty;
	if (!data.routeSessionId) return;
	try {
		if (dirty || Drafts.readRouteSession()===data.routeSessionId)
			Drafts.writeRouteSession(dirty ? data.routeSessionId : null);
		data.retainRouteDraft(dirty);
	} catch (_) {
		// The private draft remains usable in this document when storage is unavailable.
		data.retainRouteDraft(false);
	}
}

function expiredRouteDraft(state) {
	state.routeDraft=false;
	Drafts.discardRouting();
	ui.addNotification(null,E('p',{},_('The router discarded the expired route draft. Review your changes before applying again.')),'warning');
}

var routeMainOptions = new Set(['package_policy','ipv6_mode','block_ping','bypass_cidrs','active_liveness_seconds',
	'active_check_seconds','probe_batch_size','switch_improvement_ms','history_limit_kib','ruleset_update_interval_seconds']);

function routeRows(data) {
	return data.sections('resproxy').filter(function(row) {
		return ['main','policy','pool','rule'].includes(row['.type']);
	}).map(function(row) {
		return Object.fromEntries(Object.keys(row).sort().filter(function(key) {
			return key==='.name' || key==='.type' || key==='.anonymous' || key[0]!=='.' &&
				(row['.type']!=='main' || routeMainOptions.has(key));
		}).map(function(key) { return [key,structuredClone(row[key])]; }));
	});
}

function routeJournal(data) {
	var rows=routeRows(data), baseline=data.routeBaseline;
	if (!baseline) return null;
	var base=Object.fromEntries(baseline.map(row=>[row['.name'],row]));
	var draft=Object.fromEntries(rows.map(row=>[row['.name'],row]));
	var touched=Array.from(new Set([...Object.keys(base),...Object.keys(draft)])).filter(function(sid) {
		return JSON.stringify(base[sid])!==JSON.stringify(draft[sid]);
	});
	return {session:data.routeSessionId, rows:touched.map(sid=>[sid,base[sid] || null,draft[sid] || null]),
		before:baseline.filter(row=>row['.type']==='policy').map(row=>row['.name']),
		after:rows.filter(row=>row['.type']==='policy').map(row=>row['.name'])};
}

function saveRouteJournal(data) {
	if (!data.routeSessionId || !data.routeBaseline) return;
	try { Drafts.write('route-recovery',routeJournal(data)); } catch (_) { /* The in-memory draft still has a baseline. */ }
}

function renameRouteJournalFields(renamed) {
	for (var page of ['routes','rulesets','routes-conflicts','rulesets-conflicts']) {
		var draft=Drafts.read(page);
		if (!draft) continue;
		var conflicts=page.endsWith('-conflicts');
		var fields=Object.fromEntries(Object.entries(conflicts ? draft : draft.fields || {}).map(function([key,value]) {
			var sid=key.split('.',1)[0];
			return [(renamed[sid] || sid)+key.slice(sid.length),value];
		}));
		Drafts.write(page,conflicts ? fields : Object.assign(draft,{fields:fields}));
	}
}

async function replayRouteJournal(data, journal) {
	var renamed={};
	var current=Object.fromEntries(data.routeBaseline.map(row=>[row['.name'],row]));
	var order=data.routeBaseline.filter(row=>row['.type']==='policy').map(row=>row['.name']);
	var moved=JSON.stringify(journal.before.filter(sid=>journal.after.includes(sid)))!==
		JSON.stringify(journal.after.filter(sid=>journal.before.includes(sid)));
	var conflict=_('Route settings changed in another tab. Review your draft and reset it before applying again.');
	if (moved && JSON.stringify(order)!==JSON.stringify(journal.before)) throw new Error(conflict);
	for (var [sid,base,row] of journal.rows) {
		var original=current[sid] || null;
		if (JSON.stringify(original)!==JSON.stringify(base) && JSON.stringify(original)!==JSON.stringify(row)) throw new Error(conflict);
	}
	for (var [sid,,row] of journal.rows) {
		var original=current[sid] || null;
		if (JSON.stringify(original)===JSON.stringify(row)) continue;
		if (!row) data.remove('resproxy',sid);
		else if (!original) {
			var options=Object.fromEntries(Object.entries(row).filter(([option])=>option[0]!=='.'));
			renamed[sid]=await data.callAdd('resproxy',row['.type'],row['.anonymous'] ? undefined : sid,options);
		} else {
			Object.keys(original).forEach(function(option) {
				if (option[0]!=='.' && !(option in row)) data.unset('resproxy',sid,option);
			});
			Object.keys(row).forEach(function(option) {
				if (option[0]!=='.' && JSON.stringify(original[option])!==JSON.stringify(row[option])) data.set('resproxy',sid,option,row[option]);
			});
		}
	}
	await data.save();
	data.unload('resproxy');
	await data.load('resproxy');
	var desired=journal.after.map(sid=>renamed[sid] || sid);
	if (moved || journal.after.some(sid=>renamed[sid])) {
		for (var i=desired.length-1;i>0;i--) data.move('resproxy',desired[i-1],desired[i],false);
		await data.save();
	}
	return renamed;
}

function discardDetachedRuleFields(data) {
	var known=new Set(data.sections('resproxy','rule').map(function(rule) { return rule.id; }));
	var fieldsByPage=['routes','rulesets','routes-conflicts','rulesets-conflicts'].map(function(page) {
		var snapshot=Drafts.read(page);
		return {page:page,snapshot:snapshot,fields:page.endsWith('-conflicts') ? snapshot : snapshot?.fields};
	});
	var detached=new Set();
	for (var journal of fieldsByPage) {
		for (var [field, entry] of Object.entries(journal.fields || {})) {
			if (!field.endsWith('.rule_refs')) continue;
			var refs=entry?.value;
			if (typeof refs==='string') {
				try { refs=JSON.parse(refs); } catch (_) { refs=null; }
			}
			if (!Array.isArray(refs) || refs.some(function(ref) { return !known.has(entityNames.ruleID(ref)); }))
				detached.add(field.slice(0,-'.rule_refs'.length));
		}
	}
	if (!detached.size) return;
	for (var journal of fieldsByPage) {
		if (!journal.fields) continue;
		for (var id of detached) {
			for (var option of ['rule_refs','route_cards','card_names']) delete journal.fields[id+'.'+option];
		}
		Drafts.write(journal.page,journal.snapshot);
	}
	ui.addNotification(null,E('p',{},_('The router discarded the expired route draft. Review your changes before applying again.')),'warning');
}

function openRouteData(state,saved,recovery) {
	async function load(sessionId) {
		var data=await sourceSession.create('route',sessionId);
		try {
			await data.load('resproxy');
			if (!sessionId) data.routeBaseline=routeRows(data);
			if (sessionId) {
				var changes=await data.changes();
				// rpcd can have no staged values while a checked Apply is still provisional.
				rememberRouteDraft(state,data,!!changes.resproxy?.length || (await data.refreshRoute())==='dirty');
				var journal=Drafts.read('route-recovery');
				if (!state.routeDraft) data.routeBaseline=routeRows(data);
				else if (journal?.session===sessionId) {
					var rows=Object.fromEntries(routeRows(data).map(row=>[row['.name'],row]));
					for (var [sid,baseline] of journal.rows) {
						if (baseline) rows[sid]=baseline;
						else delete rows[sid];
					}
					data.routeBaseline=[...journal.before.map(sid=>rows[sid]).filter(Boolean), ...Object.values(rows).filter(row=>row['.type']!=='policy')];
				}
			}
			if (!sessionId && recovery) {
				var renamed=await replayRouteJournal(data,recovery);
				renameRouteJournalFields(renamed);
				rememberRouteDraft(state,data,!!(await data.changes()).resproxy?.length);
				saveRouteJournal(data);
			}
			discardDetachedRuleFields(data);
			return data;
		} catch (error) {
			if (!sessionId || error?.name==='SourceSessionExpired') void data.closeSources();
			throw error;
		}
	}
	var session=load(saved).catch(function(error) {
		if (!saved || error?.name!=='SourceSessionExpired') throw error;
		var journal=Drafts.read('route-recovery');
		if (journal?.session===saved) recovery=journal;
		else expiredRouteDraft(state);
		return load();
	}).then(function(data) {
		var save=data.save;
		data.save=function() {
			var checkpoint=data.recoverExpiredRouteSave;
			var journal=checkpoint && !data.routeApplying ? routeJournal(data) : null;
			rememberRouteDraft(state,data,true);
			return save.apply(data,arguments).then(function(result) {
				// Apply has just saved its unique revision. Keep its draft until
				// the checked transaction confirms or restores it.
				if (data.routeApplying) return result;
				return data.changes().then(function(changes) {
					rememberRouteDraft(state,data,!!changes.resproxy?.length);
					if (state.routeDraft) saveRouteJournal(data);
					else Drafts.write('route-recovery',null);
				},function(error) {
					if (journal && error?.name==='SourceSessionExpired') throw error;
				}).then(function() { return result; });
			}).catch(async function(error) {
				if (!journal || error?.name!=='SourceSessionExpired') throw error;
				var fresh, changes, renamed;
				try {
					fresh=await sourceSession.create('route');
					await fresh.load('resproxy');
					fresh.routeBaseline=routeRows(fresh);
					renamed=await replayRouteJournal(fresh,journal);
					changes=await fresh.changes();
				} catch (failure) {
					void fresh?.closeSources();
					data.state=checkpoint.state;
					data.loaded=checkpoint.loaded;
					if (failure?.name==='SourceSessionExpired') throw new Error(failure.message);
					throw failure;
				}
				data.adoptSession(fresh);
				data.routeBaseline=fresh.routeBaseline;
				renameRouteJournalFields(renamed);
				rememberRouteDraft(state,data,!!changes.resproxy?.length);
				if (state.routeDraft) saveRouteJournal(data);
				else Drafts.write('route-recovery',null);
			}).finally(function() {
				state.updateDraftNotice?.();
			});
		};
		return data;
	}).catch(function(error) {
		if (state.routeSession===session) delete state.routeSession;
		throw error;
	});
	state.routeSession=session;
	return session;
}

async function loadRouteData(page) {
	if (L.hasViewPermission()===false) {
		page.routeData=systemUci;
		return systemUci.load('resproxy');
	}
	var state=page.state;
	var data=await state.routeSession;
	if (!data) {
		page.routeData=await openRouteData(state,Drafts.readRouteSession());
		return;
	}
	if (state.routeDraft) {
		// The helper refreshes compatible committed settings under the same
		// SID. A dirty response leaves the old form and its draft untouched.
		try { await data.refreshRoute(); }
		catch (error) {
			try { await data.changes(); }
			catch (failure) {
				if (failure?.name!=='SourceSessionExpired') throw error;
				var journal=routeJournal(data);
				if (!journal) expiredRouteDraft(state);
				var previous=data;
				data=await openRouteData(state,null,journal);
				void previous.closeSources();
			}
		}
	} else {
		var result;
		try {
			result=await data.refreshRoute();
		} catch (error) {
			// The failed snapshot cannot tell us whether the private session
			// contains work. Check before replacing any still-authorized SID.
			var changes=await data.changes().catch(function(failure) {
				if (failure?.name==='SourceSessionExpired') return {};
				throw error;
			});
			if (changes.resproxy?.length) result='dirty';
			else {
				var fresh=await openRouteData(state);
				void data.closeSources();
				data=fresh;
			}
		}
		if (result==='dirty') {
			rememberRouteDraft(state,data,true);
			data.unload('resproxy');
			await data.load('resproxy');
		} else if (result==='clean') data.routeBaseline=routeRows(data);
	}
	page.routeData=data;
}

return Page.create({
	resumeRouteDraft: async function(state) {
		var saved=Drafts.readRouteSession();
		if (!saved) return null;
		var data=await (state.routeSession || openRouteData(state,saved));
		return state.routeDraft ? data : null;
	},

	addFooter: function() {
		var map=this.routeApplyMap;
		if (!map || !this.handleSaveApply) return this.super('addFooter',arguments);
		var notice=this.routeApplyNotice=E('span',{'class':'sbg-muted',role:'status'},
			this.state.routeApplyMessage || (this.state.routeDraft ? _('Route draft saved in this tab.') : ''));
		delete this.state.routeApplyMessage;
		var page=this;
		this.state.updateDraftNotice=function() {
			if (!page.routeApplyBusy && notice.isConnected)
				notice.textContent=page.state.routeDraft ? _('Route draft saved in this tab.') : '';
		};
		var footer=this.routeApplyFooter=E('div',{'class':'cbi-page-actions'},[
			E('button',{type:'button','class':'btn cbi-button cbi-button-apply important',
				disabled:map.readonly ? '' : null,click:ui.createHandlerFn(this,'handleSaveApply')},_('Save & Apply')),
			' ',E('button',{type:'button','class':'cbi-button cbi-button-save',
				disabled:map.readonly ? '' : null,click:ui.createHandlerFn(this,'handleSave')},_('Save')),
			' ',E('button',{type:'button','class':'cbi-button cbi-button-reset',
				disabled:map.readonly ? '' : null,click:function() { void page.handleReset(); }},_('Reset')),
			' ',notice
		]);
		return footer;
	},

	handleSave: async function() {
		var map=this.routeApplyMap;
		if (!map || map.readonly || this.routeApplyBusy) return;
		this.routeApplyBusy=true;
		try {
			await this.saveRouteForm();
		} catch (error) {
			if (error?.name==='SourceSessionExpired' && this.remount) {
				try { (await this.renewRouteEditor?.())?.(); }
				catch (failure) { ui.addNotification(null,E('p',{},failure.message),'error'); }
			} else ui.addNotification(null,E('p',{},error.message || _('Could not save route settings.')));
		} finally {
			this.routeApplyBusy=false;
			this.state.updateDraftNotice?.();
		}
	},

	handleReset: async function() {
		var map=this.routeApplyMap;
		if (!map || map.readonly || this.routeApplyBusy) return;
		var page=this;
		var buttons=Array.from(this.routeApplyFooter?.querySelectorAll('button:not(:disabled)') || []);
		this.routeApplyBusy=true;
		map.root.inert=true;
		buttons.forEach(function(button) { button.disabled=true; });
		try {
			await this.routeDrafts.quiesce();
			await map.data.revertSources().catch(function(error) {
				if (error?.name!=='SourceSessionExpired') throw error;
			});
		} catch (error) {
			ui.addNotification(null,E('p',{},error.message || _('Could not save route settings.')));
			return;
		} finally {
			map.root.inert=false;
			buttons.forEach(function(button) { button.disabled=false; });
			this.routeApplyBusy=false;
		}
		function discard() {
			map.root.dispatchEvent(new Event('sbg-routes-reverted'));
			page.routeDrafts.discard();
			Drafts.discardRouting();
			delete page.state.routeSession;
			delete page.state.renewedDeviceDraft;
			rememberRouteDraft(page.state,map.data,false);
			void map.data.closeSources();
		}
		this.beforeLeave=null;
		this.routeEditor=null;
		if (this.remount) this.remount(discard);
		else {
			discard();
			location.reload();
		}
	},

	handleSaveApply: function() {
		return this.applyRouteForm(true);
	},

	applyRouteForm: async function(allowRenewal) {
		var map=this.routeApplyMap;
		if (!map || map.readonly || this.routeApplyBusy) return;
		this.routeApplyBusy=true;
		var notice=this.routeApplyNotice;
		var buttons=Array.from(this.routeApplyFooter?.querySelectorAll('button') || []);
		var disabled=buttons.map(function(button) { return button.disabled; });
		var form;
		var message;
		var remount=false;
		buttons.forEach(function(button) { button.disabled=true; });
		if (notice) notice.textContent=_('Applying route settings…');
		try {
			if (!await this.saveRouteForm()) return;
			form=map.root;
			if (form) form.inert=true;
			var changes=await map.data.changes();
			var structural=(changes.resproxy || []).some(function(change) {
				return ['add','rename','order','reorder'].includes(change[0]) || change[0]==='remove' && !change[2];
			});
			var result=await routeApply.apply(map.data,changes);
			remount=structural && result!=='unchanged';
			this.routeDrafts.clearSnapshot();
			Drafts.write('route-recovery',null);
			map.data.routeBaseline=routeRows(map.data);
			rememberRouteDraft(this.state,map.data,false);
			message=result==='applied' ? _('Route settings applied.') :
				result==='disabled' ? _('Route settings saved. Routing is disabled.') : _('No route settings to apply.');
		} catch (error) {
			if (error?.name==='SourceSessionExpired' && allowRenewal && this.remount) {
				form=map.root;
				if (form) form.inert=true;
				try {
					var resume=await this.renewRouteEditor();
					resume?.(function(_node, restored) { return restored.applyRouteForm(false); });
				}
				catch (failure) { ui.addNotification(null,E('p',{},failure.message),'error'); }
			} else ui.addNotification(null,E('p',{},error.message || _('Could not save route settings.')));
		} finally {
			this.routeApplyBusy=false;
			if (remount) {
				// Committing a structural delta can renumber anonymous UCI
				// sections. Discard the old widgets before staging edits again.
				this.beforeLeave=null;
				this.routeEditor=null;
				var drafts=this.routeDrafts;
				var discardAppliedDraft=function() { drafts.dispose(true); };
				if (this.remount) {
					this.state.routeApplyMessage=message;
					// The Apply button still has LuCI's spinner until this
					// handler returns. Use the confirmed-remount path as Reset does.
					this.remount(discardAppliedDraft);
				} else {
					discardAppliedDraft();
					location.reload();
				}
			} else {
				if (form) form.inert=false;
				if (notice) notice.textContent=message || (this.state.routeDraft ? _('Route draft saved in this tab.') : '');
				buttons.forEach(function(button,index) { button.disabled=disabled[index]; });
			}
		}
	},

	canLeave: function() {
		return !this.routeApplyBusy;
	},

	load: function() {
		return Promise.all([
			loadRouteData(this),
			locationPicker.deferredInventory(),
			ruleEditor.load()
		]);
	},

	render: function(data) {
		var page=this, uci=this.routeData;
		var pendingMigration = uci.sections('resproxy','policy').some(function(policy) {
			return policy.routing_mode === 'selected' || policy.routing_mode === 'except';
		});
		if (pendingMigration) {
			this.handleSave = this.handleSaveApply = this.handleReset = null;
			return sbgTheme.decorate(E('div', {}, [sbgTheme.header('routes'), E('p', {'class':'alert-message warning'},
				_('Route settings are read-only until the migration finishes.'))]), 'routes');
		}
		var map = new form.Map('resproxy');
		map.data=uci;
		this.routeApplyMap=map;
		this.listen(window,'beforeunload',function(event) {
			if (!page.canLeave() || page.routeDrafts?.saving() ||
				page.state.routeDraft && !Drafts.readRouteSession()) {
				event.preventDefault();
				event.returnValue='';
			}
		});
		var editor = {renaming:new Set(),openProxy:new Set(),reordering:false};
		var deviceDraft;
		var renewal;
		this.renewRouteEditor = function() {
			if (!page.remount || !uci.routeSessionId) return Promise.resolve();
			return renewal ||= (async function() {
				await page.routeDrafts.beforeLeave();
				await page.routeDrafts.quiesce();
				var journal=routeJournal(uci) || Drafts.read('route-recovery');
				if (!journal || journal.session!==uci.routeSessionId) throw new Error(_('The route editing session expired. Reset the draft to reopen the editor.'));
				var active=page.state.routeSession;
				try { await openRouteData(page.state,null,journal); }
				catch (error) { page.state.routeSession=active; throw error; }
				return function(afterRender) {
					if (deviceDraft?.node.isConnected) page.state.renewedDeviceDraft=deviceDraft.snapshot();
					page.beforeLeave=null;
					page.routeEditor=null;
					page.remount(function() { void uci.closeSources?.(); },afterRender || function() {});
				};
			})().finally(function() { renewal=null; });
		};
		this.afterLogin = async function() {
			if (!uci.routeSessionId) return;
			try { await uci.changes(); }
			catch (error) {
				if (error?.name!=='SourceSessionExpired') throw error;
				return page.renewRouteEditor();
			}
		};
		this.saveRouteForm = async function() {
			if (uci.routeSessionId) await uci.changes();
			if (deviceDraft?.node.isConnected) return deviceDraft.submit(true);
			await map.save();
			return true;
		};
		var deviceChoices=[], savedDeviceLoad, deviceLoad;
		function appendDeviceChoices(candidates) {
			if (page.lifecycle.signal.aborted) return;
			var known=new Set(deviceChoices.map(function(client) { return client.cidr; }));
			var added=candidates.filter(function(client) { return !known.has(client.cidr); });
			if (!added.length) return;
			deviceChoices.push(...added);
			var labels=Object.fromEntries(added.map(function(client) {
				var label=deviceOptionLabel(client);
				sources.value(client.cidr,label);
				return [client.cidr,label];
			}));
			var addresses=Object.keys(labels);
			policies.cfgsections().forEach(function(sid) {
				sources.getUIElement(sid)?.addChoices(addresses,labels);
			});
			map.root?.querySelector('.sbg-routing-profiles')?.dispatchEvent(new Event('sbg-devices-loaded'));
		}
		function loadSavedDevices() {
			if (!savedDeviceLoad) savedDeviceLoad=systemUci.load('dhcp').then(function() {
				appendDeviceChoices(staticClients.choices(systemUci.sections('dhcp','host')));
			}).catch(function() {});
			return savedDeviceLoad;
		}
		function loadDeviceLeases() {
			if (page.lifecycle.signal.aborted) return Promise.resolve();
			if (!deviceLoad) deviceLoad=Promise.all([loadSavedDevices(),readLeases()]).then(function(result) {
				appendDeviceChoices(staticClients.choices([],result[1]));
			}).catch(function() { deviceLoad=null; });
			return deviceLoad;
		}
		var saveMap = map.save;
		function savedPoolReferences() {
			return new Set(uci.sections('resproxy','policy').flatMap(function(policy) {
				return routePools(values(policy.rule_refs),readRouteCards(policy.route_cards)).concat(policy.default_egress);
			}));
		}
		map.save = function(mutate, silent) {
			var before=savedPoolReferences();
			return saveMap.call(this, function() {
				return Promise.resolve(mutate && mutate.apply(this,arguments)).then(function() {
					var after=savedPoolReferences();
					uci.sections('resproxy','pool').forEach(function(pool) {
						if ((pool.route_creator || before.has(pool.id)) && !after.has(pool.id))
							uci.remove('resproxy',pool['.name']);
					});
				});
			},silent).then(function(node) {
				if (node) {
					sbgTheme.decorate(node, 'routes');
					paintStatus();
				}
				return node;
			}).catch(function(error) {
				revealInvalid(map.root);
				throw error;
			});
		};
		var policies = map.section(form.TypedSection, 'policy', _('Device profiles'));
		policies.anonymous = true;
		policies.addremove = true;
		policies.addbtntitle = _('Add device profile');
		policies.delbtntitle = _('Delete route');
		policies.sortable = true;
		policies.max_count = 8;
		var renderContents = policies.renderContents;
		policies.renderContents = function() {
			return groupActions(renderContents.apply(this, arguments), editor,
				function(deviceList,opener,snapshot) {
					if (deviceList) return chooseCardDevice(deviceList,opener,snapshot);
					return createCard(null).catch(function(error) { ui.addNotification(null,E('p',{},error.message)); });
				},
				function(sid,other,after) { return map.save(function() { uci.move('resproxy',sid,other,after); }); },
				function(sid,event) { return policies.handleRemove(sid,event); },
				!map.readonly, deviceChoices,uci);
		};
		function newCardID() {
			return 'card-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,9);
		}
		function createCard(devices, cardID = newCardID()) {
			return map.save(function() {
				var profiles=uci.sections('resproxy','policy');
				var policy=profiles.find(function(item) {
					if (!devices) return item.id && !scopedPolicy(item);
					var addresses=values(item.source_cidrs).map(clientCIDR);
					return item.device_rules==='1' && !values(item.source_macs).length && addresses.length===devices.length && devices.every(function(device) {
						return addresses.includes(device.value);
					});
				});
				var sid=policy?.['.name'];
				if (!sid) {
					if (devices && profiles.some(function(item) {
						return values(item.source_cidrs).map(clientCIDR).some(function(address) {
							return devices.some(function(device) { return device.value===address; });
						});
					})) throw new Error(_('This address or subnet is already used by another device profile.'));
					if (profiles.length>=policies.max_count) throw new Error(_('The device limit has been reached.'));
					sid=uci.add('resproxy','policy');
					entityNames.ensureID(sid,'policy','',uci);
					var name=devices && devices.map(function(device) { return unicodeText.normalize(device.name) || device.value; }).join(', ');
					uci.set('resproxy',sid,'name',name ? unicodeText.cut(name,120) : _('Default profile'));
					uci.set('resproxy',sid,'routing_mode','custom');
					uci.set('resproxy',sid,'proxy_failure','wan');
					uci.set('resproxy',sid,'selection_order',['all:*']);
					uci.set('resproxy',sid,'default_egress','wan');
					if (devices) {
						uci.set('resproxy',sid,'source_cidrs',devices.map(function(device) { return device.value; }));
						uci.set('resproxy',sid,'device_rules','1');
						var first=profiles.find(scopedPolicy);
						if (first) uci.move('resproxy',sid,first['.name'],false);
					}
				}
				var cards=readRouteCards(policy?.route_cards);
				cards.set('@'+cardID,{id:cardID,target:'proxy',pool:''});
				uci.set('resproxy',sid,'route_cards',JSON.stringify(Object.fromEntries(cards)));
			},true).then(function(node) {
				var panel=node.querySelector('[data-rule-exit="'+CSS.escape(cardID)+'"]');
				if (!panel) return;
				panel.open=true;
				panel.querySelector('.sbg-rule-exit-field select')?.focus();
			});
		}
		function chooseCardDevice(deviceList, opener, snapshot) {
			var opened=deviceList.querySelector('.sbg-device-card-draft input');
			if (opened) return opened.focus();
			var clients=new Map(deviceChoices.map(function(client) { return [client.ip.toLowerCase(),client]; }));
			var selected=new Map(snapshot?.selected);
			for (var [ip, client] of selected) if (!clients.has(ip)) clients.set(ip,client);
			function choice(client) {
				var address=client.ip.toLowerCase();
				return E('label',{},[E('input',{type:'checkbox',value:address,checked:selected.has(address) ? '' : null}),deviceOptionLabel(client)]);
			}
			var list=E('div',{'class':'sbg-device-choice-list',role:'group','aria-label':_('Devices')},Array.from(clients.values(),choice));
			var input=E('input',{type:'text',maxlength:'49',placeholder:'192.168.10.0/24',value:snapshot?.input || ''});
			var message=E('p',{role:'alert',hidden:''});
			var draft=E('ol',{'class':'sbg-rule-order sbg-device-card-draft','data-sbg-independent':''});
			var cardID=snapshot?.cardID || newCardID(), saving;
			function close() {
				deviceDraft=null;
				draft.remove();
				if (!deviceList.childElementCount) deviceList.remove();
				opener?.focus({preventScroll:true});
			}
			function deviceFor(value) {
				var address=value.trim().toLowerCase();
				var cidr=clientCIDR(address);
				return cidr ? {value:cidr,name:clients.get(address)?.name || address} : null;
			}
			function checkedAddresses() {
				return Array.from(list.querySelectorAll('input:checked'),function(check) { return check.value; });
			}
			function submit(recover) {
				if (saving) return saving;
				var addresses=checkedAddresses();
				if (input.value.trim()) addresses.push(input.value);
				var devices=addresses.map(deviceFor);
				if (!devices.length || devices.includes(null)) {
					message.textContent=_('Choose a device for this rule.');
					message.hidden=false;
					if (input.value.trim()) input.focus();
					return false;
				}
				var unique=new Map(devices.map(function(device) { return [device.value,device]; }));
				var controls=Array.from(draft.querySelectorAll('input,button'));
				controls.forEach(function(control) { control.disabled=true; });
				message.hidden=true;
				saving=createCard(Array.from(unique.values()),cardID).then(function() {
					deviceDraft=null;
					return true;
				}).catch(function(error) {
					if (recover && error?.name==='SourceSessionExpired') throw error;
					message.textContent=error.message;
					message.hidden=false;
					return false;
				}).finally(function() {
					saving=null;
					controls.forEach(function(control) { control.disabled=false; });
				});
				return saving;
			}
			var label=_('Cancel');
			var cancel=E('button',{type:'button','class':'sbg-route-icon sbg-route-delete','aria-label':label,title:label,click:close});
			var apply=E('button',{type:'button','class':'cbi-button cbi-button-action',click:function() { return submit(false); }},_('Done'));
			var manual=E('label',{'class':'sbg-rule-device-manual'},[_('Client IP addresses or subnets'),input]);
			input.addEventListener('keydown',function(event) {
				if (event.key==='Enter') { event.preventDefault(); submit(); }
			});
			var settings=E('div',{'class':'sbg-rule-device'},[E('strong',{},_('Devices')),list,manual,message,
				E('div',{'class':'sbg-device-choice-actions'},apply)]);
			routeScreen.renderGroups(draft,[{key:'new-device',name:_('New rule'),actions:E('div',{'class':'sbg-route-item'},cancel),settings:settings,units:[]}],{});
			deviceDraft={node:draft,submit:submit,snapshot:function() {
				return {input:input.value, cardID:cardID, selected:checkedAddresses().map(address => [address,clients.get(address)])};
			}};
			deviceList.prepend(draft);
			(list.querySelector('input') || input).focus();
			function refreshChoices() {
				if (!draft.isConnected) return;
				deviceChoices.forEach(function(client) {
					var ip=client.ip.toLowerCase();
					if (clients.has(ip)) return;
					clients.set(ip,client);
					list.appendChild(choice(client));
				});
			}
			loadSavedDevices().then(refreshChoices);
			loadDeviceLeases().then(refreshChoices);
		}

		policies.handleRemove=function(sid,event) {
			if (map.readonly) return;
			var policy=uci.get('resproxy',sid);
			if (!policy) return;
			var packageProfile = packageRouting.formvalue('main');
			if (policy.id && (packageProfile == null ? uci.get('resproxy','main','package_policy') : packageProfile) === policy.id) {
				ui.addNotification(null, E('p',{},_('Choose another profile for OpenWrt packages before deleting this one.')));
				return;
			}
			var section=this, trigger=event && event.currentTarget;
			var label=map.root.querySelector('.sbg-route-card[data-route="'+CSS.escape(sid)+'"] .sbg-route-name');
			var cancel=E('button',{type:'button','class':'cbi-button',click:function() {
				ui.hideModal();
				if (trigger && trigger.isConnected) trigger.focus();
			}},_('Cancel'));
			var confirm=E('button',{type:'button','class':'cbi-button cbi-button-negative',
				click:ui.createHandlerFn(section,function() {
					return map.save(function() { uci.remove('resproxy',sid); },true).then(function(node) {
						ui.hideModal();
						node.querySelector('.sbg-rule-order-edit, .sbg-global-actions > button')?.focus({preventScroll:true});
					}).catch(function(error) {
						ui.hideModal();
						ui.addNotification(null,E('p',{},error.message));
					});
				})},_('Delete route'));
			ui.showModal(_('Delete route'),[
				E('p',{},label ? label.textContent : policy.name || policy.id || _('New route list')),
				E('div',{'class':'right'},[cancel,' ',confirm])
			]);
			cancel.focus();
		};

		var name = entityNames.bind(field(policies,'route-name',form.Value,'name',_('Route list name')), policies, 'policy');
		policies.parse = function() { return Drafts.parseRenderedRows(this, name); };
		var failure = field(policies,'profile',form.ListValue,'proxy_failure',_('On proxy failure'));
		failure.value('wan',_('Fallback WAN'));
		failure.value('block',_('Block'));
		failure.retain = true;
		failure.depends({'connection_target':'wan','!reverse':true});
		failure.load=function(sid) {
			var policy = uci.get('resproxy',sid);
			var action = policy?.proxy_failure;
			if (action) return action;
			var sharedRules = new Set(values(policy?.rule_refs).filter(function(ref) {
				var binding=entityNames.ruleBinding(ref);
				return !binding.pool && !binding.inheritOutage;
			}).map(entityNames.ruleID));
			return uci.sections('resproxy','rule').some(function(rule) {
				return sharedRules.has(rule.id) && rule.proxy_outage_action === 'wan';
			}) ? 'wan' : 'block';
		};
		var target = profileConnectionChoices(field(policies,'selection',form.ListValue,'connection_target',_('Proxy source')));
		var backup = connectionPathChoices(field(policies,'selection',form.ListValue,'backup_connection',_('Fallback connection')), _('none'), true);
		backup.depends({'connection_target':'wan','!reverse':true});
		backup.retain = true;
		var backupSelection=field(policies,'selection',form.Value,'backup_selection_order','');
		var selection = field(policies, 'selection', form.Value, 'selection_order', '');
		configureServerSelection(backup,backupSelection,data[1],true);
		configureServerSelection(target,selection,data[1],false);

		var sources = field(policies, 'devices', form.DynamicList, 'source_cidrs', _('Client IP addresses or subnets'));
		sources.datatype = 'or(ipaddr,cidr)';
		sources.placeholder = '192.168.1.20';
		sources.rmempty = true;
		var transformSourceChoices=sources.transformChoices;
		sources.transformChoices = function() {
			// Keep the combo box mounted so discovery can add choices in place.
			return transformSourceChoices.call(this) || {};
		};
		var writeSources = sources.write;
		sources.write = function(section, value) {
			var addresses = values(value).map(function(address) { return clientCIDR(address) || address; });
			return writeSources.call(this, section, Array.from(new Set(addresses)));
		};
		var parseSources = sources.parse;
		sources.parse = function(section) {
			var policy=uci.get('resproxy',section) || {};
			var list=values(this.formvalue(section)), previous=new Set(values(policy.source_cidrs).map(clientCIDR));
			if ((policy.device_rules==='1' || scopedPolicy(policy)) && !values(policy.source_macs).length && !list.length)
				return Promise.reject(new Error(_('Choose a device for this rule.')));
			var added=new Set(list.map(clientCIDR).filter(function(address) { return address && !previous.has(address); }));
			if (added.size && policies.cfgsections().some(function(other) {
				return other!==section && values(sources.formvalue(other) ?? uci.get('resproxy',other,'source_cidrs')).map(clientCIDR)
					.some(function(address) { return added.has(address); });
			})) return Promise.reject(new Error(_('This address or subnet is already used by another device profile.')));
			return parseSources.call(this, section);
		};
		function deviceOptionLabel(client) {
			return client.name && client.name!==client.ip && client.name!==client.mac ? client.name+' · '+client.ip : client.ip;
		}
		var refs = field(policies, 'direct', RulePicker, 'rule_refs', '');
		refs.deleteProfile = function(sid,event) { return policies.handleRemove(sid,event); };
		refs.orderState=editor;
		refs.openRouteEditors=new Set();
		refs.rmempty = true;
		var cardNames = field(policies,'default-exit',form.Value,'card_names','');
		cardNames.rmempty=true;
		refs.cardNames=cardNames;
		var routeCards = field(policies,'default-exit',form.Value,'route_cards','');
		routeCards.rmempty=true;
		refs.routeCards=routeCards;
		var defaultExit = field(policies,'default-exit',form.Value,'default_egress','');
		defaultExit.rmempty=true;
		defaultExit.validate=function(section,value) {
			return !value || value==='wan' || value==='proxy' || Object.hasOwn(entityNames.labels('pool',uci),value) || _('Unavailable group');
		};
		refs.defaultExit=defaultExit;
		var defaultPoolFailure=field(policies,'default-exit',form.Value,'default_pool_failure','');
		defaultPoolFailure.rmempty=true;
		defaultPoolFailure.validate=function(section,value) { return !value || value==='wan' || value==='block'; };
		refs.defaultPoolFailure=defaultPoolFailure;
		refs.proxyFailure=failure;
		var pools = map.section(form.TypedSection, 'pool', _('Egress pools'));
		pools.anonymous = true;
		pools.addremove = true;
		pools.addbtntitle = _('Add egress pool');
		pools.max_count = 32;
		function referencedPools() {
			return new Set(uci.sections('resproxy', 'policy').flatMap(function(policy) {
				var current = refs.formvalue(policy['.name']);
				var list = current == null ? values(policy.rule_refs) : JSON.parse(current || '[]');
				var cards = readRouteCards(routeCards.formvalue(policy['.name']) ?? policy.route_cards);
				return routePools(list,cards).concat(defaultExit.formvalue(policy['.name']) ?? policy.default_egress);
			}));
		}
		refs.removeUnusedPools = function(affected) {
			var referenced = referencedPools();
			uci.sections('resproxy', 'pool').forEach(function(pool) {
				if (affected.includes(pool.id) && !referenced.has(pool.id))
					uci.remove('resproxy', pool['.name']);
			});
		};
		var removePool = pools.handleRemove;
		pools.handleRemove = function(section) {
			var id = uci.get('resproxy', section, 'id');
			if (id && referencedPools().has(id)) {
				ui.addNotification(null, E('p', {}, _('Change the rules that use this pool before deleting it.')));
				return Promise.resolve();
			}
			return removePool.apply(this, arguments);
		};
		// Saving a custom rule can stage its pool before LuCI renders these fields.
		var poolName = entityNames.bind(pools.option(form.Value, 'name', _('Pool name')), pools, 'pool');
		pools.parse = function() { return Drafts.parseRenderedRows(this, poolName); };
		poolName.retain = true;
		var poolTarget = profileConnectionChoices(pools.option(form.ListValue, 'connection_target', _('Proxy source')));
		poolTarget.retain = true;
		var poolSelection = pools.option(form.Value, 'selection_order', '');
		configureServerSelection(poolTarget,poolSelection,data[1],false);
		var servers = serverPicker(data[1], pools.max_count,uci);
		refs.servers = servers;

		var monitor=sharedMonitor.addTo(map);
		var packageSection=map.section(form.NamedSection,'main','main',_('Router traffic'));
		var packageRouting=packageSection.option(form.ListValue,'package_policy',_('OpenWrt package downloads'));
		packageRouting.default='';
		var renderPackageRouting=packageRouting.renderWidget;
		packageRouting.renderWidget=function(section, index, value) {
			this.keylist=[];
			this.vallist=[];
			this.value('',_('Direct WAN'));
			uci.sections('resproxy','policy').forEach(function(profile) {
				if (profile.id) packageRouting.value(profile.id,profile.name || profile.id);
			});
			var paths=connectionPaths(false,uci);
			Object.keys(paths).forEach(function(id) { packageRouting.value('path:'+id,paths[id]); });
			var sources=locationPicker.configuredSourceNames(uci);
			Object.keys(sources).forEach(function(id) { packageRouting.value('path:'+subscriptionTarget+id,sources[id]); });
			if (value && !this.keylist.includes(value)) this.value(value,_('Saved connection unavailable'));
			return renderPackageRouting.call(this,section,index,value);
		};
		refs.ruleCatalog = data[2];
		var ruleSections = ruleEditor.addTo(map, data[2], servers);
		refs.createRule = ruleSections.startForRoute;
		refs.editRule = ruleSections.editExisting;
		var renderChildren = map.renderChildren;
		map.renderChildren = function() {
			var previous = map.root;
			return renderChildren.apply(this, arguments).then(function(nodes) {
				function rendered(section) { return nodes[map.children.indexOf(section)]; }
				var editors = ruleSections.editors.map(rendered);
				var lastLibrary=previous?.querySelector('#xroute-rules');
				var library=E('details',{id:'xroute-rules','class':'sbg-routing-panel sbg-rule-library'},[
					E('summary',{},_('Routing rules'))
				].concat(editors));
				var owner=lastLibrary?.dataset.owner && Array.from(nodes[0].querySelectorAll('.sbg-route-card')).find(function(card) {
					return card.dataset.policy===lastLibrary.dataset.owner;
				});
				var slot=owner && ruleEditor.routeEditorSlot(owner,lastLibrary.dataset.anchor);
				if (slot) {
					Object.assign(library.dataset,lastLibrary.dataset);
					library.querySelector('summary').textContent=lastLibrary.querySelector('summary').textContent;
					library.open=lastLibrary.open;
					slot.appendChild(library);
					if (!library.dataset.anchor && library.open) owner.querySelector('.sbg-start-rule')?.setAttribute('aria-expanded','true');
				}

				var ruleHome=E('div',{id:'xroute-rule-library-home',hidden:''},slot ? [] : [library]);
				function disclosure(key, title, content, id, open) {
					if (!content) return null;
					var former=previous?.querySelector('[data-route-tool="'+key+'"]');
					content.querySelector(':scope > h3')?.remove();
					return E('details', {
						id:id, 'class':'sbg-routing-editor', 'data-route-tool':key,
						open:(former ? former.open : open || id && location.hash==='#'+id) ? '' : null
					},[
						E('summary',{'id':'sbg-task-label-'+key},title),
						E('section',{'class':'sbg-routing-tool-form','data-route-task':key,
							'aria-labelledby':'sbg-task-label-'+key},content)
					]);
				}
				var profiles=uci.sections('resproxy','policy');
				var usedPools=new Set(profiles.flatMap(function(policy) {
					return routePools(values(policy.rule_refs),readRouteCards(policy.route_cards)).concat(policy.default_egress);
				}));
				nodes[0].querySelectorAll('[data-route-pools]').forEach(function(picker) {
					JSON.parse(picker.dataset.routePools).forEach(function(id) { usedPools.add(id); });
				});
				var poolCatalog=E('div',{hidden:''},rendered(pools));
				var createPoolEditor=inlinePoolForms(poolCatalog,previous,usedPools,uci);
				nodes[0].querySelectorAll('.sbg-rule-picker').forEach(function(picker) {
					picker.dispatchEvent(new CustomEvent('sbg-pool-settings',{detail:createPoolEditor}));
				});
				var oldTools=previous?.querySelector('#xroute-tools');
				var tools=E('details',{id:'xroute-tools','class':'sbg-routing-tools xroute-panel',
					open:(oldTools ? oldTools.open : location.hash==='#xroute-routing-advanced') ? '' : null},[
					E('summary',{},_('Advanced settings')),
					disclosure('monitor',monitor.title,rendered(monitor)),
					disclosure('router',packageSection.title,rendered(packageSection),'xroute-routing-advanced'),
					disclosure('exceptions',ruleSections.common.title,rendered(ruleSections.common)),
					disclosure('databases',ruleSections.updates.title,rendered(ruleSections.updates))
				]);
				tools.addEventListener('toggle',function(event) {
					if (event.target===tools || event.target.dataset.routeTool==='exceptions') ruleSections.refreshDetected();
				},true);
				return [sbgTheme.header('routes'),nodes[0],tools,ruleHome,poolCatalog].filter(Boolean);
			});
		};
		var drafts = Drafts.attach(map, 'routes', 'rulesets', page.remount, true);
		page.routeDrafts=drafts;
		page.onLeave(drafts.dispose);
		page.beforeLeave = drafts.beforeLeave;
		page.routeEditor = function() { return ruleEditor.activeRuleEditor(map.root); };
		var savedRevision;
		page.listen(window,'pagehide',function(event) {
			if (event.persisted) savedRevision=Drafts.routeRevision();
		});
		page.listen(window,'pageshow',function(event) {
			if (!event.persisted || savedRevision===Drafts.routeRevision()) return;
			// A newer document in this tab edited the private session. Reload
			// without letting the restored DOM stage its stale fields again.
			page.state.routeDraft=false;
			page.routeEditor=null;
			drafts.dispose(true);
			window.location.reload();
		});
		var live = null;
		function routeStatus(runtime) {
			if (runtime?.runtime_error) return _('Error');
			var selected=runtime?.runtime_selected || runtime?.selected;
			if (runtime?.runtime_confirmed && selected) {
				if (selected==='block') {
					var fallback=runtime.wan_fallback_active ? _('Fallback WAN') : _('Blocked');
					return runtime.no_candidates ? _('Unavailable')+' · '+fallback : fallback;
				}
				var node=runtime.node;
				return [node?.label, _('Active'), node?.latest_delay_ms == null ? '' : node.latest_delay_ms+' '+_('ms')].filter(Boolean).join(' · ');
			}
			return live && !live.running ? _('Stopped') : '';
		}
		function paintBadge(badge, caption) {
			if (badge.textContent!==caption) badge.textContent=caption;
			badge.hidden=!caption;
		}
		function paintStatus() {
			map.root.querySelectorAll('.sbg-route-card[data-policy]').forEach(function(card) {
				var id=card.dataset.policy;
				var status=routeStatus(entityNames.routeRuntime(live,id));
				card.querySelectorAll('[data-profile-egress-status]').forEach(function(output) {
					paintBadge(output,status);
				});
				card.querySelectorAll('[data-subroute-egress-status]').forEach(function(badge) {
					var pool=badge.dataset.subrouteEgressStatus;
					var states=badge.dataset.ruleRefs.split(' ').filter(Boolean).map(function(ref) {
						return entityNames.routeRuntime(live,id+':'+entityNames.ruleID(ref),pool,entityNames.ruleBinding(ref).outage);
					});
					if (badge.dataset.defaultPoolFailure)
						states.push(entityNames.routeRuntime(live,id+':xroute-default-pool',pool,badge.dataset.defaultPoolFailure));
					if (!states.length) states.push(null);
					paintBadge(badge,Array.from(new Set(states.map(routeStatus).filter(Boolean))).join(' / '));
				});
			});
		}
		return map.render().then(function(node) {
			node.classList.add('sbg-routing-workspace');
			if (page.state.renewedDeviceDraft && editor.restoreDeviceDraft) {
				editor.restoreDeviceDraft(page.state.renewedDeviceDraft);
				delete page.state.renewedDeviceDraft;
			}
			page.listen(document,'click',function(event) {
				node.querySelectorAll('.sbg-add-menu[open]').forEach(function(menu) {
					if (!menu.contains(event.target)) menu.open=false;
				});
			},{capture:true});
			drafts.bind(node);
			ruleSections.bind(node,page);
			paintStatus();
			node.addEventListener('sbg-routing-cards',paintStatus);
			node.addEventListener('toggle',function(event) {
				if (event.target.matches('.sbg-route-devices[open]')) loadDeviceLeases();
			},true);
			if (uci.sections('resproxy','policy').some(scopedPolicy)) requestAnimationFrame(loadDeviceLeases);
			function refreshStatus() {
				if (document.hidden) return Promise.resolve();
				return runtimeStatus.routeCards().then(function(snapshot) { live=snapshot; paintStatus(); }).catch(function() {});
			}
			page.watch(refreshStatus,10,true);
			page.watch(ruleSections.refreshDetected,15);
			node.addEventListener('sbg-form-error',function() { revealInvalid(node); });
			return sbgTheme.decorate(node, 'routes');
		});
	}
});
