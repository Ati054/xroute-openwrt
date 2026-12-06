'use strict';
'require baseclass';
'require fs';
'require form';
'require rpc';
'require uci as systemUci';
'require ui';
'require validation';
'require view.resproxy.entity_names as entityNames';
'require view.resproxy.location_picker as locationPicker';
'require view.resproxy.wizard_dialog as wizardDialog';
'require view.resproxy.safe_dom as safeDOM';

var E = safeDOM.create;

var interfaces = rpc.declare({
	object:'network.interface', method:'dump', expect:{interface:[]}, reject:true
});
var networkName = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$/;
var tunnelKinds = new Set(['wireguard','amneziawg','tun','tuntap','xfrm','vti','vti6']);

function validVPNDNS(address) {
	if (typeof address !== 'string' || !/^[\da-f:.]+$/i.test(address))
		return false;
	var dotted = address.slice(address.lastIndexOf(':') + 1);
	if (dotted.includes('.') && (!validation.parseIPv4(dotted) || dotted.split('.').some(function(word) {
		return word.length > 1 && word.startsWith('0');
	})))
		return false;
	var ipv4 = validation.parseIPv4(address);
	if (!ipv4) {
		var ipv6 = validation.parseIPv6(address);
		if (!ipv6)
			return false;
		if (ipv6.slice(0, 5).every(function(word) { return word === 0; }) && ipv6[5] === 0xffff)
			ipv4 = [ipv6[6] >> 8, ipv6[6] & 255, ipv6[7] >> 8, ipv6[7] & 255];
		else
			return (ipv6[0] & 0xff00) !== 0xff00 &&
				(ipv6[7] > 1 || ipv6.slice(0, 7).some(function(word) { return word !== 0; }));
	}
	return ipv4[0] !== 127 && !(ipv4[0] === 169 && ipv4[1] === 254) &&
		(ipv4[0] < 224 || ipv4[0] > 239) &&
		!ipv4.every(function(octet) { return octet === 0; }) &&
		!ipv4.every(function(octet) { return octet === 255; });
}

function systemVPNs() {
	return Promise.all([
		interfaces(),
		fs.exec_direct('/sbin/ip',['-j','-d','link','show'],'json')
	]).then(function(results) {
		var networks=results[0];
		var devices=new Set(results[1].filter(function(link) {
			return networkName.test(link.ifname || '') && link.flags?.includes('UP') && tunnelKinds.has(link.linkinfo?.info_kind);
		}).map(function(link) { return link.ifname; }));
		var candidates=networks.filter(function(network) {
			return network.up && networkName.test(network.interface || '') && devices.has(network.l3_device);
		}).map(function(network) { return network.interface; });
		networks.forEach(function(network) {
			devices.delete(network.interface);
			devices.delete(network.l3_device);
			devices.delete(network.device);
		});
		return { names:Array.from(new Set(candidates.concat(Array.from(devices)))).sort() };
	}).catch(function() { return { names:[] }; });
}

function routeUses(id, uci) {
	return uci.get('resproxy', 'main', 'package_policy') === 'path:' + id || ['policy', 'pool'].some(function(type) {
		return uci.sections('resproxy', type).some(function(route) {
			return route.connection_target === id || route.backup_connection === id;
		});
	});
}

function draftUses(id) {
	return systemUci.changes().then(function(changes) {
		return (changes.resproxy || []).some(function(change) {
			var [operation, sid, key, value] = change;
			return operation === 'set' && ((sid === 'main' && key === 'package_policy' && value === 'path:' + id) ||
				(['connection_target', 'backup_connection', 'transit'].includes(key) && value === id));
		});
	});
}

function removeConnection(section, remove, args, id, inUse, message, privateRouteDraft) {
	if (!id) return remove.apply(section, args);
	var reference = inUse ? Promise.resolve(true) : Promise.resolve(privateRouteDraft?.()).then(function(data) {
		return (data && routeUses(id, data)) || draftUses(id);
	});
	return reference.then(function(used) {
		if (!used) return remove.apply(section, args);
		ui.addNotification(null, E('p', {}, message));
	});
}

function decorateSection(section, editorClass, isHidden, actions) {
	var uci=section.map.data;
	var render = section.renderContents;
	var disclosure;
	section.renderContents = function(ids) {
		var node = render.apply(this, arguments);
		node.classList.add('sbg-connection-editor', editorClass);
		node.querySelector(':scope > h3')?.remove();
		var removeButtons = new Map(Array.from(node.querySelectorAll(':scope > .cbi-section-remove > button[data-section-id]'),
			function(button) { return [button.dataset.sectionId, button]; }));
		node.querySelectorAll(':scope > .cbi-section-node[data-section-id]').forEach(function(row) {
			var sid = row.dataset.sectionId;
			var name = uci.get('resproxy', sid, 'name');
			var header = E('div', {'class':'sbg-connection-heading'}, E('h4', {dir:'auto'}, name || section.addbtntitle));
			var button = removeButtons.get(sid);
			if (button) {
				var wrapper = button.parentElement;
				button.type = 'button';
				button.classList.add('sbg-source-icon', 'sbg-source-delete');
				button.title = _('Delete');
				button.setAttribute('aria-label', name ? button.title + ' · ' + name : button.title);
				button.replaceChildren();
				header.appendChild(E('div', {'class':'sbg-source-actions'}, button));
				wrapper.remove();
			}
			if (actions?.settings) {
				var settings = E('details',{'class':'sbg-cascade-settings'},E('summary',{},_('Settings')));
				settings.open = actions.settings[sid] ?? !uci.get('resproxy',sid,'id');
				settings.addEventListener('toggle',function() {
					if (settings.isConnected) actions.settings[sid] = settings.open;
				});
				settings.append(...row.children);
				if (actions.save && !section.map.readonly)
					settings.appendChild(E('button',{type:'button','class':'cbi-button cbi-button-action sbg-cascade-save',
						click:function() { return actions.save(sid); }},_('Save')));
				row.appendChild(settings);
			}
			row.prepend(header);
		});
		disclosure=E('details',{'class':'xroute-panel sbg-connection-disclosure',
			open:(disclosure?.open ?? actions?.isOpen?.()) ? '' : null, hidden:isHidden?.(ids) ? '' : null},[
			E('summary',{},section.title),node
		]);
		if (actions?.setOpen) disclosure.addEventListener('toggle',function(event) { actions.setOpen(event.currentTarget.open); });
		return disclosure;
	};
	return section;
}

function addCascades(map, inventory, privateRouteDraft, actions) {
	var uci=map.data;
	var section = map.section(form.TypedSection, 'cascade', _('Cascades'));
	section.anonymous = true;
	section.addremove = true;
	section.addbtntitle = _('Add cascade');
	section.max_count = 16;
	var loadSection=section.load;
	section.load=function() {
		var args=arguments;
		if (!this.cfgsections().length || !inventory.load) return loadSection.apply(this,args);
		return inventory.load().catch(function() {}).then(function() { return loadSection.apply(section,args); });
	};
	var addCascade=section.handleAdd;
	section.handleAdd=function() {
		var args=arguments;
		function add() { return actions ? actions.add() : addCascade.apply(section,args); }
		return inventory.load ? inventory.load().then(add) : add();
	};
	var name=entityNames.bind(section.option(form.Value, 'name', _('Cascade name')), section, 'cascade');
	var entry = section.option(form.ListValue, 'transit', _('Entry'));
	var exit = section.option(form.ListValue, 'exit', _('Exit'));
	var entryMode = section.option(form.ListValue, 'transit_mode', _('Selection mode'));
	entryMode.value('best', _('Best available'));
	entryMode.value('priority', _('Priority / reserve'));
	entryMode.default = 'best';
	entryMode.depends('transit', /^subscription:/);
	var entryOrder = section.option(form.Value, 'transit_selection_order');
	entryOrder.depends('transit', /^subscription:/);
	function list(value) { return Array.isArray(value) ? value : String(value || '').trim().split(/\s+/).filter(Boolean); }
	function orderValue(value) {
		try { var order = JSON.parse(value); return Array.isArray(order) && order.every(node => typeof node === 'string') ? order : null; }
		catch { return null; }
	}
	entryOrder.cfgvalue = function(sid) { return JSON.stringify(list(uci.get('resproxy',sid,this.option))); };
	entryOrder.write = function(sid,value) {
		var order = orderValue(value);
		if (order?.length) uci.set('resproxy',sid,this.option,order);
		else uci.unset('resproxy',sid,this.option);
	};
	[entryMode,entryOrder].forEach(function(option) {
		var render=option.render;
		option.render=function() {
			return render.apply(this,arguments).then(function(node) { node.classList.add('sbg-node-state'); node.hidden=true; return node; });
		};
	});
	function entryNodes(source, exitNode) {
		return (inventory.nodes || []).filter(function(node) {
			return 'subscription:'+node.subscription === source && !node.has_transit && node.value !== exitNode;
		});
	}
	function entryPools() {
		var nodes = new Map();
		(inventory.nodes || []).forEach(function(node) {
			if (node.has_transit || !node.value || !node.subscription) return;
			if (!nodes.has(node.subscription)) nodes.set(node.subscription, new Set());
			nodes.get(node.subscription).add(node.value);
		});
		return new Set(Array.from(nodes).filter(pair => pair[1].size > 1).map(pair => pair[0]));
	}
	function availableExit(node) {
		return !node.has_transit && !node.cascade_exit_unsupported;
	}
	function nodeLabel(node, subscriptionNames) {
		return [node.label, subscriptionNames[node.subscription], (node.protocol || '').toUpperCase()].filter(Boolean).join(' · ');
	}
	function choices(option) {
		var values = new Map([['', _('Choose a connection')]]);
		var subscriptionNames = entityNames.labels('subscription', uci);
		(inventory.nodes || []).forEach(function(node) {
			if (option !== exit || availableExit(node)) values.set(node.value, nodeLabel(node, subscriptionNames));
		});
		if (option === entry) {
			var names = Object.assign({}, entityNames.labels('cascade', uci), entityNames.labels('system_vpn', uci));
			Object.keys(names).forEach(function(id) { values.set(id, names[id]); });
			entryPools().forEach(function(id) {
				if (Object.hasOwn(subscriptionNames,id)) values.set('subscription:'+id, _('Subscription: %s').format(subscriptionNames[id]));
			});
		}
		return values;
	}
	function cascadeRows() {
		return new Map(section.cfgsections().map(item => [uci.get('resproxy',item,'id'),item]));
	}
	function cascadeCycle(sid, value, byID) {
		byID ||= cascadeRows();
		var visited = new Set([sid]);
		for (var target = byID.get(value); target; target = byID.get(value)) {
			if (visited.has(target)) return true;
			visited.add(target);
			value = entry.formvalue(target) ?? uci.get('resproxy',target,'transit');
		}
		return false;
	}
	function availableChoices(option, sid, rows) {
		if (option !== entry) return rows;
		var byID=cascadeRows();
		return rows.filter(pair => !byID.has(pair[0]) || !cascadeCycle(sid,pair[0],byID));
	}
	function unavailableLabel(value) {
		if (value.startsWith('subscription:')) {
			var name = entityNames.labels('subscription', uci)[value.slice('subscription:'.length)];
			if (name) return _('Subscription: %s').format(name);
		}
		var node = (inventory.nodes || []).find(function(candidate) { return candidate.value === value; });
		var label = _('Saved connection unavailable');
		return node ? nodeLabel(node, entityNames.labels('subscription', uci)) + ' · ' + label : label;
	}
	var displayedNodes;
	var entryButtons = new Map();
	section.refreshInventory = function() {
		var ids = section.cfgsections();
		if (!ids.length || !inventory.load) return Promise.resolve();
		return inventory.load().then(function() {
			if (displayedNodes === inventory.nodes) return;
			displayedNodes = inventory.nodes;
			[entry, exit].forEach(function(option) {
				var values = choices(option);
				var rows = Array.from(values);
				ids.forEach(function(sid) {
					var select = option.getUIElement(sid)?.node.querySelector('select');
					if (!select?.isConnected) return;
					var current = select.value;
					var available = availableChoices(option,sid,rows);
					if (current && !values.has(current) && (option!==entry || !cascadeCycle(sid,current)))
						available = available.concat([[current, unavailableLabel(current)]]);
					if (select.options.length === available.length && available.every(function(pair, index) {
						return select.options[index].value === pair[0] && select.options[index].textContent === pair[1];
					})) return;
					var options = document.createDocumentFragment();
					available.forEach(function(pair) { options.appendChild(E('option', {value:pair[0]}, pair[1])); });
					select.replaceChildren(options);
					select.value = current;
				});
			});
			entryButtons.forEach(function(update) { update(); });
		});
	};
	[entry, exit].forEach(function(option) {
		option.rmempty = false;
		var load = option.load;
		option.load = function(sid) {
			this.keylist = [];
			this.vallist = [];
			choices(option).forEach(function(label, value) { option.value(value, label); });
			return load.apply(this, arguments);
		};
		var render = option.renderWidget;
		option.renderWidget = function(sid, index, value) {
			// A retained reference belongs to this card only. LuCI shares the
			// choice lists among rows, and an absent choice would render blank.
			var keys = this.keylist, labels = this.vallist;
			var rows = availableChoices(option,sid,keys.map((key,index) => [key,labels[index]]));
			this.keylist = rows.map(pair => pair[0]);
			this.vallist = rows.map(pair => pair[1]);
			try {
				if (value && !this.keylist.includes(value) && (option!==entry || !cascadeCycle(sid,value)))
					this.value(value, unavailableLabel(value));
				return render.apply(this, arguments);
			} finally {
				this.keylist = keys;
				this.vallist = labels;
			}
		};
	});
	var renderEntry = entry.render;
	entry.render = function(index,sid) {
		return renderEntry.apply(this,arguments).then(function(node) {
			var field=node.querySelector('.cbi-value-field');
			var select=field.querySelector('select');
			var caption=E('span');
			var title=_('Entry nodes');
			var button=E('button',{type:'button','class':'cbi-button sbg-node-button sbg-cascade-nodes',
				'aria-haspopup':'dialog',disabled:entry.map.readonly ? '' : null,click:edit},caption);
			field.classList.add('sbg-node-source-controls');
			field.appendChild(button);
			entryButtons.set(sid,paint);
			queueMicrotask(paint);
			return node;

			function paint() {
				var nodes=entryNodes(select.value,exit.formvalue(sid) ?? uci.get('resproxy',sid,'exit'));
				var order=orderValue(entryOrder.formvalue(sid) ?? entryOrder.cfgvalue(sid)) || [];
				var count=order.length ? nodes.filter(item => order.includes(item.value)).length : nodes.length;
				button.hidden=!select.value.startsWith('subscription:');
				caption.textContent=order.length ? _('%d of %d').format(count,nodes.length) : _('All nodes (%d)').format(nodes.length);
				button.dataset.compactLabel=_('%d of %d').format(count,nodes.length);
				button.setAttribute('aria-label',title+' · '+caption.textContent);
			}
			function edit() {
				var target=select.value;
				var source=target.slice('subscription:'.length);
				var nodes=entryNodes(target,exit.formvalue(sid));
				var scoped={nodes:nodes,locations:inventory.locations,regions:inventory.regions};
				var whole='subscription:'+encodeURIComponent(source);
				var saved=orderValue(entryOrder.formvalue(sid)) || [];
				var pending={kind:'manual',view:'subscription',source:source,order:saved.length ? saved.slice() : [whole],
					countries:[],protocols:[],include:'',exclude:''};
				var mode=E('select',{'aria-label':_('Selection mode')},[
					E('option',{value:'best'},_('Best available')),E('option',{value:'priority'},_('Priority / reserve'))
				]);
				mode.value=entryMode.formvalue(sid) || 'best';
				var cancel=E('button',{type:'button','class':'cbi-button',click:function() { close(); }},_('Cancel'));
				var dismiss=E('button',{type:'button','class':'sbg-rule-sheet-close sbg-setup-close',
					'aria-label':_('Close'),click:function() { close(); }},'×');
				var save=E('button',{type:'button','class':'cbi-button cbi-button-action',click:function() {
					if (select.value===target && button.isConnected) {
						var order=pending.order.length===1 && pending.order[0]===whole ? [] : Array.from(new Set(pending.order.flatMap(function(token) {
							return token.startsWith('location:') && saved.includes(token) && !nodes.some(item => item.value===token) ? [token] :
								nodes.filter(item => locationPicker.matches(token,item,scoped.regions || {})).map(item => item.value);
						})));
						entryMode.getUIElement(sid).setValue(mode.value);
						entryOrder.getUIElement(sid).setValue(JSON.stringify(order));
						paint();
					}
					close();
				}},_('Save'));
				var picker=locationPicker.picker(pending,scoped,mode.value,function() { save.disabled=!pending.order.length; },true,uci,true);
				mode.addEventListener('change',function() {
					picker.dispatchEvent(new CustomEvent('sbg-selection-mode',{detail:mode.value}));
				});
				var close=wizardDialog.open(title,[dismiss,E('div',{'class':'sbg-page sbg-node-picker'},[
					E('label',{'class':'sbg-location-control'},[E('span',{},_('Selection mode')),mode]),picker
				]),E('div',{'class':'sbg-backup-actions'},[cancel,save])],'sbg-primary-dialog',button,cancel);
				cancel.focus();
			}
		});
	};
	entry.onchange = function(event, sid, value) {
		entryOrder.getUIElement(sid)?.setValue('[]');
		entryMode.getUIElement(sid)?.setValue('best');
		entryButtons.get(sid)?.();
	};
	exit.onchange = function(event,sid) { entryButtons.get(sid)?.(); };
	entryOrder.validate = function(sid, value) {
		var source = entry.formvalue(sid);
		var selected = orderValue(value);
		var available = new Set(entryNodes(source, exit.formvalue(sid)).map(node => node.value));
		var saved = source === uci.get('resproxy',sid,'transit') ? list(uci.get('resproxy',sid,'transit_selection_order')) : [];
		return selected && new Set(selected).size === selected.length && selected.every(function(node) {
			return node !== exit.formvalue(sid) && (available.has(node) || saved.includes(node) && !(inventory.nodes || []).some(item => item.value === node));
		}) || _('Unavailable selection');
	};
	entry.validate = function(sid, value) {
		if (!value || value === exit.formvalue(sid) || value === uci.get('resproxy', sid, 'id'))
			return _('Choose a different entry and exit.');
		if (value.startsWith('subscription:')) {
			var source = value.slice('subscription:'.length);
			return Object.hasOwn(entityNames.labels('subscription', uci), source) &&
				(value === uci.get('resproxy',sid,'transit') || entryPools().has(source)) || _('Choose a connection');
		}
		if (value !== uci.get('resproxy', sid, 'transit') && !(inventory.nodes || []).some(function(node) { return node.value === value; }) &&
			!Object.hasOwn(entityNames.labels('cascade', uci), value) && !Object.hasOwn(entityNames.labels('system_vpn', uci), value))
			return _('Choose a connection');
		return !cascadeCycle(sid,value) || _('Cascade entries must not form a loop.');
	};
	exit.validate = function(sid, value) {
		if (!value || value === entry.formvalue(sid)) return _('Choose a different entry and exit.');
		if (entry.formvalue(sid)?.startsWith('subscription:') &&
			(inventory.nodes || []).some(node => node.value === value && node.protocol === 'wireguard'))
			return _('Choose a non-WireGuard exit when using a subscription as the entry.');
		return value === uci.get('resproxy', sid, 'exit') || (inventory.nodes || []).some(function(node) { return node.value === value && availableExit(node); }) ||
			_('Choose an available standalone exit.');
	};
	var remove = actions?.discard || section.handleRemove;
	section.handleRemove = function(sid) {
		var id = uci.get('resproxy', sid, 'id');
		var inUse = id && (routeUses(id,uci) || section.cfgsections().some(function(item) {
			return item !== sid && (entry.formvalue(item) ?? uci.get('resproxy', item, 'transit')) === id;
		}));
		return removeConnection(this, remove, arguments, id, inUse, _('Remove references to this cascade before deleting it.'), privateRouteDraft);
	};
	return decorateSection(section, 'sbg-cascade-editor', null, actions && {
		isOpen: actions.isOpen, setOpen: actions.setOpen, settings: actions.settings,
		save: function(sid) {
			var values={}, valid=true;
			var fields = [name,entry,exit];
			if (entry.formvalue(sid)?.startsWith('subscription:')) fields.push(entryMode,entryOrder);
			fields.forEach(function(field) {
				values[field.option]=field.formvalue(sid);
				if (field.validate(sid,values[field.option]) !== true) {
					field.getUIElement(sid)?.triggerValidation();
					valid=false;
				}
			});
			if (values.transit_selection_order) values.transit_selection_order=orderValue(values.transit_selection_order);
			if (valid) return actions.save(sid,values);
		}
	});
}

function addSystemVPNs(map, detected, privateRouteDraft) {
	var uci=map.data;
	var candidates=detected.names;
	if (!candidates.length && !uci.sections('resproxy','system_vpn').length) return;
	var section = map.section(form.TypedSection, 'system_vpn', _('OpenWrt VPN'));
	section.description = _('Use an existing OpenWrt VPN connection as an exit or as the entry of a cascade.');
	section.anonymous = true;
	section.addremove = true;
	section.addbtntitle = _('Add system VPN');
	section.max_count = 8;
	entityNames.bind(section.option(form.Value, 'name', _('VPN name')), section, 'system_vpn');
	function available() {
		var used=new Set(uci.sections('resproxy','system_vpn').map(function(vpn) { return vpn.network; }));
		return candidates.filter(function(name) { return !used.has(name); });
	}
	var renderAdd=section.renderSectionAdd;
	section.renderSectionAdd=function() {
		if (map.readonly || this.cfgsections().length>=this.max_count || !available().length) return E([]);
		return renderAdd.apply(this,arguments);
	};
	section.renderSectionPlaceholder=function() { return E([]); };
	section.handleAdd=function() {
		if (map.readonly || this.cfgsections().length>=this.max_count) return Promise.resolve();
		return map.save(function() {
			var name=available()[0];
			if (!name) return;
			var sid=uci.add('resproxy','system_vpn');
			uci.set('resproxy',sid,'network',name);
			uci.set('resproxy',sid,'name',name);
			entityNames.ensureID(sid,'system_vpn',null,uci);
		},true);
	};
	var network = section.option(form.ListValue, 'network', _('OpenWrt interface name'));
	network.rmempty = false;
	var loadNetwork=network.load;
	network.load=function(sid) {
		var saved=uci.get('resproxy',sid,'network');
		this.keylist=[];
		this.vallist=[];
		var options=available();
		if (saved) {
			if (candidates.includes(saved)) options.unshift(saved);
			else this.value(saved,saved+' · '+_('Saved connection unavailable'));
		}
		options.forEach(function(name) { network.value(name,name); });
		return loadNetwork.apply(this,arguments);
	};
	network.validate = function(sid, value) {
		if (value && value===uci.get('resproxy',sid,'network')) return networkName.test(value) || _('Enter a valid OpenWrt interface name.');
		return available().includes(value) && !section.cfgsections().some(function(other) {
			return other!==sid && network.formvalue(other)===value;
		}) || _('Choose an available standalone exit.');
	};
	var dns = section.option(form.DynamicList, 'dns', _('VPN DNS servers'));
	dns.datatype = 'ipaddr("nomask")';
	dns.description = _('Leave blank to use the XRoute proxy DNS through this VPN.');
	dns.validate = function(sid, value) {
		var addresses=L.toArray(this.formvalue(sid)).filter(Boolean);
		if (value && !addresses.includes(value))
			addresses.push(value);
		if (!addresses.every(validVPNDNS))
			return _('Enter a usable VPN DNS IP address without a prefix or zone.');
		if (addresses.length > 3)
			return _('Enter up to three DNS addresses.');
		return true;
	};
	var parseDNS = dns.parse;
	dns.parse = function(sid) {
		var error = this.validate(sid);
		return error === true ? parseDNS.call(this, sid) : Promise.reject(new TypeError(error));
	};
	var remove = section.handleRemove;
	section.handleRemove = function(sid) {
		var id = uci.get('resproxy', sid, 'id');
		var inUse = id && (routeUses(id,uci) || uci.sections('resproxy', 'cascade').some(function(path) {
			var pathSection = path['.name'];
			var pending = map.lookupOption('transit', pathSection)?.[0]?.formvalue(pathSection);
			return (pending ?? path.transit) === id;
		}));
		return removeConnection(this, remove, arguments, id, inUse, _('Remove references to this VPN before deleting it.'), privateRouteDraft);
	};
	return decorateSection(section, 'sbg-system-vpn-editor', function(ids) {
		return !ids.length && (map.readonly || !available().length);
	});
}

return baseclass.extend({ addCascades: addCascades, addSystemVPNs: addSystemVPNs, systemVPNs: systemVPNs });
