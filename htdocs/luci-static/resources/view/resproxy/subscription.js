'use strict';
'require view.resproxy.appearance as sbgTheme';
'require view.resproxy.page as Page';
'require view.resproxy.drafts as Drafts';
'require view.resproxy.plugins as plugins';
'require form';
'require view.resproxy.interval as IntervalValue';
'require fs';
'require uci as systemUci';
'require ui';
'require view.resproxy.source_session as sourceSession';
'require view.resproxy.warp_setup as warpSetup';
'require view.resproxy.xdrive_setup as xdriveSetup';
'require view.resproxy.runtime_status as monitor';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.entity_names as entityNames';
'require view.resproxy.unicode_text as unicodeText';
'require view.resproxy.connection_input as connectionInput';
'require view.resproxy.connection_forms as connectionForms';
'require view.resproxy.location_picker as locationPicker';

var E = safeDOM.create;

function readSourceStatus() { return monitor.sources(); }

function sourceName(value) {
	return String(value || '').trim();
}

function groupActions(section, decorateRow, uci) {
	var rows = section.querySelectorAll(':scope > .cbi-section-node');
	var actions = section.querySelectorAll(':scope > .cbi-section-remove');
	rows.forEach(function(row, index) {
		var refresh = decorateRow(row);
		var action = actions[index];
		var sid=row.getAttribute('data-section-id');
		var name = uci.get('resproxy', sid, 'name') || uci.get('resproxy', sid, 'id') || _('New source');
		if (action) {
			action.classList.remove('right');
			var remove = action.querySelector('button');
			if (remove) {
				remove.classList.add('sbg-source-icon', 'sbg-source-delete');
				remove.title = _('Delete source');
				remove.setAttribute('aria-label', remove.title);
				remove.replaceChildren();
			}
		}
		row.prepend(E('div', { 'class': 'sbg-source-heading' }, [
			E('h4', {dir:'auto'}, name), E('div', {'class':'sbg-source-actions'}, [refresh, action])
		]));
	});
	return section;
}

function sourceValues(row) {
	return Object.fromEntries(Object.keys(row || {}).filter(function(key) {
		return key[0] !== '.';
	}).sort().map(function(key) { return [key, row[key]]; }));
}

function sameSection(left, right) {
	return left?.['.type'] === right?.['.type'] &&
		JSON.stringify(sourceValues(left)) === JSON.stringify(sourceValues(right));
}

function rowsBySection(rows) {
	return Object.fromEntries(rows.map(row => [row['.name'],row]));
}

function changedRows(baseline,staged) {
	return Array.from(new Set([...Object.keys(baseline),...Object.keys(staged)])).filter(function(sid) {
		return !sameSection(baseline[sid],staged[sid]);
	});
}

async function inlineConnectionDraft(data, section) {
	var baseline=rowsBySection(data.sourceBaseline);
	try {
		var changes=(await data.changes()).resproxy || [];
		var touched=[...new Set(changes.map(change => change[1]))].filter(sid => sid!==section);
		var staged=touched.length ? await data.callLoad('resproxy') : {};
		return {baseline,staged,touched};
	} catch (error) {
		if (error?.name!=='SourceSessionExpired') throw error;
		// The scoped save already writes through a fresh private session.
		// Recover neighbouring changes from the loaded form and still check
		// their committed baselines before publishing the requested card.
		var cached=rowsBySection(data.sections('resproxy'));
		return {baseline,staged:cached,touched:changedRows(baseline,cached).filter(sid => sid!==section)};
	}
}

async function stageDraftRows(data, staged, touched) {
	var renamed = {};
	for (var sid of touched) {
		var row = staged[sid], current = data.get('resproxy',sid);
		if (!row) data.remove('resproxy',sid);
		else if (!current) renamed[sid] = await data.callAdd('resproxy',row['.type'],row['.anonymous'] ? undefined : sid,sourceValues(row));
		else {
			var values = sourceValues(row);
			Object.keys(sourceValues(current)).forEach(function(key) {
				if (!(key in values)) data.unset('resproxy',sid,key);
			});
			Object.keys(values).forEach(function(key) {
				if (JSON.stringify(current[key]) !== JSON.stringify(values[key])) data.set('resproxy',sid,key,values[key]);
			});
		}
	}
	await data.save();
	return renamed;
}

function renameDraftRows(state,renamed,skip) {
	var fields = {};
	Object.keys(state.fields || {}).forEach(function(key) {
		var sid = key.split('.',1)[0];
		if (sid!==skip) fields[(renamed[sid] || sid) + key.slice(sid.length)] = state.fields[key];
	});
	state.fields=fields;
	[state.uploads,state.manualDrafts,state.sourceErrors,state.replacingSources,state.openSources].filter(Boolean).forEach(function(values) {
		var moves=Object.entries(renamed).filter(pair => pair[0]!==pair[1]);
		var original=moves.map(pair => values instanceof Map ? values.get(pair[0]) : values instanceof Set ? values.has(pair[0]) : values[pair[0]]);
		moves.forEach(function(pair) {
			if (values instanceof Map || values instanceof Set) values.delete(pair[0]);
			else delete values[pair[0]];
		});
		moves.forEach(function(pair,index) {
			if (values instanceof Map && original[index]!=null) values.set(pair[1],original[index]);
			else if (values instanceof Set && original[index]) values.add(pair[1]);
			else if (!(values instanceof Map || values instanceof Set) && original[index]!=null) values[pair[1]]=original[index];
		});
	});
}

async function renewSourceDraft(previous, staged = rowsBySection(previous.sections('resproxy'))) {
	var baseline=rowsBySection(previous.sourceBaseline || []);
	var data=await sourceSession.create();
	try {
		await data.load('resproxy');
		data.sourceBaseline=structuredClone(data.sections('resproxy'));
		var touched=changedRows(baseline,staged).filter(function(sid) {
			var current=data.get('resproxy',sid);
			if (sameSection(current,staged[sid])) return false;
			if (!sameSection(current,baseline[sid])) throw new Error(_('Connection settings changed in another tab. Reset the draft before applying new changes.'));
			return true;
		});
		var renamed=touched.length ? await stageDraftRows(data,staged,touched) : {};
		if (touched.length) {
			data.unload('resproxy');
			await data.load('resproxy');
		}
		var changes=await data.changes();
		return {data:data,renamed:renamed,changes:changes,dirty:!!changes.resproxy?.length};
	} catch (error) {
		void data.closeSources?.();
		throw error;
	}
}

return Page.create({
	load: async function() {
		var page = this;
		var readOnly = L.hasViewPermission() === false;
		var session = this.state.sourceSession;
		async function loadSession(data) {
			data.unload('resproxy');
			await data.load('resproxy');
			data.sourceBaseline ||= structuredClone(data.sections('resproxy'));
			page.sourceData = data;
		}
		if (readOnly) {
			await loadSession(systemUci);
		} else {
			var previous = session && await session;
			var restored;
			if (previous) {
				try {
					var changes = await previous.changes();
					this.state.sourceDraft = !!changes.resproxy?.length;
				} catch (error) {
					if (error?.name !== 'SourceSessionExpired') throw error;
					restored=await renewSourceDraft(previous);
					renameDraftRows(this.state,restored.renamed);
					this.state.sourceDraft=restored.dirty;
					session=Promise.resolve(restored.data);
					this.state.sourceSession=session;
					this.sourceData=restored.data;
				}
			}
			if (!restored) {
				if (!previous || !this.state.sourceDraft) session = sourceSession.create();
				try {
					await loadSession(await session);
				} catch (error) {
					if (session !== this.state.sourceSession) void session.then(function(data) { return data.closeSources?.(); }).catch(function() {});
					throw error;
				}
				this.state.sourceSession = session;
			}
			if (previous && page.sourceData !== previous) void previous.closeSources?.();
		}
		// Saved VPNs need their choices for validation. Discovery alone can
		// complete after the subscription form is already available.
		return page.sourceData.sections('resproxy','system_vpn').length ? connectionForms.systemVPNs() : null;
	},

	render: function(detectedVPNs) {
		var page=this;
		var uci=page.sourceData;
		var map = new form.Map('resproxy', _('Subscriptions'));
		map.data = uci;
		var inventory = locationPicker.deferredInventory();
		var refreshState = page.state.sourceRefresh || (page.state.sourceRefresh={pending:null, manual:[]});
		var loading = !!refreshState.pending;
		var mutating = false;
		var guardedMutation = false;
		var mutationCheckpoint;
		var mutationChanges;
		var renewedRows = {};
		var activeID = refreshState.pending?.source || '';
		var savingSection;
		var status = {};
		var statusFailed = false;
		var statusPending = true;
		var warpProfiles = {};
		var warpProfilesFlight;
		var openStates = page.state.openSources || (page.state.openSources=Object.create(null));
		var uploads=page.state.uploads || (page.state.uploads=new Map());
		var replacing = page.state.replacingSources || (page.state.replacingSources = new Set());
		uploads.forEach(function(upload,sid) {
			var source=uci.get('resproxy',sid);
			if (source && source.input_ref===upload.previous) uci.set('resproxy',sid,'input_ref',upload.ref);
			else if (source?.input_ref!==upload.ref) uploads.delete(sid);
		});
		function isBusy() { return loading || refreshState.manual.length || mutating || inputSave; }
		function warnBusy() {
			ui.addNotification(null,E('p',{},_('Wait for the current operation to finish or close the dialog.')));
		}
		page.canLeave = function() { return !mutating && !inputSave && (!loading || !!refreshState.pending); };
		async function recoverSourceEditor() {
			var restored=await renewSourceDraft(uci);
			if (page.lifecycle.signal.aborted) {
				void restored.data.closeSources?.();
				return;
			}
			return function(afterRender) {
				page.remount(function() {
					renameDraftRows(page.state,restored.renamed);
					page.state.sourceDraft=restored.dirty;
					page.state.sourceSession=Promise.resolve(restored.data);
					void uci.closeSources?.();
				},afterRender || function() {});
			};
		}
		page.afterLogin = async function() {
			if (map.readonly || !page.canLeave()) return;
			try { await uci.changes(); }
			catch (error) {
				if (error?.name!=='SourceSessionExpired') throw error;
				return recoverSourceEditor();
			}
		};
		function renewedSection(sid) { return renewedRows[sid] || sid; }
		function draftChanges() { return mutationChanges ? Promise.resolve(mutationChanges) : uci.changes(); }
		if (uci.adoptSession) {
			var saveUCI=uci.save;
			var guardedSave=uci.save=async function() {
				if (!guardedMutation) return saveUCI.apply(uci,arguments);
				var staged=rowsBySection(structuredClone(uci.sections('resproxy')));
				try {
					var result=await saveUCI.apply(uci,arguments);
					staged=rowsBySection(structuredClone(uci.sections('resproxy')));
					mutationChanges=await uci.changes();
					return result;
				}
				catch (error) {
					if (error?.name!=='SourceSessionExpired') throw error;
				}
				var restored;
				try { restored=await renewSourceDraft(uci,staged); }
				catch (error) {
					uci.state=mutationCheckpoint.state;
					uci.loaded=mutationCheckpoint.loaded;
					throw error;
				}
				if (page.lifecycle.signal.aborted) {
					void restored.data.closeSources();
					throw new Error(_('The subscription editing session expired. Reopen the editor before applying changes.'));
				}
				uci.adoptSession(restored.data);
				uci.sourceBaseline=restored.data.sourceBaseline;
				page.state.sourceDraft=restored.dirty;
				mutationChanges=restored.changes;
				renewedRows=restored.renamed;
				renameDraftRows(page.state,renewedRows);
			};
			page.onLeave(function() { if (uci.save===guardedSave) uci.save=saveUCI; });
		}
		function guardMutations(section) {
			if (!section) return;
			['handleAdd','handleRemove'].forEach(function(method) {
				var handle=section[method];
				section[method]=function() {
					if (isBusy() || map.readonly) return Promise.resolve();
					var args=arguments;
					mutating=true;
					guardedMutation=true;
					if (uci.adoptSession) mutationCheckpoint={state:structuredClone(uci.state),loaded:Object.assign({},uci.loaded)};
					renewedRows={};
					updateButtons();
					return Promise.resolve().then(function() { return handle.apply(section,args); }).catch(function(error) {
						return reportActionError(error,false);
					}).finally(function() {
						mutating=false;
						guardedMutation=false;
						mutationCheckpoint=null;
						mutationChanges=null;
						updateButtons();
					});
				};
			});
			return section;
		}
		var lastPoll = 0;
		var statusFlight;
		var sources = map.section(form.TypedSection, 'subscription', _('Sources'));
		sources.anonymous = true;
		sources.addremove = true;
		sources.addbtntitle = _('Add a subscription or server');
		sources.max_count = 16;
		sources.handleRemove = function(section) {
			if (!savedSource(section) && !uci.get('resproxy',section,'id'))
				return discardSource(section);
			var id=uci.get('resproxy',section,'id');
			var paths=uci.sections('resproxy','cascade');
			function cascadeInUse(affected) {
				return new Error(_('Change the cascade servers before removing this source. %s').format(
					affected.map(function(path) { return path.name || path.id; }).join(', ')));
			}
			var pooled = id && paths.filter(function(path) { return cascadeHops(path).includes('subscription:'+id); });
			if (pooled?.length) {
				ui.addNotification(null,E('p',{},cascadeInUse(pooled).message));
				return Promise.resolve();
			}
			var cascades=paths.filter(function(path) {
				return cascadeHops(path).some(function(hop) { return hop?.startsWith('location:'); });
			});
			var inventoryLoad = !id || !cascades.length ? Promise.resolve(null) : locationPicker.deferredInventory().load();
			return inventoryLoad.then(function(inventory) {
				if (!inventory) return removeSource(section);
				var affected=cascades.filter(function(path) {
					return cascadeHops(path).some(function(hop) {
						return inventory.nodes.some(function(node) { return node.value===hop && node.subscription===id; });
					});
				});
				if (affected.length) throw cascadeInUse(affected);
				return removeSource(section);
			});
		};
		async function discardSource(section) {
			// A discarded row must never be parsed, uploaded, or applied.
			uci.remove('resproxy',section);
			return persistConnectionDraft(section);
		}
		async function persistConnectionDraft(removed, afterRender) {
			var root=map.root;
			var wasInert=root.inert;
			// These structural actions save UCI without parsing the other cards.
			// Freeze and capture their fields before section IDs can change.
			root.inert=true;
			try {
				if (page.remount && uci.adoptSession) page.beforeLeave?.();
				await uci.save();
				page.state.sourceDraft = !!(await draftChanges()).resproxy?.length;
			} finally { root.inert=wasInert; }
			var recoveredFields=Object.keys(renewedRows).length ? page.state.fields : null;
			function clearRemoved() {
				if (recoveredFields) page.state.fields=recoveredFields;
				if (!removed) return;
				moveSourceDrafts(removed,removed,{});
				sourceErrors.delete(removed);
				delete openStates[removed];
			}
			if (page.remount) return page.remount(clearRemoved,afterRender);
			clearRemoved();
			return map.render().then(function(node) { afterRender?.(node); return node; });
		}
		function focusCascade(node, sid, editing) {
			var row=node.querySelector('.sbg-cascade-editor .cbi-section-node[data-section-id="'+CSS.escape(sid)+'"]');
			var focus=row?.querySelector(editing ? '[data-name="name"] input' : '.sbg-connection-heading h4');
			if (!focus) return;
			if (!editing) focus.tabIndex=-1;
			focus.focus({preventScroll:true});
			focus.scrollIntoView({block:'nearest',inline:'nearest'});
		}
		function cascadeHops(path) {
			return ['transit','exit'].map(function(key) {
				return map.lookupOption(key,path['.name'])?.[0]?.formvalue(path['.name']) ?? path[key];
			});
		}
		async function removeSource(section) {
			if (await routeDraftUsesSource(uci.get('resproxy',section,'id'))) {
				ui.addNotification(null,E('p',{},_('This source is used by a route draft.')));
				return;
			}
			var changes=await systemUci.changes();
			return stageSourceRemoval(section, changes.resproxy || []);
		}
		async function routeDraftUsesSource(id) {
			if (!id) return false;
			var data=await page.privateRouteDraft?.();
			if (!data) return false;
			var source='subscription:'+id;
			if (data.get('resproxy','main','package_policy') === 'path:'+source) return true;
			var routes=data.sections('resproxy','policy').concat(data.sections('resproxy','pool'));
			if (routes.some(function(route) {
				return route.selection_source===id || route.connection_target===source || route.backup_connection===source;
			})) return true;
		var selected=routes.filter(function(route) {
			return !route.selection_source || route.selection_source==='*' || route.selection_source===id;
		}).flatMap(function(route) { return L.toArray(route.selection_order); });
			if (selected.includes('subscription:'+encodeURIComponent(id))) return true;
		var locations=selected.filter(function(value) { return /^(?:location|city|country|region):/.test(value); });
			if (!locations.length) return false;
			var inventory=await locationPicker.deferredInventory().load();
			return inventory.nodes.some(function(node) {
			return node.subscription===id && locations.some(function(location) { return locationPicker.matches(location,node,inventory.regions); });
			});
		}
		function packageUsesSource(id, changes) {
			id = sourceName(id);
			if (!id) return false;
			var reference = 'path:subscription:' + id;
			return sourceName(uci.get('resproxy', 'main', 'package_policy')) === reference || changes.some(function(change) {
				return change[0] === 'set' && change[1] === 'main' && change[2] === 'package_policy' && sourceName(change[3]) === reference;
			});
		}
		function legacySourceID() { return sourceName(uci.get('resproxy','main','provider_id')) || 'primary'; }
		function packageSourceRemovalMessage() { return _('Choose another connection for OpenWrt package downloads before deleting this source.'); }
		function stageSourceRemoval(section, originalChanges) {
			var id=uci.get('resproxy',section,'id');
			if (packageUsesSource(id, originalChanges)) {
				ui.addNotification(null,E('p',{},packageSourceRemovalMessage()));
				return;
			}
			var originalFields=new Set(originalChanges.map(function(change) { return JSON.stringify(change.slice(1,3)); }));
			var updates=[];
			function changeOption(sid, name, value) {
				if (JSON.stringify(uci.get('resproxy',sid,name))===JSON.stringify(value)) return;
				updates.push([sid,name,value]);
			}
			var legacyID=legacySourceID();
			var sameLegacyURL=false;
			var legacyValue=legacyURL ? legacyURL.formvalue('main') : uci.get('resproxy','main','subscription_url');
			try {sameLegacyURL=new URL(uci.get('resproxy',section,'url')).href===new URL(legacyValue).href;} catch(error) {}
			if (id===legacyID && sameLegacyURL) {
				// A migrated modern copy can still have the same legacy fallback.
				changeOption('main','subscription_url');
			}
			if (id) uci.sections('resproxy','policy').concat(uci.sections('resproxy','pool')).forEach(function(policy) {
				var sid=policy['.name'], order=uci.get('resproxy',sid,'selection_order');
				var original=order;
				if (policy.backup_connection==='subscription:'+id) {
					changeOption(sid,'backup_connection');
					locationPicker.selectionFields.concat('mode').forEach(function(key) { changeOption(sid,'backup_'+key); });
				}
				order=Array.isArray(order) ? order : String(order || '').trim().split(/\s+/).filter(Boolean);
				if (uci.get('resproxy',sid,'selection_source')===id) {
					// Removing a source must not silently select another provider.
					changeOption(sid,'selection_source');
					order=[];
				}
				order=order.filter(function(token) {
					if (token.indexOf('subscription:')!==0) return true;
					try {return decodeURIComponent(token.slice(13))!==id;} catch(error) {return true;}
				});
				var previous=Array.isArray(original) ? original : String(original || '').trim().split(/\s+/).filter(Boolean);
				if (JSON.stringify(previous)!==JSON.stringify(order)) changeOption(sid,'selection_order',order.length ? order : undefined);
			});
			var touched=new Set(updates.map(function(change) { return JSON.stringify(change.slice(0,2)); }));
			if (Array.from(touched).some(function(field) { return originalFields.has(field); })) {
				ui.addNotification(null,E('p',{},_('Apply your other OpenWrt changes before loading a subscription.')));
				return;
			}
			var remove = function() {
			updates.forEach(function(change) {
				if (change[2]===undefined) uci.unset('resproxy',change[0],change[1]);
				else uci.set('resproxy',change[0],change[1],change[2]);
			});
			if (sameLegacyURL && id===legacyID) legacyURL?.getUIElement('main')?.setValue('');
			return discardSource(section);
			};
			if (!id) return remove();
			var title = uci.get('resproxy', section, 'name') || id;
			var opener = map.root.querySelectorAll('.sbg-source-delete');
			opener = Array.from(opener).find(function(button) {
				return button.closest('[data-section-id]')?.dataset.sectionId === section;
			});
			return new Promise(function(resolve, reject) {
				function cancel() {
					ui.hideModal();
					opener?.focus();
					resolve();
				}
				var cancelButton = E('button', {type:'button', 'class':'cbi-button', click:cancel}, _('Cancel'));
				ui.showModal(_('Delete source?'), [
					E('p', {dir:'auto'}, _('The source “%s” will be removed when you apply settings.').format(title)),
					E('div', {'class':'right'}, [
						cancelButton,
						E('button', {type:'button','class':'cbi-button cbi-button-negative',click:function() {
							ui.hideModal();
							Promise.resolve().then(remove).then(resolve, reject);
						}}, _('Delete source'))
					])
				]).addEventListener('keydown', function(event) {
					if (event.key === 'Escape') { event.stopPropagation(); cancel(); }
				});
				cancelButton.focus();
			});
		}
		guardMutations(sources);
		// LuCI re-renders this section after Add/Remove. Keep each action next
		// to its own row on every render, not only on the initial page load.
		var renderContents = sources.renderContents;
		sources.renderContents = function() {
			return groupActions(renderContents.apply(this, arguments), decorateSource, uci);
		};
		var name = entityNames.bind(sources.option(form.Value, 'name', _('Source name')), sources, 'subscription');
		name.placeholder = _('For example: My subscription');
		var kind = sources.option(form.ListValue, 'kind', _('Source type'));
		kind.value('subscription', _('Subscription URL'));
		kind.value('manual', _('Connection or file'));
		kind.default = 'subscription';
		kind.rmempty = false;
		kind.write = function(section, value) {
			if (uci.sourceBaseline?.some(function(row) { return row['.name'] === section && row.id; })) return;
			uci.set('resproxy', section, 'kind', value);
			uci.unset('resproxy', section, value === 'manual' ? 'url' : 'input_ref');
			if (value === 'manual') uci.set('resproxy', section, 'update_mode', 'manual');
		};
		var url = sources.option(form.Value, 'url', _('Subscription URL'));
		url.depends('kind', 'subscription');
		url.retain = true;
		url.datatype = 'string';
		url.placeholder = 'https://';
		url.rmempty = false;
		url.validate = function(section, value) {
			try {
				var address = new URL(value);
				if (address.protocol === 'https:' && address.hostname && !address.username && !address.password)
					return true;
			} catch (error) {}
			return _('Enter an HTTPS subscription address.');
		};
		url.write = function(section, value) { uci.set('resproxy', section, 'url', new URL(value.trim()).href); };
		var input = sources.option(form.TextValue, '_manual_input', _('Connection link'));
		input.rows = 2;
		input.depends('kind', 'manual');
		input.cfgvalue = function() { return ''; };
		input.write = input.remove = function() {};
		input.validate = function(section, value) {
			return !!String(value || '').trim() || /^[a-f0-9]{64}$/.test(uci.get('resproxy', section, 'input_ref') || '') || _('Enter a connection or upload a file.');
		};
		var upload = sources.option(form.Button, '_manual_file', '');
		upload.depends('kind', 'manual');
		upload.inputtitle = _('Choose configuration file');
		upload.inputstyle = 'action';
		var sourceErrors = page.state.sourceErrors || (page.state.sourceErrors = new Map());
		var manualDrafts = page.state.manualDrafts || (page.state.manualDrafts = new Map());
		function showSourceError(section, message) {
			if (message) sourceErrors.set(section, message);
			else sourceErrors.delete(section);
			if (map.root) map.root.querySelectorAll('.sbg-source-feedback').forEach(function(feedback) {
				if (feedback.closest('.cbi-section-node').dataset.sectionId !== section) return;
				feedback.textContent = message;
				feedback.hidden = !message;
			});
		}
		upload.onclick = function(event, section) {
			if (isBusy() || map.readonly) return;
			showSourceError(section, '');
			var previousText = input.formvalue(section);
			loading = true;
			updateButtons();
			return connectionInput.file().then(function(info) {
				if (kind.formvalue(section) !== 'manual' || input.formvalue(section) !== previousText)
					throw new Error(_('Connection changed during import. Save again.'));
				var previous=uploads.has(section) ? uploads.get(section).previous : uci.get('resproxy',section,'input_ref');
				uploads.set(section,{previous:previous,ref:info.ref,nodes:info.nodes,skipped:info.skipped});
				uci.set('resproxy', section, 'input_ref', info.ref);
				manualDrafts.delete(section);
				var widget = input.getUIElement(section);
				if (widget) {
					widget.setValue('');
					widget.triggerValidation();
				}
				map.root.querySelectorAll('.sbg-source-settings').forEach(function(settings) {
					if (settings.closest('[data-section-id]')?.dataset.sectionId === section) paintReplacement(settings, section);
				});
			}).catch(function(error) {
				showSourceError(section, error.message || _('Could not import the file.'));
			}).finally(function() { loading = false; updateButtons(); });
		};
		var saveMap = map.save;
		var inputSave = null;
		var stagedChanges = [];
		map.save = function() {
			if (inputSave) return inputSave;
			var args = arguments, submitted = [], locked = [], staged = false;
			inputSave = sources.cfgsections().reduce(function(promise, section) {
				return promise.then(function() {
					if (map.readonly || kind.formvalue(section) !== 'manual') return;
					var text = input.formvalue(section);
					var previous = uci.get('resproxy', section, 'input_ref');
					if (!String(text || '').trim()) {
						if (!/^[a-f0-9]{64}$/.test(previous || ''))
							throw new Error(_('Enter a connection or upload a file.'));
						return;
					}
					var draft = manualDrafts.get(section);
					if (draft?.text === text && draft.ref === previous) {
						submitted.push({section:section, text:text});
						return;
					}
					return connectionInput.text(text).then(function(info) {
						submitted.push({section:section, text:text, info:info, previous:previous});
					});
				});
			}, Promise.resolve()).then(function() {
				submitted.forEach(function(item) {
					if (kind.formvalue(item.section) !== 'manual' || input.formvalue(item.section) !== item.text)
						throw new Error(_('Connection changed during import. Save again.'));
				});
				// LuCI redraws the inputs after saving. Keep edits from arriving
				// between form parsing and the redraw.
				locked = Array.from(map.root.querySelectorAll('input:not([type=hidden]):enabled, select:enabled, textarea:enabled'));
				locked.forEach(function(control) { control.disabled = true; });
				submitted.forEach(function(item) {
					if (item.info) uci.set('resproxy', item.section, 'input_ref', item.info.ref);
				});
				staged = true;
				return saveMap.apply(map, args);
			}).then(function(result) {
				manualDrafts.forEach(function(draft, section) {
					if (uci.get('resproxy', section, 'input_ref') !== draft.ref) manualDrafts.delete(section);
				});
				submitted.forEach(function(item) {
					var section=renewedSection(item.section);
					var widget = input.getUIElement(section);
					if (widget) widget.setValue(item.text);
					if (!item.info) return;
					manualDrafts.set(section, {text:item.text, ref:item.info.ref});
					if (item.info.skipped) ui.addNotification(null, E('p', {},
						_('%d nodes ready to import. %d invalid or unsupported entries skipped.').format(item.info.nodes, item.info.skipped)));
				});
				return draftChanges().then(function(changes) {
					stagedChanges = changes.resproxy || [];
					page.state.sourceDraft = !!stagedChanges.length;
					return result;
				});
			}).catch(function(error) {
				if (error instanceof TypeError) map.root?.querySelectorAll('.sbg-connection-disclosure .cbi-input-invalid').forEach(function(field) {
					field.closest('.sbg-connection-disclosure').open=true;
					var settings = field.closest('.sbg-cascade-settings');
					if (settings) settings.open = true;
				});
				if (staged) submitted.forEach(function(item) {
					if (!item.info) return;
					if (item.previous) uci.set('resproxy', item.section, 'input_ref', item.previous);
					else uci.unset('resproxy', item.section, 'input_ref');
				});
				throw error;
			}).finally(function() {
				locked.forEach(function(control) { control.disabled = false; });
				inputSave = null;
				updateButtons();
			});
			updateButtons();
			return inputSave;
		};
		var mode = sources.option(form.ListValue, 'update_mode', _('Update method'));
		mode.depends('kind', 'subscription');
		mode.retain = true;
		mode.value('automatic', _('Automatic and on request'));
		mode.value('daily', _('On schedule'));
		mode.value('manual', _('Only on request'));
		mode.default = 'automatic';
		mode.rmempty = false;
		var interval = sources.option(IntervalValue.Value, 'update_interval_seconds', _('Automatic update interval'));
		interval.datatype = 'ufloat';
		interval.minimumSeconds = 300;
		interval.maximumSeconds = 86400;
		interval.intervalError = _('Choose an interval from 5 minutes to 24 hours, with whole seconds.');
		interval.default = '1800';
		interval.rmempty = false;
		interval.retain = true;
		interval.depends({kind:'subscription', update_mode:'automatic'});
		var at = sources.option(form.Value, 'update_time', _('Update time'));
		at.default = '03:00';
		at.rmempty = false;
		at.retain = true;
		at.description = _('Router time');
		at.depends({kind:'subscription', update_mode:'daily'});
		at.validate = function(section, value) {
			return /^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(value || '') || _('Specify time as HH:MM.');
		};
		at.renderWidget = function() {
			var widget = form.Value.prototype.renderWidget.apply(this, arguments);
			var input = widget.querySelector('input') || widget;
			input.type = 'time';
			input.step = '60';
			return widget;
		};
		var via = sources.option(form.ListValue, 'fetch_via', _('Fetch path'));
		via.depends('kind', 'subscription');
		via.retain = true;
		via.value('proxy-first', _('Current proxy, then direct'));
		via.value('direct-first', _('Direct, then current proxy'));
		via.value('proxy-only', _('Current proxy only'));
		via.value('direct-only', _('Direct only'));
		via.default = 'proxy-first';
		via.rmempty = false;
		var refresh = sources.option(form.Button, '_refresh', _('Subscription update'));
		refresh.inputtitle = _('Refresh');
		refresh.inputstyle = 'action';
		var renderButton = refresh.renderWidget;
		refresh.renderWidget = function() {
			var widget = renderButton.apply(this, arguments);
			widget.querySelectorAll('button').forEach(function(button) { button.disabled = loading || map.readonly; });
			return widget;
		};

		var save = sources.option(form.Button, '_save_load', '');
		save.inputtitle = function(section) {
			var name = sourceName(uci.get('resproxy', section, 'id'));
			return loading && (section === savingSection || name && name === activeID) ? _('Loading…') : _('Save');
		};
		save.inputstyle = 'action';
		save.renderWidget = refresh.renderWidget;

		function sourceState(row) {
			return status[sourceName(uci.get('resproxy', row.dataset.sectionId, 'id'))] || {};
		}
		function savedSource(section) {
			return uci.sourceBaseline?.find(function(source) { return source['.name'] === section && source.id; });
		}
		function paintReplacement(settings, section) {
			var panel = settings.querySelector('.sbg-source-replacement');
			if (panel) {
				var open = replacing.has(section);
				panel.hidden = !open;
				var replace = settings.querySelector('.sbg-source-replace');
				replace.hidden = open;
				replace.setAttribute('aria-expanded', String(open));
			}
			var ready = settings.querySelector('.sbg-source-file-ready');
			var file = settings.querySelector('[data-name="kind"] select')?.value === 'manual' && uploads.get(section);
			var field = settings.querySelector('[data-name="_manual_input"]');
			if (field) field.hidden = !!file;
			var protocols = field?.querySelector('.sbg-raw-proxy-protocols');
			if (protocols) protocols.hidden = !connectionInput.isRawProxy(field.querySelector('textarea').value);
			if (!ready) return;
			ready.textContent = !file ? '' : file.skipped ?
				_('%d nodes ready to import. %d invalid or unsupported entries skipped.').format(file.nodes, file.skipped) :
				_('File ready: %d nodes.').format(file.nodes);
			ready.hidden = !file;
		}
		function decorateSource(row) {
			var section = row.dataset.sectionId;
			var id = uci.get('resproxy', section, 'id');
			var saved = savedSource(section);
			if (openStates[section] == null) openStates[section] = !id;
			var fields = Array.from(row.children);
			var action = row.querySelector('.cbi-value[data-name="_refresh"]');
			var refreshButton = action.querySelector('button');
			refreshButton.classList.add('sbg-source-icon', 'sbg-source-refresh');
			refreshButton.replaceChildren();
			action.remove();
			var summary = E('div', { 'class':'sbg-source-status', role:'status', 'aria-live':'polite' });
			var settings = E('details', { 'class':'sbg-source-settings' }, [ E('summary', {}, _('Settings')) ]);
			settings.open = openStates[section];
			settings.addEventListener('toggle', function() { openStates[section] = settings.open; updateButtons(); });
			settings.addEventListener('change', function(event) {
				if (event.target.closest('[data-name="kind"]')) paintReplacement(settings, section);
			});
			fields.forEach(function(field) {
				if (field!==action) settings.appendChild(field);
			});
			if (!map.readonly) {
				var manualField = settings.querySelector('[data-name="_manual_input"]');
				var textarea = manualField?.querySelector('textarea');
				if (textarea) {
					var protocols = E('div', {'class':'sbg-raw-proxy-protocols',role:'group','aria-label':_('Protocol'),hidden:''},
						['SOCKS5', 'HTTP'].map(function(protocol) {
							return E('button', {type:'button','class':'cbi-button',click:function() {
								if (isBusy()) return;
								var link = connectionInput.proxyLink(textarea.value, protocol.toLowerCase());
								if (!link) return;
								textarea.value = link;
								textarea.dispatchEvent(new Event('input',{bubbles:true}));
								input.getUIElement(section)?.triggerValidation();
								showSourceError(section,'');
								textarea.focus({preventScroll:true});
							}},protocol);
						}));
					manualField.querySelector('.cbi-value-field').appendChild(protocols);
					textarea.addEventListener('input',function() { paintReplacement(settings, section); });
				}
			}
			if (saved) settings.querySelector('[data-name="kind"]')?.classList.add('sbg-source-fixed-kind');
			if (saved?.kind === 'manual' && /^[a-f0-9]{64}$/.test(saved.input_ref || '')) {
				var inputField = settings.querySelector('[data-name="_manual_input"]');
				var fileField = settings.querySelector('[data-name="_manual_file"]');
				var panel = E('div', {'class':'sbg-source-replacement',id:'source-replacement-' + section});
				var replace = E('button', {type:'button', 'class':'cbi-button sbg-source-replace',
					'aria-controls':panel.id, click:function() {
						if (isBusy() || map.readonly) return;
						replacing.add(section);
						paintReplacement(settings, section);
						inputField.querySelector('textarea')?.focus();
					}}, _('Replace configuration'));
				var cancel = E('button', {type:'button','class':'cbi-button sbg-source-cancel-replace', click:async function() {
					if (isBusy() || map.readonly) return;
					mutating = true;
					updateButtons();
					try {
						if (page.state.sourceDraft) {
							var staged = (await uci.callLoad('resproxy'))[section];
							if (staged?.input_ref && staged.input_ref !== saved.input_ref)
								await uci.callSet('resproxy',section,{input_ref:saved.input_ref});
						}
						replacing.delete(section);
						uploads.delete(section);
						manualDrafts.delete(section);
						uci.set('resproxy',section,'input_ref',saved.input_ref);
						input.getUIElement(section)?.setValue('');
						showSourceError(section,'');
						paintReplacement(settings,section);
					} catch (error) {
						showSourceError(section,error.message || _('Could not apply subscription settings.'));
					} finally {
						mutating = false;
						updateButtons();
						if (!replace.hidden) replace.focus();
					}
				}}, _('Cancel replacement'));
				inputField.before(replace, panel);
				panel.append(inputField, fileField, E('p', {'class':'sbg-source-file-ready',role:'status'}), cancel);
				if (uploads.has(section) || input.formvalue(section)) replacing.add(section);
				paintReplacement(settings, section);
			} else {
				settings.querySelector('[data-name="_manual_file"]')?.after(E('p',
					{'class':'sbg-source-file-ready',role:'status',hidden:''}));
				paintReplacement(settings, section);
			}
			var message = sourceErrors.get(section);
			row.appendChild(E('div', { 'class':'sbg-source-toolbar' }, summary));
			row.appendChild(E('p', {'class':'sbg-source-error sbg-source-feedback', role:'alert',
				hidden:message ? null : ''}, message || ''));
			row.appendChild(settings);
			paintSource(row, action);
			return action;
		}
		function paintSource(row, action) {
			var summary = row.querySelector('.sbg-source-status');
			if (!summary) return;
			var state = sourceState(row), parts = [];
			var configured = uci.get('resproxy', row.dataset.sectionId);
			var loadingHere = loading && sourceName(uci.get('resproxy', row.dataset.sectionId, 'id')) === activeID;
			var failed = !loadingHere && state.state === 'error';
			parts.push(statusPending ? _('Loading…') : statusFailed ? _('Status unavailable') : state.nodes ? _('%d nodes').format(state.nodes) : _('No nodes loaded'));
			if (!statusPending && (loadingHere || state.state === 'loading')) parts.push(_('Loading…'));
			if (state.updated_at) {
				var date = new Date(state.updated_at);
				if (!isNaN(date.getTime())) parts.push(_('Updated: %s').format(date.toLocaleString((document.documentElement.lang || 'en').replace(/_/g, '-'), {calendar:'gregory'})));
			}
			if (state.state === 'success' && (state.added || state.removed))
				parts.push(_('Added: %d · Removed: %d').format(state.added || 0, state.removed || 0));
			var warp = warpProfiles[configured?.input_ref];
			if (warp) parts.push(warpSetup.description(warp));
			if (state.usage && uci.get('resproxy',row.dataset.sectionId,'kind')!=='manual') {
				var usage=state.usage, used=(usage.upload || 0)+(usage.download || 0);
				var size=function(bytes) { return '%1024.2mB'.format(bytes); };
				if (usage.total>0) parts.push(_('Used %s of %s · %s left').format(size(used),size(usage.total),size(Math.max(0,usage.total-used))));
				else if (used>0) parts.push(_('Used %s').format(size(used)));
				if (usage.expires>0) parts.push(_('Expires %s').format(new Date(usage.expires*1000).toLocaleDateString()));
			}
			var errors = { network:_('Subscription download failed'), server:_('Subscription server error'),
				unreachable:_('No reachable nodes; previous nodes retained'), interrupted:_('Loading interrupted'), failed:_('Subscription update failed') };
			if (failed) parts.push(errors[state.error] || errors.failed);
			if (summary.textContent !== parts.join(' · ')) summary.textContent = parts.join(' · ');
			summary.classList.toggle('sbg-source-error', failed);
			action ||= row.querySelector('[data-name="_refresh"]');
			var manual = configured?.kind === 'manual';
			action.hidden = !configured?.id || (manual ? !configured.input_ref ||
				(!loadingHere && (statusPending || statusFailed || (state.nodes && !failed))) : !configured.url);
			var button = action.querySelector('button');
			button.title = loadingHere ? _('Loading…') : manual ? _('Retry loading') : _('Refresh subscription');
			button.setAttribute('aria-label', button.title);
		}
		function finishLoading(success) {
			if (map.root && activeID) map.root.querySelectorAll('.cbi-section-node[data-section-id]').forEach(function(row) {
				if (sourceName(uci.get('resproxy', row.dataset.sectionId, 'id')) !== activeID) return;
				var settings = row.querySelector('.sbg-source-settings');
				if (settings) {
					var focused = settings.contains(document.activeElement);
					settings.open = !success;
					openStates[row.dataset.sectionId] = !success;
					if (success && focused) row.querySelector('[data-name="_refresh"] button').focus();
				}
			});
			loading = false;
			activeID = '';
			refreshState.pending = null;
			updateButtons();
		}
		function updateStatus() {
			if (statusFlight) return statusFlight;
			if (!refreshState.pending && !refreshState.manual.length && Date.now() - lastPoll < 15000) return Promise.resolve();
			lastPoll = Date.now();
			statusFlight = readSourceStatus().then(function(value) {
				if (page.lifecycle.signal.aborted) return;
				var changed = Array.from(new Set(Object.keys(status).concat(Object.keys(value)))).some(function(id) {
					return status[id]?.updated_at !== value[id]?.updated_at || (status[id]?.nodes || 0) !== (value[id]?.nodes || 0);
				});
				status = value; statusFailed = false; statusPending = false;
				var pending = refreshState.pending;
				if (pending) {
					var state = status[activeID];
					var result = (state?.requests || []).find(function(item) { return item.id === pending.ticket; });
					if (result && result.state !== 'loading') {
						changed ||= result.state === 'success';
						finishLoading(result.state === 'success');
					} else if (Date.now() - pending.started > 300000) {
						ui.addNotification(null, E('p', {}, _('Loading is taking longer than expected.')));
						finishLoading(false);
					}
				}
				if (changed) inventory.invalidate();
				void cascadeSection.refreshInventory().catch(function() {});
				if (map.root) map.root.querySelectorAll('.cbi-section-node[data-section-id]').forEach(function(row) { paintSource(row); });
			}).catch(function() {
				if (page.lifecycle.signal.aborted) return;
				statusFailed = true; statusPending = false;
				if (map.root) map.root.querySelectorAll('.cbi-section-node[data-section-id]').forEach(function(row) { paintSource(row); });
				var pending = refreshState.pending;
				if (pending && Date.now() - pending.started > 300000) finishLoading(false);
			}).finally(function() {
				statusFlight = null;
				if (!loading && refreshState.manual.length && !page.lifecycle.signal.aborted) void startQueuedRefresh();
			});
			return statusFlight;
		}
		function updateButtons() {
			if (!map.root) return;
			var disabled=isBusy() || map.readonly;
			map.root.querySelectorAll('.cbi-section-node[data-section-id]').forEach(function(row) { paintSource(row); });
			map.root.querySelectorAll('.cbi-value[data-name="_manual_file"] button,.cbi-section-create button,.cbi-section-remove button,.sbg-source-wizard').forEach(function(button) { button.disabled = disabled; });
			page.subscriptionFooter?.querySelectorAll('button').forEach(function(button) { button.disabled = disabled; });
			if (page.subscriptionBusyNotice)
				page.subscriptionBusyNotice.textContent = isBusy() ? _('Wait for the current operation to finish or close the dialog.') : '';
			map.root.querySelectorAll('.cbi-value[data-name="_refresh"] button, .cbi-value[data-name="_save_load"] button').forEach(function(button) {
				var row = button.closest('.cbi-section-node');
				button.disabled = disabled;
				button.classList.toggle('spinning', loading && sourceName(uci.get('resproxy', row.dataset.sectionId, 'id')) === activeID);
				button.toggleAttribute('data-sbg-background', !!refreshState.pending);
				if (button.closest('.cbi-value').dataset.name === '_save_load')
					button.textContent = save.inputtitle(row.dataset.sectionId);
			});
			map.root.querySelectorAll('.sbg-source-delete,.sbg-source-replace,.sbg-source-cancel-replace,.sbg-cascade-save').forEach(function(button) {
				button.disabled = disabled;
			});
		}
		function reloadService(data) {
			if (data.get('resproxy', 'main', 'enabled') !== '1') return Promise.resolve();
			return fs.exec('/etc/init.d/resproxy', ['reload']).then(function(result) {
				if (result.code !== 0) throw new Error(_('Could not apply subscription settings.'));
			});
		}
		function applySettings(data) {
			return sourceSession.applyChanges(data, function() { return reloadService(data); },
				_('Could not restore the previous subscription settings.')).then(function(changed) {
				if (data===uci) {
					page.state.sourceDraft = false;
					data.sourceBaseline = structuredClone(data.sections('resproxy'));
					manualDrafts.forEach(function(draft, section) {
						if (input.formvalue(section) === draft.text) input.getUIElement(section)?.setValue('');
					});
					manualDrafts.clear();
					uploads.clear();
					replacing.clear();
				}
				if (!changed) return false;
				inventory.invalidate();
				void cascadeSection.refreshInventory().catch(function() {});
				systemUci.unload('resproxy');
				Promise.resolve().then(function() { return ui.changes.init(); }).catch(function() {});
				return true;
			});
		}
		function startRefresh() {
			var ticket = Array.from(window.crypto.getRandomValues(new Uint8Array(16)), function(byte) {
				return byte.toString(16).padStart(2, '0');
			}).join('');
			refreshState.pending = { source:activeID, ticket:ticket, started:Date.now() };
			return fs.exec('/usr/libexec/resproxy-refresh', [activeID, ticket]).then(function(result) {
				if (result.code !== 0) throw new Error(_('Could not start subscription loading.'));
			}, function() {
				// The worker's receipt is authoritative if the RPC reply is lost.
			}).then(function() {
				if (page.lifecycle.signal.aborted) return;
				updateButtons();
				lastPoll = 0;
				return updateStatus();
			});
		}
		function startQueuedRefresh() {
			var id = refreshState.manual.shift();
			var row = uci.sections('resproxy', 'subscription').find(function(source) { return source.id === id && source.kind === 'manual'; });
			if (!row) return Promise.resolve();
			loading = true;
			activeID = id;
			updateButtons();
			return startRefresh().catch(function(error) {
				if (page.lifecycle.signal.aborted) return;
				finishLoading(false);
				showSourceError(row['.name'], error.message || _('Could not start subscription loading.'));
			});
		}
		function addWizardSource(ref, label) {
			if (isBusy() || map.readonly) return Promise.reject(new Error(_('Subscription update failed')));
			loading = true;
			updateButtons();
			function saveConnection(data) {
				var rows=data.sections('resproxy','subscription');
				var existing=rows.find(function(row) { return row.kind==='manual' && row.input_ref===ref; });
				if (existing) {
					activeID=existing.id;
					return;
				}
				if (rows.length >= sources.max_count) throw new Error(_('Subscription update failed'));
				var used=new Set(rows.map(function(row) { return String(row.name || '').toLowerCase(); }));
				var title=label;
				for (var index=2; used.has(title.toLowerCase()); index++) title=label+' ('+index+')';
				var sid=data.add('resproxy','subscription');
				data.set('resproxy',sid,'name',title);
				data.set('resproxy',sid,'kind','manual');
				data.set('resproxy',sid,'update_mode','manual');
				data.set('resproxy',sid,'input_ref',ref);
				activeID=entityNames.ensureID(sid,'subscription',null,data);
				return data.save().then(function() {
					return applySettings(data).catch(function(error) {
						var recovery = _('Could not restore the previous subscription settings.');
						var uncertain = _('Could not confirm whether the settings were applied. Reopen XRoute and check them.');
						var message = sourceActionError(error) || [recovery, uncertain].includes(error?.message) ?
							error.message : _('Could not apply subscription settings.');
						throw wizardSourceError(message);
					});
				});
			}
			return sourceSession.create().then(function(data) {
				return data.load('resproxy').then(function() { return saveConnection(data); })
					.then(function() { data.unload('resproxy'); return data.load('resproxy'); })
					.then(function() {
						var saved = data.sections('resproxy','subscription').find(function(row) { return row.id === activeID; });
						if (saved && !uci.sourceBaseline.some(function(row) { return row['.name'] === saved['.name']; }))
							uci.sourceBaseline.push(structuredClone(saved));
					})
					.finally(function() { return data.closeSources?.(); });
			}).then(function() {
				return startRefresh().catch(function() {
					throw wizardSourceError(_('Could not start subscription loading.'));
				});
			}).then(function() {
				requestAnimationFrame(function() { if (!page.lifecycle.signal.aborted) page.remount(function() {}); });
			}).catch(function(error) {
				finishLoading(false);
				throw error;
			});
		}
		function wizardSourceError(message) {
			var error = new Error(message);
			error.name = 'WizardSourceError';
			return error;
		}
		function openWizard(open) {
			if (isBusy()) return warnBusy();
			open();
		}
		function readWarpProfiles() {
			var manualSources = uci.sections('resproxy','subscription').filter(function(row) { return row.kind==='manual' && row.input_ref; });
			if (!manualSources.length) return Promise.resolve([]);
			warpProfilesFlight ||= warpSetup.settings().then(function(profiles) {
				warpProfiles = profiles;
				if (!page.lifecycle.signal.aborted) map.root?.querySelectorAll('.sbg-source-status').forEach(function(status) {
					paintSource(status.closest('.cbi-section-node'));
				});
			}).catch(function() {}).finally(function() { warpProfilesFlight = null; });
			return warpProfilesFlight.then(function() {
				return manualSources.flatMap(function(row) {
					var settings = warpProfiles[row.input_ref];
					return settings ? [{name:row.name || row.id,settings:settings}] : [];
				});
			});
		}
		var renderSourceAdd=sources.renderSectionAdd, cloudPanel;
		sources.renderSectionAdd=function() {
			var add=renderSourceAdd.apply(this,arguments);
			if (map.readonly || sources.cfgsections().length >= sources.max_count) return add;
			var warpButton=E('button',{type:'button','class':'cbi-button sbg-source-wizard',click:function(event) {
				openWizard(function() { warpSetup.open(event.currentTarget, function(profile) {
					return addWizardSource(profile.ref,'Cloudflare WARP · '+(profile.mode==='masque' ? 'MASQUE' : 'WireGuard'));
				},readWarpProfiles()); });
			}},_('Connect Cloudflare WARP'));
			var xdriveButton=E('button',{type:'button','class':'cbi-button sbg-source-wizard',click:function(event) {
				openWizard(function() { xdriveSetup.open(event.currentTarget,function(profile, label) {
					return connectionInput.text(profile).then(function(info) { return addWizardSource(info.ref,label); });
				}); });
			}},_('Set up XDRIVE'));
			cloudPanel=E('details',{'class':'xroute-panel sbg-cloud-connection',open:cloudPanel?.open ? '' : null},[
				E('summary',{},_('Connect through cloud storage')),xdriveButton
			]);
			return E([],[add,E('div',{'class':'sbg-source-wizards'},warpButton),cloudPanel]);
		};
		function saveForm() {
			var parsed = false;
			return Promise.resolve().then(function() {
				return map.save(function() { parsed = true; }, true);
			}).then(function() { return true; }).catch(function(error) {
				// LuCI renders the invalid field during parse and uses TypeError
				// for that rejection. A later UCI or RPC error still needs reporting.
				if (!parsed && error instanceof TypeError && map.root.querySelector('.cbi-input-invalid')) return false;
				throw error;
			});
		}
		function sourceActionError(error) {
			return ['ConnectionInputError','SourceSessionExpired','SourceSessionConflict','SourceSessionBusy'].includes(error?.name);
		}
		async function reportActionError(error, afterRender) {
			if (error?.name==='SourceSessionExpired' && page.remount && afterRender!==false) {
				try { (await recoverSourceEditor())?.(afterRender); return; }
				catch (failure) { error=failure; }
			}
			ui.addNotification(null,E('p',{},error.message || _('Could not apply subscription settings.')),'error');
		}
		function closeSavedCascadeSettings() {
			var edited = new Set(stagedChanges.map(function(change) { return change[1]; }));
			map.root.querySelectorAll('.sbg-cascade-editor .cbi-section-node[data-section-id]').forEach(function(row) {
				var sid = row.dataset.sectionId;
				if (!edited.has(sid)) return;
				openStates[sid] = false;
				row.querySelector('.sbg-cascade-settings').open = false;
			});
		}
		page.handleSave = function() {
			return page.saveSourceForm(false,true);
		};
		page.handleSaveApply = function() {
			return page.saveSourceForm(true,true);
		};
		page.saveSourceForm = function(apply,allowRenewal) {
			if (map.readonly) return Promise.resolve();
			if (isBusy()) return warnBusy();
			mutating = true;
			updateButtons();
			return saveForm().then(function(saved) {
				if (!saved) return;
				if (!apply) return closeSavedCascadeSettings();
				var edited = new Set(stagedChanges.filter(function(change) {
					return (change[0] === 'add' && change[2] === 'subscription') ||
						(change[0] === 'set' && ['input_ref', 'kind'].includes(change[2]));
				}).map(function(change) { return change[1]; }));
				var manual = uci.sections('resproxy', 'subscription').filter(function(source) {
					return source.kind === 'manual' && source.id && source.input_ref && edited.has(source['.name']) &&
						source.input_ref !== savedSource(source['.name'])?.input_ref;
				}).map(function(source) { return source.id; });
				return applySettings(uci).then(function(changed) {
					if (changed) closeSavedCascadeSettings();
					if (!changed || !manual.length) return;
					refreshState.manual.push(...manual);
					if (!page.lifecycle.signal.aborted) return startQueuedRefresh();
				});
			}).catch(function(error) {
				return reportActionError(error,allowRenewal ? function(_node,restored) {
					return restored.saveSourceForm(apply,false);
				} : false);
			}).finally(function() {
				mutating = false;
				updateButtons();
			});
		};
		page.handleReset = function() {
			if (map.readonly) return Promise.resolve();
			if (isBusy()) return warnBusy();
			mutating = true;
			updateButtons();
			return uci.revertSources().catch(function(error) {
				if (error?.name !== 'SourceSessionExpired') throw error;
			}).finally(function() {
				mutating = false;
				updateButtons();
			}).then(function() {
				page.beforeLeave = null;
				if (!page.lifecycle.signal.aborted) page.remount(function() {
					page.state.sourceDraft = false;
					page.state.fields = {};
					uploads.clear();
					manualDrafts.clear();
					replacing.clear();
					delete page.state.sourceSession;
					void uci.closeSources?.();
				});
			}).catch(reportActionError);
		};
		function refreshSource(section) {
			if (isBusy() || map.readonly) return;
			showSourceError(section, '');
			activeID = uci.get('resproxy',section,'id');
			if (!activeID) return;
			loading = true;
			updateButtons();
			return startRefresh().catch(function(error) {
				showSourceError(section,error.message || _('Could not start subscription loading.'));
			}).finally(function() {
				if (!refreshState.pending) finishLoading(false);
			});
		}
		function sourceOptions(section) {
			var values = {kind:kind.formvalue(section)};
			var manual = values.kind === 'manual';
			var fields = manual ? [name,input] : [name,url,mode,interval,at,via];
			fields.forEach(function(field) {
				if (!field.isActive(section) || field === input && (uploads.has(section) || savedSource(section) && !replacing.has(section))) return;
				var value = field.formvalue(section);
				// LuCI validates the displayed interval; formvalue() is already in seconds.
				var validation = field.validate(section,field === interval ? field.getUIElement(section)?.getValue() : value);
				if (validation !== true || !field.isValid(section) || (field.rmempty===false && !value)) {
					field.getUIElement(section)?.triggerValidation();
					throw new Error(field.getValidationError(section) ||
						(typeof validation === 'string' ? validation : _('Check the subscription fields.')));
				}
				if (field !== input) values[field.option] = value;
			});
			values.name = unicodeText.normalize(values.name);
			if (manual) values.update_mode = 'manual';
			else values.url = new URL(values.url.trim()).href;
			return values;
		}
		function moveSourceDrafts(section, target, renamed) {
			uploads.delete(section);
			manualDrafts.delete(section);
			replacing.delete(section);
			renameDraftRows(page.state,renamed,section);
			openStates[target] = true;
		}
		async function saveSource(section) {
			if (isBusy() || map.readonly) return;
			var data, kept = false, applied = false;
			var controls = [];
			try {
				showSourceError(section,'');
				var values = sourceOptions(section);
				var manual = values.kind === 'manual';
				var row = uci.get('resproxy',section);
				var text = manual && (!savedSource(section) || replacing.has(section)) ? String(input.formvalue(section) || '').trim() : '';
				var ref = row.input_ref;
				controls = Array.from(map.root.querySelectorAll('input:not([type=hidden]):enabled, select:enabled, textarea:enabled'));
				controls.forEach(function(control) { control.disabled = true; });
				activeID = sourceName(row.id);
				savingSection = section;
				loading = true;
				updateButtons();
				var {baseline,staged,touched}=await inlineConnectionDraft(uci,section);
				var previous=baseline[section];
				data = await sourceSession.create();
				await data.load('resproxy');
				var conflict = _('Connection settings changed in another tab. Reset the draft before applying new changes.');
				function sourcesUnchanged(ids) {
					return ids.every(function(sid) { return sameSection(data.get('resproxy',sid),baseline[sid]); });
				}
				if (!sourcesUnchanged([section,...touched])) throw new Error(conflict);
				if (!previous && data.sections('resproxy','subscription').length >= sources.max_count)
					throw new Error(_('Subscription update failed'));
				if (data.sections('resproxy','subscription').some(function(other) {
					return other['.name'] !== section && unicodeText.fold(other.name || other.id) === unicodeText.fold(values.name);
				})) throw new Error(_('This name is already used.'));
				if (manual) {
					var draft = manualDrafts.get(section);
					if (text && !(draft?.text === text && draft.ref === ref)) ref = (await connectionInput.text(text)).ref;
					if (!/^[a-f0-9]{64}$/.test(ref || '')) throw new Error(_('Enter a connection or upload a file.'));
					values.input_ref = ref;
				}
				var target = section;
				if (!previous) {
					var token = Array.from(window.crypto.getRandomValues(new Uint8Array(8)), function(value) {
						return value.toString(16).padStart(2,'0');
					}).join('');
					target = data.add('resproxy','subscription','source_' + token);
				}
				if (row.id && !data.sections('resproxy','subscription').some(function(other) {
					return other['.name'] !== target && other.id === row.id;
				})) data.set('resproxy',target,'id',row.id);
				activeID = entityNames.ensureID(target,'subscription',values.url,data);
				if (!previous && touched.some(function(sid) {
					return staged[sid]?.['.type'] === 'subscription' && staged[sid].id === activeID;
				})) {
					activeID = 'sub-' + token;
					data.set('resproxy',target,'id',activeID);
				}
				Object.keys(values).forEach(function(key) {
					if (data.get('resproxy',target,key) !== values[key]) data.set('resproxy',target,key,values[key]);
				});
				data.unset('resproxy',target,manual ? 'url' : 'input_ref');
				var fetch = !previous || (manual ? previous.input_ref !== ref : previous.url !== values.url);
				await data.save();
				applied = await applySettings(data);
				data.unload('resproxy');
				await data.load('resproxy');
				target = data.sections('resproxy','subscription').find(function(item) { return item.id === activeID; })['.name'];
				if (!sourcesUnchanged(touched)) throw new Error(conflict);
				data.sourceBaseline = structuredClone(data.sections('resproxy'));
				var renamed = await stageDraftRows(data,staged,touched);
				var retainedDraft = !!(await data.changes()).resproxy?.length;
				if (fetch) {
					try { await startRefresh(); }
					catch (error) { showSourceError(target,error.message || _('Could not start subscription loading.')); }
				}
				if (!page.lifecycle.signal.aborted) {
					kept = true;
					page.remount(function() {
						moveSourceDrafts(section,target,renamed);
						page.state.sourceDraft = retainedDraft;
						page.state.sourceSession = Promise.resolve(data);
						void uci.closeSources?.();
					});
				}
			} catch (error) {
				if (applied) ui.addNotification(null,E('p',{},_('The source was saved, but other pending changes could not be moved. Reopen the editor and review the draft.')),'warning');
				showSourceError(section,error.message || _('Could not apply subscription settings.'));
			} finally {
				savingSection = null;
				controls.forEach(function(control) { control.disabled = false; });
				if (!kept) await data?.closeSources?.();
				if (!refreshState.pending) finishLoading(false);
				else updateButtons();
			}
		}
		async function saveCascade(section, values) {
			if (isBusy() || map.readonly) return;
			var data, kept = false;
			mutating = true;
			updateButtons();
			try {
				values.name = unicodeText.normalize(values.name);
				var {baseline,staged,touched}=await inlineConnectionDraft(uci,section);
				data = await sourceSession.create();
				await data.load('resproxy');
				var conflict = _('Connection settings changed in another tab. Reset the draft before applying new changes.');
				function unchanged(ids) {
					return ids.every(function(sid) { return sameSection(data.get('resproxy',sid),baseline[sid]); });
				}
				if (!unchanged([section,...touched])) throw new Error(conflict);
				var previous = baseline[section];
				var cascades = data.sections('resproxy','cascade');
				if (!previous && cascades.length >= cascadeSection.max_count) throw new Error(_('Subscription update failed'));
				if (cascades.some(function(row) { return row['.name'] !== section && unicodeText.fold(row.name) === unicodeText.fold(values.name); }))
					throw new Error(_('This name is already used.'));
				var target = previous ? section : data.add('resproxy','cascade');
				var id = entityNames.ensureID(target,'cascade',null,data);
				if (!values.transit_mode) data.unset('resproxy',target,'transit_mode');
				if (!values.transit_selection_order?.length) {
					data.unset('resproxy',target,'transit_selection_order');
					delete values.transit_selection_order;
				}
				Object.entries(values).forEach(function(pair) { data.set('resproxy',target,pair[0],pair[1]); });
				await data.save();
				await applySettings(data);
				data.unload('resproxy');
				await data.load('resproxy');
				target = data.sections('resproxy','cascade').find(function(row) { return row.id === id; })['.name'];
				if (!unchanged(touched)) throw new Error(conflict);
				data.sourceBaseline = structuredClone(data.sections('resproxy'));
				var renamed = await stageDraftRows(data,staged,touched);
				var retainedDraft = !!(await data.changes()).resproxy?.length;
				kept = true;
				page.remount(function() {
					page.state.cascadesOpen = true;
					moveSourceDrafts(section,target,renamed);
					delete openStates[section];
					openStates[target] = false;
					page.state.sourceDraft = retainedDraft;
					page.state.sourceSession = Promise.resolve(data);
					void uci.closeSources?.();
				},function(node) { focusCascade(node,target,false); });
			} catch (error) {
				reportActionError(error);
			} finally {
				if (!kept) await data?.closeSources?.();
				mutating = false;
				updateButtons();
			}
		}
		refresh.onclick = function(event,section) { return refreshSource(section); };
		save.onclick = function(event,section) { return saveSource(section); };
		if (uci.get('resproxy', 'main', 'subscription_url')) {
			var legacy = map.section(form.NamedSection, 'main', 'main', _('Existing single source'));
			legacy.addremove = false;
			legacy.description = _('This older source is used only while no sources are configured above. Adding the same URL above preserves its node identity automatically.');
			entityNames.bind(legacy.option(form.Value, 'provider_name', _('Source name')), legacy, 'legacy');
			var legacyURL = legacy.option(form.Value, 'subscription_url', _('Subscription URL'));
			legacyURL.datatype = 'url';
			var eraseLegacyURL = legacyURL.remove;
			legacyURL.remove = function(section) {
				var option = this, id = legacySourceID();
				var hasReplacement = uci.sections('resproxy', 'subscription').some(function(source) {
					return sourceName(source.id) === id;
				});
				if (hasReplacement || !uci.get('resproxy', section, 'subscription_url')) return eraseLegacyURL.call(option, section);
				return routeDraftUsesSource(id).then(function(used) {
					if (used) throw new Error(_('This source is used by a route draft.'));
					return systemUci.changes();
				}).then(function(changes) {
					if (packageUsesSource(id, changes.resproxy || [])) throw new Error(packageSourceRemovalMessage());
					return eraseLegacyURL.call(option, section);
				});
			};
		}
		var cascadeSection = guardMutations(connectionForms.addCascades(map,inventory,page.privateRouteDraft,{
			save: saveCascade,
			settings: openStates,
			isOpen: function() { return page.state.cascadesOpen ?? uci.sections('resproxy','cascade').length > 0; },
			setOpen: function(open) { page.state.cascadesOpen = open; },
			add: function() {
				page.state.cascadesOpen = true;
				var sid=uci.add('resproxy','cascade');
				var draft=uci.get('resproxy',sid);
				return persistConnectionDraft(null,function(node) {
					// LuCI replaces the temporary name on this object when UCI saves it.
					focusCascade(node,renewedSection(draft['.name']),true);
				});
			},
			discard: discardSource
		}));
		if (detectedVPNs) guardMutations(connectionForms.addSystemVPNs(map,detectedVPNs,page.privateRouteDraft));
		Drafts.remember(map,page);
		page.updateSubscriptionButtons=updateButtons;
		function discoverVPNs() {
			return connectionForms.systemVPNs().then(function(detected) {
				var section=guardMutations(connectionForms.addSystemVPNs(map,detected,page.privateRouteDraft));
				if (!section) return;
				return section.load().then(function() { return section.render(); }).then(function(panel) {
					var root=map.root;
					if (!root?.isConnected || root.querySelector('.sbg-system-vpn-editor')) return;
					root.appendChild(panel);
					updateButtons();
				});
			});
		}
		return map.render().then(function(node) {
			updateButtons();
			void readWarpProfiles();
			page.watch(updateStatus,3,true);
			if (!detectedVPNs) requestAnimationFrame(function() {
				discoverVPNs().catch(function(error) { console.warn(error); });
			});
			return sbgTheme.decorate(E('div',{},[node,plugins.render(page)]), 'subscription');
		});
	},
	addFooter: function() {
		var page=this;
		function action(kind, handler, label) {
			// Reset remounts this view. Its busy state is managed by the form so
			// the global spinner check does not block its own navigation.
			var click = kind==='reset' ? function() { void page.handleReset(); } : ui.createHandlerFn(page,handler);
			return E('button',{type:'button','class':'btn cbi-button cbi-button-'+kind,click:click},label);
		}
		this.subscriptionBusyNotice=E('span',{'class':'sbg-muted',role:'status'});
		this.subscriptionFooter=E('div',{'class':'cbi-page-actions'},[
			action('apply','handleSaveApply',_('Save & Apply')), ' ',
			action('save','handleSave',_('Save')), ' ',
			action('reset','handleReset',_('Reset')), ' ', this.subscriptionBusyNotice
		]);
		this.updateSubscriptionButtons?.();
		return this.subscriptionFooter;
	}
});
