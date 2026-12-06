'use strict';
'require baseclass';
'require fs';
'require rpc';
'require uci';

function temporarySessionError(message) {
	var error = new Error(message);
	error.name = 'TemporaryRouteSessionError';
	return error;
}

function expiredSessionError(routes) {
	var error = new Error(routes ? _('Session expired') : _('The subscription editing session expired. Reopen the editor before applying changes.'));
	error.name = 'SourceSessionExpired';
	return error;
}

function temporaryHTTPStatus(status) {
	return [408,429,502,503,504].includes(status);
}

function retryTemporaryOpen(open) {
	return open().catch(function(error) {
		var http = error?.name==='RPCError' && /failed with HTTP error (\d+):/.exec(error.message);
		var transient = ['TemporaryRouteSessionError','NetworkError','TimeoutError'].includes(error?.name) ||
			(error?.name==='TypeError' && /^(?:Failed to fetch|NetworkError when attempting to fetch resource\.?|Load failed)$/.test(error.message)) ||
			(http && temporaryHTTPStatus(Number(http[1])));
		if (!transient) throw error;
		return new Promise(function(resolve) {setTimeout(resolve,150);}).then(open);
	});
}

var bindings = new WeakMap();

function create(kind, savedRouteSession) {
	var routes=kind==='route';
	var routeHelper='/usr/libexec/resproxy-route-session';
	var sourceHelper='/usr/libexec/resproxy-source-session';
	var inaccessible=routes ? _('Could not access route settings.') : _('Could not access subscription settings.');
	var resume=routes && /^[a-f0-9]{32}$/.test(savedRouteSession || '');
	var open = resume ? Promise.resolve({session:savedRouteSession}) : retryTemporaryOpen(function() {
		return fs.exec(routes ? routeHelper : sourceHelper,routes ? ['create'] : []).then(function(result) {
			if (result?.code!==0) {
				if (/^Command failed: (?:Request timed out|Timeout|Connection failed|Busy)$/i.test(String(result?.stderr || '').trim()))
					throw temporarySessionError(inaccessible);
				throw new Error(inaccessible);
			}
			try {return JSON.parse(result.stdout);}
			catch {throw new Error(routes ? _('Could not open the route editor.') : _('Could not open the subscription editor.'));}
		});
	});
	return open.then(function(reply) {
		if (!/^[a-f0-9]{32}$/.test(reply?.session))
			throw new Error(routes ? _('Could not open the route editor.') : _('Could not open the subscription editor.'));
		var session = reply.session;
		var data = new uci.constructor();
		var serial = 0;
		var closing = null;
		var routeSnapshot;
		var initialRead = true;
		var retainDraft = resume;

		function request(object, method, params, keepalive) {
			var id = ++serial;
			return fetch(rpc.getBaseURL(), {
				method: 'POST', credentials: 'same-origin', cache: 'no-store',
				keepalive: !!keepalive,
				headers: {'Content-Type':'application/json'},
				body: JSON.stringify({jsonrpc:'2.0', id:id, method:'call', params:[session,object,method,params || {}]})
			}).then(function(response) {
				if (!response.ok) {
				if (temporaryHTTPStatus(response.status)) throw temporarySessionError(inaccessible);
					throw new Error(inaccessible);
				}
				return response.json();
			}).then(function(response) {
				if (response.error?.code === -32002) throw expiredSessionError(routes);
				if (response.id !== id) throw new Error(inaccessible);
				if (response.result?.[0] === 6) throw expiredSessionError(routes);
			if ([7,10].includes(response.result?.[0])) throw temporarySessionError(inaccessible);
				if (response.result?.[0] !== 0) throw new Error(inaccessible);
				return response.result[1];
			});
		}

		function call(method, params) { return request('uci', method, params); }
		function onPageHide(event) {
			// Keep the SID alive for rpcd's rollback if the browser leaves
			// while the route transaction is still provisional.
			if (!event.persisted && !data.routeApplying && !retainDraft) void data.closeSources();
		}
		data.closeSources = function() {
			if (!closing) {
				window.removeEventListener('pagehide', onPageHide);
				// The HTTP bridge supplies the same SID for authorization and destruction.
				closing = request('session', 'destroy', {}, true).catch(function() {});
			}
			return closing;
		};
		window.addEventListener('pagehide', onPageHide);
		bindings.set(data, function() {
			window.removeEventListener('pagehide', onPageHide);
			return session;
		});
		data.adoptSession = function(replacement) {
			var detach = bindings.get(replacement);
			if (!detach) throw new Error(inaccessible);
			// Transfer the private transport and its acknowledged UCI state. The
			// editors keep their data object and may finish the original save.
			void data.closeSources();
			session = detach();
			bindings.delete(replacement);
			closing = null;
			routeSnapshot = null;
			initialRead = false;
			data.state = replacement.state;
			data.loaded = replacement.loaded;
			if (routes) data.routeSessionId = session;
			window.addEventListener('pagehide', onPageHide);
		};

		data.callLoad = function(config) {
			if (config==='resproxy' && routeSnapshot) {
				var values=routeSnapshot;
				routeSnapshot=null;
				return Promise.resolve(values);
			}
			function read() {
				return call('get',{config:config}).then(function(result) { return result.values; });
			}
			if (initialRead && config==='resproxy') {
				initialRead=false;
				return retryTemporaryOpen(read).catch(function(error) {
					if (!retainDraft) void data.closeSources();
					throw error;
				});
			}
			return read();
		};
		data.callOrder = function(config, sections) { return call('order',{config:config,sections:sections}); };
		data.callAdd = function(config, type, name, values) {
			return call('add',{config:config,type:type,name:name,values:values}).then(function(result) { return result.section; });
		};
		data.callSet = function(config, section, values) {
			return call('set',{config:config,section:section,values:values});
		};
		data.callDelete = function(config, section, options) {
			return call('delete',{config:config,section:section,options:options});
		};
		data.changes = function() { return call('changes').then(function(result) { return result.changes || {}; }); };
		function sourceTransaction(action) {
			return fs.exec_direct(sourceHelper,[action,session],'json').then(function(reply) {
				if (reply?.status==='ok') return;
				if (reply?.status==='expired') throw expiredSessionError(false);
				if (reply?.status==='busy') {
					var busy = new Error(_('OpenWrt is applying other settings. Wait and try again.'));
					busy.name = 'SourceSessionBusy';
					throw busy;
				}
				if (reply?.status==='conflict') {
					var error = new Error(_('Connection settings changed in another tab. Reset the draft before applying new changes.'));
					error.name = 'SourceSessionConflict';
					throw error;
				}
				throw new Error(inaccessible);
			});
		}
		data.applySources = function() { return sourceTransaction('apply'); };
		data.confirmSources = function() { return sourceTransaction('confirm'); };
		data.rollbackSources = function() { return sourceTransaction('rollback'); };
		data.revertSources = function() { return call('revert',{config:'resproxy'}); };
		if (routes) {
			data.routeSessionId=session;
			data.retainRouteDraft=function(retain) { retainDraft=retain; };
			data.refreshRoute = function() {
				return fs.exec_direct(routeHelper,['snapshot',session],'json').then(function(reply) {
					if (reply?.status==='dirty') return 'dirty';
					if (!L.isObject(reply?.values)) throw new Error(inaccessible);
					// Populate the stock UCI caches with the same values the helper
					// used to bind the revision. A second RPC could see a newer file.
					data.unload('resproxy');
					routeSnapshot=reply.values;
					return data.load('resproxy').then(function() { return 'clean'; }).finally(function() {
						routeSnapshot=null;
					});
				});
			};
			function transaction(action, routeID) {
				return fs.exec_direct(routeHelper,[action,session,routeID],'json').then(function(reply) {
					if (reply?.status==='expired') throw expiredSessionError(true);
					if (reply?.status==='ok' || action==='apply' && ['conflict','busy','invalid-rules'].includes(reply?.status)) return reply.status;
					throw new Error(inaccessible);
				});
			}
			data.applySources = function(routeID) { return transaction('apply',routeID); };
			data.confirmSources = function(routeID) { return transaction('confirm',routeID); };
			data.rollbackSources = function(routeID) { return transaction('rollback',routeID); };
			data.routeRestoreStatus = function() {
				return fs.exec_direct(routeHelper,['restored',session],'json').then(function(reply) {
					if (['applied','pending','disabled','failed','superseded'].includes(reply?.status)) return reply.status;
					throw new Error(inaccessible);
				});
			};
		}
		return data;
	});
}

function applyChanges(data, reload, rollbackMessage, restore) {
	restore ||= reload;
	if (data.sourceTransaction) return data.sourceTransaction;
	data.routeApplying=true;
	var transaction=Promise.resolve().then(function() { return data.changes(); }).then(function(changes) {
		if (!changes.resproxy?.length) return false;
		return data.applySources().catch(function(error) {
			// A lost acknowledgement can hide an accepted provisional apply.
			if (['SourceSessionExpired','SourceSessionConflict','SourceSessionBusy'].includes(error?.name)) throw error;
			return data.rollbackSources().then(restore, function() {}).then(function() { throw error; });
		}).then(function() {
			var confirming = false;
			return reload().then(function() {
				confirming = true;
				return data.confirmSources();
			}).catch(function(error) {
				return data.rollbackSources().then(restore).then(function() {
					throw error;
				}, function() {
					if (confirming)
						throw new Error(_('Could not confirm whether the settings were applied. Reopen XRoute and check them.'));
					throw new Error(rollbackMessage);
				});
			});
		}).then(function() { return true; });
	}).finally(function() {
		data.routeApplying=false;
		delete data.sourceTransaction;
	});
	data.sourceTransaction=transaction;
	return transaction;
}

return baseclass.extend({create:create, applyChanges:applyChanges});
