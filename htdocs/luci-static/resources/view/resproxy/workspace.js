'use strict';
'require view';
'require uci';
'require ui';
'require poll';
'require rpc';
'require view.resproxy.appearance as appearance';
'require view.resproxy.drafts as Drafts';
'require view.resproxy.safe_dom as safeDOM';

var E = safeDOM.create;
var pages = new Set(['overview', 'subscription', 'routes', 'dns', 'log', 'upgrade']);
var versionCheckInterval = 15000;
var versionCheckTimeout = 2500;

function destination(href) {
	var url = new URL(href, window.location.href);
	if (url.origin !== window.location.origin || url.search) return null;
	var prefix = L.url('admin', 'services', 'resproxy') + '/';
	if (!url.pathname.startsWith(prefix)) return null;
	var page = url.pathname.slice(prefix.length);
	if (page === 'rulesets') {
		page = 'routes';
		url.pathname = prefix + page;
	}
	return pages.has(page) ? {page:page, href:url.href} : null;
}

function keepEditorOnLogin(currentPage) {
	var owner=Object.getPrototypeOf(L);
	if (typeof owner.notifySessionExpiry!=='function' || !/^[a-f0-9]{32}$/.test(L.env.sessionid || '')) return;
	var initialSid=L.env.sessionid;
	var originalExpiry=owner.notifySessionExpiry;
	var showModal=ui.showModal;
	// This dialog title belongs to LuCI's base catalogue.
	var stockSaveError='Save error';
	var saveErrorTitle=_(stockSaveError);
	var open=false;
	ui.showModal=function(title) {
		// A failed form save can finish after the session interceptor. LuCI
		// uses one modal, so its save error would replace the login form.
		if (open && title===saveErrorTitle) return null;
		return showModal.apply(ui,arguments);
	};
	function readSession(credentials) {
		var controller=new AbortController();
		var timeout=setTimeout(function() { controller.abort(); },12000);
		return fetch(L.url('admin','services','resproxy','session'),{
			method:credentials ? 'POST' : 'GET', body:credentials,
			credentials:'same-origin', cache:'no-store', signal:controller.signal
		}).then(function(response) {
			if (response.status===403 && response.headers.get('X-LuCI-Login-Required')==='yes') return null;
			if (!response.ok || !response.headers.get('Content-Type')?.includes('application/json')) throw new Error();
			return response.json();
		}).finally(function() { clearTimeout(timeout); });
	}
	var identity=readSession().then(function(context) {
		return context?.session===initialSid && typeof context.user==='string' && context.user ? context : null;
	}).catch(function() { return null; });
	function expired() {
		poll.stop();
		if (!open) {
			open=true;
			void identity.then(function(account) {
				if (!account) {
					open=false;
					try { originalExpiry(); } catch (_) { /* The original handler already opened its dialog. */ }
					return;
				}
				var password=E('input',{type:'password',autocomplete:'current-password',required:''});
				var submit=E('button',{type:'submit','class':'btn primary'},_('Log in'));
				var message=E('p',{role:'alert',hidden:''});
				var form=E('form',{'class':'sbg-session-login',submit:async function(event) {
					event.preventDefault();
					if (submit.disabled) return;
					submit.disabled=true;
					message.hidden=true;
					try {
						var context=await readSession();
						if (!context) context=await readSession(new URLSearchParams({luci_username:account.user,luci_password:password.value}));
						if (context?.user!==account.user || context.writable!==account.writable ||
							!/^[a-f0-9]{32}$/.test(context.session || '') || typeof context.token!=='string' || !context.token)
							throw new Error();
						if (context.session!==L.env.sessionid) Drafts.renewSession(context.session);
						rpc.setSessionID(context.session);
						Object.assign(L.env,{sessionid:context.session,token:context.token});
						var resume;
						try {
							resume=await currentPage()?.afterLogin?.();
						} catch (error) {
							ui.addNotification(null,E('p',{},String(error.message || error)),'warning');
						}
						ui.hideModal();
						form.remove();
						open=false;
						resume?.();
						poll.start();
					} catch (error) {
						message.textContent=_('Could not sign in. Check the password and try again.');
						message.hidden=false;
					} finally {
						password.value='';
						submit.disabled=false;
						if (open) password.focus();
					}
				}},[
					E('p',{},_('Sign in again to continue editing in this tab.')),
					E('label',{},[_('Username'),E('input',{type:'text',value:account.user,readonly:'',autocomplete:'username'})]),
					E('label',{},[_('Password'),password]), message,
					E('div',{'class':'right'},submit)
				]);
				ui.showModal(_('Session expired'),[form]);
				password.focus();
			});
		}
		L.raise('SessionError','Login session is expired');
	}
	owner.notifySessionExpiry=expired;
}

return view.extend({
	render: function() {
		var outlet = E('div');
		var state = new Map();
		var loadedPages = new Set();
		var active, queued, busy = false;
		keepEditorOnLogin(function() { return active?.view; });
		var started = false;
		var versionFlight, nextVersionCheck = 0, versionRetired = false;
		var historyIndex = history.state?.xrouteIndex ?? 0;
		history.replaceState(Object.assign({},history.state,{xrouteIndex:historyIndex}), '');
		function restoreHistory(page) {
			var current=history.state?.xrouteIndex;
			if (Number.isInteger(current) && current !== page.historyIndex)
				history.go(page.historyIndex-current);
			else
				history.replaceState({xrouteIndex:page.historyIndex}, '', page.href);
		}
		function hasDrafts() {
			return Drafts.hasRoutingDrafts() || Object.keys(Drafts.read('dns-saved') || {}).length > 0 || Array.from(state.values()).some(function(draft) {
				return Object.keys(draft.fields || {}).length || draft.uploads?.size || draft.sourceDraft || draft.routeDraft;
			});
		}
		function reload(target) {
			if (window.location.href === target.href) window.location.reload();
			else window.location.replace(target.href);
		}
		function checkVersion(force) {
			if (versionFlight) return versionFlight;
			if (versionRetired || (!force && performance.now() < nextVersionCheck)) return Promise.resolve();
			var controller = new AbortController();
			var timer = setTimeout(function() {controller.abort();}, versionCheckTimeout);
			nextVersionCheck = performance.now() + versionCheckInterval;
			versionFlight = fetch(L.resource('view/resproxy/workspace.js'), {
				method:'HEAD', cache:'no-store', signal:controller.signal
			}).then(function(response) {
				versionRetired = response.status === 404 || response.status === 410;
			}, function() {}).finally(function() {
				clearTimeout(timer);
				versionFlight = null;
			});
			return versionFlight;
		}
		function canLeave() {
			return active?.view.canLeave?.() !== false &&
				!document.querySelector('#view button.spinning:not([data-sbg-background]), body.modal-overlay-active');
		}
		function routeEditor() {
			return active?.view.routeEditor?.();
		}
		window.addEventListener('beforeunload', function(event) {
			if (routeEditor() || state.get('subscription')?.sourceDraft ||
				state.get('routes')?.routeDraft && !Drafts.readRouteSession()) {
				event.preventDefault();
				event.returnValue = '';
			}
		});
		function next() {
			if (!queued || busy) return;
			var pending=queued;
			queued=null;
			show(pending.target,pending.mode);
		}
		function loading(page) {
			var status = E('div', {'class':'spinning', role:'status'}, _('Loading…'));
			outlet.replaceChildren(appearance.decorate(E('div', {'aria-busy':'true'}, status), page, false));
		}
		function closeEditorForNavigation(editor, target, mode) {
			if (mode === 'refresh' || !editor.discard || !window.confirm(_('Close the editor and discard its unsaved changes?'))) {
				if (mode === 'pop' && active) restoreHistory(active);
				return;
			}
			busy = true;
			outlet.setAttribute('aria-busy','true');
			function finish() {
				var pending = queued || {target:target, mode:mode};
				queued = null;
				busy = false;
				outlet.removeAttribute('aria-busy');
				return pending;
			}
			Promise.resolve().then(editor.discard).then(function() {
				var pending = finish();
				if (routeEditor()) {
					if ((mode === 'pop' || pending.mode === 'pop') && active) restoreHistory(active);
					return;
				}
				show(pending.target,pending.mode);
			},function(error) {
				var pending = finish();
				if ((mode === 'pop' || pending.mode === 'pop') && active) restoreHistory(active);
				ui.addNotification(null,E('p',{},String(error.message || error)),'error');
			});
		}
		function show(target, historyMode, discardDraft, afterRender) {
			if (busy) {
				if (historyMode !== 'refresh') queued = {target:target, mode:historyMode};
				return;
			}
			if (active && started && historyMode === 'pop' &&
				destination(active.href)?.page === target.page) {
				active.href=target.href;
				active.historyIndex=historyIndex=history.state?.xrouteIndex ?? historyIndex;
				return;
			}
			if (active?.href === target.href && started && historyMode !== 'refresh') {
				if (historyMode === 'pop') active.historyIndex=historyIndex=history.state?.xrouteIndex ?? historyIndex;
				else if (window.location.href !== target.href) restoreHistory(active);
				return;
			}
			var editor = routeEditor();
			if (editor) {
				closeEditorForNavigation(editor,target,historyMode);
				return;
			}
			// A reset already reverted its private session. Replace that form
			// even if an unrelated status button still shows a spinner.
			if (!discardDraft && !canLeave()) {
				if (historyMode === 'pop' && active) restoreHistory(active);
				ui.addNotification(null,E('p',{},_('Wait for the current operation to finish or close the dialog.')));
				return;
			}
			busy = true;
			var previous=active, saved=false, superseded=false, moduleFailed=false;
			var oldFooter;
			var module = L.require('view.resproxy.' + target.page).then(function(Page) {
				loadedPages.add(target.page);
				return Page;
			}, function(error) {
				moduleFailed = true;
				throw error;
			});
			module.catch(function() {});
			if (started) void checkVersion(false);
			// Reload only while handling a navigation after beforeLeave saved the
			// current draft. A late probe never reloads an interactive page.
			function reloadRetiredVersion() {
				if (!versionRetired || hasDrafts()) return false;
				reload(queued?.target || destination(window.location.href) || target);
				superseded = true;
				return true;
			}
			outlet.setAttribute('aria-busy','true');
			Promise.resolve().then(function() { return previous?.view.beforeLeave?.(); }).then(function() {
				// A history change while saving already moved the browser URL.
				// Let that intent win before making any new history entry.
				if (queued && !discardDraft) {
					superseded = true;
					busy = false;
					outlet.removeAttribute('aria-busy');
					next();
					return null;
				}
				discardDraft?.();
				saved = true;
				oldFooter=outlet.parentElement.querySelector(':scope > .cbi-page-actions');
				if (afterRender) {
					outlet.inert=true;
					if (oldFooter) oldFooter.inert=true;
				} else oldFooter?.remove();
				previous?.view.dispose();
				active = null;
				historyIndex=history.state?.xrouteIndex ?? historyIndex;
				if (historyMode === 'push') history.pushState({xrouteIndex:++historyIndex}, '', target.href);
				var targetIndex=historyIndex;
				if (!afterRender) loading(target.page);
				if (reloadRetiredVersion()) return;
				if (started) uci.unload(['resproxy', 'dhcp']);
				return module.then(function(Page) {
					var page = new Page.constructor();
					if (!state.has(target.page)) state.set(target.page,{});
					page.state=state.get(target.page);
					page.privateRouteDraft=function() {
						var routes=state.get('routes');
						if (routes?.routeDraft) return routes.routeSession;
						if (!Drafts.readRouteSession()) return null;
						if (!routes) state.set('routes',routes={});
						return L.require('view.resproxy.routes').then(function(Routes) { return Routes.resumeRouteDraft(routes); });
					};
					page.hasWorkspaceDrafts=hasDrafts;
					page.remount=function(discardDraft, afterRender) {
						if (active?.view===page) show(destination(active.href) || target,'refresh',discardDraft,afterRender);
					};
					active = {href:target.href, view:page, historyIndex:targetIndex};
					return page.load();
				});
			}).then(function(data) {
				if (superseded) return;
				return active.view.render(data);
			}).then(function(node) {
				if (superseded || reloadRetiredVersion()) return;
				outlet.replaceChildren(node);
				oldFooter?.remove();
				outlet.after(active.view.addFooter());
				outlet.inert=false;
				outlet.removeAttribute('aria-busy');
				busy = false;
				started = true;
				if (queued) {
					next();
				} else if (afterRender) {
					return afterRender(node,active.view);
				} else if (historyMode === 'push') {
					node.querySelector('.xroute-routing-header [aria-current="page"]')?.focus({preventScroll:true});
				}
			}).catch(function(error) {
				if (saved && reloadRetiredVersion()) return;
				if (saved && moduleFailed && !hasDrafts()) {
					return checkVersion(true).then(function() {
						if (!reloadRetiredVersion()) showFailure(error);
					});
				}
				showFailure(error);
			});
			function showFailure(error) {
				if (!saved) {
					busy=false;
					if ((historyMode === 'pop' || queued?.mode === 'pop') && previous) restoreHistory(previous);
					queued=null;
					outlet.removeAttribute('aria-busy');
					ui.addNotification(null,E('p',{},String(error.message || error)),'error');
					return;
				}
				active?.view.dispose();
				active=null;
				oldFooter?.remove();
				outlet.inert=false;
				var current=destination(window.location.href);
				var pending=queued;
				queued=null;
				busy=false;
				outlet.removeAttribute('aria-busy');
				if (pending && pending.target.href !== target.href) {
					show(pending.target,pending.mode);
					return;
				}
				if (current && current.href !== target.href) {
					show(current,'pop');
					return;
				}
				var retryButton=E('button', {
					type:'button','class':'btn cbi-button',click:function() {
						if (loadedPages.has(target.page)) {
							uci.unload(['resproxy','dhcp']);
							show(target,'initial');
						} else if (!hasDrafts() || window.confirm(_('Reload this page and discard unsaved changes?'))) {
							reload(target);
						}
					}
				},_('Refresh'));
				outlet.replaceChildren(appearance.decorate(E('div',{},[
					E('p',{role:'alert'},String(error.message || error)), retryButton
				]), target.page, false));
			}
		}

		var initial = destination(window.location.href) || {page:L.env.nodespec.action.view, href:window.location.href};
		if (initial.href !== window.location.href) history.replaceState(history.state, '', initial.href);
		outlet.addEventListener('click', function(event) {
			var anchor = event.target.closest('.xroute-routing-header a[href]');
			if (!anchor || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || anchor.target) return;
			var target = destination(anchor.href);
			if (!target) return;
			event.preventDefault();
			if (!busy && active && destination(active.href)?.page === target.page) return;
			show(target, 'push');
		});
		function suppressDuringTransition(event) {
			if (!busy || !event.target.closest('input, select, textarea, button')) return;
			event.preventDefault();
			event.stopImmediatePropagation();
		}
		['click','keydown','beforeinput'].forEach(function(event) {
			document.getElementById('view').addEventListener(event,suppressDuringTransition,true);
		});
		window.addEventListener('popstate', function() {
			var target = destination(window.location.href);
			if (!target) window.location.reload();
			else {
				if (target.href !== window.location.href) history.replaceState(history.state, '', target.href);
				show(target, 'pop');
			}
		});
		window.addEventListener('pagehide', function(event) {
			if (!event.persisted) active?.view.dispose();
		});
		document.addEventListener('uci-reverted', function() {
			// The global OpenWrt session owns neither of these drafts.
			Array.from(state.keys()).forEach(function(page) {
				if (page!=='routes' && page!=='subscription') state.delete(page);
			});
		});
		requestAnimationFrame(function() { show(initial, 'initial'); });
		return outlet;
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
