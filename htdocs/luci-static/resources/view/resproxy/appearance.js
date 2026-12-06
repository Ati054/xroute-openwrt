'use strict';
'require baseclass';
'require session';
'require ui';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.routing_screen as screen';

var E = safeDOM.create;

function header(page) {
	var node = E('div', { 'class': 'xroute-routing-header' });
	function render() {
		var tabs = Array.from(document.querySelectorAll('#tabmenu a[href]')).map(function(link) {
			return {
				label: link.textContent.trim(),
				href: link.href,
				active: link.pathname.split('/').filter(Boolean).pop() === page
			};
		});
		screen.renderHeader(node, {
			name: _('XRoute'),
			logo: L.resource('view/resproxy/xroute.svg'),
			label: _('XRoute'),
			tabs: tabs
		});
		return tabs.length > 0;
	}
	if (!render()) {
		// On a new session LuCI can populate the native tabs after the view renders.
		var observer = new MutationObserver(function() {
			if (node.isConnected && document.querySelector('#tabmenu a[href]') && render())
				observer.disconnect();
		});
		observer.observe(document.body, {childList:true, subtree:true});
		window.addEventListener('pagehide', function() { observer.disconnect(); }, {once:true});
	}
	return node;
}

function decorate(node, page, ready) {
 var language = (document.documentElement.lang || 'en').replace(/_/g, '-');
 var menuVersion = 'xroute-menu-v5:' + language;
 // LuCI keeps its menu in browser-session storage across package upgrades.
 var previous = session.getLocalData('sbg-menu-version');
 if (previous !== menuVersion) {
  // A fresh LuCI session is already loading the current menu. Reload only
  // when replacing an incompatible menu already stored in the session.
  var cachedMenu=session.getLocalData('menu');
  var children=cachedMenu?.children?.admin?.children?.services?.children?.resproxy?.children;
  var stale=previous != null || (cachedMenu != null && (!children?.routes || !!children.rulesets?.title));
  if (stale) ui.menu.flushCache();
  if (session.setLocalData('sbg-menu-version', menuVersion) && stale)
   window.location.reload();
 }

	if (!document.getElementById('sbg-ui-style'))
		document.head.appendChild(E('link', {
			'id': 'sbg-ui-style',
			'rel': 'stylesheet',
			'href': L.resource('view/resproxy/style.css')
		}));
	node.classList.add('sbg-page', 'sbg-app-page');
	if (ready !== false) node.dataset.xroutePage = page;
	if (!node.querySelector(':scope > .xroute-routing-header'))
		node.prepend(header(page));
	node.setAttribute('dir', /^(ar|fa|he|ur)(-|$)/i.test(language) ? 'rtl' : 'ltr');
	if (!node.querySelector('.xroute-contact'))
		node.appendChild(E('footer', { 'class': 'xroute-contact' }, [
			E('a', {
				href: 'https://t.me/xroute_dev', target: '_blank',
				rel: 'noopener noreferrer', dir: 'ltr'
			}, 'Telegram: @xroute_dev')
		]));
	return node;
}

return baseclass.extend({ decorate: decorate, header: header });
