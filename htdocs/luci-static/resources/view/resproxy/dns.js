'use strict';
'require view.resproxy.appearance as sbgTheme';
'require view.resproxy.page as Page';
'require view.resproxy.drafts as Drafts';
'require view.resproxy.source_session as sourceSession';
'require form';
'require uci';
'require fs';
'require ui';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.runtime_status as monitor';

var E = safeDOM.create;

var savedDraft = 'dns-saved';
var dnsGroups = [
	['dns_proxy_protocol', 'dns_proxy_provider', 'dns_proxy_url'],
	['dns_direct_protocol', 'dns_direct_provider', 'dns_direct_url'],
	['dns_handoff_confirmed'],
	['dns_port']
];

function dnsValues(data) {
	var values = {};
	dnsGroups.flat().forEach(function(option) {
		values[option] = data.get('resproxy', 'main', option);
	});
	return values;
}

function reportDNSConflict(page) {
	Drafts.write(savedDraft, page.state.fields);
	return new Error(_('DNS settings changed in another tab. Reopen this page to review your saved draft.'));
}

async function checkOpenWrtDrafts() {
	if (Object.values(await uci.changes()).some(rows => rows.length))
		throw new Error(_('Apply your other OpenWrt changes before applying DNS settings.'));
}

async function saveDNS(page, apply) {
	var map = page.dnsMap;
	var failure = _('Could not apply DNS settings.');
	if (apply) await checkOpenWrtDrafts();
	var data = await sourceSession.create().catch(function() { throw new Error(failure); });
	try {
		await data.load('resproxy');
		map.checkDepends();
		page.beforeLeave();
		// Treat each provider, protocol and address as a unit. Parsing an
		// untouched group could write defaults or hidden values from an old tab.
		var groups = dnsGroups.filter(group => group.some(option => page.state.fields['main.' + option]));
		var options = new Set(groups.flat());
		if (apply) {
			var latest = dnsValues(data);
			if (Array.from(options).some(option => latest[option] !== page.dnsBaseline[option]))
				throw reportDNSConflict(page);
		}
		var original = map.data;
		map.data = data;
		map.dnsEditedOptions = options;
		try {
			await map.parse();
		} finally {
			map.dnsEditedOptions = null;
			map.data = original;
		}
		if (!apply) {
			// Explicit Save retains validated values for this tab, including
			// across a reload. Only the private Apply can publish them.
			page.beforeLeave();
			Drafts.write(savedDraft, Object.keys(page.state.fields).length ? page.state.fields : null);
			ui.addNotification(null, E('p', {}, _('DNS draft saved.')), 'info');
			return;
		}
		await data.save();
		// An unrelated draft written during validation remains in the login SID.
		await checkOpenWrtDrafts();
		var reload = () => reloadDNSSettings(data);
		var changed = await sourceSession.applyChanges(data, reload, _('Could not restore the previous DNS settings.'));
		page.clearDNSDraft();
		if (changed) {
			uci.unload('resproxy');
			await map.load();
			page.dnsBaseline = dnsValues(uci);
			await map.reset();
			ui.addNotification(null, E('p', {}, _('DNS settings applied.')), 'info');
		}
	} catch (error) {
		if (error.name === 'SourceSessionExpired') throw new Error(_('Session expired'));
		if (error.name === 'SourceSessionConflict') throw reportDNSConflict(page);
		if (error.message === _('Could not access subscription settings.'))
			throw new Error(failure);
		throw error;
	} finally {
		await data.closeSources();
	}
}

function reloadDNSSettings(data) {
	data.unload('resproxy');
	return data.load('resproxy').then(function() {
		if (data.get('resproxy', 'main', 'enabled') !== '1') return;
		return fs.exec('/etc/init.d/resproxy', ['reload']).then(function(result) {
			if (result.code !== 0) throw new Error('DNS configuration was not applied');
		});
	});
}

function validateDNSAddress(value, protocol, wan) {
	var invalid = _('Enter a DNS address matching the selected protocol.');
	var match = /^(https|tls|dns|tcp|udp):\/\/([^\s/?#]+)(\/[^\s?#]*)?$/i.exec(String(value || '').trim());
	if (!match) return invalid;
	var scheme = match[1].toLowerCase();
	var expected = {doh:'https', dot:'tls', tcp:'tcp', dns:'dns'}[protocol];
	if (scheme !== expected && !(wan && protocol === 'dns' && (scheme === 'tcp' || scheme === 'udp')))
		return invalid;
	if ((scheme === 'https') !== !!match[3]) return invalid;
	try {
		var address = new URL(scheme + '://' + match[2]);
		if (!address.hostname || address.username || address.password || match[2].indexOf('@') >= 0 ||
			match[2].endsWith(':') || address.port === '0') return invalid;
		if (protocol === 'dns' || protocol === 'tcp') {
			var host = address.hostname;
			if (host.charAt(0) !== '[') {
				var octets = host.split('.');
				if (octets.length !== 4 || octets.some(function(part) {
					return !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255;
				})) return invalid;
			}
		}
		return true;
	} catch (error) {
		return invalid;
	}
}

return Page.create({
	clearDNSDraft: function() {
		Drafts.write(savedDraft, null);
		this.state.fields = {};
	},
	editDNS: function(apply) {
		if (!this.dnsFlight) {
			this.dnsFlight = saveDNS(this, apply).catch(function(error) {
				ui.addNotification(null, E('p', {}, error.message || _('Could not apply DNS settings.')), 'error');
			}).finally(() => { this.dnsFlight = null; });
		}
		return this.dnsFlight;
	},
	handleSave: function() { return this.editDNS(false); },
	handleSaveApply: function() { return this.editDNS(true); },
	handleReset: async function() {
		await this.dnsFlight;
		this.clearDNSDraft();
		return this.dnsMap.reset();
	},
	load: function() {
		return Promise.all([
			uci.load('resproxy'),
			monitor.externalDNS('https-dns-proxy').catch(function() { return ''; }),
			monitor.dnsInterop().catch(function() { return null; }),
			fs.stat('/etc/init.d/https-dns-proxy').then(function(info) { return info.type === 'file'; }).catch(function() { return false; })
		]);
	},
	render: function(data) {
		var page=this;
		var map = this.dnsMap = new form.Map('resproxy', _('DNS settings'));
		page.dnsBaseline = dnsValues(uci);
		var section = map.section(form.NamedSection, 'main', 'main', _('DNS mode'));
		section.addremove = false;

		if (data[3] && (data[1] === 'https-dns-proxy' || uci.get('resproxy', 'main', 'dns_handoff_confirmed') === '1')) {
			var handoff = section.option(form.Flag, 'dns_handoff_confirmed', _('Stop https-dns-proxy and take over DNS'));
			handoff.default = '0';
			handoff.rmempty = false;
			handoff.description = _('I confirm the switch. Service settings are kept; its previous state is restored when returning to OpenWrt DNS or if takeover fails.');
		}

		var proxyProtocol = section.option(form.ListValue, 'dns_proxy_protocol', _('Protocol through proxy'));
		proxyProtocol.value('doh', 'DNS-over-HTTPS (DoH)');
		proxyProtocol.value('dot', 'DNS-over-TLS (DoT)');
		proxyProtocol.value('tcp', 'DNS/TCP');
		proxyProtocol.default = 'doh';
		proxyProtocol.rmempty = false;

		var proxyProvider = section.option(form.ListValue, 'dns_proxy_provider', _('DNS provider through proxy'));
		proxyProvider.value('cloudflare', 'Cloudflare');
		proxyProvider.value('google', 'Google');
		proxyProvider.value('yandex', _('Yandex'));
		proxyProvider.value('quad9', 'Quad9');
		proxyProvider.value('adguard', 'AdGuard');
		proxyProvider.value('custom', _('Custom address'));
		proxyProvider.default = 'custom';
		proxyProvider.rmempty = false;
		var proxy = section.option(form.Value, 'dns_proxy_url', _('DNS address through proxy'));
		proxy.default = 'https://1.1.1.1/dns-query';
		proxy.placeholder = 'https://… · tls://… · tcp://IP:53';
		proxy.rmempty = false;
		proxy.retain = true;
		proxy.depends('dns_proxy_provider', 'custom');
		proxy.validate = function(section_id, value) {
			return validateDNSAddress(value, proxyProtocol.formvalue(section_id), false);
		};

		var directProtocol = section.option(form.ListValue, 'dns_direct_protocol', _('Protocol through WAN'));
		directProtocol.value('doh', 'DNS-over-HTTPS (DoH)');
		directProtocol.value('dot', 'DNS-over-TLS (DoT)');
		directProtocol.value('dns', 'DNS (UDP/TCP)');
		var loadDirectProtocol = directProtocol.load;
		directProtocol.load = function(section_id) {
			return Promise.resolve(loadDirectProtocol.call(this, section_id)).then(function(value) {
				return value === 'tcp' || value === 'udp' ? 'dns' : value;
			});
		};
		directProtocol.depends({'dns_direct_provider':'isp','!reverse':true});
		directProtocol.default = 'doh';
		directProtocol.rmempty = false;
		directProtocol.retain = true;

		var directProvider = section.option(form.ListValue, 'dns_direct_provider', _('DNS provider through WAN'));
		directProvider.value('isp', _('ISP DNS through WAN'));
		directProvider.value('cloudflare', 'Cloudflare');
		directProvider.value('google', 'Google');
		directProvider.value('yandex', _('Yandex'));
		directProvider.value('quad9', 'Quad9');
		directProvider.value('adguard', 'AdGuard');
		directProvider.value('custom', _('Custom address'));
		directProvider.default = 'custom';
		directProvider.rmempty = false;
		var direct = section.option(form.Value, 'dns_direct_url', _('DNS address through WAN'));
		direct.default = 'https://1.1.1.1/dns-query';
		direct.placeholder = 'https://… · tls://… · dns://IP:53';
		direct.rmempty = false;
		direct.retain = true;
		direct.depends('dns_direct_provider', 'custom');
		direct.validate = function(section_id, value) {
			return validateDNSAddress(value, directProtocol.formvalue(section_id), true);
		};

		var port = section.option(form.Value, 'dns_port', _('Local DNS port'));
		port.datatype = 'and(uinteger,range(1024,65535))';
		port.default = '1053';
		port.rmempty = false;

		section.children.forEach(function(option) {
			var parse = option.parse;
			option.parse = function(sid) {
				if (map.dnsEditedOptions && !map.dnsEditedOptions.has(this.option)) return Promise.resolve();
				return parse.call(this, sid);
			};
		});

		var renderContents = map.renderContents;
		map.renderContents = function() {
			return Promise.resolve(renderContents.apply(this, arguments)).then(decorate);
		};
		if (!page.state.fields) page.state.fields = Drafts.read(savedDraft) || {};
		Drafts.remember(map,page);
		return map.render().then(decorate);

		function decorate(node) {
			if (node.querySelector(':scope > .sbg-dns-runtime')) return node;
			var field=node.querySelector('[data-name="dns_port"]'), interop=data[2];
			if (field) {
				field.before(E('details',{'class':'sbg-dns-advanced'},[E('summary',{},_('Advanced settings')),field.cloneNode(false)]));
				var details=node.querySelector('.sbg-dns-advanced');
				details.lastElementChild.replaceWith(field);
				field.addEventListener('focusin',function() { details.open=true; });
			}
			var message=!interop ? _('No data') : interop.effective_mode==='system' ? _('OpenWrt DNS') :
				interop.effective_mode==='off' ? _('LAN capture disabled') : _('DNS interception is active');
			var form=node.querySelector('.cbi-section');
			if (form) form.before(E('p',{'class':'sbg-dns-runtime', role:'status'},message));
			node.classList.add('sbg-dns-page');
			return sbgTheme.decorate(node, 'dns');
		}
	}
});
