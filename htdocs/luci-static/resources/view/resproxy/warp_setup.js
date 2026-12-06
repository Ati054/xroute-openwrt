'use strict';
'require baseclass';
'require fs';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.wizard_dialog as wizardDialog';

var E = safeDOM.create;
var opened = false;
var defaultSNI = 'consumer-masque.cloudflareclient.com';

function description(profile) {
	if (!profile) return '';
	var parts = [profile.transport === 'h2' ? 'HTTP/2 (TCP)' : 'HTTP/3 (QUIC)', profile.endpoint];
	if (profile.sni && profile.sni !== defaultSNI) parts.push('SNI ' + profile.sni);
	if (profile.fragment) parts.push(_('TLS fragmentation'));
	if (profile.noise) parts.push(_('UDP noise'));
	if (profile.ports) parts.push(_('UDP ports: %s').format(profile.ports));
	return parts.join(' · ');
}

function readSettings() {
	return fs.exec_direct('/usr/libexec/resproxy-warp', ['settings'], 'json').then(function(result) {
		return result && typeof result === 'object' && !Array.isArray(result) ? result : {};
	});
}

function normalizedEndpoint(value) {
	var match = value.match(/^(\[[0-9a-f:.]+\]|[0-9.]+):(\d+)$/i);
	if (match) {
		try { return new URL('https://' + match[1]).hostname + ':' + Number(match[2]); }
		catch (error) {}
	}
	return value;
}

function similarSettings(options, profile) {
	return options.mode === 'masque' && profile.transport === (options.transport || 'h3') &&
		(!options.endpoint || normalizedEndpoint(options.endpoint) === profile.endpoint) &&
		(options.sni.toLowerCase() || defaultSNI) === (profile.sni || defaultSNI) &&
		options.fragment === !!profile.fragment && options.noise === !!profile.noise &&
		options.ports.split(',').map(function(port) {
			port = port.trim();
			return /^\d+$/.test(port) ? String(Number(port)) : port;
		}).join(',') === (profile.ports || '');
}

function failure(code) {
	switch (code) {
	case 'denied':
		return _('Cloudflare declined this registration. You can import a WARP configuration you already have.');
	case 'rate_limit':
		return _('Cloudflare is limiting new registrations. Try again later.');
	case 'profile':
		return _('Cloudflare did not return a usable WARP configuration.');
	case 'storage':
		return _('The router could not save the WARP configuration.');
	case 'cleanup':
		return _('Registration failed and Cloudflare did not confirm removal of the incomplete device.');
	case 'options':
		return _('Enter a public IP address and port, for example 162.159.192.1:2408 or [2606:4700::1]:443.');
	case 'tunnel_options':
		return _('Check the tunnel transport, SNI and UDP ports. Enter two to eight distinct ports separated by commas.');
	default:
		return _('Could not reach the Cloudflare registration service.');
	}
}

function register(options) {
	var args = [options.mode, '--accept-terms'];
	var advanced = options.transport || options.sni || options.fragment || options.noise || options.ports;
	// rpcd allows optional arguments only after the explicit --route prefix.
	if (options.route !== 'wan' || options.endpoint || advanced) args.push('--route', options.route);
	if (options.endpoint) args.push('--endpoint', options.endpoint);
	if (options.transport === 'h2') args.push('--transport', 'h2');
	if (options.sni) args.push('--sni', options.sni);
	if (options.fragment) args.push('--tls-fragment');
	if (options.noise) args.push('--udp-noise');
	if (options.ports) args.push('--udp-ports', options.ports);
	return fs.exec('/usr/libexec/resproxy-warp', args).then(function(result) {
		if (result.code !== 0) throw new Error(failure());
		var data;
		try { data = JSON.parse(result.stdout); } catch (error) {}
		if (data?.error) throw new Error(failure(data.error));
		if (!data || !/^[a-f0-9]{64}$/.test(data.ref) || data.nodes !== 1) throw new Error(failure());
		return { mode:options.mode, ref:data.ref, nodes:data.nodes };
	}, function() {
		throw new Error(failure());
	});
}

return baseclass.extend({
	active:function() { return opened; },
	settings:readSettings, description:description,
	open:function(trigger, onCreated, profiles) {
		if (opened) return;
		opened = true;
		var profile = null;
		var busy = false;
		var existing = [], settingsReady = !profiles;
		var mode = E('select', { 'class':'cbi-input-select', 'aria-label':_('Protocol') }, [
			E('option', { value:'masque' }, 'MASQUE'), E('option', { value:'wireguard' }, 'WireGuard')
		]);
		var route = E('select', {'class':'cbi-input-select'}, [
			E('option', {value:'wan'}, 'WAN'),
			E('option', {value:'proxy'}, _('Current XRoute connection'))
		]);
		var endpoint = E('input', {
			type:'text', dir:'ltr', spellcheck:'false', autocomplete:'off', maxlength:'64', placeholder:'162.159.198.1:443'
		});
		var transport = E('select', { 'class':'cbi-input-select' }, [
			E('option', { value:'h3' }, 'HTTP/3 (QUIC)'), E('option', { value:'h2' }, 'HTTP/2 (TCP)')
		]);
		var sni = E('input', { type:'text', dir:'ltr', spellcheck:'false', autocomplete:'off', maxlength:'253' });
		var fragment = E('input', { type:'checkbox', checked:'' });
		var noise = E('input', { type:'checkbox' });
		var ports = E('input', { type:'text', dir:'ltr', spellcheck:'false', autocomplete:'off', maxlength:'64' });
		var masqueSettings = E('div', {}, [
			E('p', {}, [E('label', {}, [_('MASQUE transport'), ' ', transport])]),
			E('p', {}, [E('label', {}, [_('TLS server name (SNI, optional)'), ' ', sni])])
		]);
		var fragmentSetting = E('p', {}, [E('label', {}, [fragment, ' ', _('Fragment TLS ClientHello')])]);
		var udpSettings = E('div', {}, [
			E('p', {}, [E('label', {}, [noise, ' ', _('Send UDP noise before tunnel packets')])]),
			E('p', {}, [E('label', {}, [_('UDP ports for new connections (optional)'), ' ', ports])])
		]);
		var accepted = E('input', { type:'checkbox' });
		var feedback = E('p', { role:'status', 'aria-live':'polite' });
		var duplicate = E('p', {role:'status', 'aria-live':'polite', hidden:''});
		var cancel = E('button', { 'class':'btn', type:'button' }, _('Cancel'));
		var submit = E('button', { 'class':'btn cbi-button cbi-button-action', type:'button' }, _('Create connection'));
		function http2() { return mode.value === 'masque' && transport.value === 'h2'; }
		function options() {
			var tcp = http2();
			return { mode:mode.value, route:route.value, endpoint:endpoint.value.trim(),
				transport:tcp ? 'h2' : '', sni:mode.value === 'masque' ? sni.value.trim() : '',
				fragment:tcp && fragment.checked, noise:!tcp && noise.checked, ports:tcp ? '' : ports.value.trim() };
		}
		function update() {
			var locked = busy || profile !== null;
			var masque = mode.value === 'masque';
			var tcp = http2();
			mode.disabled = route.disabled = endpoint.disabled = accepted.disabled = locked;
			transport.disabled = sni.disabled = locked || !masque;
			fragment.disabled = locked || !tcp;
			noise.disabled = ports.disabled = locked || tcp;
			masqueSettings.hidden = !masque;
			fragmentSetting.hidden = !tcp;
			udpSettings.hidden = tcp;
			endpoint.placeholder = !masque ? '162.159.192.1:2408' : tcp ? '162.159.198.2:443' : '162.159.198.1:443';
			var selected = options();
			var similar = profile ? null : existing.find(function(row) { return similarSettings(selected,row.settings); });
			duplicate.hidden = !similar;
			duplicate.textContent = similar ? _('A saved connection has similar MASQUE settings: %s').format(similar.name) : '';
			submit.textContent = profile ? _('Add connection') : similar ? _('Create another connection') : _('Create connection');
			submit.disabled = busy || !accepted.checked || !settingsReady;
			cancel.disabled = busy;
			submit.classList.toggle('spinning', busy);
		}
		function close() {
			opened = false;
			closeDialog();
		}
		[accepted, mode, transport, fragment, noise].forEach(function(input) { input.addEventListener('change', update); });
		[endpoint, sni, ports].forEach(function(input) { input.addEventListener('input', update); });
		cancel.addEventListener('click', function() { if (!busy) close(); });
		submit.addEventListener('click', function() {
			if (busy || !accepted.checked || !settingsReady) return;
			busy = true;
			update();
			feedback.textContent = profile ? '' : _('Registering with Cloudflare…');
			var pending = profile ? Promise.resolve(profile) : register(options());
			pending.then(function(result) {
				profile = result;
				return Promise.resolve().then(function() { return onCreated(result); }).catch(function(error) {
					throw error?.name === 'WizardSourceError' ? error :
						new Error(_('The WARP connection was registered. Try adding it to your sources again.'));
				});
			}).then(close).catch(function(error) {
				feedback.textContent = error.message;
			}).finally(function() {
				busy = false;
				update();
			});
		});
		update();
		var closeDialog = wizardDialog.open(_('Connect Cloudflare WARP'), [
			E('p', {}, [E('label', {}, [_('Protocol') + ' ', mode])]),
			E('p', {}, [E('label', {}, [_('Registration connection'), ' ', route])]),
			E('p', {}, [E('label', {}, [_('Tunnel endpoint (IP and port, optional)'), ' ', endpoint])]),
			E('p', {}, [E('label', {}, [
				accepted, ' ', E('a', { href:'https://www.cloudflare.com/application/terms/', target:'_blank', rel:'noopener noreferrer' }, _('I accept Cloudflare’s Terms of Service'))
			])]),
			E('details', {}, [E('summary', {}, _('Advanced tunnel options')), masqueSettings, fragmentSetting, udpSettings]),
			duplicate, feedback, E('div', { 'class':'right' }, [cancel, ' ', submit])
		], 'sbg-warp-dialog', trigger, cancel);
		if (profiles) Promise.resolve(profiles).then(function(rows) { if (Array.isArray(rows)) existing = rows; }, function() {}).finally(function() {
			settingsReady = true;
			update();
		});
		mode.focus();
	}
});
