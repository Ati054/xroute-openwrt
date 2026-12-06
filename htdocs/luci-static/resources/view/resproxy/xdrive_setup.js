'use strict';
'require baseclass';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.wizard_dialog as wizardDialog';

var E = safeDOM.create;
var providers = {
	drive: {name: _('Google Drive'), kind: 'drive'},
	aws: {name: _('Amazon S3'), kind: 's3', region: 'us-east-1', virtualHost: true},
	r2: {name: _('Cloudflare R2'), kind: 's3', region: 'auto', hint: 'https://ACCOUNT_ID.r2.cloudflarestorage.com'},
	minio: {name: _('MinIO'), kind: 's3', region: 'us-east-1'},
	s3: {name: _('S3-compatible storage'), kind: 's3', region: 'us-east-1'},
	webdav: {name: _('WebDAV'), kind: 'dav'},
	nextcloud: {name: _('Nextcloud (WebDAV)'), kind: 'dav', hint: 'https://cloud.example.com/remote.php/dav/files/user/'},
	yandex: {name: _('Yandex Disk (WebDAV)'), kind: 'dav', endpoint: 'https://webdav.yandex.ru'}
};

function clean(value) { return typeof value === 'string' ? value.trim() : ''; }

function secret(value, message) {
	if (typeof value !== 'string' || !value.length || value.length > 8192 || /[\x00-\x1f\x7f]/.test(value))
		throw new Error(message);
	return value;
}

function endpoint(value) {
	var raw = clean(value), parsed;
	if (!/^https:\/\//i.test(raw) || /[?#\\\x00-\x1f\x7f]/.test(raw) || raw.slice(8).split('/')[0].includes('@'))
		throw new Error(_('Enter an HTTPS server address without credentials, a query or a fragment.'));
	try { parsed = new URL(raw); } catch (error) {}
	if (!parsed || !parsed.hostname || parsed.username || parsed.password || parsed.port === '0')
		throw new Error(_('Enter an HTTPS server address without credentials, a query or a fragment.'));
	return parsed;
}

function pathParts(value) {
	var parts = clean(value).replace(/\/$/, '').split('/');
	if (parts.some(function(part) { return !part || part === '.' || part === '..' || /[\\\x00-\x1f\x7f]/.test(part); }))
		throw new Error(_('Enter the path to the XDRIVE folder or object prefix.'));
	return parts;
}

function folderID(value) {
	var id = clean(value);
	var match = /^https:\/\/drive\.google\.com\/drive\/(?:u\/\d+\/)?folders\/([A-Za-z0-9_-]+)\/?(?:[?#].*)?$/i.exec(id);
	if (match) id = match[1];
	if (!/^[A-Za-z0-9_-]{3,128}$/.test(id))
		throw new Error(_('Enter a Google Drive folder ID or a link to the folder.'));
	return id;
}

function clientEncryption(value) {
	var data = clean(value), parts = data.split('.'), key = 3, length = 0;
	var error = _('Enter the VLESS client encryption value configured for this XDRIVE server.');
	if (data === 'none') throw new Error(_('XDRIVE requires the VLESS client encryption value from the server. “none” is unsupported.'));
	if (data.length > 8192 || parts[0] !== 'mlkem768x25519plus' || !['native', 'xorpub', 'random'].includes(parts[1]) ||
		!['0rtt', '1rtt'].includes(parts[2])) throw new Error(error);
	// Optional padding components precede the public authentication keys.
	while (key < parts.length && parts[key].length < 20) {
		if (!/^\d{1,5}-\d{1,5}-\d{1,5}$/.test(parts[key])) throw new Error(error);
		var padding = parts[key].split('-').map(Number);
		if (key === 3 && (padding[0] < 100 || Math.min(padding[1], padding[2]) < 35)) throw new Error(error);
		if (key % 2) length += Math.max(padding[1], padding[2]);
		key++;
	}
	if (length > 65553 || key === parts.length || parts.slice(key).some(function(part) {
		if (!/^[A-Za-z0-9_-]+$/.test(part)) return true;
		try { return ![32, 1184].includes(atob(part.replace(/-/g, '+').replace(/_/g, '/')).length); }
		catch (err) { return true; }
	})) throw new Error(error);
	return data;
}

function s3Settings(data, provider) {
	var region = clean(data.region) || provider.region;
	if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(region) || region.length > 48)
		throw new Error(_('Enter a valid S3 signing region.'));
	var target = clean(data.endpoint);
	if (!target && data.provider === 'aws')
		target = 'https://s3.' + region + '.amazonaws.com' + (region.startsWith('cn-') ? '.cn' : '');
	var url = endpoint(target);
	var bucket = clean(data.bucket);
	if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(bucket))
		throw new Error(_('Enter a valid S3 bucket name.'));
	var virtualHost = data.virtualHost == null ? provider.virtualHost : data.virtualHost;
	if (virtualHost && (!/^[a-z0-9][a-z0-9-]*[a-z0-9]$/.test(bucket) || /^[\d.]+$|^\[/.test(url.hostname)))
		throw new Error(_('Use a DNS endpoint and a bucket without dots for virtual-hosted S3, or turn this option off.'));
	var access = secret(clean(data.accessKey), _('Enter the S3 access key ID.'));
	if (/[\/ ,\t]/.test(access)) throw new Error(_('Enter the S3 access key ID.'));
	var keys = [access, secret(clean(data.secretKey), _('Enter the S3 secret access key.'))];
	if (clean(data.sessionToken)) keys.push(secret(clean(data.sessionToken), _('Enter a valid S3 session token.')));
	return {
		url: url,
		settings: {
			service: 's3', remoteFolder: pathParts(data.folder).join('/'), secrets: keys,
			s3: {endpoint: url.href, region: region, bucket: bucket, pathStyle: !virtualHost}
		}
	};
}

function webdavSettings(data, provider) {
	var url = endpoint(clean(data.endpoint) || provider.endpoint);
	var base = url.href.replace(/\/+$/, '');
	var remoteFolder;
	try { remoteFolder = pathParts(data.folder).map(encodeURIComponent).join('/'); }
	catch (error) { throw new Error(_('Enter the path to the XDRIVE folder or object prefix.')); }
	var user = secret(clean(data.username), _('Enter the WebDAV username.'));
	if (user.includes(':')) throw new Error(_('Enter the WebDAV username.'));
	var pass = secret(data.password, _('Enter the WebDAV application password.'));
	// A literal Basic value avoids Xray substituting placeholders which happen
	// to appear inside credentials. It is kept inside the private profile.
	var credential = btoa(Array.from(new TextEncoder().encode(user + ':' + pass), function(byte) {
		return String.fromCharCode(byte);
	}).join(''));
	var object = base + '/{folder}/{name}';
	return {
		url: url,
		settings: {
			service: 'template', remoteFolder: remoteFolder, secrets: [credential],
			template: {
				flatten: true,
				auth: {type: 'static', header: {Authorization: 'Basic {secret0}'}},
				put: {method: 'PUT', url: object},
				get: {method: 'GET', url: object},
				delete: {method: 'DELETE', url: object},
				list: {
					method: 'PROPFIND', url: base + '/{folder}/', headers: {Depth: '1'},
					namesRegex: '(?i)<(?:[[:alnum:]_.-]+:)?href>[^<]*/([^/<]+)</(?:[[:alnum:]_.-]+:)?href>'
				},
				retry: {status: [429, 500, 502, 503, 504]}
			}
		}
	};
}

function buildProfile(data) {
	var provider = Object.hasOwn(providers, data.provider) && providers[data.provider];
	if (!provider) throw new Error(_('Choose a supported XDRIVE storage provider.'));
	var id = clean(data.id);
	if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id))
		throw new Error(_('Enter the VLESS UUID configured on the XDRIVE server.'));
	var encryption = clientEncryption(data.encryption);
	var storage;
	switch (provider.kind) {
	case 'drive':
		storage = {
			url: new URL('https://www.googleapis.com'),
			settings: {
				service: 'google-drive', remoteFolder: folderID(data.folder),
				secrets: [
					secret(clean(data.clientID), _('Enter the Google OAuth client ID.')),
					secret(clean(data.clientSecret), _('Enter the Google OAuth client secret.')),
					secret(clean(data.refreshToken), _('Enter the Google OAuth refresh token.'))
				]
			}
		};
		break;
	case 's3':
		storage = s3Settings(data, provider);
		break;
	case 'dav':
		storage = webdavSettings(data, provider);
		break;
	}
	var host = storage.url.hostname.replace(/^\[|\]$/g, '');
	return JSON.stringify({
		tag: 'XDRIVE · ' + provider.name, protocol: 'vless',
		settings: {address: host, port: Number(storage.url.port || 443), id: id.toLowerCase(), encryption: encryption},
		mux: {enabled: true},
		streamSettings: {network: 'xdrive', security: 'tls', xdriveSettings: storage.settings}
	});
}

function rcloneSections(text) {
	var invalid = _('Paste an unencrypted rclone.conf for a supported storage provider.');
	if (typeof text !== 'string' || !text.trim() || text.length > 65536) throw new Error(invalid);
	var sections = new Map(), fields;
	for (var line of text.split(/\r?\n/)) {
		line = line.trim();
		if (!line || /^[#;]/.test(line)) continue;
		var section = /^\[([^\[\]]+)\]$/.exec(line)?.[1];
		if (section) {
			if (sections.has(section)) throw new Error(invalid);
			fields = Object.create(null);
			sections.set(section, fields);
			continue;
		}
		var entry = /^([a-z][a-z0-9_]*)\s*=\s*(.*)$/i.exec(line);
		if (!entry) throw new Error(invalid);
		if (!fields) {
			fields = Object.create(null);
			sections.set('', fields);
		}
		if (Object.hasOwn(fields, entry[1].toLowerCase())) throw new Error(invalid);
		fields[entry[1].toLowerCase()] = entry[2];
	}
	if (!sections.size || (sections.size > 1 && sections.has(''))) throw new Error(invalid);
	return sections;
}

function readRclone(text, section) {
	var sections = rcloneSections(text);
	if (section == null && sections.size > 1) throw new Error(_('Choose a section from rclone.conf.'));
	var fields = section == null ? sections.values().next().value : sections.get(section);
	var invalid = _('Paste an unencrypted rclone.conf for a supported storage provider.');
	if (!fields) throw new Error(invalid);
	var unsupported = _('This rclone section uses an authentication method that XDRIVE setup does not support.');
	if (fields.type === 'drive') {
		if (fields.service_account_file || fields.service_account_credentials || fields.impersonate || fields.scope?.includes('readonly'))
			throw new Error(unsupported);
		var token;
		try { token = JSON.parse(fields.token); } catch (error) {}
		if (!clean(fields.client_id) || !clean(fields.client_secret) || !clean(token?.refresh_token))
			throw new Error(_('The rclone Google Drive section needs its own OAuth client ID, client secret and refresh token.'));
		return {provider: 'drive', folder: fields.root_folder_id || '', clientID: fields.client_id,
			clientSecret: fields.client_secret, refreshToken: token.refresh_token};
	}
	if (fields.type === 's3') {
		if (/^(true|yes|1)$/i.test(fields.env_auth || '') || /^(true|yes|1)$/i.test(fields.v2_auth || '') ||
			fields.profile || fields.role_arn || fields.shared_credentials_file)
			throw new Error(unsupported);
		var mapping = {aws: 'aws', cloudflare: 'r2', minio: 'minio'};
		var vendor = clean(fields.provider).toLowerCase();
		var provider = Object.hasOwn(mapping, vendor) ? mapping[vendor] : 's3';
		if (fields.force_path_style != null && !/^(true|false)$/i.test(fields.force_path_style)) throw new Error(invalid);
		return {provider: provider, endpoint: fields.endpoint || '', region: fields.region || providers[provider].region,
			accessKey: fields.access_key_id || '', secretKey: fields.secret_access_key || '', sessionToken: fields.session_token || '',
			virtualHost: fields.force_path_style == null ? !!providers[provider].virtualHost : /^false$/i.test(fields.force_path_style)};
	}
	if (fields.type === 'webdav') {
		if (fields.bearer_token || fields.bearer_token_command || /sharepoint|onedrive/i.test(fields.vendor || '') ||
			clean(fields.user).includes('\\')) throw new Error(unsupported);
		var host = fields.url && endpoint(fields.url).hostname;
		var kind = host === 'webdav.yandex.ru' ? 'yandex' :
			clean(fields.vendor).toLowerCase() === 'nextcloud' ? 'nextcloud' : 'webdav';
		return {provider: kind,
			endpoint: fields.url || '', username: fields.user || '', password: ''};
	}
	if (fields.type === 'yandex') throw new Error(_('Choose Yandex Disk (WebDAV) and enter an application password.'));
	throw new Error(invalid);
}

function open(trigger, handleProfile) {
	var fields = {}, busy = false;
	function field(key, label, type, options) {
		var input = E('input', Object.assign({type: type || 'text', autocomplete: type === 'password' ? 'new-password' : 'off'}, options));
		fields[key] = input;
		return E('label', {'class': 'cbi-value'}, [E('span', {'class': 'cbi-value-title'}, label), E('span', {'class': 'cbi-value-field'}, input)]);
	}
	var provider = E('select', {'aria-label': _('Storage provider')}, Object.keys(providers).map(function(key) {
		return E('option', {value: key}, providers[key].name);
	}));
	var error = E('p', {role: 'alert', hidden: ''});
	var importText = E('textarea', {rows: '5', dir:'ltr', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'rclone.conf'});
	var sectionPlaceholder = _('Choose a section from rclone.conf.');
	var sectionChoice = E('select', {'aria-label': sectionPlaceholder, hidden: ''}, [E('option', {value:''}, sectionPlaceholder)]);
	var importInfo = E('p', {role: 'status', hidden: ''});
	var general = [
		field('id', _('VLESS UUID'), 'text', {dir:'ltr', spellcheck: 'false'}),
		field('encryption', _('VLESS client encryption'), 'password', {dir:'ltr'}),
		field('folder', _('Folder or object prefix'))
	];
	var endpointRow = field('endpoint', _('HTTPS endpoint'), 'url', {dir:'ltr'});
	var groups = {
		drive: E('div', {}, [
			field('clientID', _('Google OAuth client ID')),
			field('clientSecret', _('Google OAuth client secret'), 'password'),
			field('refreshToken', _('Google OAuth refresh token'), 'password')
		]),
		s3: E('div', {}, [
			field('region', _('S3 signing region')), field('bucket', _('S3 bucket')),
			field('accessKey', _('S3 access key ID'), 'password'), field('secretKey', _('S3 secret access key'), 'password'),
			field('sessionToken', _('S3 session token (optional)'), 'password'),
			field('virtualHost', _('Use virtual-hosted S3 addressing'), 'checkbox')
		]),
		dav: E('div', {}, [
			field('username', _('WebDAV username')), field('password', _('WebDAV application password'), 'password')
		])
	};
	function showError(message) {
		error.textContent = message;
		error.hidden = !message;
	}
	function showProvider(reset) {
		var current = providers[provider.value];
		Object.keys(groups).forEach(function(kind) { groups[kind].hidden = kind !== current.kind; });
		endpointRow.hidden = current.kind === 'drive';
		fields.endpoint.placeholder = current.endpoint || current.hint || 'https://';
		fields.folder.placeholder = current.kind === 'drive' ? _('Google Drive folder ID or link') : '';
		if (reset) {
			fields.endpoint.value = current.endpoint || '';
			fields.region.value = current.region || '';
			fields.virtualHost.checked = !!current.virtualHost;
		}
	}
	function clearSecrets() {
		importText.value = '';
		clearSectionChoice();
		Object.values(fields).forEach(function(input) { if (input.type === 'password') input.value = ''; });
	}
	function clearSectionChoice() {
		sectionChoice.hidden = true;
		sectionChoice.replaceChildren(E('option', {value:''}, sectionPlaceholder));
	}
	importText.addEventListener('input', clearSectionChoice);
	var imported = E('button', {type: 'button', 'class': 'cbi-button', click: function() {
		if (busy) return;
		try {
			var sections = rcloneSections(importText.value);
			if (sections.size > 1 && sectionChoice.hidden) {
				sectionChoice.replaceChildren(E('option', {value:''}, sectionPlaceholder), ...Array.from(sections.keys(), function(name) {
					return E('option', {value:name}, name);
				}));
				sectionChoice.hidden = false;
				sectionChoice.focus();
				showError('');
				return;
			}
			var values = readRclone(importText.value, sectionChoice.value || undefined);
			provider.value = values.provider;
			showProvider(true);
			Object.keys(values).forEach(function(key) {
				if (fields[key]) {
					if (fields[key].type === 'checkbox') fields[key].checked = values[key];
					else fields[key].value = values[key];
				}
			});
			importText.value = '';
			clearSectionChoice();
			importInfo.textContent = providers[values.provider].kind === 'dav' ?
				_('WebDAV settings filled. Enter the original application password.') : _('Storage settings filled.');
			importInfo.hidden = false;
			showError('');
		} catch (err) { showError(err.message); }
	}}, _('Fill from rclone.conf'));
	var cancel = E('button', {type: 'button', 'class': 'cbi-button', click: function() {
		if (busy) return;
		clearSecrets();
		closeDialog();
	}}, _('Cancel'));
	var dismiss = E('button',{type:'button','class':'sbg-rule-sheet-close sbg-setup-close',
		'aria-label':_('Close'),click:function() { cancel.click(); }},'×');
	var submit = E('button', {type: 'button', 'class': 'cbi-button cbi-button-action', click: function() {
		if (busy) return;
		var data = {provider: provider.value}, profile;
		Object.keys(fields).forEach(function(key) {
			var input = fields[key];
			data[key] = input.type === 'checkbox' ? input.checked : input.value;
		});
		try { profile = buildProfile(data); }
		catch (err) { showError(err.message); return; }
		busy = true;
		var controls = [provider, imported, cancel, dismiss, submit, importText, sectionChoice].concat(Object.values(fields));
		controls.forEach(function(control) { control.disabled = true; });
		showError('');
		var label = 'XDRIVE · ' + providers[data.provider].name;
		return Promise.resolve().then(function() { return handleProfile(profile, label); }).then(function() {
			clearSecrets();
			closeDialog();
		}).catch(function(error) {
			showError(error?.name === 'WizardSourceError' ? error.message :
				_('Could not import the XDRIVE connection. Check its settings and try again.'));
		}).finally(function() {
			busy = false;
			controls.forEach(function(control) { control.disabled = false; });
		});
	}}, _('Use connection'));
	provider.addEventListener('change', function() { showProvider(true); showError(''); importInfo.hidden = true; });
	showProvider(true);
	var closeDialog = wizardDialog.open(_('Set up XDRIVE'), [
		dismiss,
		E('label', {'class': 'cbi-value'}, [E('span', {'class': 'cbi-value-title'}, _('Storage provider')), E('span', {'class': 'cbi-value-field'}, provider)]),
		E('p', {}, _('Use the UUID, client encryption value and existing storage folder configured for the XDRIVE server.')),
		E('details', {}, [E('summary', {}, _('Import storage settings from rclone.conf')), importText, sectionChoice, imported, importInfo]),
	].concat(general, [endpointRow, groups.drive, groups.s3, groups.dav, error,
		E('div', {'class': 'right'}, [cancel, ' ', submit])
	]), 'sbg-xdrive-dialog', trigger, cancel);
	provider.focus();
}

return baseclass.extend({open: open, buildProfile: buildProfile, readRclone: readRclone});
