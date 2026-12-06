'use strict';
'require baseclass';
'require fs';
'require ui';
'require rpc';

var writeUpload = rpc.declare({object:'file', method:'write', params:['path','data','mode'], reject:true});

function inputError(message) {
	var error = new Error(message);
	error.name = 'ConnectionInputError';
	return error;
}

function slot() {
	var bytes = new Uint8Array(16);
	crypto.getRandomValues(bytes);
	var token = Array.from(bytes, function(b) { return b.toString(16).padStart(2, '0'); }).join('');
	return {token:token, path:'/tmp/xroute-input-' + token};
}

function consume(upload) {
	return fs.exec('/usr/libexec/resproxy-input', [upload.token]).then(function(result) {
		if (result.code !== 0) throw inputError(_('Connection input could not be imported. Check its format and settings.'));
		var info;
		try { info = JSON.parse(result.stdout); } catch(error) {}
		if (!info || !/^[a-f0-9]{64}$/.test(info.ref) || !Number.isSafeInteger(info.nodes) || info.nodes < 1 ||
		    (info.skipped != null && (!Number.isSafeInteger(info.skipped) || info.skipped < 0)))
			throw inputError(_('Connection input could not be imported. Check its format and settings.'));
		return info;
	});
}

function proxyCredentials(value) {
	var text = String(value || '').trim();
	if (!text || text.length > 4096 || /[\u0000-\u001f\u007f]/.test(text) || text.includes('://')) return null;
	var addressFirst = text.match(/^(\[[\da-f:.]+\]|[a-z\d.-]+):(\d{1,5}):([^:]+):(.+)$/i);
	var credentialsFirst = text.match(/^([^:@]+):(.+)@(\[[\da-f:.]+\]|[a-z\d.-]+):(\d{1,5})$/i);
	if (Boolean(addressFirst) === Boolean(credentialsFirst)) return null;
	var match = addressFirst || credentialsFirst;
	var host = match[addressFirst ? 1 : 3];
	var port = Number(match[addressFirst ? 2 : 4]);
	if (port < 1 || port > 65535) return null;
	try {
		var canonical = new URL('http://' + host).hostname;
		if (!host.startsWith('[') && canonical !== host.toLowerCase()) return null;
		return {host:canonical, port:port, user:match[addressFirst ? 3 : 1], password:match[addressFirst ? 4 : 2]};
	} catch (error) { return null; }
}

return baseclass.extend({
	isRawProxy:function(value) { return Boolean(proxyCredentials(value)); },
	proxyLink:function(value, protocol) {
		var proxy = proxyCredentials(value);
		if (!proxy || (protocol !== 'socks5' && protocol !== 'http')) return null;
		return protocol + '://' + encodeURIComponent(proxy.user) + ':' + encodeURIComponent(proxy.password) + '@' + proxy.host + ':' + proxy.port;
	},
	uploadBackup:function(confirm) {
		var upload=slot();
		return ui.uploadFile(upload.path).then(confirm).then(function(accepted) {
			if (accepted) return fs.exec_direct('/usr/libexec/resproxy-backup',['import',upload.token],'json').catch(function(error) {
				if (error instanceof SyntaxError) throw inputError(_('Could not open the backup.'));
				throw error;
			});
			return null;
		}).finally(function() { return fs.remove(upload.path).catch(function() {}); });
	},
	text:function(value) {
		if (!value || new TextEncoder().encode(value).length > 8 * 1024 * 1024)
			return Promise.reject(inputError(_('Enter a supported connection profile within 8 MiB.')));
		if (proxyCredentials(value)) return Promise.reject(inputError(_('Choose the proxy protocol: SOCKS5 or HTTP.')));
		var upload = slot();
		return writeUpload(upload.path, value, 384).then(function() { return consume(upload); });
	},
	file:function() {
		var upload = slot();
		return ui.uploadFile(upload.path).then(function() { return consume(upload); });
	}
});
