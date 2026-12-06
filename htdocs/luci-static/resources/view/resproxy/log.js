'use strict';
'require view.resproxy.appearance as sbgTheme';
'require view.resproxy.page as Page';
'require fs';
'require ui';
'require view.resproxy.safe_dom as safeDOM';
'require view.resproxy.unicode_text as unicodeText';

var E = safeDOM.create;

function readLog(kind, lines) {
	return fs.exec('/usr/libexec/resproxy-log', [kind, lines]).then(function(result) {
		if (result.code !== 0)
			throw new Error(result.stderr || _('Unable to read the journal.'));
		return result.stdout || _('No matching events.');
	});
}

function logEntry(line) {
	var parts=line.match(/^(\S+ \S+ +\d+ \d\d:\d\d:\d\d \d{4}) \w+\.(\w+) (.*)$/);
	if (!parts) return E('div',{'class':'sbg-log-entry'},line);
	var level=({err:'ERR',crit:'ERR',alert:'ERR',emerg:'ERR',warn:'WARN',warning:'WARN',info:'INFO',notice:'INFO',debug:'DEBUG'})[parts[2]] || parts[2].toUpperCase();
	var message=parts[3], detail;
	var xrayLevel=message.match(/\[(Info|Debug|Warning|Error)\]/);
	if (/\bresproxyd\[\d+\]:/.test(message)) {
		if (xrayLevel) level=({Info:'INFO',Debug:'DEBUG',Warning:'WARN',Error:'ERR'})[xrayLevel[1]];
		else if (/\bagent: URLTest planning requested=/.test(message)) level='INFO';
		else if (/\bresproxy: (configuration applied without restarting Xray|subscription settings applied without restarting Xray|URLTest planning requested=|activated connection graph with \d+ nodes|subscription \S+ refresh completed;)/.test(message))
			level='INFO';
	}
	var event=message.match(/\bagent: route-health (\{.*\})$/);
	if (event) {
		try {
			var record=JSON.parse(event[1]);
			var label=({switch:_('Node switched'),'probe-failed':_('Node check failed'),'probe-recovered':_('Node recovered'),
				'probe-suppressed':_('Node check suppressed'),'health-evidence-reset':_('Node check history reset')})[record.event];
			if (label) {
				level=record.event==='probe-failed' ? 'WARN' : 'INFO';
				message=[label,record.policy,record.reason || record.failure].filter(Boolean).join(' · ');
				detail=E('details',{},[E('summary',{},_('Details')),E('pre',{},line)]);
			}
		} catch (error) { /* Display the unrecognized entry as received. */ }
	}
	return E('div',{'class':'sbg-log-entry'},[
		E('time',{},parts[1]), E('span',{'class':'sbg-log-level','data-level':level},level),
		E('div',{},[message,detail])
	]);
}

return Page.create({
	render: function() {
		var kind = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Journal category') }, [
			E('option', { 'value': 'events' }, _('Proxy events')),
			E('option', { 'value': 'errors' }, _('Errors and warnings')),
			E('option', { 'value': 'xray' }, _('Xray messages')),
			E('option', { 'value': 'all' }, _('System journal'))
		]);
		var count = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Maximum lines') }, [
			E('option', { 'value': '50' }, '50'),
			E('option', { 'value': '200', 'selected': 'selected' }, '200'),
			E('option', { 'value': '500' }, '500')
		]);
		var search = E('input', {
			'class': 'cbi-input-text', 'type': 'search', 'placeholder': _('Find in loaded lines'),
			'aria-label': _('Find in loaded lines')
		});
		var output = E('div', {
			'class': 'cbi-section sbg-log-output',
			'aria-label': _('Journal output')
		});
		var loaded = '';
		var request = 0, loading = false;
		function filter() {
			if (loading) return;
			var query = unicodeText.fold(search.value);
			var rows=document.createDocumentFragment();
			loaded.split('\n').forEach(function(line) {
				if (line && (!query || unicodeText.fold(line).includes(query))) rows.appendChild(logEntry(line));
			});
			if (!rows.childNodes.length) rows.appendChild(E('p',{},_('No matching events.')));
			output.replaceChildren(rows);
		}
		function refresh() {
			var current = ++request;
			loading = true;
			loaded = '';
			output.setAttribute('aria-busy', 'true');
			output.textContent = _('Loading…');
			return readLog(kind.value, count.value).then(function(text) {
				if (current !== request) return;
				loaded = text;
				loading = false;
				filter();
			}).catch(function(error) {
				if (current !== request) return;
				loaded = _('Unable to read the journal.');
				output.textContent = loaded;
				ui.addNotification(null, E('p', {}, String(error)));
			}).finally(function() {
				if (current === request) {
					loading = false;
					output.removeAttribute('aria-busy');
				}
			});
		}
		kind.addEventListener('change', refresh);
		count.addEventListener('change', refresh);
		search.addEventListener('input', filter);
		var button = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'type': 'button',
			'click': refresh
		}, _('Refresh'));
		var download = E('button',{'type':'button','class':'cbi-button',click:function() {
			if (!loaded || loading) return;
			var url=URL.createObjectURL(new Blob([loaded],{type:'text/plain;charset=utf-8'}));
			var link=E('a',{href:url,download:'xroute-log.txt'});
			document.body.appendChild(link); link.click(); link.remove();
			setTimeout(function() { URL.revokeObjectURL(url); },1000);
		}},_('Download journal'));
		refresh();
		return sbgTheme.decorate(E('div', {}, [
			E('h2', {}, _('Journal')),
			E('section', { 'class': 'xroute-panel' }, [
				E('div', { 'class': 'sbg-log-toolbar' }, [E('label',{},[_('Journal category'),kind]),
					E('label',{},[_('Maximum lines'),count]),search,button,download]),
				output
			])
		]), 'log');
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
