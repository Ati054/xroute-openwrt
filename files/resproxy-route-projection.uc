import { cursor } from 'uci';
import { popen, readfile } from 'fs';

const sourceTypes = ['subscription', 'cascade', 'system_vpn'];

function independentControls(key) {
	return key == 'enabled' || key == 'route_enabled' || substr(key, 0, 4) == 'dns_';
}

function independentMain(key) {
	return independentControls(key) || key == 'provider_name' || key == 'subscription_url';
}

function project(values) {
	let route = [], other = [], sources = [], configuredSubscriptions = false;
	for (let id in sort(keys(values), (a, b) => values[a]['.index'] - values[b]['.index'])) {
		let section = values[id];
		let kind = section['.type'];
		let source = index(sourceTypes, kind) >= 0;
		let routed = [], independent = [];
		for (let key in sort(keys(section))) {
			if (substr(key, 0, 1) == '.')
				continue;
			let separate = source || (id == 'main' && independentMain(key));
			push(separate ? independent : routed, [key, section[key]]);
		}
		if (source) {
			push(sources, b64enc(sprintf('%J', [kind, section.id || id])));
			configuredSubscriptions ||= kind == 'subscription';
		} else
			push(route, [id, kind, routed]);
		if (source || id == 'main')
			push(other, [id, kind, independent]);
	}
	if (!configuredSubscriptions && values.main.subscription_url)
		push(sources, b64enc(sprintf('%J', ['subscription', values.main.provider_id || 'primary'])));
	return [route, other, sources];
}

function words(value) {
	return type(value) == 'array' ? value : value ? split(trim(value), /\s+/) : [];
}

function validRuleRefs(values) {
	let known = {};
	for (let key in keys(values)) {
		let section = values[key];
		if (section['.type'] == 'rule' && section.id)
			known[trim(section.id)] = true;
	}
	for (let key in keys(values)) {
		let section = values[key];
		if (section['.type'] != 'policy')
			continue;
		// rpcd returns UCI lists as arrays. The daemon reads the same
		// elements as whitespace-separated words.
		let refs = words(join(' ', words(section.rule_refs)));
		if (!length(refs) && index(['selected', 'except'], trim(section.routing_mode || '')) >= 0)
			refs = words(join(' ', words(section.rules)));
		let seen = {};
		for (let ref in refs) {
			let id = split(ref, '@')[0];
			if (!known[id] || seen[id])
				return false;
			seen[id] = true;
		}
	}
	return true;
}

function selector(section) {
	return {
		order: words(section.selection_order),
		filter: {
			subscription: section.selection_source || '',
			countries: words(section.selection_countries),
			protocols: words(section.selection_protocols),
			include: trim(section.selection_include || ''),
			exclude: trim(section.selection_exclude || '')
		}
	};
}

function removedSourceUsed(committed, staged, previous, current) {
	let removedSubscriptions = {}, removedPaths = {}, survivingSubscriptions = [];
	for (let identity in current) {
		let source = json(b64dec(identity));
		if (source[0] == 'subscription')
			push(survivingSubscriptions, source[1]);
	}
	for (let identity in split(previous, ' ')) {
		if (!identity || index(current, identity) >= 0)
			continue;
		let source = json(b64dec(identity));
		if (source[0] == 'subscription')
			removedSubscriptions[source[1]] = true;
		else
			removedPaths[source[1]] = true;
	}
	let removed = keys(removedSubscriptions);
	if (!length(removed) && !length(keys(removedPaths)))
		return false;
	function removedConnection(path) {
		return substr(path, 0, 13) == 'subscription:' ?
			removedSubscriptions[substr(path, 13)] : removedPaths[path];
	}
	let packagePath = staged.main.package_policy || '';
	if (substr(packagePath, 0, 5) == 'path:' && removedConnection(substr(packagePath, 5)))
		return true;
	let selectors = [], subscriptionSelectors = [];
	for (let id in keys(staged)) {
		let section = staged[id];
		if (index(['policy', 'pool'], section['.type']) < 0)
			continue;
		if (removedSubscriptions[section.selection_source || ''] || removedPaths[section.connection_target || ''] ||
			removedConnection(section.backup_connection || ''))
			return true;
		if (!length(removed) || section.connection_target ||
			(section.selection_source && section.selection_source != '*'))
			continue;
		let selection = selector(section), before = committed[id];
		for (let token in selection.order) {
			if (substr(token, 0, 13) != 'subscription:')
				continue;
			let source = substr(token, 13);
			if (removedSubscriptions[source])
				return true;
			if (index(source, '%') >= 0)
				push(subscriptionSelectors, token);
		}
		// A node choice already in the committed route did not come from this
		// draft. A name or rule edit can be preserved without rechecking it.
		if ((length(selection.order) || length(selection.filter.countries) ||
			length(selection.filter.protocols) || selection.filter.include || selection.filter.exclude) &&
			(!before || before.connection_target || sprintf('%J', selector(before)) != sprintf('%J', selection)))
			push(selectors, selection);
	}
	if (!length(selectors) && !length(subscriptionSelectors))
		return false;
	// The controller reads one acknowledged catalog snapshot and uses its
	// existing selector matcher. This works without the optional picker cache.
	let child = popen('/usr/bin/resproxyd route-draft-check-sources', 'w');
	if (!child)
		return true;
	let body = sprintf('%J', { removed, surviving: survivingSubscriptions, selectors, subscription_selectors: subscriptionSelectors });
	let written = child.write(body), status = child.close();
	return written != length(body) || status != 0;
}

// Loading an absolute path reads the file without the global UCI delta path.
let committed = cursor().get_all(ARGV[0]);
if (type(committed) != 'object' || !committed.main)
	exit(1);

if (ARGV[1] == 'route-apply') {
	let staged = json(readfile('/dev/stdin'))?.values;
	if (type(staged) != 'object' || staged.main?.route_apply_id != ARGV[2])
		exit(1);
	exit(validRuleRefs(staged) ? 0 : 2);
}

if (ARGV[1] == 'source' || ARGV[1] == 'source-check') {
	// Overview and DNS edits are independent of source changes. Source edits
	// can remove route references, so route edits still require review.
	if (ARGV[1] == 'source-check') {
		let staged = json(readfile('/dev/stdin'))?.values;
		if (type(staged) != 'object' || !staged.main)
			exit(2);
		for (let option in [ ...keys(staged.main), ...keys(committed.main) ])
			if (independentControls(option) && sprintf('%J', staged.main[option]) != sprintf('%J', committed.main[option]))
				exit(2);
	}
	for (let option in keys(committed.main))
		if (independentControls(option))
			delete committed.main[option];
	let scope = [];
	for (let id in sort(keys(committed), (a, b) => committed[a]['.index'] - committed[b]['.index']))
		push(scope, [id, map(sort(keys(committed[id])), (key) => [key, committed[id][key]])]);
	printf('%J\n', scope);
	exit(0);
}

let state = project(committed);
if (ARGV[1] == 'check') {
	let staged = json(readfile('/dev/stdin'))?.values;
	if (type(staged) != 'object' || !staged.main || sprintf('%J', project(staged)[1]) != sprintf('%J', state[1]) ||
		removedSourceUsed(committed, staged, ARGV[2] || '', state[2]))
		exit(2);
}
printf('%s\n%J\n', join(' ', state[2]), state[0]);
