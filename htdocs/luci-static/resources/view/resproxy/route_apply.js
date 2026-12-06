'use strict';
'require baseclass';
'require fs';

var helper='/usr/libexec/resproxy-route-apply';
var rollbackSeconds=150;
var verificationMillis=125000;
var ownershipMillis=12000;
var rollbackReserveMillis=5000;

function status(id,operation) {
	return fs.exec_direct(helper,id ? [operation || 'status',id] : ['status'],'json').then(function(reply) {
		if (!reply || !['pending','applied','disabled','superseded','failed'].includes(reply.status) ||
		    (id && reply.id!==id)) throw new Error('Invalid route receipt');
		return reply.status;
	});
}

function watchRoute(id) {
	var verifyAt=performance.now()+8000;
	return function() {
		if (performance.now()<verifyAt) return status(id,'poll');
		// Recover if a wake-up signal is missing or this revision was
		// superseded. Repeat sooner once the normal wake-up window has passed.
		verifyAt=performance.now()+1500;
		return status(id);
	};
}

function queue(id) {
	// A missing reply may hide a worker that already started. The matching
	// status is authoritative for both successful and failed requests.
	return fs.exec_direct(helper,id ? ['queue',id] : ['queue']).catch(function() {});
}

function readBefore(deadline,id,read) {
	var remaining=deadline-performance.now();
	if (remaining<=0) return Promise.resolve(null);
	var timer;
	read ||= status;
	return Promise.race([
		read(id).catch(function() { return null; }),
		new Promise(function(resolve) { timer=setTimeout(resolve,remaining,null); })
	]).finally(function() { clearTimeout(timer); });
}

async function waitForReceipt(deadline,id,read) {
	while (performance.now()<deadline) {
		var nextPoll=performance.now()+750;
		var result=await readBefore(deadline,id,read);
		if (result && result!=='pending') return result;
		var now=performance.now();
		var remaining=Math.min(deadline,id ? nextPoll : now+750)-now;
		if (remaining>0) await new Promise(function(resolve) { setTimeout(resolve,remaining); });
	}
	return 'pending';
}

function newID() {
	return Array.from(crypto.getRandomValues(new Uint8Array(16)),function(byte) {
		return byte.toString(16).padStart(2,'0');
	}).join('');
}

function uncertain() {
	return new Error(_('Could not confirm the route settings. Reopen XRoute and check them.'));
}

async function attemptApply(data, changes) {
	if (!changes.resproxy?.length) {
		var existing=await readBefore(performance.now()+4000);
		if (!existing) throw uncertain();
		if (existing==='applied' || existing==='disabled') return 'unchanged';
	}

	var id=newID();
	data.set('resproxy','main','route_apply_id',id);
	await data.save();

	var started=performance.now();
	var deadline=started+verificationMillis;
	var rollbackDeadline=started+rollbackSeconds*1000;
	var result, disposition, confirming=false;
	try {
		disposition=await data.applySources(id);
		if (!['conflict','busy','invalid-rules'].includes(disposition)) {
			void queue(id);
			result=await waitForReceipt(deadline,id,watchRoute(id));
			if (result==='applied' || result==='disabled') {
				confirming=true;
				await data.confirmSources(id);
				return result;
			}
		}
	} catch (error) {
		if (error?.name==='SourceSessionExpired' && !confirming) throw error;
		// rpcd may have performed Apply or Confirm before their replies were
		// lost. Check ownership below before asking for an explicit rollback.
	}
	if (disposition==='conflict')
		throw new Error(_('Route settings changed in another tab. Review your draft and reset it before applying again.'));
	if (disposition==='busy')
		throw new Error(_('OpenWrt is applying other settings. Wait and try again.'));
	if (disposition==='invalid-rules')
		throw new Error(_('Could not save route settings.'));

	// Only roll back an active snapshot carrying this exact request ID.
	// rpcd also requires the same session that started its transaction.
	if (result==='superseded') throw uncertain();
	var rollbackBy=rollbackDeadline-rollbackReserveMillis;
	// A matching failure receipt already proves ownership. An extra CGI
	// request can consume the time still available to send the rollback.
	var owned=result==='failed' ? result :
		await readBefore(Math.min(rollbackBy,performance.now()+ownershipMillis),id);
	if (!owned || owned==='superseded' || performance.now()>=rollbackBy) throw uncertain();
	try {
		await data.rollbackSources(id);
	} catch (_) {
		if (confirming) throw uncertain();
		throw new Error(_('Could not confirm that the previous route settings were restored.'));
	}
	// rpcd restores rejected values to this session's draft. Keep that
	// draft available and use the newly restored committed config here.
	// Let the server clear any terminal failure from an earlier attempt at
	// the same restored revision before starting to poll the new attempt.
	await readBefore(performance.now()+5000,null,queue);
	var restored=await waitForReceipt(performance.now()+verificationMillis,null,data.routeRestoreStatus);
	if (restored!=='applied' && restored!=='disabled')
		throw new Error(_('Could not confirm that the previous route settings were restored.'));
	throw new Error(_('Could not apply route settings. Previous settings restored. Your edits are still available.'));
}

async function apply(data, changes) {
	data.routeApplying=true;
	try {
		return await attemptApply(data, changes ?? await data.changes());
	} finally {
		data.routeApplying=false;
	}
}

return baseclass.extend({apply:apply});
