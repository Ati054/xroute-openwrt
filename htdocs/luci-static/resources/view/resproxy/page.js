'use strict';
'require baseclass';
'require view';
'require poll';

var Page = view.extend({
	__init__: function() {
		this.lifecycle = new AbortController();
		this.cleanup = [];
	},

	onLeave: function(cleanup) { this.cleanup.push(cleanup); },

	listen: function(target, event, handler, options) {
		target.addEventListener(event, handler, Object.assign({signal:this.lifecycle.signal}, options));
	},

	watch: function(task, interval, immediate) {
		var signal = this.lifecycle.signal;
		if (signal.aborted) return;
		var flight, called=false;
		function refresh() {
			if (signal.aborted) return Promise.resolve();
			called = true;
			if (!flight) flight=Promise.resolve().then(function() {
				if (!signal.aborted) return task();
			}).finally(function() { flight=null; });
			return flight;
		}
		poll.add(refresh, interval);
		this.onLeave(function() { poll.remove(refresh); });
		if (immediate) setTimeout(function() { if (!called) refresh(); }, 0);
	},

	dispose: function() {
		this.lifecycle.abort();
		this.cleanup.splice(0).reverse().forEach(function(cleanup) {
			try { cleanup(); } catch (error) { console.warn(error); }
		});
	}
});

return baseclass.extend({
	create: function(methods) { return Page.extend(methods); }
});
