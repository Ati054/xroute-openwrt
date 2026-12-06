'use strict';
'require baseclass';
'require ui';

function open(title, content, className, trigger, cancel) {
	var dialog = ui.showModal(title, content, 'sbg-setup-dialog', className);
	var heading = dialog.querySelector(':scope > h4');
	var dismiss = dialog.querySelector(':scope > .sbg-setup-close');
	if (heading && dismiss) {
		heading.classList.add('sbg-setup-title');
		heading.appendChild(dismiss);
	}
	var language = document.documentElement.lang;
	var direction = trigger?.closest('.sbg-app-page[dir], .xroute-shell[dir]')?.dir ||
		(/^(ar|fa|he|ur)([-_]|$)/i.test(language) ? 'rtl' : 'ltr');
	dialog.dir = direction;
	document.addEventListener('keydown', handleEscape, true);

	function handleEscape(event) {
		if (event.key !== 'Escape' || event.isComposing ||
			!document.body.classList.contains('modal-overlay-active') || !dialog.contains(cancel)) return;
		event.preventDefault();
		event.stopPropagation();
		cancel.click();
	}

	return function close() {
		document.removeEventListener('keydown', handleEscape, true);
		dialog.removeAttribute('dir');
		ui.hideModal();
		trigger?.focus({preventScroll:true});
	};
}

return baseclass.extend({open:open});
