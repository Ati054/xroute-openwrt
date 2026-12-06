import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const code = await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/xdrive_setup.js', import.meta.url), 'utf8');
const {buildProfile, readRclone} = new Function('baseclass', 'safeDOM', '_', code)(
	{extend: value => value}, {}, value => value
);
const id = 'bcb54ce0-9b83-4483-9244-eab6447c8720';
const key = Buffer.alloc(32, 2).toString('base64url');
const encryption = 'mlkem768x25519plus.native.0rtt.' + key;
const drive = readRclone(`[cloud]
type = drive
client_id = fake-client
client_secret = fake-private-client
root_folder_id = folder-for-xdrive
token = {"access_token":"ignored-private-access","refresh_token":"fake-private-refresh"}
`);
const r2 = readRclone(`[cloud]
type = s3
provider = Cloudflare
access_key_id = fake-access
secret_access_key = fake-private-key
session_token = fake-private-session
endpoint = https://objects.test.invalid
force_path_style = true
`);
const webdav = readRclone(`[cloud]
type = webdav
vendor = nextcloud
url = https://nextcloud.test.invalid/remote.php/dav/files/fixture/
user = тест
pass = ignored-obscured-password
`);
assert.equal(webdav.password, '');
assert.equal(drive.refreshToken, 'fake-private-refresh');
assert.equal(r2.virtualHost, false);
const inputs = [
	{...drive, folder: 'https://drive.google.com/drive/folders/folder-for-xdrive?usp=sharing'},
	{...r2, bucket: 'xdrive', folder: 'servers/edge'},
	{...r2, provider: 'minio', region: 'us-east-1', endpoint: 'https://[2001:db8::1]:9443/api', bucket: 'xdrive', folder: 'servers/edge'},
	{...r2, provider: 'aws', region: 'eu-central-1', endpoint: '', virtualHost: true, bucket: 'xdrive', folder: 'servers/edge'},
	{...r2, provider: 's3', region: 'us-east-2', bucket: 'xdrive', folder: 'servers/edge'},
	{...webdav, folder: 'Настройки/Поток XDRIVE', password: 'fake-private-{folder}:пароль'},
	{provider: 'yandex', folder: 'servers/edge', username: 'fixture', password: 'fake-private-app'},
	{provider: 'webdav', endpoint: 'https://webdav.test.invalid/', folder: 'servers/edge', username: 'fixture', password: 'fake-private-app'}
].map(input => ({id, encryption, ...input}));
const configurations = inputs.map(input => JSON.parse(buildProfile(input)));
const settings = configurations.map(profile => profile.streamSettings.xdriveSettings);
assert.equal(settings[0].remoteFolder, 'folder-for-xdrive');
assert.equal(JSON.parse(buildProfile({...inputs[0],
	folder: 'https://drive.google.com/drive/u/0/folders/folder-for-xdrive?usp=sharing'
})).streamSettings.xdriveSettings.remoteFolder, 'folder-for-xdrive');
assert.throws(() => buildProfile({...inputs[0], folder: 'https://drive.google.com.invalid/drive/folders/folder-for-xdrive'}));
assert.equal(settings[0].secrets.length, 3);
assert.equal(settings[1].s3.region, 'auto');
assert.equal(settings[1].secrets[2], 'fake-private-session');
assert.equal(configurations[2].settings.address, '2001:db8::1');
assert.equal(configurations[2].settings.port, 9443);
assert.equal(configurations[2].mux.enabled, true);
assert.equal(settings[3].s3.endpoint, 'https://s3.eu-central-1.amazonaws.com/');
assert.equal(settings[3].s3.pathStyle, false);
assert.equal(settings[5].template.list.headers.Depth, '1');
assert.equal(decodeURIComponent(settings[5].remoteFolder), 'Настройки/Поток XDRIVE');
assert.equal(Buffer.from(settings[5].secrets[0], 'base64').toString(), 'тест:fake-private-{folder}:пароль');
assert.equal(settings[6].template.delete.url, 'https://webdav.yandex.ru/{folder}/{name}');
assert.ok(!JSON.stringify(configurations).includes('ignored-'));

for (const broken of [
	{...inputs[0], id: 'invalid'},
	{...inputs[0], encryption: 'none'},
	{...inputs[0], encryption: 'mlkem768x25519plus.native.0rtt.' + key + '.100-111-1111'},
	{...inputs[0], encryption: 'mlkem768x25519plus.native.0rtt.100-111-99999.' + key},
	{...inputs[0], folder: 'https://example.test/bad/'},
	{...inputs[0], clientSecret: ''},
	{...inputs[1], endpoint: 'https://fixture:fake-private@objects.test.invalid/'},
	{...inputs[1], endpoint: 'https://objects.test.invalid?'},
	{...inputs[1], folder: 'folder/../another'},
	{...inputs[1], accessKey: 'X Y'},
	{...inputs[2], virtualHost: true},
	{...inputs[3], bucket: 'with.dots'},
	{...inputs[5], endpoint: 'http://nextcloud.test.invalid/'},
	{...inputs[5], password: ''},
	{...inputs[5], username: 'invalid:identifier'},
	{...inputs[5], folder: 'x\\y'},
	{...inputs[5], provider: 'onedrive'},
	{...inputs[5], provider: '__proto__'},
]) assert.throws(() => buildProfile(broken), error => !error.message.includes('fake-private'));
for (const broken of [
	'',
	'[first]\ntype = drive\n[second]\ntype = s3',
	'[section]\ntype = drive\nCLIENT_ID = duplicate\nclient_id = duplicate',
	'[section]\ntype = drive\nclient_id = fake\nclient_secret = fake-private\ntoken = {"access_token":"fake-private"}',
	'[section]\ntype = s3\nenv_auth = true',
	'[section]\ntype = s3\nforce_path_style = not-a-boolean',
	'[section]\ntype = webdav\nbearer_token_command = /not-a-command',
	'[section]\ntype = webdav\nvendor = sharepoint',
	'[section]\ntype = onedrive'
]) assert.throws(() => readRclone(broken), error => !error.message.includes('fake-private'));

async function checkModal() {
	var dialog, closed = 0, focused = false;
	function create(tag, attrs, children) {
		return {
			tag, attrs, children, type: attrs.type,
			value: tag === 'select' ? children[0].attrs.value : '',
			textContent: typeof children === 'string' ? children : '',
			hidden: Object.hasOwn(attrs, 'hidden'),
			addEventListener(name, fn) { this[name] = fn; },
			click() { if (!this.disabled) return this.attrs.click?.(); },
			focus() { this.focused = true; },
			replaceChildren(...items) { this.children = items; this.value = items[0]?.attrs.value ?? ''; }
		};
	}
	const {open} = new Function('baseclass', 'safeDOM', 'wizardDialog', '_', code)(
		{extend: value => value}, {create}, {
			open(_, nodes, className, trigger) {
				assert.equal(className, 'sbg-xdrive-dialog');
				dialog = nodes;
				return () => { closed++; trigger.focus(); };
			}
		}, value => value
	);
	function find(test, subtree = dialog) {
		for (const node of Array.isArray(subtree) ? subtree : [subtree]) {
			if (!node || typeof node !== 'object') continue;
			if (test(node)) return node;
			const child = node.children != null && find(test, node.children);
			if (child) return child;
		}
	}
	function control(label) {
		return find(node => node.tag === 'label' && node.children[0].textContent === label).children[1].children;
	}
	function button(label) {
		return find(node => node.tag === 'button' && node.textContent === label);
	}
	var ready, handled = 0;
	open({focus() { focused = true; }}, (profile, label) => {
		handled++;
		assert.equal(label, 'XDRIVE · Nextcloud (WebDAV)');
		assert.equal(JSON.parse(profile).streamSettings.xdriveSettings.service, 'template');
		return new Promise(resolve => { ready = resolve; });
	});
	const importBox = find(node => node.tag === 'textarea');
	importBox.value = '[unsupported]\ntype = yandex\n[nextcloud]\ntype = webdav\nvendor = nextcloud\nurl = https://cloud.test.invalid/dav/\nuser = fixture\npass = obscured';
	button('Fill from rclone.conf').attrs.click();
	const sectionChoice = find(node => node.tag === 'select' && node.attrs['aria-label'] === 'Choose a section from rclone.conf.');
	assert.equal(sectionChoice.hidden, false);
	assert.deepEqual(sectionChoice.children.map(node => node.attrs.value), ['', 'unsupported', 'nextcloud']);
	sectionChoice.value = 'unsupported';
	button('Fill from rclone.conf').attrs.click();
	assert.match(find(node => node.attrs.role === 'alert').textContent, /application password/);
	sectionChoice.value = 'nextcloud';
	button('Fill from rclone.conf').attrs.click();
	assert.equal(importBox.value, '');
	assert.equal(control('WebDAV username').value, 'fixture');
	assert.equal(control('WebDAV application password').value, '');
	control('VLESS UUID').value = id;
	control('VLESS client encryption').value = encryption;
	control('Folder or object prefix').value = 'xdrive';
	control('WebDAV application password').value = 'fake-private-with-{folder}';
	const action = button('Use connection');
	const dismiss = find(node => node.tag === 'button' && node.attrs['aria-label'] === 'Close');
	const adding = action.attrs.click();
	assert.equal(action.disabled, true);
	assert.equal(button('Cancel').disabled, true);
	assert.equal(dismiss.disabled, true);
	dismiss.click();
	assert.equal(closed, 0);
	assert.equal(action.attrs.click(), undefined);
	await Promise.resolve();
	assert.equal(handled, 1);
	ready();
	await adding;
	assert.equal(control('WebDAV application password').value, '');
	assert.equal(control('VLESS client encryption').value, '');
	assert.ok(focused && closed === 1);
	open({focus() { focused=true; }}, () => { throw Error('Closing the wizard created a source'); });
	control('VLESS client encryption').value=encryption;
	find(node => node.tag === 'button' && node.attrs['aria-label'] === 'Close').click();
	assert.equal(closed, 2);
	assert.equal(control('VLESS client encryption').value, '');
}

if (process.argv[2] === '--fixtures') process.stdout.write(JSON.stringify(configurations));
else {
	await checkModal();
	console.log('XDRIVE_SETUP_PROVIDER_MODAL_AND_RCLONE_BOUNDARIES_PASS');
}
