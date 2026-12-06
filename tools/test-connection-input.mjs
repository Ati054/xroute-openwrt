import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const code = await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/connection_input.js', import.meta.url), 'utf8');
const writes = [], commands = [], uploaded = [], backupActions = [];
let reply = {code:0, stdout:JSON.stringify({ref:'a'.repeat(64), nodes:1})};
let backupError;
const rpc = {declare:options=>{
 assert.deepEqual(options.params, ['path','data','mode']);
 return async (...args)=>writes.push(args);
}};
const fs = {
 exec:async (...args)=>{commands.push(args);return reply;},
 exec_direct:async (...args)=>{backupActions.push(['import',...args]);if(backupError)throw backupError;return {main:{}};},
 remove:async path=>{backupActions.push(['remove',path]);},
};
let uploadError;
const ui = {uploadFile:async path=>{uploaded.push(path); if (uploadError) throw uploadError;}};
const input = new Function('baseclass','fs','ui','rpc','_',code)({extend:value=>value},fs,ui,rpc,value=>value);
assert.equal(input.proxyLink('203.0.113.30:1080:alice:p@ss:#/?','socks5'), 'socks5://alice:p%40ss%3A%23%2F%3F@203.0.113.30:1080');
assert.equal(input.proxyLink('alice:p%ss@[2001:db8::2]:8080','http'), 'http://alice:p%25ss@[2001:db8::2]:8080');
assert.equal(input.proxyLink('alice:pass@proxy.example.test:3128','wireguard'), null);
for (const invalid of ['proxy.example.test:65536:alice:pass','alice:pass@127.1:80','alice:pass@host.example:0','alice:pass@host.example:90\nsecond:line','socks5://alice:pass@host.example:90'])
 assert.equal(input.isRawProxy(invalid), false, 'Malformed or standard links must stay in the existing input path');
await assert.rejects(input.text('alice:PRIVATE@proxy.example.test:3128'), error=>error.name==='ConnectionInputError' && !error.message.includes('PRIVATE'));
assert.equal(writes.length,0);
const secret = 'https://user:PRIVATE@proxy.example.test:443#DE';
assert.equal((await input.text(secret)).ref, 'a'.repeat(64));
assert.equal(writes[0][1], secret);
assert.equal(writes[0][2], 0o600);
assert.match(writes[0][0], /^\/tmp\/xroute-input-[a-f0-9]{32}$/);
assert.equal(commands[0][0], '/usr/libexec/resproxy-input');
assert.equal(commands[0][1][0], writes[0][0].slice('/tmp/xroute-input-'.length));
assert.ok(!JSON.stringify(commands).includes('PRIVATE'));
await input.file();
assert.equal(commands[1][1][0], uploaded[0].slice('/tmp/xroute-input-'.length));
assert.notEqual(commands[0][1][0], commands[1][1][0]);
reply = {code:0, stdout:JSON.stringify({ref:'a'.repeat(64), nodes:126, skipped:5})};
assert.equal((await input.file()).skipped, 5);
for (const bad of [{code:1,stderr:'PRIVATE'},{code:0,stdout:'PRIVATE'},{code:0,stdout:JSON.stringify({ref:'../PRIVATE',nodes:1})},
 {code:0,stdout:JSON.stringify({ref:'a'.repeat(64),nodes:1,skipped:-1})}]) {
 reply=bad;
 await assert.rejects(input.text(secret), error=>!error.message.includes('PRIVATE'));
}
const before=writes.length;
await assert.rejects(input.text(''));
await assert.rejects(input.text('я'.repeat(4*1024*1024+1)));
assert.equal(writes.length,before);
assert.equal(await input.uploadBackup(async ()=>false), null);
assert.deepEqual(backupActions.splice(0), [['remove',uploaded.at(-1)]]);
assert.deepEqual(await input.uploadBackup(async ()=>true), {main:{}});
assert.deepEqual(backupActions.splice(0), [
 ['import','/usr/libexec/resproxy-backup',['import',uploaded.at(-1).slice('/tmp/xroute-input-'.length)],'json'],
 ['remove',uploaded.at(-1)],
]);
uploadError=new Error('lost upload response');
await assert.rejects(input.uploadBackup(async ()=>{throw Error('confirmation must not run');}), uploadError);
assert.deepEqual(backupActions.splice(0), [['remove',uploaded.at(-1)]]);
uploadError=undefined;
backupError=new SyntaxError('Unexpected end of JSON input');
await assert.rejects(input.uploadBackup(async ()=>true), {name:'ConnectionInputError', message:'Could not open the backup.'});
assert.deepEqual(backupActions.at(-1), ['remove',uploaded.at(-1)]);
console.log('PRIVATE_CONNECTION_INPUT_TEXT_FILE_AND_ERROR_BOUNDARIES_PASS');
