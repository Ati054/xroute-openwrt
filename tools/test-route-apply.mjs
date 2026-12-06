import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';

const source=await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/route_apply.js',import.meta.url),'utf8');
const sessionsSource=await readFile(new URL('../htdocs/luci-static/resources/view/resproxy/source_session.js',import.meta.url),'utf8');
const createModule=new Function('baseclass','fs','_','performance','setTimeout',source);
const draft=[['set','clients','name','Renamed route']];
const primary={'resproxy':draft};
const fail=message=>{throw new Error(message);};

function fixture({
    changeSets=[primary],
    stages=['applied'],
    current='applied',
    restored='applied',
    queueError=false,
    applyError=false,
    confirmError=false,
    conflicting=false,
    invalidRules=false,
    rollbackError=false
}={}) {
    const calls=[];
    const timers=[];
    let id,restoring=false,elapsedOffset=0;
    const uci={
        changes:async()=>{
            calls.push('changes');
            return changeSets.length ? changeSets.shift() : primary;
        },
        set:(pkg,section,key,value)=>{
            assert.deepEqual([pkg,section,key],['resproxy','main','route_apply_id']);
            assert.match(value,/^[a-f0-9]{32}$/);
            id=value;
            calls.push('set');
        },
        save:async()=>{calls.push('save');},
        applySources:async requested=>{
            assert.equal(requested,id);
            assert.equal(uci.routeApplying,true);
            calls.push('apply');
            if(applyError)fail('Missing Apply response');
            if(invalidRules)return 'invalid-rules';
            return conflicting ? 'conflict' : 'ok';
        },
        confirmSources:async requested=>{
            assert.equal(requested,id);
            calls.push('confirm');
            if(confirmError)fail('Missing Confirm response');
        },
        rollbackSources:async requested=>{
            assert.equal(requested,id);
            calls.push('rollback');
            if(rollbackError)fail('Could not roll back');
            restoring=true;
        },
        routeRestoreStatus:async()=>{
            assert.equal(restoring,true);
            calls.push('restored');
            return restored;
        }
    };
    const fs={exec_direct:async(path,[action,requested],format)=>{
        assert.equal(path,'/usr/libexec/resproxy-route-apply');
        if(requested)assert.equal(requested,id);
        calls.push(action+(requested ? ':id' : ':current'));
        if(action==='queue') {
            if(!requested)assert.equal(restoring,true);
            if(queueError)fail('Missing Queue response');
            return 'queued';
        }
        assert.equal(format,'json');
        if(!requested)return {id:'',status:current};
        const stage=stages.length>1 ? stages.shift() : stages[0];
        if(stage==='wake-lost') {
            elapsedOffset+=8000;
            return {id,status:'pending'};
        }
        if(stage==='waited-pending') {
            elapsedOffset+=1500;
            return {id,status:'pending'};
        }
        if(stage==='wrong-id')return {id:'old-receipt',status:'applied'};
        if(stage==='no-reply')return new Promise(()=>{});
        if(stage==='slow-pending')await new Promise(resolve=>setTimeout(resolve,4100));
        if(stage==='late-failed') {
            elapsedOffset=146000;
            return {id,status:'failed'};
        }
        return {id,status:stage==='slow-pending' ? 'pending' : stage};
    }};
    const clock={now:()=>performance.now()+elapsedOffset};
    const module=createModule({extend:methods=>methods},fs,value=>value,clock,function(callback, delay, ...args) {
        timers.push(delay);
        return setTimeout(callback, delay, ...args);
    });
    return {calls,timers,apply:()=>module.apply(uci),data:uci};
}

test('route receipt precedes confirmed checked UCI apply',async()=>{
    const {calls,apply}=fixture({stages:['wrong-id','pending','applied'],queueError:true});
    assert.equal(await apply(),'applied');
    assert.deepEqual(calls,['changes','set','save','apply','queue:id','poll:id','poll:id','poll:id','confirm']);
});

test('a missing wake-up signal falls back to exact status',async()=>{
    const {calls,apply}=fixture({stages:['wake-lost','applied']});
    assert.equal(await apply(),'applied');
    assert.deepEqual(calls.slice(-3),['poll:id','status:id','confirm']);
});

test('a pending fallback receipt does not incur another full wake-up window',async()=>{
    const {calls,apply}=fixture({stages:['wake-lost','pending','waited-pending','applied']});
    assert.equal(await apply(),'applied');
    assert.deepEqual(calls.slice(-5),['poll:id','status:id','poll:id','status:id','confirm']);
});

test('a poll that already waited starts the next check without another delay',async()=>{
    const {calls,timers,apply}=fixture({stages:['waited-pending','applied']});
    assert.equal(await apply(),'applied');
    assert.deepEqual(calls.slice(-3),['poll:id','poll:id','confirm']);
    assert.ok(timers.every(delay=>delay>1000), 'the browser added a short sleep after a server wait');
});

test('failed runtime rolls back first and verifies the previous committed route',async()=>{
    const {calls,apply}=fixture({stages:['failed','no-reply']});
    await assert.rejects(apply(),/Previous settings restored/);
    assert.deepEqual(calls,['changes','set','save','apply','queue:id','poll:id','rollback','queue:current','restored']);
    assert.deepEqual(draft,[['set','clients','name','Renamed route']]);
});

test('failed or superseded restoration stops polling without reporting success',async()=>{
    for (const restored of ['failed','superseded']) {
        const {calls,apply,data}=fixture({stages:['failed'],restored});
        await assert.rejects(apply(),/Could not confirm that the previous route settings were restored/);
        assert.deepEqual(calls.slice(-3),['rollback','queue:current','restored']);
        assert.equal(data.routeApplying,false);
    }
});

test('superseded and late receipts cannot cause rollback',async()=>{
    for(const stage of ['superseded','late-failed']) {
        const {calls,apply}=fixture({stages:[stage,'applied']});
        await assert.rejects(apply(),/Could not confirm the route settings/);
        assert.deepEqual(calls.slice(-3),['apply','queue:id','poll:id']);
    }
});

test('lost Apply reply only triggers rollback when the exact proposed nonce is active',async()=>{
    const owned=fixture({applyError:true,stages:['slow-pending']});
    await assert.rejects(owned.apply(),/Previous settings restored/);
    assert.deepEqual(owned.calls.slice(-4),['status:id','rollback','queue:current','restored']);
    const other=fixture({applyError:true,stages:['superseded']});
    await assert.rejects(other.apply(),/Could not confirm the route settings/);
    assert.deepEqual(other.calls.slice(-2),['apply','status:id']);
});

test('lost Confirm reply with an uncertain rollback cannot produce a success',async()=>{
    const {calls,apply}=fixture({confirmError:true,rollbackError:true});
    await assert.rejects(apply(),/Could not confirm the route settings/);
    assert.deepEqual(calls.slice(-3),['confirm','status:id','rollback']);
});

test('a stale private draft exits without polling or rolling back the current route',async()=>{
    const {calls,apply,data}=fixture({conflicting:true});
    await assert.rejects(apply(),/Route settings changed in another tab/);
    assert.deepEqual(calls,['changes','set','save','apply']);
    assert.equal(data.routeApplying,false);
});

test('dangling rule rejection retains the private draft and leaves the runtime alone',async()=>{
    const {calls,apply,data}=fixture({invalidRules:true});
    await assert.rejects(apply(),/Could not save route settings/);
    assert.deepEqual(calls,['changes','set','save','apply']);
    assert.equal(data.routeApplying,false);
});

test('no change, disabled routing and retry have separate results',async()=>{
    const unchanged=fixture({changeSets:[{}]});
    assert.equal(await unchanged.apply(),'unchanged');
    assert.deepEqual(unchanged.calls,['changes','status:current']);
    const disabled=fixture({stages:['disabled']});
    assert.equal(await disabled.apply(),'disabled');
    assert.equal(disabled.calls.at(-1),'confirm');
    const retry=fixture({changeSets:[{},primary],current:'pending'});
    assert.equal(await retry.apply(),'applied');
    assert.deepEqual(retry.calls.slice(0,4),['changes','status:current','set','save']);
});

test('route sessions use separate private UCI SIDs and keep provisional sessions on unload',async()=>{
    const issued=['a'.repeat(32),'b'.repeat(32)], id='c'.repeat(32);
    const commands=[], requests=[];
    const fs={exec:async(path,args)=>{
        assert.equal(path,'/usr/libexec/resproxy-route-session');
        assert.deepEqual(args,['create']);
        commands.push(args);
        return {code:0,stdout:JSON.stringify({session:issued.shift()})};
    },exec_direct:async(path,args,format)=>{
        assert.equal(path,'/usr/libexec/resproxy-route-session');
        assert.equal(format,'json');
        commands.push(args);
        assert.notEqual(args[0],'create');
        if(args[0]==='restored')return {status:'applied'};
        return {status:args[0]==='apply' && args[1]==='b'.repeat(32) ? 'conflict' : 'ok'};
    }};
    const fetch=async(path,options)=>{
        assert.equal(path,'/ubus');
        const {id,params}=JSON.parse(options.body);
        requests.push(params);
        return {ok:true,json:async()=>({id,result:[0,{values:{main:{name:'Committed'}}}]})};
    };
    const window=new EventTarget();
    const createSessionModule=new Function('baseclass','fs','rpc','uci','_','fetch','window',sessionsSource);
    const sessionModule=createSessionModule({extend:methods=>methods},fs,{getBaseURL:()=>'/ubus'},{constructor:class {}},
        value=>value,fetch,window);
    const first=await sessionModule.create('route'), second=await sessionModule.create('route');
    assert.equal((await first.callLoad('resproxy')).main.name,'Committed');
    await second.callLoad('resproxy');
    assert.equal(await first.applySources(id),'ok');
    assert.equal(await second.applySources(id),'conflict');
    first.routeApplying=true;
    window.dispatchEvent(new Event('pagehide'));
    assert.deepEqual(requests,[
        ['a'.repeat(32),'uci','get',{config:'resproxy'}],
        ['b'.repeat(32),'uci','get',{config:'resproxy'}],
        ['b'.repeat(32),'session','destroy',{}]
    ]);
    await first.rollbackSources(id);
    assert.equal(await first.routeRestoreStatus(),'applied');
    assert.deepEqual(commands,[
        ['create'],['create'],['apply','a'.repeat(32),id],['apply','b'.repeat(32),id],
        ['rollback','a'.repeat(32),id],['restored','a'.repeat(32)]
    ]);
});
