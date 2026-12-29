const fs=require('fs'),vm=require('vm'),assert=require('assert/strict');
const source=fs.readFileSync(process.argv[2]||__dirname+'/mini-js-entry-probe.js','utf8');
const target='wx75ee320b589bf896',token='1234567890abcdef1234567890abcdef';
function fixture(appId=target,fixtureToken=''){
 const calls=[],result={fixture:true};
 const w={getDeviceInfo:function(a){calls.push({self:this,a});return result},
  getNetworkType:function(o){o.success(result);return result},getPrivacySetting:function(){return Promise.resolve(result)}};
 const ctx=vm.createContext({wx:w,__wxConfig:{appId},console:undefined});
 const code=source.replace('__RUNTIME_ID__','"p123r1"').replace('__FIXTURE_TOKEN__',fixtureToken).replace('__CAPTURE_GRANT__',JSON.stringify({id:token,appId:"wx75ee320b589bf896",epoch:1,leaseMs:60000}));
 function poll(){const value=vm.runInContext(code,ctx);try{return JSON.parse(value)}catch(_){return {status:value,events:[]}}}
 return {calls,result,w,ctx,poll};
}
(async()=>{
 const f=fixture();assert.equal(f.poll().status,'ready:3');const fn=f.w.getDeviceInfo;
 assert.equal(f.poll().events.length,0);assert.equal(f.w.getDeviceInfo,fn);
 const receiver={},arg={};assert.equal(fn.call(receiver,arg),f.result);assert.deepEqual(f.calls,[{self:receiver,a:arg}]);
 for(let i=0;i<3;i++){assert.equal(f.w.getDeviceInfo(),f.result);let n=0;assert.equal(f.w.getNetworkType({success:v=>{n++;assert.equal(v,f.result)}}),f.result);assert.equal(n,1);assert.equal(await f.w.getPrivacySetting(),f.result)}
 const events=f.poll().events;assert.equal(events.filter(x=>x.phase==='enter').length,10);assert.equal(events.filter(x=>x.phase==='leave').length,10);
 assert.equal(new Set(events.map(x=>x.id)).size,10);assert.ok(events.every(x=>x.transport==='eval-queue'&&x.scope==='config'));
 assert.ok(events.every(x=>!('result'in x)&&!('arguments'in x)&&!('data'in x)));assert.equal(f.poll().events.length,0);
 const throwing=fixture(),error=new Error('fixture');throwing.w.getDeviceInfo=()=>{throw error};throwing.poll();assert.throws(()=>throwing.w.getDeviceInfo(),e=>e===error);assert.deepEqual(throwing.poll().events.map(x=>x.phase),['enter','leave']);
 const frozen=fixture();Object.defineProperty(frozen.w,'getDeviceInfo',{writable:false,configurable:false});assert.ok(frozen.poll().status.startsWith('ready:2;flags:'));
 const inherited=fixture(),proto={getDeviceInfo:inherited.w.getDeviceInfo};delete inherited.w.getDeviceInfo;Object.setPrototypeOf(inherited.w,proto);assert.equal(inherited.poll().status,'ready:3');inherited.w.getDeviceInfo();assert.equal(inherited.poll().events.length,2);
 const accessor=fixture(),original=accessor.w.getDeviceInfo;Object.defineProperty(accessor.w,'getDeviceInfo',{get:()=>original,configurable:true});assert.equal(accessor.poll().status,'ready:3');accessor.w.getDeviceInfo();assert.equal(accessor.poll().events.length,2);
 const fresh=fixture();Object.defineProperty(fresh.w,'getDeviceInfo',{get:()=>function(){return fresh.result},configurable:true});fresh.poll();assert.equal(fresh.w.getDeviceInfo(),fresh.result);assert.equal(fresh.poll().events.length,2);
 const nested=fixture();nested.w.getDeviceInfo=()=>nested.w.getNetworkType({success:()=>{}});nested.poll();nested.w.getDeviceInfo();assert.deepEqual(nested.poll().events.map(x=>x.api+':'+x.phase),['getDeviceInfo:enter','getNetworkType:enter','getNetworkType:leave','getDeviceInfo:leave']);
 const partial=fixture();delete partial.w.getPrivacySetting;assert.equal(partial.poll().coverage,3);assert.equal(f.poll().coverage,7);assert.equal(frozen.poll().coverage,6);
 const burst=fixture();burst.poll();for(let i=0;i<400;i++)burst.w.getDeviceInfo();const packet=burst.poll();assert.equal(packet.events.length,64);assert.equal(packet.dropped,288);assert.equal(burst.ctx.__peckerJsEntryBuffer_v2__.events.length,448);
 const denied=fixture('wxOTHER');assert.equal(denied.poll().status,'scope-rejected:other');assert.equal(denied.ctx.__peckerJsEntryBuffer_v2__,undefined);
 const empty=fixture('wxOTHER');empty.ctx.__peckerFixtureContext_v1__={appId:target,token,targetWx:empty.w};assert.equal(empty.poll().status,'scope-rejected:other');
 assert.ok(events.every(x=>Number.isSafeInteger(x.at)&&x.at>0));
 console.log('PASS: 9 repeat queries plus receiver control; exact identities/drain/idempotency; original arguments/return/callback/Promise/error; nested, inherited/fresh getters/frozen APIs; bounded overflow; target app scope gate; metadata only.');
})().catch(e=>{console.error(e);process.exitCode=1});
