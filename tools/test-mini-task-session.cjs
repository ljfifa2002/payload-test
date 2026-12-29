const fs=require('fs'),vm=require('vm'),assert=require('assert/strict');
const source=fs.readFileSync(__dirname+'/mini-js-entry-probe.js','utf8');
const a='1234567890abcdef1234567890abcdef',b='abcdef1234567890abcdef1234567890';
function fixture(){
 let mono=0,wall=1700000000000,calls=0;
 const wx={getDeviceInfo(){calls++;return this},getNetworkType(o){o.success({});return o},getPrivacySetting(){return Promise.resolve({})}};
 const FakeDate=class extends Date{static now(){return wall}};
 const ctx=vm.createContext({wx,__wxConfig:{appId:'wx75ee320b589bf896'},Date:FakeDate,performance:{now:()=>mono}});
 const poll=(id=a,epoch=1,leaseMs=60000)=>{const code=source.replace('__RUNTIME_ID__','"p123r1"').replace('__CAPTURE_GRANT__',JSON.stringify({id,appId:"wx75ee320b589bf896",epoch,leaseMs}));const raw=vm.runInContext(code,ctx);try{return JSON.parse(raw)}catch{return{status:raw,events:[]}}};
 return {wx,ctx,poll,calls:()=>calls,tick(ms){mono+=ms;wall+=ms},setWall(ms){wall=ms}};
}
const long=fixture();assert.equal(long.poll().status,'ready:3');const fn=long.wx.getDeviceInfo;
for(let t=0;t<46*60*1000;t+=10000){long.tick(10000);long.poll();long.wx.getDeviceInfo();const p=long.poll();assert.equal(p.events.filter(e=>e.phase==='enter').length,1);assert.equal(long.wx.getDeviceInfo,fn)}
console.log('PASS renewed capture beyond 30 and 45 minutes; stable wrappers');
const roll=fixture();roll.poll();const identities=[];
for(let i=1;i<=65010;i++){roll.wx.getDeviceInfo();if(i%10===0){const p=roll.poll();for(const e of p.events)if(e.phase==='enter')identities.push(e.context+':'+e.id)}roll.tick(2)}
assert.equal(identities.length,65010);assert.equal(new Set(identities).size,65010);assert(identities.some(x=>x.endsWith('s1:1')));assert(identities.some(x=>x.includes('sw:')));
console.log('PASS 65,010 calls across 2000-call segments and more than 32 segments');
const switcher=fixture();switcher.poll();const original=switcher.wx.getDeviceInfo;switcher.wx.getDeviceInfo();const oldPacket=switcher.poll();
switcher.poll(b,2);assert.equal(switcher.wx.getDeviceInfo,original);switcher.wx.getDeviceInfo();
assert.equal(switcher.poll(a,1).status,'session-stale');const newPacket=switcher.poll(b,2);assert(newPacket.events.every(e=>e.session===b&&e.epoch===2));assert.equal(newPacket.events.find(e=>e.phase==='enter').id,1);
switcher.ctx.__peckerCapture_v1__.closed=true;assert.equal(switcher.poll(b,2).status,'session-stale');switcher.wx.getDeviceInfo();assert.equal(switcher.ctx.__peckerJsEntryBuffer_v2__.events.length,0);
assert(oldPacket.events.every(e=>e.session===a));console.log('PASS task change, old evaluation fence and explicit stop');
const offline=fixture();offline.poll();offline.tick(20000);offline.wx.getDeviceInfo();assert.equal(offline.poll().events.filter(e=>e.phase==='enter').length,1);offline.tick(61000);offline.wx.getDeviceInfo();assert.equal(offline.ctx.__peckerJsEntryBuffer_v2__.events.length,0);
console.log('PASS short reconnect queue and lease-expired passthrough');
