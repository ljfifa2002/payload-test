const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(__dirname+'/mini-js-entry-probe.js','utf8'),token='1234567890abcdef1234567890abcdef';
function make(fresh=false){
 let now=0,factoryCalls=0,appReads=0;const calls=[],result={private:'NEVER_EMIT_RETURN'},error=new Error('original failure');
 function record(api){return function(){calls.push({api,self:this,args:[...arguments]});const o=arguments[0];if(o&&o.failTest)throw error;if(o&&o.success)o.success(result);return result;}}
 const proto={readFile:record('readFile'),readFileSync:record('readFileSync'),copyFile:record('copyFile'),copyFileSync:record('copyFileSync')};const manager=Object.create(proto);
 const wx={getDeviceInfo:record('getDeviceInfo'),getNetworkType:record('getNetworkType'),getPrivacySetting:record('getPrivacySetting'),getSystemInfoSync:record('getSystemInfoSync'),getSystemInfo:record('getSystemInfo'),getRendererUserAgent:record('getRendererUserAgent'),getFileSystemManager(){factoryCalls++;return fresh?Object.create(proto):manager}};
 const originalFactory=wx.getFileSystemManager,DateMock=class extends Date{static now(){return 1700000000000+now}};
 const ctx=vm.createContext({wx,__wxConfig:{appId:'wx75ee320b589bf896'},Date:DateMock,performance:{now:()=>now},getApp(){appReads++;throw Error('Runner access forbidden')}});
 const code=source.replace('__RUNTIME_ID__','"p123r1"').replace('__CAPTURE_GRANT__',JSON.stringify({id:token,appId:"wx75ee320b589bf896",epoch:1,leaseMs:60000}));
 const poll=()=>JSON.parse(vm.runInContext(code,ctx));return{wx,ctx,poll,calls,result,error,manager,proto,originalFactory,factoryCalls:()=>factoryCalls,appReads:()=>appReads,tick(ms){now+=ms}};
}
(async()=>{
 const f=make();assert.equal(f.poll().coverage,63);assert.equal(f.factoryCalls(),0);assert.equal(f.appReads(),0);assert.equal(f.calls.length,0);
 const factory=f.wx.getFileSystemManager,m=f.wx.getFileSystemManager();assert.equal(m,f.manager);const originalRead=m.readFile;f.poll();assert.equal(f.wx.getFileSystemManager,factory);assert.equal(m.readFile,originalRead);assert.equal(f.poll().coverage,1983);
 const calls=[['getSystemInfoSync',f.wx,[]],['getSystemInfo',f.wx,[{success:r=>assert.equal(r,f.result)}]],['getRendererUserAgent',f.wx,[]],['readFile',m,[{filePath:'PRIVATE_PATH',success:r=>assert.equal(r,f.result)}]],['readFileSync',m,['PRIVATE_PATH','utf8']],['copyFile',m,[{srcPath:'PRIVATE_PATH',destPath:'PRIVATE_DEST'}]],['copyFileSync',m,['PRIVATE_PATH','PRIVATE_DEST']]];
 for(let repeat=0;repeat<2;repeat++)for(const[api,owner,args]of calls){const receiver={};assert.equal(owner[api].apply(receiver,args),f.result);const seen=f.calls.at(-1);assert.equal(seen.self,receiver);assert.deepEqual(seen.args,args);assert.equal(seen.api,api);}
 const packet=f.poll(),entries=packet.events.filter(e=>e.phase==='enter');assert.equal(entries.length,14);assert.equal(new Set(entries.map(e=>e.context+'/'+e.id)).size,14);assert(entries.every(e=>!e.origin));assert(!JSON.stringify(packet).includes('PRIVATE_'));assert(!JSON.stringify(packet).includes('NEVER_EMIT_RETURN'));assert.equal(f.appReads(),0);
 assert.throws(()=>m.readFile({failTest:true}),e=>e===f.error);assert.deepEqual(Array.from(f.poll().events,e=>e.phase),['enter','leave']);
 f.tick(61000);m.readFileSync('PRIVATE_PATH');assert.equal(f.ctx.__peckerJsEntryBuffer_v2__.events.length,0);
 const fresh=make(true);fresh.poll();const a=fresh.wx.getFileSystemManager(),b=fresh.wx.getFileSystemManager();assert.notEqual(a,b);a.readFileSync('x');b.copyFileSync('x','y');assert.equal(fresh.poll().events.filter(e=>e.phase==='enter').length,2);
 const frozen=make();Object.defineProperty(frozen.manager,'readFileSync',{value:frozen.proto.readFileSync,configurable:false,writable:false});frozen.poll();assert.equal(frozen.wx.getFileSystemManager(),frozen.manager);frozen.manager.readFileSync('x');assert.equal(frozen.poll().events.filter(e=>e.phase==='enter').length,0);
 const promise=make();const value=Promise.resolve('private');promise.wx.getRendererUserAgent=()=>value;promise.poll();assert.equal(promise.wx.getRendererUserAgent(),value);assert.equal(await value,'private');assert.equal(promise.poll().events.filter(e=>e.api==='getRendererUserAgent'&&e.phase==='enter').length,1);
 const accessor=make();Object.defineProperty(accessor.wx,'getFileSystemManager',{configurable:true,get(){return function(){return accessor.manager}}});accessor.poll();assert.equal(accessor.wx.getFileSystemManager(),accessor.manager);accessor.manager.readFileSync('x');assert.equal(accessor.poll().events.filter(e=>e.phase==='enter').length,1);
 console.log('PASS seven general APIs without getApp/Runner: repeated unique entries, factory lazy/stable, original receivers/arguments/results/callbacks/promises/errors, fresh/inherited/frozen/getter managers, metadata redaction and expired passthrough');
})().catch(e=>{console.error(e);process.exitCode=1});
