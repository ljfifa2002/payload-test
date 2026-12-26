const fs=require('fs'),assert=require('assert/strict');
function bridgeKey(e){
 // bridgeId is process-local, unlike a complete JS context/call identity.
 const process=e.processId||e.pid||(e.runtime&&e.runtime.match(/^p([0-9]+)r/)||[])[1]||'legacy';
 return (e.appId||'')+'/'+process+'/'+e.bridgeId;
}
function callKey(e){return e.runtime+'/'+e.context+'/'+e.callId}
function reconcile(events){
 const calls=new Map(),bridges=new Map(),controls=[],conflicts=[];
 for(const e of events){
  if(e.source==='transport-control'){controls.push(e);continue}
  if(e.source==='js-entry'){
   const key=callKey(e);let c=calls.get(key);
   if(!c){c={key,api:e.api,enters:0,leaves:0,bridgeIds:[]};calls.set(key,c)}
   if(c.api!==e.api){conflicts.push({key,expected:c.api,received:e.api});continue}
   if(e.phase==='enter')c.enters++;else if(e.phase==='leave')c.leaves++;
  }else if(e.source==='bridge')bridges.set(bridgeKey(e),e);
 }
 const unmatched=[];
 for(const b of bridges.values()){
  const c=b.matched&&calls.get(callKey(b));
  if(c&&c.api===b.canonical&&c.enters>0)c.bridgeIds.push(bridgeKey(b));else unmatched.push(b);
 }
 return {calls:[...calls.values()],bridges:[...bridges.values()],controls,identityConflicts:conflicts,
  jsCallCount:[...calls.values()].filter(c=>c.enters>0).length,unmatchedBridges:unmatched};
}
if(process.argv[2]==='test'){
 const a={source:'js-entry',runtime:'p100r1',context:'p100r1-abc',callId:1,api:'getDeviceInfo',phase:'enter'};
 const b={source:'bridge',bridgeId:1,pid:100,matched:true,runtime:a.runtime,context:a.context,callId:1,canonical:a.api};
 const r=reconcile([a,a,{...a,phase:'leave'},b,b,{...b,bridgeId:2},{...a,callId:2},{...a,callId:2,phase:'leave'},
  {...a,runtime:'p200r1'},{...b,pid:200,matched:false},{...b,bridgeId:3,canonical:'getPrivacySetting'},{source:'transport-control'}]);
 assert.equal(r.jsCallCount,3);assert.equal(r.bridges.length,4);assert.equal(r.unmatchedBridges.length,2);
 assert.deepEqual(r.calls[0].bridgeIds,['/100/1','/100/2']);assert.equal(r.controls.length,1);assert.equal(r.identityConflicts.length,0);
 const bad=reconcile([a,{...a,api:'getPrivacySetting'}]);assert.equal(bad.identityConflicts.length,1);
 console.log('PASS: repeated queries remain distinct; duplicate deliveries collapse; process-local bridge IDs stay separate; unmatched and conflicting API identities are not silently paired; controls excluded.');
}else if(require.main===module){
 const input=process.argv[2];if(!input)throw Error('Usage: node tools/reconcile-mini-js-entry.cjs events.json [output.json], or test');
 const parsed=JSON.parse(fs.readFileSync(input,'utf8')),r=reconcile(Array.isArray(parsed)?parsed:parsed.events),text=JSON.stringify(r,null,2);
 if(process.argv[3])fs.writeFileSync(process.argv[3],text);else console.log(text);
}
module.exports={reconcile};
