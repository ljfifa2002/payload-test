const fs=require('fs'),path=require('path'),os=require('os'),cp=require('child_process'),crypto=require('crypto'),assert=require('assert/strict');
const serial=process.argv[2];assert.match(serial||'',/^[A-Za-z0-9]{6,64}$/,'Pass the authorized device serial');
const sdk=process.env.ANDROID_HOME||process.env.ANDROID_SDK_ROOT;assert(sdk,'Set ANDROID_HOME');
const source=path.resolve(__dirname,'../app/src/main/java'),jar=path.join(sdk,'platforms/android-35/android.jar');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pecker-restricted-data-')),classes=path.join(dir,'classes'),dex=path.join(dir,'dex');
fs.mkdirSync(classes);fs.mkdirSync(dex);
const remote='/data/local/tmp/pecker-restricted-data-'+crypto.randomBytes(8).toString('hex')+'.dex';
const adb=(...args)=>cp.execFileSync(path.join(sdk,'platform-tools/adb.exe'),['-s',serial,...args],{encoding:'utf8',windowsHide:true,timeout:30000});
let pushed=false;
try {
 const java=path.join(dir,'RestrictedDataProbe.java');
 fs.writeFileSync(java,`package com.pecker.payload;
import org.json.*;
public class RestrictedDataProbe {
 static void check(boolean value){if(!value)throw new AssertionError("restricted evidence boundary");}
 public static void main(String[] args)throws Exception {
  String secret="PRIVATE-ID-FRIEND-GENDER-TICKET";
  for(String name:new String[]{"androidId","webapi_getfrienduserstorage","webapi_getusergenderinfo"}) {
   String input=new JSONObject().put("data",new JSONObject().put("api_name",name).put("secret",secret)).put("ticket",secret).toString();
   String output=HookerBridge.miniRestrictedData("operateWXData",input);
   JSONObject safe=new JSONObject(output);check(!output.contains(secret));check(safe.getJSONObject("data").length()==1);
   check(safe.getJSONObject("data").getString("api_name").equals(name));
   JSONObject event=new JSONObject(HookerBridge.miniCallEvent("operateWXData",input));
   check(!event.toString().contains(secret));check(event.getString("api").equals("operateWXData"));
  }
  for(String scope:new String[]{"scope.record","scope.camera","scope.writePhotosAlbum"}) {
   for(boolean array:new boolean[]{false,true}) {
    JSONObject input=new JSONObject().put("scope",array?new JSONArray().put(scope):scope).put("source","js-entry").put("api","authorizeForMiniProgram")
      .put("context","p12r3-ab123").put("callId",7).put("sessionId","1234567890abcdef1234567890abcdef").put("sessionEpoch",2).put("result",secret);
    JSONObject safe=new JSONObject(HookerBridge.miniRestrictedData("authorizeForMiniProgram",input.toString()));
    check(!safe.toString().contains(secret));check(safe.getJSONArray("scope").getString(0).equals(scope));
    check(safe.getString("context").equals("p12r3-ab123"));check(safe.getInt("callId")==7);check(safe.getLong("sessionEpoch")==2);
   }
  }
  for(Object scope:new Object[]{"scope.userInfo",new JSONArray().put("scope.record").put("scope.camera"),true,JSONObject.NULL}) {
   JSONObject input=new JSONObject().put("scope",scope).put("source","js-entry").put("api","authorizeForMiniProgram")
     .put("context",secret).put("callId","7").put("sessionId",secret).put("sessionEpoch",1.5).put("pluginAppId",secret);
   JSONObject safe=new JSONObject(HookerBridge.miniRestrictedData("authorizeForMiniProgram",input.toString()));
   check(!safe.has("scope")&&!safe.has("context")&&!safe.has("callId")&&!safe.has("sessionId")&&!safe.has("sessionEpoch"));check(!safe.toString().contains(secret));
  }
  check(new JSONObject(HookerBridge.miniRestrictedData("authorizeForMiniProgram",secret)).length()==1);
  for(String input:new String[]{"{}","broken",new JSONObject().put("api_name","androidId").toString(),new JSONObject().put("data",new JSONObject().put("api_name","androidIdSuffix")).toString()})
   check(HookerBridge.miniRestrictedData("operateWXData",input).equals(input));
  check(HookerBridge.miniRestrictedData("getUserInfo",secret).equals(secret));
  System.out.println("PASS isolated Android JSON restricted metadata: exact internal rules, plugin scope/lineage allowlist, malformed values, output envelope, no identifier/friend/gender/ticket bodies. NOT real WeChat API acceptance.");
 }
}`);
 cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-cp',jar,'-sourcepath',source,'-d',classes,java],{stdio:'inherit'});
 const files=[];function walk(d){for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p);else if(p.endsWith('.class'))files.push(p)}}walk(classes);
 cp.execFileSync('java',['-cp',path.join(sdk,'build-tools/35.0.0/lib/d8.jar'),'com.android.tools.r8.D8','--min-api','21','--lib',jar,'--output',dex,...files],{stdio:'inherit'});
 console.log(adb('push',path.join(dex,'classes.dex'),remote).trim());pushed=true;
 const output=adb('shell','CLASSPATH='+remote,'app_process','/system/bin','com.pecker.payload.RestrictedDataProbe');assert.match(output,/PASS isolated Android JSON/);console.log(output.trim());
} finally {
 if(pushed)console.log(adb('shell','rm',remote).trim()||'Removed isolated device test DEX');
 fs.rmSync(dir,{recursive:true,force:true});
}
