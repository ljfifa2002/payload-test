const fs=require('fs'),path=require('path'),os=require('os'),cp=require('child_process'),crypto=require('crypto'),assert=require('assert/strict');
const serial=process.argv[2];assert.match(serial||'',/^[A-Za-z0-9]{6,64}$/,'Pass the explicitly authorized Android device serial');
const sdk=process.env.ANDROID_HOME||process.env.ANDROID_SDK_ROOT;assert(sdk,'Set ANDROID_HOME');
const source=path.resolve(__dirname,'../app/src/main/java'),jar=path.join(sdk,'platforms/android-35/android.jar');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pecker-phone-data-')),classes=path.join(dir,'classes'),dex=path.join(dir,'dex');fs.mkdirSync(classes);fs.mkdirSync(dex);
const remote='/data/local/tmp/pecker-phone-data-'+crypto.randomBytes(8).toString('hex')+'.dex';
const adb=(...args)=>cp.execFileSync(path.join(sdk,'platform-tools/adb.exe'),['-s',serial,...args],{encoding:'utf8',windowsHide:true,timeout:30000});
let pushed=false;
try {
 const java=path.join(dir,'PhoneDataProbe.java');
 fs.writeFileSync(java,`package com.pecker.payload;
import org.json.*;
public class PhoneDataProbe {
 static void check(boolean b){if(!b)throw new AssertionError("phone metadata boundary");}
 public static void main(String[] args)throws Exception {
  String secret="PRIVATE-PHONE-CODE-TICKET";
  for(String value:new String[]{"true","false","null","1","\\\"false\\\""}) {
   String input="{\\\"data\\\":{\\\"api_name\\\":\\\"webapi_getwxauserallphone\\\",\\\"is_realtime\\\":"+value+",\\\"phone\\\":\\\""+secret+"\\\"},\\\"ticket\\\":\\\""+secret+"\\\"}";
   String output=HookerBridge.miniPhoneData("operateWXData",input);check(!output.contains(secret));
   JSONObject meta=new JSONObject(output).getJSONObject("data");
   check(meta.getString("api_name").equals("webapi_getwxauserallphone"));
   check((meta.opt("is_realtime") instanceof Boolean)==(value.equals("true")||value.equals("false")));
   if(value.equals("true")||value.equals("false"))check(meta.getBoolean("is_realtime")==Boolean.parseBoolean(value));
  }
  for(String name:new String[]{"webapi_setwxalastusemobile","webapi_consume_commercialphonenumber"}) {
   String input=new JSONObject().put("data",new JSONObject().put("api_name",name).put("number",secret)).toString();
   String output=HookerBridge.miniPhoneData("operateWXData",input);check(!output.contains(secret));check(new JSONObject(output).getJSONObject("data").getString("api_name").equals(name));
  }
  for(String api:new String[]{"getPhoneNumber","getRealtimePhoneNumber","unknownPhoneBridge"})check(!HookerBridge.miniPhoneData(api,secret).contains(secret));
  String control="{\\\"api_name\\\":\\\"other\\\",\\\"data\\\":7}";check(HookerBridge.miniPhoneData("getDeviceInfo",control).equals(control));
  System.out.println("PASS Android JSON phone metadata: strict boolean selector, primary/secondary bridge sanitization, no number/code/ticket forwarding, unrelated APIs preserved");
 }
}`);
 cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-cp',jar,'-sourcepath',source,'-d',classes,java],{stdio:'inherit'});
 const files=[];function walk(d){for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p);else if(p.endsWith('.class'))files.push(p)}}walk(classes);
 cp.execFileSync('java',['-cp',path.join(sdk,'build-tools/35.0.0/lib/d8.jar'),'com.android.tools.r8.D8','--min-api','21','--lib',jar,'--output',dex,...files],{stdio:'inherit'});
 console.log(adb('push',path.join(dex,'classes.dex'),remote).trim());pushed=true;
 const output=adb('shell','CLASSPATH='+remote,'app_process','/system/bin','com.pecker.payload.PhoneDataProbe');assert.match(output,/PASS Android JSON/);console.log(output.trim());
} finally {
 if(pushed)console.log(adb('shell','rm',remote).trim()||'Removed isolated device test DEX');
 fs.rmSync(dir,{recursive:true,force:true});
}
