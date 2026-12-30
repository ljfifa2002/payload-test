// Exercise the production method with ActivityThread in its pre-bind state.
const fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process'),assert=require('node:assert/strict');
const source=path.resolve(__dirname,'../app/src/main/java/com/pecker/payload');
const bridge=fs.readFileSync(source+'/HookerBridge.java','utf8');
const start=bridge.indexOf('private static String currentProcessName()'),end=bridge.indexOf('private static void writeLine',start);
assert(start>=0&&end>start);
const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'pecker-process-identity-'));
const method=bridge.slice(start,end).trim();
fs.mkdirSync(dir+'/android/app',{recursive:true});
fs.writeFileSync(dir+'/android/app/ActivityThread.java','package android.app;public class ActivityThread{public static String currentProcessName(){return System.getProperty("probe.process");}}');
fs.mkdirSync(dir+'/com/pecker/payload',{recursive:true});
fs.writeFileSync(dir+'/com/pecker/payload/Harness.java',`package com.pecker.payload;import java.lang.reflect.Method;import java.nio.charset.StandardCharsets;public class Harness{${method} public static void main(String[]args){String actual=currentProcessName();if(!args[0].equals(actual))throw new AssertionError(actual);}}`);
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-d',dir,dir+'/android/app/ActivityThread.java',dir+'/com/pecker/payload/Harness.java',source+'/PayloadProcessIdentity.java'],{encoding:'utf8'});
for(const [reflected,injected,expected]of [[null,'com.tencent.mm:appbrand0','com.tencent.mm:appbrand0'],['','com.tencent.mm:appbrand1','com.tencent.mm:appbrand1'],['zygote64','com.tencent.mm:appbrand0','com.tencent.mm:appbrand0'],['com.tencent.mm','com.tencent.mm:appbrand0','com.tencent.mm'],['owned.app',undefined,'owned.app']]){
 const env={...process.env};if(injected)env.NCORE_PROCESS_NAME=injected;else delete env.NCORE_PROCESS_NAME;
 cp.execFileSync('java',[...(reflected===null?[]:['-Dprobe.process='+reflected]),'-cp',dir,'com.pecker.payload.Harness',expected],{encoding:'utf8',env});
}
console.log('PASS production process-name fallback: null/empty/zygote, injected appbrand identity, reflected host/APK priority');
