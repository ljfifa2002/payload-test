const fs=require('fs'),os=require('os'),path=require('path'),cp=require('child_process'),assert=require('node:assert/strict');
const sdk=process.env.ANDROID_HOME||process.env.ANDROID_SDK_ROOT,root=path.resolve(__dirname,'..'),source=root+'/app/src/main/java',dir=fs.mkdtempSync(path.join(os.tmpdir(),'pecker-cross-scope-')),jar=sdk+'/platforms/android-35/android.jar';
const files={
'android/os/Process.java':'package android.os; public class Process {public static int myPid(){return 123;}}',
'android/os/SystemClock.java':'package android.os; public class SystemClock {public static long now=1000;public static long elapsedRealtime(){return now;}}',
'android/app/ActivityThread.java':'package android.app;public class ActivityThread{public static String currentProcessName(){return "com.tencent.mm:appbrand0";}}',
'android/util/Log.java':'package android.util;public class Log{'+['i','d','v','w','e'].map(n=>'public static int '+n+'(String t,String s){return 0;}public static int '+n+'(String t,String s,Throwable e){return 0;}').join('')+'}',
'com/pecker/payload/CrossScopeProbe.java':`package com.pecker.payload;
import java.lang.reflect.*;
public class CrossScopeProbe {
 static String A="wx1111111111111111",B="wx2222222222222222";
 static class Runtime {String app;Runtime(String a){app=a;} public String toString(){return "[AppBrandRuntimeWC::"+app+"::probe::]";}}
 static class Parent {private Object D;Parent(Object r){D=r;}}
 static class Service extends Parent {Service(Object r){super(r);}}
 static void check(boolean value){if(!value)throw new AssertionError();}
 static void bind(MiniJsEntryProbe.Capture c)throws Exception{Field f=MiniJsEntryProbe.class.getDeclaredField("capture");f.setAccessible(true);f.set(null,c);}
 public static void main(String[]args)throws Exception{
  MiniJsEntryProbe.Capture a=new MiniJsEntryProbe.Capture("11111111111111111111111111111111","42",A,1,60000);bind(a);
  Service sa=new Service(new Runtime(A)),sb=new Service(new Runtime(B));
  check(HookerBridge.miniBridgeAppId(sa).equals(A));check(HookerBridge.miniBridgeAppId(sb).equals(B));
  String forward="{\\"appId\\":\\""+B+"\\"}",back="{\\"appId\\":\\""+A+"\\"}";
  check(HookerBridge.miniBridgeCallEvent(HookerBridge.miniBridgeAppId(sa),"navigateToMiniProgram",forward,100,a)!=null);
  check(HookerBridge.miniBridgeCallEvent(HookerBridge.miniBridgeAppId(sb),"navigateToMiniProgram",back,110,a)==null);
  check(HookerBridge.miniBridgeCallEvent(B,"getNetworkType","{}",120,a)==null);
  check(HookerBridge.miniBridgeAppId(new Object()).isEmpty());check(HookerBridge.miniBridgeAppId(null).isEmpty());
  check(HookerBridge.miniBridgeAppId(new Service(new Runtime("wx-invalid"))).isEmpty());
  check(HookerBridge.miniBridgeCallEvent("","navigateToMiniProgram",back,130,a)==null);
  MiniJsEntryProbe.Capture b=new MiniJsEntryProbe.Capture("22222222222222222222222222222222","43",B,2,60000);bind(b);
  check(HookerBridge.miniBridgeCallEvent(B,"navigateToMiniProgram",back,140,b)!=null);
  check(HookerBridge.miniBridgeCallEvent(A,"navigateToMiniProgram",forward,150,b)==null);
  check(HookerBridge.miniBridgeCallEvent(A,"getNetworkType","{}",160,a)==null);
  android.os.SystemClock.now=62000;check(HookerBridge.miniBridgeCallEvent(B,"getNetworkType","{}",170,b)==null);
  System.out.println("PASS inherited service runtime A/B, destination is not source, foreign and unknown callers rejected, bidirectional targets, stale session and lease expiry");
 }
}`};
for(const [name,text]of Object.entries(files)){const f=path.join(dir,name);fs.mkdirSync(path.dirname(f),{recursive:true});fs.writeFileSync(f,text)}
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-cp',jar,'-sourcepath',source,'-d',dir,...Object.keys(files).map(n=>path.join(dir,n))],{stdio:'inherit'});
console.log(cp.execFileSync('java',['-ea','-cp',[dir,jar].join(path.delimiter),'com.pecker.payload.CrossScopeProbe'],{encoding:'utf8'}).trim());
