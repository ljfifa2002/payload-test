// Test the actual Java capture state without a device or wall-clock waits.
const fs=require('fs'),path=require('path'),vm=require('vm'),cp=require('child_process'),assert=require('node:assert/strict');
const origin=fs.readFileSync(path.join(__dirname,'test-mini-js-lifecycle.cjs'),'utf8');
const start=origin.indexOf('const files=')+12,end=origin.indexOf('\n};',start)+2;
const files=vm.runInNewContext('('+origin.slice(start,end)+')');
const dir=fs.mkdtempSync(path.join(require('os').tmpdir(),'pecker-target-discovery-'));
files['org/json/JSONObject.java']=files['org/json/JSONObject.java'].replace('public int optInt(String k,int d)','public long optLong(String k,long d){return d;}public int optInt(String k){return optInt(k,0);}public int optInt(String k,int d)');
files['com/pecker/payload/HookerBridge.java']='package com.pecker.payload;public class HookerBridge{static HookerBridge sInstance=new HookerBridge();static boolean miniEntryProcess(){return true;}public static Object hookNative(Object a,Object b,Object c){return null;}public static String miniCallEvent(String a,String b,long c,MiniJsEntryProbe.Capture d){return null;}public static void sendMiniBehavior(String s){}}';
files['com/pecker/payload/Harness.java']=`package com.pecker.payload;
import android.os.*;
public class Harness{
 static final String S="1234567890abcdef1234567890abcdef",T="abcdef1234567890abcdef1234567890",A="wx1111111111111111",B="wx2222222222222222";
 static void check(boolean yes,String message){if(!yes)throw new AssertionError(message);}
 public static void main(String[]args){
  MiniJsEntryProbe.onLaunch(B);
  MiniJsEntryProbe.Capture c=MiniJsEntryProbe.beginCapture(S,"42","",60000);
  check(c.appId.isEmpty()&&!MiniJsEntryProbe.targetsApplet(B),"old launch must not choose target");
  check(MiniJsEntryProbe.foregroundLaunchAllowed("com.tencent.mm.plugin.appbrand.ui.AppBrandUI00",c),"real AppBrand foreground qualifies");
  check(!MiniJsEntryProbe.foregroundLaunchAllowed("com.tencent.mm.ui.LauncherUI",c),"host foreground cannot choose target");
  check(!MiniJsEntryProbe.claimLaunchedApplet(B,false),"API fallback is not a fresh open");
  check(!MiniJsEntryProbe.claimLaunchedApplet("wx",true),"invalid AppID");
  check(MiniJsEntryProbe.claimLaunchedApplet(A,true),"first fresh open selects target");
  MiniJsEntryProbe.onLaunch(A);check(MiniJsEntryProbe.targetsApplet(A),"selected target active");
  check(!MiniJsEntryProbe.claimLaunchedApplet(B,true),"second app must not replace target");
  check(MiniJsEntryProbe.claimLaunchedApplet(A,false),"same app can enrich metadata");
  check(MiniJsEntryProbe.beginCapture(S,"42","",60000)==c,"automatic reconnect keeps target");
  check(MiniJsEntryProbe.beginCapture(S,"42",A,60000)==c,"resolved reconnect keeps epoch");
  MiniJsEntryProbe.captureDisconnected(c);check(!MiniJsEntryProbe.claimLaunchedApplet(B,true),"disconnected capture rejects launches");
  check(!MiniJsEntryProbe.foregroundLaunchAllowed("com.tencent.mm.plugin.appbrand.ui.AppBrandUI00",c),"disconnected foreground cannot choose target");
  MiniJsEntryProbe.endCapture(c,"test");
  MiniJsEntryProbe.Capture next=MiniJsEntryProbe.beginCapture(T,"43","",60000);
  check(next.appId.isEmpty(),"new task starts without old selection");
  check(!MiniJsEntryProbe.claimLaunchedApplet(A,false),"new task ignores cached fallback");
  check(MiniJsEntryProbe.claimLaunchedApplet(B,true),"new task can choose other app");
  MiniJsEntryProbe.endCapture(next,"test");
  MiniJsEntryProbe.Capture explicit=MiniJsEntryProbe.beginCapture(S,"44",A,60000);
  check(!MiniJsEntryProbe.claimLaunchedApplet(B,true)&&MiniJsEntryProbe.claimLaunchedApplet(A,false),"explicit target enforced");
  System.out.println("PASS first fresh launch, cached/invalid/other-app rejection, reconnect and new-task isolation");
 }
}`;
for(const [name,text]of Object.entries(files)){const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,text);}
const classes=path.join(dir,'classes');fs.mkdirSync(classes,{recursive:true});
const source=path.resolve(__dirname,'../app/src/main/java/com/pecker/payload');
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-d',classes,...Object.keys(files).map(f=>path.join(dir,f)),...['MiniJsEntryProbe.java','MiniJsEntryScript.java','MiniCallLedger.java'].map(f=>path.join(source,f))],{encoding:'utf8'});
console.log(cp.execFileSync('java',['-cp',classes,'com.pecker.payload.Harness'],{encoding:'utf8'}).trim());
const bridge=fs.readFileSync(path.join(source,'HookerBridge.java'),'utf8');
assert(bridge.includes('claimLaunchedApplet(appId,freshLaunch)'));
assert(bridge.includes('sendMiniLaunch(info[0], info[1], info[2], info[3], info[4], true)'));
