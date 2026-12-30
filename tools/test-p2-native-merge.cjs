const fs=require('fs'),path=require('path'),vm=require('vm'),cp=require('child_process');
const origin=fs.readFileSync(__dirname+'/test-mini-js-lifecycle.cjs','utf8'),start=origin.indexOf('const files=')+12,end=origin.indexOf('\n};',start)+2;
const files=vm.runInNewContext('('+origin.slice(start,end)+')'),dir=fs.mkdtempSync(path.join(require('os').tmpdir(),'pecker-p2-merge-'));
files['org/json/JSONObject.java']=files['org/json/JSONObject.java'].replace('public int optInt(String k,int d)','public long optLong(String k,long d){return d;}public int optInt(String k){return optInt(k,0);}public int optInt(String k,int d)');
files['com/pecker/payload/HookerBridge.java']='package com.pecker.payload;public class HookerBridge{static HookerBridge sInstance=new HookerBridge();static boolean miniEntryProcess(){return true;}public static Object hookNative(Object a,Object b,Object c){return null;}public static String miniCallEvent(String a,String b,long c,MiniJsEntryProbe.Capture d){return null;}public static void sendMiniBehavior(String s){}}';
files['sl/d0.java']='package sl;public class d0{}';
files['com/pecker/payload/Harness.java']=`package com.pecker.payload;
import java.lang.reflect.*;import java.util.*;import android.os.*;import static com.pecker.payload.MiniCallLedger.Decision.*;
public class Harness{
 static void check(boolean b){if(!b)throw new AssertionError();}
 static void set(Object o,String n,Object v)throws Exception{Field f=o.getClass().getDeclaredField(n);f.setAccessible(true);f.set(o,v);}
 static Object state(MiniJsEntryProbe.Capture cap,int coverage)throws Exception{Class<?> c=Class.forName("com.pecker.payload.MiniJsEntryProbe$RuntimeState");Constructor<?> ctor=c.getDeclaredConstructor();ctor.setAccessible(true);Object s=ctor.newInstance();set(s,"capture",cap);set(s,"polling",true);set(s,"complete",true);set(s,"coverage",coverage);set(s,"attempted",SystemClock.elapsedRealtime());return s;}
 public static void main(String[]args)throws Exception{
  String app="wx75ee320b589bf896";MiniJsEntryProbe.Capture cap=MiniJsEntryProbe.beginCapture("1234567890abcdef1234567890abcdef","42",app,60000);MiniJsEntryProbe.onLaunch(app);
  Field f=MiniJsEntryProbe.class.getDeclaredField("runtimes");f.setAccessible(true);Map<Object,Object> states=(Map<Object,Object>)f.get(null);
  Method select=MiniJsEntryProbe.class.getDeclaredMethod("bridgeRuntime",Object.class,String.class);select.setAccessible(true);
  Object context=new Object(),bridge=new sl.d0(),verified=state(cap,(1<<14)|(1<<16)|(1<<17)|(1<<18)|(1<<19)|(1<<20)|1);states.put(context,verified);
  for(String api:new String[]{"authorize","getUserProfile","getWeRunData","startLocationUpdateBackground","getChatToolInfo","getGroupEnterInfo"})check(select.invoke(null,bridge,api)==verified);
  check(select.invoke(null,bridge,"getDeviceInfo")==null);
  Object internal=new Object(),partial=state(cap,1<<14);set(partial,"complete",false);states.put(internal,partial);check(select.invoke(null,bridge,"authorize")==verified);states.remove(internal);
  Object other=new Object();states.put(other,state(cap,1<<14));check(select.invoke(null,bridge,"authorize")==null);states.remove(other);
  set(verified,"attempted",SystemClock.elapsedRealtime()-1501);check(select.invoke(null,bridge,"authorize")==null);set(verified,"attempted",SystemClock.elapsedRealtime());
  set(verified,"polling",false);check(select.invoke(null,bridge,"authorize")==null);set(verified,"polling",true);
  Method bit=MiniJsEntryProbe.class.getDeclaredMethod("coverageBit",String.class);bit.setAccessible(true);check((Integer)bit.invoke(null,"getChatToolInfo")==1<<19);check((Integer)bit.invoke(null,"getGroupEnterInfo")==1<<20);
  MiniCallLedger group=new MiniCallLedger();check(group.entry("chat",1,new MiniCallLedger.Observation("getChatToolInfo",5000,"js"))==SEND);check(group.entry("chat",2,new MiniCallLedger.Observation("getGroupEnterInfo",5010,"js"))==SEND);check(group.bridge(new MiniCallLedger.Observation("getGroupEnterInfo",5015,"native"))==MERGED);check(group.bridge(new MiniCallLedger.Observation("getChatToolInfo",5020,"native"))==MERGED);check(group.entry("chat",3,new MiniCallLedger.Observation("getChatToolInfo",5100,"js"))==SEND);check(group.bridge(new MiniCallLedger.Observation("getChatToolInfo",5110,"native"))==MERGED);
  Method accepted=MiniJsEntryProbe.class.getDeclaredMethod("acceptedAuthScope",String.class);accepted.setAccessible(true);check(accepted.invoke(null,"scope.writePhotosAlbum").equals("scope.writePhotosAlbum"));check(accepted.invoke(null,"scope.secret").equals(""));
  MiniCallLedger photo=new MiniCallLedger();for(int call=1;call<=3;call++){long at=2000+call*100;check(photo.entry("photo",call,new MiniCallLedger.Observation("authorize:scope.writePhotosAlbum",at,"js"))==SEND);check(photo.bridge(new MiniCallLedger.Observation("authorize:scope.writePhotosAlbum",at+10,"native"))==MERGED);}check(photo.bridge(new MiniCallLedger.Observation("authorize:scope.camera",2400,"native"))==HOLD);
  MiniCallLedger ledger=new MiniCallLedger();check(ledger.entry("ctx",1,new MiniCallLedger.Observation("authorize:scope.record",1000,"js"))==SEND);
  MiniCallLedger.Observation otherScope=new MiniCallLedger.Observation("authorize:scope.camera",1010,"native");check(ledger.bridge(otherScope)==HOLD);check(ledger.expire(otherScope));
  check(ledger.bridge(new MiniCallLedger.Observation("authorize:scope.record",1010,"native"))==MERGED);
  check(ledger.entry("ctx",2,new MiniCallLedger.Observation("authorize:scope.record",1100,"js"))==SEND);check(ledger.bridge(new MiniCallLedger.Observation("authorize:scope.record",1110,"native"))==MERGED);
  check(ledger.entry("ctx",3,new MiniCallLedger.Observation("startLocationUpdateBackground",1200,"background-js"))==SEND);check(ledger.bridge(new MiniCallLedger.Observation("startLocationUpdateBackground",1210,"background-native"))==MERGED);
  MiniJsEntryProbe.endCapture(cap,"test-stop");check(select.invoke(null,bridge,"authorize")==null);
  System.out.println("PASS P2 native merge: actual runtime selector, unique recent account context, ambiguous/stale/unpolled/ended rejection, non-account fence; one-to-one same-scope ledger and unmatched fallback");
 }
}`;
for(const[name,text]of Object.entries(files)){const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,text)}
const classes=path.join(dir,'classes');fs.mkdirSync(classes);const source=path.resolve(__dirname,'../app/src/main/java/com/pecker/payload');
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-d',classes,...Object.keys(files).map(f=>path.join(dir,f)),...['MiniJsEntryProbe.java','MiniJsEntryScript.java','MiniCallLedger.java'].map(f=>path.join(source,f))],{encoding:'utf8'});
console.log(cp.execFileSync('java',['-ea','-cp',classes,'com.pecker.payload.Harness'],{encoding:'utf8'}).trim());
