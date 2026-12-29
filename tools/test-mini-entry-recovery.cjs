// Exercise the actual Java check chain with a deterministic clock and evaluator.
const fs=require('fs'),path=require('path'),vm=require('vm'),cp=require('child_process');
const origin=fs.readFileSync(path.join(__dirname,'test-mini-js-lifecycle.cjs'),'utf8');
const start=origin.indexOf('const files=')+12,end=origin.indexOf('\n};',start)+2;
const files=vm.runInNewContext('('+origin.slice(start,end)+')');
const dir=fs.mkdtempSync(path.join(require('os').tmpdir(),'pecker-entry-recovery-'));
files['android/os/Handler.java']=files['android/os/Handler.java'].replace('n>10000','n>100000');
files['org/json/JSONObject.java']=files['org/json/JSONObject.java'].replace('public int optInt(String k,int d)','public long optLong(String k,long d){return d;}public int optInt(String k){return optInt(k,0);}public int optInt(String k,int d)');
files['com/pecker/payload/HookerBridge.java']=`package com.pecker.payload;public class HookerBridge{static HookerBridge sInstance=new HookerBridge();static boolean miniEntryProcess(){return true;}public static Object hookNative(Object a,Object b,Object c){return null;}public static String miniCallEvent(String a,String b,long c,MiniJsEntryProbe.Capture d){return null;}public static void sendMiniBehavior(String s){}}`;
files['com/pecker/payload/Harness.java']=`package com.pecker.payload;
import android.os.*;import android.webkit.*;import android.util.Log;import java.lang.reflect.*;import java.util.*;
public class Harness{
 static final String A="1234567890abcdef1234567890abcdef",B="abcdef1234567890abcdef1234567890";
 static String test;static boolean renew=true;
 public static class Runtime{
  String behavior="unresolved";int calls,stops;List<Long> times=new ArrayList<>();List<ValueCallback<String>> callbacks=new ArrayList<>();
  public void evaluateJavascript(String code,ValueCallback<String> cb){
   if(!code.startsWith("(function install")){stops++;return;}
   calls++;times.add(SystemClock.now);callbacks.add(cb);
   if(behavior.equals("throw"))throw new IllegalStateException();
   if(behavior.equals("missing"))return;
   cb.onReceiveValue(behavior.equals("ready")?"{ready}":behavior.equals("other")?"scope-rejected:other":"scope-rejected:unresolved");
  }
 }
 static void check(boolean ok,String what){if(!ok)throw new AssertionError(test+" "+what+" time="+SystemClock.now);}
 static Object state(Runtime r)throws Exception{Field f=MiniJsEntryProbe.class.getDeclaredField("runtimes");f.setAccessible(true);return ((Map<?,?>)f.get(null)).get(r);}
 static Object field(Object s,String n)throws Exception{Field f=s.getClass().getDeclaredField(n);f.setAccessible(true);return f.get(s);}
 static long number(Object s,String n)throws Exception{return ((Number)field(s,n)).longValue();}
 static boolean flag(Object s,String n)throws Exception{return (boolean)field(s,n);}
 static void advance(long at){check(at>=SystemClock.now,"clock cannot go backwards");Handler.advance(at);}
 static long exhaust(Runtime r,Object s)throws Exception{
  final long limit=SystemClock.now+1000000;
  while(!(number(s,"attempts")==20&&field(s,"active")==null&&number(s,"retryAt")>SystemClock.now)){
   advance(SystemClock.now+100);check(SystemClock.now<limit,"fast checks must reach recovery mode");
  }
  long due=number(s,"retryAt");check(due-SystemClock.now>=29900,"exhaustion must retain slow delay");return due;
 }
 static void unchanged(Object s,Object ledger,MiniJsEntryProbe.Capture cap)throws Exception{
  check(field(s,"ledger")==ledger,"same-session recovery must preserve dedup ledger");
  check(field(s,"capture")==cap,"same-session recovery must preserve owner");
 }
 public static void main(String[]args)throws Exception{
  test=args[0];Runtime r=new Runtime();if(test.equals("timeout-recovery")||test.equals("stale-recovery"))r.behavior="missing";
  if(test.equals("exception-recovery"))r.behavior="throw";if(test.equals("ready-lost"))r.behavior="ready";
  MiniJsEntryProbe.Capture cap=MiniJsEntryProbe.beginCapture(A,"42",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000);
  new Handler(Looper.getMainLooper()).postDelayed(new Runnable(){public void run(){if(!renew)return;MiniJsEntryProbe.renewCapture(cap,A,"42",60000);new Handler(Looper.getMainLooper()).postDelayed(this,10000);}},10000);
  MiniJsEntryProbe.onLaunch(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}));MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);
  Object s=state(r),ledger=field(s,"ledger");if(test.equals("ready-lost")){check(flag(s,"complete"),"initial ready");r.behavior="missing";}
  long due=exhaust(r,s);int before=r.calls;long version=number(s,"scheduleVersion");
  if(test.equals("observation-throttle")){
   for(int i=0;i<200;i++)MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);
   check(r.calls==before,"rediscovery must respect slow gate");check(number(s,"retryAt")==due,"rediscovery must not slide deadline");
   check(number(s,"scheduleVersion")==version,"rediscovery must not multiply timers");
   advance(due-1);check(r.calls==before,"no early slow check");advance(due);check(r.calls==before+1,"single due slow check");
   check(number(s,"attempts")==20,"attempt counter saturates");unchanged(s,ledger,cap);
  }else if(test.equals("slow-reconnect")){
   MiniJsEntryProbe.captureDisconnected(cap);advance(SystemClock.now+10000);check(r.calls==before,"no evaluation while disconnected");
   check(MiniJsEntryProbe.beginCapture(A,"42",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000)==cap,"same execution reconnect");
   r.behavior="ready";MiniJsEntryProbe.captureConnected(cap);advance(SystemClock.now);
   check(number(s,"retryAt")==due,"reconnect retains original due");check(number(s,"scheduledAt")==due,"reconnect rearms remaining timer");
   advance(due-1);check(r.calls==before,"reconnect cannot bypass remaining delay");advance(due);check(r.calls==before+1,"reconnect resumes at original deadline");
   check(flag(s,"complete"),"reconnected runtime recovers");unchanged(s,ledger,cap);
  }else if(test.equals("stop-fence")){
   MiniJsEntryProbe.endCapture(cap,"test-stop");advance(SystemClock.now+120000);MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);
   check(r.calls==before,"STOP cannot resurrect slow work");check(cap.stopped,"STOP flag");check(r.stops>0,"JS close emitted");
  }else if(test.equals("lease-fence")){
   renew=false;long expiry=cap.until;advance(expiry+1);int expiredCalls=r.calls;check(cap.stopped,"lease expired");
   advance(expiry+120000);MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(r.calls==expiredCalls,"expired lease cannot resurrect slow work");
  }else if(test.equals("other-fence")){
   r.behavior="other";advance(due);int rejectedCalls=r.calls;check(flag(s,"stopped"),"confirmed other app stops");
   advance(due+120000);r.behavior="ready";MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(r.calls==rejectedCalls,"other app cannot be retried under same grant");
  }else if(test.equals("new-session-fence")){
   MiniJsEntryProbe.endCapture(cap,"test-switch");MiniJsEntryProbe.Capture next=MiniJsEntryProbe.beginCapture(B,"43",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000);
   r.behavior="ready";MiniJsEntryProbe.captureConnected(next);advance(SystemClock.now);check(field(s,"capture")==next,"new owner installed");
   Object fresh=field(s,"ledger");check(fresh!=ledger,"new execution gets new ledger");advance(due);check(field(s,"capture")==next&&field(s,"ledger")==fresh,"old timer cannot alter new session");
   check(flag(s,"complete"),"new session remains ready");
  }else{
   r.behavior="ready";advance(due-1);check(r.calls==before,"not before recovery due");advance(due);
   check(r.calls==before+1,"one recovery evaluation");check(flag(s,"complete"),"recovered after exhausted budget");check(number(s,"attempts")==1,"ready restores fast budget");unchanged(s,ledger,cap);
   if(test.equals("stale-recovery")){
    long readyVersion=number(s,"scheduleVersion");r.callbacks.get(0).onReceiveValue("scope-rejected:other");
    check(flag(s,"complete")&&!flag(s,"stopped"),"late expired result cannot overwrite recovered state");
    check(number(s,"scheduleVersion")==readyVersion,"stale callback cannot replace recovery schedule");unchanged(s,ledger,cap);
   }
   advance(due+900);check(r.calls>=before+4,"ready resumes fast polling");
  }
  check(Log.lines.stream().noneMatch(x->x.contains("reason=attempt-cap")),"no permanent attempt-cap stop");
  System.out.println("PASS "+test+" calls="+r.calls+" recoveryDue="+due);
 }
}`;
for(const [name,text] of Object.entries(files)){const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,text);}
const classes=path.join(dir,'classes');fs.mkdirSync(classes,{recursive:true});
const source=path.resolve(__dirname,'../app/src/main/java/com/pecker/payload');
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-d',classes,...Object.keys(files).map(f=>path.join(dir,f)),...['MiniJsEntryProbe.java','MiniJsEntryScript.java','MiniCallLedger.java'].map(f=>path.join(source,f))],{encoding:'utf8'});
for(const mode of ['unresolved-recovery','timeout-recovery','exception-recovery','ready-lost','observation-throttle','slow-reconnect','stale-recovery','other-fence','stop-fence','lease-fence','new-session-fence'])console.log(cp.execFileSync('java',['-cp',classes,'com.pecker.payload.Harness',mode],{encoding:'utf8'}).trim());
