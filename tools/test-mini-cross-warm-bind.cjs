const fs=require('fs'),path=require('path'),vm=require('vm'),cp=require('child_process');
const origin=fs.readFileSync(__dirname+'/test-mini-js-lifecycle.cjs','utf8'),start=origin.indexOf('const files=')+12,end=origin.indexOf('\n};',start)+2;
const files=vm.runInNewContext('('+origin.slice(start,end)+')'),dir=fs.mkdtempSync(path.join(require('os').tmpdir(),'pecker-task-control-'));
files['android/os/Handler.java']=files['android/os/Handler.java'].replace('n>10000','n>100000');
files['org/json/JSONObject.java']=files['org/json/JSONObject.java'].replace('public int optInt(String k,int d)','public long optLong(String k,long d){return d;}public int optInt(String k){return optInt(k,0);}public int optInt(String k,int d)');
files['com/pecker/payload/HookerBridge.java']=`package com.pecker.payload;public class HookerBridge{static HookerBridge sInstance=new HookerBridge();static boolean miniEntryProcess(){return true;}public static Object hookNative(Object a,Object b,Object c){return null;}public static String miniCallEvent(String a,String b,long c,MiniJsEntryProbe.Capture d){return null;}public static void sendMiniBehavior(String s){}}`;
files['com/pecker/payload/Harness.java']=`package com.pecker.payload;
import android.os.*;import android.webkit.*;import java.lang.reflect.*;import java.util.*;import static com.pecker.payload.MiniCallLedger.Decision.*;
public class Harness{
 static String a="1234567890abcdef1234567890abcdef",b="abcdef1234567890abcdef1234567890";static boolean automatic=true;
 static class Runtime{int calls,stops;List<ValueCallback<String>> callbacks=new ArrayList<>();public void evaluateJavascript(String code,ValueCallback<String> cb){if(!code.startsWith("(function install")){stops++;return;}calls++;callbacks.add(cb);if(automatic)cb.onReceiveValue("{ready}");}}
 static void check(boolean b){if(!b)throw new AssertionError("time="+SystemClock.now);}
 static Object state(Runtime r)throws Exception{Field f=MiniJsEntryProbe.class.getDeclaredField("runtimes");f.setAccessible(true);return ((Map<?,?>)f.get(null)).get(r);}
 static Object field(Object o,String n)throws Exception{Field f=o.getClass().getDeclaredField(n);f.setAccessible(true);return f.get(o);}
 public static void main(String[]args)throws Exception{
  String mode=args[0];Runtime r=new Runtime();MiniJsEntryProbe.onLaunch(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}));MiniJsEntryProbe.Capture cap=MiniJsEntryProbe.beginCapture(a,"42",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000);
  if(mode.equals("late-task"))automatic=false;
  MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);Object s=state(r),ledger=field(s,"ledger");
  if(mode.equals("late-bind")){
   int before=r.calls;MiniJsEntryProbe.endCapture(cap,"first-task-end");
   String other="wx2222222222222222";
   MiniJsEntryProbe.Capture newer=MiniJsEntryProbe.beginCapture(b,"43",other,60000);
   MiniJsEntryProbe.captureConnected(newer);Handler.advance(1100);
   check(r.calls==before); // Cached runtimes cannot bind a new task by themselves.
   MiniJsEntryProbe.onLaunch(other);Handler.advance(2100);
   check(r.calls>before);check(field(s,"capture")==newer);check((boolean)field(s,"complete"));
  }else if(mode.equals("long")){
   new Handler(Looper.getMainLooper()).postDelayed(new Runnable(){public void run(){check(MiniJsEntryProbe.renewCapture(cap,a,"42",60000));new Handler(Looper.getMainLooper()).postDelayed(this,10000);}},10000);
   Handler.advance(46*60*1000+1000);check(r.calls>9000);check(MiniJsEntryProbe.capture()==cap);check(ledger==field(s,"ledger"));
  }else if(mode.equals("reconnect")){
   MiniJsEntryProbe.captureDisconnected(cap);Handler.advance(20000);check(r.calls==1);
   check(MiniJsEntryProbe.beginCapture(a,"42",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000)==cap);MiniJsEntryProbe.captureConnected(cap);Handler.advance(21000);check(r.calls>1);check(ledger==field(s,"ledger"));check((boolean)field(s,"complete"));
  }else if(mode.equals("late-task")){
   ValueCallback<String> old=r.callbacks.get(0);MiniJsEntryProbe.endCapture(cap,"test-stop");
   MiniJsEntryProbe.Capture newer=MiniJsEntryProbe.beginCapture(b,"43",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000);automatic=true;MiniJsEntryProbe.captureConnected(newer);Handler.advance(2500);
   check(field(s,"capture")==newer);Object fresh=field(s,"ledger");check(ledger!=fresh);check((boolean)field(s,"complete"));
   old.onReceiveValue("scope-rejected:other");check((boolean)field(s,"complete"));check(field(s,"ledger")==fresh);MiniJsEntryProbe.endCapture(cap,"late-stop");check(MiniJsEntryProbe.capture()==newer);check(!MiniJsEntryProbe.renewCapture(cap,a,"42",60000));
  }else if(mode.equals("lease")){
   MiniJsEntryProbe.captureDisconnected(cap);Handler.advance(61001);check(MiniJsEntryProbe.capture()==null);check(r.calls==1);check(cap.stopped);check(r.stops>0);
   MiniJsEntryProbe.Capture next=MiniJsEntryProbe.beginCapture(a,"42",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000);check(next!=cap&&next.epoch>cap.epoch);
  }else if(mode.equals("ledger")){
   MiniCallLedger l=new MiniCallLedger();for(int i=0;i<65010;i++){long at=100000+i*2L;l.pruneBefore(at-31000);check(l.entry("stream-s"+(i/2000),i%2000+1,new MiniCallLedger.Observation("getDeviceInfo",at,"x"))==SEND);}
   check(l.entry("stream-s32",1010,new MiniCallLedger.Observation("getDeviceInfo",230018,"x"))==REPEAT);
   Field f=MiniCallLedger.class.getDeclaredField("seen");f.setAccessible(true);check(((Map<?,?>)f.get(l)).size()<=9);
   l=new MiniCallLedger();check(l.entry("s0",2000,new MiniCallLedger.Observation("getDeviceInfo",100000,"x"))==SEND);check(l.bridge(new MiniCallLedger.Observation("getDeviceInfo",100010,"x"))==MERGED);
   check(l.entry("s1",1,new MiniCallLedger.Observation("getDeviceInfo",100100,"x"))==SEND);check(l.bridge(new MiniCallLedger.Observation("getDeviceInfo",100110,"x"))==MERGED);
  }else throw new AssertionError(mode);
  System.out.println("PASS "+mode+" calls="+r.calls);
 }
}`;
for(const[name,text]of Object.entries(files)){const f=path.join(dir,name);fs.mkdirSync(path.dirname(f),{recursive:true});fs.writeFileSync(f,text)}
const classes=path.join(dir,'classes');fs.mkdirSync(classes,{recursive:true});const source=path.resolve(__dirname,'../app/src/main/java/com/pecker/payload');
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-d',classes,...Object.keys(files).map(f=>path.join(dir,f)),...['MiniJsEntryProbe.java','MiniJsEntryScript.java','MiniCallLedger.java'].map(f=>path.join(source,f))],{encoding:'utf8'});
for(const mode of ['late-bind'])console.log(cp.execFileSync('java',['-cp',classes,'com.pecker.payload.Harness',mode],{encoding:'utf8'}).trim());
