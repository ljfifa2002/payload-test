const fs=require('fs'),path=require('path'),cp=require('child_process');
const dir=fs.mkdtempSync(path.join(require('os').tmpdir(),'pecker-mini-lifecycle-'));
const source=path.resolve(__dirname,'../app/src/main/java/com/pecker/payload');
const files={
  "android/os/SystemClock.java": "package android.os; public class SystemClock {public static long now=1000;public static long elapsedRealtime(){return now;}}",
  "android/os/Looper.java": "package android.os; public class Looper {public static Looper getMainLooper(){return new Looper();}}",
  "android/os/Process.java": "package android.os; public class Process {public static int myPid(){return 1;}}",
  "android/os/Handler.java": "package android.os;import java.util.*; public class Handler {static class Item {long at;Runnable fn;Item(long a,Runnable r){at=a;fn=r;}}static PriorityQueue<Item> q=new PriorityQueue<>(Comparator.comparingLong(i->i.at));public Handler(Looper x){} public boolean post(Runnable r){return postDelayed(r,0);}public boolean postDelayed(Runnable r,long d){q.add(new Item(SystemClock.now+d,r));return true;}public static void advance(long end){int n=0;while(!q.isEmpty()&&q.peek().at<=end){if(++n>10000)throw new Error();Item i=q.remove();SystemClock.now=i.at;i.fn.run();}SystemClock.now=end;}}",
  "android/util/Log.java": "package android.util;import java.util.*;public class Log {public static List<String> lines=new ArrayList<>();public static int i(String t,String s){lines.add(s);return 0;}public static int w(String t,String s){lines.add(s);return 0;}}",
  "android/webkit/ValueCallback.java": "package android.webkit;public interface ValueCallback<T>{void onReceiveValue(T value);}",
  "org/json/JSONException.java": "package org.json;public class JSONException extends Exception{}",
  "org/json/JSONObject.java": "package org.json;public class JSONObject{String text=\"\";public JSONObject(){}public JSONObject(String s){text=s;}public Object opt(String k){return null;}public JSONObject put(String k,Object v){return this;}public String optString(String k){return optString(k,\"\");}public String optString(String k,String d){return k.equals(\"status\")?\"ready:3\":d;}public int optInt(String k,int d){return k.equals(\"coverage\")?(text.contains(\"expanded\")?16383:7):d;}public JSONArray optJSONArray(String k){return null;}public JSONObject optJSONObject(String k){return null;}public String getString(String k){return \"\";}public int getInt(String k){return 0;}public long getLong(String k){return 0;}}",
  "org/json/JSONArray.java": "package org.json;public class JSONArray{public JSONArray put(Object v){return this;}public String optString(int n){return \"\";}public int length(){return 0;}public Object get(int n){return null;}}",
  "org/json/JSONTokener.java": "package org.json;public class JSONTokener{String s;public JSONTokener(String s){this.s=s;}public Object nextValue(){return s.startsWith(\"{\")?new JSONObject(s):s;}}",
  "com/pecker/payload/HookerBridge.java": "package com.pecker.payload;public class HookerBridge{public static Object hookNative(Object a,Object b,Object c){return null;}public static String miniCallEvent(String a,String b,long c){return null;}public static void sendMiniBehavior(String s){}}",
  "com/pecker/payload/Harness.java": "package com.pecker.payload;import android.os.*;import android.webkit.*;import android.util.Log;import java.lang.reflect.*;import java.util.*;public class Harness {static String mode;static int calls,callbacks;public static class Runtime {public void evaluateJavascript(String s,ValueCallback<String> cb){calls++;if(mode.equals(\"throw\"))throw new IllegalStateException();if(mode.equals(\"missing\"))return;String status=mode.equals(\"other\")?\"scope-rejected:other\":mode.equals(\"no-wx\")?\"no-wx:4\":mode.equals(\"recover\")&&calls>3?\"{ready}\":\"scope-rejected:unresolved\";callbacks++;cb.onReceiveValue(status);}}public static void main(String[] args)throws Exception{mode=args[0];Runtime r=new Runtime();MiniJsEntryProbe.onLaunch(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}));MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);Handler.advance(61000);Field f=MiniJsEntryProbe.class.getDeclaredField(\"runtimes\");f.setAccessible(true);Object state=((Map<?,?>)f.get(null)).get(r);StringBuilder b=new StringBuilder(\"calls=\"+calls+\" callbacks=\"+callbacks);for(String n:new String[]{\"attempts\",\"polling\",\"complete\",\"coverage\"}){Field v=state.getClass().getDeclaredField(n);v.setAccessible(true);b.append(\" \"+n+\"=\"+v.get(state));}System.out.println(b);for(String l:Log.lines)if(l.contains(\"chain-stop\")||l.contains(\"callback-pending\"))System.out.println(l.substring(l.indexOf(\"event=\")));}}"
};
files['org/json/JSONObject.java']=files['org/json/JSONObject.java'].replace('public int optInt(String k,int d)','public int optInt(String k){return optInt(k,0);}public int optInt(String k,int d)');
files['org/json/JSONObject.java']=files['org/json/JSONObject.java'].replace('public int optInt(String k,int d)','public long optLong(String k,long d){return d;}public int optInt(String k,int d)');
files['com/pecker/payload/HookerBridge.java']=`package com.pecker.payload;public class HookerBridge{static HookerBridge sInstance=new HookerBridge();static boolean miniEntryProcess(){return true;}public static Object hookNative(Object a,Object b,Object c){return null;}public static String miniCallEvent(String a,String b,long c){return null;}public static String miniCallEvent(String a,String b,long c,MiniJsEntryProbe.Capture d){return null;}public static void sendMiniBehavior(String s){}}`;
files['com/pecker/payload/Harness.java']=`package com.pecker.payload;
import android.os.*;import android.webkit.*;import android.util.Log;import java.lang.reflect.*;import java.util.*;
public class Harness {
 static String mode;static int calls;static List<ValueCallback<String>> callbacks=new ArrayList<>();
 public static class Runtime {public void evaluateJavascript(String s,ValueCallback<String> cb){calls++;callbacks.add(cb);if(mode.equals("cross-thread")){Thread t=new Thread(()->cb.onReceiveValue("{ready}"));t.start();try{t.join(1000);}catch(InterruptedException e){throw new RuntimeException(e);}if(t.isAlive())throw new AssertionError("evaluator lock held");}if(mode.equals("throw"))throw new IllegalStateException();if(mode.equals("normal"))cb.onReceiveValue("{ready}");if(mode.equals("expanded"))cb.onReceiveValue("{expanded}");if(mode.equals("other"))cb.onReceiveValue("scope-rejected:other");if(mode.equals("unresolved"))cb.onReceiveValue("scope-rejected:unresolved");}}
 static void check(boolean ok){if(!ok)throw new AssertionError("mode="+mode+" calls="+calls+" time="+SystemClock.now);}
 static Object state(Runtime r)throws Exception{Field f=MiniJsEntryProbe.class.getDeclaredField("runtimes");f.setAccessible(true);return ((Map<?,?>)f.get(null)).get(r);}
 static Object field(Object s,String name)throws Exception{Field f=s.getClass().getDeclaredField(name);f.setAccessible(true);return f.get(s);}
 static long count(String token){return Log.lines.stream().filter(l->l.contains(token)).count();}
 public static void main(String[]args)throws Exception{
  mode=args[0];Runtime r=new Runtime();MiniJsEntryProbe.Capture owner=MiniJsEntryProbe.beginCapture("1234567890abcdef1234567890abcdef","42",String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),60000);new Handler(Looper.getMainLooper()).postDelayed(new Runnable(){public void run(){MiniJsEntryProbe.renewCapture(owner,owner.id,owner.task,60000);new Handler(Looper.getMainLooper()).postDelayed(this,10000);}},10000);MiniJsEntryProbe.onLaunch(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}));
  MiniJsEntryProbe.considerRuntime("other",r);check(calls==0);
  MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);Object s=state(r);check(calls==1);
  if(mode.equals("expanded")){
   Handler.advance(1100);check((int)field(s,"coverage")==16383);check((boolean)field(s,"polling"));
  }else if(mode.equals("missing")){
   Handler.advance(5999);check(calls==1);for(int i=0;i<50;i++)MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(calls==1);
   Handler.advance(6000);check(field(s,"active")==null);Handler.advance(7000);MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(calls==1);
   Handler.advance(7500);check(calls==2);check(count("reason=callback-timeout")==1);Handler.advance(500000);check(calls>20&&calls<=24);check((int)field(s,"attempts")==20);check(field(s,"active")==null);check(count("reason=attempt-cap")==0);
  }else if(mode.equals("late")){
   Handler.advance(7500);check(calls==2);ValueCallback<String> newest=callbacks.get(1);newest.onReceiveValue("{ready}");check((boolean)field(s,"polling"));long version=(long)field(s,"scheduleVersion");
   callbacks.get(0).onReceiveValue("scope-rejected:other");check((boolean)field(s,"polling"));check((int)field(s,"coverage")==7);check(!(boolean)field(s,"stopped"));check(version==(long)field(s,"scheduleVersion"));check(count("callback-stale")==1);
   newest.onReceiveValue("scope-rejected:other");check((boolean)field(s,"polling"));check(count("callback-duplicate")==1);Handler.advance(7800);check(calls==3);
  }else if(mode.equals("deadline")){
   SystemClock.now=6001;callbacks.get(0).onReceiveValue("{ready}");check(!(boolean)field(s,"polling"));check(count("reason=callback-deadline")==1);Handler.advance(7501);check(calls==2);
  }else if(mode.equals("ticket")){
   Handler.advance(1100);callbacks.get(0).onReceiveValue("scope-rejected:unresolved");Handler.advance(2100);MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(calls==2);callbacks.get(1).onReceiveValue("{ready}");Handler.advance(2600);check(calls==3);check(count("retry-stale")>=1);
  }else if(mode.equals("cross-thread")){
   Handler.advance(2000);check(calls==4);check((boolean)field(s,"complete"));check(count("check-expired")==0);
  }else if(mode.equals("normal")){
   Handler.advance(61000);check(calls==201);check(count("check-expired")==0);check((boolean)field(s,"complete"));check((int)field(s,"attempts")==1);
  }else if(mode.equals("other")){
   Handler.advance(61000);MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(calls==1);check((boolean)field(s,"stopped"));
  }else if(mode.equals("unresolved")){
   Handler.advance(61000);check(calls==21);check((int)field(s,"attempts")==20);check(count("check-expired")==0);
  }else if(mode.equals("throw")){
   Handler.advance(500000);check(calls>20&&calls<=29);check(count("reason=evaluate-exception")==calls);check(field(s,"active")==null);
  }else if(mode.equals("expiry")){
   SystemClock.now=1801001;callbacks.get(0).onReceiveValue("{ready}");check(!(boolean)field(s,"polling"));MiniJsEntryProbe.considerRuntime(String.valueOf(new char[]{119,120,55,53,101,101,51,50,48,98,53,56,57,98,102,56,57,54}),r);check(calls==1);
  }else if(mode.equals("stale-100s")){
   Handler.advance(104000);int before=calls;long version=(long)field(s,"scheduleVersion");callbacks.get(0).onReceiveValue("{ready}");check(!(boolean)field(s,"polling"));check(version==(long)field(s,"scheduleVersion"));check(calls==before);check(count("callback-stale")==1);
  }else throw new AssertionError(mode);
  System.out.println("PASS "+mode+" calls="+calls);
 }
}`;
for(const[name,text]of Object.entries(files)){const f=path.join(dir,name);fs.mkdirSync(path.dirname(f),{recursive:true});fs.writeFileSync(f,text)}
const classes=path.join(dir,'classes');fs.mkdirSync(classes,{recursive:true});
cp.execFileSync('javac',['--release','11','-encoding','UTF-8','-d',classes,...Object.keys(files).map(f=>path.join(dir,f)),...['MiniJsEntryProbe.java','MiniJsEntryScript.java','MiniCallLedger.java'].map(f=>path.join(source,f))],{encoding:'utf8'});
for(const mode of ['expanded','missing','late','deadline','ticket','cross-thread','normal','other','unresolved','throw','expiry','stale-100s'])console.log(cp.execFileSync('java',['-cp',classes,'com.pecker.payload.Harness',mode],{encoding:'utf8'}).trim());
