package com.pecker.payload;

import android.os.SystemClock;
import android.util.Log;
import android.webkit.ValueCallback;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONObject;

/** Entry reporting for the owned probe applet only. */
public final class MiniJsEntryProbe {
    private static final boolean ENABLED = true;
    static final String TARGET = "wx75ee320b589bf896";
    private static final String TAG = "payload-js-entry";
    private static final Map<Object, RuntimeState> runtimes = Collections.synchronizedMap(new WeakHashMap<>());
    private static final AtomicLong nextRuntime = new AtomicLong();
    // Wait for the bound app's launch before spending the readiness budget.
    // No script is evaluated for an unknown or different app.
    private static volatile long started = -1;
    private static final Map<Object, Boolean> pending = new WeakHashMap<>();
    private static boolean bound;

    static void onLaunch(String appId) {
        if (!ENABLED) return;
        Object[] candidates;
        synchronized (pending) {
            if (bound) return;
            bound = true;
            if (!TARGET.equals(appId)) { pending.clear(); return; }
            started = SystemClock.elapsedRealtime();
            candidates = pending.keySet().toArray();
            pending.clear();
        }
        Log.i(TAG, "probe launch pending=" + candidates.length);
        if (candidates.length > 0) {
            new android.os.Handler(android.os.Looper.getMainLooper()).post(() -> {
                for (Object candidate : candidates) considerRuntime(TARGET, candidate);
            });
        }
    }

    private static void observed(Object runtime) {
        if (runtime == null) return;
        synchronized (pending) {
            if (!bound) {
                if (pending.size() < 16) pending.put(runtime, Boolean.TRUE);
                return;
            }
        }
        if (started >= 0) considerRuntime(TARGET, runtime);
    }
    private static Method evalBackup;
    public static final class EvalHook {
        public Object invoke(Object[] args) throws Throwable {
            Object result;
            try { result=evalBackup.invoke(args[0],args[1],args[2]); }
            catch (InvocationTargetException e) { throw e.getCause(); }
            try { observed(args[0]); } catch (Throwable ignored) {}
            return result;
        }
    }

    private static final class RuntimeState {
        final String id = "p" + android.os.Process.myPid() + "r" + nextRuntime.incrementAndGet();
        long attempted;
        int attempts;
        boolean polling;
        boolean complete;
        int coverage;
        final MiniCallLedger ledger = new MiniCallLedger();
        String lastStatus="";
    }
    static int install(ClassLoader loader) {
        if(!ENABLED)return 0;
        try {
            Class<?> context=Class.forName("sl.d0",false,loader), callback=Class.forName("sl.w0",false,loader);
            Method method=context.getDeclaredMethod("d",String.class,callback);
            Method handler=EvalHook.class.getDeclaredMethod("invoke",Object[].class);
            method.setAccessible(true); handler.setAccessible(true);
            Object backup=HookerBridge.hookNative(method,new EvalHook(),handler);
            if (backup instanceof Method) {
                evalBackup=(Method)backup; evalBackup.setAccessible(true);
                Log.i(TAG,"JS entry reporting enabled for probe applet");
                return 1;
            }
        } catch(Throwable t) { Log.w(TAG,"context evaluator unavailable: "+t.getClass().getSimpleName()); }
        return 0;
    }

    private static Object normalizeRuntime(Object runtime) {
        if (runtime!=null && "ku1.o".equals(runtime.getClass().getName())) {
            try {
                Object reference=runtime.getClass().getField("e").get(runtime);
                if(reference instanceof java.lang.ref.Reference) {
                    Object context=((java.lang.ref.Reference<?>)reference).get();
                    if(context!=null && "sl.d0".equals(context.getClass().getName()))return context;
                }
            } catch(Throwable ignored) {}
        }
        return runtime;
    }

    private static final String PRIVACY = "webapi_getwxauserprivacyauthinfo";

    private static boolean targetApi(String api) {
        return "getDeviceInfo".equals(api) || "getNetworkType".equals(api) || "getPrivacySetting".equals(api);
    }

    // App-owned fixture calls are distinct from the three bridge-backed queries.
    private static boolean fixtureApi(String api) {
        return "getRendererUserAgent".equals(api) || "readFile".equals(api)
                || "readFileSync".equals(api) || "copyFile".equals(api) || "copyFileSync".equals(api);
    }

    private static void entry(RuntimeState state, JSONObject event) {
        if (!"enter".equals(event.optString("phase"))) return;
        try {
            String api = event.getString("api");
            String context = event.getString("context");
            int id = event.getInt("id");
            long at = event.getLong("at");
            long now = System.currentTimeMillis();
            boolean fixture = "probe-runner".equals(event.optString("origin"));
            if (!(fixture ? fixtureApi(api) : targetApi(api))
                    || !TARGET.equals(event.optString("appId")) || !state.id.equals(event.optString("runtime"))
                    || !context.matches(state.id + "-[a-z0-9]{1,16}") || id < 1 || id > 2000
                    || at < now - 30000 || at > now + 1000 || event.optInt("v") != 1
                    || !"eval-queue".equals(event.optString("transport"))
                    || SystemClock.elapsedRealtime() - started > 1800000) return;
            report(state.ledger, fixture ? "probe-runner" : "js-entry", api, context, id, at);
        } catch (Exception ignored) { Log.w(TAG,"invalid JS observation"); }
    }

    private static void report(MiniCallLedger ledger, String source, String api,
                               String context, int id, long at) throws org.json.JSONException {
            // Keep the existing Relay rule names, including the privacy composite key.
            JSONObject data = new JSONObject().put("source",source).put("api",api)
                    .put("context",context).put("callId",id);
            if ("probe-runner".equals(source)) data.put("phase", "attempt");
            String method = api;
            if ("getPrivacySetting".equals(api)) {
                method = "operateWXData";
                data.put("data", new JSONObject().put("api_name",PRIVACY));
            }
            String line = HookerBridge.miniCallEvent(method, data.toString(), at);
            if (line == null) return;
            MiniCallLedger.Observation observation = new MiniCallLedger.Observation(api, at, line);
            MiniCallLedger.Decision decision = ledger.entry(context, id, observation);
            if (decision == MiniCallLedger.Decision.REPEAT) return;
            HookerBridge.sendMiniBehavior(line);
            Log.i(TAG, data.put("decision",decision.name()).put("at",at).toString());
    }

    // Android sometimes supplies no runtime on operateWXData. In that case
    // accept only one live, recently polled, appId-verified JS context.
    private static RuntimeState bridgeRuntime(Object runtime, String api) {
        Object normalized = normalizeRuntime(runtime);
        int bit = "getDeviceInfo".equals(api) ? 1 : "getNetworkType".equals(api) ? 2 : 4;
        synchronized (runtimes) {
            RuntimeState direct = normalized == null ? null : runtimes.get(normalized);
            if (direct != null && direct.polling && (direct.coverage & bit) != 0) return direct;
            if (normalized != null && "sl.d0".equals(normalized.getClass().getName())) return null;
            RuntimeState only = null;
            long now = SystemClock.elapsedRealtime();
            for (RuntimeState state : runtimes.values()) {
                if (!state.polling || (state.coverage & bit) == 0 || now - state.attempted > 1500) continue;
                if (only != null) return null;
                only = state;
            }
            return only;
        }
    }

    // Return true only when this ledger took ownership of a bridge event.
    static boolean routeBridge(String appId, Object runtime, String method, String data, long at, String line) {
        if (!ENABLED || !TARGET.equals(appId)) return false;
        try {
            String api = method;
            if ("operateWXData".equals(method)) {
                if (!data.contains(PRIVACY)) return false;
                JSONObject inner = new JSONObject(data).optJSONObject("data");
                if (inner == null || !PRIVACY.equals(inner.optString("api_name"))) return false;
                api = "getPrivacySetting";
            }
            if (!targetApi(api)) return false;
            RuntimeState state = bridgeRuntime(runtime, api);
            if (state == null) return false;
            MiniCallLedger ledger = state.ledger;
            String runtimeId = state.id;
            MiniCallLedger.Observation observation = new MiniCallLedger.Observation(api, at, line);
            MiniCallLedger.Decision decision = ledger.bridge(observation);
            Log.i(TAG, "bridge runtime=" + runtimeId + " api=" + api + " at=" + at + " decision=" + decision
                    + " runtimeProvided=" + (runtime != null));
            if (decision == MiniCallLedger.Decision.MERGED) return true;
            if (decision != MiniCallLedger.Decision.HOLD) return false;
            // No shared call ID is available on the bridge. Let the JS queue drain
            // first. A native-only call must still be delivered with its original time.
            if (new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
                if (ledger.expire(observation)) {
                    HookerBridge.sendMiniBehavior(observation.line);
                    Log.i(TAG, "bridge fallback runtime=" + runtimeId + " api=" + observation.api);
                }
            }, MiniCallLedger.WAIT_MS)) return true;
            return !ledger.expire(observation);
        } catch (Exception ex) {
            Log.w(TAG, "bridge passthrough: " + ex.getClass().getSimpleName());
            return false;
        }
    }



    static void considerRuntime(String appId, Object runtime) {
        if(!ENABLED)return;
        if (started < 0 || !TARGET.equals(appId) || runtime==null || SystemClock.elapsedRealtime()-started>1800000) return;
        runtime=normalizeRuntime(runtime);
        RuntimeState state;
        synchronized(runtimes) {
            state=runtimes.get(runtime);
            if (state==null) {
                if (runtimes.size()>=16) return;
                state=new RuntimeState(); runtimes.put(runtime,state);
            }
            long now=SystemClock.elapsedRealtime();
            if ((!state.polling && state.attempts>=20) || now-state.attempted<(state.polling?200:1000)) return;
            state.attempted=now; if(!state.polling)state.attempts++;
        }
        final RuntimeState current=state;
        final java.lang.ref.WeakReference<Object> contextRef=new java.lang.ref.WeakReference<>(runtime);
        try {
            ValueCallback<String> onResult=(ValueCallback<String>)value -> {
                    // Drain only bounded, validated metadata through the evaluator callback.
                    String statusValue=value;
                    if(value!=null && value.length()<=65536)try {
                        Object decoded=new org.json.JSONTokener(value).nextValue();
                        if(decoded instanceof String && ((String)decoded).startsWith("{"))decoded=new org.json.JSONTokener((String)decoded).nextValue();
                        if(decoded instanceof JSONObject) {
                            JSONObject packet=(JSONObject)decoded;
                            synchronized (runtimes) { current.coverage = packet.optInt("coverage", 0) & 7; }
                            statusValue=packet.optString("status","");
                            org.json.JSONArray events=packet.optJSONArray("events");
                            if(events!=null && events.length()<=64)for(int i=0;i<events.length();i++) {
                                Object event=events.get(i);if(event instanceof JSONObject)entry(current, (JSONObject)event);
                            }
                            int dropped=packet.optInt("dropped",0);
                            if(dropped>0)Log.w(TAG,"event buffer overflow runtime="+current.id+" dropped="+dropped);
                        }
                    }catch(Throwable ignored){}
                    value=statusValue;
                    // Only fixed status words are logged, never arbitrary evaluator results.
                    String status=value!=null && value.contains("ready:3")?"ready:3":
                        value!=null && value.contains("ready:")?"partial":
                        value!=null && value.contains("no-wx")?"no-wx":
                        value!=null && value.contains("no-transport")?"no-transport":
                        value!=null && value.contains("scope-rejected")?"scope-rejected":"unavailable";
                    java.util.regex.Matcher diagnostic=java.util.regex.Pattern.compile("no-wx:[0-9]{1,3}").matcher(value==null?"":value);
                    if(diagnostic.find())status=diagnostic.group();
                    java.util.regex.Matcher flags=java.util.regex.Pattern.compile("ready:[0-3];flags:(?:[01]{4}|none),(?:[01]{4}|none),(?:[01]{4}|none)").matcher(value==null?"":value);
                    if(flags.find())status=flags.group();
                    java.util.regex.Matcher scope=java.util.regex.Pattern.compile("scope-rejected:(?:other|unresolved|missing)").matcher(value==null?"":value);
                    if(scope.find())status=scope.group();
                    synchronized (runtimes) {
                        current.polling = status.startsWith("ready:") && current.coverage != 0;
                        current.complete = current.polling && current.coverage == 7;
                        if (!status.equals(current.lastStatus)) {
                            Log.i(TAG, "install runtime=" + current.id + " status=" + status);
                            current.lastStatus = status;
                        }
                    }
                    if (!"scope-rejected:other".equals(status) && (current.polling || current.attempts<20) && SystemClock.elapsedRealtime()-started<1800000) {
                        new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(()->{
                            Object context=contextRef.get();
                            if(context!=null)considerRuntime(TARGET,context);
                        },current.complete ? 300 : current.polling ? 500 : 1500);
                    }
                };
            String script=MiniJsEntryScript.SOURCE.replace("__RUNTIME_ID__","\""+state.id+"\"");
            if("sl.d0".equals(runtime.getClass().getName()) && evalBackup!=null) {
                Class<?> callback=evalBackup.getParameterTypes()[1];
                Object proxy=java.lang.reflect.Proxy.newProxyInstance(callback.getClassLoader(),new Class<?>[]{callback},(object,method,args)->{
                    if("a".equals(method.getName())&&args!=null&&args.length>0){onResult.onReceiveValue(args[0] instanceof String?(String)args[0]:null);return null;}
                    if("hashCode".equals(method.getName()))return System.identityHashCode(object);
                    if("equals".equals(method.getName()))return object==args[0];
                    if("toString".equals(method.getName()))return "PeckerJsEntryResult";
                    return null;
                });
                evalBackup.invoke(runtime,script,proxy);
            } else {
                Method evaluate=runtime.getClass().getMethod("evaluateJavascript",String.class,ValueCallback.class);
                evaluate.setAccessible(true); evaluate.invoke(runtime,script,onResult);
            }
        } catch (Throwable t) { Log.w(TAG,"evaluate unavailable runtime="+state.id+" class="+runtime.getClass().getName()+" error="+t.getClass().getSimpleName()); }
    }
}
