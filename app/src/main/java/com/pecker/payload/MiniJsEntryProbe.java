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

/** Entry reporting within one explicit or launch-discovered task appId. */
public final class MiniJsEntryProbe {
    private static final boolean ENABLED = true;
    private static volatile String launchedAppId = "";
    private static final String TAG = "payload-js-entry";
    private static final Map<Object, RuntimeState> runtimes = Collections.synchronizedMap(new WeakHashMap<>());
    private static final AtomicLong nextRuntime = new AtomicLong();
    // Wait for the bound app's launch before spending the fast readiness budget.
    // No script is evaluated for an unknown or different app.
    private static volatile long started = -1;
    private static final AtomicLong diagnosticChecks = new AtomicLong();
    private static final class CheckDiagnostic {
        final long id = diagnosticChecks.incrementAndGet();
        final long began = SystemClock.elapsedRealtime();
        final int attempt;
        volatile boolean callback;
        boolean expired;
        final Capture capture=MiniJsEntryProbe.capture;
        CheckDiagnostic(int attempt) { this.attempt = attempt; }
    }
    // Fixed metadata only; never log arbitrary evaluator results.
    private static void diagnostic(RuntimeState state, CheckDiagnostic check, String event, String detail) {
        try {
            long now = SystemClock.elapsedRealtime();
            Log.i(TAG, "chain-v1 runtime=" + (state == null ? "none" : state.id)
                    + " check=" + (check == null ? 0 : check.id)
                    + " attempt=" + (check == null ? (state == null ? 0 : state.attempts) : check.attempt)
                    + " mono=" + now + " wall=" + System.currentTimeMillis()
                    + " boundAge=" + (started < 0 ? -1 : now - started)
                    + " elapsed=" + (check == null ? -1 : now - check.began)
                    + " event=" + event + " " + detail);
        } catch (Throwable ignored) {}
    }
    static final class Capture {
        final String id, task;
        volatile String appId;
        final long epoch;
        volatile long until;
        volatile boolean connected, stopped;
        boolean watched;
        final AtomicLong events=new AtomicLong();
        Capture(String id,String task,String appId,long epoch,long lease) {
            this.id=id;this.task=task;this.appId=appId;this.epoch=epoch;
            until=SystemClock.elapsedRealtime()+lease;connected=true;
        }
    }
    private static volatile Capture capture;
    private static final String captureProcess=android.os.Process.myPid()+"-"+SystemClock.elapsedRealtime();
    static String captureProcessId(){return captureProcess;}
    private static final AtomicLong captureEpochs=new AtomicLong();
    private static final Map<Object,Boolean> knownContexts=new WeakHashMap<>();
    static Capture capture() { Capture c=capture;return captureLive(c)?c:null; }
    static boolean captureLive(Capture c) { return c!=null&&c==capture&&!c.stopped&&SystemClock.elapsedRealtime()<c.until; }
    private static boolean entryLive(Capture c) { return captureLive(c)&&c.appId.matches("wx[a-f0-9]{16}"); }
    static boolean targetsApplet(String appId) { Capture c=capture;return entryLive(c)&&c.appId.equals(appId); }
    static boolean foregroundLaunchAllowed(String activityName,Capture owner) {
        return activityName!=null&&activityName.matches("com\\.tencent\\.mm\\.plugin\\.appbrand\\.ui\\.AppBrandUI[0-9]{0,2}")
                &&captureLive(owner)&&owner.connected;
    }
    // Called only from a fresh launch/resume event, never a cached runtime scan.
    static boolean claimLaunchedApplet(String appId,boolean freshLaunch) {
        if(appId==null||!appId.matches("wx[a-f0-9]{16}"))return false;
        synchronized(runtimes) {
            Capture c=capture;
            if(!captureLive(c)||!c.connected)return false;
            if(c.appId.isEmpty()) {
                if(!freshLaunch)return false;
                c.appId=appId;
            }
            return c.appId.equals(appId);
        }
    }
    private static String targetAppId(){Capture c=capture;return entryLive(c)?c.appId:"";}
    static String captureFields(Capture c) {
        return ",\"captureSession\":\""+c.id+"\",\"captureTask\":\""+c.task+"\",\"captureEpoch\":"+c.epoch+",\"captureProcess\":\""+captureProcess+"\",\"captureEvent\":"+c.events.incrementAndGet();
    }
    static Capture beginCapture(String id,String task,String appId,long lease) {
        if(!id.matches("[a-f0-9]{32}")||!task.matches("[0-9]{1,22}")
                ||!(appId.isEmpty()||appId.matches("wx[a-f0-9]{16}"))||lease<15000||lease>120000)
            throw new IllegalArgumentException("invalid capture grant");
        final Capture next;
        synchronized(runtimes) {
            Capture old=capture;
            if(old!=null&&captureLive(old)&&old.id.equals(id)&&old.task.equals(task)&&(appId.isEmpty()||old.appId.equals(appId))) {
                next=old;next.until=SystemClock.elapsedRealtime()+lease;next.connected=true;
            } else {
                if(old!=null){old.stopped=true;old.connected=false;}
                next=new Capture(id,task,appId,captureEpochs.incrementAndGet(),lease);capture=next;
                started=-1;bound=false;
                if(appId.isEmpty())launchedAppId="";
                synchronized(targetRoots){targetRoots.clear();}
            }
        }
        Log.i(TAG,"task-session-v1 start task="+task+" session="+id+" epoch="+next.epoch);
        if(entryLive(next))onLaunch(launchedAppId);
        synchronized(next){if(!next.watched){next.watched=true;watchCapture(next);}}
        return next;
    }
    private static void watchCapture(Capture owner){
        android.os.Looper main=android.os.Looper.getMainLooper();if(main==null)return;
        new android.os.Handler(main).postDelayed(()->{
            if(owner!=capture||owner.stopped)return;
            if(SystemClock.elapsedRealtime()>=owner.until)endCapture(owner,"lease-expired");
            else watchCapture(owner);
        },Math.max(1,owner.until-SystemClock.elapsedRealtime()));
    }
    static boolean renewCapture(Capture c,String id,String task,long lease) {
        synchronized(runtimes) {
            if(!captureLive(c)||!c.id.equals(id)||!c.task.equals(task)||lease<15000||lease>120000)return false;
            c.until=SystemClock.elapsedRealtime()+lease;return true;
        }
    }
    static void captureConnected(Capture c) {
        if(!captureLive(c))return;
        c.connected=true;
        android.os.Looper main=android.os.Looper.getMainLooper();if(main==null)return;
        new android.os.Handler(main).post(()->{
            if(!entryLive(c))return;
            onLaunch(launchedAppId);
            Object[] contexts;synchronized(knownContexts){contexts=knownContexts.keySet().toArray();}
            for(Object context:contexts)considerRuntime(c.appId,context);
        });
    }
    static void captureDisconnected(Capture c) {
        synchronized(runtimes) {
            if(c!=capture)return;c.connected=false;
            for(RuntimeState state:runtimes.values())if(state.capture==c){
                if(state.active!=null)state.active.expired=true;
                state.active=null;state.scheduleVersion++;state.scheduledAt=-1;
            }
        }
        Log.i(TAG,"task-session-v1 disconnected task="+c.task+" session="+c.id);
    }
    static void endCapture(Capture c,String reason) {
        synchronized(runtimes){
            if(c==null||c!=capture)return;c.stopped=true;c.connected=false;c.until=0;
            for(RuntimeState state:runtimes.values())if(state.capture==c){
                if(state.active!=null)state.active.expired=true;
                state.active=null;state.polling=false;state.coverage=0;state.scheduleVersion++;state.scheduledAt=-1;
            }
        }
        Log.i(TAG,"task-session-v1 stopped task="+c.task+" session="+c.id+" reason="+reason);
        android.os.Looper main=android.os.Looper.getMainLooper();if(main==null)return;
        new android.os.Handler(main).post(()->{
            Object[] contexts;synchronized(runtimes){contexts=runtimes.keySet().toArray();}
            String script="(function(){var s=globalThis.__peckerCapture_v1__;if(s&&s.epoch==="+c.epoch+"){s.until=0;s.deadline=0;s.closed=true;var b=globalThis.__peckerJsEntryBuffer_v2__;if(b)b.events.length=0;}})()";
            for(Object context:contexts)try{evaluateContext(context,script,v->{});}catch(Throwable ignored){}
        });
    }
    private static void remember(Object context) {
        if(context==null)return;
        synchronized(knownContexts){if(knownContexts.size()<64||knownContexts.containsKey(context))knownContexts.put(context,Boolean.TRUE);}
    }
    private static void resetRuntime(RuntimeState state,Capture c) {
        state.capture=c;state.ledger=new MiniCallLedger();state.attempted=0;state.attempts=0;
        state.polling=false;state.complete=false;state.coverage=0;state.lastStatus="";
        if(state.active!=null)state.active.expired=true;
        state.active=null;state.scheduleVersion++;state.scheduledAt=-1;
        state.failures=0;state.retryAt=0;state.stopped=false;state.recoveryChecks=0;
    }
    private static String captureGrant(Capture c) {
        long remaining=Math.max(0,Math.min(120000,c.until-SystemClock.elapsedRealtime()));
        return "{\"id\":\""+c.id+"\",\"appId\":\""+c.appId+"\",\"epoch\":"+c.epoch+",\"leaseMs\":"+remaining+"}";
    }
    private static void evaluateContext(Object runtime,String script,ValueCallback<String> onResult)throws Throwable {
        Method evaluator=evaluatorFor(runtime);
        if(evaluator!=null){
            Class<?> callback=evaluator.getParameterTypes()[1];
            Object proxy=java.lang.reflect.Proxy.newProxyInstance(callback.getClassLoader(),new Class<?>[]{callback},(object,method,args)->{
                if("a".equals(method.getName())&&args!=null&&args.length>0){onResult.onReceiveValue(args[0] instanceof String?(String)args[0]:null);return null;}
                if("hashCode".equals(method.getName()))return System.identityHashCode(object);
                if("equals".equals(method.getName()))return object==args[0];
                if("toString".equals(method.getName()))return "PeckerJsEntryResult";return null;
            });
            evaluator.invoke(runtime,script,proxy);
        }else{
            Method method=runtime.getClass().getMethod("evaluateJavascript",String.class,ValueCallback.class);
            method.setAccessible(true);method.invoke(runtime,script,onResult);
        }
    }

    private static final long CALLBACK_TIMEOUT_MS = 5000;
    private static final int FAST_CHECK_LIMIT = 20;
    private static final long RECOVERY_INTERVAL_MS = 30000;

    private static void scheduleNext(RuntimeState state, CheckDiagnostic check,
                                     java.lang.ref.WeakReference<Object> reference, long delay) {
        if (!state.polling && state.attempts>=FAST_CHECK_LIMIT && !state.stopped) {
            delay=Math.max(delay,RECOVERY_INTERVAL_MS);
            state.retryAt=Math.max(state.retryAt,SystemClock.elapsedRealtime()+delay);
            diagnostic(state,check,"recovery-wait","version=entry-recovery-v1 delay="+delay
                    +" retryAt="+state.retryAt+" recoveryChecks="+state.recoveryChecks);
        }
        postRetry(state,check,reference,delay);
    }

    private static void postRetry(RuntimeState state, CheckDiagnostic check,
                                  java.lang.ref.WeakReference<Object> reference, long delay) {
        // All callers hold runtimes. A newer evaluation invalidates this ticket.
        final Capture owner=check==null?state.capture:check.capture;
        if (state.stopped || state.capture!=owner || !entryLive(owner) || !owner.connected) {
            diagnostic(state,check,"chain-stop","reason="+(state.stopped?"other-app":
                    !entryLive(owner)||state.capture!=owner?"session-inactive":"disconnected"));
            return;
        }
        final long ticket=++state.scheduleVersion;
        state.scheduledAt=SystemClock.elapsedRealtime()+delay;
        boolean posted=new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
            Object context;
            synchronized(runtimes) {
                if (state.scheduleVersion!=ticket || state.active!=null || state.capture!=owner || !entryLive(owner) || !owner.connected) {
                    diagnostic(state,check,"retry-stale","ticket="+ticket);
                    return;
                }
                state.scheduledAt=-1;
                context=reference.get();
                if (context==null || runtimes.get(context)!=state) {
                    diagnostic(state,check,"chain-stop","reason=runtime-released");
                    return;
                }
                diagnostic(state,check,"retry-fired","runtimeAlive=true ticket="+ticket);
            }
            // Never call an external evaluator while holding the runtime map.
            considerRuntime(owner.appId,context);
        },delay);
        diagnostic(state,check,"retry-posted","accepted="+posted+" delay="+delay+" ticket="+ticket);
        if(!posted){state.scheduledAt=-1;diagnostic(state,check,"chain-stop","reason=handler-rejected");}
    }

    private static void failedCheck(RuntimeState state, CheckDiagnostic check,
                                     java.lang.ref.WeakReference<Object> reference, String reason) {
        synchronized(runtimes) {
            if(state.active!=check || state.capture!=check.capture || !entryLive(check.capture))return;
            check.expired=true;
            state.active=null;
            state.polling=false;state.complete=false;state.coverage=0;
            state.failures=Math.min(state.failures+1,5);
            long delay=Math.min(15000,1500L << (state.failures-1));
            state.retryAt=SystemClock.elapsedRealtime()+delay;
            diagnostic(state,check,"check-expired","reason="+reason+" backoff="+delay
                    +" nativeCanceled=false validation=bound-reference");
            scheduleNext(state,check,reference,delay);
        }
    }

    private static void watchCallback(RuntimeState state, CheckDiagnostic check,
                                       java.lang.ref.WeakReference<Object> reference) {
        boolean posted=new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(
                () -> failedCheck(state,check,reference,"callback-timeout"),CALLBACK_TIMEOUT_MS);
        if(!posted)failedCheck(state,check,reference,"watchdog-rejected");
    }
    private static final Map<Object, Boolean> pending = new WeakHashMap<>();
    private static boolean bound;

    static void onLaunch(String appId) {
        if (!ENABLED || appId==null || !appId.matches("wx[a-f0-9]{16}")) return;
        launchedAppId=appId;
        if(!targetsApplet(appId))return;
        Object[] candidates;
        synchronized (pending) {
            if (bound) { diagnostic(null, null, "bind-skip", "reason=already-bound"); return; }
            bound = true;
            if (!targetsApplet(appId)) { diagnostic(null, null, "bind-stop", "reason=other-app"); pending.clear(); return; }
            started = SystemClock.elapsedRealtime();
            java.util.IdentityHashMap<Object,Boolean> candidatesByIdentity=new java.util.IdentityHashMap<>();
            for(Object context:pending.keySet())candidatesByIdentity.put(context,Boolean.TRUE);
            // A new task may be granted while its applet is already warm. The
            // grant-time scan cannot run until this fresh launch/resume binds it.
            // Recheck remembered evaluator references now; the injected script
            // still verifies each context's actual AppID before installing hooks.
            synchronized(knownContexts){for(Object context:knownContexts.keySet())candidatesByIdentity.put(context,Boolean.TRUE);}
            candidates = candidatesByIdentity.keySet().toArray();
            pending.clear();
        }
        diagnostic(null, null, "bind", "pending=" + candidates.length);
        Log.i(TAG, "probe launch pending=" + candidates.length);
        if (candidates.length > 0) {
            new android.os.Handler(android.os.Looper.getMainLooper()).post(() -> {
                for (Object candidate : candidates) considerRuntime(appId, candidate);
            });
        }
    }

    private static void observed(Object runtime) {
        if (runtime == null) return;
        remember(runtime);
        synchronized (pending) {
            if (!bound) {
                if (pending.size() < 16) pending.put(runtime, Boolean.TRUE);
                return;
            }
        }
        if (started >= 0) considerRuntime(targetAppId(), runtime);
    }
    private static final Object installLock = new Object();
    private static final Map<Class<?>, Method> evaluatorBackups = new java.util.IdentityHashMap<>();
    private static final ThreadLocal<Boolean> inInstall = new ThreadLocal<>();
    private static boolean bootstrapStarted;
    private static final Map<ClassLoader, Boolean> loaderSignals = new WeakHashMap<>();

    static void bootstrap() {
        synchronized (installLock) {
            if (bootstrapStarted) return;
            bootstrapStarted = true;
        }
        Log.i(TAG,"entry-recovery-v1 enabled fastLimit="+FAST_CHECK_LIMIT+" slowInterval="+RECOVERY_INTERVAL_MS);
        final long until = SystemClock.elapsedRealtime() + 60000;
        Thread thread = new Thread(() -> {
            android.os.Looper main;
            while ((main = android.os.Looper.getMainLooper()) == null) {
                if (SystemClock.elapsedRealtime() >= until) return;
                try { Thread.sleep(25); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
            }
            final android.os.Handler handler = new android.os.Handler(main);
            handler.post(new Runnable() {
                int tries;
                public void run() {
                    if (SystemClock.elapsedRealtime() >= until) { Log.w(TAG,"entry-fix-v1 bootstrap deadline"); return; }
                    tries++;
                    if (HookerBridge.miniEntryProcess() && HookerBridge.sInstance != null) {
                        ClassLoader loader = Thread.currentThread().getContextClassLoader();
                        if (loader != null && install(loader) > 0) {
                            Log.i(TAG,"entry-fix-v1 bootstrap ready tries=" + tries);
                            return;
                        }
                    }
                    handler.postDelayed(this, tries < 20 ? 50 : 250);
                }
            });
        }, "pecker-entry-bootstrap");
        thread.setDaemon(true);
        thread.start();
    }

    static void classReady(ClassLoader loader) {
        if (loader == null || Boolean.TRUE.equals(inInstall.get()) || !HookerBridge.miniEntryProcess()) return;
        synchronized (loaderSignals) {
            if (loaderSignals.containsKey(loader)) return;
            loaderSignals.put(loader, Boolean.TRUE);
        }
        android.os.Looper main = android.os.Looper.getMainLooper();
        if (main == null) { synchronized(loaderSignals) { loaderSignals.remove(loader); } bootstrap(); return; }
        final java.lang.ref.WeakReference<ClassLoader> ref = new java.lang.ref.WeakReference<>(loader);
        new android.os.Handler(main).post(() -> {
            ClassLoader candidate = ref.get();
            if (candidate == null) return;
            try { install(candidate); }
            finally { synchronized (loaderSignals) { loaderSignals.remove(candidate); } }
        });
    }

    private static Method evaluatorFor(Object runtime) {
        if (runtime == null) return null;
        synchronized (installLock) {
            for (Class<?> type=runtime.getClass();type!=null;type=type.getSuperclass()) {
                Method method=evaluatorBackups.get(type);
                if(method!=null)return method;
            }
        }
        return null;
    }

    public static final class EvalHook {
        private Method backup;
        public Object invoke(Object[] args) throws Throwable {
            Method original;
            synchronized (installLock) { original=backup; }
            if(original==null)throw new IllegalStateException("entry evaluator backup unavailable");
            Object result;
            try { result=original.invoke(args[0],args[1],args[2]); }
            catch (InvocationTargetException e) { throw e.getCause(); }
            try { observed(args[0]); } catch (Throwable ignored) {}
            return result;
        }
    }

    static int install(ClassLoader loader) {
        if(!ENABLED || loader==null)return 0;
        synchronized (installLock) {
            if(Boolean.TRUE.equals(inInstall.get()))return 0;
            inInstall.set(Boolean.TRUE);
            try {
                Class<?> context=Class.forName("sl.d0",false,loader);
                if(evaluatorBackups.containsKey(context))return 1;
                Class<?> callback=Class.forName("sl.w0",false,loader);
                Method method=context.getDeclaredMethod("d",String.class,callback);
                Method handler=EvalHook.class.getDeclaredMethod("invoke",Object[].class);
                method.setAccessible(true); handler.setAccessible(true);
                EvalHook hook=new EvalHook();
                Object backup=HookerBridge.hookNative(method,hook,handler);
                if(backup instanceof Method) {
                    Method original=(Method)backup;original.setAccessible(true);
                    hook.backup=original;
                    evaluatorBackups.put(context,original);
                    Log.i(TAG,"JS entry reporting enabled for probe applet");
                    Log.i(TAG,"entry-fix-v1 evaluator installed classes="+evaluatorBackups.size());
                    return 1;
                }
            } catch(Throwable t) { Log.w(TAG,"context evaluator unavailable: "+t.getClass().getSimpleName()); }
            finally { inInstall.remove(); }
            return 0;
        }
    }

    private static final class RuntimeState {
        final String id = "p" + android.os.Process.myPid() + "r" + nextRuntime.incrementAndGet();
        long attempted;
        int attempts;
        boolean polling;
        boolean complete;
        int coverage;
        MiniCallLedger ledger = new MiniCallLedger();
        Capture capture;
        String lastStatus="";
        CheckDiagnostic active;
        long scheduleVersion;
        long scheduledAt=-1;
        long recoveryChecks;
        int failures;
        long retryAt;
        boolean stopped;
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

    private static final Map<Object, Integer> targetRoots = new WeakHashMap<>();

    // Only roots attributed by the existing launch parser to the owned applet enter here.
    // Traverse instance references with a bounded budget. Never inspect text or collections.
    static void targetRuntime(String appId, Object root, boolean refresh) {
        if (!targetsApplet(appId) || root==null || started<0 || !entryLive(capture)) return;
        final int generation;
        synchronized(targetRoots) {
            Integer previous=targetRoots.get(root);
            if(previous!=null&&!refresh)return;
            if(previous==null&&targetRoots.size()>=8)return;
            generation=previous==null?1:previous+1;
            targetRoots.put(root,generation);
        }
        android.os.Looper main=android.os.Looper.getMainLooper();
        if(main==null)return;
        final android.os.Handler handler=new android.os.Handler(main);
        final java.lang.ref.WeakReference<Object> ref=new java.lang.ref.WeakReference<>(root);
        final long[] delays={0,100,300,1000,2500,5000};
        handler.post(new Runnable(){
            int pass;
            public void run(){
                Object owner=ref.get();if(owner==null)return;
                synchronized(targetRoots){if(!Integer.valueOf(generation).equals(targetRoots.get(owner)))return;}
                if(started<0||!entryLive(capture))return;
                int found=discoverTargetContexts(owner);
                Log.i(TAG,"entry-fix-v1 target discovery pass="+pass+" candidates="+found);
                pass++;
                if(pass<delays.length)handler.postDelayed(this,delays[pass]-delays[pass-1]);
            }
        });
    }

    private static boolean runtimeReferenceType(Class<?> type) {
        if(type==null || type.isArray() || type.isPrimitive() || type.isEnum())return false;
        for(Class<?> c=type;c!=null;c=c.getSuperclass()) {
            String n=c.getName();
            if(n.startsWith("com.tencent.mm.plugin.appbrand.service.")
                    ||n.startsWith("com.tencent.mm.plugin.appbrand.jsapi.")
                    ||n.startsWith("com.tencent.mm.plugin.appbrand.jsruntime.")
                    ||n.startsWith("com.tencent.luggage.sdk.b.")
                    ||n.startsWith("sl.")||n.startsWith("ku1.")||n.startsWith("ho1."))return true;
        }
        return java.lang.ref.Reference.class.isAssignableFrom(type);
    }

    private static int discoverTargetContexts(Object owner) {
        final class Node { final Object object;final int depth;final String path;Node(Object o,int d,String p){object=o;depth=d;path=p;} }
        java.util.ArrayDeque<Node> queue=new java.util.ArrayDeque<>();
        java.util.IdentityHashMap<Object,Boolean> seen=new java.util.IdentityHashMap<>();
        queue.add(new Node(owner,0,"root"));int visited=0,found=0;
        while(!queue.isEmpty()&&visited++<64) {
            Node node=queue.removeFirst();Object object=node.object;
            if(object==null||seen.put(object,Boolean.TRUE)!=null)continue;
            Object normalized=normalizeRuntime(object);
            if(evaluatorFor(normalized)!=null) {
                boolean known; synchronized(runtimes){known=runtimes.containsKey(normalized);}
                if(!known)Log.i(TAG,"entry-fix-v1 target context path="+node.path+" class="+normalized.getClass().getName());
                considerRuntime(targetAppId(),normalized);found++;continue;
            }
            if(node.depth>=4)continue;
            if(object instanceof java.lang.ref.Reference) {
                Object child=((java.lang.ref.Reference<?>)object).get();
                if(child!=null&&runtimeReferenceType(child.getClass()))queue.add(new Node(child,node.depth+1,node.path+".ref"));
                continue;
            }
            if(node.depth!=0&&!runtimeReferenceType(object.getClass()))continue;
            int fields=0;
            for(Class<?> type=object.getClass();type!=null&&type!=Object.class&&fields<64;type=type.getSuperclass()) {
                for(java.lang.reflect.Field field:type.getDeclaredFields()) {
                    if(++fields>64)break;
                    if(java.lang.reflect.Modifier.isStatic(field.getModifiers())||field.isSynthetic()
                            ||field.getType().isPrimitive()||field.getType().isArray()
                            ||field.getType()==String.class||field.getType()==Class.class
                            ||ClassLoader.class.isAssignableFrom(field.getType()))continue;
                    try {
                        field.setAccessible(true);Object child=field.get(object);
                        if(child!=null&&runtimeReferenceType(child.getClass())&&queue.size()<64)
                            queue.add(new Node(child,node.depth+1,node.path+"."+field.getName()));
                    } catch(Throwable ignored){}
                }
            }
        }
        return found;
    }

    private static String acceptedAuthScope(String scope) {
        return scope != null && scope.matches("scope\\.(record|camera|userLocation|userLocationBackground|address|userInfo|werun|userFuzzyLocation|invoice|invoiceTitle|writePhotosAlbum)") ? scope : "";
    }

    private static final String PRIVACY = "webapi_getwxauserprivacyauthinfo";

    private static boolean targetApi(String api) {
        return coverageBit(api) != 0;
    }

    private static int coverageBit(String api) {
        String[] apis = {"getDeviceInfo","getNetworkType","getPrivacySetting","getSystemInfoSync","getSystemInfo","getRendererUserAgent","createVKSession","readFile","readFileSync","copyFile","copyFileSync","onBluetoothDeviceFound","onLocationChange","startLocationUpdate","authorize","authorizeForMiniProgram","getUserProfile","getWeRunData","startLocationUpdateBackground","getChatToolInfo","getGroupEnterInfo"};
        for(int i=0;i<apis.length;i++)if(apis[i].equals(api))return 1<<i;
        return 0;
    }

    private static void entry(RuntimeState state, Capture owner, JSONObject event) {
        if(!entryLive(owner)||state.capture!=owner||!owner.id.equals(event.optString("session"))||event.optLong("epoch",0)!=owner.epoch)return;
        if (!"enter".equals(event.optString("phase"))) return;
        try {
            String api = event.getString("api");
            String context = event.getString("context");
            int id = event.getInt("id");
            long at = event.getLong("at");
            long now = System.currentTimeMillis();
            if (!event.optString("origin").isEmpty()) return;
            if (!targetApi(api)
                    || !owner.appId.equals(event.optString("appId")) || !state.id.equals(event.optString("runtime"))
                    || !context.matches(state.id + "-[a-z0-9]{1,40}") || id < 1 || id > 2000
                    || at < now - 30000 || at > now + 1000 || event.optInt("v") != 1
                    || !"eval-queue".equals(event.optString("transport"))
                    || !entryLive(owner)) return;
            report(state, owner, "js-entry", api, context, id, at, event.optString("authScope"));
        } catch (Exception ignored) { Log.w(TAG,"invalid JS observation"); }
    }

    private static void report(RuntimeState state, Capture owner, String source, String api,
                               String context, int id, long at, String authScope) throws org.json.JSONException {
            MiniCallLedger ledger;
            synchronized(runtimes){if(!entryLive(owner)||state.capture!=owner)return;ledger=state.ledger;}
            ledger.pruneBefore(System.currentTimeMillis()-31000);
            // Keep the existing Relay rule names, including the privacy composite key.
            JSONObject data = new JSONObject().put("source",source).put("api",api)
                    .put("context",context).put("callId",id).put("sessionId",owner.id).put("sessionEpoch",owner.epoch);
            if ("probe-runner".equals(source)) data.put("phase", "attempt");
            String method = api;
            String observationApi = api;
            if ("authorize".equals(api) || "authorizeForMiniProgram".equals(api)) {
                authScope = acceptedAuthScope(authScope);
                if (!authScope.isEmpty()) data.put("scope", new org.json.JSONArray().put(authScope));
                observationApi = api + ":" + authScope;
            }
            if ("getPrivacySetting".equals(api)) {
                method = "operateWXData";
                data.put("data", new JSONObject().put("api_name",PRIVACY));
            }
            String line = HookerBridge.miniCallEvent(method, data.toString(), at, owner);
            if (line == null) return;
            MiniCallLedger.Observation observation = new MiniCallLedger.Observation(observationApi, at, line);
            MiniCallLedger.Decision decision = ledger.entry(context, id, observation);
            if (decision == MiniCallLedger.Decision.REPEAT) return;
            HookerBridge.sendMiniBehavior(line);
            Log.i(TAG, data.put("decision",decision.name()).put("at",at).toString());
    }

    // Android sometimes supplies no runtime on operateWXData. In that case
    // accept only one live, recently polled, appId-verified JS context.
    private static RuntimeState bridgeRuntime(Object runtime, String api) {
        Object normalized = normalizeRuntime(runtime);
        int bit = coverageBit(api);
        boolean scopedPublicApi = "authorize".equals(api) || "authorizeForMiniProgram".equals(api)
                || "getUserProfile".equals(api) || "getWeRunData".equals(api)
                || "startLocationUpdateBackground".equals(api)
                || "getChatToolInfo".equals(api) || "getGroupEnterInfo".equals(api);
        synchronized (runtimes) {
            RuntimeState direct = normalized == null ? null : runtimes.get(normalized);
            if (direct != null && entryLive(direct.capture) && direct.polling && (!scopedPublicApi || direct.complete) && (direct.coverage & bit) != 0) return direct;
            // Scoped public calls can dispatch on a bridge-only sl.d0 while the public
            // wx object lives on the verified service context. Permit the existing
            // unique, recently polled context fallback only for these scoped APIs.
            // Ambiguous runtimes still preserve the original native event.
            if (normalized != null && "sl.d0".equals(normalized.getClass().getName()) && !scopedPublicApi) return null;
            RuntimeState only = null;
            long now = SystemClock.elapsedRealtime();
            for (RuntimeState state : runtimes.values()) {
                if (!entryLive(state.capture) || !state.polling || (scopedPublicApi && !state.complete) || (state.coverage & bit) == 0 || (state.capture.connected && now-state.attempted>1500)) continue;
                if (only != null) return null;
                only = state;
            }
            return only;
        }
    }

    // Return true only when this ledger took ownership of a bridge event.
    static boolean routeBridge(String appId, Object runtime, String method, String data, long at, String line) {
        if (!ENABLED || !targetsApplet(appId) || !entryLive(capture)) return false;
        try {
            String api = method;
            if (method.startsWith("fs_") && targetApi(method.substring(3))) api=method.substring(3);
            if ("operateWXData".equals(method)) {
                JSONObject inner = new JSONObject(data).optJSONObject("data");
                if (inner == null) return false;
                String name = inner.optString("api_name");
                if (PRIVACY.equals(name)) api = "getPrivacySetting";
                else if ("webapi_getuserprofile".equals(name)) api = "getUserProfile";
                else if ("webapi_getwerunstep_history".equals(name)) api = "getWeRunData";
                else return false;
            }
            // WeChat 8.0.81: foreground public start uses this bridge; map
            // components use insertXWebMap/updateXWebMap.showLocation instead.
            // Merge only positive starts, preserving unmatched native fallbacks.
            if ("enableLocationUpdate".equals(method)) {
                Object enabled = new JSONObject(data).opt("enable");
                if (!Boolean.TRUE.equals(enabled)) return false;
                api = "startLocationUpdate";
            }
            if ("enableLocationUpdateBackground".equals(method)) api = "startLocationUpdateBackground";
            if (!targetApi(api)) return false;
            String observationApi = api;
            if ("authorize".equals(api) || "authorizeForMiniProgram".equals(api)) {
                Object scopes = new JSONObject(data).opt("scope");
                String scope = scopes instanceof org.json.JSONArray && ((org.json.JSONArray) scopes).length() == 1
                        ? acceptedAuthScope(((org.json.JSONArray) scopes).optString(0))
                        : scopes instanceof String ? acceptedAuthScope((String) scopes) : "";
                // Unknown or multiple scopes retain their native fallback unchanged.
                if (scope.isEmpty()) return false;
                observationApi = api + ":" + scope;
            }
            RuntimeState state = bridgeRuntime(runtime, api);
            if (state == null) return false;
            final MiniCallLedger ledger;
            final Capture owner;
            synchronized(runtimes){
                owner=state.capture;
                if(!entryLive(owner))return false;
                org.json.JSONObject envelope=new org.json.JSONObject(line);
                if(!owner.id.equals(envelope.optString("captureSession"))||owner.epoch!=envelope.optLong("captureEpoch",0))return false;
                ledger=state.ledger;
            }
            String runtimeId = state.id;
            MiniCallLedger.Observation observation = new MiniCallLedger.Observation(observationApi, at, line);
            MiniCallLedger.Decision decision = ledger.bridge(observation);
            Log.i(TAG, "bridge runtime=" + runtimeId + " api=" + api + " at=" + at + " decision=" + decision
                    + " runtimeProvided=" + (runtime != null));
            if (decision == MiniCallLedger.Decision.MERGED) return true;
            if (decision != MiniCallLedger.Decision.HOLD) return false;
            // No shared call ID is available on the bridge. Let the JS queue drain
            // first. A native-only call must still be delivered with its original time.
            android.os.Handler bridgeHandler=new android.os.Handler(android.os.Looper.getMainLooper());
            Runnable expiry=new Runnable(){boolean waitedForReconnect;
                public void run(){
                    if(!entryLive(owner)||state.capture!=owner)return;
                    if(!owner.connected){waitedForReconnect=true;bridgeHandler.postDelayed(this,250);return;}
                    if(waitedForReconnect){waitedForReconnect=false;bridgeHandler.postDelayed(this,MiniCallLedger.WAIT_MS);return;}
                    if(ledger.expire(observation)){
                        HookerBridge.sendMiniBehavior(observation.line);
                        Log.i(TAG,"bridge fallback runtime="+runtimeId+" api="+observation.api);
                    }
                }
            };
            if(bridgeHandler.postDelayed(expiry,MiniCallLedger.WAIT_MS))return true;
            return !ledger.expire(observation);
        } catch (Exception ex) {
            Log.w(TAG, "bridge passthrough: " + ex.getClass().getSimpleName());
            return false;
        }
    }



    static void considerRuntime(String appId, Object runtime) {
        if(!ENABLED)return;
        if (started < 0 || !targetsApplet(appId) || runtime==null || !entryLive(capture) || !capture.connected) {
            diagnostic(null, null, "consider-stop", "reason=" + (started < 0 ? "not-bound" : !targetsApplet(appId) ? "other-app" : runtime == null ? "null-runtime" : "session-inactive"));
            return;
        }
        runtime=normalizeRuntime(runtime);
        remember(runtime);
        final Capture owner=capture;
        RuntimeState state;
        final CheckDiagnostic check;
        synchronized(runtimes) {
            state=runtimes.get(runtime);
            if (state==null) {
                if (runtimes.size()>=16) { diagnostic(null, null, "consider-stop", "reason=runtime-cap"); return; }
                state=new RuntimeState(); runtimes.put(runtime,state);
            }
            if(!entryLive(owner)||!owner.connected)return;
            if(state.capture!=owner)resetRuntime(state,owner);
            long now=SystemClock.elapsedRealtime();
            if(state.active!=null || state.stopped) {
                diagnostic(state,state.active,"consider-skip","reason="+(state.stopped?"other-app":"in-flight"));
                return;
            }
            if(now<state.retryAt) {
                // A disconnect invalidates the old ticket. Resume its remaining wait
                // without letting repeated observations move the deadline or reset the ledger.
                if(state.scheduledAt<0)postRetry(state,null,new java.lang.ref.WeakReference<>(runtime),state.retryAt-now);
                diagnostic(state,null,"consider-skip","reason=backoff remaining="+(state.retryAt-now));return;
            }
            if (now-state.attempted<(state.polling?200:1000)) {
                diagnostic(state, null, "consider-skip", "reason=interval sinceLast=" + (now-state.attempted) + " polling=" + state.polling);
                return;
            }
            boolean recovery=!state.polling && state.attempts>=FAST_CHECK_LIMIT;
            if(recovery)state.recoveryChecks++;
            state.attempted=now; if(!state.polling)state.attempts=Math.min(FAST_CHECK_LIMIT,state.attempts+1);
            check=new CheckDiagnostic(state.attempts);
            state.active=check;
            state.scheduleVersion++;state.scheduledAt=-1;
        }
        final RuntimeState current=state;
        diagnostic(current, check, "check-start", "polling=" + current.polling + " coverage=" + current.coverage
                +" recoveryChecks="+current.recoveryChecks);
        final java.lang.ref.WeakReference<Object> contextRef=new java.lang.ref.WeakReference<>(runtime);
        watchCallback(current, check, contextRef);
        try {
            ValueCallback<String> onResult=(ValueCallback<String>)value -> {
                    synchronized(runtimes) {
                        if(check.callback) { diagnostic(current,check,"callback-duplicate","action=ignore");return; }
                        check.callback=true;
                        if(current.active==check && SystemClock.elapsedRealtime()-check.began>=CALLBACK_TIMEOUT_MS)
                            failedCheck(current,check,contextRef,"callback-deadline");
                    }
                    diagnostic(current, check, "callback", "valueKind=" + (value == null ? "null" : value.length() > 65536 ? "oversize" : "bounded"));
                    // Drain only bounded, validated metadata through the evaluator callback.
                    String statusValue=value;
                    int coverage=0;
                    if(value!=null && value.length()<=65536)try {
                        Object decoded=new org.json.JSONTokener(value).nextValue();
                        if(decoded instanceof String && ((String)decoded).startsWith("{"))decoded=new org.json.JSONTokener((String)decoded).nextValue();
                        if(decoded instanceof JSONObject) {
                            JSONObject packet=(JSONObject)decoded;
                            coverage=packet.optInt("coverage",0)&2097151;
                            statusValue=packet.optString("status","");
                            org.json.JSONArray events=packet.optJSONArray("events");
                            if(events!=null && events.length()<=64)for(int i=0;i<events.length();i++) {
                                Object event=events.get(i);if(event instanceof JSONObject)entry(current, check.capture, (JSONObject)event);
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
                        boolean live=started>=0 && entryLive(check.capture) && current.capture==check.capture && check.capture.connected;
                        if(current.active!=check || check.expired || !live) {
                            diagnostic(current,check,"callback-stale","action=events-only statusIgnored=true");
                            return;
                        }
                        current.active=null;
                        current.coverage=coverage;
                        current.failures=0;
                        current.retryAt=0;
                        current.polling = status.startsWith("ready:") && current.coverage != 0;
                        current.complete = current.polling && (current.coverage & 7) == 7;
                        if(current.polling)current.attempts=1;
                        current.stopped="scope-rejected:other".equals(status);
                        if (!status.equals(current.lastStatus)) {
                            Log.i(TAG, "install runtime=" + current.id + " status=" + status);
                            current.lastStatus = status;
                        }
                        diagnostic(current, check, "result", "status=" + status + " polling=" + current.polling + " complete=" + current.complete + " coverage=" + current.coverage);
                        scheduleNext(current,check,contextRef,current.complete?300:current.polling?500:1500);
                    }
                };
            String script=MiniJsEntryScript.SOURCE.replace("__RUNTIME_ID__","\""+state.id+"\"").replace("__CAPTURE_GRANT__",captureGrant(owner));
            if(!entryLive(owner)||!owner.connected)return;
            diagnostic(current,check,"eval-invoke","path=context");
            evaluateContext(runtime,script,onResult);
            diagnostic(current,check,"eval-return","path=context callbackSeen="+check.callback);

        } catch (Throwable t) {
            failedCheck(current,check,contextRef,"evaluate-exception");
            Log.w(TAG,"evaluate unavailable runtime="+state.id+" class="+runtime.getClass().getName()+" error="+t.getClass().getSimpleName());
        }
    }
}
