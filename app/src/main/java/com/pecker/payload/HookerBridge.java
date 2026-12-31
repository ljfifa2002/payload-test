package com.pecker.payload;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

public class HookerBridge {

    private static final String TAG = "payload";

    // Abstract Unix domain socket server for adb forward channel.
    // Binds on class load (before any hook fires), so pecker-agent can
    // connect as soon as adb forward is set up — no retry delay needed.
    //
    // adb forward equivalent: adb forward tcp:PORT localabstract:pecker
    //
    // Layer-2 process filter (Java side):
    // By the time this static initializer runs, android_os_Process_setArgV0
    // has already executed and ActivityThread.currentProcessName() returns the
    // correct final process name.  For WeChat mini-program support, Ninjector
    // injects payload into all com.tencent.mm:* sub-processes via the zygote
    // hook, but we must only bind the socket in appbrand containers.
    private static final class SocketChannel {
        private static volatile OutputStream activeOut = null;
        private static final Object LOCK = new Object();
        private static boolean captureProcess;
        private static final java.util.ArrayDeque<String> pendingMini=new java.util.ArrayDeque<>();

        static {
            // Java-layer process name guard (Method B / Layer 2).
            // Works reliably here because class loading happens after
            // android_os_Process_setArgV0 updates the process name.
            // The C++ constructor's env-var check (Layer 1) handles the early
            // gate; this is a belt-and-suspenders safety net.
            String procName = currentProcessName();
            captureProcess=procName!=null&&procName.startsWith("com.tencent.mm:appbrand");

            // Each appbrand process gets its own socket name to avoid the bind
            // race when WeChat pre-warms appbrand0 and appbrand1 simultaneously.
            //   com.tencent.mm:appbrand0 → @pecker_appbrand0
            //   com.tencent.mm:appbrand1 → @pecker_appbrand1
            //   APK tasks (any other process)  → @pecker  (unchanged)
            final String socketName;
            if (procName != null && procName.contains(":appbrand")) {
                socketName = "pecker_" + procName.substring(procName.lastIndexOf(':') + 1);
            } else {
                socketName = "pecker";
            }

            if (procName != null
                    && procName.startsWith("com.tencent.mm")
                    && !procName.contains(":appbrand")) {
                // WeChat non-appbrand process (main, push, sandbox, etc.) —
                // do not bind the socket; leave data collection to the appbrand
                // container that will be forked when the user opens a mini-program.
                Log.i(TAG, "socket_channel: skipping non-appbrand WeChat process: " + procName);
                // Static initializer exits without starting the server thread.
                // send() will be a no-op because activeOut stays null.
            } else {
                Thread t = new Thread(() -> {
                    try (LocalServerSocket srv = new LocalServerSocket(socketName)) {
                        Log.i(TAG, "socket_channel: listening @" + socketName
                                + (procName != null ? " proc=" + procName : ""));
                        while (true) {
                            LocalSocket conn = srv.accept();
                            Log.i(TAG, "socket_channel: client connected");
                            if(captureProcess){handleCapture(conn);continue;}
                            synchronized (LOCK) { activeOut = conn.getOutputStream(); }
                            // Block until client closes — signals task end.
                            try { conn.getInputStream().read(); } catch (Exception ignored) {}
                            synchronized (LOCK) {
                                if (activeOut == conn.getOutputStream()) activeOut = null;
                            }
                            Log.i(TAG, "socket_channel: client disconnected");
                        }
                    } catch (Exception e) {
                        Log.e(TAG, "socket_channel: fatal: " + e);
                    }
                }, "pecker-socket");
                t.setDaemon(true);
                t.start();
            }
        }

        // Returns the current process name using ActivityThread, falling back to
        // reading /proc/self/cmdline if the reflection call fails.
        private static String currentProcessName() {
            try {
                Class<?> at = Class.forName("android.app.ActivityThread");
                Method m = at.getDeclaredMethod("currentProcessName");
                m.setAccessible(true);
                String reflected=(String)m.invoke(null);
                if(PayloadProcessIdentity.usable(reflected))return reflected;
            } catch (Exception ignored) {}
            // ncore supplies the final child name before ActivityThread is initialized.
            // A null reflection result must not permanently bind an appbrand to @pecker.
            try { String injected=System.getenv("NCORE_PROCESS_NAME");
                if(PayloadProcessIdentity.usable(injected))return injected;
            } catch(Exception ignored) {}
            // Fallback: /proc/self/cmdline (null-terminated, may have trailing nulls)
            try {
                java.io.RandomAccessFile f = new java.io.RandomAccessFile("/proc/self/cmdline", "r");
                byte[] buf = new byte[256];
                int n = f.read(buf);
                f.close();
                if (n > 0) {
                    // cmdline is null-terminated; trim trailing null bytes
                    int end = 0;
                    while (end < n && buf[end] != 0) end++;
                    return new String(buf, 0, end, StandardCharsets.UTF_8);
                }
            } catch (Exception ignored) {}
            return null;
        }

        private static void writeLine(OutputStream out,String line)throws java.io.IOException {
            out.write((line+"\n").getBytes(StandardCharsets.UTF_8));out.flush();
        }
        private static String controlLine(String action,MiniJsEntryProbe.Capture owner)throws org.json.JSONException {
            org.json.JSONObject json=new org.json.JSONObject().put("type","probe_session").put("action",action).put("protocol",2);
            if(owner!=null)json.put("sessionId",owner.id).put("taskId",owner.task).put("epoch",owner.epoch);
            return json.toString();
        }
        private static String readCommand(java.io.InputStream input)throws java.io.IOException {
            StringBuilder line=new StringBuilder();
            for(int i=0;i<4096;i++){int b=input.read();if(b<0)return null;if(b==10)return line.toString();if(b!=13)line.append((char)b);}
            throw new java.io.IOException("capture command too long");
        }
        private static void handleCapture(LocalSocket conn) {
            MiniJsEntryProbe.Capture owner=null;OutputStream out=null;
            try{
                out=conn.getOutputStream();synchronized(LOCK){writeLine(out,controlLine("hello",null));}
                java.io.InputStream input=conn.getInputStream();String line;
                while((line=readCommand(input))!=null){
                    org.json.JSONObject command=new org.json.JSONObject(line);
                    if(!"probe_session".equals(command.optString("type"))||command.optInt("protocol",0)!=2)break;
                    String action=command.optString("action"),id=command.optString("sessionId"),task=command.optString("taskId");
                    long lease=command.optLong("leaseMs",0);
                    if("start".equals(action)&&owner==null){
                        HookerBridge instance=sInstance;
                        if(instance!=null) {
                            synchronized(instance) {
                                MiniJsEntryProbe.Capture previous=MiniJsEntryProbe.capture();
                                owner=MiniJsEntryProbe.beginCapture(id,task,command.optString("targetAppId"),lease);
                                if(owner!=previous)instance.prepareMiniTarget(owner.appId);
                            }
                        } else owner=MiniJsEntryProbe.beginCapture(id,task,command.optString("targetAppId"),lease);
                        synchronized(LOCK){
                            writeLine(out,controlLine("start",owner));activeOut=out;
                            java.util.Iterator<String> it=pendingMini.iterator();
                            while(it.hasNext()){
                                String queued=it.next();org.json.JSONObject p=new org.json.JSONObject(queued);
                                if(!matches(p,owner)||System.currentTimeMillis()-p.optLong("timestamp",0)>30000){it.remove();continue;}
                                writeLine(out,queued);it.remove();
                            }
                        }
                        MiniJsEntryProbe.captureConnected(owner);
                        HookerBridge inst=sInstance;
                        if(inst!=null&&!owner.appId.isEmpty()&&owner.appId.equals(inst.g_mini_appId))inst.emitMiniLaunch(inst.g_mini_appId,inst.g_mini_brand,inst.g_mini_icon,inst.g_mini_ver,"",inst.g_mini_publiclib,"session");
                    }else if("renew".equals(action)&&owner!=null&&MiniJsEntryProbe.renewCapture(owner,id,task,lease)){
                        String target=command.optString("targetAppId");
                        if(!target.isEmpty()&&!target.equals(owner.appId)) {
                            MiniJsEntryProbe.endCapture(owner,"other-container-target");
                            synchronized(LOCK){pendingMini.clear();}
                            break;
                        }
                        synchronized(LOCK){writeLine(out,controlLine("renew",owner));}
                    }else if("stop".equals(action)&&owner!=null&&owner.id.equals(id)&&owner.task.equals(task)){
                        MiniJsEntryProbe.endCapture(owner,"agent-stop");
                        synchronized(LOCK){pendingMini.clear();writeLine(out,controlLine("stop",owner));}
                        break;
                    }else break;
                }
            }catch(Exception e){Log.w(TAG,"task-session-v1 channel closed type="+e.getClass().getSimpleName());}
            finally{
                synchronized(LOCK){if(activeOut==out)activeOut=null;}
                if(owner!=null)MiniJsEntryProbe.captureDisconnected(owner);
                try{conn.close();}catch(Exception ignored){}
            }
        }
        private static boolean matches(org.json.JSONObject p,MiniJsEntryProbe.Capture c) {
            return c.id.equals(p.optString("captureSession"))&&c.task.equals(p.optString("captureTask"))&&c.epoch==p.optLong("captureEpoch",0);
        }

        static void send(String line) {
            synchronized(LOCK){
                if(!captureProcess){
                    if(activeOut==null)return;
                    try{writeLine(activeOut,line);}catch(Exception ignored){activeOut=null;}return;
                }
                MiniJsEntryProbe.Capture owner=MiniJsEntryProbe.capture();
                if(owner==null){pendingMini.clear();return;}
                if(sInstance==null||owner.appId.isEmpty()||!owner.appId.equals(sInstance.g_mini_appId))return;
                boolean mini=false;
                try{
                    org.json.JSONObject packet=new org.json.JSONObject(line);
                    mini="mini_call_api".equals(packet.optString("type"));
                    if(mini){if(!matches(packet,owner))return;}
                    else{
                        packet.put("appId",owner.appId).put("captureSession",owner.id).put("captureTask",owner.task).put("captureEpoch",owner.epoch)
                                .put("captureProcess",MiniJsEntryProbe.captureProcessId());
                        line=packet.toString();
                    }
                    if(activeOut==null){if(mini)queueMini(line);return;}
                    writeLine(activeOut,line);
                }catch(Exception ignored){activeOut=null;if(mini)queueMini(line);}
            }
        }
        private static void queueMini(String line){
            if(pendingMini.size()>=256){Log.w(TAG,"task-session-v1 outbox overflow dropped=1");return;}
            pendingMini.addLast(line);
        }

    }

    public Method backupGetDeviceId;
    public Method backupGetSubscriberId;
    public Method backupGetSimSerialNumber;
    public Method backupGetLine1Number;
    // B: 设备标识补充
    public Method backupGetImei;
    public Method backupGetMeid;
    // slot 重载 getXxx(int) —— 行为监测，独立 handler/backup，复用无参 key
    public Method backupGetDeviceIdSlot;
    public Method backupGetImeiSlot;
    public Method backupGetMeidSlot;
    public Method backupBuildGetSerial;
    public Method backupMediaDrmGetPropertyByteArray;
    public Method backupSystemPropertiesGet;
    public Method backupBluetoothGetAddress;
    public Method backupBluetoothGetName;
    public Method backupOaidInitSdk;
    // B: 应用列表 / 位置 / WiFi / 账户 补充
    public Method backupGetPackageInfo;
    public Method backupGetApplicationInfo;
    public Method backupQueryIntentActivities;
    public Method backupResolveActivity;
    public Method backupGetLaunchIntentForPackage;
    public Method backupGetInstalledPackagesFlags;
    public Method backupGetInstalledApplicationsFlags;
    public Method backupQueryUsageStats;
    public Method backupGeocoderGetFromLocation;
    public Method backupRequestSingleUpdate;
    public Method backupGetCurrentLocation;
    public Method backupFusedLocationClient;
    public Method backupWifiGetConnectionInfo;
    public Method backupWifiGetScanResults;
    public Method backupGetAccounts;
    public Method backupGetAccountsByType;
    public Method backupGetAuthTokenActivity;
    public Method backupGetAuthTokenNotify;
    // 关联启动 / 自启动 补充（读相册复用 backupContentResolverQuery）
    public Method backupContextStartService;
    public Method backupContextBindService;
    public Method backupJobSchedulerSchedule;
    public Method backupSettingsSecureGetString;
    public Method backupWifiGetMacAddress;
    public Method backupNetworkInterfaceGetHardwareAddress;
    public Method backupActivityOnCreate;
    public Method backupGetLastKnownLocation;
    public Method backupLocationGetLatitude;
    public Method backupLocationGetLongitude;
    public Method backupRequestLocationUpdatesStr;
    public Method backupRequestLocationUpdatesStrLooper;
    public Method backupRequestLocationUpdatesCriteria;
    public Method backupRequestLocationUpdatesCriteriaLooper;
    // Phase 4
    public Method backupContentResolverQuery;
    public Method backupCameraManagerOpenCamera;
    // Phase 4b: clipboard / camera / audio / process / shell / navigation
    public Method backupClipboardGetPrimaryClip;
    public Method backupClipboardGetText;
    public Method backupCameraOpen0;
    public Method backupCameraOpenInt;
    public Method backupAudioRecordStartRecording;
    public Method backupGetRunningAppProcesses;
    public Method backupRuntimeExecStr;
    public Method backupRuntimeExecArray;
    public Method backupProcessBuilderStart;
    public Method backupStartActivity;
    public Method backupStartActivityWithOptions;
    public Method backupStartActivityForResult;
    public Method backupContextStartActivity;
    public Method backupContextStartActivityWithOptions;
    public Method backupMediaRecorderStart;
    public Method backupBroadcastReceiverOnReceive;
    // Phase 5
    public Method backupUrlOpenConnection;
    public Method backupOkHttpNewCall;
    public Method backupRealCallExecute;
    public Method backupRealCallEnqueue;
    public Method backupVolleyDeliverResponse;
    public Method backupHttpURLConnectionGetResponseCode;
    public Method backupHttpURLConnectionGetOutputStream;
    public Method backupHttpURLConnectionGetInputStream;
    public Method backupHttpURLConnectionGetErrorStream;
    // Phase 6: sensors
    // Phase 6b: SSL Pinning bypass
    public Method backupCertificatePinnerCheck;
    public Method backupSslContextInit;
    public Method backupSetDefaultHostnameVerifier;
    public Method backupSensorRegister3;
    public Method backupSensorRegister4Int;
    public Method backupSensorRegister4Handler;
    // Phase 7: permissions
    public Method backupRequestPermissions;
    public Method backupActivityCompatRequestPermissions;
    public Method backupFragmentRequestPermissions;
    public Method backupFrameworkFragmentRequestPermissions;
    // Phase 7b: package install
    public Method backupPackageInstallerCommit;
    // Phase 8: cell info, wifi, package list, tasks, broadcast, media projection
    public Method backupGetCellLocation;
    public Method backupGetAllCellInfo;
    public Method backupGetNetworkOperator;
    public Method backupGetNetworkOperatorName;
    public Method backupGetInstalledPackages;
    public Method backupGetInstalledApplications;
    public Method backupGetRunningTasks;
    public Method backupGetRunningServices;
    // 2026-06 补充：蓝牙扫描族(bluetooth_scan)/最近任务(runningappprocesses)/已配置WiFi(ssid)/多卡订阅(imsi)
    public Method backupGetRecentTasks;
    public Method backupBluetoothStartDiscovery;
    public Method backupBluetoothGetBondedDevices;
    public Method backupBleStartScan;
    public Method backupBleStartScanFilters;
    public Method backupWifiGetConfiguredNetworks;
    public Method backupGetActiveSubscriptionInfoList;
    public Method backupGetIccId;                              // SubscriptionInfo.getIccId()
    public Method backupCreateVirtualDisplay;
    public Method backupCreateScreenCaptureIntent;
    public Method backupGetRootInActiveWindow;
    public Method backupAccessibilityEventGetText;
    public Method backupWifiGetSSID;
    public Method backupWifiGetBSSID;
    public Method backupSendBroadcast;
    public Method backupSendOrderedBroadcast;
    public Method backupContextCheckPermission;
    public Method backupContextCompatCheckSelfPermission;
    public Method backupPackageManagerCheckPermission;   // A.2: PackageManager.checkPermission(perm,pkg)
    public Method backupHealthConnectReadRecords;         // A.3: HealthConnect readRecords (use_app_cl)
    public Method backupActivityRecognitionRequestUpdates; // GMS ActivityRecognition
    public Method backupGetSystemService;
    public Method backupDisplayGetRotation;              // Display.getRotation()
    // Phase 8: third-party location SDKs (optional)
    public Method backupBaiduLocationStart;
    public Method backupAmapLocationStart;
    // Phase 9: file stream constructors, tencent location
    public Method backupFileInputStreamStr;
    public Method backupFileInputStreamFile;
    public Method backupFileOutputStreamStr;
    public Method backupFileOutputStreamStrAppend;
    public Method backupFileOutputStreamFile;
    public Method backupFileOutputStreamFileAppend;
    public Method backupTencentLocationStart;
    public Method backupTencentLocationSingleFresh;

    // MediaRecorder setAudioSource / setVideoSource — 录音/录像源设置
    public Method backupMediaRecorderSetAudioSource;
    public Method backupMediaRecorderSetVideoSource;

    // NetworkInterface.getInetAddresses() — 枚举本机所有IP
    public Method backupGetInetAddresses;

    // ConnectivityManager.getAllNetworkInfo() — 枚举所有网络信息
    public Method backupGetAllNetworkInfo;
    public Method backupGetExtraInfo;

    // SurfaceControl.screenshot() — Native截屏
    public Method backupSurfaceControlScreenshot;
    // Phase 11: WebView privacy policy capture via title recognition
    public Method backupWebViewLoadUrl;
    public Method backupWebChromeClientOnReceivedTitle;
    // TBS X5 WebView equivalents (com.tencent.smtt.sdk)
    public Method backupTbsWebViewLoadUrl;
    public Method backupTbsWebChromeClientOnReceivedTitle;

    // Phase 12: ClassLoader.loadClass — collect loaded class names for SDK detection
    public Method backupClassLoaderLoadClass;

    // Batch state for loaded_class messages.
    // Thread-safe: ConcurrentHashMap as Set for dedup; synchronized list for batch.
    private static final java.util.concurrent.ConcurrentHashMap<String, Boolean> _lcSeen =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final java.util.List<String> _lcBatch =
            java.util.Collections.synchronizedList(new java.util.ArrayList<>());
    private static volatile long _lcBatchStartMs = 0;
    private static final int    LC_BATCH_SIZE       = 200;
    private static final long   LC_FLUSH_INTERVAL_MS = 5000;
    private static final String[] LC_SYS_PREFIXES = {
        "java.", "javax.", "android.", "dalvik.",
        "com.android.", "sun.", "libcore.", "kotlin.", "kotlinx."
    };

    private static void lcFlush() {
        String[] snapshot;
        synchronized (_lcBatch) {
            if (_lcBatch.isEmpty()) return;
            snapshot = _lcBatch.toArray(new String[0]);
            _lcBatch.clear();
            _lcBatchStartMs = 0;
        }
        StringBuilder sb = new StringBuilder("{\"type\":\"loaded_class\",\"classes\":[");
        for (int i = 0; i < snapshot.length; i++) {
            if (i > 0) sb.append(',');
            sb.append('"').append(jsonEscape(snapshot[i])).append('"');
        }
        sb.append("]}");
        String json = sb.toString();
        Log.i(TAG, json);
        SocketChannel.send(json);
    }

    // Maps each WebView instance to the last URL it loaded.
    // Looked up when onReceivedTitle fires to retrieve the URL for reporting.
    // WeakHashMap: entries are automatically removed when WebView is GC'd.
    private static final Map<Object, String> webViewUrlMap =
        Collections.synchronizedMap(new WeakHashMap<>());

    // LSPlant 6.4 calls the hooker as a virtual (instance) method:
    //   hookerInstance.hookXxx(Object[] args)
    // For instance targets: args = [thiz, param1, param2, ...]
    // For static targets:   args = [param1, param2, ...]
    // 'this' is the HookerBridge instance.

    // Set by install_device_id_hooks() in hooks.cpp so that installMiniHooks() can
    // reach the hooker object when called from the delayed Phase 10 thread.
    static HookerBridge sInstance;

    // Bridge into LSPlant from Java: hooks targetMethod via LSPlant and returns
    // the backup Method.  Implemented in libpayload.so and registered with
    // RegisterNatives during install_device_id_hooks().
    static native Object hookNative(Object targetMethod, Object hookerObj, Object callbackMethod);
    // Force a method's JIT-compiled callers back to interpreter so LSPlant's
    // ArtMethod entry_point dispatch fires correctly.
    static native void deoptimizeNative(Object method);

    private String safeInvoke(Method m, Object thiz, Object... params) {
        try { return (String) m.invoke(thiz, params); }
        catch (Exception e) { Log.e(TAG, "backup invoke failed: " + e); return null; }
    }

    private byte[] safeInvokeBytes(Method m, Object thiz) {
        try { return (byte[]) m.invoke(thiz); }
        catch (Exception e) { Log.e(TAG, "backup invoke bytes failed: " + e); return null; }
    }

    private Object safeInvokeObject(Method m, Object thiz, Object... params) {
        try { return m.invoke(thiz, params); }
        catch (Exception e) { Log.e(TAG, "backup invoke object failed: " + e); return null; }
    }

    // For CONSTRUCTOR (<init>) hooks: run the original constructor, but if it throws,
    // re-throw the ORIGINAL exception instead of swallowing it. Swallowing a constructor
    // failure (e.g. FileNotFoundException on a missing/cache-miss path) hands the caller a
    // half-constructed object — a FileInputStream/FileOutputStream whose FileDescriptor is
    // still null — which later aborts the whole process (ART GetIntField on a null fd during
    // e.g. image decode). Re-throwing makes the hook transparent: the caller sees exactly
    // what an un-hooked constructor would have thrown.
    private void invokeCtorOrRethrow(Method m, Object thiz, Object... params) throws Throwable {
        try {
            m.invoke(thiz, params);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        } catch (Exception e) {
            Log.e(TAG, "ctor backup invoke failed: " + e);
        }
    }

    // Like safeInvokeObject, but TRANSPARENT to exceptions: returns the original's
    // result on success and RE-THROWS the original's exception on failure instead of
    // swallowing it to null. Required for hooks whose callers branch on the thrown
    // exception — e.g. ClassLoader.loadClass: callers do
    // `loadClass(name).asSubclass(...)` inside try/catch(ClassNotFoundException);
    // swallowing the CNFE to null makes them NPE on the null .asSubclass().
    private Object invokeOrRethrow(Method m, Object thiz, Object... params) throws Throwable {
        try {
            return m.invoke(thiz, params);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        } catch (Exception e) {
            Log.e(TAG, "backup invoke failed: " + e);
            return null;
        }
    }

    private static String captureStack() {
        StackTraceElement[] frames = Thread.currentThread().getStackTrace();
        StringBuilder sb = new StringBuilder();
        int kept = 0;
        for (StackTraceElement f : frames) {
            String cls = f.getClassName();
            // Skip VM internals, reflection, our own bridge frames, and LSPlant trampoline frames
            if (cls.startsWith("com.pecker.payload.")
                    || cls.startsWith("LSPHooker_")
                    || cls.startsWith("java.lang.Thread")
                    || cls.startsWith("java.lang.reflect.")
                    || cls.startsWith("sun.reflect.")
                    || cls.startsWith("dalvik.system.")
                    || cls.equals("de.robv.android.xposed.XposedBridge")) {
                continue;
            }
            if (kept > 0) sb.append('|');
            sb.append(cls).append('.').append(f.getMethodName())
              .append(':').append(f.getLineNumber());
            if (++kept == 12) break;
        }
        if (kept == 0) {
            StringBuilder diag = new StringBuilder("DIAG_EMPTY_STACK:");
            for (StackTraceElement f : frames) {
                diag.append(' ').append(f.getClassName()).append('.').append(f.getMethodName());
            }
            Log.w(TAG, diag.toString());
        }
        return sb.toString();
    }

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) { sb.append(String.format("\\u%04x", (int) c)); }
                    else           { sb.append(c); }
            }
        }
        return sb.toString();
    }

    private static void log(String method, String data) {
        String stack = captureStack();
        String json = "{\"type\":\"behavior\",\"method\":\"" + method
                + "\",\"data\":\"" + jsonEscape(data)
                + "\",\"stack\":\"" + jsonEscape(stack)
                + "\",\"timestamp\":" + System.currentTimeMillis() + "}";
        Log.i(TAG, json);
        SocketChannel.send(json);
    }

    private static void logNetwork(String httpMethod, String url, int statusCode) {
        logNetworkFull(httpMethod, url, statusCode, null, null);
    }

    // Public so JNI (ssl_hooks.cpp) can call it via reflection-free static dispatch.
    public static void jniLogNetwork(String httpMethod, String url, int statusCode,
                                     String reqBody, String respBody) {
        logNetworkFull(httpMethod, url, statusCode, reqBody, respBody);
    }

    private static void logNetworkFull(String httpMethod, String url, int statusCode,
                                       String reqBody, String respBody) {
        StringBuilder sb = new StringBuilder("{\"type\":\"network\"")
                .append(",\"method\":\"").append(jsonEscape(httpMethod)).append('"')
                .append(",\"url\":\"").append(jsonEscape(url)).append('"')
                .append(",\"statusCode\":").append(statusCode);
        if (reqBody != null && !reqBody.isEmpty())
            sb.append(",\"requestBody\":\"").append(jsonEscape(reqBody)).append('"');
        if (respBody != null && !respBody.isEmpty())
            sb.append(",\"responseBody\":\"").append(jsonEscape(respBody)).append('"');
        sb.append(",\"timestamp\":").append(System.currentTimeMillis()).append('}');
        String json = sb.toString();
        Log.i(TAG, json);
        SocketChannel.send(json);
    }

    private static boolean looksLikePrivacyTitle(String title) {
        if (title == null) return false;
        return title.contains("隐私")
            || title.contains("个人信息保护");
    }

    private static void logPrivacyPolicyUrl(String url) {
        String json = "{\"type\":\"webview_privacy_url\""
                + ",\"url\":\"" + jsonEscape(url) + "\""
                + ",\"timestamp\":" + System.currentTimeMillis() + "}";
        Log.i(TAG, "privacy_policy_url: " + url);
        SocketChannel.send(json);
    }

    // WebView.loadUrl(String url)  instance: args={thiz, url}
    // Report every WebView URL load as webview_privacy_url so pecker-agent can
    // pick the last URL before the privacy_policy command arrives.
    // No keyword filtering here — the agent uses the command timestamp to select
    // the correct URL (the page the user had open when they clicked "get").
    public Object hookWebViewLoadUrl(Object[] args) {
        String url = args.length > 1 ? (String) args[1] : null;
        if (url != null && !url.isEmpty() && url.startsWith("http")) {
            webViewUrlMap.put(args[0], url);
            logPrivacyPolicyUrl(url);
        }
        return safeInvokeObject(backupWebViewLoadUrl, args[0], url);
    }

    // TBS WebView.loadUrl — same logic, different backup field.
    public Object hookTbsWebViewLoadUrl(Object[] args) {
        String url = args.length > 1 ? (String) args[1] : null;
        if (url != null && !url.isEmpty() && url.startsWith("http")) {
            webViewUrlMap.put(args[0], url);
            logPrivacyPolicyUrl(url);
        }
        return safeInvokeObject(backupTbsWebViewLoadUrl, args[0], url);
    }

    // WebChromeClient.onReceivedTitle — kept as supplementary; emits the URL
    // again when title matches so duplicate entries pose no problem (agent takes
    // the last-before-cmdTime entry regardless).
    public Object hookOnReceivedTitle(Object[] args) {
        if (args.length >= 3) {
            Object view  = args[1];
            String title = (String) args[2];
            if (looksLikePrivacyTitle(title)) {
                String url = webViewUrlMap.get(view);
                if (url != null) {
                    logPrivacyPolicyUrl(url);
                }
            }
        }
        return safeInvokeObject(backupWebChromeClientOnReceivedTitle,
            args[0], args.length > 1 ? args[1] : null, args.length > 2 ? args[2] : null);
    }

    // TBS WebChromeClient.onReceivedTitle — supplementary, same as system version.
    public Object hookTbsOnReceivedTitle(Object[] args) {
        if (args.length >= 3) {
            Object view  = args[1];
            String title = (String) args[2];
            if (looksLikePrivacyTitle(title)) {
                String url = webViewUrlMap.get(view);
                if (url != null) {
                    logPrivacyPolicyUrl(url);
                }
            }
        }
        return safeInvokeObject(backupTbsWebChromeClientOnReceivedTitle,
            args[0], args.length > 1 ? args[1] : null, args.length > 2 ? args[2] : null);
    }

    // ---- Phase 12: ClassLoader.loadClass — SDK class collection ----

    // ClassLoader.loadClass(String name)  instance: args={thiz, name}
    public Object hookClassLoaderLoadClass(Object[] args) throws Throwable {
        // Transparent: return the loaded Class, or re-throw ClassNotFoundException.
        // Swallowing the CNFE to null makes callers like Cronet's
        // CronetProvider.addCronetProviderImplByClassName NPE on null.asSubclass().
        Object result = backupClassLoaderLoadClass != null
                ? invokeOrRethrow(backupClassLoaderLoadClass, args[0], args[1])
                : null;
        try {
            String name = (String) args[1];
            if (("sl.d0".equals(name)||"sl.w0".equals(name)) && args[0] instanceof ClassLoader)
                MiniJsEntryProbe.classReady((ClassLoader)args[0]);
            // Deferred permission-hook install: when androidx's permission-request
            // classes finally load, install their hooks (they were skipped at init).
            if (("androidx.core.app.ActivityCompat".equals(name) && !sActivityCompatPermHooked)
                    || ("androidx.fragment.app.Fragment".equals(name) && !sFragmentPermHooked)) {
                if (args[0] instanceof ClassLoader) installPermissionHooksLate((ClassLoader) args[0]);
            }
            if (name != null && _lcSeen.putIfAbsent(name, Boolean.TRUE) == null) {
                boolean skip = false;
                for (String prefix : LC_SYS_PREFIXES) {
                    if (name.startsWith(prefix)) { skip = true; break; }
                }
                if (!skip) {
                    boolean doFlush = false;
                    synchronized (_lcBatch) {
                        _lcBatch.add(name);
                        if (_lcBatchStartMs == 0) _lcBatchStartMs = System.currentTimeMillis();
                        if (_lcBatch.size() >= LC_BATCH_SIZE) {
                            doFlush = true;
                        } else if (System.currentTimeMillis() - _lcBatchStartMs >= LC_FLUSH_INTERVAL_MS) {
                            doFlush = true;
                        }
                    }
                    if (doFlush) lcFlush();

                    // Shell has decrypted and is loading real app classes. Schedule ONE
                    // delayed full-dex enumeration of THIS ClassLoader to report every
                    // SDK-relevant class DEFINED in the dex (superset of what the passive
                    // loadClass hook catches — internal SDK classes resolved natively never
                    // trigger loadClass). Reports via the same loaded_class pipeline;
                    // _lcSeen dedup prevents overlap with the passive stream.
                    if (args[0] instanceof ClassLoader
                            && sClassDumpScheduled.compareAndSet(false, true)) {
                        final ClassLoader cl = (ClassLoader) args[0];
                        new Thread(() -> {
                            try { Thread.sleep(8000); } catch (InterruptedException ignored2) {}
                            dumpAndReportClasses(cl);
                        }, "pecker-clsdump").start();
                    }
                }
            }
        } catch (Exception ignored) {}
        return result;
    }

    // ---- Full-dex class enumeration: report all SDK-relevant classes in the dex ----
    // One-shot guard so the delayed dump runs a single time.
    private static final java.util.concurrent.atomic.AtomicBoolean sClassDumpScheduled =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    /**
     * Enumerate every class DEFINED in the dex files reachable from {@code cl} via
     * BaseDexClassLoader.pathList → dexElements[].dexFile → DexFile.entries(), and
     * report one representative full class name per package through the existing
     * loaded_class pipeline.
     *
     * Why full-dex enumeration: the passive loadClass hook only catches classes loaded
     * explicitly by name (Manifest components + WebView). SDK internal classes are
     * resolved natively (ClassLinker::ResolveType) and never trigger loadClass, so they
     * are missed — that is why the packed app matched ~20 SDKs vs Frida's 70+. entries()
     * lists everything defined in the dex, matching Frida's coverage.
     *
     * Why one representative per package (not the full 318k): backend matching is
     * uploadedClass.contains(dictSdkName), with dict entries up to 7 segments deep.
     * Every class in one package yields the IDENTICAL contains() result against every
     * dict entry, so a single full-length representative per package is lossless for
     * matching while cutting volume from ~318k to ~2.7k. We keep the representative's
     * FULL name (never fold to a short prefix) so deep 4-7 segment dict entries still hit.
     *
     * Measured on com.cmi.jegotrip: 328456 total → 318288 kept → 2671 packages,
     * enumeration ~1.1s on a background thread (no injection impact).
     */
    private static void dumpAndReportClasses(ClassLoader cl) {
        // System/noise prefixes to drop. androidx.* is intentionally NOT dropped
        // (backend dict has androidx.* SDK entries, e.g. androidx.camera=CameraX).
        final String[] DROP = {
            "java.", "javax.", "android.", "dalvik.", "com.android.",
            "sun.", "libcore.", "kotlin.", "kotlinx.", "org.chromium.",
            "com.Proxy.", "com.Install.", "com.appsec."  // the shell itself
        };

        // Dedup by full package name -> shortest representative full class name.
        java.util.HashMap<String, String> pkgRep = new java.util.HashMap<>();

        int total = 0, kept = 0;
        try {
            Class<?> bdcl = Class.forName("dalvik.system.BaseDexClassLoader");
            java.lang.reflect.Field fPathList = bdcl.getDeclaredField("pathList");
            fPathList.setAccessible(true);
            Object pathList = fPathList.get(cl);
            if (pathList == null) {
                Log.w(TAG, "clsdump: pathList null for cl=" + cl.getClass().getName());
                return;
            }
            java.lang.reflect.Field fElems = pathList.getClass().getDeclaredField("dexElements");
            fElems.setAccessible(true);
            Object[] elements = (Object[]) fElems.get(pathList);
            if (elements == null) {
                Log.w(TAG, "clsdump: dexElements null");
                return;
            }
            for (Object element : elements) {
                if (element == null) continue;
                java.lang.reflect.Field fDexFile = element.getClass().getDeclaredField("dexFile");
                fDexFile.setAccessible(true);
                Object dexFile = fDexFile.get(element);
                if (dexFile == null) continue;
                Method entries = dexFile.getClass().getDeclaredMethod("entries");
                entries.setAccessible(true);
                Object en = entries.invoke(dexFile);
                if (!(en instanceof java.util.Enumeration)) continue;
                java.util.Enumeration<?> e = (java.util.Enumeration<?>) en;
                while (e.hasMoreElements()) {
                    Object o = e.nextElement();
                    if (!(o instanceof String)) continue;
                    String name = (String) o;
                    total++;

                    boolean drop = false;
                    for (String p : DROP) {
                        if (name.startsWith(p)) { drop = true; break; }
                    }
                    if (drop) continue;
                    kept++;

                    String base = name;
                    int dollar = base.indexOf('$');
                    if (dollar >= 0) base = base.substring(0, dollar);
                    int lastDot = base.lastIndexOf('.');
                    String pkg = (lastDot > 0) ? base.substring(0, lastDot) : base;
                    String prev = pkgRep.get(pkg);
                    if (prev == null || name.length() < prev.length()) {
                        pkgRep.put(pkg, name);
                    }
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "clsdump: enumeration failed at total=" + total + " : " + t);
            // Fall through: report whatever was collected before the failure.
        }

        // Feed representatives into the existing loaded_class pipeline. _lcSeen dedup
        // avoids re-sending classes the passive hook already reported.
        int queued = 0;
        for (String rep : pkgRep.values()) {
            if (_lcSeen.putIfAbsent(rep, Boolean.TRUE) != null) continue;
            boolean doFlush = false;
            synchronized (_lcBatch) {
                _lcBatch.add(rep);
                if (_lcBatchStartMs == 0) _lcBatchStartMs = System.currentTimeMillis();
                if (_lcBatch.size() >= LC_BATCH_SIZE) doFlush = true;
            }
            if (doFlush) lcFlush();
            queued++;
        }
        lcFlush();  // flush the tail
        Log.i(TAG, "clsdump: total=" + total + " kept=" + kept
                + " packages=" + pkgRep.size() + " reported=" + queued);
    }

    // TelephonyManager.getDeviceId()  instance: args={thiz}
    public Object hookGetDeviceId(Object[] args) {
        Object thiz = args[0];
        String v = backupGetDeviceId != null ? safeInvoke(backupGetDeviceId, thiz) : null;
        log(Obf.s("TelephonyManager.getDeviceId"), v != null ? v : "");
        return v;
    }

    public Object hookGetSubscriberId(Object[] args) {
        Object thiz = args[0];
        String v = backupGetSubscriberId != null ? safeInvoke(backupGetSubscriberId, thiz) : null;
        log(Obf.s("TelephonyManager.getSubscriberId"), v != null ? v : "");
        return v;
    }

    public Object hookGetSimSerialNumber(Object[] args) {
        Object thiz = args[0];
        String v = backupGetSimSerialNumber != null ? safeInvoke(backupGetSimSerialNumber, thiz) : null;
        log(Obf.s("TelephonyManager.getSimSerialNumber"), v != null ? v : "");
        return v;
    }

    public Object hookGetLine1Number(Object[] args) {
        Object thiz = args[0];
        String v = backupGetLine1Number != null ? safeInvoke(backupGetLine1Number, thiz) : null;
        log(Obf.s("TelephonyManager.getLine1Number"), v != null ? v : "");
        return v;
    }

    // ── B: 设备标识补充 ───────────────────────────────────────────────────────
    // TelephonyManager.getImei()/getMeid() no-arg. Slot overloads getXxx(int) are hooked
    // separately below for behavior detection (see hookGetImeiSlot etc.).
    public Object hookGetImei(Object[] args) {
        Object thiz = args[0];
        String v = backupGetImei != null ? safeInvoke(backupGetImei, thiz) : null;
        log(Obf.s("TelephonyManager.getImei"), v != null ? v : "");
        return v;
    }
    public Object hookGetMeid(Object[] args) {
        Object thiz = args[0];
        String v = backupGetMeid != null ? safeInvoke(backupGetMeid, thiz) : null;
        log(Obf.s("TelephonyManager.getMeid"), v != null ? v : "");
        return v;
    }
    // Slot overloads getImei(int)/getMeid(int)/getDeviceId(int) — behavior detection only:
    // an app that reads only a specific SIM slot (fingerprinting SDKs iterate slots) must still
    // be recorded as "read IMEI/MEID/DeviceId" regardless of the returned value (API29+ throws/
    // empties anyway). Own handler+backup per overload; reuses the no-arg config key.
    public Object hookGetImeiSlot(Object[] args) {
        Object v = backupGetImeiSlot != null ? safeInvokeObject(backupGetImeiSlot, args[0], args[1]) : null;
        log(Obf.s("TelephonyManager.getImei"), v instanceof String ? (String) v : "");
        return v;
    }
    public Object hookGetMeidSlot(Object[] args) {
        Object v = backupGetMeidSlot != null ? safeInvokeObject(backupGetMeidSlot, args[0], args[1]) : null;
        log(Obf.s("TelephonyManager.getMeid"), v instanceof String ? (String) v : "");
        return v;
    }
    public Object hookGetDeviceIdSlot(Object[] args) {
        Object v = backupGetDeviceIdSlot != null ? safeInvokeObject(backupGetDeviceIdSlot, args[0], args[1]) : null;
        log(Obf.s("TelephonyManager.getDeviceId"), v instanceof String ? (String) v : "");
        return v;
    }
    // Build.getSerial() — static, API 26+, needs READ_PHONE_STATE.
    public Object hookBuildGetSerial(Object[] args) {
        String v = null;
        if (backupBuildGetSerial != null) {
            try { v = (String) backupBuildGetSerial.invoke(null); }
            catch (Exception e) { Log.e(TAG, "backup Build.getSerial failed: " + e); }
        }
        log(Obf.s("Build.getSerial"), v != null ? v : "");
        return v;
    }
    // MediaDrm.getPropertyByteArray(String) — Widevine device fingerprint; only the
    // "deviceUniqueId" property is the identifier, other properties are not reported.
    public Object hookMediaDrmGetPropertyByteArray(Object[] args) {
        String prop = args[1] != null ? args[1].toString() : "";
        Object v = backupMediaDrmGetPropertyByteArray != null
                ? safeInvokeObject(backupMediaDrmGetPropertyByteArray, args[0], args[1]) : null;
        if ("deviceUniqueId".equals(prop)) log(Obf.s("MediaDrm.getDeviceId"), prop);
        return v;
    }
    // SystemProperties.get(String) — static, extremely high-frequency framework call;
    // only report when the key is device-identifying (serial-number props) to avoid flooding.
    public Object hookSystemPropertiesGet(Object[] args) {
        String key = args[0] != null ? args[0].toString() : "";
        String v = null;
        if (backupSystemPropertiesGet != null) {
            try { v = (String) backupSystemPropertiesGet.invoke(null, args[0]); }
            catch (Exception e) { Log.e(TAG, "backup SystemProperties.get failed: " + e); }
        }
        if (key.toLowerCase().contains("serial")) log(Obf.s("SystemProperties.get"), key);
        return v;
    }
    // BluetoothAdapter.getAddress()/getName() — instance.
    public Object hookBluetoothGetAddress(Object[] args) {
        Object thiz = args[0];
        String v = backupBluetoothGetAddress != null ? safeInvoke(backupBluetoothGetAddress, thiz) : null;
        log(Obf.s("BluetoothAdapter.getAddress"), v != null ? v : "");
        return v;
    }
    public Object hookBluetoothGetName(Object[] args) {
        Object thiz = args[0];
        String v = backupBluetoothGetName != null ? safeInvoke(backupBluetoothGetName, thiz) : null;
        log(Obf.s("BluetoothAdapter.getName"), v != null ? v : "");
        return v;
    }
    // OAID (移动安全联盟 MSA) MdidSdkHelper.InitSdk(Context, boolean, IIdentifierListener) —
    // static, app-bundled. OAID itself resolves async via the listener; we report the request
    // (the behavior), not the value. Pass through with the original 3 args.
    public Object hookOaidInitSdk(Object[] args) {
        log(Obf.s("MdidSdkHelper.InitSdk"), "");
        if (backupOaidInitSdk != null) {
            try { return backupOaidInitSdk.invoke(null, args[0], args[1], args[2]); }
            catch (Exception e) { Log.e(TAG, "backup MdidSdkHelper.InitSdk failed: " + e); }
        }
        return 0;
    }

    // ── B: 应用列表 / 位置 / WiFi / 账户 补充 ────────────────────────────────
    // Own package, resolved once via ActivityThread.currentPackageName(). Used to suppress
    // self-queries on getPackageInfo/getApplicationInfo/getLaunchIntentForPackage so only
    // cross-app probing (the privacy signal) is reported.
    private static volatile String g_ownPackage = null;
    private static String ownPackage() {
        if (g_ownPackage == null) {
            try {
                Object n = Class.forName("android.app.ActivityThread")
                        .getMethod("currentPackageName").invoke(null);
                g_ownPackage = n != null ? (String) n : "";
            } catch (Exception e) { g_ownPackage = ""; }
        }
        return g_ownPackage;
    }
    private static String intentDesc(Object intent) {
        if (intent == null) return "";
        try {
            Object a = intent.getClass().getMethod("getAction").invoke(intent);
            if (a != null) return (String) a;
            Object d = intent.getClass().getMethod("getDataString").invoke(intent);
            if (d != null) return (String) d;
        } catch (Exception ignored) {}
        return "";
    }

    // ApplicationPackageManager.getPackageInfo(String, int)  args={thiz, pkg, flags}
    // TRANSPARENT to exceptions: getPackageInfo throws NameNotFoundException when the
    // queried package is absent. Callers branch on that exception (e.g. WeChat opensdk's
    // validateAppSignatureForPackage catches NameNotFoundException → "not installed";
    // on a non-exception null return it reads packageInfo.signatures → NPE crashes the
    // host). Swallowing the throw to null (safeInvokeObject) breaks them — must re-throw.
    public Object hookGetPackageInfo(Object[] args) throws Throwable {
        String pkg = args[1] != null ? args[1].toString() : "";
        if (!pkg.isEmpty() && !pkg.equals(ownPackage())) log(Obf.s("PackageManager.getPackageInfo"), pkg);
        return backupGetPackageInfo != null
                ? invokeOrRethrow(backupGetPackageInfo, args[0], args[1], args[2]) : null;
    }
    public Object hookGetApplicationInfo(Object[] args) throws Throwable {
        String pkg = args[1] != null ? args[1].toString() : "";
        if (!pkg.isEmpty() && !pkg.equals(ownPackage())) log(Obf.s("PackageManager.getApplicationInfo"), pkg);
        return backupGetApplicationInfo != null
                ? invokeOrRethrow(backupGetApplicationInfo, args[0], args[1], args[2]) : null;
    }
    // queryIntentActivities(Intent, int) / resolveActivity(Intent, int) — app discovery by intent.
    public Object hookQueryIntentActivities(Object[] args) {
        Object v = backupQueryIntentActivities != null
                ? safeInvokeObject(backupQueryIntentActivities, args[0], args[1], args[2]) : null;
        log(Obf.s("PackageManager.queryIntentActivities"), intentDesc(args[1]));
        return v;
    }
    public Object hookResolveActivity(Object[] args) {
        Object v = backupResolveActivity != null
                ? safeInvokeObject(backupResolveActivity, args[0], args[1], args[2]) : null;
        log(Obf.s("PackageManager.resolveActivity"), intentDesc(args[1]));
        return v;
    }
    public Object hookGetLaunchIntentForPackage(Object[] args) {
        String pkg = args[1] != null ? args[1].toString() : "";
        Object v = backupGetLaunchIntentForPackage != null
                ? safeInvokeObject(backupGetLaunchIntentForPackage, args[0], args[1]) : null;
        if (!pkg.isEmpty() && !pkg.equals(ownPackage())) log(Obf.s("PackageManager.getLaunchIntentForPackage"), pkg);
        return v;
    }
    // getInstalledPackages(PackageInfoFlags) — API 33 overload; SAME behavior → reuse old key.
    public Object hookGetInstalledPackagesFlags(Object[] args) {
        Object list = backupGetInstalledPackagesFlags != null
                ? safeInvokeObject(backupGetInstalledPackagesFlags, args[0], args[1]) : null;
        log(Obf.s("PackageManager.getInstalledPackages"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }
    // getInstalledApplications(ApplicationInfoFlags) — API 33 overload; SAME behavior → reuse old key
    // (parity with getInstalledPackages flags overload; the int overload doesn't catch this path).
    public Object hookGetInstalledApplicationsFlags(Object[] args) {
        Object list = backupGetInstalledApplicationsFlags != null
                ? safeInvokeObject(backupGetInstalledApplicationsFlags, args[0], args[1]) : null;
        log(Obf.s("PackageManager.getInstalledApplications"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }
    // UsageStatsManager.queryUsageStats(int, long, long)  args={thiz, intervalType, begin, end}
    public Object hookQueryUsageStats(Object[] args) {
        Object v = backupQueryUsageStats != null
                ? safeInvokeObject(backupQueryUsageStats, args[0], args[1], args[2], args[3]) : null;
        log(Obf.s("UsageStatsManager.queryUsageStats"), v != null ? "count=" + getListSize(v) : "null");
        return v;
    }
    // Geocoder.getFromLocation(double, double, int)  args={thiz, lat, lng, maxResults}
    public Object hookGeocoderGetFromLocation(Object[] args) {
        Object v = backupGeocoderGetFromLocation != null
                ? safeInvokeObject(backupGeocoderGetFromLocation, args[0], args[1], args[2], args[3]) : null;
        log(Obf.s("Geocoder.getFromLocation"), args[1] + "," + args[2]);
        return v;
    }
    // LocationManager.requestSingleUpdate(String, LocationListener, Looper)
    public Object hookRequestSingleUpdate(Object[] args) {
        String provider = args[1] != null ? args[1].toString() : "";
        log(Obf.s("LocationManager.requestSingleUpdate"), provider);
        if (backupRequestSingleUpdate != null)
            return safeInvokeObject(backupRequestSingleUpdate, args[0], args[1], args[2], args[3]);
        return null;
    }
    // LocationManager.getCurrentLocation(String, CancellationSignal, Executor, Consumer) — API 30
    // single-shot location. Distinct API from requestSingleUpdate/getLastKnownLocation; an app that
    // uses only this modern call would otherwise miss the "获取位置" signal. args={thiz, provider,
    // cancellationSignal, executor, consumer}. (API31 LocationRequest overload not hooked.)
    public Object hookGetCurrentLocation(Object[] args) {
        String provider = args[1] != null ? args[1].toString() : "";
        log(Obf.s("LocationManager.getCurrentLocation"), provider);
        if (backupGetCurrentLocation != null)
            return safeInvokeObject(backupGetCurrentLocation, args[0], args[1], args[2], args[3], args[4]);
        return null;
    }
    // LocationServices.getFusedLocationProviderClient(Context) — static GMS factory. Reliable
    // hook point (the actual getLastLocation() lives on an obfuscated impl). Reports fused-
    // location usage when the app acquires the client.
    public Object hookFusedLocationClient(Object[] args) {
        log(Obf.s("getFusedLocationProviderClient"), "");
        if (backupFusedLocationClient != null) {
            try { return backupFusedLocationClient.invoke(null, args[0]); }
            catch (Exception e) { Log.e(TAG, "backup getFusedLocationProviderClient failed: " + e); }
        }
        return null;
    }
    // WifiManager.getConnectionInfo() / getScanResults()  instance
    public Object hookWifiGetConnectionInfo(Object[] args) {
        Object v = backupWifiGetConnectionInfo != null
                ? safeInvokeObject(backupWifiGetConnectionInfo, args[0]) : null;
        log(Obf.s("WifiManager.getConnectionInfo"), "");
        return v;
    }
    public Object hookWifiGetScanResults(Object[] args) {
        Object v = backupWifiGetScanResults != null
                ? safeInvokeObject(backupWifiGetScanResults, args[0]) : null;
        log(Obf.s("WifiManager.getScanResults"), v != null ? "count=" + getListSize(v) : "null");
        return v;
    }
    // AccountManager.getAccounts() / getAccountsByType(String)  instance
    public Object hookGetAccounts(Object[] args) {
        Object v = backupGetAccounts != null
                ? safeInvokeObject(backupGetAccounts, args[0]) : null;
        log(Obf.s("AccountManager.getAccounts"), "");
        return v;
    }
    public Object hookGetAccountsByType(Object[] args) {
        String type = args[1] != null ? args[1].toString() : "";
        Object v = backupGetAccountsByType != null
                ? safeInvokeObject(backupGetAccountsByType, args[0], args[1]) : null;
        log(Obf.s("AccountManager.getAccountsByType"), type);
        return v;
    }
    // getAuthToken — fetches an account's auth token (far more sensitive than the account name).
    // Two common 6-arg overloads (Activity / boolean notifyAuthFailure); both report the same key,
    // own flag "authtoken". data = authTokenType (e.g. an OAuth scope / service id). The token value
    // is delivered async to the callback and intentionally not captured. (Deprecated 5-arg not hooked.)
    // args = {thiz, account, authTokenType, options, activity|notifyAuthFailure, callback, handler}
    public Object hookGetAuthTokenActivity(Object[] args) {
        String tokenType = args[2] != null ? args[2].toString() : "";
        log(Obf.s("AccountManager.getAuthToken"), tokenType);
        return backupGetAuthTokenActivity != null
                ? safeInvokeObject(backupGetAuthTokenActivity, args[0], args[1], args[2], args[3], args[4], args[5], args[6])
                : null;
    }
    public Object hookGetAuthTokenNotify(Object[] args) {
        String tokenType = args[2] != null ? args[2].toString() : "";
        log(Obf.s("AccountManager.getAuthToken"), tokenType);
        return backupGetAuthTokenNotify != null
                ? safeInvokeObject(backupGetAuthTokenNotify, args[0], args[1], args[2], args[3], args[4], args[5], args[6])
                : null;
    }

    // Settings.Secure.getString(ContentResolver, String)  static: args={cr, name}
    public Object hookSettingsSecureGetString(Object[] args) {
        Object cr   = args[0];
        String name = (String) args[1];
        String v = backupSettingsSecureGetString != null
                ? safeInvoke(backupSettingsSecureGetString, null, cr, name)
                : null;
        if ("android_id".equals(name)) {
            log(Obf.s("getString_android_id"), v != null ? v : "");
        } else if ("bluetooth_address".equals(name)) {
            log(Obf.s("getString_bluetooth_address"), v != null ? v : "");
        } else if ("bluetooth_name".equals(name)) {
            log(Obf.s("getString_bluetooth_name"), v != null ? v : "");
        }
        return v;
    }

    public Object hookGetMacAddress(Object[] args) {
        Object thiz = args[0];
        String v = backupWifiGetMacAddress != null ? safeInvoke(backupWifiGetMacAddress, thiz) : null;
        log(Obf.s("WifiInfo.getMacAddress"), v != null ? v : "");
        return v;
    }

    // NetworkInterface.getInetAddresses()  instance: args={thiz}
    public Object hookGetInetAddresses(Object[] args) {
        log(Obf.s("NetworkInterface.getInetAddresses"), "");
        return backupGetInetAddresses != null
                ? safeInvokeObject(backupGetInetAddresses, args[0])
                : null;
    }

    // ConnectivityManager.getAllNetworkInfo()  instance: args={thiz}
    public Object hookGetAllNetworkInfo(Object[] args) {
        log(Obf.s("ConnectivityManager.getAllNetworkInfo"), "");
        return backupGetAllNetworkInfo != null
                ? safeInvokeObject(backupGetAllNetworkInfo, args[0])
                : null;
    }

    // NetworkInfo.getExtraInfo()  instance: args={thiz}，WiFi 返回 SSID
    public Object hookGetExtraInfo(Object[] args) {
        String v = backupGetExtraInfo != null
                ? safeInvoke(backupGetExtraInfo, args[0])
                : null;
        log(Obf.s("NetworkInfo.getExtraInfo"), v != null ? v : "");
        return v;
    }

    public Object hookGetHardwareAddress(Object[] args) {
        Object thiz = args[0];
        byte[] v = backupNetworkInterfaceGetHardwareAddress != null
                ? safeInvokeBytes(backupNetworkInterfaceGetHardwareAddress, thiz)
                : null;
        if (v != null) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < v.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format("%02x", v[i] & 0xff));
            }
            log(Obf.s("NetworkInterface.getHardwareAddress"), sb.toString());
        }
        return v;
    }

    // Activity.onCreate(Bundle)  instance: args={thiz, bundle}
    public Object hookActivityOnCreate(Object[] args) {
        Object thiz   = args[0];
        Object bundle = args[1];
        // Log the activity class name in unified JSON format
        String activityName = thiz != null ? thiz.getClass().getName() : "?";
        log(Obf.s("Activity.onCreate"), activityName);
        scheduleScreenScan(thiz);
        scheduleUiTextScan(thiz);
        if (backupActivityOnCreate != null) {
            try { backupActivityOnCreate.invoke(thiz, bundle); }
            catch (Exception e) { Log.e(TAG, "backup Activity.onCreate failed: " + e); }
        }
        return null;
    }

    // ===================================================================
    // Auto-screenshot UI classification — ported from detect-assistant
    // (UIViewClassifier / UiViewText). After an Activity.onCreate, scan its
    // view tree (once laid out), classify the screen, and emit a "ui_signal"
    // so pecker-agent grabs a WindowType-tagged screenshot. This is the SINGLE
    // authority for content WindowTypes (privacy_* / default_agree / sign_in);
    // the "permission" WindowType is handled agent-side off the requestPermissions
    // hook event, so this code must NOT emit "permission".
    //
    // Keyword matching strips whitespace first (so "同 意" anti-detection spacing
    // collapses to "同意"), which replaces detect-assistant's "\s+" regex variants.
    // ===================================================================
    private static final String[] PRIVACY_WORDS = {
        "隐私政策","隐私条款","隐私协议","隐私权政策","隐私权保护政策","隐私保护提示",
        "个人信息保护指引","个人信息保护政策","隐私保护指引","隐私权保护指引","隐私保护政策","隐私声明"
    };
    private static final String[] AGREE_WORDS     = {"同意","接受"};
    private static final String[] REFUSE_WORDS    = {"不同意","仅浏览","退出","放弃","再想想","拒绝","暂不使用","取消"};
    private static final String[] SIGN_BTN_WORDS  = {"登录","登陆","获取验证码","确认"};
    private static final String[] SIGN_USER_WORDS = {"账号","用户名","手机号","username"};
    private static final String[] SIGN_PASS_WORDS = {"密码","验证码","password"};

    // ===================================================================
    // UI-keyword (ui_text) collection switches — compile-time, flip before build.
    //   UI_TEXT_ENABLED      : master switch for the whole ui_text feature
    //                          (per-Activity view-tree scan → emit raw page text;
    //                          the agent forwards to /external/data/uiText and the
    //                          backend matches against dim_ui_keyword).
    //   WEBVIEW_TEXT_ENABLED : also pull text from WebViews (system/X5/xweb) via
    //                          reflective evaluateJavascript. Slightly higher risk,
    //                          so it can be turned off independently while keeping
    //                          native View-tree text.
    // When false the whole path is dead-code (no scan, no @pecker traffic, no cost).
    private static final boolean UI_TEXT_ENABLED      = true;
    private static final boolean WEBVIEW_TEXT_ENABLED = true;
    // Delay after Activity.onCreate before the ui_text scan, so the page has laid out.
    private static final int UI_TEXT_SCAN_DELAY_MS = 1000;

    // Per-process dedup (= per APK task: each task force-stops + relaunches, so a
    // fresh process starts with an empty set). Mirrors detect-assistant commitWindow.
    private static final java.util.Set<String> committedWindows =
        java.util.Collections.synchronizedSet(new java.util.HashSet<String>());
    private static android.os.Handler uiScanHandler;
    private static boolean uiScanStarted = false;          // loop started once per process
    private static java.lang.ref.WeakReference<android.app.Activity> lastActivity;
    // Re-scan over a launch window (mirrors detect-assistant LAUNCH_MAX_DELAY_MIL=10s):
    // the startup privacy popup is shown asynchronously after SDK/network init, so a
    // single fixed-delay scan misses it. Scan every interval until the window ends.
    private static final int UI_SCAN_INTERVAL_MS = 1500;
    private static final int UI_SCAN_MAX_MS      = 10000;

    // Only the main UI process shows privacy/permission/login dialogs. Sub
    // processes (:channel, :push, :webview …) are injected too and would each
    // run the scan and emit the same ui_signal — N copies that the agent then
    // has to dedup. Gate the scan to the main process (cmdline has no ':'),
    // killing the duplicates at the source. /proc/self/cmdline reflects
    // setArgV0 and is reliable by Activity.onCreate time (System.getenv caches
    // environ at JVM start, so NCORE_PROCESS_NAME is not).
    private static boolean isSubProcess() {
        try (java.io.RandomAccessFile f = new java.io.RandomAccessFile("/proc/self/cmdline", "r")) {
            byte[] buf = new byte[256];
            int n = f.read(buf);
            if (n > 0) {
                int end = 0;
                while (end < n && buf[end] != 0) end++;
                return new String(buf, 0, end, StandardCharsets.UTF_8).contains(":");
            }
        } catch (Exception ignored) {}
        return false; // unknown → treat as main, don't over-suppress
    }

    private static void scheduleScreenScan(final Object activity) {
        if (!(activity instanceof android.app.Activity)) return;
        if (isSubProcess()) return;
        lastActivity = new java.lang.ref.WeakReference<>((android.app.Activity) activity); // fallback target, kept current
        synchronized (HookerBridge.class) {
            if (uiScanStarted) return;   // one launch-scan loop per process
            uiScanStarted = true;
        }
        try {
            if (uiScanHandler == null) {
                uiScanHandler = new android.os.Handler(android.os.Looper.getMainLooper());
            }
            scanLoopTick(0);
        } catch (Throwable t) { Log.e(TAG, "scheduleScreenScan failed: " + t); }
    }

    // Re-scan every interval until the launch window ends. Positives are emitted as
    // soon as seen; the negative baseline is emitted ONLY on the final (timed-out)
    // tick, and only if no privacy popup was ever confirmed — so an early scan of a
    // pre-popup screen (e.g. a "隐私政策" footer link) can't prematurely lock in the
    // negative and block the real dialog.
    private static void scanLoopTick(final int elapsedMs) {
        uiScanHandler.postDelayed(new Runnable() {
            @Override public void run() {
                int next = elapsedMs + UI_SCAN_INTERVAL_MS;
                boolean timedOut = next >= UI_SCAN_MAX_MS;
                try { scanAllWindows(timedOut); }
                catch (Throwable t) { Log.e(TAG, "ui scan failed: " + t); }
                if (!timedOut) scanLoopTick(next);
            }
        }, UI_SCAN_INTERVAL_MS);
    }

    // Enumerate EVERY window root in this process (activities + dialogs + popups) via
    // WindowManagerGlobal.mViews. A privacy Dialog has its OWN window, so the launcher
    // Activity's decorView would never contain it — this is the in-app equivalent of
    // detect-assistant's accessibility getWindows(). Falls back to the latest
    // Activity's decorView if the hidden field is unavailable.
    @SuppressWarnings("unchecked")
    private static java.util.List<android.view.View> getWindowRoots() {
        try {
            Class<?> cls = Class.forName("android.view.WindowManagerGlobal");
            Object wmg = cls.getMethod("getInstance").invoke(null);
            java.lang.reflect.Field f = cls.getDeclaredField("mViews");
            f.setAccessible(true);
            Object v = f.get(wmg);
            if (v instanceof java.util.List) {
                return new java.util.ArrayList<>((java.util.List<android.view.View>) v); // copy: avoid CME
            }
            if (v instanceof android.view.View[]) {
                return new java.util.ArrayList<>(java.util.Arrays.asList((android.view.View[]) v));
            }
        } catch (Throwable ignored) {}
        // Fallback: just the latest activity's decorView (misses dialog windows).
        java.util.List<android.view.View> out = new java.util.ArrayList<>();
        android.app.Activity a = lastActivity != null ? lastActivity.get() : null;
        if (a != null && a.getWindow() != null && a.getWindow().getDecorView() != null) {
            out.add(a.getWindow().getDecorView());
        }
        return out;
    }

    private static void scanAllWindows(boolean timedOut) {
        UiAcc acc = new UiAcc();
        for (android.view.View root : getWindowRoots()) walk(root, acc);

        // Positive: emit the moment a real privacy popup (text + agree + refuse) is seen.
        if (acc.privacyPolicy && acc.hasAgree && acc.hasRefuse && committedWindows.add("__privacy_pair__")) {
            emitUiSignal("privacy_tips", "");
            emitUiSignal("privacy_agree", "");
        }
        // Default-agree checkbox: a "同意…" checkbox pre-checked on a privacy page is non-compliant.
        if (acc.privacyPolicy && acc.checkboxChecked != null && committedWindows.add("__default_agree__")) {
            emitUiSignal(acc.checkboxChecked ? "default_agree" : "no_default_agree", "");
        }
        // Sign-in window: account field + password field + login button all present.
        if (acc.hasUser && acc.hasPass && acc.hasSignBtn && committedWindows.add("sign_in")) {
            emitUiSignal("sign_in", "");
        }
        // Negative baseline (guaranteed launch screenshot): only on the final tick, and
        // only if no privacy popup was ever confirmed. add() returns false if the
        // positive already claimed "__privacy_pair__", so this won't double-fire.
        if (timedOut && committedWindows.add("__privacy_pair__")) {
            emitUiSignal("no_privacy_tips", "");
            emitUiSignal("no_privacy_agree", "");
        }
    }

    private static final class UiAcc {
        boolean privacyPolicy, hasAgree, hasRefuse, hasUser, hasPass, hasSignBtn;
        Boolean checkboxChecked; // null = no "同意" checkbox seen
        void put(String raw) {
            String s = raw.replaceAll("\\s+", "");
            if (s.length() < 2) return;
            if (!privacyPolicy && containsAny(s, PRIVACY_WORDS)) privacyPolicy = true;
            if (!hasAgree  && containsAny(s, AGREE_WORDS))  hasAgree  = true;
            if (!hasRefuse && containsAny(s, REFUSE_WORDS)) hasRefuse = true;
            if (s.length() < 10) {
                if (!hasUser    && containsAny(s, SIGN_USER_WORDS)) hasUser    = true;
                if (!hasPass    && containsAny(s, SIGN_PASS_WORDS)) hasPass    = true;
                if (!hasSignBtn && containsAny(s, SIGN_BTN_WORDS))  hasSignBtn = true;
            }
        }
    }

    private static boolean containsAny(String s, String[] keys) {
        for (String k : keys) if (s.contains(k)) return true;
        return false;
    }

    private static void walk(android.view.View v, UiAcc acc) {
        if (v == null) return;
        CharSequence cs = null;
        if (v instanceof android.widget.TextView) cs = ((android.widget.TextView) v).getText();
        if (cs == null) cs = v.getContentDescription();
        if (cs != null) {
            String txt = cs.toString();
            if (!txt.trim().isEmpty()) {
                acc.put(txt);
                // CompoundButton extends TextView; record its checked state if its
                // own label contains "同意" (resolved against privacyPolicy later).
                if (v instanceof android.widget.CompoundButton
                        && txt.replaceAll("\\s+", "").contains("同意")) {
                    acc.checkboxChecked = ((android.widget.CompoundButton) v).isChecked();
                }
            }
        }
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup g = (android.view.ViewGroup) v;
            int n = g.getChildCount();
            for (int i = 0; i < n; i++) walk(g.getChildAt(i), acc);
        }
    }

    private static void emitUiSignal(String windowType, String comments) {
        String json = "{\"type\":\"ui_signal\",\"windowType\":\"" + jsonEscape(windowType)
                + "\",\"comments\":\"" + jsonEscape(comments)
                + "\",\"delayMs\":0,\"timestamp\":" + System.currentTimeMillis() + "}";
        Log.i(TAG, json);
        SocketChannel.send(json);
    }

    // ===================================================================
    // ui_text collection: per-Activity scan of the visible view tree (+ WebView)
    // → emit raw page text for SERVER-SIDE dim_ui_keyword matching. Independent of
    // the privacy launch loop above; runs once per Activity.onCreate (every page),
    // deduped by activity+content hash. Gated by UI_TEXT_ENABLED/WEBVIEW_TEXT_ENABLED.
    // ===================================================================
    private static void scheduleUiTextScan(final Object activity) {
        if (!UI_TEXT_ENABLED) return;
        if (!(activity instanceof android.app.Activity)) return;
        if (isSubProcess()) return;
        final String act = activity.getClass().getName();
        try {
            if (uiScanHandler == null) {
                uiScanHandler = new android.os.Handler(android.os.Looper.getMainLooper());
            }
            uiScanHandler.postDelayed(new Runnable() {
                @Override public void run() {
                    try { scanUiTextOnce(act); }
                    catch (Throwable t) { Log.e(TAG, "ui_text scan failed: " + t); }
                }
            }, UI_TEXT_SCAN_DELAY_MS);
        } catch (Throwable t) { Log.e(TAG, "scheduleUiTextScan failed: " + t); }
    }

    // Walk all window roots once: collect native text lines synchronously and emit
    // them; kick off async WebView text extraction (each WebView emits separately).
    private static void scanUiTextOnce(String activity) {
        java.util.List<String> lines = new java.util.ArrayList<>();
        java.util.List<android.view.View> webViews = new java.util.ArrayList<>();
        for (android.view.View root : getWindowRoots()) collectUiText(root, lines, webViews);
        emitUiText(activity, lines);
        if (WEBVIEW_TEXT_ENABLED) {
            for (android.view.View wv : webViews) extractWebViewText(activity, wv);
        }
    }

    // Like walk() but collects RAW (un-stripped) text lines for ui_text, and gathers
    // WebView views instead of descending into their internal render trees.
    private static void collectUiText(android.view.View v, java.util.List<String> lines,
                                      java.util.List<android.view.View> webViews) {
        if (v == null) return;
        if (WEBVIEW_TEXT_ENABLED && looksLikeWebView(v)) { webViews.add(v); return; }
        CharSequence cs = null;
        if (v instanceof android.widget.TextView) cs = ((android.widget.TextView) v).getText();
        if (cs == null) cs = v.getContentDescription();
        if (cs != null) {
            String t = cs.toString().trim();
            if (!t.isEmpty()) lines.add(t);
        }
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup g = (android.view.ViewGroup) v;
            int n = g.getChildCount();
            for (int i = 0; i < n; i++) collectUiText(g.getChildAt(i), lines, webViews);
        }
    }

    // Cheap class-name check up the superclass chain — covers android.webkit.WebView,
    // com.tencent.smtt.sdk.WebView (X5/TBS), com.tencent.xweb.WebView (xweb), etc.
    private static boolean looksLikeWebView(android.view.View v) {
        try {
            for (Class<?> c = v.getClass(); c != null && c != android.view.View.class; c = c.getSuperclass()) {
                String n = c.getName();
                if (n.endsWith(".WebView") || n.contains("WebView") || n.endsWith("XWalkView")) return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    // Reflective "duck-typed" evaluateJavascript: find evaluateJavascript(String,<Iface>)
    // on the view's class, Proxy its callback interface (system / X5 / xweb each have
    // their own ValueCallback), read document.body.innerText. Must run on the UI thread
    // (caller does); result arrives async on the UI thread → emit a ui_text.
    private static void extractWebViewText(final String activity, android.view.View webView) {
        try {
            java.lang.reflect.Method eval = null;
            for (java.lang.reflect.Method m : webView.getClass().getMethods()) {
                Class<?>[] p = m.getParameterTypes();
                if (m.getName().equals("evaluateJavascript") && p.length == 2 && p[0] == String.class) { eval = m; break; }
            }
            if (eval == null) return;
            final Class<?> cbIface = eval.getParameterTypes()[1];
            if (!cbIface.isInterface()) return;
            Object cb = java.lang.reflect.Proxy.newProxyInstance(
                cbIface.getClassLoader(), new Class<?>[]{cbIface},
                new java.lang.reflect.InvocationHandler() {
                    @Override public Object invoke(Object proxy, java.lang.reflect.Method method, Object[] args) {
                        String mn = method.getName();
                        if ("onReceiveValue".equals(mn) && args != null && args.length == 1 && args[0] != null) {
                            try {
                                String inner = unquoteJsString(args[0].toString());
                                if (!inner.isEmpty()) {
                                    java.util.List<String> lines = new java.util.ArrayList<>();
                                    for (String ln : inner.split("\\r?\\n")) {
                                        String t = ln.trim();
                                        if (!t.isEmpty()) lines.add(t);
                                    }
                                    emitUiText(activity, lines);
                                }
                            } catch (Throwable ignored) {}
                            return null;
                        }
                        if ("toString".equals(mn)) return "PeckerEvalCb";
                        if ("hashCode".equals(mn)) return System.identityHashCode(proxy);
                        if ("equals".equals(mn)) return proxy == (args != null && args.length > 0 ? args[0] : null);
                        return null;
                    }
                });
            eval.invoke(webView, "document.body.innerText", cb);
        } catch (Throwable t) { Log.e(TAG, "webview extract failed: " + t); }
    }

    // evaluateJavascript returns a JSON-encoded string (quoted; newline, quote and
    // unicode escapes). Best-effort unescape — exactness isn't required for matching.
    private static String unquoteJsString(String s) {
        if (s == null) return "";
        s = s.trim();
        if (s.equals("null")) return "";
        if (s.length() >= 2 && s.charAt(0) == '"' && s.charAt(s.length() - 1) == '"') {
            s = s.substring(1, s.length() - 1);
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char d = s.charAt(++i);
                switch (d) {
                    case 'n':  out.append('\n'); break;
                    case 'r':  out.append('\r'); break;
                    case 't':  out.append('\t'); break;
                    case '"':  out.append('"');  break;
                    case '\\': out.append('\\'); break;
                    case 'u':
                        if (i + 4 < s.length()) {
                            try { out.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16)); i += 4; }
                            catch (Exception e) { out.append(d); }
                        } else out.append(d);
                        break;
                    default: out.append(d);
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static void emitUiText(String activity, java.util.List<String> lines) {
        if (lines == null || lines.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (String l : lines) { if (sb.length() > 0) sb.append('\n'); sb.append(l); }
        String text = sb.toString();
        if (text.trim().isEmpty()) return;
        // Per-page + content dedup: same activity + same text emits once per process.
        if (!committedWindows.add("uitext:" + activity + "#" + text.hashCode())) return;
        String json = "{\"type\":\"ui_text\",\"activity\":\"" + jsonEscape(activity)
                + "\",\"text\":\"" + jsonEscape(text)
                + "\",\"timestamp\":" + System.currentTimeMillis() + "}";
        SocketChannel.send(json);
    }

    // LocationManager.getLastKnownLocation(String provider)  instance: args={thiz, provider}
    public Object hookGetLastKnownLocation(Object[] args) {
        Object thiz     = args[0];
        String provider = (String) args[1];
        Object location = null;
        if (backupGetLastKnownLocation != null) {
            try { location = backupGetLastKnownLocation.invoke(thiz, provider); }
            catch (Exception e) { Log.e(TAG, "backup getLastKnownLocation failed: " + e); }
        }
        if (location != null) {
            try {
                double lat = (Double) location.getClass().getMethod("getLatitude").invoke(location);
                double lon = (Double) location.getClass().getMethod("getLongitude").invoke(location);
                log(Obf.s("LocationManager.getLastKnownLocation"), provider + " " + lat + "," + lon);
            } catch (Exception e) {
                log(Obf.s("LocationManager.getLastKnownLocation"), provider);
            }
        } else {
            log(Obf.s("LocationManager.getLastKnownLocation"), provider);
        }
        return location;
    }

    // Location.getLatitude()  instance: args={thiz}
    public Object hookLocationGetLatitude(Object[] args) {
        Object thiz = args[0];
        Double v = null;
        if (backupLocationGetLatitude != null) {
            try { v = (Double) backupLocationGetLatitude.invoke(thiz); }
            catch (Exception e) { Log.e(TAG, "backup getLatitude failed: " + e); }
        }
        log(Obf.s("Location.getLatitude"), v != null ? v.toString() : "0.0");
        return v != null ? v : 0.0;
    }

    // Location.getLongitude()  instance: args={thiz}
    public Object hookLocationGetLongitude(Object[] args) {
        Object thiz = args[0];
        Double v = null;
        if (backupLocationGetLongitude != null) {
            try { v = (Double) backupLocationGetLongitude.invoke(thiz); }
            catch (Exception e) { Log.e(TAG, "backup getLongitude failed: " + e); }
        }
        log(Obf.s("Location.getLongitude"), v != null ? v.toString() : "0.0");
        return v != null ? v : 0.0;
    }

    // ---- Phase 3: requestLocationUpdates (4 overloads) ----

    private static String fmtLocationUpdate(String providerOrCriteria, Object[] args, int listenerIdx) {
        long minTime = args[listenerIdx - 2] != null ? ((Number) args[listenerIdx - 2]).longValue() : -1;
        float minDist = args[listenerIdx - 1] != null ? ((Number) args[listenerIdx - 1]).floatValue() : -1;
        return providerOrCriteria + " minTime=" + minTime + "ms minDist=" + minDist + "m";
    }

    // requestLocationUpdates(String, long, float, LocationListener)  instance
    // args={thiz, provider, minTime, minDistance, listener}
    public Object hookRequestLocationUpdatesStr(Object[] args) {
        String provider = args[1] != null ? args[1].toString() : "?";
        log(Obf.s("LocationManager.requestLocationUpdates"), fmtLocationUpdate(provider, args, 4));
        if (backupRequestLocationUpdatesStr != null)
            safeInvokeObject(backupRequestLocationUpdatesStr, args[0], args[1], args[2], args[3], args[4]);
        return null;
    }

    // requestLocationUpdates(String, long, float, LocationListener, Looper)  instance
    // args={thiz, provider, minTime, minDistance, listener, looper}
    public Object hookRequestLocationUpdatesStrLooper(Object[] args) {
        String provider = args[1] != null ? args[1].toString() : "?";
        log(Obf.s("LocationManager.requestLocationUpdates"), fmtLocationUpdate(provider, args, 4));
        if (backupRequestLocationUpdatesStrLooper != null)
            safeInvokeObject(backupRequestLocationUpdatesStrLooper, args[0], args[1], args[2], args[3], args[4], args[5]);
        return null;
    }

    // requestLocationUpdates(Criteria, long, float, LocationListener)  instance
    // args={thiz, criteria, minTime, minDistance, listener}
    public Object hookRequestLocationUpdatesCriteria(Object[] args) {
        String criteria = args[1] != null ? criteriaDesc(args[1]) : "?";
        log(Obf.s("LocationManager.requestLocationUpdates"), fmtLocationUpdate(criteria, args, 4));
        if (backupRequestLocationUpdatesCriteria != null)
            safeInvokeObject(backupRequestLocationUpdatesCriteria, args[0], args[1], args[2], args[3], args[4]);
        return null;
    }

    // requestLocationUpdates(Criteria, long, float, LocationListener, Looper)  instance
    // args={thiz, criteria, minTime, minDistance, listener, looper}
    public Object hookRequestLocationUpdatesCriteriaLooper(Object[] args) {
        String criteria = args[1] != null ? criteriaDesc(args[1]) : "?";
        log(Obf.s("LocationManager.requestLocationUpdates"), fmtLocationUpdate(criteria, args, 4));
        if (backupRequestLocationUpdatesCriteriaLooper != null)
            safeInvokeObject(backupRequestLocationUpdatesCriteriaLooper, args[0], args[1], args[2], args[3], args[4], args[5]);
        return null;
    }

    private static String criteriaDesc(Object criteria) {
        try {
            int accuracy = (Integer) criteria.getClass().getMethod("getAccuracy").invoke(criteria);
            // Criteria.ACCURACY_FINE=1, ACCURACY_COARSE=2
            return "Criteria(accuracy=" + (accuracy == 1 ? "FINE" : accuracy == 2 ? "COARSE" : accuracy) + ")";
        } catch (Exception e) { return "Criteria"; }
    }



    // ContentResolver.query(Uri, String[], Bundle, CancellationSignal)  instance
    // args={thiz, uri, projection, queryArgs, cancellationSignal}
    public Object hookContentResolverQuery(Object[] args) {
        Object thiz   = args[0];
        Object uri    = args[1];
        String uriStr = uri != null ? uri.toString() : "";
        Object cursor = backupContentResolverQuery != null
                ? safeInvokeObject(backupContentResolverQuery, thiz, args[1], args[2], args[3], args[4])
                : null;
        // Route to the same per-category keys as frida (hook.js)
        String key = null;
        if (uriStr.contains("contact"))                                      key = "ContentResolver.query_contacts";
        else if (uriStr.contains("sms") || uriStr.contains("mms"))          key = "ContentResolver.query_sms";
        else if (uriStr.contains("call_log") || uriStr.contains("calls"))   key = "ContentResolver.query_call_log";
        else if (uriStr.contains("calendar"))                                key = "ContentResolver.query_calendar";
        else if (uriStr.startsWith("content://media"))                       key = "ContentResolver.query_media";
        if (key != null) log(key, uriStr);
        return cursor;
    }

    // CameraManager.openCamera(String, StateCallback, Handler)  instance: args={thiz, cameraId, cb, handler}
    public Object hookCameraManagerOpenCamera(Object[] args) {
        String cameraId = args[1] != null ? args[1].toString() : "";
        log(Obf.s("CameraManager.openCamera"), cameraId);
        if (backupCameraManagerOpenCamera != null)
            safeInvokeObject(backupCameraManagerOpenCamera, args[0], args[1], args[2], args[3]);
        return null;
    }

    // ---- Phase 5: network ----

    // URL.openConnection()  instance: args={thiz}
    public Object hookUrlOpenConnection(Object[] args) {
        String url = args[0] != null ? args[0].toString() : "";
        log(Obf.s("URL.openConnection"), url);
        return backupUrlOpenConnection != null
                ? safeInvokeObject(backupUrlOpenConnection, args[0])
                : null;
    }

    // OkHttpClient.newCall(Request)  instance: args={thiz, request}
    public Object hookOkHttpNewCall(Object[] args) {
        try {
            String url = args[1].getClass().getMethod("url").invoke(args[1]).toString();
            log(Obf.s("OkHttpClient.newCall"), url);
        } catch (Exception e) {
            log(Obf.s("OkHttpClient.newCall"), "?");
        }
        return backupOkHttpNewCall != null
                ? safeInvokeObject(backupOkHttpNewCall, args[0], args[1])
                : null;
    }

    // ---- Phase 4b: clipboard / camera / audio / process / shell / navigation ----

    // ClipboardManager.getPrimaryClip()  instance: args={thiz}
    public Object hookClipboardGetPrimaryClip(Object[] args) {
        Object clip = backupClipboardGetPrimaryClip != null
                ? safeInvokeObject(backupClipboardGetPrimaryClip, args[0])
                : null;
        String text = "";
        if (clip != null) {
            try {
                int count = (Integer) clip.getClass().getMethod("getItemCount").invoke(clip);
                if (count > 0) {
                    Object item = clip.getClass().getMethod("getItemAt", int.class).invoke(clip, 0);
                    Object cs = item.getClass().getMethod("getText").invoke(item);
                    text = cs != null ? cs.toString() : "";
                }
            } catch (Exception ignored) {}
        }
        log(Obf.s("ClipboardManager.getPrimaryClip"), text);
        log(Obf.s("ClipboardManager.getText"), text);
        return clip;
    }

    // ClipboardManager.getText()  instance: args={thiz}，旧 API（App 直接调 getText 不经 getPrimaryClip）
    public Object hookClipboardGetText(Object[] args) {
        CharSequence v = backupClipboardGetText != null
                ? (CharSequence) safeInvokeObject(backupClipboardGetText, args[0])
                : null;
        log(Obf.s("ClipboardManager.getText"), v != null ? v.toString() : "");
        return v;
    }

    // Camera.open()  static: args={}
    public Object hookCameraOpen0(Object[] args) {
        log(Obf.s("Camera.open"), "default");
        return backupCameraOpen0 != null
                ? safeInvokeObject(backupCameraOpen0, null)
                : null;
    }

    // Camera.open(int cameraId)  static: args={cameraId}
    public Object hookCameraOpenInt(Object[] args) {
        String id = args[0] != null ? args[0].toString() : "?";
        log(Obf.s("Camera.open"), id);
        return backupCameraOpenInt != null
                ? safeInvokeObject(backupCameraOpenInt, null, args[0])
                : null;
    }

    // AudioRecord.startRecording()  instance: args={thiz}
    public Object hookAudioRecordStartRecording(Object[] args) {
        log(Obf.s("AudioRecord.startRecording"), "");
        if (backupAudioRecordStartRecording != null)
            safeInvokeObject(backupAudioRecordStartRecording, args[0]);
        return null;
    }

    // ActivityManager.getRunningAppProcesses()  instance: args={thiz}
    public Object hookGetRunningAppProcesses(Object[] args) {
        Object list = backupGetRunningAppProcesses != null
                ? safeInvokeObject(backupGetRunningAppProcesses, args[0])
                : null;
        // xweb (Chromium) and WeChat telemetry/matrix call this for internal process detection,
        // not as a privacy-sensitive behavior — skip to avoid noise in mini-program tasks.
        StackTraceElement[] frames = Thread.currentThread().getStackTrace();
        for (int i = 0; i < Math.min(frames.length, 20); i++) {
            String c = frames[i].getClassName();
            if (c.startsWith("com.tencent.xweb")
                    || c.startsWith("org.chromium")
                    || c.startsWith("com.tencent.matrix")) {
                return list;
            }
        }
        log(Obf.s("ActivityManager.getRunningAppProcesses"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }

    private static int getListSize(Object list) {
        try { return (Integer) list.getClass().getMethod("size").invoke(list); }
        catch (Exception e) { return -1; }
    }

    // Runtime.exec(String)  instance: args={thiz, cmd}
    public Object hookRuntimeExecStr(Object[] args) {
        String cmd = args[1] != null ? args[1].toString() : "";
        log(Obf.s("Runtime.exec"), cmd);
        return backupRuntimeExecStr != null
                ? safeInvokeObject(backupRuntimeExecStr, args[0], args[1])
                : null;
    }

    // Runtime.exec(String[])  instance: args={thiz, cmdArray}
    public Object hookRuntimeExecArray(Object[] args) {
        String cmd = "";
        if (args[1] instanceof Object[]) {
            StringBuilder sb = new StringBuilder();
            for (Object o : (Object[]) args[1]) {
                if (sb.length() > 0) sb.append(' ');
                sb.append(o != null ? o.toString() : "");
            }
            cmd = sb.toString();
        }
        log(Obf.s("Runtime.exec"), cmd);
        return backupRuntimeExecArray != null
                ? safeInvokeObject(backupRuntimeExecArray, args[0], args[1])
                : null;
    }

    // ProcessBuilder.start()  instance: args={thiz}
    public Object hookProcessBuilderStart(Object[] args) {
        String cmd = "";
        try {
            Object cmdList = args[0].getClass().getMethod("command").invoke(args[0]);
            cmd = cmdList != null ? cmdList.toString() : "";
        } catch (Exception ignored) {}
        log(Obf.s("ProcessBuilder.start"), cmd);
        return backupProcessBuilderStart != null
                ? safeInvokeObject(backupProcessBuilderStart, args[0])
                : null;
    }

    // Activity.startActivity(Intent)  instance: args={thiz, intent}
    public Object hookStartActivity(Object[] args) {
        reportStartActivity(args[0], args[1]);
        logIntentDebug("Activity.startActivity(I)", args[0], args[1]);
        checkIntentViewUrl(args[1]);
        if (backupStartActivity != null)
            safeInvokeObject(backupStartActivity, args[0], args[1]);
        return null;
    }

    // Activity.startActivity(Intent, Bundle)  instance: args={thiz, intent, options}
    public Object hookStartActivityWithOptions(Object[] args) {
        logIntentDebug("Activity.startActivity(IB)", args[0], args.length > 1 ? args[1] : null);
        if (args.length > 1) checkIntentViewUrl(args[1]);
        return safeInvokeObject(backupStartActivityWithOptions, args[0],
            args.length > 1 ? args[1] : null, args.length > 2 ? args[2] : null);
    }

    // Activity.startActivityForResult(Intent, int)  instance: args={thiz, intent, requestCode}
    public Object hookStartActivityForResult(Object[] args) {
        reportStartActivity(args[0], args[1]);
        logIntentDebug("Activity.startActivityForResult", args[0], args[1]);
        checkIntentViewUrl(args[1]);
        if (backupStartActivityForResult != null)
            safeInvokeObject(backupStartActivityForResult, args[0], args[1], args[2]);
        return null;
    }

    // If the intent is ACTION_VIEW with an http(s) URL, emit it as webview_privacy_url
    // so pecker-agent can pick it up when the user opens a privacy policy in the browser.
    private static void checkIntentViewUrl(Object intent) {
        if (intent == null) return;
        try {
            String action = (String) intent.getClass().getMethod("getAction").invoke(intent);
            if (!"android.intent.action.VIEW".equals(action)) return;
            Object uri = intent.getClass().getMethod("getData").invoke(intent);
            if (uri == null) return;
            String url = uri.toString();
            if (url.startsWith("http://") || url.startsWith("https://")) {
                logPrivacyPolicyUrl(url);
            }
        } catch (Exception ignored) {}
    }

    // Log intent details for debugging — fires for every startActivity call regardless of action.
    private static void logIntentDebug(String hook, Object thiz, Object intent) {
        try {
            String callerCls = thiz != null ? thiz.getClass().getName() : "null";
            String action = "null";
            String data   = "null";
            String comp   = "null";
            if (intent != null) {
                Object a = intent.getClass().getMethod("getAction").invoke(intent);
                if (a != null) action = a.toString();
                Object d = intent.getClass().getMethod("getData").invoke(intent);
                if (d != null) data = d.toString();
                Object c = intent.getClass().getMethod("getComponent").invoke(intent);
                if (c != null) comp = c.toString();
            }
            Log.i(TAG, "DBG " + hook + " caller=" + callerCls
                    + " action=" + action + " data=" + data + " comp=" + comp);
        } catch (Exception e) {
            Log.i(TAG, "DBG " + hook + " err=" + e);
        }
    }

    // ContextWrapper.startActivity(Intent) — covers Custom Tabs and Context-level calls.
    // instance: args={thiz, intent}
    // Emits the same self/other behavior as the Activity-level hooks: apps that
    // launch another app via a non-Activity context (e.g. the WeChat OpenSDK's
    // MMessageActV2.send() uses the application context → ContextWrapper.startActivity)
    // would otherwise be missed for "关联启动" / startupothers detection.
    public Object hookContextStartActivity(Object[] args) {
        Object intent = args.length > 1 ? args[1] : null;
        reportStartActivity(args[0], intent);
        logIntentDebug("ContextWrapper.startActivity(I)", args[0], intent);
        if (intent != null) checkIntentViewUrl(intent);
        return safeInvokeObject(backupContextStartActivity, args[0], args[1]);
    }

    // ContextWrapper.startActivity(Intent, Bundle) — two-arg variant (API 16+).
    // instance: args={thiz, intent, options}
    public Object hookContextStartActivityWithOptions(Object[] args) {
        Object intent = args.length > 1 ? args[1] : null;
        reportStartActivity(args[0], intent);
        logIntentDebug("ContextWrapper.startActivity(IB)", args[0], intent);
        if (intent != null) checkIntentViewUrl(intent);
        return safeInvokeObject(backupContextStartActivityWithOptions, args[0],
            args.length > 1 ? args[1] : null, args.length > 2 ? args[2] : null);
    }

    // Report a startActivity as 关联启动(_other, cross-app) or 自启动(_self, self/no-package).
    // _self is GATED on FLAG_ACTIVITY_NEW_TASK: ordinary in-task navigation (no NEW_TASK) is benign UI
    // flow and skipped; launching one's own Activity from a background/non-Activity context REQUIRES
    // NEW_TASK → that's the real self-launch/自启动 signal. Cuts navigation noise on startupself.
    private void reportStartActivity(Object thiz, Object intent) {
        String targetPkg = getIntentPackage(intent);
        String currentPkg = getCurrentPackage(thiz);
        if (targetPkg != null && !targetPkg.isEmpty() && !targetPkg.equals(currentPkg)) {
            log(Obf.s("Activity.startActivity_other"), targetPkg);
        } else if ((getIntentFlags(intent) & 0x10000000) != 0) {   // FLAG_ACTIVITY_NEW_TASK
            log(Obf.s("Activity.startActivity_self"), targetPkg != null ? targetPkg : "");
        }
    }

    private static int getIntentFlags(Object intent) {
        if (intent == null) return 0;
        try { return (Integer) intent.getClass().getMethod("getFlags").invoke(intent); }
        catch (Exception e) { return 0; }
    }

    private static String getIntentPackage(Object intent) {
        if (intent == null) return null;
        try {
            Object component = intent.getClass().getMethod("getComponent").invoke(intent);
            if (component != null)
                return (String) component.getClass().getMethod("getPackageName").invoke(component);
        } catch (Exception ignored) {}
        // Fallback: an intent.setPackage()-only target (no explicit component)
        // still identifies a cross-app launch (e.g. waking another app by package).
        try {
            Object pkg = intent.getClass().getMethod("getPackage").invoke(intent);
            if (pkg != null) return (String) pkg;
        } catch (Exception ignored) {}
        return null;
    }

    private static String getCurrentPackage(Object context) {
        if (context == null) return null;
        try {
            return (String) context.getClass().getMethod("getPackageName").invoke(context);
        } catch (Exception ignored) {}
        return null;
    }

    // MediaRecorder.setAudioSource(int)  instance: args={thiz, audioSource}
    public Object hookMediaRecorderSetAudioSource(Object[] args) {
        log(Obf.s("MediaRecorder.setAudioSource"), "");
        if (backupMediaRecorderSetAudioSource != null)
            safeInvokeObject(backupMediaRecorderSetAudioSource, args[0], args[1]);
        return null;
    }

    // MediaRecorder.setVideoSource(int)  instance: args={thiz, videoSource}
    public Object hookMediaRecorderSetVideoSource(Object[] args) {
        log(Obf.s("MediaRecorder.setVideoSource"), "");
        if (backupMediaRecorderSetVideoSource != null)
            safeInvokeObject(backupMediaRecorderSetVideoSource, args[0], args[1]);
        return null;
    }

    // MediaRecorder.start()  instance: args={thiz}
    public Object hookMediaRecorderStart(Object[] args) {
        log(Obf.s("MediaRecorder.start"), "");
        if (backupMediaRecorderStart != null)
            safeInvokeObject(backupMediaRecorderStart, args[0]);
        return null;
    }

    // BroadcastReceiver.onReceive(Context, Intent)  instance: args={thiz, context, intent}
    // Note: hooks abstract base — fires only if ART does not bypass via vtable of subclass.
    public Object hookBroadcastReceiverOnReceive(Object[] args) {
        String action = "";
        if (args[2] != null) {
            try { action = (String) args[2].getClass().getMethod("getAction").invoke(args[2]); }
            catch (Exception ignored) {}
        }
        if ("android.intent.action.BOOT_COMPLETED".equals(action) ||
                "android.intent.action.QUICKBOOT_POWERON".equals(action)) {
            log(Obf.s("onReceive"), action != null ? action : "");
        }
        if (backupBroadcastReceiverOnReceive != null)
            safeInvokeObject(backupBroadcastReceiverOnReceive, args[0], args[1], args[2]);
        return null;
    }

    // ---- Phase 5b: OkHttp3 RealCall.execute (sync, captures response code) ----

    // RealCall.execute()  instance: args={thiz}
    public Object hookRealCallExecute(Object[] args) {
        // Capture request body before execution (body stream not yet consumed).
        String reqBody = extractOkHttpRequestBody(args[0]);

        Object response = backupRealCallExecute != null
                ? safeInvokeObject(backupRealCallExecute, args[0])
                : null;
        try {
            Object request = args[0].getClass().getMethod("request").invoke(args[0]);
            String url = request.getClass().getMethod("url").invoke(request).toString();
            String httpMethod = (String) request.getClass().getMethod("method").invoke(request);
            int code = response != null
                    ? (Integer) response.getClass().getMethod("code").invoke(response)
                    : -1;
            String respBody = response != null ? peekOkHttpResponseBody(response) : null;
            logNetworkFull(httpMethod != null ? httpMethod : "?", url, code, reqBody, respBody);
        } catch (Exception e) {
            logNetwork("?", "?", -1);
        }
        return response;
    }

    private static final int BODY_PREVIEW = 4096;

    // Reads up to BODY_PREVIEW bytes from an OkHttp RequestBody by writing to a
    // temporary okio.Buffer.  Returns null on any failure (one-shot bodies, etc.).
    private static String extractOkHttpRequestBody(Object realCall) {
        try {
            Object request = realCall.getClass().getMethod("request").invoke(realCall);
            Object body = request.getClass().getMethod("body").invoke(request);
            if (body == null) return null;
            // Check content length — skip bodies > 256KB to avoid OOM
            long len = (Long) body.getClass().getMethod("contentLength").invoke(body);
            if (len > 262144) return null;
            // Use the app's ClassLoader (from realCall) to load okio classes.
            // Class.forName() uses HookerBridge's ClassLoader which cannot see
            // the app's OkHttp/Okio dependency.
            ClassLoader appCL = realCall.getClass().getClassLoader();
            Class<?> bufClass = Class.forName("okio.Buffer", true, appCL);
            Class<?> bufferedSinkClass = Class.forName("okio.BufferedSink", true, appCL);
            Object buf = bufClass.newInstance();
            body.getClass().getMethod("writeTo", bufferedSinkClass).invoke(body, buf);
            long size = (Long) bufClass.getMethod("size").invoke(buf);
            int readLen = (int) Math.min(size, BODY_PREVIEW);
            if (readLen <= 0) return null;
            byte[] bytes = (byte[]) bufClass.getMethod("readByteArray", long.class).invoke(buf, (long) readLen);
            return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    // Uses OkHttp's peekBody() to read up to BODY_PREVIEW bytes without consuming the stream.
    private static String peekOkHttpResponseBody(Object response) {
        try {
            Object peeked = response.getClass()
                    .getMethod("peekBody", long.class).invoke(response, (long) BODY_PREVIEW);
            return (String) peeked.getClass().getMethod("string").invoke(peeked);
        } catch (Exception e) {
            return null;
        }
    }

    // RealCall.enqueue(Callback)  instance: args={thiz, callback}
    // Wraps the original Callback in a java.lang.reflect.Proxy to intercept
    // onResponse/onFailure so we can log URL + response code asynchronously.
    public Object hookRealCallEnqueue(Object[] args) {
        Object realCall = args[0];
        Object origCallback = args[1];
        String url;
        String httpMethod;
        String reqBody;
        try {
            Object request = realCall.getClass().getMethod("request").invoke(realCall);
            url = request.getClass().getMethod("url").invoke(request).toString();
            httpMethod = (String) request.getClass().getMethod("method").invoke(request);
            if (httpMethod == null) httpMethod = "?";
        } catch (Exception e) {
            url = "?";
            httpMethod = "?";
        }
        reqBody = extractOkHttpRequestBody(realCall);
        final String capturedUrl = url;
        final String capturedMethod = httpMethod;
        final String capturedReqBody = reqBody;

        // Build a proxy that implements okhttp3.Callback
        Object wrappedCallback = origCallback;
        if (origCallback != null) {
            try {
                Class<?> cls = origCallback.getClass();
                Class<?> callbackIface = null;
                outer:
                for (; cls != null; cls = cls.getSuperclass()) {
                    for (Class<?> iface : cls.getInterfaces()) {
                        if (iface.getName().equals("okhttp3.Callback")) {
                            callbackIface = iface;
                            break outer;
                        }
                    }
                }
                if (callbackIface != null) {
                    final Object finalOrig = origCallback;
                    final Class<?> finalIface = callbackIface;
                    wrappedCallback = java.lang.reflect.Proxy.newProxyInstance(
                        origCallback.getClass().getClassLoader(),
                        new Class<?>[]{ finalIface },
                        (proxy, method, methodArgs) -> {
                            String mname = method.getName();
                            if ("onResponse".equals(mname) && methodArgs != null && methodArgs.length >= 2) {
                                try {
                                    int code = (Integer) methodArgs[1].getClass()
                                            .getMethod("code").invoke(methodArgs[1]);
                                    String respBody = peekOkHttpResponseBody(methodArgs[1]);
                                    logNetworkFull(capturedMethod, capturedUrl, code, capturedReqBody, respBody);
                                } catch (Exception ignored) {
                                    logNetwork(capturedMethod, capturedUrl, -1);
                                }
                            } else if ("onFailure".equals(mname)) {
                                logNetwork(capturedMethod, capturedUrl, -1);
                            }
                            return method.invoke(finalOrig, methodArgs);
                        });
                }
            } catch (Exception e) {
                logNetwork(capturedMethod, capturedUrl, -1);
            }
        }

        if (backupRealCallEnqueue != null)
            safeInvokeObject(backupRealCallEnqueue, realCall, wrappedCallback);
        return null;
    }

    // Volley StringRequest.deliverResponse(String)  instance: args={thiz, response}
    private static final int VOLLEY_PREVIEW = 256;
    private static final String[] VOLLEY_METHODS = {"GET","POST","PUT","DELETE","HEAD","OPTIONS","TRACE","PATCH"};
    public Object hookVolleyDeliverResponse(Object[] args) {
        String volleyUrl = "";
        String volleyMethod = "GET";
        try { volleyUrl = (String) args[0].getClass().getMethod("getUrl").invoke(args[0]); }
        catch (Exception ignored) {}
        try {
            int m = (Integer) args[0].getClass().getMethod("getMethod").invoke(args[0]);
            if (m >= 0 && m < VOLLEY_METHODS.length) volleyMethod = VOLLEY_METHODS[m];
        } catch (Exception ignored) {}
        // deliverResponse is the success path — status code is implicitly 200
        logNetwork(volleyMethod, volleyUrl != null ? volleyUrl : "?", 200);
        if (backupVolleyDeliverResponse != null)
            safeInvokeObject(backupVolleyDeliverResponse, args[0], args[1]);
        return null;
    }

    // ---- HttpURLConnection.getResponseCode — fires after each HTTP request ----

    // ---- HttpURLConnection body capture ----
    //
    // Data flow:
    //   getOutputStream() → CachingOutputStream (buffers request body)
    //   getResponseCode() → stores PendingLog{url, method, code, reqBody}
    //   getInputStream()  → reads response body, completes log, returns SequenceInputStream
    //   getErrorStream()  → same as getInputStream for 4xx/5xx
    //
    // Key: System.identityHashCode(conn) — cheap int, safe with ConcurrentHashMap.
    // Cleaned up when log entry is completed (getInputStream/Error) or when fallback
    // fires in getResponseCode if the connection never delivers a body.

    private static final java.util.concurrent.ConcurrentHashMap<Integer, CachingOutputStream>
            connOutStreams = new java.util.concurrent.ConcurrentHashMap<>();

    private static final java.util.concurrent.ConcurrentHashMap<Integer, String[]>
            connPending = new java.util.concurrent.ConcurrentHashMap<>();
    // connPending value: String[4] = {url, method, statusCode-as-string, reqBody}

    private static class CachingOutputStream extends java.io.OutputStream {
        private final java.io.OutputStream base;
        private final java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        private boolean capped;
        CachingOutputStream(java.io.OutputStream base) { this.base = base; }
        @Override public void write(int b) throws java.io.IOException {
            base.write(b);
            if (!capped) { buf.write(b); if (buf.size() >= BODY_PREVIEW) capped = true; }
        }
        @Override public void write(byte[] b, int off, int len) throws java.io.IOException {
            base.write(b, off, len);
            if (!capped && len > 0) {
                int rem = BODY_PREVIEW - buf.size();
                if (rem > 0) { buf.write(b, off, Math.min(len, rem)); if (buf.size() >= BODY_PREVIEW) capped = true; }
            }
        }
        @Override public void flush() throws java.io.IOException { base.flush(); }
        @Override public void close() throws java.io.IOException { base.close(); }
        String get() {
            if (buf.size() == 0) return null;
            byte[] bytes = buf.toByteArray();
            return isBinaryContent(bytes, bytes.length) ? null
                    : new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    // getOutputStream  instance: args={thiz}
    public Object hookHttpURLConnectionGetOutputStream(Object[] args) {
        Object out = backupHttpURLConnectionGetOutputStream != null
                ? safeInvokeObject(backupHttpURLConnectionGetOutputStream, args[0])
                : null;
        if (out instanceof java.io.OutputStream) {
            CachingOutputStream caching = new CachingOutputStream((java.io.OutputStream) out);
            connOutStreams.put(System.identityHashCode(args[0]), caching);
            return caching;
        }
        return out;
    }

    // java.net.HttpURLConnection.getResponseCode()  instance: args={thiz}
    public Object hookHttpURLConnectionGetResponseCode(Object[] args) {
        Integer result = null;
        if (backupHttpURLConnectionGetResponseCode != null) {
            try { result = (Integer) backupHttpURLConnectionGetResponseCode.invoke(args[0]); }
            catch (Exception e) { Log.e(TAG, "backup getResponseCode failed: " + e); }
        }
        try {
            Object urlObj = args[0].getClass().getMethod("getURL").invoke(args[0]);
            String url = urlObj != null ? urlObj.toString() : "?";
            String method = (String) args[0].getClass().getMethod("getRequestMethod").invoke(args[0]);
            if (method == null) method = "GET";
            int code = result != null ? result : -1;

            // Retrieve cached request body (written before this call).
            int key = System.identityHashCode(args[0]);
            CachingOutputStream cos = connOutStreams.remove(key);
            String reqBody = cos != null ? cos.get() : null;

            // Store pending log; completed by getInputStream/getErrorStream.
            connPending.put(key, new String[]{ url, method, String.valueOf(code), reqBody });
        } catch (Exception ignored) {}
        return result != null ? result : 0;
    }

    // getInputStream / getErrorStream  instance: args={thiz}
    public Object hookHttpURLConnectionGetInputStream(Object[] args) {
        return readConnBody(args[0], backupHttpURLConnectionGetInputStream);
    }
    public Object hookHttpURLConnectionGetErrorStream(Object[] args) {
        return readConnBody(args[0], backupHttpURLConnectionGetErrorStream);
    }

    private Object readConnBody(Object conn, Method backup) {
        java.io.InputStream realIs = null;
        try {
            realIs = backup != null ? (java.io.InputStream) backup.invoke(conn) : null;
        } catch (Exception e) { Log.e(TAG, "backup getInputStream failed: " + e); }
        if (realIs == null) return null;

        byte[] buf = new byte[BODY_PREVIEW];
        int total = 0;
        try {
            // Read up to BODY_PREVIEW bytes; return SequenceInputStream so app sees full body.
            while (total < BODY_PREVIEW) {
                int n = realIs.read(buf, total, BODY_PREVIEW - total);
                if (n < 0) break;
                total += n;
            }
            String respBody = (total > 0 && !isBinaryContent(buf, total))
                    ? new String(buf, 0, total, java.nio.charset.StandardCharsets.UTF_8)
                    : null;

            int key = System.identityHashCode(conn);
            String[] pending = connPending.remove(key);
            if (pending != null) {
                // Normal path: pending was set by getResponseCode hook.
                int code = -1;
                try { code = Integer.parseInt(pending[2]); } catch (NumberFormatException ignored) {}
                logNetworkFull(pending[1], pending[0], code, pending[3], respBody);
            } else if (respBody != null) {
                // Fallback: getInputStream fired without a preceding getResponseCode hook
                // (e.g. after an HTTP redirect that consumed the earlier pending entry).
                try {
                    Object urlObj = conn.getClass().getMethod("getURL").invoke(conn);
                    String url = urlObj != null ? urlObj.toString() : "?";
                    String method = (String) conn.getClass().getMethod("getRequestMethod").invoke(conn);
                    if (method == null) method = "GET";
                    logNetworkFull(method, url, -1, null, respBody);
                } catch (Exception ignored) {}
            }

            if (total > 0) {
                return new java.io.SequenceInputStream(
                    new java.io.ByteArrayInputStream(buf, 0, total), realIs);
            }
        } catch (Exception e) { Log.e(TAG, "readConnBody failed: " + e); }
        // Return a safe copy of whatever was read instead of the potentially broken realIs.
        // Bug fix: returning realIs here was unsafe — if the underlying connection was
        // closed/errored during read, realIs is in a broken state and any subsequent
        // read() by the app would throw IOException, propagating to a crash on some
        // devices (e.g. OPPO ColorOS with TBS WebView).
        return new java.io.ByteArrayInputStream(buf, 0, total);
    }

    // Returns true if buf[0..len) looks like binary (> 12% C0 control codes).
    // Excludes: tab (0x09), LF (0x0A), CR (0x0D) which are valid in text.
    private static boolean isBinaryContent(byte[] buf, int len) {
        if (len == 0) return false;
        int check = Math.min(len, 128);
        int ctrl = 0;
        for (int i = 0; i < check; i++) {
            int b = buf[i] & 0xFF;
            if (b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D) ctrl++;
        }
        return ctrl * 8 > check; // > 12.5% control chars → binary
    }

    // ---- Phase 6b: SSL Pinning bypass ----

    // OkHttp3 CertificatePinner.check(String hostname, List<Certificate>)
    // Just return without throwing — bypasses certificate pinning.
    // args={thiz, hostname, peerCertificates}
    public Object hookCertificatePinnerCheck(Object[] args) {
        String host = args[1] != null ? args[1].toString() : "?";
        log(Obf.s("SSLPinning.bypass"), "CertificatePinner.check host=" + host);
        // Do NOT call backup — returning null bypasses the pin check entirely.
        return null;
    }

    // javax.net.ssl.SSLContext.init(KeyManager[], TrustManager[], SecureRandom)
    // Replace TrustManagers with a trust-all proxy so all certs are accepted.
    // args={thiz, keyManagers, trustManagers, secureRandom}
    public Object hookSslContextInit(Object[] args) {
        log(Obf.s("SSLPinning.bypass"), "SSLContext.init replaced TrustManager");
        Object trustAll = buildTrustAllManager();
        Object tmArray = trustAll != null
                ? java.lang.reflect.Array.newInstance(trustAll.getClass().getInterfaces()[0], 1)
                : args[2];
        if (trustAll != null) {
            try { java.lang.reflect.Array.set(tmArray, 0, trustAll); }
            catch (Exception ignored) { tmArray = args[2]; }
        }
        if (backupSslContextInit != null)
            safeInvokeObject(backupSslContextInit, args[0], args[1], tmArray, args[3]);
        return null;
    }

    // javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier(HostnameVerifier)  static
    // Replace with an always-true verifier so hostname mismatches are ignored.
    // args={verifier}
    public Object hookSetDefaultHostnameVerifier(Object[] args) {
        log(Obf.s("SSLPinning.bypass"), "setDefaultHostnameVerifier replaced");
        Object trustAll = buildTrustAllVerifier(args[0]);
        if (backupSetDefaultHostnameVerifier != null)
            safeInvokeObject(backupSetDefaultHostnameVerifier, null,
                    trustAll != null ? trustAll : args[0]);
        return null;
    }

    private static Object buildTrustAllManager() {
        try {
            Class<?> x509Cls = Class.forName("javax.net.ssl.X509TrustManager");
            return java.lang.reflect.Proxy.newProxyInstance(
                x509Cls.getClassLoader(),
                new Class<?>[]{ x509Cls },
                (proxy, method, methodArgs) -> {
                    switch (method.getName()) {
                        case "checkClientTrusted":
                        case "checkServerTrusted":
                            return null;          // accept all
                        case "getAcceptedIssuers":
                            return java.lang.reflect.Array.newInstance(
                                Class.forName("java.security.cert.X509Certificate"), 0);
                        default:
                            return method.getDefaultValue();
                    }
                });
        } catch (Exception e) {
            Log.e(TAG, "buildTrustAllManager failed: " + e);
            return null;
        }
    }

    private static Object buildTrustAllVerifier(Object original) {
        try {
            Class<?> hvCls = Class.forName("javax.net.ssl.HostnameVerifier");
            ClassLoader cl = original != null
                    ? original.getClass().getClassLoader()
                    : hvCls.getClassLoader();
            return java.lang.reflect.Proxy.newProxyInstance(
                cl,
                new Class<?>[]{ hvCls },
                (proxy, method, methodArgs) -> {
                    if ("verify".equals(method.getName())) return Boolean.TRUE;
                    return method.getDefaultValue();
                });
        } catch (Exception e) {
            Log.e(TAG, "buildTrustAllVerifier failed: " + e);
            return null;
        }
    }


    private static String sensorTypeName(int type) {
        switch (type) {
            case 1:  return "ACCELEROMETER";
            case 2:  return "MAGNETIC_FIELD";
            case 3:  return "ORIENTATION";
            case 4:  return "GYROSCOPE";
            case 5:  return "LIGHT";
            case 6:  return "PRESSURE";
            case 7:  return "TEMPERATURE";
            case 8:  return "PROXIMITY";
            case 9:  return "GRAVITY";
            case 10: return "LINEAR_ACCELERATION";
            case 11: return "ROTATION_VECTOR";
            case 12: return "RELATIVE_HUMIDITY";
            case 13: return "AMBIENT_TEMPERATURE";
            case 14: return "MAGNETIC_FIELD_UNCALIBRATED";
            case 15: return "GAME_ROTATION_VECTOR";
            case 16: return "GYROSCOPE_UNCALIBRATED";
            case 17: return "SIGNIFICANT_MOTION";
            case 18: return "STEP_DETECTOR";
            case 19: return "STEP_COUNTER";
            case 20: return "GEOMAGNETIC_ROTATION_VECTOR";
            case 21: return "HEART_RATE";
            case 28: return "POSE_6DOF";
            case 29: return "STATIONARY_DETECT";
            case 30: return "MOTION_DETECT";
            case 31: return "HEART_BEAT";
            case 34: return "LOW_LATENCY_OFFBODY_DETECT";
            case 35: return "ACCELEROMETER_UNCALIBRATED";
            case 36: return "HINGE_ANGLE";
            default: return "TYPE_" + type;
        }
    }

    private static String sensorTypeNameCN(int type) {
        switch (type) {
            case 1:  return "加速度传感器";
            case 2:  return "磁场传感器";
            case 3:  return "方向传感器";
            case 4:  return "陀螺仪传感器";
            case 5:  return "光线传感器";
            case 6:  return "气压传感器";
            case 7:  return "温度传感器";
            case 8:  return "距离传感器";
            case 9:  return "重力传感器";
            case 10: return "线性加速度传感器";
            case 11: return "旋转矢量传感器";
            case 12: return "湿度传感器";
            case 13: return "环境温度传感器";
            case 14: return "未校准磁场传感器";
            case 15: return "游戏旋转矢量传感器";
            case 16: return "未校准陀螺仪传感器";
            case 17: return "显著运动传感器";
            case 18: return "步行检测传感器";
            case 19: return "步数统计传感器";
            case 20: return "地磁旋转矢量传感器";
            case 21: return "心率传感器";
            case 28: return "六自由度姿态传感器";
            case 29: return "静止检测传感器";
            case 30: return "运动检测传感器";
            case 31: return "心跳传感器";
            case 34: return "离体检测传感器";
            case 35: return "未校准加速度传感器";
            case 36: return "铰链角度传感器";
            default: return "传感器类型" + type;
        }
    }

    private static void logSensor(Object sensor, int rate) {
        if (sensor == null) return;
        try {
            int type    = (Integer) sensor.getClass().getMethod("getType").invoke(sensor);
            String name = (String)  sensor.getClass().getMethod("getName").invoke(sensor);
            String cnName = sensorTypeNameCN(type);
            log(Obf.s("SensorManager.registerListener"),
                "(" + cnName + ")：" + type + "(" + sensorTypeName(type) + ")/" + name + " rate=" + rate);
        } catch (Exception e) {
            log(Obf.s("SensorManager.registerListener"), "?");
        }
    }

    // registerListener(SensorEventListener, Sensor, int)  instance: args={thiz, listener, sensor, rate}
    public Object hookSensorRegister3(Object[] args) {
        logSensor(args[2], args[3] != null ? ((Number) args[3]).intValue() : -1);
        return backupSensorRegister3 != null
                ? safeInvokeObject(backupSensorRegister3, args[0], args[1], args[2], args[3])
                : Boolean.FALSE;
    }

    // registerListener(SensorEventListener, Sensor, int, int)  instance: args={thiz, listener, sensor, rate, maxLatency}
    public Object hookSensorRegister4Int(Object[] args) {
        logSensor(args[2], args[3] != null ? ((Number) args[3]).intValue() : -1);
        return backupSensorRegister4Int != null
                ? safeInvokeObject(backupSensorRegister4Int, args[0], args[1], args[2], args[3], args[4])
                : Boolean.FALSE;
    }

    // registerListener(SensorEventListener, Sensor, int, Handler)  instance: args={thiz, listener, sensor, rate, handler}
    public Object hookSensorRegister4Handler(Object[] args) {
        logSensor(args[2], args[3] != null ? ((Number) args[3]).intValue() : -1);
        return backupSensorRegister4Handler != null
                ? safeInvokeObject(backupSensorRegister4Handler, args[0], args[1], args[2], args[3], args[4])
                : Boolean.FALSE;
    }

    // ---- Phase 7: permission requests ----

    private static void logPermission(String method, Object[] permArray) {
        if (permArray == null) return;
        for (Object p : permArray) {
            String perm = p != null ? p.toString() : "";
            log(method, perm);
        }
    }

    // Activity.requestPermissions(String[] perms, int requestCode)  instance: args={thiz, perms, code}
    public Object hookRequestPermissions(Object[] args) {
        try { logPermission("Activity.requestPermissions", (Object[]) args[1]); }
        catch (Exception e) { log(Obf.s("Activity.requestPermissions"), "?"); }
        if (backupRequestPermissions != null)
            safeInvokeObject(backupRequestPermissions, args[0], args[1], args[2]);
        return null;
    }

    // ActivityCompat.requestPermissions(Activity, String[], int)  static: args={activity, perms, code}
    public Object hookActivityCompatRequestPermissions(Object[] args) {
        try { logPermission("ActivityCompat.requestPermissions", (Object[]) args[1]); }
        catch (Exception e) { log(Obf.s("ActivityCompat.requestPermissions"), "?"); }
        if (backupActivityCompatRequestPermissions != null)
            safeInvokeObject(backupActivityCompatRequestPermissions, null, args[0], args[1], args[2]);
        return null;
    }

    // Fragment.requestPermissions(String[], int)  instance: args={thiz, perms, code}
    // androidx headless-Fragment path used by permission libraries (XXPermissions/PermissionX).
    public Object hookFragmentRequestPermissions(Object[] args) {
        try { logPermission("Fragment.requestPermissions", (Object[]) args[1]); }
        catch (Exception e) { log(Obf.s("Fragment.requestPermissions"), "?"); }
        if (backupFragmentRequestPermissions != null)
            safeInvokeObject(backupFragmentRequestPermissions, args[0], args[1], args[2]);
        return null;
    }

    // android.app.Fragment.requestPermissions(String[], int)  instance: args={thiz, perms, code}
    // Framework (deprecated) Fragment; emits the same "Fragment.requestPermissions" key.
    public Object hookFrameworkFragmentRequestPermissions(Object[] args) {
        try { logPermission("Fragment.requestPermissions", (Object[]) args[1]); }
        catch (Exception e) { log(Obf.s("Fragment.requestPermissions"), "?"); }
        if (backupFrameworkFragmentRequestPermissions != null)
            safeInvokeObject(backupFrameworkFragmentRequestPermissions, args[0], args[1], args[2]);
        return null;
    }

    // Deferred permission-hook install. androidx.core.app.ActivityCompat and
    // androidx.fragment.app.Fragment are usually NOT loaded when device-id hooks
    // install at process init, so their hook_one() is skipped ("class not found
    // optional") and every androidx-routed requestPermissions escapes capture.
    // Re-attempt via hookNative when those classes actually load (from the
    // ClassLoader.loadClass hook), once each. cl = the loading ClassLoader.
    private static volatile boolean sActivityCompatPermHooked = false;
    private static volatile boolean sFragmentPermHooked = false;

    private static void installPermissionHooksLate(ClassLoader cl) {
        HookerBridge inst = sInstance;
        if (inst == null || cl == null) return;
        if (!sActivityCompatPermHooked) {
            try {
                Class<?> c = Class.forName("androidx.core.app.ActivityCompat", false, cl);
                java.lang.reflect.Method target = c.getDeclaredMethod(
                        "requestPermissions", android.app.Activity.class, String[].class, int.class);
                target.setAccessible(true);
                java.lang.reflect.Method cb = HookerBridge.class.getDeclaredMethod(
                        "hookActivityCompatRequestPermissions", Object[].class);
                Object backup = hookNative(target, inst, cb);
                if (backup instanceof java.lang.reflect.Method) {
                    inst.backupActivityCompatRequestPermissions = (java.lang.reflect.Method) backup;
                    sActivityCompatPermHooked = true;
                    Log.i(TAG, "hooks: ActivityCompat.requestPermissions hooked (late)");
                }
            } catch (Throwable ignored) {}
        }
        if (!sFragmentPermHooked) {
            try {
                Class<?> c = Class.forName("androidx.fragment.app.Fragment", false, cl);
                java.lang.reflect.Method target = c.getDeclaredMethod(
                        "requestPermissions", String[].class, int.class);
                target.setAccessible(true);
                java.lang.reflect.Method cb = HookerBridge.class.getDeclaredMethod(
                        "hookFragmentRequestPermissions", Object[].class);
                Object backup = hookNative(target, inst, cb);
                if (backup instanceof java.lang.reflect.Method) {
                    inst.backupFragmentRequestPermissions = (java.lang.reflect.Method) backup;
                    sFragmentPermHooked = true;
                    Log.i(TAG, "hooks: Fragment.requestPermissions hooked (late)");
                }
            } catch (Throwable ignored) {}
        }
    }

    // PackageInstaller.Session.commit(IntentSender)  instance: args={thiz, statusReceiver}
    public Object hookPackageInstallerCommit(Object[] args) {
        log(Obf.s("PackageInstaller.Session.commit"), "");
        if (backupPackageInstallerCommit != null)
            safeInvokeObject(backupPackageInstallerCommit, args[0], args[1]);
        return null;
    }

    // ---- Phase 8: cell info, wifi, package list, tasks, broadcast, media projection ----

    // TelephonyManager.getCellLocation()  instance: args={thiz}
    public Object hookGetCellLocation(Object[] args) {
        Object loc = backupGetCellLocation != null
                ? safeInvokeObject(backupGetCellLocation, args[0])
                : null;
        log(Obf.s("TelephonyManager.getCellLocation"), loc != null ? loc.toString() : "null");
        return loc;
    }

    // TelephonyManager.getAllCellInfo()  instance: args={thiz}
    public Object hookGetAllCellInfo(Object[] args) {
        Object list = backupGetAllCellInfo != null
                ? safeInvokeObject(backupGetAllCellInfo, args[0])
                : null;
        log(Obf.s("TelephonyManager.getAllCellInfo"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }

    // TelephonyManager.getNetworkOperator()  instance: args={thiz}
    public Object hookGetNetworkOperator(Object[] args) {
        String v = backupGetNetworkOperator != null ? safeInvoke(backupGetNetworkOperator, args[0]) : null;
        log(Obf.s("TelephonyManager.getNetworkOperator"), v != null ? v : "");
        return v;
    }

    // TelephonyManager.getNetworkOperatorName()  instance: args={thiz}
    public Object hookGetNetworkOperatorName(Object[] args) {
        String v = backupGetNetworkOperatorName != null ? safeInvoke(backupGetNetworkOperatorName, args[0]) : null;
        log(Obf.s("TelephonyManager.getNetworkOperatorName"), v != null ? v : "");
        return v;
    }

    // ApplicationPackageManager.getInstalledPackages(int)  instance: args={thiz, flags}
    public Object hookGetInstalledPackages(Object[] args) {
        Object list = backupGetInstalledPackages != null
                ? safeInvokeObject(backupGetInstalledPackages, args[0], args[1])
                : null;
        log(Obf.s("PackageManager.getInstalledPackages"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }

    // ApplicationPackageManager.getInstalledApplications(int)  instance: args={thiz, flags}
    public Object hookGetInstalledApplications(Object[] args) {
        Object list = backupGetInstalledApplications != null
                ? safeInvokeObject(backupGetInstalledApplications, args[0], args[1])
                : null;
        log(Obf.s("PackageManager.getInstalledApplications"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }

    // ActivityManager.getRunningTasks(int)  instance: args={thiz, maxNum}
    public Object hookGetRunningTasks(Object[] args) {
        Object list = backupGetRunningTasks != null
                ? safeInvokeObject(backupGetRunningTasks, args[0], args[1])
                : null;
        log(Obf.s("ActivityManager.getRunningTasks"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }
    // ActivityManager.getRunningServices(int)  args={thiz, maxNum}. API26+ 只返回调用者自身服务。
    public Object hookGetRunningServices(Object[] args) {
        Object list = backupGetRunningServices != null
                ? safeInvokeObject(backupGetRunningServices, args[0], args[1])
                : null;
        log(Obf.s("ActivityManager.getRunningServices"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }

    // ── 2026-06 补充：蓝牙扫描族 / 最近任务 / 已配置WiFi / 多卡订阅 ──────────────
    // ActivityManager.getRecentTasks(int, int) → List  instance: args={thiz, maxNum, flags}.
    // API21+ 仅返回调用者相关任务；镜像 getRunningTasks/getRunningServices，归 runningappprocesses。
    public Object hookGetRecentTasks(Object[] args) {
        Object list = backupGetRecentTasks != null
                ? safeInvokeObject(backupGetRecentTasks, args[0], args[1], args[2])
                : null;
        log(Obf.s("ActivityManager.getRecentTasks"), list != null ? "count=" + getListSize(list) : "null");
        return list;
    }

    // BluetoothAdapter.startDiscovery() → boolean  instance: args={thiz}. 扫描周边蓝牙设备(可用于定位)。
    public Object hookBluetoothStartDiscovery(Object[] args) {
        log(Obf.s("BluetoothAdapter.startDiscovery"), "");
        Object r = backupBluetoothStartDiscovery != null
                ? safeInvokeObject(backupBluetoothStartDiscovery, args[0]) : null;
        return r != null ? r : Boolean.FALSE;
    }

    // BluetoothAdapter.getBondedDevices() → Set<BluetoothDevice>  instance: args={thiz}. 已配对设备(含MAC)。
    public Object hookBluetoothGetBondedDevices(Object[] args) {
        Object v = backupBluetoothGetBondedDevices != null
                ? safeInvokeObject(backupBluetoothGetBondedDevices, args[0]) : null;
        log(Obf.s("BluetoothAdapter.getBondedDevices"), v != null ? "count=" + getListSize(v) : "null");
        return v;
    }

    // BluetoothLeScanner.startScan(ScanCallback) → void  instance: args={thiz, callback}. BLE 低功耗扫描。
    public Object hookBleStartScan(Object[] args) {
        log(Obf.s("BluetoothLeScanner.startScan"), "");
        if (backupBleStartScan != null) safeInvokeObject(backupBleStartScan, args[0], args[1]);
        return null;
    }

    // BluetoothLeScanner.startScan(List<ScanFilter>, ScanSettings, ScanCallback) → void  现代带过滤重载，同 key。
    public Object hookBleStartScanFilters(Object[] args) {
        log(Obf.s("BluetoothLeScanner.startScan"), "");
        if (backupBleStartScanFilters != null)
            safeInvokeObject(backupBleStartScanFilters, args[0], args[1], args[2], args[3]);
        return null;
    }

    // WifiManager.getConfiguredNetworks() → List<WifiConfiguration>  instance: args={thiz}.
    // 已保存WiFi列表(历史已连网络可画活动/家庭画像)；归 ssid。
    public Object hookWifiGetConfiguredNetworks(Object[] args) {
        Object v = backupWifiGetConfiguredNetworks != null
                ? safeInvokeObject(backupWifiGetConfiguredNetworks, args[0]) : null;
        log(Obf.s("WifiManager.getConfiguredNetworks"), v != null ? "count=" + getListSize(v) : "null");
        return v;
    }

    // SubscriptionManager.getActiveSubscriptionInfoList() → List<SubscriptionInfo>  instance: args={thiz}.
    // 现代多卡设备 IMSI/ICCID/号码来源；归 iccid。
    public Object hookGetActiveSubscriptionInfoList(Object[] args) {
        Object v = backupGetActiveSubscriptionInfoList != null
                ? safeInvokeObject(backupGetActiveSubscriptionInfoList, args[0]) : null;
        log(Obf.s("SubscriptionManager.getActiveSubscriptionInfoList"), v != null ? "count=" + getListSize(v) : "null");
        return v;
    }

    // SubscriptionInfo.getIccId() → String  instance: args={thiz}.
    // 覆盖单对象路径：App 经 getActiveSubscriptionInfo(单数) 拿对象后再读 ICCID。
    public Object hookGetIccId(Object[] args) {
        Object v = backupGetIccId != null ? safeInvokeObject(backupGetIccId, args[0]) : null;
        log(Obf.s("SubscriptionInfo.getIccId"), v != null ? v.toString() : "null");
        return v;
    }

    // MediaProjection.createVirtualDisplay(name, w, h, dpi, flags, Surface, Callback, Handler) → VirtualDisplay
    // 实际录屏(创建虚拟显示开始抓帧)；getSystemService(media_projection) 仅是入口，这才是真正捕获。归 screen。
    // instance: args={thiz, name, w, h, dpi, flags, surface, callback, handler}
    public Object hookCreateVirtualDisplay(Object[] args) {
        String name = args.length > 1 && args[1] != null ? args[1].toString() : "";
        log(Obf.s("MediaProjection.createVirtualDisplay"), name);
        return backupCreateVirtualDisplay != null
                ? safeInvokeObject(backupCreateVirtualDisplay, args[0], args[1], args[2], args[3],
                        args[4], args[5], args[6], args[7], args[8])
                : null;
    }

    // MediaProjectionManager.createScreenCaptureIntent() → Intent  instance: args={thiz}
    // 申请截屏/录屏授权(用户consent弹窗的请求)；按"申请→permissions"原则归 permissions，data=录屏截屏。
    public Object hookCreateScreenCaptureIntent(Object[] args) {
        log(Obf.s("MediaProjectionManager.createScreenCaptureIntent"), "录屏截屏");
        return backupCreateScreenCaptureIntent != null
                ? safeInvokeObject(backupCreateScreenCaptureIntent, args[0]) : null;
    }

    // SurfaceControl.screenshot() — Native截屏（@hide），static。
    // 两个重载共用本 handler：7参 (Rect;IIIIZI) / 3参 (Rect;III)；
    // 静态方法 args 无 thiz 前缀，整数组透传按重载自适配参数个数。
    public Object hookSurfaceControlScreenshot(Object[] args) {
        log(Obf.s("SurfaceControl.screenshot"), "");
        return backupSurfaceControlScreenshot != null
                ? safeInvokeObject(backupSurfaceControlScreenshot, null, args)
                : null;
    }

    // AccessibilityService.getRootInActiveWindow() → AccessibilityNodeInfo  instance: args={thiz}
    // 主动抓当前屏幕控件树(无障碍越界读屏，含他应用文本)；基类具体方法、子类继承。
    // 可被循环调用→限频由 agent dedupFlags(accessibility) 500ms 兜。
    public Object hookGetRootInActiveWindow(Object[] args) {
        log(Obf.s("AccessibilityService.getRootInActiveWindow"), "");
        return backupGetRootInActiveWindow != null
                ? safeInvokeObject(backupGetRootInActiveWindow, args[0]) : null;
    }

    // AccessibilityEvent.getText() → List<CharSequence>  instance: args={thiz}
    // 被动事件流取数点(具体方法，替代难挂的抽象 onAccessibilityEvent)。
    // 只监测"有提取事件文本"这一动作、不取文本内容(避免记录密码等敏感输入)；高频→agent dedupFlags(accessibility) 500ms 限频。
    public Object hookAccessibilityEventGetText(Object[] args) {
        log(Obf.s("AccessibilityEvent.getText"), "");
        return backupAccessibilityEventGetText != null
                ? safeInvokeObject(backupAccessibilityEventGetText, args[0]) : null;
    }

    // WifiInfo.getSSID()  instance: args={thiz}
    public Object hookWifiGetSSID(Object[] args) {
        String v = backupWifiGetSSID != null ? safeInvoke(backupWifiGetSSID, args[0]) : null;
        log(Obf.s("WifiInfo.getSSID"), v != null ? v : "");
        return v;
    }

    // WifiInfo.getBSSID()  instance: args={thiz}
    public Object hookWifiGetBSSID(Object[] args) {
        String v = backupWifiGetBSSID != null ? safeInvoke(backupWifiGetBSSID, args[0]) : null;
        log(Obf.s("WifiInfo.getBSSID"), v != null ? v : "");
        return v;
    }

    // ContextWrapper.sendBroadcast(Intent)  instance: args={thiz, intent}
    public Object hookSendBroadcast(Object[] args) {
        String action = "";
        if (args[1] != null) {
            try { action = (String) args[1].getClass().getMethod("getAction").invoke(args[1]); }
            catch (Exception ignored) {}
            if (action == null) action = args[1].toString();
        }
        // WeChat's internal cross-process KV reporting — not a mini-program privacy behavior.
        if ("com.tencent.mm.plugin.report.service.KVCommCrossProcessReceiver".equals(action)) {
            if (backupSendBroadcast != null) safeInvokeObject(backupSendBroadcast, args[0], args[1]);
            return null;
        }
        log(Obf.s("Context.sendBroadcast"), action != null ? action : "");
        if (backupSendBroadcast != null)
            safeInvokeObject(backupSendBroadcast, args[0], args[1]);
        return null;
    }

    // ContextWrapper.sendOrderedBroadcast(Intent, String)  instance: args={thiz, intent, receiverPermission}
    public Object hookSendOrderedBroadcast(Object[] args) {
        String action = "";
        if (args[1] != null) {
            try { action = (String) args[1].getClass().getMethod("getAction").invoke(args[1]); }
            catch (Exception ignored) {}
            if (action == null) action = args[1].toString();
        }
        log(Obf.s("Context.sendBroadcast"), action != null ? action : "");
        if (backupSendOrderedBroadcast != null)
            safeInvokeObject(backupSendOrderedBroadcast, args[0], args[1], args[2]);
        return null;
    }

    // ContextWrapper.startService(Intent) → ComponentName  instance: args={thiz, intent}
    // Report ONLY cross-app starts as 关联启动 (startupothers). In-process startService (own
    // service, e.g. JobIntentService/foreground keep-alive) is high-frequency mundane traffic and
    // is NOT the privacy-relevant "自启动" — that vector is covered by boot broadcast + JobScheduler.
    public Object hookContextStartService(Object[] args) {
        Object intent = args.length > 1 ? args[1] : null;
        String targetPkg = getIntentPackage(intent);
        String currentPkg = getCurrentPackage(args[0]);
        if (targetPkg != null && !targetPkg.isEmpty() && !targetPkg.equals(currentPkg))
            log(Obf.s("Context.startService"), targetPkg);
        return backupContextStartService != null
                ? safeInvokeObject(backupContextStartService, args[0], args[1])
                : null;
    }

    // ContextWrapper.bindService(Intent, ServiceConnection, int) → boolean
    // instance: args={thiz, intent, conn, flags}. Same cross-app-only rule as startService;
    // binding one's own service is ordinary plumbing, not a privacy behavior.
    public Object hookContextBindService(Object[] args) {
        Object intent = args.length > 1 ? args[1] : null;
        String targetPkg = getIntentPackage(intent);
        String currentPkg = getCurrentPackage(args[0]);
        if (targetPkg != null && !targetPkg.isEmpty() && !targetPkg.equals(currentPkg))
            log(Obf.s("Context.bindService"), targetPkg);
        Object r = backupContextBindService != null
                ? safeInvokeObject(backupContextBindService, args[0], args[1], args[2], args[3])
                : null;
        return r != null ? r : Boolean.FALSE;
    }

    // JobSchedulerImpl.schedule(JobInfo) → int  instance: args={thiz, jobInfo}
    // Scheduling a (often persisted) job is a self-wake / 自启动 vector; low-frequency, report all.
    public Object hookJobSchedulerSchedule(Object[] args) {
        log(Obf.s("JobScheduler.schedule"), "");
        Object r = backupJobSchedulerSchedule != null
                ? safeInvokeObject(backupJobSchedulerSchedule, args[0], args[1])
                : null;
        return r != null ? r : Integer.valueOf(1); // RESULT_SUCCESS fallback
    }

    // ContextWrapper.checkPermission(String, int, int)  instance: args={thiz, permission, pid, uid}
    public Object hookContextCheckPermission(Object[] args) {
        String perm = args[1] != null ? args[1].toString() : "";
        Integer result = null;
        if (backupContextCheckPermission != null) {
            try { result = (Integer) backupContextCheckPermission.invoke(args[0], perm, args[2], args[3]); }
            catch (Exception e) { Log.e(TAG, "backup checkPermission failed: " + e); }
        }
        if (result == null || result != 0)
            log(Obf.s("Context.checkPermission"), perm);
        return result != null ? result : -1;
    }

    // ContextCompat.checkSelfPermission(Context, String)  static: args={context, permission}
    public Object hookContextCompatCheckSelfPermission(Object[] args) {
        String perm = args[1] != null ? args[1].toString() : "";
        Integer result = null;
        if (backupContextCompatCheckSelfPermission != null) {
            try { result = (Integer) backupContextCompatCheckSelfPermission.invoke(null, args[0], perm); }
            catch (Exception e) { Log.e(TAG, "backup ContextCompat.checkSelfPermission failed: " + e); }
        }
        // Chromium's own service/media initialization checks (ad attribution, BT for audio) are
        // framework noise inside the xweb process — not meaningful mini-program privacy behaviors.
        StackTraceElement[] frames = Thread.currentThread().getStackTrace();
        for (int i = 0; i < Math.min(frames.length, 20); i++) {
            if (frames[i].getClassName().startsWith("org.chromium")) {
                return result != null ? result : -1;
            }
        }
        log(Obf.s("ContextCompat.checkSelfPermission"), perm);
        return result != null ? result : -1;
    }

    // A.2: ApplicationPackageManager.checkPermission(String permName, String pkgName) → int
    // instance: args={thiz, permName, pkgName}. Unconditional report (probing whether a package
    // holds a permission is the signal itself; intentionally NOT aligned to DENIED-only like
    // Context.checkPermission). Distinct config key "PackageManager.checkPermission".
    public Object hookPackageManagerCheckPermission(Object[] args) {
        String perm = args[1] != null ? args[1].toString() : "";
        log(Obf.s("PackageManager.checkPermission"), perm);
        if (backupPackageManagerCheckPermission != null) {
            try { return backupPackageManagerCheckPermission.invoke(args[0], args[1], args[2]); }
            catch (Exception e) { Log.e(TAG, "backup PackageManager.checkPermission failed: " + e); }
        }
        return -1;
    }

    // A.3: HealthConnectClient(Impl/UpsideDownImpl).readRecords(ReadRecordsRequest, Continuation)
    // instance: args={thiz, request, continuation}. readRecords is a Kotlin suspend fn, so the
    // result resolves asynchronously via the Continuation — we only need to detect the CALL, so
    // report on entry and pass through. App-bundled AndroidX lib (use_app_cl); Android 14+.
    public Object hookHealthConnectReadRecords(Object[] args) {
        log(Obf.s("HealthConnect.readRecords"), "");
        if (backupHealthConnectReadRecords != null)
            return safeInvokeObject(backupHealthConnectReadRecords, args[0], args[1], args[2]);
        return null;
    }

    // ActivityRecognitionClient.requestActivityUpdates(long, PendingIntent)  instance: args={thiz, intervalMs, intent}
    // GMS API, optional — 设备无GMS时类不存在不会崩溃
    public Object hookActivityRecognitionRequestUpdates(Object[] args) {
        log(Obf.s("ActivityRecognitionClient.requestActivityUpdates"), "");
        if (backupActivityRecognitionRequestUpdates != null)
            return safeInvokeObject(backupActivityRecognitionRequestUpdates, args[0], args[1], args[2]);
        return null;
    }

    // ContextWrapper.getSystemService(String)  instance: args={thiz, name}
    // Only log when name is "media_projection" to avoid noise.
    public Object hookGetSystemService(Object[] args) {
        Object result = backupGetSystemService != null
                ? safeInvokeObject(backupGetSystemService, args[0], args[1])
                : null;
        if (args[1] != null && "media_projection".equals(args[1].toString()))
            log(Obf.s("getSystemService_media_projection"), "");
        return result;
    }

    // Display.getRotation()  instance: args={thiz}，返回 int（autobox→Integer）
    public Object hookDisplayGetRotation(Object[] args) {
        log(Obf.s("Display.getRotation"), "");
        return backupDisplayGetRotation != null
                ? safeInvokeObject(backupDisplayGetRotation, args[0])
                : null;
    }

    // Baidu LocationClient.start()  instance: args={thiz}
    public Object hookBaiduLocationStart(Object[] args) {
        log(Obf.s("LocationClient.start"), "baidu");
        if (backupBaiduLocationStart != null)
            safeInvokeObject(backupBaiduLocationStart, args[0]);
        return null;
    }

    // AMapLocationClient.startLocation()  instance: args={thiz}
    public Object hookAmapLocationStart(Object[] args) {
        log(Obf.s("AMapLocationClient.startLocation"), "amap");
        if (backupAmapLocationStart != null)
            safeInvokeObject(backupAmapLocationStart, args[0]);
        return null;
    }

    // ---- Phase 9: file stream constructors (external storage only) ----

    private static boolean isExternalStorage(String path) {
        if (path == null) return false;
        return path.startsWith("/sdcard")
            || path.startsWith("/storage/")
            || path.startsWith("/mnt/");
    }

    private static String fileArgToPath(Object arg) {
        if (arg == null) return null;
        if (arg instanceof String) return (String) arg;
        try {
            return (String) arg.getClass().getMethod("getAbsolutePath").invoke(arg);
        } catch (Exception e) { return arg.toString(); }
    }

    // FileInputStream(String path)  instance: args={thiz, path}
    // Log the open attempt FIRST, then run the original <init>, re-throwing any
    // exception (see invokeCtorOrRethrow) so a missing-file open never yields a
    // half-constructed stream with a null FileDescriptor.
    public Object hookFileInputStreamStr(Object[] args) throws Throwable {
        String path = args[1] != null ? args[1].toString() : "";
        if (isExternalStorage(path)) log(Obf.s("FileInputStream.read"), path);
        if (backupFileInputStreamStr != null)
            invokeCtorOrRethrow(backupFileInputStreamStr, args[0], args[1]);
        return null;
    }

    // FileInputStream(File file)  instance: args={thiz, file}
    public Object hookFileInputStreamFile(Object[] args) throws Throwable {
        String path = fileArgToPath(args[1]);
        if (isExternalStorage(path)) log(Obf.s("FileInputStream.read"), path);
        if (backupFileInputStreamFile != null)
            invokeCtorOrRethrow(backupFileInputStreamFile, args[0], args[1]);
        return null;
    }

    // FileOutputStream(String path)  instance: args={thiz, path}
    public Object hookFileOutputStreamStr(Object[] args) throws Throwable {
        String path = args[1] != null ? args[1].toString() : "";
        if (isExternalStorage(path)) log(Obf.s("FileOutputStream.write"), path);
        if (backupFileOutputStreamStr != null)
            invokeCtorOrRethrow(backupFileOutputStreamStr, args[0], args[1]);
        return null;
    }

    // FileOutputStream(String path, boolean append)  instance: args={thiz, path, append}
    public Object hookFileOutputStreamStrAppend(Object[] args) throws Throwable {
        String path = args[1] != null ? args[1].toString() : "";
        if (isExternalStorage(path)) log(Obf.s("FileOutputStream.write"), path);
        if (backupFileOutputStreamStrAppend != null)
            invokeCtorOrRethrow(backupFileOutputStreamStrAppend, args[0], args[1], args[2]);
        return null;
    }

    // FileOutputStream(File file)  instance: args={thiz, file}
    public Object hookFileOutputStreamFile(Object[] args) throws Throwable {
        String path = fileArgToPath(args[1]);
        if (isExternalStorage(path)) log(Obf.s("FileOutputStream.write"), path);
        if (backupFileOutputStreamFile != null)
            invokeCtorOrRethrow(backupFileOutputStreamFile, args[0], args[1]);
        return null;
    }

    // FileOutputStream(File file, boolean append)  instance: args={thiz, file, append}
    public Object hookFileOutputStreamFileAppend(Object[] args) throws Throwable {
        String path = fileArgToPath(args[1]);
        if (isExternalStorage(path)) log(Obf.s("FileOutputStream.write"), path);
        if (backupFileOutputStreamFileAppend != null)
            invokeCtorOrRethrow(backupFileOutputStreamFileAppend, args[0], args[1], args[2]);
        return null;
    }

    // TencentLocationManager.requestLocationUpdates()  instance: args={thiz, request, listener}
    public Object hookTencentLocationStart(Object[] args) {
        log(Obf.s("TencentLocationManager.requestLocationUpdates"), "tencent");
        if (backupTencentLocationStart != null)
            safeInvokeObject(backupTencentLocationStart, args[0], args[1], args[2]);
        return null;
    }

    // TencentLocationManager.requestSingleFreshLocation()  instance: args={thiz, request, listener, looper}
    public Object hookTencentLocationSingleFresh(Object[] args) {
        log(Obf.s("TencentLocationManager.requestSingleFreshLocation"), "tencent");
        if (backupTencentLocationSingleFresh != null)
            safeInvokeObject(backupTencentLocationSingleFresh, args[0], args[1], args[2], args[3]);
        return null;
    }

    // ---- Phase 10: WeChat mini-program hooks ----
    //
    // These hooks capture mini-program lifecycle and API events inside the
    // com.tencent.mm:appbrand* processes. Class names are obfuscated and
    // version-specific (tested on WeChat 8.0.x); each hook is isolated by a
    // try/catch so a class-not-found in a different version is silently skipped.
    //
    // Three data types produced:
    //   mini_launch   – mini-program started (appId, brandName, iconUrl, version)
    //   mini_call_api – wx.* JS API dispatched (api name + call arguments)
    //   mini_request  – wx.request() HTTP round-trip (url, method, status, body)
    //
    // Installation: called from a detached JVM thread in main.cpp after a 2-second
    // delay so WeChat's lazy-loaded classes are available by the time we hook them.

    // Blacklisted mini_call_api names that produce too much noise (storage, UI, logs).
    private static final java.util.Set<String> MINI_API_BLACKLIST = new java.util.HashSet<>(java.util.Arrays.asList(
        "onRequestTaskStateChange", "hideToast", "setStorageSync", "reportIDKey",
        "systemLog", "insertTextView", "updateTextView", "updateImageView",
        "reportKeyValue", "reportRealtimeAction", "createDownloadTaskAsync",
        "onDownloadTaskStateChange", "createRequestTaskAsync",
        "getStorageSync", "getStorage", "setStorage", "operateAudio", "setAudioState"
    ));

    // Temporary, logcat-only: the probe's first packaged read opens one minute per bridge.
    private static final String READ_PROBE_PACKAGE = "/assets/pecker-read-control.json";
    private static final java.util.regex.Pattern READ_PROBE_USER = java.util.regex.Pattern.compile(
            "wxfile://usr/pecker-probe-read-([0-9]{13}-[0-9]{1,9})\\.json");
    private volatile long readProbeUntil;

    synchronized String readProbeLine(String api, String path, long now) {
        boolean packaged = READ_PROBE_PACKAGE.equals(path);
        if (readProbeUntil == 0 && packaged && "readFile".equals(api)) readProbeUntil = now + 60_000L;
        if (now >= readProbeUntil) return null;
        java.util.regex.Matcher user = READ_PROBE_USER.matcher(path);
        String fixture = packaged ? "package" : user.matches() ? "user:" + user.group(1) : "none";
        String name = api.matches("[a-zA-Z_$][a-zA-Z0-9_.$]{0,95}") ? api : "<unknown>";
        return "mini_read_probe: api=" + name + " fixture=" + fixture;
    }

    private void traceReadProbe(Object[] args) {
        if (!"wx75ee320b589bf896".equals(g_mini_appId)) return;
        long now = android.os.SystemClock.elapsedRealtime();
        long until = readProbeUntil;
        String api = args[1] instanceof String ? (String) args[1] : "";
        if (until == 0 ? !"readFile".equals(api) : now >= until) return;
        String data = args[2] instanceof String ? (String) args[2] : "";
        String path = "";
        if (data.contains("pecker-")) {
            try {
                Object value = new org.json.JSONObject(data).opt("filePath");
                if (value instanceof String) path = (String) value;
            } catch (org.json.JSONException ignored) { /* No matching top-level filePath. */ }
        }
        String line = readProbeLine(api, path, now);
        if (line != null) Log.i(TAG, line);
    }

    static void sendMiniBehavior(String line) {
        SocketChannel.send(line);
    }

    static String miniPhoneData(String api,String data) {
        if(api.toLowerCase(java.util.Locale.ROOT).contains("phone"))
            return "{\"argumentContent\":\"omitted\"}";
        if(!"operateWXData".equals(api))return data;
        try {
            org.json.JSONObject raw=new org.json.JSONObject(data);
            org.json.JSONObject inner=raw.optJSONObject("data");
            String name=inner==null?"":inner.optString("api_name","");
            boolean legacy="operateWXData".equals(api)&&(
                "webapi_getwxauserallphone".equals(name)||"webapi_setwxalastusemobile".equals(name)||
                "webapi_consume_commercialphonenumber".equals(name));
            if(legacy) {
                org.json.JSONObject safeInner=new org.json.JSONObject().put("api_name",name);
                Object selector=inner.opt("is_realtime");
                if(selector instanceof Boolean)safeInner.put("is_realtime",selector);
                return new org.json.JSONObject().put("data",safeInner).put("argumentContent","omitted").toString();
            }
        } catch(Throwable ignored) { /* Malformed input cannot supply a selector. */ }
        return data;
    }

    // Restricted rules carry invocation evidence only, never identifiers, friend
    // records, user attributes or arbitrary plugin authorization arguments.
    static String miniRestrictedData(String api, String data) {
        boolean plugin = "authorizeForMiniProgram".equals(api);
        if (!plugin && !"operateWXData".equals(api)) return data;
        try {
            org.json.JSONObject raw = new org.json.JSONObject(data);
            org.json.JSONObject safe = new org.json.JSONObject().put("argumentContent", "omitted");
            if (!plugin) {
                org.json.JSONObject inner = raw.optJSONObject("data");
                Object name = inner == null ? null : inner.opt("api_name");
                if (!"androidId".equals(name) && !"webapi_getfrienduserstorage".equals(name)
                        && !"webapi_getusergenderinfo".equals(name)) return data;
                return safe.put("data", new org.json.JSONObject().put("api_name", name)).toString();
            }
            Object scopes = raw.opt("scope");
            if (scopes instanceof org.json.JSONArray && ((org.json.JSONArray) scopes).length() == 1)
                scopes = ((org.json.JSONArray) scopes).opt(0);
            if (scopes instanceof String && ((String) scopes).matches("scope\\.(record|camera|writePhotosAlbum)"))
                safe.put("scope", new org.json.JSONArray().put(scopes));
            if (("js-entry".equals(raw.opt("source")) || "probe-runner".equals(raw.opt("source")))
                    && api.equals(raw.opt("api"))) {
                safe.put("source", raw.opt("source")).put("api", api);
                Object context = raw.opt("context"), session = raw.opt("sessionId");
                if (context instanceof String && ((String) context).matches("p[0-9]+r[0-9]+-[a-z0-9]{1,40}")) safe.put("context", context);
                if (session instanceof String && ((String) session).matches("[a-f0-9]{32}")) safe.put("sessionId", session);
                for (String field : new String[]{"callId", "sessionEpoch"}) {
                    Object value = raw.opt(field);
                    if (value instanceof Number) {
                        double n = ((Number) value).doubleValue();
                        if (n >= 1 && n <= ("callId".equals(field) ? 2000 : 9007199254740991d) && n == Math.floor(n)) safe.put(field, value);
                    }
                }
            }
            return safe.toString();
        } catch (Throwable ignored) {
            // Malformed plugin arguments are still an attempt, without a scope.
            return plugin ? "{\"argumentContent\":\"omitted\"}" : data;
        }
    }

    static String miniCallEvent(String api, String data) {
        return miniCallEvent(api, data, System.currentTimeMillis());
    }

    static String miniCallEvent(String api, String data, long timestamp) {
        return miniCallEvent(api,data,timestamp,MiniJsEntryProbe.capture());
    }

    static String miniCallEvent(String api,String data,long timestamp,MiniJsEntryProbe.Capture owner) {
        if(miniEntryProcess()&&!MiniJsEntryProbe.captureLive(owner))return null;
        if (MINI_API_BLACKLIST.contains(api)) return null;
        data = miniPhoneData(api,data);
        data = miniRestrictedData(api,data);
        // Clipboard writes need only invocation metadata, including restoration.
        // Never forward original clipboard text to Android or Relay logs.
        if ("setClipboardData".equals(api)) data = "{\"argumentContent\":\"omitted\"}";
        return "{\"type\":\"mini_call_api\""
            + ",\"api\":\"" + jsonEscape(api) + "\""
            + ",\"method\":\"" + jsonEscape(api) + "\""
            + ",\"data\":\"" + jsonEscape(data) + "\""
            + ",\"timestamp\":" + timestamp
            + (owner==null?"":",\"appId\":\""+jsonEscape(owner.appId)+"\""+MiniJsEntryProbe.captureFields(owner))
            + "}";
    }

    // Pending wx.request() tasks keyed by task-id string (args[6] of xf1.q.q).
    private static final java.util.concurrent.ConcurrentHashMap<String, String[]>
        wxPendingRequests = new java.util.concurrent.ConcurrentHashMap<>();
    // String[]: {url, method, body}

    /**
     * Install WeChat mini-program specific hooks via LSPlant.
     * Called once from a background thread in payload_init() with a 2 s delay so that
     * WeChat's dex classes are loaded before we attempt to hook them.
     * Each hook target is wrapped in its own try/catch — partial failure is acceptable.
     *
     * @return number of hooks successfully installed
     */
    public static int installMiniHooks() {
        HookerBridge inst = sInstance;
        if (inst == null) {
            Log.w(TAG, "mini_hooks: sInstance null, skipping");
            return 0;
        }
        inst.installMiniForegroundObserver();
        int installed = 0;

        // Use the calling thread's context ClassLoader to resolve WeChat classes.
        // This method must be called on a WeChat app thread (via Handler/main looper)
        // so that the context ClassLoader includes WeChat's full class hierarchy —
        // base PathClassLoader AND any Tinker/plugin patch DEXes loaded at runtime.
        // Calling from a bare AttachCurrentThread native thread gives only BootCL,
        // and ActivityThread.currentApplication().getClassLoader() gives only base
        // PathCL — neither can see Tinker-patched versions of jsapi.m, AppBrandRuntime,
        // or xf1.q that WeChat actually uses at runtime.
        ClassLoader appCL = Thread.currentThread().getContextClassLoader();
        if (appCL == null) {
            Log.w(TAG, "mini_hooks: thread context CL null, aborting");
            return 0;
        }
        Log.i(TAG, "mini_hooks: using CL=" + appCL.getClass().getName());

        installed += MiniJsEntryProbe.install(appCL);

        // ── AppBrandRuntime.i → mini_launch ─────────────────────────────────
        // Callstack evidence (WeChat 8.0.71): AppBrandRuntime.i:48 is the
        // mini-program launch entry point. Method dump shows i(2) — two parameters,
        // first is non-primitive (AppBrandInitConfig subclass).
        try {
            Class<?> runtimeCls = Class.forName("com.tencent.mm.plugin.appbrand.AppBrandRuntime", true, appCL);
            // Prefer the method that takes an AppBrandInitConfig parameter — that object
            // carries appId/brandName/iconUrl/userName (same entry detect-assistant hooks as
            // AppBrandRuntime.m0(AppBrandInitConfig)). The legacy i(2) heuristic gets the
            // runtime, whose toString has NO iconUrl, so it can only do a partial send.
            Class<?> initCfgCls = null;
            try {
                initCfgCls = Class.forName("com.tencent.mm.plugin.appbrand.config.AppBrandInitConfig", true, appCL);
            } catch (Exception ignored) {}
            java.lang.reflect.Method target = null;
            if (initCfgCls != null) {
                for (java.lang.reflect.Method m : runtimeCls.getDeclaredMethods()) {
                    Class<?>[] pts = m.getParameterTypes();
                    if (pts.length == 1
                            && (pts[0].isAssignableFrom(initCfgCls) || initCfgCls.isAssignableFrom(pts[0]))) {
                        target = m;
                        break;
                    }
                }
            }
            if (target == null) {
                for (java.lang.reflect.Method m : runtimeCls.getDeclaredMethods()) {
                    if ("i".equals(m.getName()) && m.getParameterTypes().length == 2
                            && !m.getParameterTypes()[0].isPrimitive()) {
                        target = m;
                        break;
                    }
                }
            }
            if (target != null) {
                target.setAccessible(true);
                java.lang.reflect.Method cb = HookerBridge.class.getDeclaredMethod(
                        "hookAppBrandRuntimeM0", Object[].class);
                Object backup = hookNative(target, inst, cb);
                if (backup instanceof java.lang.reflect.Method) {
                    inst.backupAppBrandRuntimeM0 = (java.lang.reflect.Method) backup;
                    installed++;
                    Log.i(TAG, "mini_hooks: AppBrandRuntime." + target.getName()
                            + "(" + target.getParameterTypes().length + ") hooked → mini_launch");
                } else {
                    Log.w(TAG, "mini_hooks: AppBrandRuntime.i hookNative returned null");
                }
            } else {
                // Dump all method names to help diagnose future version changes
                java.lang.reflect.Method[] all = runtimeCls.getDeclaredMethods();
                StringBuilder sb = new StringBuilder("mini_hooks: AppBrandRuntime methods: ");
                for (java.lang.reflect.Method m : all) sb.append(m.getName()).append('(').append(m.getParameterTypes().length).append(") ");
                Log.w(TAG, sb.toString());
            }
        } catch (Exception e) {
            Log.w(TAG, "mini_hooks: AppBrandRuntime.i failed: " + e);
        }

        // ── jsapi.m dispatch → mini_call_api ───────────────────────────────
        // Callstack evidence (WeChat 8.0.71): jsapi.m.q0:248/329 is the top-level
        // native API queue entry; JS-only cache returns can bypass it.
        // 8.0.81 renamed the dispatch q0 → u0 (same 7-param signature), so match arity.
        //
        // service.c0.q0 is JIT-compiled and calls the dispatch via a direct call that
        // bypasses ArtMethod entry_point dispatch. After hooking, we deoptimize
        // service.c0.q0 to force it back to the interpreter so the hook fires.
        try {
            Class<?> jsapiCls = Class.forName("com.tencent.mm.plugin.appbrand.jsapi.m", true, appCL);
            java.lang.reflect.Method target = null;
            for (java.lang.reflect.Method m : jsapiCls.getDeclaredMethods()) {
                // jsapi dispatch = 7 params (thiz + apiName/data/callbackId/int/boolean/c0/int).
                // Method name is obfuscated and changes across WeChat versions
                // (8.0.71 = q0, 8.0.81 = u0), so match on arity instead of the name.
                if (m.getParameterTypes().length == 7) {
                    target = m;
                    break;
                }
            }
            if (target != null) {
                target.setAccessible(true);
                java.lang.reflect.Method cb = HookerBridge.class.getDeclaredMethod(
                        "hookJsapiQ0", Object[].class);
                Object backup = hookNative(target, inst, cb);
                if (backup instanceof java.lang.reflect.Method) {
                    inst.backupJsapiQ0 = (java.lang.reflect.Method) backup;
                    installed++;
                    Log.i(TAG, "mini_hooks: jsapi.m dispatch hooked → mini_call_api (params="
                            + target.getParameterTypes().length + ") target=" + target);
                    // Deoptimize service.c0.q0 (the JIT-compiled direct caller) so it
                    // re-dispatches through ArtMethod entry_point and our hook fires.
                    try {
                        Class<?> svcCls = Class.forName(
                                "com.tencent.mm.plugin.appbrand.service.c0", true, appCL);
                        boolean deoptFound = false;
                        for (java.lang.reflect.Method m : svcCls.getDeclaredMethods()) {
                            if ("q0".equals(m.getName())) {
                                deoptimizeNative(m);
                                Log.i(TAG, "mini_hooks: service.c0.q0 deoptimized");
                                deoptFound = true;
                                break;
                            }
                        }
                        if (!deoptFound) {
                            StringBuilder dbg = new StringBuilder("mini_hooks: service.c0 methods: ");
                            for (java.lang.reflect.Method m : svcCls.getDeclaredMethods())
                                dbg.append(m.getName()).append('(').append(m.getParameterTypes().length).append(") ");
                            Log.w(TAG, dbg.toString());
                        }
                    } catch (Exception de) {
                        Log.w(TAG, "mini_hooks: deoptimize service.c0.q0 failed: " + de);
                    }
                } else {
                    Log.w(TAG, "mini_hooks: jsapi.m.q0 hookNative returned null");
                }
            } else {
                // Dump all method names/param-counts to aid future diagnosis
                java.lang.reflect.Method[] all = jsapiCls.getDeclaredMethods();
                StringBuilder sb = new StringBuilder("mini_hooks: jsapi.m methods: ");
                for (java.lang.reflect.Method m : all) sb.append(m.getName()).append('(').append(m.getParameterTypes().length).append(") ");
                Log.w(TAG, sb.toString());
            }
        } catch (Exception e) {
            Log.w(TAG, "mini_hooks: jsapi.m.q0 failed: " + e);
        }

        // ── xf1.q.q / xf1.q.d → mini_request ──────────────────────────────
        // q: outgoing request (param count varies by WeChat version)
        // d: response callback (9 declared params including status-code + body)
        try {
            Class<?> xf1q = Class.forName("xf1.q", true, appCL);
            java.lang.reflect.Method targetQ = null;
            java.lang.reflect.Method targetD = null;
            // Dump all methods to log so we can confirm actual param counts
            StringBuilder xf1Dump = new StringBuilder("mini_hooks: xf1.q methods: ");
            for (java.lang.reflect.Method m : xf1q.getDeclaredMethods()) {
                xf1Dump.append(m.getName()).append('(').append(m.getParameterTypes().length).append(") ");
                int pc = m.getParameterTypes().length;
                // In WeChat 8.0.71 with Tinker patch the send-side method was
                // renamed from "q" to "g" (8 params). Accept either name.
                if (("q".equals(m.getName()) || "g".equals(m.getName())) && pc >= 6 && targetQ == null) targetQ = m;
                else if ("d".equals(m.getName()) && pc >= 8 && targetD == null) targetD = m;
            }
            Log.i(TAG, xf1Dump.toString());
            if (targetQ != null) {
                targetQ.setAccessible(true);
                java.lang.reflect.Method cb = HookerBridge.class.getDeclaredMethod(
                        "hookXf1QQ", Object[].class);
                Object backup = hookNative(targetQ, inst, cb);
                if (backup instanceof java.lang.reflect.Method) {
                    inst.backupXf1QQ = (java.lang.reflect.Method) backup;
                    installed++;
                    // Log actual param count and types to confirm correct overload was hooked
                    StringBuilder sig = new StringBuilder("mini_hooks: xf1.q.q hooked params=");
                    sig.append(targetQ.getParameterTypes().length).append(" [");
                    for (Class<?> t : targetQ.getParameterTypes())
                        sig.append(t.getSimpleName()).append(',');
                    sig.append(']');
                    Log.i(TAG, sig.toString());
                } else {
                    Log.w(TAG, "mini_hooks: xf1.q.q hookNative returned null");
                }
            } else {
                Log.w(TAG, "mini_hooks: xf1.q send-side (q/g, >=6 params) not found");
            }
            if (targetD != null) {
                targetD.setAccessible(true);
                java.lang.reflect.Method cb = HookerBridge.class.getDeclaredMethod(
                        "hookXf1QD", Object[].class);
                Object backup = hookNative(targetD, inst, cb);
                if (backup instanceof java.lang.reflect.Method) {
                    inst.backupXf1QD = (java.lang.reflect.Method) backup;
                    installed++;
                    StringBuilder sig2 = new StringBuilder("mini_hooks: xf1.q.d hooked params=");
                    sig2.append(targetD.getParameterTypes().length).append(" [");
                    for (Class<?> t : targetD.getParameterTypes())
                        sig2.append(t.getSimpleName()).append(',');
                    sig2.append(']');
                    Log.i(TAG, sig2.toString());
                } else {
                    Log.w(TAG, "mini_hooks: xf1.q.d hookNative returned null");
                }
            } else {
                Log.w(TAG, "mini_hooks: xf1.q.d (9 params) not found");
            }
        } catch (Exception e) {
            Log.w(TAG, "mini_hooks: xf1.q failed: " + e);
        }

        Log.i(TAG, "mini_hooks: installed=" + installed);
        return installed;
    }

    // Called from the Phase 10 C++ native thread. Posts installMiniHooks() to the
    // appbrand main looper so it runs on a WeChat app thread whose context ClassLoader
    // includes Tinker/plugin patch DEXes — the only way to find the runtime versions
    // of jsapi.m, AppBrandRuntime, and xf1.q that WeChat actually calls.
    // Returns immediately; the actual hook installation is asynchronous.
    static boolean miniEntryProcess() {
        String process=SocketChannel.currentProcessName();
        return process!=null && process.startsWith("com.tencent.mm:appbrand");
    }

    public static void scheduleEarlyMiniJsEntry() {
        MiniJsEntryProbe.bootstrap();
    }

    public static void scheduleInstallMiniHooks() {
        Looper main = Looper.getMainLooper();
        if (main == null) {
            Log.w(TAG, "mini_hooks: main looper null, falling back to direct call");
            installMiniHooks();
            return;
        }
        new Handler(main).post(() -> {
            Log.i(TAG, "mini_hooks: running on main looper thread="
                    + Thread.currentThread().getName());
            installMiniHooks();
        });
    }

    // Two-level send state for mini_launch:
    // g_mini_launch_sent  = true once any valid mini_launch has been sent (appId starts "wx").
    // g_mini_launch_full  = true once a mini_launch WITH iconUrl has been sent.
    // This lets the backup path (Pattern A, no iconUrl) fire first if it wins the race,
    // and still allows the main path (Pattern B, full data) to send an upgrade later.
    private volatile boolean g_mini_launch_sent = false;
    private volatile boolean g_mini_launch_full  = false;
    // Brand carried over from a partial send so an icon-bearing full send (which may
    // arrive with an empty brand from the value-scan path) keeps the mini-program name.
    private volatile String  g_mini_brand        = "";
    // First mini-program's appId. Once locked, other appbrand components (e.g. the
    // 官方半屏承载 half-screen host) are ignored so appId and icon never get mixed.
    private volatile String  g_mini_appId        = "";
    // One-shot field dump of the AppBrandRuntime/AppBrandInitConfig args for diagnosis.
    private volatile boolean g_mini_launch_dumped = false;
    // Base-library version (kernelVersion). It is NOT in the launch config — only in jsapi
    // payloads — so it is captured later; icon/ver are cached to re-send the full row once.
    private volatile String  g_mini_publiclib    = "";
    private volatile String  g_mini_icon         = "";
    private volatile String  g_mini_ver          = "";
    private volatile boolean g_mini_lib_resent   = false;

    private boolean miniForegroundObserverInstalled;

    // One observer per process. A real Activity resume selects warm entries; no
    // currently-resumed Activity or old Intent is polled when a task starts.
    private synchronized void installMiniForegroundObserver() {
        if(miniForegroundObserverInstalled)return;
        try {
            android.app.Application application=(android.app.Application)Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication").invoke(null);
            if(application==null)return;
            application.registerActivityLifecycleCallbacks(new android.app.Application.ActivityLifecycleCallbacks() {
                public void onActivityResumed(android.app.Activity activity){observeMiniForeground(activity);}
                public void onActivityCreated(android.app.Activity activity,android.os.Bundle state){}
                public void onActivityStarted(android.app.Activity activity){}
                public void onActivityPaused(android.app.Activity activity){}
                public void onActivityStopped(android.app.Activity activity){}
                public void onActivitySaveInstanceState(android.app.Activity activity,android.os.Bundle state){}
                public void onActivityDestroyed(android.app.Activity activity){}
            });
            miniForegroundObserverInstalled=true;
            Log.i(TAG,"mini-foreground-v1 observer installed");
        } catch(Throwable error) {Log.w(TAG,"mini-foreground-v1 observer unavailable type="+error.getClass().getSimpleName());}
    }

    private synchronized void observeMiniForeground(android.app.Activity activity) {
        MiniJsEntryProbe.Capture owner=MiniJsEntryProbe.capture();
        if(activity==null||!MiniJsEntryProbe.foregroundLaunchAllowed(activity.getClass().getName(),owner))return;
        try {
            android.content.Intent intent=activity.getIntent();
            android.os.Bundle extras=intent==null?null:intent.getExtras();
            if(extras==null)return;
            extras.setClassLoader(activity.getClass().getClassLoader());
            Object config=extras.get("key_appbrand_init_config");
            String[] info=config==null?null:parseMiniLaunchInfo(config.toString());
            if(info==null){
                // Only a fixed AppID field on this foreground Activity's Intent.
                String id=extras.getString("key_app_id","");
                if(id.matches("wx[a-f0-9]{16}"))info=new String[]{id,"","","",""};
            }
            if(info==null||owner!=MiniJsEntryProbe.capture()) {
                Log.i(TAG,"mini-foreground-v1 identity unavailable");
                return;
            }
            sendMiniLaunch(info[0],info[1],info[2],info[3],info[4],true);
            Log.i(TAG,"mini-foreground-v1 resumed appId="+info[0]);
        } catch(Throwable error) {Log.w(TAG,"mini-foreground-v1 identity unavailable type="+error.getClass().getSimpleName());}
    }

    private synchronized void prepareMiniTarget(String expected) {
        if(expected==null||!(expected.isEmpty()||expected.matches("wx[a-f0-9]{16}"))
                ||(!expected.isEmpty()&&expected.equals(g_mini_appId)))return;
        // An automatic new task waits for a fresh launch, discarding cached metadata.
        g_mini_appId="";g_mini_brand="";g_mini_icon="";g_mini_ver="";g_mini_publiclib="";
        g_mini_launch_sent=false;g_mini_launch_full=false;g_mini_lib_resent=false;
        miniEntryServices.clear();
    }

    // Called by C++ LSPlant after it hooks AppBrandRuntime.m0.
    // args = {thiz, AppBrandInitConfig}
    private final Map<Object,Boolean> miniEntryServices=Collections.synchronizedMap(new WeakHashMap<>());

    private boolean observeOwnedRuntime(Object[] args) {
        if(!MiniJsEntryProbe.targetsApplet(g_mini_appId)||args.length<2||args[0]==null)return false;
        try {
            for(Object arg:args) {
                if(arg==null)continue;
                String[] info=parseMiniLaunchInfo(arg.toString());
                if(info!=null&&MiniJsEntryProbe.targetsApplet(info[0])) {
                    MiniJsEntryProbe.targetRuntime(info[0],args[0],true);
                    return true;
                }
            }
        }catch(Throwable ignored){}
        return false;
    }

    private void observeOwnedService(Object service) {
        if(service==null||!MiniJsEntryProbe.targetsApplet(g_mini_appId)||miniEntryServices.containsKey(service))return;
        try {
            Object runtime=fieldObjectInHierarchy(service,"D");
            if(runtime==null)return;
            String[] info=parseMiniLaunchInfo(runtime.toString());
            if(info!=null&&MiniJsEntryProbe.targetsApplet(info[0])) {
                miniEntryServices.put(service,Boolean.TRUE);
                MiniJsEntryProbe.targetRuntime(info[0],service,false);
                MiniJsEntryProbe.targetRuntime(info[0],runtime,false);
            }
        }catch(Throwable ignored){}
    }

    public Method backupAppBrandRuntimeM0;
    public Object hookAppBrandRuntimeM0(Object[] args) {
        // Arity-safe original call: the hooked method may take 1 param (AppBrandInitConfig)
        // or the legacy 2 params, so invoke with whatever args were passed.
        if (backupAppBrandRuntimeM0 != null) {
            try {
                Object[] reflArgs = java.util.Arrays.copyOfRange(args, 1, args.length);
                backupAppBrandRuntimeM0.invoke(args[0], reflArgs);
            } catch (Exception e) {
                Log.e(TAG, "backup AppBrandRuntime invoke failed: " + e);
            }
        }
        boolean rootObserved=observeOwnedRuntime(args);
        if (g_mini_launch_full) return null;
        try {
            // One-shot: dump the param objects so the appId/icon field layout is visible
            // in logcat if extraction ever regresses on a new WeChat version.
            if (!g_mini_launch_dumped) {
                g_mini_launch_dumped = true;
                for (int i = 1; i < args.length; i++) {
                    dumpObjectFields("mini_launch_arg[" + i + "]", args[i]);
                }
            }
            // Capture the build number eagerly here. QualitySession sits at arg[1].h2 (depth 1)
            // and is always populated at launch, unlike the icon (loads later) or the jsapi
            // container path (where QualitySession isn't always reachable). Cache to g_mini_ver
            // so the full send carries the version regardless of which path/timing wins.
            if (g_mini_ver.isEmpty()) {
                for (Object a : args) {
                    if (a == null) continue;
                    String v = findMiniVersion(a);
                    if (!v.isEmpty()) { g_mini_ver = v; break; }
                }
            }
            // Pass 1: toString() patterns over every arg. Pattern A (runtime) → appId+brand
            // partial; Pattern B (config) → also iconUrl.
            for (Object a : args) {
                if (g_mini_launch_full) break;
                if (a == null) continue;
                String[] info = parseMiniLaunchInfo(a.toString());
                if (info != null) sendMiniLaunch(info[0], info[1], info[2], info[3], info[4], true);
            }
            // Pass 2: find the iconUrl that sits on the SAME object as the target appId
            // (the config holds d=appId / f=iconUrl together). Anchored to the appId locked
            // by Pass 1 / the partial send so a host component cannot mix appIds and icons.
            for (Object a : args) {
                if (g_mini_launch_full) break;
                if (a == null) continue;
                String[] hit = findMiniIcon(a, g_mini_appId.isEmpty() ? null : g_mini_appId);
                if (hit != null) sendMiniLaunch(hit[0], "", hit[1], "", findMiniVersion(a), true);
            }
        } catch (Exception e) {
            Log.w(TAG, "hookAppBrandRuntimeM0 failed: " + e);
        }
        if(!rootObserved)observeOwnedRuntime(args);
        return null;
    }

    // Called by C++ LSPlant after it hooks jsapi_g.q0.
    // args = {thiz, String apiName, String data, String callbackId, int, boolean, c0, int}
    // Set to true after the first hookJsapiQ0 field dump so we only log once.
    private volatile boolean g_jsapi_fields_dumped = false;
    private volatile boolean g_runtime_fields_dumped = false;

    // A task target is not the identity of every caller in an appbrand process.
    // Resolve the actual service runtime for each invocation, before dispatch can
    // switch the foreground applet. Never use the navigation destination as source.
    static String miniBridgeAppId(Object service) {
        try {
            Object runtime=fieldObjectInHierarchy(service,"D");
            String[] info=runtime==null?null:parseMiniLaunchInfo(runtime.toString());
            return info!=null&&info[0].matches("wx[a-f0-9]{16}")?info[0]:"";
        } catch(Throwable ignored) { return ""; }
    }

    static String miniBridgeCallEvent(String sourceAppId,String api,String data,long at,MiniJsEntryProbe.Capture owner) {
        // Unknown or sibling callers fail closed; process-wide cached launch data
        // cannot establish attribution for an individual bridge call.
        if(!MiniJsEntryProbe.captureLive(owner)||!owner.appId.equals(sourceAppId))return null;
        return miniCallEvent(api,data,at,owner);
    }

    // Log invocation metadata before dispatch: authorization can outlive the
    // capture lease. Never wait for its UI/callback to record the actual call.
    private static void miniBridgeDispatch(String appId,Object runtime,String api,String data,long at,MiniJsEntryProbe.Capture owner) {
        String json=miniBridgeCallEvent(appId,api,data,at,owner);
        if(json!=null&&!MiniJsEntryProbe.routeBridge(appId,runtime,api,data,at,json)) {
            Log.i(TAG,json);SocketChannel.send(json);
        }
    }

    private int miniBridgeDiagnosticCount;
    private String miniBridgeDiagnosticCapture="";
    private synchronized void miniBridgeDiagnostic(String source,String api,MiniJsEntryProbe.Capture owner) {
        if(!MiniJsEntryProbe.captureLive(owner))return;
        if(!owner.id.equals(miniBridgeDiagnosticCapture)){miniBridgeDiagnosticCapture=owner.id;miniBridgeDiagnosticCount=0;}
        // Bounded, argument-free metadata also exposes unknown bridge names.
        if(miniBridgeDiagnosticCount++>=64&&!api.toLowerCase(java.util.Locale.ROOT).contains("phone"))return;
        if(!api.matches("[A-Za-z0-9_.]{1,96}"))return;
        Log.i(TAG,"mini_bridge_entry: api="+api+" attributed="+owner.appId.equals(source));
    }

    public Method backupJsapiQ0;
    public Object hookJsapiQ0(Object[] args) {
        long bridgeTime = System.currentTimeMillis();
        MiniJsEntryProbe.Capture bridgeOwner=MiniJsEntryProbe.capture();
        String bridgeAppId=miniBridgeAppId(args.length>0?args[0]:null);
        try { traceReadProbe(args); }
        catch (RuntimeException ignored) { Log.w(TAG, "mini_read_probe: diagnostic unavailable"); }
        try {
            String api=args[1]==null?"":args[1].toString();
            miniBridgeDiagnostic(bridgeAppId,api,bridgeOwner);
            if(backupJsapiQ0!=null)miniBridgeDispatch(bridgeAppId,args.length>6?args[6]:null,
                    api,args[2]==null?"":args[2].toString(),bridgeTime,bridgeOwner);
        } catch(Throwable ignored) { Log.w(TAG,"mini_bridge_entry: observation unavailable"); }
        Object result = null;
        if (backupJsapiQ0 != null)
            result = safeInvokeObject(backupJsapiQ0, args[0], args[1], args[2],
                                       args[3], args[4], args[5], args[6], args[7]);
        // One-shot: dump all declared fields of the jsapi.m thiz object so we can
        // identify the path to AppBrandInitConfigWC (appId / brandName / iconUrl).
        if (!g_jsapi_fields_dumped && args[0] != null) {
            g_jsapi_fields_dumped = true;
            try {
                // Walk the full class hierarchy so inherited fields (in jsapi.m
                // superclasses) are also visible — service.c0 extends jsapi.m.
                StringBuilder sb = new StringBuilder("jsapi_thiz_fields: class=")
                        .append(args[0].getClass().getName());
                Class<?> cls = args[0].getClass();
                while (cls != null && !cls.equals(Object.class)) {
                    sb.append(" [").append(cls.getSimpleName()).append(": ");
                    for (java.lang.reflect.Field f : cls.getDeclaredFields()) {
                        f.setAccessible(true);
                        Object val = null;
                        try { val = f.get(args[0]); } catch (Exception ignored) {}
                        sb.append(f.getName()).append('(').append(f.getType().getSimpleName()).append(')');
                        if (val != null) sb.append('=').append(val.getClass().getName());
                        sb.append(' ');
                    }
                    sb.append(']');
                    cls = cls.getSuperclass();
                }
                Log.i(TAG, sb.toString());
            } catch (Exception e) {
                Log.w(TAG, "jsapi_thiz_fields dump failed: " + e);
            }
        }
        // Backup path A: extract appId+brandName from AppBrandRuntime instance
        // in jsapi thiz field "D" (class b9, declared type AppBrandRuntime).
        // Pattern A → partial send (no iconUrl).
        if (!g_mini_launch_sent && args[0] != null) {
            try {
                Object runtime = fieldObjectInHierarchy(args[0], "D");
                if (runtime != null) {
                    // One-shot: dump full field hierarchy of AppBrandRuntime (m6/WC)
                    // so we can see where iconUrl / config is stored.
                    if (!g_runtime_fields_dumped) {
                        g_runtime_fields_dumped = true;
                        dumpObjectFields("appbrand_runtime_fields", runtime);
                    }
                    String[] info = parseMiniLaunchInfo(runtime.toString());
                    if (info != null) {
                        sendMiniLaunch(info[0], info[1], info[2], info[3], info[4]);
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "jsapi mini_launch backup-D failed: " + e);
            }
        }
        // Backup path C: upgrade to full send (with iconUrl) by scanning all fields
        // of AppBrandRuntimeContainerWC (jsapi thiz field "C", class b9).
        // Iterates every field of the container looking for one whose toString()
        // matches Pattern B (contains "appId='wx"), which includes iconUrl.
        if (!g_mini_launch_full && args[0] != null) {
            try {
                Object container = fieldObjectInHierarchy(args[0], "C");
                if (container != null) {
                    String[] info = scanFieldsForMiniLaunch(container);
                    if (info != null) {
                        sendMiniLaunch(info[0], info[1], info[2], info[3], info[4]);
                    }
                    // Cohesive icon search anchored to the locked target appId — this is the
                    // path that fires for the target program, so it finds the program's own
                    // d=appId / f=iconUrl pair rather than a host component's.
                    if (!g_mini_launch_full) {
                        String[] hit = findMiniIcon(container, g_mini_appId.isEmpty() ? null : g_mini_appId);
                        if (hit != null) sendMiniLaunch(hit[0], "", hit[1], "", findMiniVersion(container));
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "jsapi mini_launch backup-C failed: " + e);
            }
        }
        try {
            String api  = args[1] != null ? args[1].toString() : "";
            String data = args[2] != null ? args[2].toString() : "";
            // Capture the base-library version (kernelVersion) — jsapi-only. If the full
            // mini_launch already went out without it, re-send the whole row once (backend
            // REPLACE INTO replaces every column, so a partial update would wipe the rest).
            if (g_mini_publiclib.isEmpty()) {
                String lib = extractPublicLib(data);
                if (!lib.isEmpty()) {
                    g_mini_publiclib = lib;
                    Log.i(TAG, "mini_publiclib: " + lib);
                    if (g_mini_launch_full && !g_mini_lib_resent && !g_mini_appId.isEmpty()) {
                        g_mini_lib_resent = true;
                        emitMiniLaunch(g_mini_appId, g_mini_brand, g_mini_icon, g_mini_ver,
                                "", g_mini_publiclib, "full+lib");
                    }
                }
            }
            // The invocation was emitted before the original dispatch, exactly once.
        } catch (Exception e) {
            Log.w(TAG, "hookJsapiQ0 failed: " + e);
        }
        observeOwnedService(args[0]);
        MiniJsEntryProbe.considerRuntime(bridgeAppId, args.length > 6 ? args[6] : null);
        return result;
    }

    // Called by C++ LSPlant for xf1.q.q (request initiation).
    // args = {thiz, l, int, JSONObject params, Map headers, ArrayList, n, String taskId, String apiName}
    public Method backupXf1QQ;
    // args = {thiz, ...params...}  param count varies by WeChat version (>=6)
    // taskId is args[args.length-2], apiName is args[args.length-1]
    public Object hookXf1QQ(Object[] args) {
        Object result = null;
        if (backupXf1QQ != null) {
            try {
                Object[] reflArgs = java.util.Arrays.copyOfRange(args, 1, args.length);
                result = backupXf1QQ.invoke(args[0], reflArgs);
            } catch (Exception e) { Log.e(TAG, "backup invoke object failed: " + e); }
        }
        try {
            int n = args.length;
            String apiName = n >= 2 && args[n-1] != null ? args[n-1].toString() : "";
            String taskId  = n >= 3 && args[n-2] != null ? args[n-2].toString() : "";
            // Always log: confirms hook fires + shows actual arg structure
            Log.i(TAG, "hookXf1QQ: args=" + n + " apiName=" + apiName + " taskId=" + taskId);
            if ("createRequestTask".equals(apiName) && !taskId.isEmpty()) {
                String params  = n >= 4 ? safeJson(args[3]) : "";
                String headers = n >= 5 ? safeJson(args[4]) : "";
                wxPendingRequests.put(taskId, new String[]{params, headers});
                String url = extractJsonField(params, "url");
                Log.i(TAG, "hookXf1QQ: pending taskId=" + taskId + " url=" + url);
            }
        } catch (Exception e) {
            Log.w(TAG, "hookXf1QQ failed: " + e);
        }
        return result;
    }

    // Called by C++ LSPlant for xf1.q.d (response callback).
    // args = {thiz, n, String status, Object body, int statusCode, JSONObject, String taskId, HttpURLConnection, Map reqHdrs, Map respHdrs}
    public Method backupXf1QD;
    public Object hookXf1QD(Object[] args) {
        if (backupXf1QD != null)
            safeInvokeObject(backupXf1QD, args[0], args[1], args[2],
                              args[3], args[4], args[5], args[6], args[7], args[8], args[9]);
        try {
            int n = args.length;
            String taskId = n > 6 && args[6] != null ? args[6].toString() : "";
            String[] req  = wxPendingRequests.remove(taskId);
            int code      = n > 4 && args[4] != null ? ((Number) args[4]).intValue() : -1;
            String body   = n > 3 && args[3] != null ? args[3].toString() : "";
            // Always log: confirms hook fires + shows whether pending matched
            Log.i(TAG, "hookXf1QD: args=" + n + " taskId=" + taskId
                    + " code=" + code + " bodyLen=" + body.length()
                    + " pendingMatch=" + (req != null));
            if (req != null) {
                String params  = req[0];
                // Extract url / method from params JSON
                String url    = extractJsonField(params, "url");
                String method = extractJsonField(params, "method");
                if (url.isEmpty()) url = extractJsonField(params, "host");

                String json = "{\"type\":\"network\""
                    + ",\"method\":\""     + jsonEscape(method.isEmpty() ? "GET" : method) + "\""
                    + ",\"url\":\""        + jsonEscape(url)   + "\""
                    + ",\"statusCode\":"   + code
                    + ",\"requestBody\":\"" + jsonEscape(extractJsonField(params, "data")) + "\""
                    + ",\"responseBody\":\"" + jsonEscape(body.length() > 4096 ? body.substring(0, 4096) : body) + "\""
                    + ",\"timestamp\":"    + System.currentTimeMillis()
                    + "}";
                Log.i(TAG, json);
                SocketChannel.send(json);
            }
        } catch (Exception e) {
            Log.w(TAG, "hookXf1QD failed: " + e);
        }
        return null;
    }

    // ---- Helpers for WeChat mini-program hooks ----

    // Dump the full declared-field hierarchy of obj to logcat under the given tag.
    // For each class level: prints every field name, declared type, and runtime value
    // (trimmed to 120 chars). Non-String/primitive object fields are also expanded
    // one level deeper so nested config objects are visible.
    private static void dumpObjectFields(String tag, Object obj) {
        if (obj == null) { Log.i(TAG, tag + ": null"); return; }
        StringBuilder sb = new StringBuilder(tag + ": class=" + obj.getClass().getName());
        Class<?> cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            sb.append(" [").append(cls.getSimpleName()).append(": ");
            for (java.lang.reflect.Field f : cls.getDeclaredFields()) {
                try {
                    f.setAccessible(true);
                    Object val = f.get(obj);
                    String typeName = f.getType().getSimpleName();
                    sb.append(f.getName()).append('(').append(typeName).append(')');
                    if (val == null) {
                        sb.append("=null ");
                        continue;
                    }
                    String valStr = val.toString();
                    if (valStr.length() > 120) valStr = valStr.substring(0, 120) + "…";
                    sb.append('=').append(valStr).append(' ');
                    // Expand one level for non-String object fields to see nested config
                    if (!(val instanceof String) && !(val instanceof Number)
                            && !(val instanceof Boolean) && !f.getType().isArray()
                            && !val.getClass().getName().startsWith("java.util")) {
                        sb.append("{");
                        Class<?> innerCls = val.getClass();
                        while (innerCls != null && !innerCls.equals(Object.class)) {
                            for (java.lang.reflect.Field fi : innerCls.getDeclaredFields()) {
                                try {
                                    fi.setAccessible(true);
                                    Object iv = fi.get(val);
                                    sb.append(fi.getName()).append('(')
                                      .append(fi.getType().getSimpleName()).append(')');
                                    if (iv != null) {
                                        String ivs = iv.toString();
                                        if (ivs.length() > 80) ivs = ivs.substring(0, 80) + "…";
                                        sb.append('=').append(ivs);
                                    }
                                    sb.append(' ');
                                } catch (Exception ignored) {}
                            }
                            innerCls = innerCls.getSuperclass();
                        }
                        sb.append("} ");
                    }
                } catch (Exception ignored) {}
            }
            sb.append(']');
            cls = cls.getSuperclass();
        }
        // Split into chunks ≤ 3000 chars to avoid logcat truncation
        String out = sb.toString();
        for (int i = 0; i < out.length(); i += 3000) {
            Log.i(TAG, out.substring(i, Math.min(i + 3000, out.length())));
        }
    }

    // Parse mini_launch fields from known WeChat toString() patterns.
    // Returns String[]{appId, brandName, iconUrl, username, version} or null if
    // no valid appId (starting with "wx") is found.
    //
    // Pattern A — AppBrandRuntimeWC.toString():
    //   "[AppBrandRuntimeWC::wxbc947d1871f66da8::德物流寄大件上门取件栗金::0::@hash]"
    //
    // Pattern B — Params.toString() containing AppBrandSysConfigLU:
    //   "Params{...appId='wxXXX'...brandName='...'...appIconUrl='http://...'...
    //    userName='gh_XXX'...pkgVersion=N...}"
    private static String[] parseMiniLaunchInfo(String s) {
        if (s == null || s.isEmpty()) return null;

        // Pattern A: [AppBrandRuntimeWC::appId::brandName::...]
        if (s.startsWith("[AppBrandRuntimeWC::")) {
            String inner = s.substring("[AppBrandRuntimeWC::".length());
            String[] parts = inner.split("::");
            if (parts.length >= 2 && parts[0].startsWith("wx")) {
                String appId = parts[0];
                String brand = parts[1];
                return new String[]{appId, brand, "", "", ""};
            }
        }

        // Pattern B: Params / config toString() containing appId='wx...'
        if (s.contains("appId='wx")) {
            String appId    = extractQuoted(s, "appId");
            String brand    = extractQuoted(s, "brandName");
            String icon     = extractQuoted(s, "appIconUrl");
            String username = extractQuoted(s, "userName");
            String ver      = extractUnquotedInt(s, "pkgVersion");
            if (appId.startsWith("wx")) {
                return new String[]{appId, brand, icon, username, ver};
            }
        }

        return null;
    }

    // Extract value of key='value' from a toString() string.
    private static String extractQuoted(String s, String key) {
        String needle = key + "='";
        int start = s.indexOf(needle);
        if (start < 0) return "";
        start += needle.length();
        int end = s.indexOf('\'', start);
        return end > start ? s.substring(start, end) : "";
    }

    // Extract integer value of key=N (no quotes) from a toString() string.
    private static String extractUnquotedInt(String s, String key) {
        String needle = key + "=";
        int start = s.indexOf(needle);
        if (start < 0) return "";
        start += needle.length();
        int end = start;
        while (end < s.length() && Character.isDigit(s.charAt(end))) end++;
        return end > start ? s.substring(start, end) : "";
    }

    // Send a mini_launch message with two-level dedup:
    //   - If icon is non-empty  → "full" send; skip any future call (g_mini_launch_full).
    //   - If icon is empty      → "partial" send; still allow a later full send to upgrade.
    //   - If already sent full  → skip always.
    //   - If already sent partial and this is also partial → skip (avoid spam).
    private void sendMiniLaunch(String appId, String brand, String icon, String username, String ver) {
        sendMiniLaunch(appId,brand,icon,username,ver,false);
    }

    private synchronized void sendMiniLaunch(String appId, String brand, String icon,
                                String username, String ver, boolean freshLaunch) {
        MiniJsEntryProbe.Capture bound=MiniJsEntryProbe.capture();
        if(bound!=null&&!MiniJsEntryProbe.claimLaunchedApplet(appId,freshLaunch))return;
        // Lock onto the first mini-program's appId; reject any send for a different
        // appId (a host/sibling component) so we never overwrite the target's slot or
        // pair one program's appId with another's icon.
        if (g_mini_appId.isEmpty() && !appId.isEmpty()) {
            g_mini_appId = appId;
            MiniJsEntryProbe.onLaunch(appId);
        }
        else if (!appId.isEmpty() && !g_mini_appId.isEmpty() && !appId.equals(g_mini_appId)) return;
        boolean hasFull = !icon.isEmpty();
        // Remember the brand from whichever path supplies it; backfill it onto an
        // icon-bearing send that arrived with an empty brand (value-scan path).
        if (!brand.isEmpty()) g_mini_brand = brand;
        else if (!g_mini_brand.isEmpty()) brand = g_mini_brand;
        // Build number is captured eagerly in the F0 hook (g_mini_ver, authoritative). A send
        // arriving with an empty ver (e.g. the jsapi path where QualitySession isn't reachable)
        // reuses it; a non-empty ver only seeds g_mini_ver when nothing was captured yet.
        if (g_mini_ver.isEmpty() && !ver.isEmpty()) g_mini_ver = ver;
        if (!g_mini_ver.isEmpty()) ver = g_mini_ver;
        if (g_mini_launch_full) return;           // already sent complete data
        if (g_mini_launch_sent && !hasFull) return; // already sent partial, this is also partial
        g_mini_launch_sent = true;
        if (hasFull) { g_mini_launch_full = true; g_mini_icon = icon; }
        emitMiniLaunch(appId, brand, icon, ver, username, g_mini_publiclib,
                hasFull ? "full" : "partial");
    }

    // Build + send one mini_launch line. publicLibVersion (base library) is only present in
    // jsapi payloads, not the launch config, so it may be empty here and filled in by a
    // later re-send from hookJsapiQ0 (using the cached appId/brand/icon/ver).
    private void emitMiniLaunch(String appId, String brand, String icon, String ver,
                                String username, String publiclib, String tag) {
        String json = "{\"type\":\"mini_launch\""
            + ",\"appId\":\""            + jsonEscape(appId)     + "\""
            + ",\"brandName\":\""        + jsonEscape(brand)     + "\""
            + ",\"appletBrandName\":\""  + jsonEscape(brand)     + "\""
            + ",\"iconUrl\":\""          + jsonEscape(icon)      + "\""
            + ",\"appletIconUrl\":\""    + jsonEscape(icon)      + "\""
            + ",\"appVersion\":\""       + jsonEscape(ver)       + "\""
            + ",\"appletVersion\":\""    + jsonEscape(ver)       + "\""
            + ",\"publicLibVersion\":\"" + jsonEscape(publiclib) + "\""
            + ",\"username\":\""         + jsonEscape(username)  + "\""
            + ",\"timestamp\":"          + System.currentTimeMillis()
            + "}";
        Log.i(TAG, "mini_launch(" + tag + "): " + json);
        SocketChannel.send(json);
    }

    // Return the Object value of the first field named fieldName found in obj's
    // class hierarchy. Returns null if not found or the field value is null.
    private static Object fieldObjectInHierarchy(Object obj, String fieldName) {
        if (obj == null) return null;
        Class<?> cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            try {
                java.lang.reflect.Field f = cls.getDeclaredField(fieldName);
                f.setAccessible(true);
                return f.get(obj);
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            } catch (Exception e) {
                return null;
            }
        }
        return null;
    }

    // Scan every declared field of obj (and its superclass chain) looking for one
    // whose toString() matches Pattern B (contains "appId='wx"). Returns the
    // parsed info array or null if nothing found.
    // Used for the AppBrandRuntimeContainerWC path (field "C") to find iconUrl.
    private static String[] scanFieldsForMiniLaunch(Object obj) {
        if (obj == null) return null;
        Class<?> cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            for (java.lang.reflect.Field f : cls.getDeclaredFields()) {
                try {
                    f.setAccessible(true);
                    Object val = f.get(obj);
                    if (val == null) continue;
                    String s = val.toString();
                    if (s.contains("appId='wx")) {
                        String[] info = parseMiniLaunchInfo(s);
                        if (info != null) return info;
                    }
                } catch (Exception ignored) {}
            }
            cls = cls.getSuperclass();
        }
        return null;
    }

    // Scan all String fields of obj and its superclass chain, matching by VALUE
    // pattern to extract mini_launch fields without knowing class or field names.
    // The hook fires on a WeChat thread, so obj.getClass() has the correct CL.
    //
    // Patterns:
    //   appId    — starts with "wx", length > 10
    //   iconUrl  — starts with "http://wx.qlogo.cn" or "https://wx.qlogo.cn"
    //   username — starts with "gh_"
    //   brandName — non-empty, does not start with any of the above
    //
    // Returns String[]{appId, brandName, iconUrl, username, ""} when appId found,
    // null otherwise.
    // Find {appId, iconUrl} that live on the SAME object. The mini-program config holds
    // d=appId and f=iconUrl together, so reading them off one object keeps them consistent
    // and never pairs a host component's appId with another program's icon. When
    // wantAppId != null, only an object whose appId equals it qualifies (anchors the icon
    // to the locked target mini-program).
    private static String[] findMiniIcon(Object obj, String wantAppId) {
        String[] hit = findMiniIconDeep(obj, wantAppId, 0,
                new java.util.IdentityHashMap<Object, Boolean>(), new int[]{0});
        if (hit != null) Log.i(TAG, "findMiniIcon: appId=" + hit[0] + " icon=" + hit[1]
                + " want=" + wantAppId);
        return hit;
    }

    // Mini-program icons live on wx.qlogo.cn (mmhead) OR mmbiz.qpic.cn (developer logo).
    // Match by host substring, not a single fixed prefix.
    private static boolean isWxImageUrl(String s) {
        return s.startsWith("http") && (s.contains("qlogo.cn") || s.contains("qpic.cn"));
    }

    // Depth-limited (≤4), cycle-guarded, field-budget-bounded recursive walk. Returns the
    // first object that carries BOTH a wx appId and a wx image URL among its OWN String
    // fields (so the pair is cohesive), recursing into nested non-framework objects.
    private static String[] findMiniIconDeep(Object obj, String wantAppId, int depth,
            java.util.IdentityHashMap<Object, Boolean> seen, int[] budget) {
        if (obj == null || depth > 4 || budget[0] > 6000) return null;
        if (seen.put(obj, Boolean.TRUE) != null) return null;
        // 1) cohesive check: does THIS object hold both appId and icon as String fields?
        String appId = null, icon = null;
        Class<?> cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            for (java.lang.reflect.Field f : cls.getDeclaredFields()) {
                if (++budget[0] > 6000) break;
                try {
                    f.setAccessible(true);
                    Object v = f.get(obj);
                    if (!(v instanceof String)) continue;
                    String s = (String) v;
                    if (appId == null && s.length() > 10 && s.startsWith("wx")
                            && !s.contains(" ") && !s.contains("/")) {
                        appId = s;
                    } else if (icon == null && isWxImageUrl(s)) {
                        icon = s;
                    }
                } catch (Exception ignored) {}
            }
            cls = cls.getSuperclass();
        }
        if (appId != null && icon != null
                && (wantAppId == null || wantAppId.equals(appId))) {
            return new String[]{appId, icon};
        }
        // 2) recurse into nested non-framework object fields
        cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            for (java.lang.reflect.Field f : cls.getDeclaredFields()) {
                try {
                    f.setAccessible(true);
                    Object v = f.get(obj);
                    if (v != null && !(v instanceof String) && !(v instanceof Number)
                            && !(v instanceof Boolean) && !v.getClass().isArray()
                            && !v.getClass().getName().startsWith("java.")
                            && !v.getClass().getName().startsWith("android.")) {
                        String[] r = findMiniIconDeep(v, wantAppId, depth + 1, seen, budget);
                        if (r != null) return r;
                    }
                } catch (Exception ignored) {}
            }
            cls = cls.getSuperclass();
        }
        return null;
    }

    // ── Option B: mini-program version (appVersion) ──────────────────────────────
    // This WeChat version no longer exposes the version on the AppBrandInitConfig
    // (AppBrandInitConfigLU field "J" is now a boolean), so detect-assistant's hardcoded
    // getField("J") fails here. The published version DOES appear deeper in the config
    // graph inside a WxaAttributes/package-info object as a semver String (e.g. e="6.7.31"
    // next to a package md5). Match it by value: an entire field value of the form X.Y.Z.

    // True when s is exactly X.Y.Z (optionally v-prefixed), 1-4 digit components — a
    // mini-program version. Three components excludes IPs (four) and arbitrary text.
    // The mini-program version reported as appVersion is the INTEGER build number (e.g. 546).
    // It lives on the launch config's QualitySession object (AppBrandInitConfigWC.h2):
    //   d(String)=hash=...&version=<wechat>&device=...  e(String)=appId
    //   f/g/h(int)=client-level constants (f=1, g=1000, h=1106 across programs)
    //   i(int)=this program's build number   m/o(long)  n(boolean)
    // "QualitySession" is a meaningful (un-obfuscated) class name, so we anchor on it rather
    // than on a deep {semver+md5} pin (that pin missed programs whose WxaAttributes wasn't
    // fully co-located/loaded at scan time). The build number is the obfuscated int field "i".
    // Called on the same arg whose icon was matched, so the QualitySession is the target's.
    private static String findMiniVersion(Object obj) {
        Object qs = findQualitySession(obj, 0,
                new java.util.IdentityHashMap<Object, Boolean>(), new int[]{0});
        if (qs != null) {
            try {
                java.lang.reflect.Field f = qs.getClass().getDeclaredField("i");
                f.setAccessible(true);
                Object v = f.get(qs);
                if (v instanceof Integer) {
                    int iv = (Integer) v;
                    if (iv > 0 && iv < 1000000) {
                        Log.i(TAG, "findMiniVersion: " + iv + " (QualitySession.i)");
                        return String.valueOf(iv);
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "QualitySession.i read failed: " + e);
            }
        }
        return "";
    }

    // Deep-search the launch config graph for the QualitySession object, identified by its
    // un-obfuscated simple class name. Returns the first one found within depth/budget limits.
    private static Object findQualitySession(Object obj, int depth,
            java.util.IdentityHashMap<Object, Boolean> seen, int[] budget) {
        if (obj == null || depth > 5 || budget[0] > 8000) return null;
        if (seen.put(obj, Boolean.TRUE) != null) return null;
        if (obj.getClass().getSimpleName().equals("QualitySession")) return obj;
        Class<?> cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            for (java.lang.reflect.Field f : cls.getDeclaredFields()) {
                if (++budget[0] > 8000) break;
                try {
                    f.setAccessible(true);
                    Object v = f.get(obj);
                    if (v != null && !(v instanceof String) && !(v instanceof Number)
                            && !(v instanceof Boolean) && !v.getClass().isArray()
                            && !v.getClass().getName().startsWith("java.")
                            && !v.getClass().getName().startsWith("android.")) {
                        Object r = findQualitySession(v, depth + 1, seen, budget);
                        if (r != null) return r;
                    }
                } catch (Exception ignored) {}
            }
            cls = cls.getSuperclass();
        }
        return null;
    }

    // Base-library version (kernelVersion) extractor. The base library version is NOT in
    // the launch config — only in jsapi payloads: operateRealtimeData's publicLibVersion,
    // private_getBackgroundFetchData's lib_version, getbyauthinfo's libVersion,
    // syncsecinfo's pub_version. Match the semver after any of those keys, tolerating JSON
    // escaping (\" ). Confirmed base library: the value is identical across different
    // mini-programs (3.15.3 for both 德邦/滴滴), i.e. WeChat's shared runtime library.
    private static final java.util.regex.Pattern LIB_VER_PATTERN =
        java.util.regex.Pattern.compile(
            "(?:publicLibVersion|lib_version|libVersion|pub_version)[\\\\\":\\s]+(\\d+\\.\\d+\\.\\d+)");
    private static String extractPublicLib(String data) {
        if (data == null || data.isEmpty()) return "";
        try {
            java.util.regex.Matcher m = LIB_VER_PATTERN.matcher(data);
            if (m.find()) return m.group(1);
        } catch (Exception ignored) {}
        return "";
    }

    // Search obj's class hierarchy (declared fields only per level) for a field
    // named fieldName and return its string value, or "" if not found / null.
    private static String fieldStrInHierarchy(Object obj, String fieldName) {
        if (obj == null) return "";
        Class<?> cls = obj.getClass();
        while (cls != null && !cls.equals(Object.class)) {
            try {
                java.lang.reflect.Field f = cls.getDeclaredField(fieldName);
                f.setAccessible(true);
                Object v = f.get(obj);
                return v != null ? v.toString() : "";
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            } catch (Exception e) {
                return "";
            }
        }
        return "";
    }

    private static String fieldStr(Class<?> cls, Object obj, String fieldName) {
        try {
            java.lang.reflect.Field f = cls.getDeclaredField(fieldName);
            f.setAccessible(true);
            Object v = f.get(obj);
            return v != null ? v.toString() : "";
        } catch (Exception e) { return ""; }
    }

    private static String safeJson(Object o) {
        if (o == null) return "";
        try {
            // Use Gson if available in the app's classloader
            Class<?> gsonCls = o.getClass().getClassLoader()
                .loadClass("com.google.gson.Gson");
            Object gson = gsonCls.newInstance();
            return (String) gsonCls.getMethod("toJson", Object.class).invoke(gson, o);
        } catch (Exception e) { return o.toString(); }
    }

    /** Naive JSON field extractor — works for flat string fields only. */
    private static String extractJsonField(String json, String key) {
        if (json == null || json.isEmpty()) return "";
        String search = "\"" + key + "\":\"";
        int start = json.indexOf(search);
        if (start < 0) return "";
        start += search.length();
        int end = json.indexOf("\"", start);
        if (end < 0) end = json.length();
        return json.substring(start, end);
    }
}
