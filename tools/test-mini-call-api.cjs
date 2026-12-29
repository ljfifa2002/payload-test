const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

const sdk = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
assert.ok(sdk, 'Set ANDROID_HOME or ANDROID_SDK_ROOT to the installed Android SDK');
const jar = path.join(sdk, 'platforms', 'android-35', 'android.jar');
const source = path.resolve(__dirname, '../app/src/main/java');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-call-event-'));
const asyncFile = 'wxfile://usr/pecker-probe-read-1798033473526-1.txt';
const syncFile = 'wxfile://usr/pecker-probe-fixture.txt';
const cases = [
  ['readFile', {filePath: asyncFile, encoding: 'utf8'}],
  ['readFileSync', {filePath: syncFile, encoding: 'utf8'}],
  ['setClipboardData', {data: '返回成功\n"readFile": ' + asyncFile}],
  ['getStorageSync', {key: 'fixture'}],
];
try {
  const probe = path.join(dir, 'EventProbe.java');
  fs.writeFileSync(probe, `package com.pecker.payload;
public class EventProbe {
    public static void main(String[] args) {
        HookerBridge bridge = new HookerBridge();
        String pkg = "/assets/pecker-read-control.json";
        String usr = "wxfile://usr/pecker-probe-read-1798116045221-1.json";
        assert bridge.readProbeLine("readFile", usr, 1) == null;
        assert bridge.readProbeLine("setClipboardData", pkg, 2) == null;
        assert bridge.readProbeLine("readFile", pkg, 10).equals("mini_read_probe: api=readFile fixture=package");
        assert bridge.readProbeLine("getStorageSync", "", 11).endsWith("api=getStorageSync fixture=none");
        assert bridge.readProbeLine("alternateApi", usr, 12).endsWith("api=alternateApi fixture=user:1798116045221-1");
        assert bridge.readProbeLine("readFile", usr + ".bak", 13).endsWith("fixture=none");
        assert bridge.readProbeLine("private/path", "/private/path", 14).endsWith("api=<unknown> fixture=none");
        assert bridge.readProbeLine("readFile", pkg, 60009) != null;
        assert bridge.readProbeLine("readFile", pkg, 60010) == null;
        for (int i = 0; i < args.length; i += 2) {
            System.out.println(HookerBridge.miniCallEvent(args[i], args[i + 1]));
        }
    }
}`);
  // Desktop android.jar methods are stubs; provide clocks/identity for capture metadata.
  const androidDir=path.join(dir,'android','os');fs.mkdirSync(androidDir,{recursive:true});
  const stubs={Process:'public static int myPid(){return 123;}',SystemClock:'public static long elapsedRealtime(){return 1000L;}'};
  const stubFiles=Object.entries(stubs).map(([name,body])=>{const f=path.join(androidDir,name+'.java');fs.writeFileSync(f,'package android.os;public class '+name+'{'+body+'}');return f;});
  const logDir=path.join(dir,'android','util');fs.mkdirSync(logDir,{recursive:true});
  const logFile=path.join(logDir,'Log.java');
  fs.writeFileSync(logFile,'package android.util;public class Log{'+['i','d','v','w','e'].map(n=>'public static int '+n+'(String t,String s){return 0;}public static int '+n+'(String t,String s,Throwable e){return 0;}').join('')+'}');stubFiles.push(logFile);
  execFileSync('javac', ['--release', '11', '-encoding', 'UTF-8', '-cp', jar, '-sourcepath', source, '-d', dir, probe, ...stubFiles], {stdio: 'inherit'});
  const output = execFileSync('java', ['-ea', '-Dfile.encoding=UTF-8', '-cp', [dir, jar].join(path.delimiter), 'com.pecker.payload.EventProbe', ...cases.flatMap(([api, data]) => [api, JSON.stringify(data).replace(/[^\x00-\x7f]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"))])], {encoding: 'utf8'});
  const events = output.trim().split(/\r?\n/).map(line => JSON.parse(line));
  assert.equal(events.length, cases.length);
  const reads = [];
  for (const [i, [api, expected]] of cases.entries()) {
    const event = events[i];
    if (api === 'getStorageSync') { assert.equal(event, null, 'blacklisted API must not emit'); continue; }
    assert.equal(event.type, 'mini_call_api');
    assert.equal(event.api, api);
    assert.equal(event.method, api);
    assert.ok(Number.isSafeInteger(event.timestamp) && event.timestamp > 0);
    assert.equal(typeof event.data, 'string');
    const data = JSON.parse(event.data);
    if(api==='setClipboardData'){assert.deepEqual(data,{argumentContent:'omitted'});assert(!event.data.includes('readFile'));assert(!event.data.includes(asyncFile));}else assert.deepEqual(data, expected);
    if (['readFile', 'readFileSync'].includes(event.method) && data.filePath) reads.push([event.method, data.filePath]);
  }
  assert.deepEqual(reads, [['readFile', asyncFile], ['readFileSync', syncFile]]);
  console.log('PASS: one-minute probe gate, safe fixture labels and expiry; async/sync read events, clipboard and blacklist unchanged.');
} finally {
  fs.rmSync(dir, {recursive: true, force: true});
}
