(function install(runtimeId, grant, suppliedWx, suppliedCore) {
  'use strict';
  if(!grant||typeof grant.appId!=='string'||!/^wx[a-f0-9]{16}$/.test(grant.appId))return 'session-rejected';
  var target = grant.appId;
  var scopeSource='config';
  var w = (suppliedWx || (typeof wx !== 'undefined' ? wx : null));
  var core = suppliedCore || (typeof WeixinJSCore !== 'undefined' ? WeixinJSCore : null);
  var bridge = typeof WeixinJSBridge !== 'undefined' ? WeixinJSBridge : null;
  if (!w) {
    var mask = (typeof define === 'function' ? 1 : 0) | (typeof require === 'function' ? 2 : 0) |
      (typeof __wxConfig !== 'undefined' ? 4 : 0) | (core ? 8 : 0) | (bridge ? 16 : 0) |
      (typeof __wxAppCode__ !== 'undefined' ? 32 : 0);
    return 'no-wx:' + mask;
  }
  var appId = '';
  try {
    if (typeof __wxConfig !== 'undefined') {
      appId = __wxConfig.accountInfo && __wxConfig.accountInfo.appId || __wxConfig.appId || '';
    }
    if (appId !== target && typeof w.getAccountInfoSync === 'function') {
      var account = w.getAccountInfoSync();
      if (account && account.miniProgram && account.miniProgram.appId) {appId = account.miniProgram.appId;scopeSource='account-info';}
    }
  } catch (_) {}
  if (appId !== target) return 'scope-rejected:' + (appId ? 'other' : typeof w.getAccountInfoSync === 'function' ? 'unresolved' : 'missing');
  if(!grant||!Number.isSafeInteger(grant.epoch)||grant.epoch<1||!/^[a-f0-9]{32}$/.test(grant.id)||!Number.isFinite(grant.leaseMs)||grant.leaseMs<=0||grant.leaseMs>120000)return 'session-rejected';
  var root=globalThis,control=root.__peckerCapture_v1__;
  function monotonic(){return typeof performance!=='undefined'&&typeof performance.now==='function'?performance.now():Date.now();}
  if(control&&(grant.epoch<control.epoch||(grant.epoch===control.epoch&&(control.id!==grant.id||control.appId!==target||control.closed))))return 'session-stale';
  if(!control||grant.epoch>control.epoch){
    control={id:grant.id,appId:target,epoch:grant.epoch,until:0,deadline:0,objects:0,closed:false};
    try{Object.defineProperty(root,'__peckerCapture_v1__',{value:control,configurable:true})}catch(_){return 'session-unavailable'}
    if(root.__peckerJsEntryBuffer_v2__)root.__peckerJsEntryBuffer_v2__.events.length=0;
  }
  control.until=Date.now()+grant.leaseMs;control.deadline=monotonic()+grant.leaseMs;
  var stateKey='__peckerJsEntryPrototype_v1__',state=w[stateKey];
  if(!state){
    state={sequence:0,installed:{}};
    try{Object.defineProperty(w,stateKey,{value:state,configurable:true})}catch(_){return 'state-unavailable'}
  }
  if(state.session!==control.id||state.epoch!==control.epoch){
    state.appId=target;state.session=control.id;state.epoch=control.epoch;state.sequence=0;state.segment=0;state.transportCheck=false;
    state.base=runtimeId+'-'+control.epoch.toString(36)+'g'+(++control.objects).toString(36);
    state.context=state.base+'s0';
  }
  state.until=control.until;
  var buffer=root.__peckerJsEntryBuffer_v2__;
  if(!buffer){buffer={events:[],dropped:0};try{Object.defineProperty(root,'__peckerJsEntryBuffer_v2__',{value:buffer,configurable:true})}catch(_){return 'buffer-unavailable'}}
  function emit(event) {
    event.transport='eval-queue';event.scope=scopeSource;event.session=state.session;event.epoch=state.epoch;
    if(buffer.events.length>=512){buffer.dropped++;return;}
    buffer.events.push(Object.assign({},event));
  }
  if (!state.transportCheck) {
    state.transportCheck = true;
    emit({v: 1, appId: target, runtime: runtimeId, context: state.context, id: 0, api: 'getDeviceInfo', phase: 'control'});
  }
  function monitor(api, original, fixture) {
    if (original.__peckerJsEntryState__ === state) return original;
    function monitored() {
      var live=root.__peckerCapture_v1__;
      if(!live||live.closed||live.id!==state.session||live.appId!==state.appId||live.epoch!==state.epoch||monotonic()>=live.deadline)return original.apply(this,arguments);
      if(state.sequence>=2000){state.segment++;state.sequence=0;state.context=state.base+'s'+state.segment.toString(36);}
      var id = ++state.sequence;
      var event = {v: 1, appId: state.appId, runtime: runtimeId, context: state.context, id: id, api: api, at: Date.now(), phase: 'enter'};
      // Read only a plain, allowlisted scope field; never invoke an app getter.
      if (api === 'authorize' || api === 'authorizeForMiniProgram') {
        try {
          var option = arguments[0], field = option && Object.getOwnPropertyDescriptor(option, 'scope');
          if (field && typeof field.value === 'string' && /^scope\.(record|camera|userLocation|userLocationBackground|address|userInfo|werun|userFuzzyLocation|invoice|invoiceTitle|writePhotosAlbum)$/.test(field.value)) event.authScope = field.value;
        } catch (_) {}
      }
      if (fixture) event.origin = 'probe-runner';
      emit(event);
      try { return original.apply(this, arguments); }
      finally { event.phase = 'leave'; emit(event); }
    }
    Object.defineProperty(monitored, '__peckerJsEntryState__', {value: state});
    return monitored;
  }
  // Observe public API calls without consulting an app-owned test harness.
  // Preserve receivers, arguments and return identity; never serialize them.
  var baseApis = ['getDeviceInfo', 'getNetworkType', 'getPrivacySetting'];
  var locationListenerApis = ['onBluetoothDeviceFound','onLocationChange','startLocationUpdate'];
  var accountApis = ['authorize','authorizeForMiniProgram','getUserProfile','getWeRunData'];
  var backgroundApis = ['startLocationUpdateBackground'];
  var groupApis = ['getChatToolInfo','getGroupEnterInfo'];
  var publicApis = baseApis.concat(['getSystemInfoSync','getSystemInfo','getRendererUserAgent','createVKSession'], locationListenerApis, accountApis, backgroundApis, groupApis);
  var fileApis = ['readFile','readFileSync','copyFile','copyFileSync'];
  function wrap(owner, api) {
    if (!owner || (typeof owner !== 'object' && typeof owner !== 'function')) return false;
    var original;
    try { original = owner[api]; } catch (_) { return false; }
    if (typeof original !== 'function') return false;
    if (original.__peckerJsEntryState__ === state) return true;
    var descriptor = Object.getOwnPropertyDescriptor(owner, api);
    if (!descriptor) {
      var parent = Object.getPrototypeOf(owner), inherited;
      while (parent && !inherited) { inherited = Object.getOwnPropertyDescriptor(parent, api); parent = Object.getPrototypeOf(parent); }
      descriptor = {value: original, configurable: true, writable: true, enumerable: inherited ? inherited.enumerable : true};
    }
    if ((!descriptor.configurable && !descriptor.writable) || (descriptor.get && !descriptor.configurable)) return false;
    try {
      if (descriptor.get) {
        var getter = descriptor.get, cache = new WeakMap();
        Object.defineProperty(owner, api, {get: function () {
          var value = getter.call(this);
          if (typeof value !== 'function') return value;
          var wrapped = cache.get(value);
          if (!wrapped) { wrapped = monitor(api, value); cache.set(value, wrapped); }
          return wrapped;
        }, set: descriptor.set, enumerable: descriptor.enumerable, configurable: descriptor.configurable});
      } else Object.defineProperty(owner, api, {value: monitor(api, original), writable: descriptor.writable, enumerable: descriptor.enumerable, configurable: descriptor.configurable});
      return typeof owner[api] === 'function' && owner[api].__peckerJsEntryState__ === state;
    } catch (_) { return false; }
  }
  // WeChat also exposes a reduced internal wx facade. Account entry capture
  // belongs to the full public service wx object; keep the reduced bridge native.
  var fullPublicWx = baseApis.every(function(api){ return typeof w[api] === 'function'; });
  publicApis.forEach(function (api) {
    if ((accountApis.indexOf(api) >= 0 || backgroundApis.indexOf(api) >= 0 || groupApis.indexOf(api) >= 0) && !fullPublicWx) return;
    if (wrap(w, api)) state.installed[api] = true;
  });
  // Do not invoke the factory during installation. Decorate the exact object
  // returned by a caller, including fresh managers and inherited SDK methods.
  function decorateManager(manager) {
    fileApis.forEach(function (api) { try { if (wrap(manager, api)) state.installed[api] = true; } catch (_) {} });
    return manager;
  }
  try {
    var factory = w.getFileSystemManager;
    if (typeof factory === 'function' && factory.__peckerFsFactoryState__ !== state) {
      var fd = Object.getOwnPropertyDescriptor(w,'getFileSystemManager');
      if (!fd) fd = {value:factory,configurable:true,writable:true,enumerable:true};
      function wrapFactory(original) {
        var result = function () { return decorateManager(original.apply(this,arguments)); };
        Object.defineProperty(result,'__peckerFsFactoryState__',{value:state});
        return result;
      }
      if ((fd.configurable || fd.writable) && (!fd.get || fd.configurable)) {
        if (fd.get) {
          var fg=fd.get, fc=new WeakMap();
          Object.defineProperty(w,'getFileSystemManager',{get:function(){
            var fn=fg.call(this);if(typeof fn!=='function')return fn;
            var cached=fc.get(fn);if(!cached){cached=wrapFactory(fn);fc.set(fn,cached);}return cached;
          },set:fd.set,enumerable:fd.enumerable,configurable:fd.configurable});
        } else Object.defineProperty(w,'getFileSystemManager',{value:wrapFactory(factory),writable:fd.writable,enumerable:fd.enumerable,configurable:fd.configurable});
      }
    }
  } catch (_) {}
  var apis = baseApis;
  var count = 0, coverage = 0;
  apis.forEach(function (api, index) {
    var fn = w[api];
    if (typeof fn === 'function' && fn.__peckerJsEntryState__ === state) {
      count++; coverage |= (1 << index);
    }
  });
  // Keep existing protocol coverage bits stable when adding public APIs.
  publicApis.slice(3,7).concat(fileApis,locationListenerApis,accountApis,backgroundApis,groupApis).forEach(function(api,index){
    if (state.installed[api]) coverage |= (1 << (index+3));
  });
  var status='ready:' + count + (count === 3 ? '' : ';flags:' + apis.map(function (api) { var d = Object.getOwnPropertyDescriptor(w, api); return d ? [d.configurable ? 1 : 0, d.writable ? 1 : 0, d.get ? 1 : 0, Object.prototype.hasOwnProperty.call(d, 'value') ? 1 : 0].join('') : 'none'; }).join(','));
  return JSON.stringify({status:status,coverage:coverage,events:buffer.events.splice(0,64),dropped:buffer.dropped});
})(__RUNTIME_ID__, __CAPTURE_GRANT__)
