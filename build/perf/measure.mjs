// Actual production frontend and engine, not mock data. Linux worker only.
import {readFileSync,writeFileSync,mkdirSync,mkdtempSync,readdirSync,statSync,openSync,closeSync} from 'node:fs';
import {spawn,execFileSync} from 'node:child_process';
import {gzipSync} from 'node:zlib';
import os from 'node:os';
const {chromium}=await import(process.env.PLAYWRIGHT_MODULE);
const {PERF_SOURCE:S,PERF_OUTPUT:O,PERF_WORK:W,XRAY_BIN:X}=process.env;
const dur=Number(process.env.PERF_SECONDS||60), base='http://127.0.0.1:18090';
if(!Number.isFinite(dur)||dur<60)throw Error('PERF_SECONDS must be at least 60 for comparable measurements');
const delay=ms=>new Promise(r=>setTimeout(r,ms)), median=a=>[...a].sort((a,b)=>a-b)[Math.floor(a.length/2)];
const cmd=(c,args=[])=>execFileSync(c,args,{encoding:'utf8'}).trim();
const readOptional=p=>{try{return readFileSync(p,'utf8').trim();}catch{return 'not exposed';}};
mkdirSync(W,{recursive:true});
let children=[],browser,app,context,page,lab;
const launch=(exe,args,env,log)=>{let f=openSync(`${W}/${log}`,'w');let p=spawn(exe,args,{env:{...process.env,...env},stdio:['ignore',f,f]});closeSync(f);children.push(p);return p;};
const stop=async p=>{if(p&&!p.exitCode){p.kill('SIGTERM');await Promise.race([new Promise(r=>p.once('exit',r)),delay(5000)]);if(p.exitCode===null)p.kill('SIGKILL');}};
async function until(fn,timeout=60000){let t=Date.now();for(;;){try{let v=await fn();if(v)return v;}catch{}if(Date.now()-t>timeout)throw Error('timeout');await delay(20);}}
const call=async(method,...args)=>page.evaluate(async({method,args})=>{
  const r=await fetch('/wails/runtime',{method:'POST',headers:{'Content-Type':'application/json','x-wails-client-id':'perf-harness'},body:JSON.stringify({object:0,method:0,args:{'call-id':crypto.randomUUID(),methodName:`luch/internal/app.App.${method}`,args}})});
  if(!r.ok)throw Error(await r.text());const t=await r.text();return t?JSON.parse(t):null;
},{method,args});
// /proc CPU% is one logical CPU=100%, not divided by the four machine CPUs.
const hz=Number(cmd('getconf',['CLK_TCK'])), pageSize=Number(cmd('getconf',['PAGESIZE']));
function proc(){
 let map=new Map();
 for(const n of readdirSync('/proc'))if(/^\d+$/.test(n))try{
  let s=readFileSync(`/proc/${n}/stat`,'utf8'),end=s.lastIndexOf(')'),f=s.slice(end+2).split(' ');
  map.set(+n,{pid:+n,name:s.slice(s.indexOf('(')+1,end),ppid:+f[1],ticks:+f[11]+ +f[12],rss:+f[21]*pageSize});
 }catch{}
 return map;
}
function group(map,root,kind){
 let ids=new Set([root]);for(let i=0;i<10;i++)for(const p of map.values())if(ids.has(p.ppid))ids.add(p.pid);
 return [...map.values()].filter(p=>ids.has(p.pid)&&(kind==='ui'||(kind==='core'?p.pid!==root&&/xray|sing-box/.test(p.name):p.pid===root)));
}
async function sample(seconds,load=false,trace=false){
 let samples=[],start=performance.now(),prev=proc(),then=start;
 let profile;
 let countsBefore;
 const phase=load?'load':connected?'connected-idle':'disconnected-idle';
 if(process.env.PERF_PROFILE){
  countsBefore=await (await fetch('http://127.0.0.1:16069/perf/counts')).json();
  writeFileSync(`${W}/${phase}-alloc-before.pb`,Buffer.from(await (await fetch('http://127.0.0.1:16069/perf/allocs')).arrayBuffer()));
  profile=fetch(`http://127.0.0.1:16069/debug/pprof/profile?seconds=${Math.floor(seconds)}`).then(r=>r.arrayBuffer());
 }
 let req0=requests.length,event0=events.length;
 await page.evaluate(()=>{window.perfMutations=0;window.perfLong=[];window.perfObserver=new MutationObserver(x=>window.perfMutations+=x.length);window.perfObserver.observe(document.querySelector('.main'),{subtree:true,childList:true,characterData:true,attributes:true});window.perfLongObserver=new PerformanceObserver(x=>window.perfLong.push(...x.getEntries().map(e=>({start:e.startTime,duration:e.duration}))));window.perfLongObserver.observe({type:'longtask',buffered:false});});
 let cdp,chunks=[];
 if(trace&&process.env.PERF_PROFILE){cdp=await context.newCDPSession(page);cdp.on('Tracing.dataCollected',x=>chunks.push(...x.value));await cdp.send('Tracing.start',{categories:'devtools.timeline,v8,blink.user_timing,disabled-by-default-devtools.timeline',transferMode:'ReportEvents'});}
 let loader=load?spawn(`${W}/bin/load`,['-proxy',proxy,'-seconds',String(seconds),'-bytes','500000000']):null,loadOutput='';
 if(loader)loader.stdout.on('data',d=>loadOutput+=d);
 let loadDone=loader?new Promise((resolve,reject)=>{loader.on('error',reject);loader.on('exit',c=>c===0?resolve():reject(Error(`load exit ${c}`)));}):Promise.resolve();
 while(performance.now()-start<seconds*1000){
  await delay(1000);let now=performance.now(),m=proc(),row={seconds:(now-start)/1000};
  for(const [name,root,kind] of [['app',app.pid,'app'],['cores',app.pid,'core'],['ui',browserPID,'ui']]){
   let ps=group(m,root,kind),ticks=ps.reduce((a,p)=>a+Math.max(0,p.ticks-(prev.get(p.pid)?.ticks??p.ticks)),0);
   row[name]={rss_bytes:ps.reduce((a,p)=>a+p.rss,0),cpu_percent:ticks/hz/((now-then)/1000)*100,pids:ps.map(p=>p.pid)};
  }
  samples.push(row);prev=m;then=now;
 }
 await loadDone;
 if(profile){
  writeFileSync(`${W}/${phase}-cpu.pb`,Buffer.from(await profile));
  writeFileSync(`${W}/${phase}-alloc-after.pb`,Buffer.from(await (await fetch('http://127.0.0.1:16069/perf/allocs')).arrayBuffer()));
 }
 let ui=await page.evaluate(()=>{window.perfObserver.disconnect();window.perfLongObserver.disconnect();return {mutation_records:window.perfMutations,long_tasks:window.perfLong,active_animations:document.getAnimations().map(a=>({playState:a.playState,name:a.animationName,target:a.effect?.target?.className})),filters:[...document.querySelectorAll('*')].filter(e=>{let s=getComputedStyle(e);return s.filter!=='none'||s.backdropFilter!=='none';}).map(e=>({tag:e.tagName,class:e.className,filter:getComputedStyle(e).filter,backdrop:getComputedStyle(e).backdropFilter}))};});
 let secondsActual=(performance.now()-start)/1000;
 if(cdp){let done=new Promise(r=>cdp.once('Tracing.tracingComplete',r));await cdp.send('Tracing.end');await done;writeFileSync(`${W}/${load?'load':connected?'connected-idle':'disconnected-idle'}.trace.json`,JSON.stringify({traceEvents:chunks}));await cdp.detach();}
 let summary={seconds:secondsActual,samples,ui_observations:ui,requests:requests.slice(req0),events:events.slice(event0)};
 if(countsBefore){
  const after=await (await fetch('http://127.0.0.1:16069/perf/counts')).json();
  summary.engine_calls=Object.fromEntries(Object.entries(after).map(([k,v])=>[k,v-(countsBefore[k]||0)]));
 }
 for(const k of ['app','cores','ui'])summary[k]={rss_mean_bytes:samples.reduce((a,s)=>a+s[k].rss_bytes,0)/samples.length,rss_peak_bytes:Math.max(...samples.map(s=>s[k].rss_bytes)),cpu_mean_percent:samples.reduce((a,s)=>a+s[k].cpu_percent,0)/samples.length};
 if(load)summary.download=JSON.parse(loadOutput);
 return summary;
}
let requests=[],events=[],browserPID,proxy,connected=false;
const result={schema:1,method:'luch-perf-v1',measured_at:new Date().toISOString(),conditions:{mode:'Wails production server + Playwright headless Chromium; no native window',cold:'fresh app process + fresh Chromium context, empty app data; OS filesystem/page cache NOT flushed; browser already running',startup_marker:'first presentation opportunity after visible .main child and fonts.ready; double requestAnimationFrame; raw FCP also recorded',CPU:'Linux /proc/stat delta; 100% = one logical CPU; UI sums browser and all descendants; RSS sums and may double-count shared memory',network:'all local lab; A Reality Vision explicitly selected from imported three-server lab subscription; open random local HTTP proxy test override; no foreign servers',load:'sequential persistent HTTP downloads of 4 MiB via local proxy to lab redirect; >=500 decimal MB; phase duration >=60s',monitor:'production defaults (no accelerated monitor env)',units:'MB=1000000 bytes; RSS bytes; millisecond latency'},machine:{cpu:os.cpus()[0].model,logical_cpus:os.cpus().length,RAM_bytes:os.totalmem(),kernel:os.release(),arch:os.arch(),go:cmd('go',['version']),node:process.version,xray:cmd(X,['version']).split('\n')[0],lscpu:cmd('lscpu'),cgroup_cpu:readOptional('/sys/fs/cgroup/cpu.max'),cgroup_memory:readOptional('/sys/fs/cgroup/memory.max')},startup:[],connect:[]};
try{
 lab=launch(`${W}/bin/lab`,['-xray',X,'-control','127.0.0.1:17999'],{},'lab.log');
 const info=await until(async()=>{let r=await fetch('http://127.0.0.1:17999/info');return r.json();});
 browser=await chromium.launch({headless:true});
 result.machine.chromium=browser.version();
 browserPID=[...proc().values()].find(p=>p.ppid===process.pid&&/chrome/.test(p.name))?.pid;
 if(!browserPID)throw Error('Chromium PID not found');
 async function start(i){
  const reqBegin=requests.length,requestRows=new WeakMap();
  context=await browser.newContext({viewport:{width:944,height:600},deviceScaleFactor:1,locale:'ru-RU',colorScheme:'light'});
  page=await context.newPage();
  page.on('request',r=>{if(r.url().includes('/wails/runtime')){try{let b=JSON.parse(r.postData());let row={at:Date.now(),method:b.args?.methodName||`object-${b.object}`};requests.push(row);requestRows.set(r,row);}catch{}}});
  page.on('requestfinished',r=>{let row=requestRows.get(r);if(row)row.duration_ms=r.timing().responseEnd;});
  page.on('websocket',ws=>ws.on('framereceived',f=>{try{let j=JSON.parse(String(f.payload));events.push({at:Date.now(),name:j.name||j.type||'',data:j.data});}catch{}}));
  const t=Date.now();
  app=launch(process.env.PERF_APP_BIN||`${W}/bin/luch`,[],{WAILS_SERVER_HOST:'127.0.0.1',WAILS_SERVER_PORT:'18090',LUCH_DATA_DIR:mkdtempSync(`${W}/data-${i}-`),LUCH_LOCAL_PROXY_NOAUTH:'1',LUCH_PROBE_URL:info.probeURL,PERF_TRACE_DIR:W},`app-${i}.log`);
  await until(async()=>{let r=await fetch(base);return r.ok;});
  await page.goto(base);
  await page.waitForFunction(()=>document.querySelector('.main')?.children.length>0);
  const paint=await page.evaluate(async()=>{await document.fonts.ready;await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));return {ready_epoch:performance.timeOrigin+performance.now(),paint:performance.getEntriesByType('paint').map(p=>({name:p.name,epoch:performance.timeOrigin+p.startTime}))};});
  return {ms:paint.ready_epoch-t,process_start_epoch:t,...paint,rpc:requests.slice(reqBegin)};
 }
 for(let i=0;i<5;i++){
  result.startup.push(await start(i));
  if(i<4){await stop(app);await context.close();}
 }
 result.startup_median_ms=median(result.startup.map(s=>s.ms));
 if(process.env.PERF_PROFILE)await fetch('http://127.0.0.1:16069/perf/stopstartup');
 result.disconnected_idle=await sample(dur,false,true);
 await call('AddSubscription',info.sub);
 const servers=await call('ListServers',''),server=servers.find(s=>s.name.includes('(A)'));
 if(!server)throw Error('lab server A missing');
 for(let i=0;i<5;i++){
  if(i)await call('Disconnect');
  const t=performance.now();await call('Connect',server.id);
  let s=await call('GetStatus');if(s.state!=='on')throw Error(`Connect returned ${s.state}`);
  result.connect.push(performance.now()-t);
 }
 connected=true;
 result.connect_median_ms=median(result.connect);
 const logs=await call('GetLogs',500);
 const match=/HTTP 127\.0\.0\.1:(\d+)/g;
 const matches=[...JSON.stringify(logs).matchAll(match)];if(!matches.length)throw Error('proxy port missing');
 proxy=`http://127.0.0.1:${matches.at(-1)[1]}`;
 // Let connection transients and the toast disappear before the steady-state phase.
 await delay(5000);
 result.connected_idle=await sample(dur,false,true);
 result.connected_load=await sample(dur,true,true);
 result.throughput=[];
 for(let i=0;i<3;i++)result.throughput.push(JSON.parse(cmd(`${W}/bin/load`,['-proxy',proxy,'-bytes','500000000'])));
 result.throughput_median_MB_s=median(result.throughput.map(x=>x.MB_per_second));
 result.assets={linux_server_binary_bytes:statSync(`${W}/bin/luch`).size,windows_exe_built_bytes:statSync(`${W}/bin/Luch.exe`).size};
 if(process.env.WINDOWS_ZIP){result.assets.windows_release_zip_bytes=statSync(process.env.WINDOWS_ZIP).size;result.assets.windows_release_entries=cmd('unzip',['-l',process.env.WINDOWS_ZIP]);}
 function walk(d){return readdirSync(d,{withFileTypes:true}).flatMap(x=>x.isDirectory()?walk(`${d}/${x.name}`):[`${d}/${x.name}`]);}
 result.assets.frontend=walk(`${S}/frontend/dist`).map(f=>({file:f.slice(`${S}/frontend/dist/`.length),bytes:statSync(f).size,...(/\.(js|css)$/.test(f)?{gzip_bytes:gzipSync(readFileSync(f),{level:9}).length}:{})}));
 result.assets.frontend_js_css_gzip_bytes=result.assets.frontend.reduce((a,f)=>a+(f.gzip_bytes||0),0);
 result.assets.frontend_dist_bytes=result.assets.frontend.reduce((a,f)=>a+f.bytes,0);
 await page.screenshot({path:`${W}/connected-main.png`});
 await call('Disconnect');
 result.completed=true;
}catch(e){result.completed=false;result.error=e.stack;process.exitCode=1;}
finally{
 writeFileSync(O,JSON.stringify(result,null,2)+'\n');
 if(browser)await browser.close();
 for(const c of children.reverse())await stop(c);
}
