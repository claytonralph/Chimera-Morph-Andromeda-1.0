// SPDX-License-Identifier: Apache-2.0
// Offline desktop UI fixture: no host networking or application actuation.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');
const source = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];

function fixture() {
    const nodes = new Map(), pending = [], deadlines = [];
    function element() { return {textContent:'', disabled:false, style:{}, replaceChildren(){}, append(){}, removeAttribute(name){delete this[name]}}; }
    function get(id) { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); }
    const context = vm.createContext({TextEncoder,TextDecoder,Uint8Array,Blob,crypto:require('node:crypto').webcrypto,document:{getElementById:get, createElement:element}, location:{hash:''}, confirm:()=>true, AbortSignal:{timeout:ms=>{const controller=new AbortController();deadlines.push({ms,controller});return controller.signal}}, fetch:(url, options)=>new Promise((resolve,reject)=>{options.signal?.addEventListener('abort',()=>reject(Error('Read request timed out')),{once:true});pending.push({url,options,resolve,reject})})});
    vm.runInContext(source,context);
    function run(s) { return vm.runInContext(s,context); }
    function next(url) { const i=pending.findIndex(x=>x.url===url); assert.notEqual(i,-1,`missing ${url}`); return pending.splice(i,1)[0]; }
    function respond(req, data) { assert.equal(req.options.cache,'no-store'); req.resolve({ok:true,json:async()=>data}); }
    return {get,run,next,respond,deadlines};
}
const tick = () => new Promise(resolve=>setImmediate(resolve));
function status(state='disconnected', active=false) { return {active,connected:active,connection_state:state,runtime_evidence_available:active,readiness:{lifecycle:'available'}}; }
async function finish(f,req,s) {
    f.respond(req,s); await tick();
    f.respond(f.next('/api/endurance'),{}); await tick();
    f.respond(f.next('/api/logs'),{lines:[]});
}

test('retired status response cannot overwrite a completed action',async()=>{
    const f=fixture();
    const old=f.run('refresh()'); const stale=f.next('/api/status');
    const action=f.run('action(async()=>{})'); await tick();
    await finish(f,f.next('/api/status'),status()); await action;
    f.respond(stale,status('authenticated',true)); await old;
    assert.equal(f.get('state').textContent,'disconnected');
    assert.equal(f.get('connect').disabled,false);
});
test('retired endurance response cannot overwrite newer report',async()=>{
    const f=fixture();
    const old=f.run('refresh()'); f.respond(f.next('/api/status'),status()); await tick();
    const stale=f.next('/api/endurance');
    const action=f.run('action(async()=>{})'); await tick();
    await finish(f,f.next('/api/status'),status()); await action;
    f.respond(stale,{reason:'Retired report',running:true}); await old;
    assert.equal(f.get('recordstate').textContent,'Not started');
    assert.equal(f.get('connect').disabled,false);
});
test('missing metrics are unavailable; observed zero remains zero',async()=>{
    const f=fixture();
    const refresh=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('authenticated',true),rx_bytes:0,morph_padding_decisions:0}); await refresh;
    assert.equal(f.get('rx').textContent,'0 B');
    assert.equal(f.get('tx').textContent,'Unavailable');
    assert.equal(f.get('morphdecisions').textContent,'0');
    assert.equal(f.get('genomedecisions').textContent,'Unavailable');
    assert.equal(f.get('handshake').textContent,'Unavailable');
});

test('temporary busy status clears observations and recovers on next sample',async()=>{
    const f=fixture();
    const initial=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('authenticated',true),rx_bytes:1024}); await initial;
    assert.equal(f.get('rx').textContent,'1.0 KiB');
    const busy=f.run('refresh()');
    f.next('/api/status').resolve({ok:false,status:503,text:async()=> 'application lifecycle busy'}); await busy;
    assert.equal(f.get('state').textContent,'Application busy; connection status unavailable');
    assert.equal(f.get('rx').textContent,'Unavailable');
    assert.equal(f.get('connect').disabled,true);
    const recovered=f.run('refresh()');
    await finish(f,f.next('/api/status'),status()); await recovered;
    assert.equal(f.get('state').textContent,'disconnected');
    assert.equal(f.get('connect').disabled,false);
});

const reportSample={reason:'recording',running:true,directory:'fixture-report',samples:12,probe_success:0,elapsed_ms:1000};
async function reportRefresh(f,r){
    const task=f.run('refresh()');f.respond(f.next('/api/status'),status('authenticated',true));await tick();
    f.respond(f.next('/api/endurance'),r);await tick();f.respond(f.next('/api/logs'),{lines:[]});await task;
}
test('failed report refresh clears stale metrics and disables export',async()=>{
    const f=fixture();await reportRefresh(f,reportSample);
    assert.equal(f.get('samples').textContent,'12');assert.equal(f.get('ok').textContent,'0');assert.equal(f.get('fail').textContent,'Unavailable');assert.equal(f.get('export').disabled,false);
    const task=f.run('refresh()');f.respond(f.next('/api/status'),status('authenticated',true));await tick();
    f.next('/api/endurance').reject(Error('fixture'));await tick();f.respond(f.next('/api/logs'),{lines:[]});await task;
    assert.equal(f.get('samples').textContent,'Unavailable');assert.equal(f.get('reportdir').textContent,'Report location unavailable');assert.equal(f.get('export').disabled,true);assert.equal(f.get('disconnect').disabled,false);
});
test('diagnostic download does not own connection controls and labels historical data',async()=>{
    const f=fixture();await reportRefresh(f,reportSample);
    f.run('download=(blob,name)=>{ $("exportmessage").downloaded=name }');
    const task=f.run('exportReport(true)');const req=f.next('/api/diagnostics/export');
    assert.equal(req.options.cache,'no-store');assert.equal(f.get('disconnect').disabled,false);assert.equal(f.get('quit').disabled,false);assert.equal(f.get('export').disabled,true);
    const action=f.run('action(async()=>{})');await tick();await finish(f,f.next('/api/status'),status());await action;
    req.resolve({ok:true,headers:{get:k=>k==='Content-Type'?'application/zip':'unavailable'},blob:async()=>({size:1})});await task;
    assert.equal(f.get('exportmessage').downloaded,'chimera-connection-events.zip');assert.match(f.get('exportmessage').textContent,/current observation unavailable/);
});
test('non ZIP or unknown observation response cannot be downloaded',async()=>{
    for(const [type,observation] of [['text/html','observed'],['application/zip','unknown']]){
        const f=fixture();await reportRefresh(f,reportSample);
        f.run('download=()=>{ $("exportmessage").downloaded=true }');
        const task=f.run('exportReport(true)');f.next('/api/diagnostics/export').resolve({ok:true,headers:{get:k=>k==='Content-Type'?type:observation},blob:async()=>({size:1})});await task;
        assert.equal(f.get('exportmessage').downloaded,undefined);assert.match(f.get('exportmessage').textContent,/unavailable/);assert.equal(f.get('canonicalexport').disabled,false);
    }
});

test('local process diagnostics distinguish absent gauges and observed zero',async()=>{
    const f=fixture(); const task=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status(),process_resources:{stale:false,heap_bytes:{value:1024,status:'normal'},goroutines:{value:0,status:'normal'},open_handles:{status:'unknown'}}}); await task;
    assert.match(f.get('processresources').textContent,/Heap: 1.0 KiB \(normal\)/);
    assert.match(f.get('processresources').textContent,/Goroutines: 0 \(normal\)/);
    assert.match(f.get('processresources').textContent,/Handles: Unavailable/);
    const next=f.run('refresh()'); await finish(f,f.next('/api/status'),{...status(),process_resources:{stale:true}}); await next;
    assert.equal(f.get('processresources').textContent,'Unavailable');
    assert.equal(f.get('connect').disabled,false);
});

test('malformed connection status never grants readiness',async()=>{
    const f=fixture();const initial=f.run('refresh()');await finish(f,f.next('/api/status'),status('authenticated',true));await initial;
    assert.equal(f.get('disconnect').disabled,false);
    for(const invalid of [{...status(),active:undefined},{...status(),active:'false'},{...status(),connected:'false'},{...status(),connection_state:''},{...status(),connected:true},{...status('authenticated',true),runtime_evidence_available:false}]){
        const task=f.run('refresh()');f.respond(f.next('/api/status'),invalid);await task;
        assert.equal(f.get('state').textContent,'Connection status unknown');
        assert.equal(f.get('connect').disabled,true);
        assert.equal(f.get('disconnect').disabled,true);
        assert.equal(f.get('rx').textContent,'Unavailable');
    }
    const recovered=f.run('refresh()');await finish(f,f.next('/api/status'),status());await recovered;
    assert.equal(f.get('connect').disabled,false);
});


test('lost status clears last known full-tunnel protection',async()=>{
    const f=fixture(); const initial=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('authenticated',true),full_tunnel:true,kill_switch:true,vpn_dns_configured:true,readiness:{lifecycle:'available',netguard:'kill_switch_active'}});await initial;
    assert.match(f.get('modenote').textContent,/Kill switch: on/);
    const lost=f.run('refresh()');f.next('/api/status').reject(Error('fixture'));await lost;
    assert.match(f.get('modenote').textContent,/status unavailable/);
    assert.doesNotMatch(f.get('modenote').textContent,/Kill switch: on/);
});
test('stale and contradictory carrier and protection claims are not displayed as current',async()=>{
    const f=fixture();
    for(const sample of [
        {...status('awaiting_handshake',true),connected:false,runtime_evidence_available:false,full_tunnel:true,kill_switch:true,carrier:{mode:'quic',running:true,authenticated_carrier_evidence:true}},
        {...status('authenticated',true),full_tunnel:true,kill_switch:true,carrier:{mode:'quic',running:true,authenticated_carrier_evidence:false}}
    ]){
        const task=f.run('refresh()');await finish(f,f.next('/api/status'),sample);await task;
        assert.doesNotMatch(f.get('modenote').textContent,/Kill switch: on/);
        assert.notEqual(f.get('carrierevidence').textContent,'Authenticated carrier activity');
    }
});

// R4 single switch follows existing lifecycle admission and does not imply protection.
test('power switch tracks readiness and disconnect availability',async()=>{
    const f=fixture(); let task=f.run('refresh()');
    await finish(f,f.next('/api/status'),status()); await task;
    assert.equal(f.get('power').textContent,'ON'); assert.equal(f.get('power').disabled,false);
    task=f.run('refresh()'); await finish(f,f.next('/api/status'),status('authenticated',true)); await task;
    assert.equal(f.get('power').textContent,'OFF'); assert.equal(f.get('power').disabled,false);
    task=f.run('refresh()'); f.next('/api/status').reject(Error('unavailable')); await task;
    assert.equal(f.get('power').disabled,true);
});

// A stalled GET must not indefinitely retain a previous protection claim or
// prevent the next status poll. Mutation requests are not retried or timed out
// by this read-only policy: their outcome may be uncertain.
test('stalled status poll expires, clears protection and allows recovery',async()=>{
    const f=fixture();const initial=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('authenticated',true),full_tunnel:true,kill_switch:true,readiness:{lifecycle:'available',netguard:'kill_switch_active'}});await initial;
    assert.match(f.get('modenote').textContent,/Kill switch: on/);
    const stalled=f.run('refresh()');const req=f.next('/api/status');
    const deadline=f.deadlines.at(-1);assert.equal(deadline.ms,5000);assert.equal(req.options.signal,deadline.controller.signal);deadline.controller.abort();await stalled;
    assert.equal(f.get('state').textContent,'Connection status unknown');
    assert.doesNotMatch(f.get('modenote').textContent,/Kill switch: on/);
    assert.equal(f.get('power').disabled,true);
    const recovered=f.run('refresh()');await finish(f,f.next('/api/status'),status());await recovered;
    assert.equal(f.get('power').disabled,false);
});
test('stalled diagnostic read releases refresh without blocking connection controls',async()=>{
    const f=fixture();const task=f.run('refresh()');f.respond(f.next('/api/status'),status('authenticated',true));await tick();
    f.next('/api/endurance');f.deadlines.at(-1).controller.abort();await tick();
    f.next('/api/logs');f.deadlines.at(-1).controller.abort();await task;
    assert.equal(f.get('disconnect').disabled,false);assert.equal(f.get('export').disabled,true);
    const next=f.run('refresh()');await finish(f,f.next('/api/status'),status());await next;
    assert.equal(f.get('connect').disabled,false);
});

test('contradictory failure state never displays a connected or protected tunnel',async()=>{
    for(const state of ['cleanup_failed','backend_stopped','carrier_stopped','status_unavailable','disconnected']){
        const f=fixture();const task=f.run('refresh()');
        f.respond(f.next('/api/status'),{...status(state,true),full_tunnel:true,kill_switch:true,readiness:{lifecycle:'available',netguard:'kill_switch_active'}});await task;
        assert.equal(f.get('state').textContent,'Connection status unknown');
        assert.doesNotMatch(f.get('modenote').textContent,/Kill switch: on/);
        assert.equal(f.get('power').disabled,true);
    }
});

test('compact shell starts on Home and keeps technical settings separate',()=>{
    const f=fixture();
    assert.equal(f.get('connectionpanel').hidden,false);
    assert.equal(f.get('serverspage').hidden,true);
    assert.equal(f.get('settingspage').hidden,true);
    f.get('navservers').onclick();
    assert.equal(f.get('serverspage').hidden,false);
    assert.equal(f.get('connectionpanel').hidden,true);
    f.get('navsettings').onclick();
    assert.equal(f.get('settingspage').hidden,false);
    assert.equal(f.get('serverspage').hidden,true);
    f.get('navhome').onclick();
    assert.equal(f.get('connectionpanel').hidden,false);
});

test('power with no profile directs user to Servers without sending a connection request',async()=>{
    const f=fixture();
    f.get('config').value='';f.get('server').value='';f.get('serverkey').value='';
    const task=f.run('refresh()');await finish(f,f.next('/api/status'),status());await task;
    f.get('power').onclick();
    assert.equal(f.get('serverspage').hidden,false);
    assert.equal(f.get('selectedprofile').textContent,'No profile selected');
    assert.match(f.get('message').textContent,/Select a server profile/);
    assert.throws(()=>f.next('/api/connect'),/missing/);
});

test('profile selection retains exact imported configuration and keeps credentials out of the label',()=>{
    const f=fixture();
    const content='[Interface]\nPrivateKey = fixture-secret\n[Peer]\nEndpoint = 192.0.2.1:51820';
    f.get('config').value=content;f.get('server').value='';f.get('serverkey').value='';
    f.get('useprofile').onclick();
    assert.equal(f.get('connectionpanel').hidden,false);
    assert.equal(f.get('selectedprofile').textContent,'Imported / pasted profile');
    assert.equal(f.run('profile()'),content);
    assert.doesNotMatch(f.get('selectedprofile').textContent,/fixture-secret/);
});

function addSessionProfile(f,name,config){
    f.get('server').value='';f.get('serverkey').value='';f.get('profilename').value=name;f.get('config').value=config;f.get('config').oninput();f.get('addprofile').onclick();
}
test('multiple named session profiles switch without mixing credentials',()=>{
    const f=fixture(),a='[Interface]\nPrivateKey = fixture-a',b='[Interface]\nPrivateKey = fixture-b';
    addSessionProfile(f,'Home',a);addSessionProfile(f,'Office',b);
    assert.equal(f.run('sessionProfiles.size'),2);assert.equal(f.get('selectedprofile').textContent,'Office');
    f.get('sessionprofiles').value='1';f.get('loadprofile').onclick();
    assert.equal(f.run('profile()'),a);assert.equal(f.get('selectedprofile').textContent,'Home');
    f.get('sessionprofiles').value='2';f.get('loadprofile').onclick();
    assert.equal(f.run('profile()'),b);assert.equal(f.get('selectedprofile').textContent,'Office');
});
test('duplicate names and invalid names never overwrite an existing profile',()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');addSessionProfile(f,'home','fixture-b');
    assert.equal(f.run('sessionProfiles.size'),1);assert.match(f.get('message').textContent,/different profile name/);
    addSessionProfile(f,'','fixture-c');assert.equal(f.run('sessionProfiles.size'),1);
    f.get('sessionprofiles').value='1';f.get('loadprofile').onclick();assert.equal(f.run('profile()'),'fixture-a');
});
test('draft edits do not mutate stored profile; removing selected profile clears draft',()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');f.get('config').value='fixture-b';f.get('config').oninput();
    assert.equal(f.get('selectedprofile').textContent,'Imported / pasted profile');
    f.get('sessionprofiles').value='1';f.get('loadprofile').onclick();assert.equal(f.run('profile()'),'fixture-a');
    f.get('removeprofile').onclick();assert.equal(f.run('sessionProfiles.size'),0);assert.equal(f.get('config').value,'');assert.equal(f.get('selectedprofile').textContent,'No profile selected');
});
test('active tunnel and pending cleanup block session profile mutations',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');
    for(const sample of [status('authenticated',true),{...status('cleanup_failed',false),connected:false}]){
        const task=f.run('refresh()');await finish(f,f.next('/api/status'),sample);await task;
        assert.equal(f.get('newprofile').disabled,true);assert.equal(f.get('removeprofile').disabled,true);
        f.get('newprofile').onclick();f.get('removeprofile').onclick();f.get('loadprofile').onclick();
        assert.equal(f.run('sessionProfiles.size'),1);assert.equal(f.get('config').value,'fixture-a');
    }
});
test('delayed file import cannot overwrite a newer draft or selected profile',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');let resolve;
    f.get('import').files=[{size:20,text:()=>new Promise(r=>{resolve=r})}];const task=f.get('import').onchange();
    f.get('sessionprofiles').value='1';f.get('loadprofile').onclick();resolve('fixture-stale');await task;
    assert.equal(f.run('profile()'),'fixture-a');assert.equal(f.get('selectedprofile').textContent,'Home');
});
test('new profile clears previous key and credentials',()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');f.run('pair={private_key:"fixture-key",public_key:"fixture-public"}');
    f.get('clientpub').value='fixture-public';f.get('newprofile').onclick();assert.equal(f.run('pair'),null);
    assert.equal(f.get('clientpub').value,'');assert.equal(f.get('config').value,'');assert.equal(f.run('sessionProfiles.size'),1);
});

const backupPassword='test-only lengthy passphrase';
function backupData(){return {version:1,profiles:[{name:'Home',config:'[Interface]\nPrivateKey = fixture-a'},{name:'Office',config:'[Interface]\nPrivateKey = fixture-b'}],selected:1};}
async function fixtureEncrypted(f,data=backupData()){
    f.run('backupFixture='+JSON.stringify(data));
    return f.run(`encryptBackup(backupFixture,${JSON.stringify(backupPassword)})`);
}
test('encrypted server backup round trips without exposing the profile or name, and uses fresh randomness',async()=>{
    const f=fixture(),first=await fixtureEncrypted(f),second=await fixtureEncrypted(f);
    assert.notDeepEqual(first,second);assert.equal(Buffer.from(first).subarray(0,8).toString(),'CHIMPR01');
    assert.doesNotMatch(Buffer.from(first).toString('utf8'),/fixture-a|fixture-b|Office|Home/);
    f.run('backupBytes=null');f.run('decryptBackup');
    const data=await f.run('decryptBackup(new Uint8Array([]),"test-only lengthy passphrase")').catch(e=>e);
    assert.match(data.message,/invalid/);
    const array=JSON.stringify([...first]);const restored=await f.run(`decryptBackup(new Uint8Array(${array}),${JSON.stringify(backupPassword)})`);
    assert.deepEqual(JSON.parse(JSON.stringify(restored)),backupData());
});
test('wrong password, corrupted header or ciphertext and truncation fail authentication',async()=>{
    const f=fixture(),bytes=await fixtureEncrypted(f);
    const decrypt=(b,p=backupPassword)=>f.run(`decryptBackup(new Uint8Array(${JSON.stringify([...b])}),${JSON.stringify(p)})`);
    await assert.rejects(decrypt(bytes,'wrong long password'),/invalid, damaged/);
    for(const i of [0,9,25,bytes.length-1]){const bad=bytes.slice();bad[i]^=1;await assert.rejects(decrypt(bad),/invalid/);}
    await assert.rejects(decrypt(bytes.slice(0,30)),/invalid/);
});
test('encrypted collection schema enforces profile limits and duplicate names',async()=>{
    const f=fixture();
    for(const data of [{...backupData(),version:2},{...backupData(),selected:9},{...backupData(),profiles:[]},{...backupData(),profiles:[{name:'A',config:'x'},{name:'a',config:'y'}]},{...backupData(),profiles:[{name:'\u0001',config:'x'}]}]){
        f.run('badBackup='+JSON.stringify(data));await assert.rejects(f.run('encryptBackup(badBackup,"test-only lengthy passphrase")'),/invalid/);
    }
    await assert.rejects(f.run('encryptBackup({version:1,selected:0,profiles:[{name:"A",config:"é".repeat(524289)}]},"test-only lengthy passphrase")'),/invalid/);
    await assert.rejects(f.run('encryptBackup({version:1,selected:0,profiles:[{name:"A",config:"x"}]},"short")'),/16–256/);
});
test('saving an encrypted server collection clears password fields and excludes unsaved drafts',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');f.get('config').value='unsaved-secret';f.get('config').oninput();
    f.run('download=(blob,name)=>{globalThis.fixtureDownload=blob;globalThis.fixtureName=name}');
    f.get('backuppassword').value=backupPassword;f.get('backupconfirm').value=backupPassword;
    await f.get('backupsave').onclick();assert.equal(f.get('backuppassword').value,'');assert.equal(f.get('backupconfirm').value,'');assert.equal(f.run('fixtureName'),'chimera.chimera-servers');
    const stored=await f.run(`fixtureDownload.arrayBuffer().then(b=>decryptBackup(b,${JSON.stringify(backupPassword)}))`);
    assert.equal(stored.profiles[0].config,'fixture-a');assert.equal(stored.selected,-1);
});
test('authenticated restore replaces all named profiles only after verification and restores selection',async()=>{
    const f=fixture(),bytes=await fixtureEncrypted(f);addSessionProfile(f,'Existing','old-secret');
    f.get('backupfile').files=[{size:bytes.length,arrayBuffer:async()=>bytes.buffer}];f.get('backuppassword').value='incorrect password';await f.get('backuprestore').onclick();
    assert.equal(f.run('profile()'),'old-secret');assert.equal(f.run('sessionProfiles.size'),1);
    f.get('backuppassword').value=backupPassword;await f.get('backuprestore').onclick();
    assert.equal(f.get('backuppassword').value,'');assert.equal(f.run('sessionProfiles.size'),2);assert.match(f.run('profile()'),/fixture-b/);assert.equal(f.get('selectedprofile').textContent,'Office');
    assert.throws(()=>f.next('/api/connect'),/missing/);
});
test('a delayed encrypted restore cannot overwrite a newer selected profile',async()=>{
    const f=fixture(),bytes=await fixtureEncrypted(f);addSessionProfile(f,'Existing','old-secret');
    let resolve;f.get('backupfile').files=[{size:bytes.length,arrayBuffer:()=>new Promise(r=>{resolve=r})}];f.get('backuppassword').value=backupPassword;const task=f.get('backuprestore').onclick();
    addSessionProfile(f,'New','new-secret');resolve(bytes.buffer);await task;
    assert.equal(f.run('sessionProfiles.size'),2);assert.equal(f.run('profile()'),'new-secret');assert.match(f.get('message').textContent,/Restore cancelled/);
});
test('encrypted backup buttons are disabled for an active connection',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');const task=f.run('refresh()');await finish(f,f.next('/api/status'),status('authenticated',true));await task;
    assert.equal(f.get('backupsave').disabled,true);assert.equal(f.get('backuprestore').disabled,true);
    await f.get('backupsave').onclick();await f.get('backuprestore').onclick();assert.equal(f.run('backupBusy'),false);
});

// R4 product profile consistency: no network or native tunnel is used.
function manualDraft(f){
    f.get('config').value='';f.get('server').value='192.0.2.10';f.get('serverkey').value='A'.repeat(43)+'=';
    f.run('pair={private_key:"fixture-private",public_key:"fixture-public"}');
    f.get('clientpub').value='fixture-public';f.get('profilename').value='Manual';
}
test('manual profile can be saved in an encrypted collection and reselected consistently',async()=>{
    const f=fixture();manualDraft(f);f.get('addprofile').onclick();
    const original=f.run('profile()');assert.equal(f.get('selectedprofile').textContent,'Manual');
    const encoded=await f.run(`encryptBackup(backupSnapshot(),${JSON.stringify(backupPassword)})`);
    assert.ok(encoded.length>36);
    f.get('sessionprofiles').value='1';f.get('loadprofile').onclick();
    assert.equal(f.run('profile()'),original);assert.equal(f.get('selectedprofile').textContent,'Manual');
});
test('pasting then clearing an imported profile cannot resurrect old manual credentials',()=>{
    const f=fixture();manualDraft(f);f.get('config').value='imported fixture';f.get('config').oninput();
    assert.equal(f.run('pair'),null);assert.equal(f.get('server').value,'');assert.equal(f.get('serverkey').value,'');assert.equal(f.get('clientpub').value,'');
    assert.equal(f.get('server').disabled,true);assert.equal(f.get('serverkey').disabled,true);
    f.get('config').value='';f.get('config').oninput();assert.throws(()=>f.run('profile()'),/Generate your client key/);
    assert.equal(f.get('server').disabled,false);
});
test('generating a key replaces an imported draft only after confirmation and successful response',async()=>{
    const f=fixture();addSessionProfile(f,'Home','old imported fixture');
    f.run('confirm=()=>false');await f.get('keygen').onclick();assert.throws(()=>f.next('/api/keygen'),/missing/);assert.equal(f.run('profile()'),'old imported fixture');
    f.run('confirm=()=>true');let task=f.get('keygen').onclick();f.next('/api/keygen').reject(Error('key generation failed'));await tick();await finish(f,f.next('/api/status'),status());await task;
    assert.equal(f.run('profile()'),'old imported fixture');assert.equal(f.get('selectedprofile').textContent,'Home');
    task=f.get('keygen').onclick();f.respond(f.next('/api/keygen'),{private_key:'new-private',public_key:'new-public'});await tick();await finish(f,f.next('/api/status'),status());await task;
    assert.equal(f.get('config').value,'');assert.equal(f.get('clientpub').value,'new-public');assert.equal(f.get('selectedprofile').textContent,'No profile selected');assert.equal(f.run('sessionProfiles.get("1").config'),'old imported fixture');
});

test('explicit update renames and replaces a selected saved profile without mixing other profiles',()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');addSessionProfile(f,'Office','fixture-b');
    f.get('sessionprofiles').value='1';f.get('loadprofile').onclick();f.get('profilename').value='Home new';f.get('profilename').oninput();
    f.get('config').value='fixture-c';f.get('config').oninput();f.get('sessionprofiles').value='1';f.get('sessionprofiles').onchange();
    f.get('updateprofile').onclick();assert.equal(f.run('sessionProfiles.size'),2);assert.equal(f.run('sessionProfiles.get("1").config'),'fixture-c');
    assert.equal(f.run('sessionProfiles.get("2").config'),'fixture-b');assert.equal(f.get('selectedprofile').textContent,'Home new');
    assert.equal(f.run('backupSnapshot().selected'),0);
});
test('cancelled or invalid update preserves both named profiles',()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');addSessionProfile(f,'Office','fixture-b');
    f.get('profilename').value='home';f.get('updateprofile').onclick();assert.match(f.get('message').textContent,/different profile name/);
    f.get('profilename').value='Office new';f.run('confirm=()=>false');f.get('updateprofile').onclick();
    assert.equal(f.run('sessionProfiles.get("2").name'),'Office');assert.equal(f.run('sessionProfiles.get("1").config'),'fixture-a');
});
test('updates are blocked during a connection or cleanup',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');
    for(const sample of [status('authenticated',true),{...status('cleanup_failed',false),connected:false}]){
        const task=f.run('refresh()');await finish(f,f.next('/api/status'),sample);await task;
        assert.equal(f.get('updateprofile').disabled,true);f.get('profilename').value='Changed';f.get('updateprofile').onclick();assert.equal(f.run('sessionProfiles.get("1").name'),'Home');
    }
});
test('empty and oversized imports preserve the selected profile and draft',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');
    for(const file of [{size:0,text:async()=>''},{size:3,text:async()=>'   '},{size:5,text:async()=>'é'.repeat(524289)},{size:1048577,text:async()=>'x'}]){
        f.get('import').files=[file];await f.get('import').onchange();assert.equal(f.run('profile()'),'fixture-a');assert.equal(f.get('selectedprofile').textContent,'Home');
    }
});
test('changing the target dropdown cancels an older pending import',async()=>{
    const f=fixture();addSessionProfile(f,'Home','fixture-a');addSessionProfile(f,'Office','fixture-b');let resolve;
    f.get('import').files=[{size:20,text:()=>new Promise(r=>{resolve=r})}];const task=f.get('import').onchange();
    f.get('sessionprofiles').value='1';f.get('sessionprofiles').onchange();resolve('fixture-stale');await task;
    assert.equal(f.run('profile()'),'fixture-b');assert.equal(f.get('sessionprofiles').value,'1');
});
function blankFields(f){for(const id of ['config','server','serverkey','profilename'])f.get(id).value='';return f;}
test('remembered servers load once and make ON ready',async()=>{
    const f=blankFields(fixture());const task=f.run('loadServers()');
    f.respond(f.next('/api/servers'),{stored:true,profiles:[{name:'Home',config:'fixture-a'},{name:'Office',config:'fixture-b'}],selected:1});await task;
    assert.equal(f.run('sessionProfiles.size'),2);assert.equal(f.get('selectedprofile').textContent,'Office');assert.equal(f.run('profile()'),'fixture-b');
    assert.match(f.get('message').textContent,/Press ON/);
});
test('a single remembered server is selected even without a stored selection',async()=>{
    const f=blankFields(fixture());const task=f.run('loadServers()');
    f.respond(f.next('/api/servers'),{stored:true,profiles:[{name:'Home',config:'fixture-a'}],selected:-1});await task;
    assert.equal(f.get('selectedprofile').textContent,'Home');
});
test('loading remembered servers never replaces a draft the user started',async()=>{
    const f=fixture();const task=f.run('loadServers()');f.get('config').value='fixture-draft';f.get('config').oninput();
    f.respond(f.next('/api/servers'),{stored:true,profiles:[{name:'Home',config:'fixture-a'}],selected:0});await task;
    assert.equal(f.run('sessionProfiles.size'),0);assert.equal(f.run('profile()'),'fixture-draft');
});
test('unreadable remembered servers are reported and nothing is loaded',async()=>{
    const f=fixture();const task=f.run('loadServers()');f.next('/api/servers').reject(Error('fixture'));await task;
    assert.equal(f.run('sessionProfiles.size'),0);assert.match(f.get('message').textContent,/could not be opened/);
});
test('invalid remembered collection is rejected as a whole',async()=>{
    const f=fixture();const task=f.run('loadServers()');
    f.respond(f.next('/api/servers'),{stored:true,profiles:[{name:'Home',config:'a'},{name:'home',config:'b'}],selected:0});await task;
    assert.equal(f.run('sessionProfiles.size'),0);
});
test('server changes are remembered after the store is ready',async()=>{
    const f=fixture();const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.get('config').value='fixture-a';f.get('config').oninput();f.get('profilename').value='Home';f.get('addprofile').onclick();await tick();
    const put=f.next('/api/servers');assert.equal(put.options.method,'PUT');
    assert.deepEqual(JSON.parse(put.options.body),{version:1,profiles:[{name:'Home',config:'fixture-a'}],selected:0});
    f.respond(put,{stored:true,profiles:[],selected:0});
});
test('a successful connection remembers an unsaved profile as My server',async()=>{
    const f=fixture();const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.get('config').value='fixture-new';f.get('config').oninput();
    f.run('ready=true;reachable=true;controls()');const task=f.get('connect').onclick();await tick();
    f.respond(f.next('/api/connect'),{});await tick();await tick();
    const put=f.next('/api/servers');assert.deepEqual(JSON.parse(put.options.body),{version:1,profiles:[{name:'My server',config:'fixture-new'}],selected:0});
    f.respond(put,{});await tick();await finish(f,f.next('/api/status'),status('authenticated',true));await task;
    assert.equal(f.get('selectedprofile').textContent,'My server');
});

test('remembered saves are dispatched in order even when the first response is delayed',async()=>{
 const f=blankFields(fixture()); const load=f.run('loadServers()'); f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1}); await load;
 f.run('sessionProfiles.set("1",{name:"A",config:"a"});selectedId="1"');const first=f.run('persistServers()');await tick();const p1=f.next('/api/servers');
 f.run('sessionProfiles.set("2",{name:"B",config:"b"});selectedId="2"');const second=f.run('persistServers()');await tick();
 assert.throws(()=>f.next('/api/servers'),/missing/);f.respond(p1,{});await first;await tick();const p2=f.next('/api/servers');assert.equal(JSON.parse(p2.options.body).profiles.length,2);f.respond(p2,{});assert.equal(await second,true);
});
test('failed remembered load does not enable automatic replacement',async()=>{
 const f=blankFields(fixture()); const load=f.run('loadServers()');f.next('/api/servers').reject(Error('unavailable'));await load;
 assert.equal(await f.run('persistServers()'),false);assert.throws(()=>f.next('/api/servers'),/missing/);
});

test('connecting a selected server preserves its name when two saved servers have identical configurations',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');
    f.respond(f.next('/api/servers'),{stored:true,profiles:[{name:'Home',config:'fixture-a'},{name:'Travel',config:'fixture-a'}],selected:1});await load;
    const task=f.run('rememberConnected("fixture-a")');await tick();const put=f.next('/api/servers');
    const snapshot=JSON.parse(put.options.body);f.respond(put,{});await task;
    assert.equal(snapshot.selected,1);assert.equal(f.get('selectedprofile').textContent,'Travel');
});
test('a pending remembered-server write does not hold connection lifecycle controls busy',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.get('config').value='fixture-new';f.get('config').oninput();f.run('ready=true;reachable=true;controls()');
    const task=f.get('connect').onclick();await tick();f.respond(f.next('/api/connect'),{});await tick();await tick();
    const put=f.next('/api/servers');assert.equal(f.run('busy'),false,'profile persistence must not hold lifecycle busy');
    await finish(f,f.next('/api/status'),status('authenticated',true));await task;
    assert.equal(f.get('disconnect').disabled,false);f.respond(put,{});await tick();
});
test('a failed remembered-server write leaves a separate visible storage notice',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.run('sessionProfiles.set("1",{name:"A",config:"a"});selectedId="1"');const save=f.run('persistServers()');await tick();
    f.next('/api/servers').reject(Error('fixture write failed'));assert.equal(await save,false);
    f.run('say("Unrelated status update")');assert.match(f.get('storestatus').textContent,/could not be remembered/);assert.equal(f.get('storestatus').hidden,false);
});
test('quitting during pending profile writes requires confirmation and can be cancelled',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.run('sessionProfiles.set("1",{name:"A",config:"a"});selectedId="1"');const save=f.run('persistServers()');await tick();const put=f.next('/api/servers');
    f.run('confirm=()=>false;reachable=true;controls()');f.get('quit').onclick();await tick();
    assert.throws(()=>f.next('/api/quit'),/missing/);f.respond(put,{});await save;
});

test('a newer queued save stays visibly pending until its own confirmation',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.run('sessionProfiles.set("1",{name:"A",config:"a"});selectedId="1"');const first=f.run('persistServers()');await tick();const p1=f.next('/api/servers');
    f.run('sessionProfiles.set("2",{name:"B",config:"b"});selectedId="2"');const second=f.run('persistServers()');
    f.respond(p1,{});await first;await tick();const p2=f.next('/api/servers');assert.equal(f.run('storeDirty'),true);assert.equal(f.get('storestatus').hidden,false);
    f.respond(p2,{});await second;assert.equal(f.run('storeDirty'),false);assert.equal(f.get('storestatus').hidden,true);
});
test('an older save confirmation cannot hide a newer unsaved-profile warning',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.run('for(let i=1;i<=20;i++)sessionProfiles.set(String(i),{name:"Server "+i,config:"fixture-"+i});selectedId="1"');
    const first=f.run('persistServers()');await tick();const p1=f.next('/api/servers');await f.run('rememberConnected("fixture-unsaved")');
    assert.match(f.get('storestatus').textContent,/collection is full/);f.respond(p1,{});await first;
    assert.equal(f.run('storeDirty'),true);assert.match(f.get('storestatus').textContent,/collection is full/);
});
test('an inconsistent empty remembered-server response cannot enable automatic replacement',async()=>{
    for(const invalid of [{stored:true,profiles:[],selected:-1},{stored:false,profiles:[],selected:0},{stored:false,profiles:[{name:'Home',config:'a'}],selected:0},{profiles:[],selected:-1}]){
        const f=blankFields(fixture());const task=f.run('loadServers()');f.respond(f.next('/api/servers'),invalid);await task;
        assert.equal(f.run('storeReady'),false);assert.equal(f.run('sessionProfiles.size'),0);
    }
});
test('the feature list shows live module states while connected',async()=>{
    const f=fixture();const task=f.run('refresh()');
    const s=status('authenticated',true);s.modules=[{name:'MORPH',state:'active'},{name:'Mobility',state:'standby'},{name:'TCP / TLS',state:'host-activated'}];
    await finish(f,f.next('/api/status'),s);await task;
    const text=f.get('modulelist').textContent;
    assert.match(text,/^1 of 3 running now/);assert.match(text,/MORPH: On\n/);assert.match(text,/Mobility: On, standby \(add EndpointPool/);assert.match(text,/TCP \/ TLS: Ready, starts when used/);
});
test('the feature list asks to connect when no session is active',async()=>{
    const f=fixture();const task=f.run('refresh()');const s=status('disconnected',false);s.active=false;s.modules=[{name:'MORPH',state:'active'}];
    await finish(f,f.next('/api/status'),s);await task;
    assert.equal(f.get('modulelist').textContent,'Connect to see live feature status.');
});

test('post-quantum renewal is shown only for a live session',async()=>{
    const f=fixture(); const t=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('authenticated',true),continuous_pq:'active',pq_renewed_at:new Date(Date.now()-3*60000).toISOString()});await t;
    assert.equal(f.get('pqnote').hidden,false);
    assert.match(f.get('pqnote').textContent,/^Post-quantum: on \(ML-KEM-768 \+ X25519\), key renewed 3 minutes ago$/);
    const off=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('disconnected',false),continuous_pq:'active'});await off;
    assert.equal(f.get('pqnote').hidden,true);
});

test('what happens to IPv6 is shown while the VPN is on',async()=>{
    const f=fixture();
    for(const [ipv6,active,want] of [['tunnel',true,/^IPv6: goes through the VPN\.$/],['blocked',true,/^IPv6: blocked, so it cannot leak\./],[undefined,true,/^$/],['tunnel',false,/^$/]]){
        const t=f.run('refresh()');
        await finish(f,f.next('/api/status'),{...status(active?'authenticated':'disconnected',active),ipv6});await t;
        assert.match(f.get('ipv6note').textContent,want);
        assert.equal(f.get('ipv6note').hidden,String(want)==='/^$/');
    }
});

test('a move to a backup server is explained',async()=>{
    const f=fixture();
    for(const [state,backup,want] of [['switching_server',{server:'Two',instead_of:'One',switching:true},/^Moving to Two\. Your internet stays blocked/],['switching_server',{server:'Two',instead_of:'One',switching:false},/^Moving to Two/],['authenticated',{server:'Two',instead_of:'One',switching:false},/^Using Two, because One stopped working/],['authenticated',undefined,/^$/]]){
        const t=f.run('refresh()');
        await finish(f,f.next('/api/status'),{...status(state,true),connected:state==='authenticated',backup});await t;
        assert.match(f.get('backupnote').textContent,want);
        assert.equal(f.get('disconnect').disabled,false,'OFF must work during a move');
    }
});

test('a block left by a crashed session is announced and restored only on confirmation',async()=>{
    const f=fixture();let task=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status(),blocked_by_earlier_session:true});await task;
    assert.equal(f.get('blocked').hidden,false);assert.equal(f.get('restore').disabled,false);
    f.run('confirm=()=>false');f.get('restore').onclick();await tick();assert.throws(()=>f.next('/api/restore'),/missing/);
    f.run('confirm=()=>true');task=f.get('restore').onclick();await tick();
    const post=f.next('/api/restore');assert.equal(post.options.method,'POST');assert.equal(f.get('restore').disabled,true);
    f.respond(post,{});await tick();await finish(f,f.next('/api/status'),{...status(),blocked_by_earlier_session:false});await task;
    assert.equal(f.get('blocked').hidden,true);assert.equal(f.get('restore').disabled,true);
});

test('the block notice never shows for a running session or an unknown status',async()=>{
    const f=fixture();let task=f.run('refresh()');
    await finish(f,f.next('/api/status'),{...status('authenticated',true),blocked_by_earlier_session:true});await task;
    assert.equal(f.get('blocked').hidden,true);
    task=f.run('refresh()');await finish(f,f.next('/api/status'),{...status(),blocked_by_earlier_session:'yes'});await task;
    assert.equal(f.get('blocked').hidden,true);
    task=f.run('refresh()');f.next('/api/status').reject(Error('fixture'));await task;
    assert.equal(f.get('blocked').hidden,true);assert.equal(f.get('restore').disabled,true);
});

test('a tunnel without internet is said in plain words',async()=>{
    const f=fixture();
    const show=async extra=>{const r=f.run('refresh()');await finish(f,f.next('/api/status'),{...status('authenticated',true),...extra});await r;return [f.get('state').textContent,f.get('problemnote').textContent,f.get('problemnote').hidden];};
    let [state,note,hidden]=await show({internet:'blocked'});
    assert.equal(state,'Connected, but no internet');assert.match(note,/does not pass your traffic on.*chimera-setup\.sh check/);assert.equal(hidden,false);
    [state,note]=await show({internet:'no_dns'});assert.equal(state,'Connected, but no internet');assert.match(note,/website names/);
    [state,note,hidden]=await show({internet:'ok'});assert.equal(state,'Connected');assert.equal(note,'');assert.equal(hidden,true);
    [state,note]=await show({connected:false,connection_state:'no_handshake'});assert.match(note,/server does not answer/);
});

test('the choices come from the app and a refused one is put back',async()=>{
    const f=fixture();const load=f.run('loadChoices()');f.respond(f.next('/api/settings'),{hiding:'light',auto_connect:true,autostart:false});await load;
    assert.equal(f.get('hiding').value,'light');assert.equal(f.get('autoconnect').checked,true);assert.equal(f.get('autostart').checked,false);
    f.get('hiding').value='strong';const one=f.get('hiding').onchange();await tick();let post=f.next('/api/settings');
    assert.deepEqual(JSON.parse(post.options.body),{hiding:'strong'});f.respond(post,{hiding:'strong',auto_connect:true,autostart:false});await one;
    f.get('autostart').checked=true;const two=f.get('autostart').onchange();await tick();post=f.next('/api/settings');
    post.resolve({ok:false,status:409,text:async()=>'install Chimera first'});await tick();
    f.respond(f.next('/api/settings'),{hiding:'strong',auto_connect:true,autostart:false});await two;
    assert.equal(f.get('autostart').checked,false);assert.match(f.get('message').textContent,/install Chimera first/);
});

test('hiding says whether the server takes part',async()=>{
    const f=fixture();
    const show=async(extra,connected=true)=>{const r=f.run('refresh()');await finish(f,f.next('/api/status'),{...status(connected?'authenticated':'disconnected',connected),...extra});await r;return [f.get('hidingnote').hidden,f.get('hidingnote').textContent];};
    let [hidden,text]=await show({hiding:{mode:'strong',both_ways:true,covers:5}});assert.equal(hidden,false);assert.match(text,/both directions/);
    [hidden,text]=await show({hiding:{mode:'light',both_ways:false,covers:0}});assert.match(text,/1\.0\.7 or newer/);
    [hidden]=await show({hiding:{mode:'off',both_ways:false,covers:0}});assert.equal(hidden,true);
    [hidden]=await show({});assert.equal(hidden,true);
    [hidden]=await show({hiding:{mode:'strong',both_ways:true}},false);assert.equal(hidden,true);
});

test('setting up a server asks about its key, forgets the password and adds the server',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    f.get('setuphost').value='203.0.113.7';f.get('setupuser').value='root';f.get('setuppassword').value='fixture-word';f.get('setupdevice').value='laptop';f.get('setupport').value='22';f.get('setupkey').files=[];
    f.run('setTimeout=()=>1');
    f.get('setupstart').onclick();await tick();let post=f.next('/api/server-setup');let sent=JSON.parse(post.options.body);
    assert.equal(sent.host,'203.0.113.7');assert.equal(sent.password,'fixture-word');assert.equal(sent.fingerprint,'');
    f.respond(post,{});await tick();f.respond(f.next('/api/server-setup'),{running:false,steps:['Connecting'],fingerprint:'SHA256:abc'});await tick();await tick();
    assert.equal(f.get('setupconfirm').hidden,false);assert.equal(f.get('setupfingerprint').textContent,'SHA256:abc');
    f.get('setupyes').onclick();await tick();post=f.next('/api/server-setup');assert.equal(JSON.parse(post.options.body).fingerprint,'SHA256:abc');
    f.respond(post,{});await tick();f.respond(f.next('/api/server-setup'),{running:false,steps:['Connecting','Done'],result:{name:'My server',profile:'[Interface]\nPrivateKey = x'}});await tick();await tick();
    assert.equal(f.get('setuppassword').value,'');assert.equal(f.run('setupRequest'),null);assert.equal(f.run('sessionProfiles.size'),1);
    assert.equal(f.run('[...sessionProfiles.values()][0].name'),'My server');assert.match(f.get('message').textContent,/ready/);
});

test('saying no to an unknown server sends nothing more',async()=>{
    const f=blankFields(fixture());f.run('setTimeout=()=>1');f.get('setuphost').value='203.0.113.7';f.get('setuppassword').value='fixture-word';f.get('setupkey').files=[];
    f.get('setupstart').onclick();await tick();f.respond(f.next('/api/server-setup'),{});await tick();
    f.respond(f.next('/api/server-setup'),{running:false,steps:[],fingerprint:'SHA256:abc'});await tick();await tick();
    f.get('setupno').onclick();await tick();assert.throws(()=>f.next('/api/server-setup'),/missing/);assert.equal(f.get('setuppassword').value,'');assert.equal(f.run('setupRequest'),null);
});

test('importing a file adds it under its own free name',async()=>{
    const f=blankFields(fixture());const load=f.run('loadServers()');f.respond(f.next('/api/servers'),{stored:false,profiles:[],selected:-1});await load;
    const add=async()=>{f.get('import').files=[{name:'laptop.conf',size:12,text:async()=>'[Interface]\n'}];await f.get('import').onchange();};
    await add();await add();
    assert.deepEqual([...f.run('[...sessionProfiles.values()].map(p=>p.name)')],['laptop','laptop 2']);
});

test('the page needs nothing that the browser part of an older phone lacks',()=>{
    // Android 11 comes with Chrome 83; without updates it stays there.
    assert.doesNotMatch(source,/\.replaceAll\(|\?\?=|\|\|=|&&=|\.at\(|Promise\.any|structuredClone|Object\.hasOwn|\.findLast|\.toSorted|randomUUID/);
});

test('a page that opens while connected does not ask for ON',async()=>{
    const f=fixture();f.run("say(readyToConnect)");
    let r=f.run('refresh()');await finish(f,f.next('/api/status'),status());await r;
    assert.equal(f.get('message').textContent,'Ready. Press ON to connect.');
    r=f.run('refresh()');await finish(f,f.next('/api/status'),status('authenticated',true));await r;
    assert.equal(f.get('message').textContent,'');
});

test('blocking says what it does, and nothing when it is off',async()=>{
    const f=fixture(),note=f.get('blockingnote');
    for(const [blocking,want] of [[{state:'off'},''],[{state:'on',names:91234,blocked:1050},'91,234 addresses are blocked. Requests stopped in this connection: 1,050'],[{state:'old_server'},'too old'],[undefined,'']]){
        f.run(`showBlocking(${JSON.stringify({connected:true,blocking})})`);
        assert.equal(note.hidden,want==='');assert.ok(note.textContent.includes(want));
    }
});
test('the speed test shows each result as it comes',()=>{
    const f=fixture();
    f.run("showSpeed({running:true,step:'upload',ping:12,download:345.6})");
    assert.equal(f.get('speedresult').textContent,'Response time: 12 ms\nDownload: 346 Mbit/s\nMeasuring the upload…');
    assert.equal(f.get('speedstart').textContent,'Stop');
    f.run("showSpeed({running:false,ping:12,download:3.44,error:'stopped'})");
    assert.equal(f.get('speedresult').textContent,'Response time: 12 ms\nDownload: 3.4 Mbit/s\nNot finished: stopped');
    assert.equal(f.get('speedstart').textContent,'Test the speed');
});

test('two servers in a row: says who is seen, and never shows a lost choice as none',async()=>{
    const f=fixture(),note=f.get('secondnote');
    f.run("showSecond({active:true,second_server:'connected',second_server_name:'Oslo'})");
    assert.match(note.textContent,/websites see Oslo/); assert.equal(note.hidden,false);
    f.run("showSecond({active:true,second_server:'waiting',second_server_name:'Oslo'})"); assert.match(note.textContent,/connecting to Oslo/);
    f.run("showSecond({active:true})"); assert.equal(note.hidden,true);
    f.run('showSecond(null)'); assert.equal(note.hidden,true);
    assert.match(f.run("connectionProblem({active:true,connected:false,connection_state:'second_server_silent',second_server_name:'Oslo'})"),/Oslo does not answer/);
    f.run("sessionProfiles.set('a',{name:'Home',config:'x'});showChoices({hiding:'off',second_server:'Oslo'})");
    assert.equal(f.get('secondserver').value,'Oslo');
});
