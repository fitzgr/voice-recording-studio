'use strict';
(()=>{
const el=id=>document.getElementById(id), receiver=!!el('createInvite'), say=s=>{if(receiver && el('inviteStatus'))el('inviteStatus').textContent=s;el('transferStatus').textContent=s;log(s)};
function log(s){let e=el('diagnostics');e.textContent=(e.textContent+new Date().toLocaleTimeString()+' '+s+'\n').split('\n').slice(-200).join('\n');e.scrollTop=e.scrollHeight}
el('copyDiagnostics').onclick=async()=>{try{await navigator.clipboard.writeText(el('diagnostics').textContent);say('Diagnostics copied')}catch(e){say('Clipboard unavailable; select and copy the diagnostic text.')}};

log('Exchange 1.46 | '+(receiver?'receiver':'sender')+' | online='+navigator.onLine);

let pc,dc,expected,root,approved=false,remoteApproved=false,pending=null,ack=null,running=false,expires=0,sessionId='',senderAssignment=null;
const hash=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),x=>x.toString(16).padStart(2,'0')).join('');
const json=x=>JSON.stringify(x), parse=s=>JSON.parse(s);
function close(){if(el('copyInvite'))el('copyInvite').disabled=true;if(el('copyAnswer'))el('copyAnswer').disabled=true;if(el('expiryInfo'))el('expiryInfo').textContent='';approved=remoteApproved=false;pending=null;if(ack){ack.reject(Error('Disconnected'));ack=null}if(dc)dc.close();if(pc)pc.close();dc=pc=null;el('sendFiles')&&(el('sendFiles').disabled=true);el('authorize')&&(el('authorize').disabled=true)}
function fail(e){say(e.message||String(e));close()}
function send(x){if(dc?.readyState!=='open')throw Error('Not connected');dc.send(json(x))}
async function code(){const a=pc.localDescription.sdp.match(/a=fingerprint:([^\r\n]+)/)?.[1],b=pc.remoteDescription.sdp.match(/a=fingerprint:([^\r\n]+)/)?.[1];if(!a||!b)throw Error('Missing certificate fingerprint');el('pairCode').textContent='Compare this verification code by phone: '+(await hash(new TextEncoder().encode([a,b].sort().join('|')+'|'+sessionId))).slice(0,16)}
function setup(){close();pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});pc.onicecandidate=e=>{if(e.candidate)log('ICE candidate: '+(e.candidate.type||'unknown')+' / '+(e.candidate.protocol||'unknown'));else log('ICE candidate gathering ended')};pc.onicecandidateerror=e=>log('ICE server error '+e.errorCode+' (address omitted)');pc.onicegatheringstatechange=()=>log('ICE gathering: '+pc?.iceGatheringState);pc.oniceconnectionstatechange=()=>log('ICE connection: '+pc?.iceConnectionState);pc.onsignalingstatechange=()=>log('Signaling: '+pc?.signalingState);const owner=pc;pc.onconnectionstatechange=()=>{if(owner!==pc)return;log('Connection: '+pc?.connectionState);if(pc&&['failed','closed'].includes(pc.connectionState))fail(Error('Direct connection failed or closed. Create a fresh invitation.'))};return pc}
async function gather(){
const p=pc,label=el('discoveryTime'),started=Date.now();say('Discovering network addresses...');
const tick=()=>{let sec=Math.floor((Date.now()-started)/1000);label.textContent='Network discovery: '+sec+' / 45 seconds'};
tick();let interval=setInterval(tick,250);
try{
  await new Promise((resolve,reject)=>{
    let timer;
    function finish(error){
      clearInterval(timer);
      p.removeEventListener('icegatheringstatechange',check);
      error ? reject(error) : resolve();
    }
    function check(){
      if(pc!==p || p.signalingState==='closed')return finish(Error('Discovery cancelled'));
      const elapsed=Date.now()-started;
      const sdp=p.localDescription?.sdp||'';
      if(p.iceGatheringState==='complete')return finish();
      // The answering browser starts connectivity checks before the manual reply.
      // Take a snapshot once a mapped address is available, without stopping ICE.
      if(!receiver && elapsed>=500 && /^a=candidate:.* typ srflx\b/m.test(sdp)){
        log('Mapped address available. Preparing early response.');
        return finish();
      }
      if(elapsed>=45000){
        if(/^a=candidate:/m.test(sdp))return finish();
        finish(Error('Network discovery timed out without candidates'));
      }
    }
    timer=setInterval(check,100);
    p.addEventListener('icegatheringstatechange',check);
    check();
  });
  if(!/a=candidate:/m.test(p.localDescription?.sdp||''))throw Error('No network candidates discovered');label.textContent=p.iceGatheringState==='complete'?'Discovery finished':'Using available network addresses';log('Network candidates available: '+(p.localDescription.sdp.match(/a=candidate:/g)||[]).length)}finally{clearInterval(interval)}
}
function attach(c){dc=c;c.binaryType='arraybuffer';c.onopen=async()=>{try{if(Date.now()>expires)throw Error('Invitation expired');await code();say('Connected. Compare verification codes before approving.');if(receiver)el('authorize').disabled=false}catch(e){fail(e)}};c.onclose=()=>{if(dc===c){close();say('Disconnected. Saved files remain intact.')}};c.onerror=()=>fail(Error('Data channel error'));let queue=Promise.resolve();c.onmessage=e=>{queue=queue.then(()=>message(e.data)).catch(fail)}}
function valid(a){return a?.version===1&&/^[a-zA-Z0-9-]{1,80}$/.test(a.id)&&Array.isArray(a.sessions)&&a.sessions.length&&a.sessions.every(s=>/^[a-z0-9_]{1,100}$/.test(s.id)&&Array.isArray(s.prompts)&&s.prompts.every(p=>typeof p==='string'))}
async function message(data){
if(typeof data!=='string'){if(!receiver||!approved||!pending)throw Error('Unexpected binary data');pending.size+=data.byteLength;if(pending.size>pending.meta.size)throw Error('File exceeds declared size');pending.parts.push(data);return}
let m=parse(data);
if(!receiver){if(m.type==='approved'){remoteApproved=true;el('sendFiles').disabled=false;say('Receiver authorized. Compare codes, then click Send.');return}if(m.type==='ack'&&ack&&m.hash===ack.hash){ack.resolve(m);ack=null;return}throw Error('Unexpected receiver message')}
if(!approved)throw Error('Receiver has not authorized transfer');
if(m.type==='file'){if(pending)throw Error('File already in progress');let s=expected.sessions.find(s=>s.id===m.session);if(m.assignment!==expected.id||!s||!Number.isInteger(m.index)||m.index<0||m.index>=s.prompts.length||!Number.isInteger(m.size)||m.size<=44||m.size>32*1024*1024||!/^[a-f0-9]{64}$/.test(m.hash))throw Error('Invalid file metadata');let d=await root.getDirectoryHandle(expected.id,{create:true});d=await d.getDirectoryHandle(s.id,{create:true});d=await d.getDirectoryHandle('audio',{create:true});let name='clip_'+String(m.index+1).padStart(3,'0')+'.wav';try{let f=await (await d.getFileHandle(name)).getFile();if(f.size===m.size&&await hash(await f.arrayBuffer())===m.hash){send({type:'ack',hash:m.hash,result:'unchanged'});return}name=name.replace('.wav','_'+m.hash+'.wav')}catch(e){if(e.name!=='NotFoundError')throw e}pending={meta:m,d,name,parts:[],size:0};send({type:'ack',hash:m.hash,result:'ready'});return}
if(m.type==='end'){if(!pending||pending.meta.hash!==m.hash)throw Error('Unexpected file end');let p=pending,b=await new Blob(p.parts).arrayBuffer();if(b.byteLength!==p.meta.size||await hash(b)!==m.hash)throw Error('Checksum mismatch');let v=new DataView(b);if(v.getUint32(0)!==0x52494646||v.getUint32(8)!==0x57415645||v.getUint32(12)!==0x666d7420||v.getUint16(20,true)!==1||v.getUint16(22,true)!==1||v.getUint16(34,true)!==16||v.getUint32(36)!==0x64617461||v.getUint32(40,true)!==b.byteLength-44)throw Error('Invalid PCM WAV');let h=await p.d.getFileHandle(p.name,{create:true}),w=await h.createWritable();await w.write(b);await w.close();pending=null;send({type:'ack',hash:m.hash,result:'received'});say('Verified and saved '+p.meta.session+'/'+p.name);return}
if(m.type==='done'){say('Transfer complete. '+m.count+' recordings checked.');return}throw Error('Unknown message')
}
function waitAck(h){return new Promise((resolve,reject)=>{let timer=setTimeout(()=>{ack=null;reject(Error('Receiver acknowledgement timed out'))},60000);ack={hash:h,resolve:m=>{clearTimeout(timer);resolve(m)},reject:e=>{clearTimeout(timer);reject(e)}}})}
async function guarded(fn){try{await fn()}catch(e){fail(e)}}
async function copyPair(id){if(Date.now()>expires){say('Invitation expired. Create a fresh invitation.');return}let value=el(id).value;if(!value)return;try{await navigator.clipboard.writeText(value);say(id==='invite'?'Invitation copied. Send it privately to the recorder.':'Response copied. Send it privately to the receiver.')}catch(e){el(id).focus();el(id).select();say('Clipboard unavailable. Press Ctrl+C or Command+C to copy selected text.')}}
if(receiver)el('copyInvite').onclick=()=>copyPair('invite');else el('copyAnswer').onclick=()=>copyPair('answer');
el('disconnect').onclick=()=>{close();say('Disconnected')};
if(receiver){
let rememberedRoot=null, receiverDb=null, configRevision=0;
function openReceiverDb(){return new Promise((ok,no)=>{let r=indexedDB.open('remote-studio-receiver-v1',1);r.onupgradeneeded=()=>r.result.createObjectStore('settings');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)})}
function config(type,fn){return new Promise((ok,no)=>{let t=receiverDb.transaction('settings',type),r=fn(t.objectStore('settings'));t.oncomplete=()=>ok(r.result);t.onerror=t.onabort=()=>no(t.error)})}
function assignmentLabel(name){el('expectedName').textContent=name+' | '+(expected.name||expected.id)}
function folderLabel(){el('destName').textContent=root?'Receiving folder: '+root.name:rememberedRoot?'Remembered folder: '+rememberedRoot.name+' (permission required)':'No receiving folder selected';el('reconnectDestination').hidden=!rememberedRoot||!!root}
const ready=(async()=>{try{receiverDb=await openReceiverDb();let rev=configRevision,a=await config('readonly',s=>s.get('assignment')),h=await config('readonly',s=>s.get('folder'));if(rev!==configRevision)return;if(valid(a?.data)){expected=a.data;assignmentLabel(a.filename||'Remembered assignment')}if(h){rememberedRoot=h;folderLabel();if(await h.queryPermission({mode:'readwrite'})==='granted'&&rev===configRevision){root=h;folderLabel()}}log('Receiver configuration restored')}catch(e){log('Receiver settings unavailable: '+e.name)}})();
el('chooseExpected').onclick=()=>el('expected').click();
el('expected').onchange=()=>guarded(async()=>{await ready;let f=el('expected').files[0];if(!f)return;let a=parse(await f.text());if(!valid(a))throw Error('Invalid assignment');close();configRevision++;expected=a;assignmentLabel(f.name);el('expected').value='';if(receiverDb)try{await config('readwrite',s=>s.put({data:a,filename:f.name},'assignment'))}catch(e){log('Could not persist assignment: '+e.name)}say('Assignment loaded: '+expected.name)});
el('destination').onclick=()=>guarded(async()=>{let h=await showDirectoryPicker({mode:'readwrite'});await ready;close();configRevision++;root=rememberedRoot=h;folderLabel();if(receiverDb)try{await config('readwrite',s=>s.put(h,'folder'))}catch(e){log('Could not persist receiving folder: '+e.name)}say('Receiving folder selected')});
el('reconnectDestination').onclick=()=>guarded(async()=>{let h=rememberedRoot;if(!h)return;if(await h.requestPermission({mode:'readwrite'})!=='granted'){say('Folder permission not granted');return}close();root=h;folderLabel();say('Receiving folder reconnected')});
el('createInvite').onclick=async()=>{
  const button=el('createInvite');
  if(button.disabled)return;
  const label=button.textContent;
  button.disabled=true;
  const progress=el('discoveryProgress');
  progress.hidden=false;
  el('discoveryTime').textContent=receiver?'Preparing invitation...':'Preparing response...';
  button.textContent='Creating invitation...';
  const status=el('inviteStatus');
  status.textContent='Checking assignment and receiving folder...';
  try{
    await ready;
    if(!root||!valid(expected))throw Error('Choose folder and original assignment first');
    el('invite').value='';
    el('answer').value='';
    say('Creating secure invitation...');
    setup();
    sessionId=crypto.randomUUID();
    expires=Date.now()+150*60000;
    attach(pc.createDataChannel('recordings',{ordered:true}));
    await pc.setLocalDescription(await pc.createOffer());
    await gather();
    el('invite').value=json({version:1,id:sessionId,assignment:expected.id,expires,sdp:pc.localDescription.toJSON()});
    el('copyInvite').disabled=false;
    el('expiryInfo').textContent='Expires at '+new Date(expires).toLocaleTimeString();
    
    say('Invitation ready. Copy it below and send it privately.');
  }catch(e){
    el('discoveryTime').textContent='';
    fail(e);
    status.textContent='Invitation failed: '+(e.message||String(e))+'. Check Connection diagnostics below and retry.';
  }finally{
    progress.hidden=true;
    el('discoveryTime').textContent='';
    button.disabled=false;
    button.textContent=label;
  }
};
el('approve').onclick=()=>guarded(async()=>{let a=parse(el('answer').value);if(!pc||a.id!==sessionId||Date.now()>expires||a.sdp?.type!=='answer')throw Error('Invalid or expired response');await pc.setRemoteDescription(a.sdp);say('Connecting...')});
el('authorize').onclick=()=>guarded(async()=>{if(!confirm('Have you compared the verification code with the announcer? Authorize files for this assignment?'))return;approved=true;send({type:'approved'});el('authorize').disabled=true;say('Authorized; waiting for recordings.')});
}else{
el('transferOpen').onclick=()=>{if(!assignment||busy)return say('Load an assignment and finish recording first');el('exchange').hidden=false};
el('acceptInvite').onclick=async()=>{
  const button=el('acceptInvite');
  if(button.disabled)return;
  button.disabled=true;
  const progress=el('discoveryProgress');
  progress.hidden=false;
  el('discoveryTime').textContent=receiver?'Preparing invitation...':'Preparing response...';
  let peer;
  try{
    if(!assignment||busy||!el('consent').checked)throw Error('Load assignment, confirm consent and finish current recording');let a=parse(el('invite').value);if(a.version!==1||a.assignment!==assignment.id||a.sdp?.type!=='offer'||Date.now()>a.expires||a.expires>Date.now()+151*60000)throw Error('Invalid or expired invitation');
    el('answer').value='';
    say('Preparing connection response...');
    peer=setup();
    senderAssignment=assignment;
    sessionId=a.id;
    expires=a.expires;
    peer.ondatachannel=e=>{if(peer===pc)attach(e.channel)};
    await peer.setRemoteDescription(a.sdp);
    await peer.setLocalDescription(await peer.createAnswer());
    if(peer!==pc)return;
    await gather();
    if(peer!==pc)return;
    el('answer').value=json({id:sessionId,sdp:peer.localDescription.toJSON()});
    el('copyAnswer').disabled=false;
    say('Response ready. Copy and send it privately now. Ask the receiver to click Connect right away.');
  }catch(e){
    if(!peer || peer===pc)fail(e);
  }finally{
    progress.hidden=true;
    el('discoveryTime').textContent='';
    button.disabled=false;
  }
};
el('sendFiles').onclick=()=>guarded(async()=>{if(running||busy||!remoteApproved||assignment!==senderAssignment||!el('consent').checked)throw Error('Assignment changed, recording busy or consent missing');if(!confirm('Have you compared verification codes? Send all saved recordings for this assignment?'))return;running=true;lock(true);el('sendFiles').disabled=true;try{let count=0;for(let s of assignment.sessions)for(let i=0;i<s.prompts.length;i++){let b=await get(s.id,i);if(!b)continue;let a=await b.arrayBuffer(),h=await hash(a),p=waitAck(h);send({type:'file',assignment:assignment.id,session:s.id,index:i,size:a.byteLength,hash:h});let r=await p;if(r.result==='ready'){for(let offset=0;offset<a.byteLength;offset+=16384){while(dc&&dc.bufferedAmount>262144)await new Promise(ok=>setTimeout(ok,20));if(!dc||dc.readyState!=='open')throw Error('Disconnected');dc.send(a.slice(offset,offset+16384))}p=waitAck(h);send({type:'end',hash:h});r=await p}if(!['received','unchanged'].includes(r.result))throw Error('Unexpected acknowledgement');say(++count+' recordings verified: '+s.id+' / '+(i+1)+' ('+r.result+')')}send({type:'done',count});say('Complete: '+count+' recordings verified. Local originals retained.')}finally{running=false;lock(false);el('sendFiles').disabled=!remoteApproved}});
}
})();
