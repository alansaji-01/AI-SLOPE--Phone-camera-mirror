'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto'),tls=require('node:tls'),os=require('node:os'),path=require('node:path'),fs=require('node:fs');
const {once}=require('node:events'),{execFileSync}=require('node:child_process');
const {identity,qr}=require('../windows/pairing.cjs');
const {Reader,Avc,parseNals}=require('../windows/media.cjs');
const {receiver,privateV4}=require('../windows/receiver.cjs');
function uint(n){const b=Buffer.alloc(4);b.writeUInt32BE(n);return b}
const mode=(w,h,f,mic)=>Buffer.concat([w,h,f,mic].map(uint));
function pkt(type,ts,b){const p=Buffer.alloc(13);p[0]=type;p.writeBigUInt64BE(BigInt(ts),1);p.writeUInt32BE(b.length,9);return Buffer.concat([p,b])}
async function wait(fn){for(let i=0;i<150;i++){if(fn())return;await new Promise(r=>setTimeout(r,20))}assert.fail('timed out')}
async function phone(info,key){
  const sock=tls.connect({host:'127.0.0.1',port:info.port,ca:info.cert,minVersion:'TLSv1.3',checkServerIdentity:(_host,c)=>{
    if(crypto.createHash('sha256').update(c.raw).digest('hex').slice(0,20)!==key.slice(0,20))return Error('certificate mismatch');
  }});
  sock.on('error',()=>{});
  await once(sock,'secureConnect');
  assert.equal(sock.getProtocol(),'TLSv1.3');
  const ack=once(sock,'data');sock.write(key.slice(-8,-4));sock.write(key.slice(-4));return {sock,status:(await ack)[0][0]};
}
test('private address scope, QR and temporary identity',()=>{
  for(const good of ['192.168.33.2','172.16.5.2','172.31.0.1','10.4.5.3'])assert(privateV4(good));
  for(const bad of ['127.0.0.1','172.32.5.5','192.168.1.987','0.0.0.0','8.8.8.8','192.168.1.1:123'])assert(!privateV4(bad));
  const a=identity(),b=identity();assert.notEqual(a.pin,b.pin);
  const crt=new crypto.X509Certificate(a.cert);assert(crt.verify(crt.publicKey));
  const m=qr('ultracam://pair?ip=192.168.100.123&key='+a.pin+'12345678');assert.equal(m.length,37);assert(m.every(r=>/^[01]{37}$/.test(r)));
});
test('bounded fragmented input, invalid modes and corrupt media',()=>{
  const packets=[];const r=new Reader(m=>assert.equal(m.width,3840),(...p)=>packets.push(p));
  const b=Buffer.concat([mode(3840,2160,60,1),pkt(1,7,Buffer.from('abc')),pkt(2,14,Buffer.alloc(20))]);
  for(const n of b)r.feed(Buffer.from([n]));
  assert.equal(packets.length,2);assert.equal(packets[0][2].toString(),'abc');
  assert.throws(()=>r.feed(pkt(1,4,Buffer.from([1]))));
  for(let bad of [[0,0,30,0],[3840,2160,120,0],[1280,720,60,3]])assert.throws(()=>new Reader(()=>{},()=>{}).feed(mode(...bad)));
  const bad=Buffer.alloc(13);bad[0]=1;bad.writeUInt32BE(8388609,9);
  assert.throws(()=>new Reader(()=>{},()=>{}).feed(Buffer.concat([mode(1920,1080,30,0),bad])));
  assert.throws(()=>new Reader(()=>{},()=>{}).feed(Buffer.concat([mode(1920,1080,30,0),pkt(2,3,Buffer.alloc(20))])));
  assert.throws(()=>parseNals(Buffer.from([0,0,0,99,12,13])));
  const av=new Avc();assert.equal(av.accept(Buffer.from([0,0,0,1,65,2,3])),null);
});
test('UI scripts parse and files contain no external web assets',()=>{
  for(const p of ['../android/phone.html','../windows/studio.html']){
    const html=fs.readFileSync(path.join(__dirname,p),'utf8');
    new Function(html.split('<script>')[1].split('</script>')[0]);
    assert(!/(?:src|href)=["']https?:/.test(html));
  }
});
test('loopback control, pin mismatch, stale code, connection reset and cleanup',{timeout:10000},async t=>{
  const s=receiver({test:true});t.after(()=>s.close());let info=await s.start(),url=info.url;
  assert.equal((await fetch(new URL('/state',url))).status,403);
  assert.equal((await fetch(url+'state',{headers:{origin:'https://example.org'}})).status,403);
  assert.equal((await fetch(url+'quit',{method:'POST'})).status,403);
  const state=await (await fetch(url+'state')).json();
  assert.equal(state.key.length,28);
  await assert.rejects(phone(info,'xx'+state.key.slice(2)),/certificate mismatch/);
  const bad=await phone(info,state.key.slice(0,-1)+(state.key.endsWith('0')?'1':'0'));assert.equal(bad.status,0);bad.sock.destroy();
  const accepted=await phone(info,state.key);assert.equal(accepted.status,1);assert.equal(s.state().key,'');
  accepted.sock.write(mode(0,0,1,2));await wait(()=>!s.state().paired);
  assert.notEqual(s.state().key,state.key);const stale=await phone(info,state.key);assert.equal(stale.status,0);stale.sock.destroy();
});
for(const [w,h,f,mic] of [[1280,720,30,1],[3840,2160,60,0]]){
  test('TLS ingest, local preview and MKV decode '+w+'x'+h+' at '+f+' fps'+(mic?' with PCM':''),{timeout:35000},async t=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ultracam-'));
    const s=receiver({test:true,dir});t.after(()=>{s.close();fs.rmSync(dir,{recursive:true,force:true})});
    const info=await s.start(),url=info.url,origin=new URL(url).origin;
    const post=async op=>{const r=await fetch(url+op,{method:'POST',headers:{origin,'x-ultracam':'studio'}});assert.equal(r.status,200);return r.json()};
    const raw=execFileSync('ffmpeg',['-v','error','-f','lavfi','-i','testsrc2=s='+w+'x'+h+':r='+f,'-frames:v','15','-c:v','libx264','-threads','3','-preset','ultrafast','-tune','zerolatency','-crf','28','-x264-params','aud=1:keyint=5:scenecut=0:repeat-headers=1','-f','h264','pipe:1'],{maxBuffer:32*1024*1024});
    const frames=[];
    for(const n of parseNals(raw)){
      if((n[0]&31)===9)frames.push([]);
      frames.at(-1).push(Buffer.from([0,0,0,1]),n);
    }
    assert.equal(frames.length,15);
    let key=s.state().key;
    const {sock,status}=await phone(info,key);assert.equal(status,1);
    const reader=(await fetch(url+'stream')).body.getReader();
    sock.write(mode(w,h,f,mic));
    function send(i){
      const ts=10000+Math.round(i*1000/f);
      sock.write(pkt(1,ts,Buffer.concat(frames[i])));
      if(mic)sock.write(pkt(2,ts,Buffer.alloc(96000/f)));
    }
    send(0);const preview=await reader.read();assert.equal(preview.value[0],1);assert(s.state().live);
    assert.equal(fs.readdirSync(dir).length,0);
    assert((await post('record')).recording);
    for(let i=1;i<15;i++)send(i);
    await wait(()=>s.state().recordMs>=Math.round(8*1000/f));
    await new Promise(r=>setTimeout(r,100));
    const done=await post('finish');assert(done.last.endsWith('.mkv'));
    const file=path.join(dir,done.last);
    const probe=JSON.parse(execFileSync('ffprobe',['-v','error','-show_streams','-count_frames','-of','json',file],{encoding:'utf8'}));
    assert.equal(probe.streams[0].codec_name,'h264');assert.equal(probe.streams[0].width,w);assert.equal(probe.streams[0].height,h);assert.equal(+probe.streams[0].nb_read_frames,10);
    assert.equal(probe.streams.length,1+mic);if(mic)assert.equal(probe.streams[1].codec_name,'pcm_s16le');
    execFileSync('ffmpeg',['-v','error','-xerror','-threads','3','-i',file,'-f','null','-']);
    await reader.cancel();await post('disconnect');sock.destroy();assert(!s.state().paired);
  });
}
