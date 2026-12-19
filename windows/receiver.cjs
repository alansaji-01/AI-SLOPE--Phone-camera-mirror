'use strict';
const os=require('node:os'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const tls=require('node:tls'),http=require('node:http'),net=require('node:net'),{spawn}=require('node:child_process');
const {identity,qr}=require('./pairing.cjs'),{Avc,Recording,Reader}=require('./media.cjs');
function privateV4(ip){return net.isIPv4(ip)&&/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)}
function interfaces(){
  const out=[];
  for(const [name,values] of Object.entries(os.networkInterfaces()))for(const v of values||[]){
    if(!v.internal&&privateV4(v.address))out.push({name,ip:v.address});
  }
  return out.sort((a,b)=>rank(a)-rank(b));
  function rank(o){return /vEthernet|Virtual|VMware|WSL|VPN|Hyper-V|docker/i.test(o.name)?3:/wi-?fi|wireless/i.test(o.name)?0:1}
}
function launch(url){
  if(process.platform!=='win32')return;
  const paths=[process.env['ProgramFiles(x86)'],process.env.ProgramFiles,process.env.LOCALAPPDATA].filter(Boolean);
  const app=paths.flatMap(p=>[path.join(p,'Microsoft','Edge','Application','msedge.exe'),path.join(p,'Google','Chrome','Application','chrome.exe')]).find(p=>fs.existsSync(p));
  const windir=process.env.SystemRoot||'C:\\Windows';
  const child=app?spawn(app,['--app='+url,'--window-size=1180,780'],{stdio:'ignore',detached:true}):spawn(path.join(windir,'explorer.exe'),[url],{stdio:'ignore',detached:true});
  child.once('error',()=>console.error('Open the displayed local link in Microsoft Edge.'));child.unref();
}
function receiver(opts={}){
  const dir=opts.dir||path.join(os.homedir(),'Videos','UltraCam');
  const {key,cert,pin}=identity(),prefix='/'+crypto.randomBytes(24).toString('hex')+'/';
  const available=opts.test?()=>[{name:'Loopback',ip:'127.0.0.1'}]:interfaces;
  let ip='',port=0,lan,active=null,mode=null,code='',expires=0,matrix=[],last='',notice='',warning='',fileError='';
  let started=0,frames=0,bits=0,fps=0,mbps=0,rec=null,seq=0,closing=false,seen=false,leaving=false,beat=Date.now(),binding=false;
  let role='Waiting for your phone',attempts=0,blockedUntil=0,previous=Date.now(),packets=0;
  const clients=new Set(),sockets=new Set();
  const finish=()=>{
    const saved=rec;rec=null;
    if(saved)try{last=saved.close()||last;if(!saved.file)notice='Recording ended before a key frame arrived.'}
    catch{fileError='Recording interrupted. Check the file and available disk space.'}
  };
  function rotate(){
    code=String(crypto.randomInt(100000000)).padStart(8,'0');expires=Date.now()+300000;
    matrix=ip?qr('ultracam://pair?ip='+ip+'&key='+pin+code):[];
  }
  function sessionEnd(sock){
    if(sock!==active)return;
    finish();active=null;mode=null;started=0;seq++;fps=mbps=frames=bits=0;
    role='Waiting for your phone';for(const c of clients)c.res.end();
    rotate();
  }
  function send(kind,ms,b){
    if(!clients.size)return;
    const h=Buffer.alloc(13);h[0]=kind;h.writeBigUInt64BE(BigInt(ms),1);h.writeUInt32BE(b.length,9);
    for(const c of clients){
      if(c.res.destroyed||c.res.writableEnded)continue;
      if(c.res.writableLength>3*1024*1024)c.wait=true;
      if(c.wait&&kind!==1)continue;
      if(c.res.writableLength>10*1024*1024){c.res.destroy();continue}
      c.wait=false;c.res.cork();c.res.write(h);c.res.write(b);c.res.uncork();
    }
  }
  function receive(sock){
    sock.setNoDelay(true);sock.setTimeout(6500,()=>sock.destroy());
    sock.on('error',()=>{});sock.on('close',()=>sessionEnd(sock));
    let auth=Buffer.alloc(8),got=0;const avc=new Avc();
    const reader=new Reader(m=>{mode=m;role='Starting camera'},(kind,ms,raw)=>{
      bits+=raw.length*8;
      if(++packets>900)throw Error('Traffic limit exceeded');
      let image;
      if(kind===1){
        image=avc.accept(raw);if(!image)return;
        if(!started){started=Date.now();role='Live'}
        frames++;send(image.key?1:2,ms,image.annex);
      }else if(started)send(3,ms,raw);
      if(rec)try{if(image)rec.video(ms,image,avc);else rec.audio(ms,raw)}
      catch{finish();fileError='Recording stopped. Check available storage and folder permissions.'}
    });
    sock.on('data',b=>{
      try{
        if(sock!==active){
          if(active||Date.now()<blockedUntil||Date.now()>expires||!code)return sock.destroy();
          const n=Math.min(8-got,b.length);b.copy(auth,got,0,n);got+=n;b=b.subarray(n);
          if(got<8)return;
          if(!crypto.timingSafeEqual(auth,Buffer.from(code))){
            if(++attempts>=5){blockedUntil=Date.now()+15000;attempts=0;rotate()}
            return sock.end(Buffer.from([0]));
          }
          attempts=0;active=sock;seq++;notice='';fileError='';role='Phone paired';code='';matrix=[];expires=0;
          sock.setTimeout(18000);sock.write(Buffer.from([1]));
        }
        if(b.length)reader.feed(b);
      }catch{notice='Incoming stream ended because its format was invalid.';sock.destroy()}
    });
  }
  async function bind(addr){
    if(binding||active||!available().some(i=>i.ip===addr))return false;
    binding=true;warning='';ip='';matrix=[];code='';
    try{
      for(const s of sockets)s.destroy();
      if(lan&&lan.listening)await new Promise(r=>lan.close(r));
      lan=tls.createServer({key,cert,minVersion:'TLSv1.3',handshakeTimeout:6000},receive);
      lan.maxConnections=6;
      lan.on('connection',s=>{
        if((opts.test?s.remoteAddress!=='127.0.0.1':!privateV4(s.remoteAddress))||active||Date.now()<blockedUntil){s.destroy();return}
        sockets.add(s);s.once('close',()=>sockets.delete(s));s.on('error',()=>{});
      });
      lan.on('tlsClientError',()=>{});
      await new Promise((resolve,reject)=>{
        lan.once('error',reject);lan.listen(opts.test?0:47982,addr,()=>{lan.off('error',reject);resolve()});
      });
      lan.on('error',()=>{warning='The phone listener stopped. Select the network again.'});
      port=lan.address().port;ip=addr;rotate();return true;
    }catch(e){warning=e.code==='EADDRINUSE'?'Port 47982 is busy. Close the other receiver and retry.':'Could not open this address. Check the network and retry.';return false}
    finally{binding=false}
  }
  function state(){
    return {ip,available:available(),key:code?pin+code:'',qr:matrix,seconds:Math.max(0,Math.ceil((expires-Date.now())/1000)),blocked:Math.max(0,Math.ceil((blockedUntil-Date.now())/1000)),role,mode,paired:!!active,live:!!started,session:seq,
      fps,mbps,recording:!!rec,recordMs:rec?.time||0,recordBytes:rec?.total||0,last,dir,warning,notice,fileError,elapsed:started?Date.now()-started:0,binding};
  }
  const ui=fs.readFileSync(path.join(__dirname,'studio.html'));
  const local=http.createServer(async(req,res)=>{
    try{
      const host='127.0.0.1:'+local.address().port;
      res.setHeader('Cache-Control','no-store');
      res.setHeader('Referrer-Policy','no-referrer');
      res.setHeader('X-Content-Type-Options','nosniff');
      res.setHeader('Cross-Origin-Resource-Policy','same-origin');
      res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
      const fail=(n=404)=>{res.writeHead(n);res.end()};
      if(req.headers.host!==host||!req.url.startsWith(prefix)||req.headers['sec-fetch-site']==='cross-site'||(req.headers.origin&&req.headers.origin!=='http://'+host))return fail(403);
      const part=req.url.slice(prefix.length);
      if(req.method==='GET'&&part===''){res.setHeader('Content-Type','text/html; charset=utf-8');return res.end(ui)}
      if(req.method==='GET'&&part==='stream'){
        if(!active||clients.size>=3)return fail(409);
        res.writeHead(200,{'Content-Type':'application/octet-stream'});res.flushHeaders();
        const c={res,wait:true};clients.add(c);res.on('close',()=>clients.delete(c));return;
      }
      res.setHeader('Content-Type','application/json');
      if(req.method==='GET'&&part==='state'){seen=true;leaving=false;beat=Date.now();return res.end(JSON.stringify(state()))}
      if(req.method!=='POST'||req.headers['x-ultracam']!=='studio'||req.headers.origin!=='http://'+host)return fail(403);
      if(part==='rotate'&&!active&&ip)rotate();
      else if(part.startsWith('bind/')&&!active){if(!await bind(part.slice(5)))return fail(409)}
      else if(part==='record'&&started&&!rec){
        try{rec=new Recording(dir,mode);fileError='';notice=''}
        catch{fileError='Cannot start recording. Check folder access and at least 256 MB free space.'}
      }else if(part==='finish'&&rec)finish();
      else if(part==='disconnect'&&active){active.destroy();sessionEnd(active)}
      else if(part==='folder'&&process.platform==='win32'){
        fs.mkdirSync(dir,{recursive:true});
        const proc=spawn(path.join(process.env.SystemRoot||'C:\\Windows','explorer.exe'),[dir],{stdio:'ignore',detached:true});
        proc.on('error',()=>{notice='Open the Videos folder manually.'});proc.unref();
      }else if(part==='leave'){leaving=true;beat=Date.now();res.end('{}');return}
      else if(part==='quit'){res.end('{}');setTimeout(close,30);return}
      else return fail(409);
      res.end(JSON.stringify(state()));
    }catch{if(!res.headersSent)res.writeHead(500);res.end()}
  });
  local.requestTimeout=8000;local.headersTimeout=8000;local.maxConnections=24;
  const timer=setInterval(()=>{
    let now=Date.now(),delta=Math.max(now-previous,1);previous=now;
    fps=Math.round(frames*1000/delta);mbps=+(bits/delta/1000).toFixed(1);frames=0;bits=0;packets=0;
    if(!active&&ip&&now>expires)rotate();
    if(!opts.test&&now-beat>(leaving?4000:seen?100000:180000))close();
  },1000);
  function close(){
    if(closing)return;
    closing=true;clearInterval(timer);finish();
    for(const c of clients)c.res.destroy();for(const s of sockets)s.destroy();
    if(lan?.listening)lan.close();if(local.listening){local.close();local.closeAllConnections()}
  }
  async function start(){
    await new Promise((ok,fail)=>{local.once('error',fail);local.listen(0,'127.0.0.1',ok)});
    const first=available()[0];if(first)await bind(first.ip);
    return {url:'http://127.0.0.1:'+local.address().port+prefix,port,cert};
  }
  return {start,close,state};
}
if(require.main===module){
  const app=receiver();
  app.start().then(({url})=>{
    console.log('UltraCam receiver is running. Keep this terminal open.\nIf the window does not appear, paste this private link into Edge:\n'+url+'\nUse Quit in the app or Ctrl+C here to close.');
    launch(url);
  }).catch(e=>{console.error('Startup failed: '+e.message);app.close();process.exitCode=1});
  process.on('SIGINT',app.close);process.on('SIGTERM',app.close);
}
module.exports={receiver,privateV4};
