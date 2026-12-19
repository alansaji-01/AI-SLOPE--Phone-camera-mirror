'use strict';
// Generate a short-lived self-signed certificate in memory for one private receiver.
// The mobile client authenticates the key by its displayed SHA-256 thumbprint.
const crypto = require('node:crypto');
const cat = (...a)=>Buffer.concat(a);
const B=(...a)=>Buffer.from(a);
function der(tag,...blocks){
  const d=cat(...blocks), n=d.length;
  return cat(B(tag), n<128 ? B(n) : n<256 ? B(129,n) : B(130,n>>>8,n), d);
}
function identity(){
  const seq=(...x)=>der(48,...x);
  const {privateKey,publicKey}=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const alg=seq(der(6,Buffer.from('2a8648ce3d040302','hex')));
  const name=seq(der(49,seq(der(6,B(85,4,3)),der(12,Buffer.from('UltraCam Local')))));
  const time=offset=>der(23,Buffer.from(new Date(Date.now()+offset).toISOString().replace(/\D/g,'').slice(2,14)+'Z'));
  const serial=crypto.randomBytes(16);serial[0]=(serial[0]&63)+1;
  const data=seq(der(160,der(2,B(2))),der(2,serial),alg,name,seq(time(-86400000),time(172800000)),name,
    publicKey.export({type:'spki',format:'der'}));
  const raw=seq(data,alg,der(3,B(0),crypto.sign('sha256',data,privateKey)));
  const cert=new crypto.X509Certificate(raw);
  if (!cert.verify(publicKey))throw Error('Certificate self-check failed');
  return {cert:cert.toString(),key:privateKey.export({type:'pkcs8',format:'pem'}),pin:crypto.createHash('sha256').update(raw).digest('hex').slice(0,20)};
}
// Byte mode QR, version 5-L, single Reed-Solomon block, fixed mask 0.
function qr(text){
  const raw=Buffer.from(text,'utf8');
  if(raw.length>106)throw Error('QR is too long');
  const bits=[];
  function push(value,n){for(let i=n-1;i>=0;i--)bits.push((value>>>i)&1)}
  push(4,4);push(raw.length,8);for(const v of raw)push(v,8);push(0,4);
  const data=[];
  for(let i=0;i<bits.length;i+=8)data.push(bits.slice(i,i+8).reduce((a,x)=>2*a+x,0));
  for(let i=0;data.length<108;i++)data.push(i%2?17:236);
  function mul(a,b){let v=0;for(;b;b>>=1){if(b&1)v^=a;a=(a<<1)^((a&128)?285:0)}return v}
  let poly=[1],root=1;
  for(let i=0;i<26;i++){
    const next=Array(poly.length+1).fill(0);
    poly.forEach((x,j)=>{next[j]^=x;next[j+1]^=mul(x,root)});
    poly=next;root=mul(root,2);
  }
  const work=data.concat(Array(26).fill(0));
  for(let i=0;i<108;i++){
    const factor=work[i];poly.forEach((x,j)=>work[i+j]^=mul(x,factor));
  }
  bits.length=0;for(const v of data.concat(work.slice(108)))push(v,8);
  const N=37, a=Array.from({length:N},()=>Array(N).fill(null));
  const set=(x,y,c)=>{if(x>=0&&x<N&&y>=0&&y<N)a[y][x]=+!!c};
  for(let i=0;i<N;i++){set(6,i,!(i%2));set(i,6,!(i%2))}
  for(const [x,y] of [[3,3],[N-4,3],[3,N-4]])for(let i=-4;i<=4;i++)for(let j=-4;j<=4;j++){
    let d=Math.max(Math.abs(i),Math.abs(j));set(x+i,y+j,d!==4&&d!==2);
  }
  for(let i=-2;i<=2;i++)for(let j=-2;j<=2;j++)set(30+i,30+j,Math.max(Math.abs(i),Math.abs(j))!==1);
  const bit=i=>(0x77c4>>>i)&1;
  for(let i=0;i<6;i++)set(8,i,bit(i));
  set(8,7,bit(6));set(8,8,bit(7));set(7,8,bit(8));
  for(let i=9;i<15;i++)set(14-i,8,bit(i));
  for(let i=0;i<8;i++)set(N-1-i,8,bit(i));
  for(let i=8;i<15;i++)set(8,N-15+i,bit(i));
  set(8,N-8,1);
  let cursor=0,up=true;
  for(let r=N-1;r>0;r-=2){
    if(r===6)r--;
    for(let i=0;i<N;i++)for(let x=r;x>=r-1;x--){
      let y=up?N-1-i:i;
      if(a[y][x]===null)set(x,y,(bits[cursor++]||0)^+((x+y)%2===0));
    }
    up=!up;
  }
  if(cursor!==1079)throw Error('QR self-check failed');
  return a.map(row=>row.join(''));
}
module.exports={identity,qr};
