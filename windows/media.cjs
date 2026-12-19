'use strict';
const fs=require('node:fs'),path=require('node:path');
const cat=parts=>Buffer.concat(parts);
const bytes=(...v)=>Buffer.from(v);
const uint=n=>{if(!Number.isSafeInteger(n)||n<0)throw Error('Bad integer');let a=n.toString(16);return Buffer.from(a.length%2?'0'+a:a,'hex')};
const u16=n=>bytes(n>>8,n),u32=n=>bytes(n>>>24,n>>>16,n>>>8,n);
const element=(id,b)=>{
  if(typeof b==='number')b=uint(b);
  if(typeof b==='string')b=Buffer.from(b);
  if(Array.isArray(b))b=cat(b);
  let len=b.length;
  let size=len<127?bytes(128+len):len<16383?u16(16384+len):len<2097151?bytes(32+(len>>16),len>>8,len):u32(268435456+len);
  return cat([uint(id),size,b]);
};
const E=element;
function parseNals(data){
  if(data.length<1)throw Error('Empty AVC buffer');
  let nals=[],start=-1;
  const marker=bytes(0,0,1);
  // MediaCodec normally produces Annex B. Also accept length-prefixed access units.
  if(data.length>=4&&data[0]===1&&data[4]===255&&data.length>=7){
    let i=6;
    for(let count=data[5]&31,pass=0;pass<2;pass++){
      if(pass===1)count=data[i++];
      for(let j=0;j<count;j++){
        const len=data.readUInt16BE(i);i+=2;
        if(len===0||i+len>data.length)throw Error('Invalid AVC config');
        nals.push(data.subarray(i,i+len));i+=len;
      }
    }
  }else if(data.length>3&&(data.readUInt32BE(0)===1||data.readUIntBE(0,3)===1)){
    for(let i=data.indexOf(marker);i>=0;i=data.indexOf(marker,i+3)){
      let end=i;
      if(end>0&&data[end-1]===0)end--;
      if(start>=0&&end>start)nals.push(data.subarray(start,end));
      if(nals.length>1024)throw Error('Too many NAL units');
      start=i+3;
    }
    if(start>=0&&start<data.length)nals.push(data.subarray(start));
  }else if(data[0]===0&&data.length>=5){
    for(let i=0;i<data.length;){
      let len=data.readUInt32BE(i);i+=4;
      if(!len||i+len>data.length||nals.length>1024)throw Error('Invalid AVC sample');
      nals.push(data.subarray(i,i+len));i+=len;
    }
  }else nals.push(data);
  if(!nals.length||nals.some(n=>!n.length||(n[0]&128)))throw Error('Invalid H.264 data');
  return nals;
}
class Avc{
  accept(raw){
    let nals=[],key=false,picture=false;
    for(let n of parseNals(raw)){
      const type=n[0]&31;
      if(type===7||type===8){
        if(n.length>65535||n.length<(type===7?4:2))throw Error('Invalid SPS or PPS');
        this[type===7?'sps':'pps']=Buffer.from(n);continue;
      }
      if(type===5)key=true;
      if(type===1||type===5)picture=true;
      nals.push(n);
    }
    if(!picture||!this.sps||!this.pps||(!key&&!this.started))return null;
    this.started=true;
    const lead=bytes(0,0,0,1);
    const annex=cat((key?[this.sps,this.pps,...nals]:nals).flatMap(n=>[lead,n]));
    return {key,annex,nals};
  }
  config(){
    const s=this.sps,p=this.pps;
    return cat([bytes(1,s[1],s[2],s[3],255,225),u16(s.length),s,bytes(1),u16(p.length),p]);
  }
}
function mkvHeader(mode,cfg){
  const {width,height,fps,mic}=mode;
  const ebml=E(0x1a45dfa3,[E(0x4286,1),E(0x42f7,1),E(0x42f2,4),E(0x42f3,8),E(0x4282,'matroska'),E(0x4287,4),E(0x4285,2)]);
  const segment=bytes(0x18,0x53,0x80,0x67,1,255,255,255,255,255,255,255);
  const info=E(0x1549a966,[E(0x2ad7b1,1000000),E(0x4d80,'UltraCam'),E(0x5741,'UltraCam')]);
  const tracks=[E(0xae,[E(0xd7,1),E(0x73c5,1),E(0x83,1),E(0x9c,0),E(0x86,'V_MPEG4/ISO/AVC'),E(0x63a2,cfg),E(0x23e383,Math.round(1e9/fps)),E(0xe0,[E(0xb0,width),E(0xba,height)])])];
  if(mic){
    const hz=Buffer.alloc(8);hz.writeDoubleBE(48000);
    tracks.push(E(0xae,[E(0xd7,2),E(0x73c5,2),E(0x83,2),E(0x9c,0),E(0x86,'A_PCM/INT/LIT'),E(0xe1,[E(0xb5,hz),E(0x9f,1),E(0x6264,16)])]));
  }
  return cat([ebml,segment,info,E(0x1654ae6b,tracks)]);
}
class Recording{
  constructor(directory,mode){
    this.dir=directory;this.mode=mode;this.file=null;this.fd=null;this.total=0;this.time=0;
    fs.mkdirSync(directory,{recursive:true});this.space();
  }
  space(){
    let disk=fs.statfsSync(this.dir);
    if(disk.bavail*disk.bsize<256*1024*1024)throw Error('Less than 256 MB free');
    this.lastCheck=Date.now();
  }
  write(b){for(let i=0;i<b.length;){const n=fs.writeSync(this.fd,b,i,b.length-i);if(!n)throw Error('Write failed');i+=n}this.total+=b.length}
  video(ms,pic,avc){
    if(this.fd===null){
      if(!pic.key)return;
      const file='UltraCam-'+new Date().toISOString().replace(/[.:]/g,'-')+'.mkv';
      this.fd=fs.openSync(path.join(this.dir,file),'wx',0o600);this.file=file;this.base=ms;this.group=-10000;this.prev=-1;
      this.write(mkvHeader(this.mode,avc.config()));
    }
    const time=Math.max(this.prev+1,ms-this.base);this.prev=time;
    this.block(1,time,pic.key,cat(pic.nals.flatMap(n=>[u32(n.length),n])));
  }
  audio(ms,data){
    if(this.fd===null||!this.mode.mic)return;
    const now=Math.max(0,ms-this.base-data.length/96);
    if(this.audioClock==null||Math.abs(now-this.audioClock)>180)this.audioClock=now;
    this.block(2,Math.round(this.audioClock),true,data);this.audioClock+=data.length/96;
  }
  block(track,ts,key,data){
    if(Date.now()-this.lastCheck>4000)this.space();
    this.time=Math.max(this.time,ts);
    if(ts-this.group>5000||ts<this.group-30000||(key&&track===1)){
      this.group=ts;
      this.write(cat([bytes(0x1f,0x43,0xb6,0x75,1,255,255,255,255,255,255,255),E(0xe7,ts)]));
    }
    this.write(E(0xa3,[bytes(128+track),u16(ts-this.group),bytes(key?128:0),data]));
  }
  close(){
    if(this.fd!==null){
      const fd=this.fd;this.fd=null;
      try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
    }
    return this.file;
  }
}
// Bounded incremental framing. A TLS chunk can carry a partial header or many packets.
class Reader{
  constructor(onMode,onPacket){this.onMode=onMode;this.onPacket=onPacket;this.want=Buffer.alloc(16);this.used=0;this.last=0}
  feed(b){
    let i=0;
    while(i<b.length){
      let n=Math.min(this.want.length-this.used,b.length-i);
      b.copy(this.want,this.used,i,i+n);this.used+=n;i+=n;
      if(this.used!==this.want.length)continue;
      const x=this.want;this.used=0;
      if(!this.mode){
        const [width,height,fps,mic]=[0,4,8,12].map(j=>x.readUInt32BE(j));
        if(!['1280x720','1920x1080','2560x1440','3840x2160'].includes(width+'x'+height)||![30,60].includes(fps)||mic>1)throw Error('Unknown profile');
        this.mode={width,height,fps,mic};this.onMode(this.mode);this.want=Buffer.alloc(13);
      }else if(!this.kind){
        const type=x[0],ts=Number(x.readBigUInt64BE(1)),len=x.readUInt32BE(9);
        if(!Number.isSafeInteger(ts)||ts<this.last||ts>1e12||(type!==1&&type!==2)||!len||len>8388608||(type===2&&(!this.mode.mic||len>12288||len%2)))throw Error('Bad frame header');
        this.kind=type;this.last=ts;this.want=Buffer.allocUnsafe(len);
      }else{
        this.onPacket(this.kind,this.last,x);this.kind=0;this.want=Buffer.alloc(13);
      }
    }
  }
}
module.exports={Avc,Recording,Reader,parseNals};
