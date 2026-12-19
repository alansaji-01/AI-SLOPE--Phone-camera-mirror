"""Offline format checks on the built bytes. This is not the Android runtime or apksigner."""
from pathlib import Path
import struct,hashlib,zlib,zipfile,sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding
def u(b,o=0):return struct.unpack_from('<I',b,o)[0]
def word(b,o=0):return struct.unpack_from('<H',b,o)[0]
def q(b,o=0):return struct.unpack_from('<Q',b,o)[0]
def chunk(b):
    sz=u(b);assert sz<=len(b)-4
    return b[4:4+sz],b[4+sz:]
def only(b):
    x,left=chunk(b);assert left==b'';return x
def check_signature(b):
    end=len(b)-22;assert b[end:end+4]==b'PK\x05\x06'
    c=u(b,end+16);assert b[c-16:c]==b'APK Sig Block 42'
    d=c-q(b,c-24)-8
    assert q(b,d)==q(b,c-24) and q(b,d+8)==c-24-d-16
    assert u(b,d+16)==0x7109871a
    signer=only(only(b[d+20:c-24]))
    signed,remaining=chunk(signer);sigs,pk=chunk(remaining);pk=only(pk)
    ds,rest=chunk(signed);certs,attrs=chunk(rest);assert only(attrs)==b''
    cert=x509.load_der_x509_certificate(only(certs));key=cert.public_key()
    assert pk==key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    sig=only(sigs);digest=only(ds);assert u(sig)==u(digest)==0x0103
    key.verify(only(sig[4:]),signed,padding.PKCS1v15(),hashes.SHA256())
    key.verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),hashes.SHA256())
    tail=bytearray(b[end:]);struct.pack_into('<I',tail,16,d)
    hashes1=[]
    for part in [b[:d],b[c:end],tail]:
        for i in range(0,len(part),2**20):
            data=part[i:i+2**20]
            hashes1.append(hashlib.sha256(struct.pack('<BI',165,len(data))+data).digest())
    final=hashlib.sha256(struct.pack('<BI',90,len(hashes1))+b''.join(hashes1)).digest()
    assert only(digest[4:])==final
    print('PASS  APK v2 signature, signer and content digest')
def check_xml(b):
    assert word(b)==3 and u(b,4)==len(b)
    stack=[];node=[];at=8
    while at<len(b):
        section=word(b,at);sz=u(b,at+4);assert sz%4==0 and sz>=8
        if section==1:
            st=[]
            for i in range(u(b,at+8)):
                o=at+u(b,at+20)+u(b,at+28+4*i)
                st.append(b[o+2:o+2+2*word(b,o)].decode('utf-16le'))
        if section==0x180:res={st[i]:u(b,at+8+i*4) for i in range((sz-8)//4)}
        if section==0x102:
            tag=st[u(b,at+20)];stack.append(tag);attrs={}
            for j in range(word(b,at+28)):
                pos=at+36+20*j;k=st[u(b,pos+4)];tp=b[pos+15];v=u(b,pos+16)
                attrs[k]=st[v] if tp==3 else v
            node.append((tag,attrs))
        if section==0x103:assert stack.pop()==st[u(b,at+20)]
        at+=sz
    assert at==len(b) and not stack
    assert res['foregroundServiceType']==0x01010599 and res['exported']==0x01010010
    assert dict(node)['manifest']['package']=='dev.ultracam'
    assert dict(node)['service']=={'name':'dev.ultracam.Stream','exported':0,'foregroundServiceType':192}
    assert dict(node)['activity']['name']=='dev.ultracam.Home'
    assert dict(node)['application']['allowBackup']==0
    print('PASS  Binary manifest, service flags and entry point')
def check_dex(b):
    assert b[:8]==b'dex\n035\0' and u(b,32)==len(b) and u(b,36)==112 and u(b,40)==0x12345678
    assert u(b,8)==zlib.adler32(b[12:]) and b[12:32]==hashlib.sha1(b[32:]).digest()
    def leb(o):
        x=0
        for k in range(5):
            a=b[o];o+=1;x|=(a&127)<<(7*k)
            if a<128:return x,o
        raise ValueError('Bad LEB')
    def table(idx,stride):
        sz,offset=struct.unpack_from('<II',b,56+8*idx)
        assert offset+sz*stride<=len(b)
        return range(offset,offset+sz*stride,stride)
    strings=[]
    for x in table(0,4):
        n,o=leb(u(b,x));v=b[o:b.index(0,o)].decode('utf8');assert len(v)==n;strings.append(v)
    types=[strings[u(b,o)] for o in table(1,4)]
    def typelist(o):return tuple(types[word(b,o+4+2*i)] for i in range(u(b,o))) if o else ()
    protos=[(types[u(b,o+4)],typelist(u(b,o+8))) for o in table(2,12)]
    def member(o,ids):return types[word(b,o)],strings[u(b,o+4)],ids[word(b,o+2)]
    fields=[member(o,types) for o in table(3,8)]
    methods=[member(o,protos) for o in table(4,8)]
    for section in [strings,types,protos,fields,methods]:assert section==sorted(set(section))
    mp=u(b,52);entry=[struct.unpack_from('<HHII',b,mp+4+i*12) for i in range(u(b,mp))]
    assert sorted(entry,key=lambda e:e[3])==entry and entry[-1][3]==mp
    codes={};totalInstructions=0
    def width(ref):return 2 if ref in ('J','D') else 1
    def kind(ref):return 1 if width(ref)==2 else 2 if ref.startswith(('L','[')) else 0
    def verify_code(o,idx,flags):
        assert o%4==0
        regs,ins,outs,tc,debug,count=struct.unpack_from('<HHHHII',b,o)
        ref,name,(ret,params)=methods[idx];assert ins==sum(map(width,params))+int(not flags&8)
        assert regs>=ins and not debug
        start=o+16;words=struct.unpack_from('<'+'H'*count,b,start)
        pc=0;bounds=set();targets=[];prevcall=None
        while pc<count:
            bounds.add(pc);v=words[pc];op=v&255;aa=v>>8;a=aa&15;bb=aa>>4
            n=1;last=prevcall;prevcall=None
            if op in (2,5,8):
                n=2;assert max(aa,words[pc+1])+int(op==5)<regs
            elif op in (10,11,12):assert last and last!='V' and op==10+kind(last)
            elif op==13:assert aa<regs
            elif 14<=op<=17:assert op==(14 if ret=='V' else 15+kind(ret))
            elif op in (0x13,0x14,0x17):n=2 if op==0x13 else 3
            elif op in (0x1a,0x1c,0x1f,0x20,0x22,0x23):
                n=2;assert words[pc+1]<len(strings if op==0x1a else types)
            elif op in (0x21,0x27,0x82):pass
            elif op==0x29 or 0x32<=op<=0x3d:
                n=2;delta=words[pc+1];targets.append(pc+(delta-65536 if delta>32767 else delta))
            elif op in (0x31,0x44,0x46,0x4d,0x92,0x93,0x9c,0xd8):
                n=2;assert aa<regs and words[pc+1]&255<regs
                if op!=0xd8:assert words[pc+1]>>8<regs
            elif 0x52<=op<=0x6d:
                n=2;t=fields[words[pc+1]][2]
                assert (op-0x52)%7==(3 if t=='Z' else kind(t))
            elif 0x74<=op<=0x78:
                n=3;owner,method,(r,params)=methods[words[pc+1]]
                assert aa==sum(map(width,params))+int(op!=0x77)
                assert aa<=outs and words[pc+2]+aa<=regs
                if method=='<init>':assert op==0x76
                prevcall=r
            else:raise ValueError((name,hex(op)))
            pc+=n
        assert pc==count and all(i in bounds for i in targets)
        tr=start+count*2+(count%2)*2;handlers=tr+tc*8
        if tc:assert leb(handlers)[0]==tc
        for j in range(tc):
            a,n,delta=struct.unpack_from('<IHH',b,tr+j*8)
            assert a in bounds and a+n in bounds|{count}
            mult,pt=leb(handlers+delta);assert mult==1
            tp,pt=leb(pt);assert tp<len(types);handler,pt=leb(pt)
            assert handler in bounds and words[handler]&255==13
        return len(bounds)
    for o in table(5,32):
        typ=types[u(b,o)];p=u(b,o+24);counts=[]
        for i in range(4):
            num,p=leb(p);counts.append(num)
        for group,num in enumerate(counts):
            idx=0
            for i in range(num):
                diff,p=leb(p);idx+=diff;flags,p=leb(p)
                if group<2:assert fields[idx][0]==typ and bool(flags&8)==(group==0)
                else:
                    assert methods[idx][0]==typ
                    addr,p=leb(p);assert addr not in codes;codes[addr]=idx
                    totalInstructions+=verify_code(addr,idx,flags)
    assert len(codes)==next(e[2] for e in entry if e[0]==0x2001)
    assert all(i in codes.values() for i,ref in enumerate(methods) if ref[0].startswith('Ldev/ultracam/'))
    print('PASS  DEX checksums, section ordering,',len(codes),'methods,',totalInstructions,'instructions, branch targets and call widths')
if __name__=='__main__':
    apk=Path(sys.argv[1]);raw=apk.read_bytes()
    check_signature(raw)
    with zipfile.ZipFile(apk) as z:
        assert z.testzip() is None
        check_xml(z.read('AndroidManifest.xml'));check_dex(z.read('classes.dex'))
        assert 'uc-control://start?' in z.read('assets/index.html').decode()
    print('PASS  archive and bundled camera controls')
