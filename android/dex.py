"""Small deterministic DEX 035 emitter for the Android client. No external assembler."""
import struct, hashlib, zlib
from collections import defaultdict
def H(*v): return struct.pack('<'+'H'*len(v),*(i & 65535 for i in v))
def I(*v): return struct.pack('<'+'I'*len(v),*(i & 0xffffffff for i in v))
def u(v):
    assert 0 <= v < 2**32
    return bytes([(v & 127) | 128])+u(v>>7) if v>127 else bytes([v])
names={}
def ns(package,items):
    for item in items.split():
        a,_,b=item.partition('=')
        names[a]='L'+package+'/'+(b or a)+';'
def T(s):
    if s.startswith('['): return '['+T(s[1:])
    if len(s)==1 and s in 'VZBCSIJFD':return s
    return names[s]
def wide(s):return s in ('J','D')
def obj(s):return s.startswith(('L','['))
def kind(t): return 1 if wide(t) else 2 if obj(t) else 0
def proto(args,ret):return (T(ret),tuple(T(t) for t in args.split()))
strings,types,protos,fields,methods=set(),set(),set(),set(),set()
classes={}
def cls(name,base,interfaces=''):
    classes[name]={'base':T(base),'ifaces':tuple(sorted(T(i) for i in interfaces.split())),'methods':{},'fields':{}}
    types.update((T(name),T(base),*classes[name]['ifaces']))
def field(c,n,t,static=False):
    x=(T(c),n,T(t));fields.add(x);classes[c]['fields'][x]=0x41+(8 if static else 0)
def short(p):return ''.join(t[0] if not obj(t) else 'L' for t in (p[0],*p[1]))
def methodid(c,n,a,r):
    mid=(T(c),n,proto(a,r));methods.add(mid);return mid

class M:
    """v0..v14 are local registers. v15 holds this. v16..v23 are call scratch."""
    def __init__(self,c,n,args='',r='V',static=False):
        self.c=c;self.id=methodid(c,n,args,r);self.static=static
        self.flags=1+(8 if static else 0)+(0x10000 if n=='<init>' else 0)
        assert self.id not in classes[c]['methods']
        classes[c]['methods'][self.id]=self
        self.ins=(0 if static else 1)+sum(1+wide(t) for t in self.id[2][1])
        self.out=0;self.code=[];self.labels={};self.tries=[]
        if not static:self.move(15,24,T(c))
    def param(self,d,i=0):
        pars=self.id[2][1]
        self.move(d,24+int(not self.static)+sum(1+wide(t) for t in pars[:i]),pars[i])
    def emit(self,*v):self.code.extend(v)
    def mark(self,n):
        assert n not in self.labels
        self.labels[n]=len(self.code)
    def guard(self,a,b,handler,exc='Throwable'):
        types.add(T(exc));self.tries.append((a,b,handler,T(exc)))
    def caught(self,d=0):self.emit(0x0d|d<<8)
    def move(self,d,s,t):
        if t in names:t=T(t)
        self.emit(2+kind(t)*3|d<<8,s)
    def const(self,d,v):
        if -32768<=v<=32767:self.emit(0x13|d<<8,v)
        else:self.emit(0x14|d<<8,v,v>>16)
    def long(self,d,v):self.emit(0x17|d<<8,v,v>>16)
    def string(self,d,s):
        assert '\0' not in s and all(ord(c)<65536 for c in s)
        strings.add(s);self.emit(0x1a|d<<8,('s',s))
    def typeop(self,op,d,t):
        t=T(t);types.add(t);self.emit(op|d<<8,('t',t))
    def klass(self,d,t):self.typeop(0x1c,d,t)
    def cast(self,d,t):self.typeop(0x1f,d,t)
    def array(self,d,l,t):self.typeop(0x23,d|l<<4,'['+t)
    def len(self,d,a):self.emit(0x21|d<<8|a<<12)
    def getat(self,d,a,i):self.emit(0x46|d<<8,a|i<<8)
    def putat(self,d,a,i):self.emit(0x4d|d<<8,a|i<<8)
    def op(self,op,d,a,b):self.emit(op|d<<8,a|b<<8)
    def add(self,d,a,v):self.op(0xd8,d,a,v & 255)
    def ifz(self,cond,a,label):
        self.emit(0x38+['eq','ne','lt','ge','gt','le'].index(cond)|a<<8,('b',label,len(self.code)))
    def branch(self,cond,a,b,label):
        self.emit(0x32+['eq','ne','lt','ge','gt','le'].index(cond)|a<<8|b<<12,('b',label,len(self.code)))
    def go(self,label):self.emit(0x29,('b',label,len(self.code)))
    def ret(self,d=None):
        typ=self.id[2][0]
        assert (d==None)==(typ=='V')
        self.emit(0xe if d==None else 0xf+kind(typ)|d<<8)
    def attr(self,d,ref,t=None,base=None,put=False):
        c,_,n=ref.partition('.')
        if t is None:
            k,flags=next((k,f) for k,f in classes[c]['fields'].items() if k[1]==n)
            assert bool(flags&8)==(base==None),(k,base)
        else:k=(T(c),n,T(t));fields.add(k)
        op=(0x60 if base==None else 0x52)+7*put+(3 if k[2]=='Z' else kind(k[2]))
        self.emit(op|d<<8|((base or 0)<<12),('f',k))
    def get(self,d,f,b=15):self.attr(d,f,base=b)
    def put(self,d,f,b=15):self.attr(d,f,base=b,put=True)
    def sg(self,d,f,t=None):self.attr(d,f,t=t)
    def sp(self,d,f):self.attr(d,f,put=True)
    def call(self,ref,regs=(),args='',ret='V',dst=None,k='v'):
        c,n=ref.split('.');mid=methodid(c,n,args,ret)
        ts=(() if k=='s' else (T(c),))+mid[2][1]
        assert len(regs)==len(ts),(ref,regs,ts)
        cnt=0
        for r,t in zip(regs,ts):
            assert r<16
            self.move(16+cnt,r,t);cnt+=1+wide(t)
        assert cnt<=8
        self.out=max(cnt,self.out)
        self.emit({'v':0x74,'super':0x75,'d':0x76,'s':0x77,'i':0x78}[k]|cnt<<8,('m',mid),16 if cnt else 0)
        if dst!=None:
            assert ret!='V'
            self.emit(0xa+kind(T(ret))|dst<<8)
    def sc(self,*args,**kwargs):self.call(*args,**kwargs,k='s')
    def new(self,d,c,regs=(),args=''):
        self.typeop(0x22,d,c);self.call(c+'.<init>',[d,*regs],args,k='d')
    def compile(self,index):
        code=[]
        for x in self.code:
            if isinstance(x,tuple):
                if x[0]=='b':
                    x=self.labels[x[1]]-x[2];assert x!=0 and -32768<=x<32768
                else:x=index[x[0]][x[1]]
            code.append(x)
        raw=H(24+self.ins,self.ins,self.out,len(self.tries))+I(0,len(code))+H(*code)
        if self.tries:
            if len(code)%2:raw+=H(0)
            tail=u(len(self.tries));end=0
            for a,b,to,t in self.tries:
                assert end<=self.labels[a]<self.labels[b]
                end=self.labels[b]
                raw+=I(self.labels[a])+H(end-self.labels[a],len(tail))
                tail+=u(1)+u(index['t'][t])+u(self.labels[to])
            raw+=tail
        return raw
def constructor(c,base):
    m=M(c,'<init>');m.call(base+'.<init>',[15],k='d');m.ret()
def build():
    for c,n,t in fields:types.update((c,t));strings.add(n)
    for c,n,p in methods:types.add(c);strings.add(n);protos.add(p)
    for p in protos:types.update((p[0],*p[1]));strings.add(short(p))
    strings.update(types)
    ix={}
    for k,seq in [('s',sorted(strings)),('t',sorted(types)),('p',sorted(protos)),('f',sorted(fields)),('m',sorted(methods))]:
        ix[k]={v:i for i,v in enumerate(seq)}
    s,t,p,f,m=ix.values()
    cl=sorted(classes,key=T)
    entries=[];offset=112;header=bytearray()
    for ty,(size,items) in enumerate([(112,[0]),(4,s),(4,t),(12,p),(8,f),(8,m),(32,cl)]):
        if ty==0:entries.append((0,1,0));continue
        if items:entries.append((ty,len(items),offset))
        header+=I(len(items),offset if items else 0)
        offset+=size*len(items)
    data=bytearray()
    def align():
        while len(data)%4:data.append(0)
    def here():return offset+len(data)
    def section(ty,count):
        if count:entries.append((ty,count,here()))
    section(0x2002,len(s));so={}
    for x in s:
        so[x]=here();data.extend(u(len(x))+x.encode()+b'\0')
    align()
    lists=sorted(({pr[1] for pr in p}|{v['ifaces'] for v in classes.values()})-{()})
    section(0x1001,len(lists));lo={():0}
    for v in lists:
        lo[v]=here();data.extend(I(len(v))+H(*(t[i] for i in v)));align()
    codeoff={}
    section(0x2001,sum(len(c['methods']) for c in classes.values()))
    for c in cl:
        for mid,a in sorted(classes[c]['methods'].items()):
            align();codeoff[mid]=here();data.extend(a.compile(ix))
    section(0x2000,len(cl));co={}
    for c in cl:
        item=classes[c];co[c]=here()
        groups=[[(f[k],v,None) for k,v in sorted(item['fields'].items()) if bool(v&8)==b] for b in (True,False)]
        groups+=[[(m[k],v.flags,codeoff[k]) for k,v in sorted(item['methods'].items()) if (v.static or k[1]=='<init>')==b] for b in (True,False)]
        for g in groups:data.extend(u(len(g)))
        for g in groups:
            prev=0
            for j,flags,addr in g:
                data.extend(u(j-prev)+u(flags));prev=j
                if addr:data.extend(u(addr))
    align();mp=here();section(0x1000,1);data.extend(I(len(entries)))
    for a,b,c in entries:data.extend(I(a,b,c))
    h=bytearray(b'dex\n035\0'+bytes(24)+I(here(),112,0x12345678,0,0,mp)+header+I(len(data),offset))
    for x in s:h+=I(so[x])
    for x in t:h+=I(s[x])
    for x in p:h+=I(s[short(x)],t[x[0]],lo[x[1]])
    for a,b,c in f:h+=H(t[a],t[c])+I(s[b])
    for a,b,c in m:h+=H(t[a],p[c])+I(s[b])
    for a in cl:
        item=classes[a]
        h+=I(t[T(a)],1,t[item['base']],lo[item['ifaces']],-1,0,co[a],0)
    assert len(h)==offset
    h+=data;h[12:32]=hashlib.sha1(h[32:]).digest();h[8:12]=I(zlib.adler32(h[12:]))
    return bytes(h)

