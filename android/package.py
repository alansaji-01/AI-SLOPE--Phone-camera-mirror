"""Package the compiled camera classes, manifest and offline UI. Personal APK v2 signing."""
import datetime, io, zipfile, struct, hashlib, os, sys
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from dex import I,H
def manifest():
    attrs={'theme':0x1010000,'label':0x1010001,'icon':0x1010002,'name':0x1010003,'exported':0x1010010,
        'screenOrientation':0x101001e,'scheme':0x1010027,'host':0x1010028,
        'minSdkVersion':0x101020c,'versionCode':0x101021b,'versionName':0x101021c,
        'targetSdkVersion':0x1010270,'allowBackup':0x1010280,'usesCleartextTraffic':0x10104ec,
        'foregroundServiceType':0x1010599}
    pool=list(attrs)
    def string(s):
        if s not in pool:pool.append(s)
        return pool.index(s)
    def chunk(tag,head,body=b''):
        return H(tag,8+len(head))+I(8+len(head)+len(body))+head+body
    def node(tag,body):return chunk(tag,I(1,-1),body)
    ns=string('http://schemas.android.com/apk/res/android')
    pair=I(string('android'),ns)
    def el(tag,properties={},children=b''):
        a=b''
        for name,val in sorted(properties.items(),key=lambda x:attrs.get(x[0],0)):
            if type(val)==bool:t,v=18,(-1 if val else 0)
            elif type(val)==int:t,v=16,val
            elif type(val)==tuple:t,v=1,val[0]
            else:t,v=3,string(val)
            a+=I(ns if name in attrs else -1,string(name),v if t==3 else -1)+H(8,256*t)+I(v)
        tag=I(-1,string(tag))
        return node(0x102,tag+H(20,20,len(properties),0,0,0)+a)+children+node(0x103,tag)
    main=el('intent-filter',{},el('action',{'name':'android.intent.action.MAIN'})+el('category',{'name':'android.intent.category.LAUNCHER'}))
    link=el('intent-filter',{},el('action',{'name':'android.intent.action.VIEW'})+el('category',{'name':'android.intent.category.DEFAULT'})+el('category',{'name':'android.intent.category.BROWSABLE'})+el('data',{'scheme':'ultracam','host':'pair'}))
    app=el('application',{'label':'UltraCam','theme':(0x103022e,),'icon':(0x1080037,),'allowBackup':False,'usesCleartextTraffic':False},
        el('activity',{'name':'dev.ultracam.Home','exported':True,'screenOrientation':1},main+link)+
        el('service',{'name':'dev.ultracam.Stream','exported':False,'foregroundServiceType':192}))
    permissions='INTERNET CAMERA RECORD_AUDIO POST_NOTIFICATIONS FOREGROUND_SERVICE FOREGROUND_SERVICE_CAMERA FOREGROUND_SERVICE_MICROPHONE WAKE_LOCK'
    perms=b''.join(el('uses-permission',{'name':'android.permission.'+n}) for n in permissions.split())
    tree=el('manifest',{'package':'dev.ultracam','versionCode':1,'versionName':'0.1.0'},
        el('uses-sdk',{'minSdkVersion':30,'targetSdkVersion':34})+perms+app)
    offsets=b'';data=b''
    for s in pool:
        offsets+=I(len(data));data+=H(len(s))+s.encode('utf-16le')+H(0)
    data+=b'\0'*(-len(data)%4)
    sp=chunk(1,I(len(pool),0,0,28+len(offsets),0),offsets+data)
    return chunk(3,b'',sp+chunk(0x180,b'',I(*attrs.values()))+node(0x100,pair)+tree+node(0x101,pair))
def pref(b):return I(len(b))+b
def digest(parts):
    def sha(x):return hashlib.sha256(x).digest()
    blocks=[b[i:i+1048576] for b in parts for i in range(0,len(b),1048576)]
    return sha(b'\x5a'+I(len(blocks))+b''.join(sha(b'\xa5'+pref(x)) for x in blocks))
def sign(raw,keydir):
    keydir.mkdir(mode=0o700,parents=True,exist_ok=True)
    keyfile=keydir/'private.pem';crt=keydir/'public.der'
    if not keyfile.exists():
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        with keyfile.open('xb') as f:
            if hasattr(os,'fchmod'):os.fchmod(f.fileno(),0o600)
            f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'UltraCam Personal Development')])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime(2025,1,1,tzinfo=datetime.timezone.utc))
              .not_valid_after(datetime.datetime(2055,1,1,tzinfo=datetime.timezone.utc)).sign(key,hashes.SHA256()))
        crt.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    key=serialization.load_pem_private_key(keyfile.read_bytes(),password=None)
    der=crt.read_bytes();pk=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    assert x509.load_der_x509_certificate(der).public_key().public_numbers()==key.public_key().public_numbers()
    end=raw.rindex(b'PK\x05\x06');cd=struct.unpack_from('<I',raw,end+16)[0]
    d=digest([raw[:cd],raw[cd:end],raw[end:]])
    alg=I(0x0103)
    data=pref(pref(alg+pref(d)))+pref(pref(der))+pref(b'')
    signature=key.sign(data,padding.PKCS1v15(),hashes.SHA256())
    signer=pref(data)+pref(pref(alg+pref(signature)))+pref(pk)
    payload=I(0x7109871a)+pref(pref(signer))
    item=struct.pack('<Q',len(payload))+payload
    size=struct.pack('<Q',len(item)+24)
    block=size+item+size+b'APK Sig Block 42'
    return raw[:cd]+block+raw[cd:end+16]+I(cd+len(block))+raw[end+20:]
if __name__=='__main__':
    import app,dex
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        for name,blob in [('AndroidManifest.xml',manifest()),('classes.dex',dex.build()),('assets/index.html',Path(__file__).with_name('phone.html').read_bytes())]:
            z.writestr(zipfile.ZipInfo(name,date_time=(2026,1,1,0,0,0)),blob,compress_type=zipfile.ZIP_DEFLATED)
    dest=Path(sys.argv[1]) if len(sys.argv)>1 else Path('UltraCam.apk')
    keydir=Path(os.environ.get('ULTRACAM_SIGNING_DIR',Path.home()/'.ultracam-personal-key'))
    dest.write_bytes(sign(buf.getvalue(),keydir))
    print('Built',dest,len(dest.read_bytes()),'bytes. Keep your private signing key outside the project.')

