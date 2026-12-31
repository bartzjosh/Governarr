"""Authenticated credential storage. No application-controlled encryption keys in Docker env."""
import base64, contextlib, copy, fcntl, json, os, re, secrets, stat, tempfile, threading, time, urllib.parse
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

MAX_VAULT=1024*1024
VERSION=1
BOOTSTRAP={"UI_PASSWORD","PROMETHEUS_TOKEN","EXTERNAL_API_TOKEN","IDENTITY_CONFIG","PLATFORM_SECRETS"}
def valid_external_token(value):
    return isinstance(value,str) and (value=="" or re.fullmatch(r"[A-Za-z0-9_-]{32,128}",value) is not None)
KEY_ID=re.compile(r"[a-f0-9]{32}\Z")
B64=lambda b:base64.b64encode(b).decode("ascii")
def unb64(v):return base64.b64decode(v,validate=True)
def jsonbytes(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
class VaultError(ValueError):pass

def private_read(path,maximum,strict=True):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>maximum or strict and st.st_mode&0o077:raise VaultError("Unsafe vault file permissions or type.")
            data=f.read(maximum+1)
            if len(data)>maximum:raise VaultError("Vault file exceeds its size limit.")
            return data
    except FileNotFoundError:raise
    except OSError:raise VaultError("Vault file is unavailable or unsafe.") from None

def atomic(path,data,uid=None,gid=None):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=".governarr-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            if uid is not None:os.fchown(f.fileno(),uid,gid)
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        with contextlib.suppress(FileNotFoundError):os.unlink(tmp)

def blank():
    return {"bootstrap":{},"integrations":{},"custom":[],"created":int(time.time()),"rotated":None}

def structure(v):
    if not isinstance(v,dict) or not isinstance(v.get("bootstrap"),dict) or not isinstance(v.get("integrations"),dict) or not isinstance(v.get("custom"),list):raise VaultError("Invalid vault data.")
    if set(v["bootstrap"])-BOOTSTRAP or any(not isinstance(x,str) for x in v["bootstrap"].values()) or any(not isinstance(k,str) or not isinstance(x,str) for k,x in v["integrations"].items()) or len(v["custom"])>16:raise VaultError("Invalid vault data.")
    if type(v.get("created")) is not int or (v.get("rotated") is not None and type(v["rotated"]) is not int):raise VaultError("Invalid vault metadata.")
    if set(v)-{"bootstrap","integrations","custom","created","rotated","migration"}:raise VaultError("Unsupported vault data.")
    return v

def seal(key,kind,ident,payload):
    nonce=secrets.token_bytes(12)
    aad=jsonbytes({"kind":kind,"version":VERSION,"id":ident})
    return {"kind":kind,"version":VERSION,"id":ident,"nonce":B64(nonce),"ciphertext":B64(AESGCM(key).encrypt(nonce,jsonbytes(payload),aad))}
def unseal(key,kind,ident,env,validator=structure,max_cipher=MAX_VAULT):
    try:
        if env.get("kind")!=kind or env.get("version")!=VERSION or env.get("id")!=ident:raise ValueError()
        nonce=unb64(env["nonce"]);cipher=unb64(env["ciphertext"])
        if len(nonce)!=12 or len(cipher)>max_cipher:raise ValueError()
        aad=jsonbytes({"kind":kind,"version":VERSION,"id":ident})
        return validator(json.loads(AESGCM(key).decrypt(nonce,cipher,aad)))
    except (InvalidTag,KeyError,ValueError,TypeError,UnicodeError):raise VaultError("Credential vault authentication failed. Check the correct key or backup; nothing was overwritten.") from None

class Vault:
    def __init__(self,state,key_dir=None,uid=None,gid=None):
        self.state=Path(state);self.keys=Path(key_dir) if key_dir is not None else self.state/"vault-key"
        self.path=self.state/"credentials.vault";self.uid=uid;self.gid=gid
        self.state.mkdir(parents=True,exist_ok=True)
    @contextlib.contextmanager
    def locked(self):
        fd=os.open(self.state/".vault.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_mode&0o077:raise VaultError("Unsafe vault lock.")
            if self.uid is not None:os.fchown(fd,self.uid,self.gid)
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally:os.close(fd)
    def keypath(self,ident):
        if not isinstance(ident,str) or not KEY_ID.fullmatch(ident):raise VaultError("Invalid key identifier.")
        return self.keys/("master-"+ident+".key")
    def key(self,ident):
        try:
            if self.keys.is_symlink() or self.keys.stat().st_mode&0o077:raise VaultError("Key directory must be private (0700), not a symlink.")
            k=private_read(self.keypath(ident),32)
        except FileNotFoundError:raise VaultError("Credential vault key missing. Restore the matching key or an encrypted backup.") from None
        if len(k)!=32:raise VaultError("Credential vault key is invalid.")
        return k
    def _load(self,required=False):
        try:raw=private_read(self.path,MAX_VAULT)
        except FileNotFoundError:
            if required:raise VaultError("Credential vault is missing. Run the offline migration or restore.")
            return blank(),None
        try:env=json.loads(raw);ident=env["id"]
        except (ValueError,KeyError,TypeError):raise VaultError("Credential vault is invalid. Restore from backup.") from None
        return unseal(self.key(ident),"governarr-vault",ident,env),ident
    def read(self,required=False):
        with self.locked():return copy.deepcopy(self._load(required)[0])
    def _new_key(self):
        self.keys.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.keys.is_symlink() or self.keys.stat().st_mode&0o077:raise VaultError("Key directory must be private (0700), not a symlink.")
        if self.uid is not None:os.chown(self.keys,self.uid,self.gid)
        ident=secrets.token_hex(16);key=AESGCM.generate_key(bit_length=256)
        path=self.keypath(ident)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            if self.uid is not None:os.fchown(f.fileno(),self.uid,self.gid)
            f.write(key);f.flush();os.fsync(f.fileno())
        d=os.open(self.keys,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
        return key,ident
    def _save(self,data,ident):
        structure(data)
        if ident is None:key,ident=self._new_key()
        else:key=self.key(ident)
        encrypted=jsonbytes(seal(key,"governarr-vault",ident,data))
        if len(encrypted)>MAX_VAULT:raise VaultError("Credential vault exceeds size limit.")
        atomic(self.path,encrypted,self.uid,self.gid)
        if self._load(True)[0]!=data:raise VaultError("Credential vault verification failed.")
        return ident
    def create(self,data):
        with self.locked():
            if self.path.exists() or self.path.is_symlink():raise VaultError("Credential vault already exists; no overwrite.")
            self._save(data,None)
    def update(self,section,expected,new):
        if section not in ("integrations","custom","bootstrap"):raise VaultError("Invalid vault section.")
        with self.locked():
            data,ident=self._load()
            if data.get(section)!=expected:raise VaultError("Credential settings changed on disk. Restart before editing.")
            data[section]=copy.deepcopy(new);self._save(data,ident)
    def clear_migration(self):
        with self.locked():
            data,ident=self._load(True)
            if "migration" in data:del data["migration"];self._save(data,ident)
    def status(self):
        with self.locked():
            d,i=self._load()
            return {"initialized":i is not None,"algorithm":"AES-256-GCM","key_id":i[:12] if i else None,"created":d["created"] if i else None,"rotated":d["rotated"],"migration_pending":"migration" in d}
    def rotate(self):
        with self.locked():
            data,old=self._load(True)
            if "migration" in data:raise VaultError("Finish upgrade migration before rotating the key.")
            data["rotated"]=int(time.time())
            key,new=self._new_key()
            encrypted=jsonbytes(seal(key,"governarr-vault",new,data))
            atomic(self.path,encrypted,self.uid,self.gid)
            if self._load(True)[0]!=data:raise VaultError("Rotated vault verification failed.")
            # The pointer is embedded in the authenticated envelope. Interrupted rotations leave old keys,
            # not an unreadable store. Prune only after successful verification.
            for path in self.keys.glob("master-*.key"):
                if path!=self.keypath(new) and KEY_ID.fullmatch(path.stem[7:]) and not path.is_symlink():
                    with contextlib.suppress(OSError):path.unlink()
            return self.status_unlocked(data,new)
    @staticmethod
    def status_unlocked(data,ident):return {"initialized":True,"algorithm":"AES-256-GCM","key_id":ident[:12],"created":data["created"],"rotated":data["rotated"],"migration_pending":"migration" in data}
    def backup(self,passphrase):
        data=self.read(True)
        if "migration" in data:raise VaultError("Finish upgrade migration before creating a backup.")
        salt=secrets.token_bytes(16);key=derive(passphrase,salt)
        return jsonbytes(seal(key,"governarr-backup",B64(salt),data))
    def restore(self,blob,passphrase,validate,recover_unreadable=False):
        data=decode_backup(blob,passphrase)
        validate(data)
        data.pop("migration",None)
        with self.locked():
            try:_,ident=self._load()
            except VaultError:
                if not recover_unreadable:raise
                # Independent authenticated backup has already been decrypted and validated.
                # Preserve the previous ciphertext, not its plaintext, for local forensic recovery.
                old=private_read(self.path,MAX_VAULT)
                atomic(self.state/("credentials.unreadable-"+secrets.token_hex(8)+".vault"),old,self.uid,self.gid)
                ident=None
            self._save(data,ident)

def derive(passphrase,salt):
    if not isinstance(passphrase,str) or not 16<=len(passphrase)<=256 or len(salt)!=16:raise VaultError("Use a backup passphrase of 16–256 characters.")
    return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(passphrase.encode())
def decode_backup(raw,passphrase):
    try:
        if len(raw)>MAX_VAULT:raise ValueError()
        env=json.loads(raw);salt=unb64(env["id"]);key=derive(passphrase,salt)
    except (ValueError,TypeError,KeyError):raise VaultError("Backup is invalid or passphrase is not valid.") from None
    return unseal(key,"governarr-backup",env["id"],env)

# Known current and previously seen credentials are redacted from operational strings.
# No secrets or registry contents are persisted as plaintext.
_REDACT=set();_REDACT_LOCK=threading.RLock()
def register(values):
    with _REDACT_LOCK:
        for v in values:
            if isinstance(v,str) and v:
                for form in (v,urllib.parse.quote(v,safe=""),urllib.parse.quote_plus(v)):
                    if len(form)>=4 and len(form)<=4096:_REDACT.add(form)
def redact(text):
    if not isinstance(text,str):return text
    with _REDACT_LOCK:
        for v in sorted(_REDACT,key=len,reverse=True):
            if v in text:text=text.replace(v,"[redacted]")
    return text
def redact_tree(value):
    if isinstance(value,str):return redact(value)
    if isinstance(value,list):return [redact_tree(v) for v in value]
    if isinstance(value,tuple):return [redact_tree(v) for v in value]
    if isinstance(value,dict):return {k:redact_tree(v) for k,v in value.items()}
    return value
