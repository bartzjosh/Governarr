"""Local users, scoped external keys, email recovery and optional Plex PIN sign-in.
Secrets kept in the existing authenticated vault. Owner password remains break-glass account.
"""
import copy
import hashlib
import hmac
import json
import re
import secrets
import smtplib
import ssl
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
import operations
import vault

ROLES=("viewer","operator","administrator")
API_SCOPES=("status","telemetry","services","automation","history","infrastructure")
EMAIL=re.compile(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$")
def password_record(password):
    if not isinstance(password,str) or not 12<=len(password)<=256:raise ValueError("Use a password of 12–256 characters.")
    salt=secrets.token_bytes(16);digest=hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1,dklen=32)
    return salt.hex()+":"+digest.hex()
def check_password(password,record):
    if not isinstance(password,str) or len(password)>256:return False
    try:
        salt,digest=record.split(":");actual=hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=2**14,r=8,p=1,dklen=32)
        return hmac.compare_digest(actual.hex(),digest)
    except (ValueError,TypeError):return False
def safe_name(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{2,40}",value):raise ValueError("Use a username with 2–40 letters, digits, dots, hyphens or underscores.")
    return value
def email_addr(s):
    if not isinstance(s,str) or len(s)>254 or not EMAIL.fullmatch(s):raise ValueError("Enter a valid email address.")
    return s
def digest(token):return hashlib.sha256(token.encode()).hexdigest()
def blank():return {"users":[],"keys":[],"mail":None,"plex":None}
class Identity:
    def __init__(self,store):
        self.store=store;self.lock=threading.RLock();self.reset=None;self.last_reset=-1000;self.plex_pending={};self.enroll=None
    def data(self):
        raw=self.store.read()["bootstrap"].get("IDENTITY_CONFIG","")
        if not raw:return blank()
        d=json.loads(raw)
        if not isinstance(d,dict) or set(d)!=set(blank()) or not isinstance(d["users"],list) or len(d["users"])>30 or not isinstance(d["keys"],list) or len(d["keys"])>30:raise vault.VaultError("Identity configuration invalid.")
        return d
    def update(self,fn):
        with self.lock:
            current=self.store.read()["bootstrap"];d=json.loads(current.get("IDENTITY_CONFIG","") or json.dumps(blank()));result=fn(d)
            self.store.update("bootstrap",current,{**current,"IDENTITY_CONFIG":json.dumps(d,separators=(",",":"))})
            return result
    def authenticate(self,user,password,owner,owner_password):
        if not isinstance(user,str) or not isinstance(password,str):return None
        if user==owner and hmac.compare_digest(owner_password.encode(),password.encode()):return {"user":owner,"role":"owner"}
        d=self.data()
        u=next((u for u in d["users"] if u["name"].casefold()==user.casefold()),None)
        if u and u.get("enabled") and check_password(password,u["hash"]):return {"user":u["name"],"role":u["role"]}
        return None
    def current_role(self,record,owner):
        if not record:return None
        if record.get("role")=="owner" and record.get("user")==owner:return "owner"
        u=next((x for x in self.data()["users"] if x["name"]==record.get("user") and x.get("enabled")),None)
        return u["role"] if u else None
    def view(self):
        d=self.data();mail=d["mail"];plex=d["plex"]
        return {"users":[{k:u[k] for k in ("name","role","enabled")} for u in d["users"]],
                "keys":[{k:r[k] for k in ("id","name","scopes","created","expires")} for r in d["keys"]],
                "mail":{k:mail.get(k) for k in ("address","host","port","username","sender","tls","verified")} if mail else None,
                "plex":{"linked":bool(plex),"account_id":plex.get("account_id"),"label":plex.get("label")} if plex else {"linked":False},
                "roles":list(ROLES),"api_scopes":list(API_SCOPES)}
    def user(self,body,owner):
        name=safe_name(body.get("name"))
        if name.casefold()==owner.casefold():raise ValueError("Primary administrator cannot be replaced here.")
        action=body.get("action")
        def edit(d):
            old=next((u for u in d["users"] if u["name"].casefold()==name.casefold()),None)
            if action=="remove":
                if not old:raise ValueError("User not found.")
                d["users"].remove(old);return
            role=body.get("role")
            if action!="save" or role not in ROLES or type(body.get("enabled")) is not bool:raise ValueError("Choose a valid permission level.")
            if not old and len(d["users"])>=30:raise ValueError("Maximum 30 users.")
            pw=body.get("password")
            hashed=password_record(pw) if pw else old["hash"] if old else password_record("")
            record={"name":old["name"] if old else name,"role":role,"enabled":body["enabled"],"hash":hashed}
            if old:d["users"].remove(old)
            d["users"].append(record)
        self.update(edit)
    def api_key(self,body):
        if body.get("action")=="remove":
            def remove(d):d["keys"]=[x for x in d["keys"] if x["id"]!=body.get("id")]
            self.update(remove);return None
        name=body.get("name")
        if not isinstance(name,str) or not 1<=len(name.strip())<=60:raise ValueError("Enter a key name.")
        scopes=body.get("scopes");days=body.get("days",90)
        if not isinstance(scopes,list) or not scopes or len(set(scopes))!=len(scopes) or any(k not in API_SCOPES for k in scopes) or type(days) is not int or days not in (7,30,90,365):raise ValueError("Choose scopes and expiry.")
        raw=secrets.token_urlsafe(40);record={"id":secrets.token_hex(8),"name":name.strip(),"scopes":scopes,"created":int(time.time()),"expires":int(time.time())+days*86400,"hash":digest(raw)}
        def add(d):
            if len(d["keys"])>=30:raise ValueError("Maximum 30 API keys.")
            d["keys"].append(record)
        self.update(add)
        return raw
    def api_match(self,token,resource):
        if not isinstance(token,str) or len(token)>180:return False
        h=digest(token)
        for k in self.data()["keys"]:
            if hmac.compare_digest(h,k["hash"]) and time.time()<k["expires"]:
                # Status is aggregate and contains all core resource groups.
                return resource in k["scopes"]
        return False
    @staticmethod
    def send(mail,subject,body):
        msg=EmailMessage();msg["From"]=mail["sender"];msg["To"]=mail["address"];msg["Subject"]=subject;msg.set_content(body)
        ctx=ssl.create_default_context()
        if mail["tls"]=="ssl":
            with smtplib.SMTP_SSL(mail["host"],mail["port"],timeout=10,context=ctx) as smtp:
                if mail["username"]:smtp.login(mail["username"],mail["password"])
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(mail["host"],mail["port"],timeout=10) as smtp:
                smtp.ehlo();smtp.starttls(context=ctx);smtp.ehlo()
                if mail["username"]:smtp.login(mail["username"],mail["password"])
                smtp.send_message(msg)
    def mail_begin(self,body):
        address=email_addr(body.get("address"));sender=email_addr(body.get("sender"));host=body.get("host")
        if not isinstance(host,str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}",host):raise ValueError("Enter SMTP hostname.")
        tls=body.get("tls");port=body.get("port");username=body.get("username","");pw=body.get("smtp_password","")
        if tls not in ("starttls","ssl") or type(port) is not int or not 1<=port<=65535 or not isinstance(username,str) or not isinstance(pw,str) or len(username)>254 or len(pw)>512:raise ValueError("Invalid SMTP settings; encrypted SMTP required.")
        if username and not pw:raise ValueError("Enter the SMTP application password.")
        mail={"address":address,"sender":sender,"host":host,"port":port,"tls":tls,"username":username,"password":pw,"verified":True}
        code=secrets.token_hex(8)
        self.send(mail,"Governarr recovery address confirmation","Enter this one-time confirmation code in Governarr Users & sign-in within 15 minutes: "+code)
        with self.lock:self.enroll={"mail":mail,"hash":digest(code),"expires":time.monotonic()+900,"tries":0}
    def mail_confirm(self,code):
        with self.lock:
            e=self.enroll
            if not e or e["expires"]<time.monotonic() or e["tries"]>=5:raise ValueError("Code expired or too many attempts; start again.")
            e["tries"]+=1
            if not isinstance(code,str) or not hmac.compare_digest(digest(code.strip().lower()),e["hash"]):raise ValueError("Invalid confirmation code.")
            self.update(lambda d:d.update(mail=e["mail"]));self.enroll=None;self.reset=None
    def mail_disable(self):
        self.update(lambda d:d.update(mail=None));self.reset=None
    def request_reset(self,address):
        # Uniform response; no email enumeration. Rate limited globally and by handler IP.
        with self.lock:
            now=time.monotonic();mail=self.data()["mail"]
            if now-self.last_reset<60 or not mail or not mail.get("verified") or not isinstance(address,str) or not hmac.compare_digest(address.strip().casefold().encode(),mail["address"].casefold().encode()):return
            self.last_reset=now;code=secrets.token_hex(12)
            self.reset={"hash":digest(code),"expires":now+900,"tries":0}
        def delivery():
            try:self.send(mail,"Governarr administrator password reset","Enter this one-time reset code in the Governarr password recovery form. It expires in 15 minutes. If you did not request this, ignore it.\n\n"+code)
            except Exception:pass
        threading.Thread(target=delivery,daemon=True).start()
    def reset_password(self,code,password):
        with self.lock:
            r=self.reset
            if not r or r["expires"]<time.monotonic() or r["tries"]>=5:raise ValueError("Invalid or expired reset code.")
            r["tries"]+=1
            if not isinstance(code,str) or len(code)>100 or not hmac.compare_digest(digest(code.strip().lower()),r["hash"]):raise ValueError("Invalid or expired reset code.")
            if not isinstance(password,str) or not 12<=len(password)<=256:raise ValueError("Use a password of 12–256 characters.")
            current=self.store.read()["bootstrap"];self.store.update("bootstrap",current,{**current,"UI_PASSWORD":password});self.reset=None
    def plex_request(self,endpoint,client,token=None,post=False):
        headers={"Accept":"application/json","X-Plex-Product":"Governarr","X-Plex-Client-Identifier":client}
        if token:headers["X-Plex-Token"]=token
        req=urllib.request.Request("https://plex.tv"+endpoint,headers=headers,data=b"" if post else None,method="POST" if post else "GET")
        with operations.HTTP.open(req,timeout=10) as r:
            raw=r.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError("Plex reply too large.")
            return json.loads(raw)
    def plex_link(self,token):
        if not token:raise ValueError("Configure the Plex API token first.")
        client=secrets.token_hex(16);profile=self.plex_request("/api/v2/user",client,token)
        account=profile.get("id")
        if type(account) is not int:raise ValueError("Plex account identity not verified.")
        self.update(lambda d:d.update(plex={"account_id":account,"label":str(profile.get("username","Plex account"))[:80],"client":client}))
    def plex_unlink(self):self.update(lambda d:d.update(plex=None))
    def plex_start(self,remember=False):
        linked=self.data()["plex"]
        if not linked:raise ValueError("Plex login is not configured.")
        client=linked["client"];pin=self.plex_request("/api/v2/pins?strong=true",client,post=True)
        if type(pin.get("id")) is not int or not isinstance(pin.get("code"),str) or not re.fullmatch(r"[A-Za-z0-9]{4,100}",pin["code"]):raise ValueError("Plex PIN unavailable.")
        nonce=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(24)
        with self.lock:
            self.plex_pending={k:v for k,v in self.plex_pending.items() if v["expires"]>time.monotonic()}
            if len(self.plex_pending)>=40:raise ValueError("Too many pending sign-ins.")
            self.plex_pending[digest(nonce)]={"id":pin["id"],"code":pin["code"],"expires":time.monotonic()+300,"csrf":csrf,"client":client,"remember":remember}
        return nonce
    def plex_page(self,nonce):
        with self.lock:
            p=self.plex_pending.get(digest(nonce))
            if not p or p["expires"]<time.monotonic():raise ValueError("Plex sign-in expired.")
            return dict(p), "https://app.plex.tv/auth#?"+urllib.parse.urlencode({"clientID":p["client"],"code":p["code"],"context[device][product]":"Governarr"})
    def plex_finish(self,nonce,csrf):
        p,_=self.plex_page(nonce)
        if not hmac.compare_digest(p["csrf"].encode(),csrf.encode()):raise ValueError("Invalid sign-in request.")
        result=self.plex_request("/api/v2/pins/"+str(p["id"])+"?"+urllib.parse.urlencode({"code":p["code"]}),p["client"])
        token=result.get("authToken")
        if not token:return None
        profile=self.plex_request("/api/v2/user",p["client"],token)
        linked=self.data()["plex"]
        with self.lock:
            if self.plex_pending.pop(digest(nonce),None) is None:raise ValueError("Plex sign-in already used.")
        if not linked or profile.get("id")!=linked["account_id"]:raise ValueError("This Plex account is not linked to Governarr.")
        return p["remember"]
