"""Optional OIDC authorization-code sign-in (PKCE), and local TOTP.
OIDC maps explicitly to an existing non-owner local account. IdP owns passkeys/MFA policy."""
import base64, hashlib,hmac,json,re,secrets,struct,threading,time,urllib.parse,urllib.request
import jwt
import vault
from platform_ops import no_redirect, label
def b64url(b):return base64.urlsafe_b64encode(b).decode().rstrip("=")
def secure_url(s):
    if not isinstance(s,str) or len(s)>500:raise ValueError("Invalid HTTPS URL.")
    u=urllib.parse.urlsplit(s)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError("An HTTPS URL without query or credentials is required.")
    return s
def json_request(url,body=None):
    req=urllib.request.Request(url,data=urllib.parse.urlencode(body).encode() if body is not None else None,headers={"Accept":"application/json","User-Agent":"Governarr",**({"Content-Type":"application/x-www-form-urlencoded"} if body is not None else {})})
    with no_redirect(req) as r:raw=r.read(262145)
    if len(raw)>262144:raise ValueError("Identity provider response too large.")
    res=json.loads(raw)
    if not isinstance(res,dict):raise ValueError("Invalid identity provider response.")
    return res
def totp(seed,step):
    key=base64.b32decode(seed,casefold=True)
    h=hmac.new(key,struct.pack(">Q",step),hashlib.sha1).digest();offset=h[-1]&15
    return str((struct.unpack(">I",h[offset:offset+4])[0]&0x7fffffff)%1000000).zfill(6)
class Federation:
    def __init__(self,app):
        self.app=app;self.lock=threading.RLock();self.pending={};self.enrollment={};self.last_steps={}
    def settings(self):return self.app.platform.secret().get("oidc")
    def view(self,user,owner):
        d=self.app.platform.secret();o=d.get("oidc")
        return {"oidc":{k:v for k,v in o.items() if k!="secret"} if o and owner else None,"oidc_enabled":bool(o and o.get("enabled")),"totp_enabled":user in d.get("totp",{}),"https":self.app.c.secure_cookie}
    def configure(self,body):
        if body.get("enabled") is False:
            self.app.platform.secret_change(lambda d:d.pop("oidc",None));return
        issuer=secure_url(body.get("issuer","")).rstrip("/")
        redirect=secure_url(body.get("redirect",""))
        if urllib.parse.urlsplit(redirect).path!="/login/oidc/callback":raise ValueError("Callback must end in /login/oidc/callback.")
        client=label(body.get("client_id"),200);secret=body.get("client_secret","")
        if not isinstance(secret,str) or len(secret)>600:raise ValueError("Invalid client secret.")
        old=self.settings() or {}
        if not secret and old.get("issuer")==issuer and old.get("client_id")==client:secret=old.get("secret","")
        if not secret:raise ValueError("Configure a confidential OIDC client secret.")
        mappings=body.get("mappings")
        if not isinstance(mappings,list) or not 1<=len(mappings)<=30:raise ValueError("Map at least one provider subject to a local user.")
        users={u["name"] for u in self.app.identity.data()["users"] if u["enabled"]}
        seen=set();rows=[]
        for m in mappings:
            sub=label(m.get("sub"),255);user=m.get("user")
            if sub in seen or user not in users:raise ValueError("Duplicate subject or unknown enabled non-owner user.")
            rows.append({"sub":sub,"user":user});seen.add(sub)
        self.app.platform.secret_change(lambda d:d.update(oidc={"enabled":True,"issuer":issuer,"redirect":redirect,"client_id":client,"secret":secret,"mappings":rows}))
        vault.register([secret])
    def discover(self,o):
        d=json_request(o["issuer"]+"/.well-known/openid-configuration")
        if d.get("issuer")!=o["issuer"]:raise ValueError("OIDC issuer mismatch.")
        for k in ("authorization_endpoint","token_endpoint","jwks_uri"):secure_url(d.get(k))
        return d
    def start(self,origin):
        if not self.app.c.secure_cookie:raise ValueError("HTTPS required.")
        o=self.settings()
        if not o or not o.get("enabled"):raise ValueError("OIDC disabled.")
        u=urllib.parse.urlsplit(o["redirect"])
        if origin!=u.scheme+"://"+u.netloc:raise ValueError("Open Governarr at the configured HTTPS address.")
        d=self.discover(o);state=secrets.token_urlsafe(32);cookie=secrets.token_urlsafe(32);nonce=secrets.token_urlsafe(32);verifier=secrets.token_urlsafe(48)
        with self.lock:
            now=time.time();self.pending={k:v for k,v in self.pending.items() if v["expires"]>now}
            if len(self.pending)>=50:raise ValueError("Too many pending sign-ins.")
            self.pending[digest(cookie)]={"state":state,"nonce":nonce,"verifier":verifier,"expires":now+300,"settings":o,"discovery":d}
        query=urllib.parse.urlencode({"client_id":o["client_id"],"redirect_uri":o["redirect"],"response_type":"code","scope":"openid","state":state,"nonce":nonce,"code_challenge":b64url(hashlib.sha256(verifier.encode()).digest()),"code_challenge_method":"S256"})
        return d["authorization_endpoint"]+"?"+query,cookie
    def finish(self,cookie,state,code):
        if not self.app.c.secure_cookie or not isinstance(code,str) or not 1<=len(code)<=4096:raise ValueError("Sign-in expired.")
        with self.lock:p=self.pending.pop(digest(cookie),None)
        if not p or p["expires"]<time.time() or not hmac.compare_digest(p["state"],state):raise ValueError("Sign-in expired.")
        o=p["settings"]
        if self.settings()!=o:raise ValueError("Identity provider changed.")
        d=p["discovery"];tokens=json_request(d["token_endpoint"],{"grant_type":"authorization_code","code":code,"redirect_uri":o["redirect"],"client_id":o["client_id"],"client_secret":o["secret"],"code_verifier":p["verifier"]})
        claims=validate_token(tokens.get("id_token"),json_request(d["jwks_uri"]),o,p["nonce"])
        user=next((r["user"] for r in o["mappings"] if r["sub"]==claims["sub"]),None)
        current=next((u for u in self.app.identity.data()["users"] if u["name"]==user and u["enabled"]),None)
        if not current:raise ValueError("No local access mapping.")
        return {"user":user,"role":current["role"]}
    def begin_totp(self,user,password):
        if not self.app.c.secure_cookie:raise ValueError("HTTPS required.")
        if not self.app.identity.authenticate(user,password,self.app.c.user,self.app.c.password):raise ValueError("Password did not match.")
        if user in self.app.platform.secret().get("totp",{}):raise ValueError("Disable current MFA before enrolling another device.")
        seed=base64.b32encode(secrets.token_bytes(20)).decode()
        with self.lock:self.enrollment[user]=(seed,time.time()+300)
        return seed
    def confirm_totp(self,user,code):
        if not self.app.c.secure_cookie:raise ValueError("HTTPS required.")
        with self.lock:
            p=self.enrollment.get(user)
            if not p or p[1]<time.time() or not match_totp(p[0],code):raise ValueError("Invalid or expired verification code.")
            self.app.platform.secret_change(lambda d:d.setdefault("totp",{}).update({user:p[0]}));self.enrollment.pop(user,None)
        vault.register([p[0]])
    def verify_totp(self,user,code):
        seed=self.app.platform.secret().get("totp",{}).get(user)
        if not seed:return True
        with self.lock:
            step=match_totp(seed,code)
            # Persist the last accepted step to prevent replay across restarts.
            last=self.app.platform.secret().get("totp_last",{}).get(user,-1)
            if step is None or step<=last:return False
            self.app.platform.secret_change(lambda d:d.setdefault("totp_last",{}).update({user:step}))
            return True
    def disable_totp(self,user,password,code):
        if not self.app.c.secure_cookie or not self.app.identity.authenticate(user,password,self.app.c.user,self.app.c.password) or not self.verify_totp(user,code):raise ValueError("Valid password and MFA required.")
        self.app.platform.secret_change(lambda d:(d.get("totp",{}).pop(user,None),d.get("totp_last",{}).pop(user,None)))
def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def match_totp(seed,code,now=None):
    if not isinstance(code,str) or not re.fullmatch(r"\d{6}",code):return None
    step=int((time.time() if now is None else now)//30)
    for candidate in (step,step-1,step+1):
        if hmac.compare_digest(totp(seed,candidate),code):return candidate
    return None
def validate_token(token,jwks,o,nonce):
    if not isinstance(token,str) or len(token)>16384:raise ValueError("Missing ID token.")
    header=jwt.get_unverified_header(token);alg=header.get("alg");kid=header.get("kid")
    if alg not in ("RS256","ES256") or not isinstance(kid,str) or len(kid)>256:raise ValueError("Unsupported ID token signature.")
    keys=[k for k in jwks.get("keys",[]) if k.get("kid")==kid and k.get("alg",alg)==alg and k.get("use","sig")=="sig"]
    if len(keys)!=1:raise ValueError("Missing or ambiguous signature key.")
    key=jwt.PyJWK.from_dict(keys[0],algorithm=alg).key
    claims=jwt.decode(token,key,algorithms=[alg],audience=o["client_id"],issuer=o["issuer"],options={"require":["exp","iat","iss","aud","sub","nonce"]},leeway=30)
    if not isinstance(claims["nonce"],str) or not hmac.compare_digest(claims["nonce"],nonce):raise ValueError("ID token nonce mismatch.")
    aud=claims["aud"]
    if (isinstance(aud,list) and len(aud)>1 and claims.get("azp")!=o["client_id"]) or ("azp" in claims and claims["azp"]!=o["client_id"]):raise ValueError("Authorized party mismatch.")
    if not isinstance(claims["sub"],str):raise ValueError("Invalid subject.")
    return claims
