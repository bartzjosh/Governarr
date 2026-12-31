"""Durable, binding-scoped UI authorization. New control grants never rely on a GET alone."""
import copy
import hashlib
import hmac
import json
import secrets
import threading
import time
from pathlib import Path
import vault
import automation

SAB_KINDS=("sab_archive_completed","sab_clear_warnings")
SCOPES={**{n:("arr_remove_failed",) for n in ("sonarr","radarr","lidarr")},"sabnzbd":SAB_KINDS}
MODES=("read","manual","auto")

class Access:
    def __init__(self,state):
        self.path=Path(state)/"control-access.json";self.lock=threading.RLock();self.error=False;self.revision=secrets.token_hex(12)
        self.data=None
        if self.path.exists():
            try:
                if self.path.is_symlink() or self.path.stat().st_size>32768:raise ValueError()
                d=json.loads(self.path.read_text())
                if set(d)!= {"salt","tdarr","maintenance"} or not isinstance(d["salt"],str) or len(d["salt"])!=64:raise ValueError()
                bytes.fromhex(d["salt"]);t=d["tdarr"]
                if t["mode"] not in MODES or type(t["increase"]) is not bool or set(t["proofs"])-set(automation.KINDS):raise ValueError()
                for k,p in t["proofs"].items():
                    if not isinstance(p,dict) or not isinstance(p.get("node_id"),str) or len(p.get("binding",""))!=64:raise ValueError()
                for n,m in d["maintenance"].items():
                    if n not in SCOPES or set(m)-set(SCOPES[n]):raise ValueError()
                    for k,p in m.items():
                        if p["mode"] not in MODES or (p["mode"]=="auto" and n!="sabnzbd") or type(p["verified"]) is not bool or len(p.get("binding",""))!=64:raise ValueError()
                self.data=d
            except (OSError,ValueError,KeyError,TypeError):self.error=True
    @property
    def managed(self):return self.data is not None or self.error
    def blank(self):return {"salt":secrets.token_hex(32),"tdarr":{"mode":"read","increase":False,"proofs":{}},"maintenance":{}}
    def save(self,d):
        vault.atomic(self.path,json.dumps(d,separators=(",",":")).encode())
        self.data=d;self.error=False;self.revision=secrets.token_hex(12)
    def binding(self,c,n,d=None):
        if d is None:d=self.data
        values=(c.tdarr,c.tdarr_key,c.node) if n=="tdarr" else c.sab if n=="sabnzbd" else c.ops_arr[n]
        # A salted HMAC binds proof to the endpoint, credential and target without exporting them.
        return hmac.new(bytes.fromhex(d["salt"]),json.dumps(values,separators=(",",":")).encode(),hashlib.sha256).hexdigest()
    def td_proofs(self,c):
        if not self.data or self.error:return {}
        binding=self.binding(c,"tdarr")
        return {k:v for k,v in self.data["tdarr"]["proofs"].items() if hmac.compare_digest(v["binding"],binding)}
    def td_mode(self,c):
        if self.error:return "read"
        if not self.data:return "auto" if c.mode=="auto" and c.verified else "read"
        return self.data["tdarr"]["mode"] if "transcodecpu" in self.td_proofs(c) else "read"
    def node_matches(self,c,node,kind="transcodecpu"):
        if not self.managed:return True
        return self.td_proofs(c).get(kind,{}).get("node_id")==node
    def allowed(self,c,n,kind,automatic=False):
        if self.error:return False
        if not self.data:return True # legacy permission checks still apply elsewhere
        p=self.data["maintenance"].get(n,{}).get(kind,{})
        return p.get("binding")==self.binding(c,n) and (p.get("mode")=="auto" and p.get("verified") if automatic else p.get("mode") in ("manual","auto"))
    def effective(self,c):
        with self.lock:
            if not self.managed:return c
            cc=copy.copy(c);mode=self.td_mode(c);p=self.td_proofs(c)
            cc.mode="auto" if mode=="auto" else "monitor";cc.verified=mode=="auto" and "transcodecpu" in p
            cc.increase=bool(cc.verified and self.data["tdarr"]["increase"]) if self.data else False
            cc.extra_verified={k:bool(cc.verified and k in p) for k in automation.KINDS if k!="transcodecpu"}
            # GUI proof is single-node only; legacy multi-node bootstrap access must be independently validated offline.
            cc.fleet_verified=False
            cc.ops_verified={n:any(self.allowed(c,n,k) for k in ks) for n,ks in SCOPES.items()}
            cc.ops_auto_archive=self.allowed(c,"sabnzbd","sab_archive_completed",True)
            cc.ops_auto_warnings=self.allowed(c,"sabnzbd","sab_clear_warnings",True)
            cc.ops_mode="auto" if cc.ops_auto_archive or cc.ops_auto_warnings else "manual" if any(cc.ops_verified.values()) else "review"
            return cc
    def revoke_all(self):
        with self.lock:self.save(self.blank())
    def revoke_tdarr(self,c):
        with self.lock:
            d=copy.deepcopy(self.data) if self.data else self.blank()
            d["tdarr"]={"mode":"read","increase":False,"proofs":{}};self.save(d)
    def record_tdarr(self,c,kind,node_id):
        if kind not in automation.KINDS:raise ValueError("Invalid worker type.")
        with self.lock:
            d=copy.deepcopy(self.data) if self.data else self.blank()
            d["tdarr"]["proofs"][kind]={"binding":self.binding(c,"tdarr",d),"node_id":node_id,"at":int(time.time())}
            d["tdarr"]["mode"]="manual" if "transcodecpu" in d["tdarr"]["proofs"] else "read";d["tdarr"]["increase"]=False;self.save(d)
    def mode(self,c,mode,increase):
        if mode not in MODES or type(increase) is not bool:raise ValueError("Invalid Tdarr mode.")
        with self.lock:
            if mode!="read" and "transcodecpu" not in self.td_proofs(c):raise ValueError("Verify one real CPU worker adjustment before enabling control.")
            d=copy.deepcopy(self.data) if self.data else self.blank();d["tdarr"]["mode"]=mode;d["tdarr"]["increase"]=increase if mode=="auto" else False;self.save(d)
    def maintenance(self,c,n,k,mode):
        if n not in SCOPES or k not in SCOPES[n] or mode not in MODES or (mode=="auto" and n!="sabnzbd"):raise ValueError("Unsupported action scope.")
        with self.lock:
            d=copy.deepcopy(self.data) if self.data else self.blank();binding=self.binding(c,n,d);old=d["maintenance"].get(n,{}).get(k,{})
            verified=old.get("verified",False) and old.get("binding")==binding
            if mode=="auto" and not verified:raise ValueError("Complete one verified manual action of this type first.")
            d["maintenance"].setdefault(n,{})[k]={"binding":binding,"mode":mode,"verified":verified}
            self.save(d)
    def batch(self,c,changes,revision):
        """Validate the complete draft before one atomic durable permission update."""
        with self.lock:
            if revision!=self.revision:raise ValueError("Permissions changed. Refresh and review your selections again.")
            if self.error:raise ValueError("Permission state is unavailable. Revoke all permissions to recover before authorizing control.")
            if not isinstance(changes,list) or not 1<=len(changes)<=1+sum(map(len,SCOPES.values())):raise ValueError("Select a valid set of permission changes.")
            d=copy.deepcopy(self.data) if self.data else self.blank()
            seen=set()
            for change in changes:
                if not isinstance(change,dict):raise ValueError("Invalid permission change.")
                action=change.get("action");mode=change.get("mode")
                if mode not in MODES:raise ValueError("Invalid control level.")
                if action=="mode":
                    if set(change)!={"action","mode","increase"} or type(change["increase"]) is not bool:raise ValueError("Invalid Tdarr mode.")
                    scope=("tdarr",)
                    if mode!="read" and "transcodecpu" not in self.td_proofs(c):raise ValueError("Verify one real CPU worker adjustment before enabling control.")
                    d["tdarr"]["mode"]=mode
                    d["tdarr"]["increase"]=change["increase"] if mode=="auto" else False
                elif action=="maintenance":
                    if set(change)!={"action","service","kind","mode"}:raise ValueError("Invalid maintenance scope.")
                    n=change["service"];k=change["kind"]
                    if not isinstance(n,str) or n not in SCOPES or k not in SCOPES[n] or (mode=="auto" and n!="sabnzbd"):raise ValueError("Unsupported action scope.")
                    scope=(n,k)
                    if mode!="read" and not (all(c.sab) if n=="sabnzbd" else all(c.ops_arr[n])):raise ValueError("Save the integration URL and API key first.")
                    binding=self.binding(c,n,d)
                    old=d["maintenance"].get(n,{}).get(k,{})
                    verified=old.get("verified",False) and old.get("binding")==binding
                    if mode=="auto" and not verified:raise ValueError("Complete one verified manual action of this type first.")
                    d["maintenance"].setdefault(n,{})[k]={"binding":binding,"mode":mode,"verified":verified}
                else:raise ValueError("Only permission settings can be batched.")
                if scope in seen:raise ValueError("Duplicate permission scope.")
                seen.add(scope)
            self.save(d)
    def maintenance_verified(self,c,n,k):
        with self.lock:
            if not self.data or not self.allowed(c,n,k):return
            d=copy.deepcopy(self.data);d["maintenance"][n][k]["verified"]=True;self.save(d)
    def view(self,c):
        with self.lock:
            proofs=self.td_proofs(c);mode=self.td_mode(c);records=[]
            for n,ks in SCOPES.items():
                for k in ks:
                    p=self.data["maintenance"].get(n,{}).get(k,{}) if self.data else {}
                    active=self.allowed(c,n,k) if self.data else c.ops_mode in ("auto","manual") and c.ops_verified.get(n,False)
                    records.append({"service":n,"action":k,"mode":p.get("mode","manual") if active else "read","verified":bool(p.get("verified") and p.get("binding")==self.binding(c,n)),"supports_auto":n=="sabnzbd"})
            return {"managed":self.managed,"error":self.error,"revision":self.revision,"tdarr":{"mode":mode,"increase":bool(self.data and self.data["tdarr"]["increase"] and mode=="auto" or not self.data and c.increase and mode=="auto"),"proofs":{k:{"at":v.get("at"),"node_id":v["node_id"]} for k,v in proofs.items()},"legacy":not self.managed and c.verified},"maintenance":records}
