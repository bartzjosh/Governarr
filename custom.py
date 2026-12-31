"""Admin-defined read-only HTTP monitors and explicit notification tests."""
import copy
import json
import math
import os
import re
import secrets
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
import operations
import vault

def text(v,limit=160,required=False):
    if not isinstance(v,str) or len(v)>limit or any(ord(c)<32 or ord(c)==127 for c in v):raise ValueError("Invalid single-line value.")
    v=v.strip()
    if required and not v:raise ValueError("Required value is missing.")
    return v

def url(v):
    v=text(v,2048,True)
    try:
        p=urllib.parse.urlsplit(v);p.port
        if p.scheme not in ("http","https") or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment or any(x.isspace() for x in v) or "\\" in v:raise ValueError()
    except ValueError:raise ValueError("Use an HTTP(S) endpoint without embedded credentials, query, or fragment.") from None
    return v

def inspect(row,timeout):
    start=time.monotonic()
    out={"id":row["id"],"name":row["name"],"state":"error","metric_label":row["metric_label"],"unit":row["unit"]}
    try:
        headers={"Connection":"close","Accept":"application/json" if row["metric_path"] else "*/*"}
        if row["auth"]=="bearer":headers["Authorization"]="Bearer "+row["secret"]
        elif row["auth"]=="apikey":headers["X-Api-Key"]=row["secret"]
        req=urllib.request.Request(row["url"],headers=headers,method="GET")
        with operations.HTTP.open(req,timeout=timeout) as response:
            out["http_status"]=response.status
            if response.status!=row["status"]:raise ValueError("Unexpected HTTP status")
            if row["metric_path"]:
                raw=response.read(1024*1024+1)
                if len(raw)>1024*1024:raise ValueError("Response exceeds 1 MiB")
                cur=json.loads(raw)
                for part in row["metric_path"].split("."):
                    if not isinstance(cur,dict) or part not in cur:raise ValueError("Numeric field unavailable")
                    cur=cur[part]
                if isinstance(cur,bool) or not isinstance(cur,(int,float)) or not math.isfinite(cur):raise ValueError("Numeric field unavailable")
                out["value"]=cur
        out["state"]="ok"
    except Exception as e:out["error"]=operations.error(e)
    out["response_ms"]=round((time.monotonic()-start)*1000,1)
    return out

class Custom:
    def __init__(self,state,store=None):
        self.store=store or vault.Vault(state);self.path=self.store.path;self.lock=threading.RLock();self.revision=secrets.token_urlsafe(16)
        self.rows=self.load()
        vault.register(r["secret"] for r in self.rows)
    def load(self):
        raw=self.store.read()["custom"]
        try:
            records=[self.validate(r,r["id"],None) for r in raw]
            if len({r["id"] for r in records})!=len(records):raise ValueError()
            return records
        except Exception:raise vault.VaultError("Invalid custom monitors in encrypted vault.") from None
    def validate(self,body,id_,old):
        if not isinstance(body,dict) or not re.fullmatch(r"[a-f0-9]{16}",id_):raise ValueError("Invalid monitor")
        row={"id":id_,"name":text(body.get("name"),64,True),"url":url(body.get("url")),"auth":body.get("auth","none"),
             "metric_path":text(body.get("metric_path",""),120),"metric_label":text(body.get("metric_label",""),60),"unit":text(body.get("unit",""),16)}
        if row["auth"] not in ("none","bearer","apikey"):raise ValueError("Invalid authentication method")
        secret=body.get("secret")
        if secret is None:secret=old["secret"] if old else ""
        row["secret"]=text(secret,2048)
        if row["auth"]=="none":row["secret"]=""
        elif not row["secret"]:raise ValueError("Enter the authentication token")
        if old and (row["url"]!=old["url"] or row["auth"]!=old["auth"]) and old["secret"] and body.get("secret") is None and row["auth"]!="none":raise ValueError("Re-enter the credential when changing the destination or authentication.")
        if row["metric_path"] and (not row["metric_label"] or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,7}",row["metric_path"])):raise ValueError("Provide a label and a dotted JSON object path, e.g. data.count.")
        try:status=int(body.get("status",200))
        except (ValueError,TypeError):raise ValueError("Expected code must be 200–299") from None
        if not 200<=status<=299 or row["metric_path"] and status==204:raise ValueError("Expected code must be 200–299, with a body for numeric metrics")
        row["status"]=status
        vault.register([row["secret"]])
        return row
    def snapshot(self):
        with self.lock:return copy.deepcopy(self.rows)
    def view(self,editable):
        with self.lock:return {"editable":editable,"revision":self.revision,"rows":[{**{k:v for k,v in r.items() if k!="secret"},"secret_saved":bool(r["secret"])} for r in self.rows]}
    def draft(self,body):
        if not isinstance(body,dict) or body.get("revision")!=self.revision:raise ValueError("Settings changed. Reload custom monitors.")
        id_=body.get("id")
        old=next((r for r in self.rows if r["id"]==id_),None)
        if id_ and old is None:raise ValueError("Unknown monitor.")
        if not old and len(self.rows)>=16:raise ValueError("Maximum 16 custom monitors.")
        return self.validate(body,id_ or secrets.token_hex(8),old)
    def save(self,rows):
        self.store.update("custom",self.rows,rows)
        self.rows=rows;self.revision=secrets.token_urlsafe(16)
