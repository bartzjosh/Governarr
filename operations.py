"""Read-only operations scans and tightly scoped, audited maintenance. No media filesystem access."""
import base64
import copy
import datetime as dt
import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import vault

ARR_VERSIONS={"sonarr":"v3","radarr":"v3","lidarr":"v1"}
MAX_PAGE=100
MAX_QUEUE=1000
MAX_HISTORY=1000
MAX_RESPONSE=8*1024*1024

def number(x):
    if isinstance(x,bool):return None
    try:
        n=float(x)
        return n if math.isfinite(n) and n>=0 else None
    except (ValueError,TypeError):return None

def integer(x):
    n=number(x)
    return int(n) if n is not None and n==int(n) else None

def timestamp(x):
    if isinstance(x,str) and not x.isdigit():
        try:
            d=dt.datetime.fromisoformat(x.replace("Z","+00:00"))
            return int(d.timestamp()) if d.tzinfo is not None else None
        except (ValueError,OverflowError):return None
    n=integer(x)
    return n if n is not None and n>0 else None

def clean(value,limit=300):
    """Display bounded, redacted operational text. Never forward raw payloads."""
    text=vault.redact(str(value or ""))
    text=re.sub(r"https?://[^\s<>]+","[URL omitted]",text,flags=re.I)
    text=re.sub(r"(?i)\b(api[_ -]?key|x-plex-token|password|token|secret|authorization)\s*[:=]\s*[^\s,;]+",r"\1=[redacted]",text)
    text=re.sub(r"(?i)\bbearer\s+[^\s,;]+","Bearer [redacted]",text)
    text=re.sub(r"[\x00-\x1f\x7f]+"," ",text)
    return text[:limit]

def digest(*values):
    return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(",",":"),default=str).encode()).hexdigest()

def normalized(value):
    return str(value or "").strip().lower()

def raw_id(value):
    if isinstance(value,str) and 0<len(value)<=150 and re.fullmatch(r"[A-Za-z0-9_.:-]+",value):return value
    return None

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

HTTP=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}))

def request(base,path="",key="",timeout=6,query=None,method="GET",body=None,auth_header="X-Api-Key",read_json=True):
    if not base:raise ValueError("Not configured")
    url=base+path
    if query:url+="?"+urllib.parse.urlencode(query)
    headers={"Connection":"close","Accept":"application/json" if read_json else "*/*"}
    if key and auth_header:headers[auth_header]=key
    data=None
    if body is not None:
        data=json.dumps(body,separators=(",",":")).encode();headers["Content-Type"]="application/json"
    req=urllib.request.Request(url,data=data,headers=headers,method=method)
    with HTTP.open(req,timeout=timeout) as response:
        if not read_json:return {"http_status":response.status}
        raw=response.read(MAX_RESPONSE+1)
    if len(raw)>MAX_RESPONSE:raise ValueError("Response too large")
    return json.loads(raw.decode("utf-8")) if raw else {}

def error(e):
    if isinstance(e,urllib.error.HTTPError):return "HTTP "+str(e.code)
    if isinstance(e,urllib.error.URLError):return "Connection unavailable"
    if isinstance(e,TimeoutError):return "Timed out"
    return type(e).__name__

def arr_route(name,endpoint):
    return "/api/"+ARR_VERSIONS[name]+"/"+endpoint

def fetch_arr_queue(c,name):
    base,key=c.ops_arr[name]
    if not base or not key:raise ValueError("Not configured")
    rows=[];ids=set();expected=None
    for page in range(1,MAX_QUEUE//MAX_PAGE+1):
        payload=request(base,arr_route(name,"queue"),key,c.timeout,query={"page":page,"pageSize":MAX_PAGE})
        if not isinstance(payload,dict) or not isinstance(payload.get("records"),list):raise ValueError("Invalid queue")
        total=integer(payload.get("totalRecords"))
        if total is None:raise ValueError("Missing queue total")
        if expected is None:expected=total
        elif total!=expected:raise ValueError("Queue changed while scanning")
        batch=payload["records"]
        for item in batch:
            if not isinstance(item,dict):raise ValueError("Invalid queue record")
            i=integer(item.get("id"))
            if i is None or i in ids:raise ValueError("Duplicate or invalid queue ID")
            ids.add(i);rows.append(item)
        if len(rows)==total:return {"items":rows,"complete":True,"total":total}
        if not batch or len(rows)>total:break
    return {"items":rows,"complete":False,"total":expected}

def fetch_import_evidence(c,name):
    base,key=c.ops_arr[name]
    if not base or not key:return set()
    found=set();failed=set()
    # Bounded newest-first sample; absence is never proof of import.
    for page in range(1,4):
        try:
            payload=request(base,arr_route(name,"history"),key,c.timeout,query={"page":page,"pageSize":100,"sortKey":"date","sortDirection":"descending"})
            rows=payload.get("records") if isinstance(payload,dict) else None
            if not isinstance(rows,list):return set()
            for r in rows:
                if not isinstance(r,dict):continue
                dl=raw_id(r.get("downloadId"));kind=normalized(r.get("eventType"))
                if not dl:continue
                if kind in ("downloadfailed","downloadfailedimport"):failed.add(dl)
                if kind in ("downloadfolderimported","moviefileimported","trackfileimported"):found.add(dl)
            if len(rows)<100:break
        except Exception:return set()
    return found-failed

def sab(c,mode,**params):
    base,key=c.sab
    if not base or not key:raise ValueError("SABnzbd not configured")
    return request(base,"/api",timeout=c.timeout,query={"mode":mode,"output":"json","apikey":key,**params})

def fetch_sab_queue(c):
    data=sab(c,"queue",start=0,limit=MAX_QUEUE)
    q=data.get("queue") if isinstance(data,dict) else None
    if not isinstance(q,dict) or not isinstance(q.get("slots"),list):raise ValueError("Invalid SAB queue")
    slots=q["slots"]; total=integer(q.get("noofslots_total",q.get("noofslots")))
    ids=[raw_id(r.get("nzo_id")) if isinstance(r,dict) else None for r in slots]
    complete=total is not None and total==len(slots) and all(ids) and len(ids)==len(set(ids))
    return {"items":slots,"complete":bool(complete),"total":total,"status":clean(q.get("status"),60)}

def fetch_sab_history(c):
    rows=[];ids=set();complete=False
    for start in range(0,MAX_HISTORY,MAX_PAGE):
        data=sab(c,"history",start=start,limit=MAX_PAGE,archive=0)
        h=data.get("history") if isinstance(data,dict) else None
        if not isinstance(h,dict) or not isinstance(h.get("slots"),list):raise ValueError("Invalid SAB history")
        slots=h["slots"]
        for r in slots:
            i=raw_id(r.get("nzo_id")) if isinstance(r,dict) else None
            if not i or i in ids:raise ValueError("Duplicate or invalid history ID")
            ids.add(i);rows.append(r)
        if len(slots)<MAX_PAGE:
            complete=True;break
    return {"items":rows,"complete":complete}

def fetch_warnings(c):
    d=sab(c,"warnings")
    if not isinstance(d,dict) or not isinstance(d.get("warnings"),list):raise ValueError("Unknown SAB warning format")
    out=[]
    for w in d["warnings"]:
        if not isinstance(w,dict):raise ValueError("Unknown SAB warning format")
        ts=timestamp(w.get("time"));kind=normalized(w.get("type"));msg=w.get("text")
        if not isinstance(msg,str):raise ValueError("Unknown SAB warning text")
        out.append({"stamp":ts,"level":kind,"text":clean(msg,450),"fingerprint":digest(kind,ts,msg)})
    if len(out)>500:raise ValueError("Warning list exceeds safe scan bound")
    return out

def auth_basic(user,password):
    if not user:return ""
    return "Basic "+base64.b64encode((user+":"+password).encode()).decode()

def status(name,url,key,collect):
    if not url and not key:return {"name":name,"state":"not configured"}
    if not url or not key:return {"name":name,"state":"error","error":"URL or key missing"}
    start=time.monotonic()
    try:return {"name":name,"state":"ok",**collect(),"response_ms":round((time.monotonic()-start)*1000,1)}
    except Exception as e:return {"name":name,"state":"error","error":error(e)}

def safe_list(data):
    if isinstance(data,list):return data
    if isinstance(data,dict):
        for k in ("records","results","data","users","invitations","servers"):
            if isinstance(data.get(k),list):return data[k]
    return None

def optional_count(fn):
    try:
        rows=safe_list(fn());return len(rows) if rows is not None else None
    except Exception:return None

def service_probes(c,name):
    url,key=c.ops_apps[name]
    if name=="tautulli":
        def collect():
            r=request(url,"/api/v2",timeout=c.timeout,query={"apikey":key,"cmd":"get_activity"})
            result=r.get("response",{}) if isinstance(r,dict) else {}
            data=result.get("data")
            if result.get("result")!="success" or not isinstance(data,dict):raise ValueError("Tautulli activity unavailable")
            return {**{dest:integer(data.get(src)) for dest,src in (("streams","stream_count"),("direct_play","stream_count_direct_play"),("direct_stream","stream_count_direct_stream"),("transcodes","stream_count_transcode"))},
                    **{dest:round(number(data[src])/1000,2) if src in data and number(data[src]) is not None else None for dest,src in (("bandwidth_mbps","total_bandwidth"),("lan_mbps","lan_bandwidth"),("wan_mbps","wan_bandwidth"))}}
        return status("Tautulli",url,key,collect)
    if name=="prowlarr":
        def collect():
            indexers=safe_list(request(url,"/api/v1/indexer",key,c.timeout))
            if indexers is None:raise ValueError("Indexer schema unavailable")
            now=time.time()
            count_blocked=0
            info=[]
            for idx in indexers:
                if not isinstance(idx,dict):continue
                st=idx.get("status") if isinstance(idx.get("status"),dict) else {}
                until=timestamp(st.get("disabledTill"))
                blocked=bool(until and until>now)
                count_blocked+=blocked
                info.append({"name":clean(idx.get("name"),100),"enabled":idx.get("enable") is True,"backoff_until":until if blocked else None})
            h=None
            try:h=safe_list(request(url,"/api/v1/health",key,c.timeout))
            except Exception:pass
            return {"indexers":len(indexers),"enabled":sum(x["enabled"] for x in info),"blocked":count_blocked if any(isinstance(i,dict) and isinstance(i.get("status"),dict) for i in indexers) else None,
                    "health_warnings":len(h) if h is not None else None,"indexer_rows":info[:100]}
        return status("Prowlarr",url,key,collect)
    if name=="seerr":
        def collect():
            r=request(url,"/api/v1/request/count",key,c.timeout)
            if not isinstance(r,dict) or integer(r.get("total")) is None:raise ValueError("Request count unavailable")
            return {k:integer(r.get(k)) for k in ("total","pending","approved","declined","processing","available","completed","movie","tv")}
        return status("Seerr",url,key,collect)
    if name=="wizarr":
        def collect():
            r=request(url,"/api/status",key,c.timeout)
            if not isinstance(r,dict):raise ValueError("Status schema unavailable")
            # Count returned arrays only, never serialize user details, invitation codes or URLs.
            result={"users":optional_count(lambda:request(url,"/api/users",key,c.timeout)),
                    "invitations":optional_count(lambda:request(url,"/api/invitations",key,c.timeout)),
                    "servers":optional_count(lambda:request(url,"/api/servers",key,c.timeout))}
            return result
        return status("Wizarr",url,key,collect)
    if name=="nexroll" and key:
        def collect():
            r=request(url,"/external/status",key,c.timeout)
            if not isinstance(r,dict) or not r or r.get("success") is False:raise ValueError("NeXroll status unavailable")
            def count(path,field):
                try:
                    response=request(url,"/external/"+path,key,c.timeout)
                    rows=safe_list(response)
                    if rows is None and isinstance(response,dict) and isinstance(response.get(field),list):rows=response[field]
                    return len(rows) if rows is not None else None
                except Exception:return None
            return {"auth_verified":True,"prerolls":count("prerolls","prerolls"),"schedules":count("schedules","schedules"),"active_schedules":count("active-schedules","active_schedules")}
        return status("NeXroll",url,key,collect)
    if name=="agregarr" and key:
        def collect():
            r=request(url,"/api/v1/collections",key,c.timeout)
            rows=r.get("collectionConfigs") if isinstance(r,dict) else None
            if not isinstance(rows,list):rows=safe_list(r)
            if rows is None:raise ValueError("Agregarr collections schema unavailable")
            active=sum(1 for row in rows if isinstance(row,dict) and row.get("isActive") is True)
            known=any(isinstance(row,dict) and type(row.get("isActive")) is bool for row in rows)
            return {"auth_verified":True,"collections":len(rows),"active_collections":active if known else None}
        return status("Agregarr",url,key,collect)
    if name=="bazarr":
        def collect():
            def total(kind):
                r=request(url,"/api/"+kind+"/wanted",key,c.timeout,query={"start":0,"length":1})
                if not isinstance(r,dict):raise ValueError("Wanted format unsupported")
                return integer(r.get("total"))
            episodes=total("episodes");movies=total("movies")
            if episodes is None and movies is None:raise ValueError("Wanted totals unavailable")
            return {"episodes_wanted":episodes,"movies_wanted":movies}
        return status("Bazarr",url,key,collect)
    if name=="homeassistant":
        def collect():
            r=request(url,"/api/","Bearer "+key,c.timeout,auth_header="Authorization")
            if not isinstance(r,dict) or r.get("message")!="API running.":raise ValueError("Unexpected API status")
            return {"api_running":True}
        return status("Home Assistant",url,key,collect)
    if name in ("tunarr","prometheus","grafana","ollama"):
        pretty={"tunarr":"Tunarr","prometheus":"Prometheus","grafana":"Grafana","ollama":"Ollama"}[name]
        if not url:return {"name":pretty,"state":"not configured"}
        def collect():
            if name=="tunarr":
                rows=safe_list(request(url,"/api/channels",timeout=c.timeout))
                if rows is None:raise ValueError("Channel list unavailable")
                return {"channels":len(rows)}
            if name=="prometheus":
                r=request(url,"/api/v1/targets",timeout=c.timeout,query={"state":"active"})
                if not isinstance(r,dict) or r.get("status")!="success":raise ValueError("Targets unavailable")
                rows=r.get("data",{}).get("activeTargets")
                if not isinstance(rows,list):raise ValueError("Targets unavailable")
                return {"targets":len(rows),"targets_up":sum(isinstance(x,dict) and x.get("health")=="up" for x in rows),
                        "targets_down":sum(isinstance(x,dict) and x.get("health")=="down" for x in rows)}
            if name=="grafana":
                r=request(url,"/api/health",timeout=c.timeout)
                if not isinstance(r,dict) or "database" not in r:raise ValueError("Health unavailable")
                if r["database"]!="ok":raise ValueError("Grafana database unhealthy")
                return {"database":"ok","version":clean(r.get("version"),30)}
            r=request(url,"/api/tags",timeout=c.timeout);run=request(url,"/api/ps",timeout=c.timeout)
            if not isinstance(r,dict) or not isinstance(run,dict) or not isinstance(r.get("models"),list) or not isinstance(run.get("models"),list):raise ValueError("Model list unavailable")
            return {"models_installed":len(r["models"]),"models_running":len(run["models"])}
        return status(pretty,url,"configured",collect)
    # NeXroll without a key and other probe-only connectors use HTTP availability.
    # An authenticated/redirected UI is reachable, not necessarily healthy.
    pretty={"nexroll":"NeXroll","agregarr":"Agregarr","notifiarr":"Notifiarr","apprise":"Apprise","threadfin":"Threadfin","maintainerr":"Maintainerr","profilarr":"Profilarr","openwebui":"Open WebUI"}[name]
    if not url:return {"name":pretty,"state":"not configured"}
    started=time.monotonic()
    try:
        out=request(url,"/health" if name in ("nexroll","openwebui") else "",timeout=c.timeout,read_json=False)
        return {"name":pretty,"state":"reachable","http_status":out["http_status"],"response_ms":round((time.monotonic()-started)*1000,1)}
    except urllib.error.HTTPError as e:
        if e.code in (301,302,303,307,308,401,403):return {"name":pretty,"state":"reachable","http_status":e.code,"response_ms":round((time.monotonic()-started)*1000,1)}
        return {"name":pretty,"state":"error","error":error(e)}
    except Exception as e:return {"name":pretty,"state":"error","error":error(e)}

class OpsStore:
    def __init__(self,path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS ops_observations(source TEXT NOT NULL, record TEXT NOT NULL, fingerprint TEXT NOT NULL, first_seen INTEGER, unchanged_since INTEGER, last_seen INTEGER, PRIMARY KEY(source,record))")
            db.execute("CREATE TABLE IF NOT EXISTS ops_audit(id INTEGER PRIMARY KEY, ts INTEGER, action TEXT, record TEXT, result TEXT, detail TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS ops_warnings(fingerprint TEXT PRIMARY KEY, ts INTEGER, level TEXT, text TEXT, captured INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS ops_attempts(token TEXT PRIMARY KEY, ts INTEGER)")
    def connect(self):return sqlite3.connect(self.path,timeout=8)
    def observe(self,source,records,now,complete,gap_limit):
        out={}
        with self.connect() as db:
            for key,fp in records:
                prev=db.execute("SELECT fingerprint,first_seen,unchanged_since,last_seen FROM ops_observations WHERE source=? AND record=?",(source,key)).fetchone()
                # Do not assume unchanged across downtime/outages or missed scans.
                if prev and now-prev[3]<=gap_limit and now>=prev[3]:
                    first=prev[1];since=prev[2] if prev[0]==fp else now
                else:first=since=now
                db.execute("INSERT OR REPLACE INTO ops_observations VALUES(?,?,?,?,?,?)",(source,key,fp,first,since,now))
                out[key]={"first_seen":first,"unchanged_since":since,"unchanged_seconds":max(0,now-since)}
            if complete:
                # A row that disappeared must accrue observations again if it returns.
                db.execute("DELETE FROM ops_observations WHERE source=? AND last_seen<>?",(source,now))
            db.execute("DELETE FROM ops_observations WHERE last_seen<?",(now-30*86400,))
        return out
    def reset(self,source):
        with self.connect() as db:db.execute("DELETE FROM ops_observations WHERE source=?",(source,))
    def audit(self,action,record,result,detail):
        with self.connect() as db:
            db.execute("INSERT INTO ops_audit(ts,action,record,result,detail) VALUES(?,?,?,?,?)",(int(time.time()),action,clean(record,120),result,clean(detail,300)))
            db.execute("DELETE FROM ops_audit WHERE ts<?",(int(time.time())-90*86400,))
    def attempted(self,token):
        with self.connect() as db:return db.execute("SELECT 1 FROM ops_attempts WHERE token=?",(token,)).fetchone() is not None
    def claim(self,token):
        with self.connect() as db:
            cur=db.execute("INSERT OR IGNORE INTO ops_attempts(token,ts) VALUES(?,?)",(token,int(time.time())))
            db.execute("DELETE FROM ops_attempts WHERE ts<?",(int(time.time())-90*86400,))
            return cur.rowcount==1
    def save_warnings(self,rows):
        with self.connect() as db:
            db.executemany("INSERT OR IGNORE INTO ops_warnings VALUES(?,?,?,?,?)",[(r["fingerprint"],r["stamp"],r["level"],r["text"],int(time.time())) for r in rows])
            db.execute("DELETE FROM ops_warnings WHERE captured<?",(int(time.time())-30*86400,))
    def recent_audit(self):
        with self.connect() as db:rows=db.execute("SELECT ts,action,record,result,detail FROM ops_audit ORDER BY id DESC LIMIT 150").fetchall()
        return [dict(zip(("ts","action","record","result","detail"),r)) for r in rows]
    def warning_archive(self):
        with self.connect() as db:rows=db.execute("SELECT ts,level,text,captured FROM ops_warnings ORDER BY captured DESC LIMIT 100").fetchall()
        return [dict(zip(("stamp","level","text","captured"),r)) for r in rows]

def queue_fingerprint(item):
    # Byte count/status changes reset elapsed stagnant time. ETA alone is not evidence of progress.
    return digest(raw_id(item.get("downloadId")),normalized(item.get("status")),normalized(item.get("trackedDownloadState")),
                  normalized(item.get("trackedDownloadStatus")),number(item.get("sizeleft")),number(item.get("size")),bool(item.get("errorMessage")))

def queue_label(item,obs,c,now):
    state=normalized(item.get("trackedDownloadState"));status_=normalized(item.get("status"));track=normalized(item.get("trackedDownloadStatus"))
    terminal=status_=="failed" or state in ("downloadfailed","failedpending","downloadfailedpending","failed")
    import_issue=state in ("importpending","importblocked","importfailed") or status_=="completed" and track in ("warning","error")
    stalled=obs["unchanged_seconds"]>=c.ops_stuck_hours*3600
    if terminal and status_ not in ("downloading","paused","completed","queued","delay","pending") and state not in ("importpending","importblocked","importfailed","importing","downloading"):return "Failed download","Verify matching failed SAB history; never delete client files."
    if import_issue:return "Import needs review","Inspect paths, permissions, matching media and profiles. Do not remove."
    if status_ in ("paused","delay","queued","pending") or state in ("importing","downloading") and status_=="paused":
        return "Waiting / paused","May be intentional; preserve the job."
    if stalled and status_=="downloading":return "Possible stall","No observed progress; review the download client. Never auto-remove an active download."
    if track in ("warning","error"):return "Warning / error","Review in the source application."
    return "Observed","No repair proposed."

class Operations:
    def __init__(self,c):
        self.c=c;self.store=OpsStore(c.state_dir/"operations.sqlite3");self.lock=threading.Lock();self.scan_lock=threading.Lock()
        self.snapshot={"state":"starting","mode":c.ops_mode,"queues":[],"candidates":[],"warnings":[],"services":{},"issues":[]}
        self.last_action=0;self.wake=threading.Event();self.custom_source=lambda:[];self.automation=None;self.access=None
    def read(self):
        with self.lock:return copy.deepcopy(self.snapshot)
    def writable(self,kind,source):
        if self.automation and self.automation.blocked():return False
        if self.access and not self.access.allowed(self.c,source,kind):return False
        if self.c.ops_mode not in ("manual","auto"):return False
        return self.c.ops_verified.get(source,False)
    def candidate(self,kind,source,record,key,reason,auto=False):
        # Persistent attempt ID for a specific state prevents blind retries after ambiguous responses.
        token=digest(kind,source,record,key)
        attempted=self.store.attempted(token)
        return {"id":token,"kind":kind,"source":source,"record":str(record),"reason":reason,
                "enabled":self.writable(kind,source) and not attempted,"attempted":attempted,"auto":auto}
    def guarded(self,fn):
        try:return {"state":"ok","data":fn()}
        except Exception as e:return {"state":"error","error":error(e)}
    def collect(self,include_integrations=True):
        c=self.c; now=int(time.time())
        configured=[n for n in ARR_VERSIONS if all(c.ops_arr[n])]
        required=["sonarr","radarr"]+(["lidarr"] if c.ops_require_lidarr else [])
        # Parallel independent reads. Only the operations thread waits on these requests.
        with ThreadPoolExecutor(max_workers=9) as pool:
            jobs={n:pool.submit(self.guarded,lambda n=n:fetch_arr_queue(c,n)) for n in configured}
            jobs["sab_queue"]=pool.submit(self.guarded,lambda:fetch_sab_queue(c))
            jobs["sab_history"]=pool.submit(self.guarded,lambda:fetch_sab_history(c))
            jobs["warnings"]=pool.submit(self.guarded,lambda:fetch_warnings(c))
            result={k:f.result() for k,f in jobs.items()}
            old_possible=any(isinstance(r,dict) and normalized(r.get("status"))=="completed" and timestamp(r.get("completed")) is not None and now-timestamp(r.get("completed"))>=c.ops_history_days*86400 for r in result["sab_history"].get("data",{}).get("items",[]))
            imports_jobs={n:pool.submit(fetch_import_evidence,c,n) for n in configured} if c.ops_import_check and old_possible else {}
            imports=set()
            for f in imports_jobs.values():imports.update(f.result())
        queues={n:result.get(n,{"state":"not configured"}) for n in ARR_VERSIONS}
        sabq=result["sab_queue"];sabh=result["sab_history"];warn=result["warnings"]
        sab_items=sabq.get("data",{}).get("items",[])
        sab_active={raw_id(r.get("nzo_id")) for r in sab_items if isinstance(r,dict)}
        history=sabh.get("data",{}).get("items",[])
        hist_by={raw_id(r.get("nzo_id")):r for r in history if isinstance(r,dict)}
        warnings=warn.get("data",[]) if warn.get("state")=="ok" else []
        if warn.get("state")=="ok":self.store.save_warnings(warnings)
        all_arr_complete=all(queues[n].get("state")=="ok" and queues[n].get("data",{}).get("complete") for n in set(required+configured))
        sab_queue_complete=bool(sabq.get("state")=="ok" and sabq.get("data",{}).get("complete"))
        issues=[]
        if not all_arr_complete:issues.append("Required Arr queue coverage is incomplete; history archival and queue actions are blocked.")
        if not sab_queue_complete:issues.append("SAB queue coverage is incomplete; download cleanup is blocked.")
        if sabh.get("state")!="ok":issues.append("SAB history unavailable; failure and import cross-checks are blocked.")
        elif not sabh["data"].get("complete"):issues.append("SAB history sample capped at 1,000 records; only sampled IDs are assessed.")
        if warn.get("state")!="ok":issues.append("SAB warning list unavailable; warning clearance is blocked.")
        rows=[];candidates=[];arr_ids=set();unknown_arr_ids=False
        for n in ARR_VERSIONS:
            qr=queues[n]
            if qr.get("state")!="ok":
                self.store.reset(n);continue
            if not qr["data"].get("complete"):self.store.reset(n)
            items=qr["data"]["items"]
            ids=[(str(x["id"]),queue_fingerprint(x)) for x in items]
            observations=self.store.observe(n,ids,now,qr["data"]["complete"],max(180,c.ops_interval*2+60))
            for item in items:
                i=str(item["id"]);dl=raw_id(item.get("downloadId"))
                if dl:arr_ids.add(dl)
                else:unknown_arr_ids=True
                obs=observations[i];label,recommend=queue_label(item,obs,c,now)
                row={"source":n,"record":i,"title":clean(item.get("title") or item.get("name") or "(unnamed)",180),
                     "status":clean(item.get("status"),60),"tracked_state":clean(item.get("trackedDownloadState"),60),
                     "tracked_status":clean(item.get("trackedDownloadStatus"),60),"unchanged_seconds":obs["unchanged_seconds"],
                     "classification":label,"recommendation":recommend}
                size=number(item.get("size"));left=number(item.get("sizeleft"))
                row["progress"]=round(100*(1-left/size),1) if size and left is not None and 0<=left<=size else None
                matching=hist_by.get(dl) if dl else None
                # Refuse to remove completed, post-processing, orphaned/unknown, active or manually paused jobs.
                if (label=="Failed download" and obs["unchanged_seconds"]>=c.ops_failed_minutes*60 and all_arr_complete and sab_queue_complete and
                        dl and dl not in sab_active and matching and normalized(matching.get("status"))=="failed" and raw_id(matching.get("nzo_id"))==dl and
                        queues[n]["data"]["complete"] and sabh.get("state")=="ok"):
                    candidate=self.candidate("arr_remove_failed",n,i,digest(queue_fingerprint(item),dl,matching.get("completed")),
                        "Remove only the Arr queue record for a matching terminal SAB failure; no client file deletion, blocklist or redownload.",False)
                    row["candidate_id"]=candidate["id"];candidate["title"]=row["title"];candidates.append(candidate)
                rows.append(row)
        if unknown_arr_ids:issues.append("Some Arr queue records lack a download ID; completed-history archival is blocked.")
        old=[];eligible=0
        if sabh.get("state")=="ok":
            for r in history:
                dl=raw_id(r.get("nzo_id"));stamp=timestamp(r.get("completed"));state=normalized(r.get("status"))
                if state!="completed" or not stamp or now-stamp<c.ops_history_days*86400:continue
                reason=""
                if not all_arr_complete or not sab_queue_complete or unknown_arr_ids:reason="Incomplete queue coverage or missing download IDs"
                elif not dl or dl in arr_ids or dl in sab_active:reason="Still referenced by a queue"
                elif dl not in imports:reason="No matching import evidence in bounded Arr history"
                else:
                    reason="Matching import evidence; no active queue references"
                    candidate=self.candidate("sab_archive_completed","sabnzbd",dl,digest(stamp,state),reason+"; archive only, preserve files.",True)
                    candidate["title"]=clean(r.get("name") or "(unnamed)",180);candidates.append(candidate);eligible+=1
                if len(old)<150:old.append({"title":clean(r.get("name"),180),"completed":stamp,"reason":reason})
        if warnings:
            newest=max((w["stamp"] or now) for w in warnings)
            all_old=all(w["stamp"] and now-w["stamp"]>=c.ops_warning_hours*3600 for w in warnings)
            safe_all=all(normalized(w["level"])=="warning" for w in warnings)
            # Manual clear also requires all current notices be captured; fresh warnings/errors are never auto-cleared.
            candidate=self.candidate("sab_clear_warnings","sabnzbd","all warnings",digest(sorted(w["fingerprint"] for w in warnings)),
              f"Clear {len(warnings)} current SAB notices from its display; redacted copies retained locally.",bool(all_old and safe_all))
            candidate["title"]=f"{len(warnings)} SAB notices"
            candidate["warning_count"]=len(warnings);candidates.append(candidate)
        # Surface coverage warnings as alerts only when there is an observed
        # maintenance item they can affect. Retain full diagnostics separately.
        failed_observed=any(r["classification"]=="Failed download" and r["unchanged_seconds"]>=c.ops_failed_minutes*60 for r in rows)
        archive_observed=any(normalized(r.get("status"))=="completed" and timestamp(r.get("completed")) and now-timestamp(r.get("completed"))>=c.ops_history_days*86400 and raw_id(r.get("nzo_id")) in imports and raw_id(r.get("nzo_id")) not in arr_ids and raw_id(r.get("nzo_id")) not in sab_active for r in history)
        applies=[]
        for issue in issues:
            if issue.startswith("Some Arr queue records"):
                active=archive_observed
            elif issue.startswith("SAB warning list"):
                active=c.ops_mode=="auto" and c.ops_auto_warnings and c.ops_verified.get("sabnzbd",False)
            elif issue.startswith("SAB history unavailable"):
                active=failed_observed or (c.ops_mode=="auto" and c.ops_auto_archive and c.ops_verified.get("sabnzbd",False))
            else:
                active=failed_observed or archive_observed
            if active:applies.append(issue)
        integrations={};custom_services=[]
        if include_integrations:
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures={n:pool.submit(service_probes,c,n) for n in c.ops_apps}
                integrations={n:f.result() for n,f in futures.items()}
                from custom import inspect
                custom_services=list(pool.map(lambda r:inspect(r,c.timeout),self.custom_source()))
        # Sample sorted: surface issues ahead of ordinary waiting items.
        rows.sort(key=lambda r:(r["classification"]=="Observed",r["classification"]=="Waiting / paused",-r["unchanged_seconds"]))
        return {"state":"ok","timestamp":now,"mode":c.ops_mode,"verification":c.ops_verified,
                "settings":{"interval":c.ops_interval,"stuck_hours":c.ops_stuck_hours,"failed_minutes":c.ops_failed_minutes,"history_days":c.ops_history_days,
                            "warning_hours":c.ops_warning_hours,"auto_archive":c.ops_auto_archive,"auto_warnings":c.ops_auto_warnings,
                            "apprise_enabled":bool(c.apprise_notify_url),"require_lidarr":c.ops_require_lidarr},
                "queues":rows[:400],"queue_count":len(rows),"queue_sources":{n:{"state":q["state"],"total":q.get("data",{}).get("total"),"complete":q.get("data",{}).get("complete",False),"error":q.get("error")} for n,q in queues.items()},
                "candidates":candidates[:300],"candidate_count":len(candidates),"warnings":warnings,
                "warning_archive":self.store.warning_archive(),"audit":self.store.recent_audit(),
                "history_review":old,"history_eligible":eligible,"issues":issues,"applicable_issues":applies,"services":integrations,"custom_services":custom_services if include_integrations else self.read().get("custom_services",[])}
    def publish(self,s):
        if not s.get("services"):
            s["services"]=self.read().get("services",{})
        with self.lock:self.snapshot=s
    def perform_locked(self,candidate,automatic=False):
        if not self.automation:return self._perform_locked(candidate)
        with self.automation.mutation(automatic) as allowed:
            if not allowed:return {"ok":False,"message":"Automation paused or automatic maintenance held by policy."}
            if automatic and self.access and not self.access.allowed(self.c,candidate["source"],candidate["kind"],True):return {"ok":False,"message":"Automatic scope not authorized."}
            result=self._perform_locked(candidate)
            if result["ok"] and self.access:
                try:self.access.maintenance_verified(self.c,candidate["source"],candidate["kind"])
                except OSError:pass
            self.automation.event("maintenance_verified" if result["ok"] else "maintenance_failed","info" if result["ok"] else "warning",candidate["source"],result["message"])
            return result
    def _perform_locked(self,candidate):
        token=candidate["id"];kind=candidate["kind"];source=candidate["source"];record=candidate["record"]
        if not self.writable(kind,source):return {"ok":False,"message":"Maintenance permission not enabled for this service."}
        if time.monotonic()-self.last_action<15:return {"ok":False,"message":"Maintenance cooldown active."}
        if not self.store.claim(token):return {"ok":False,"message":"Already attempted; inspect the audit log before any manual retry."}
        self.last_action=time.monotonic()
        self.store.audit(kind,record,"attempted","Fresh observation matched. Sending one scoped request.")
        try:
            if kind=="arr_remove_failed":
                base,key=self.c.ops_arr[source]
                if not record.isdigit():raise ValueError("Invalid queue ID")
                request(base,arr_route(source,"queue/"+record),key,self.c.timeout,method="DELETE",
                        query={"removeFromClient":"false","blocklist":"false","skipRedownload":"true","changeCategory":"false"},read_json=False)
                after=fetch_arr_queue(self.c,source)
                if not after["complete"] or any(str(r["id"])==record for r in after["items"]):raise ValueError("Queue removal not verified")
            elif kind=="sab_archive_completed":
                result=sab(self.c,"history",name="delete",value=record,archive=1,del_files=0)
                if not isinstance(result,dict) or result.get("status") is not True:raise ValueError("Archive response not verified")
                archived=sab(self.c,"history",archive=1,nzo_ids=record,start=0,limit=2)
                if not any(isinstance(r,dict) and r.get("nzo_id")==record for r in archived.get("history",{}).get("slots",[])):
                    raise ValueError("Archive readback not verified")
            elif kind=="sab_clear_warnings":
                result=sab(self.c,"warnings",name="clear")
                if not isinstance(result,dict) or result.get("status") is not True:raise ValueError("Warning clear not verified")
                after=fetch_warnings(self.c)
                if after:raise ValueError("Warning list not empty after clear")
            else:raise ValueError("Unsupported action")
            self.store.audit(kind,record,"verified","Scoped action confirmed by readback.")
            return {"ok":True,"message":"Action verified."}
        except Exception as e:
            self.store.audit(kind,record,"unverified",error(e)+"; no automatic retry.")
            return {"ok":False,"message":"Action outcome unverified. Inspect the source app and audit log; no retry was sent."}
    def execute(self,token):
        if not isinstance(token,str) or len(token)!=64:return {"ok":False,"message":"Invalid action ID."}
        if not self.scan_lock.acquire(blocking=False):return {"ok":False,"message":"A scan or action is already running. Wait and refresh."}
        try:
            before=self.read()
            old=next((x for x in before.get("candidates",[]) if x["id"]==token),None)
            if not old or not old["enabled"]:return {"ok":False,"message":"This action is unavailable or has not been enabled."}
            fresh=self.collect(False);self.publish(fresh)
            current=next((x for x in fresh["candidates"] if x["id"]==token),None)
            if not current or not current["enabled"]:return {"ok":False,"message":"The item changed or is no longer eligible. No action sent."}
            outcome=self.perform_locked(current)
            try:self.publish(self.collect(False))
            except Exception as e:
                outcome["message"]+=" Follow-up scan failed; refresh later."
                with self.lock:self.snapshot={**self.snapshot,"state":"error","error":error(e)}
            return outcome
        except Exception as e:return {"ok":False,"message":"Action could not be completed: "+error(e)+". Inspect audit before retrying."}
        finally:self.scan_lock.release()
    def notify_test(self):
        if not self.automation:return self._notify_test()
        with self.automation.mutation() as allowed:
            if not allowed:return {"ok":False,"message":"Emergency pause is active."}
            return self._notify_test()
    def _notify_test(self):
        if not self.c.apprise_notify_url:return {"ok":False,"message":"Apprise test endpoint is not configured."}
        # Explicitly clicked tests only; no automatic external messages.
        if not self.scan_lock.acquire(blocking=False):return {"ok":False,"message":"A scan or action is already running. Wait and refresh."}
        try:
            if time.monotonic()-self.last_action<15:return {"ok":False,"message":"Please wait for cooldown."}
            self.last_action=time.monotonic()
            try:
                request(self.c.apprise_notify_url,key=auth_basic(self.c.apprise_user,self.c.apprise_password),auth_header="Authorization",
                        timeout=self.c.timeout,method="POST",body={"title":"Governarr","body":"Test notification from your media operations console.","type":"info"},read_json=False)
                self.store.audit("apprise_test","notification","accepted","Apprise returned a successful HTTP response; verify delivery.")
                return {"ok":True,"message":"Apprise accepted the test request; check the destination."}
            except Exception as e:
                self.store.audit("apprise_test","notification","unverified",error(e))
                return {"ok":False,"message":"Apprise request failed or could not be verified."}
        finally:self.scan_lock.release()
    def scan(self):
        if not self.scan_lock.acquire(blocking=False):return
        try:
            s=self.collect();self.publish(s)
            # Only explicitly allowed, independently verified, safer SAB housekeeping can auto-run.
            # One action per scan, no automatic Arr mutation and never automatic clearance of errors.
            if self.c.ops_mode=="auto":
                permitted={"sab_archive_completed":self.c.ops_auto_archive,"sab_clear_warnings":self.c.ops_auto_warnings}
                cand=next((x for x in s["candidates"] if x["enabled"] and x["auto"] and permitted.get(x["kind"],False)),None)
                if cand:
                    fresh=self.collect(False);self.publish(fresh)
                    current=next((x for x in fresh["candidates"] if x["id"]==cand["id"] and x["enabled"] and x["auto"]),None)
                    if current:self.perform_locked(current,automatic=True);self.publish(self.collect(False))
        except Exception as e:
            with self.lock:self.snapshot={**self.snapshot,"state":"error","error":error(e)}
        finally:self.scan_lock.release()
    def loop(self):
        while True:
            self.scan()
            self.wake.wait(self.c.ops_interval);self.wake.clear()
