"""Governarr operations: enrolled agents, reports, configuration revisions, backups and declarative extensions."""
import base64, copy, hashlib, hmac, json, math, re, secrets, sqlite3, threading, time, urllib.request, urllib.parse
from pathlib import Path
from collections import defaultdict
from datetime import datetime
from zoneinfo import ZoneInfo
import vault, automation, worker_schedule

ID=re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
REPO=re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CONTAINER=re.compile(r"^[a-f0-9]{64}$")
METRICS={"cpu_percent","iowait_percent","memory_used_gb","memory_total_gb","rx_mbps","tx_mbps","disk_read_mbytes","disk_write_mbytes","disk_busy_percent","free_gb","total_gb","load1","uptime_seconds"}
SECRET_KEY="PLATFORM_SECRETS"
MAX_AGENTS=32
def number(v):return type(v) in (int,float) and math.isfinite(v) and 0<=v<=1e15
def label(s,n=80):
    if not isinstance(s,str) or not s.strip() or len(s)>n or any(ord(c)<32 for c in s):raise ValueError("Invalid name or label.")
    return s.strip()
def identifier(v):
    if not isinstance(v,str) or not ID.fullmatch(v):raise ValueError("Invalid identifier.")
    return v
def digest(v):return hashlib.sha256(v.encode()).hexdigest()
def idgen():return secrets.token_hex(8)
def encode(x):return json.dumps(x,separators=(",",":"),allow_nan=False)
def decode(x):return json.loads(x)
def no_redirect(req):
    class Never(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**kw):return None
    return urllib.request.build_opener(Never()).open(req,timeout=10)
def github_release(repo):
    if not isinstance(repo,str) or not REPO.fullmatch(repo) or len(repo)>160:raise ValueError("Enter owner/repository.")
    req=urllib.request.Request("https://api.github.com/repos/"+repo+"/releases/latest",headers={"User-Agent":"Governarr","Accept":"application/vnd.github+json"})
    with no_redirect(req) as r:
        raw=r.read(512001)
    if len(raw)>512000:raise ValueError("Release payload too large.")
    d=decode(raw)
    return {"tag":str(d.get("tag_name",""))[:100],"notes":str(d.get("body") or "")[:6000],"url":"https://github.com/"+repo+"/releases/latest","published":str(d.get("published_at",""))[:40]}
def compare_version(current,latest):
    def parse(x):
        m=re.fullmatch(r"[vV]?(\d+)\.(\d+)(?:\.(\d+))?",x.strip())
        return tuple(int(y or 0) for y in m.groups()) if m else None
    a,b=parse(current),parse(latest)
    return "Update available" if a and b and b>a else "Current or newer" if a and b else "Compare tags manually"

class Platform:
    def __init__(self,app):
        self.app=app;self.root=Path(app.c.state_dir);self.dbpath=self.root/"platform.sqlite3";self.lock=threading.RLock();self.work=threading.Lock();self.wake=threading.Event();self.network_lock=threading.Lock()
        self.backups=self.root/"platform-backups";self.backups.mkdir(mode=0o700,exist_ok=True)
        if self.backups.is_symlink() or self.backups.stat().st_mode&0o077:raise ValueError("Backup directory must be private.")
        with self.db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY,name TEXT,token TEXT,role TEXT,last INTEGER,report TEXT,allow_restart INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS samples(agent TEXT,ts INTEGER,metrics TEXT,PRIMARY KEY(agent,ts));
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,agent TEXT,container TEXT,requested INTEGER,state TEXT,actor TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS audit(ts INTEGER,actor TEXT,action TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS revisions(id TEXT PRIMARY KEY,ts INTEGER,actor TEXT,data TEXT);
CREATE TABLE IF NOT EXISTS profiles(user TEXT,name TEXT,data TEXT,PRIMARY KEY(user,name));
CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,ts INTEGER,period TEXT,data TEXT);""")
        self.dbpath.chmod(0o600)
        secrets_config=self.secret()
        vault.register([v for v in [secrets_config.get("backup_passphrase"),secrets_config.get("oidc",{}).get("secret"),secrets_config.get("unifi",{}).get("key"),*secrets_config.get("totp",{}).values()] if isinstance(v,str) and v])
    def db(self):return sqlite3.connect(self.dbpath,timeout=10)
    def get(self,k,default=None):
        with self.db() as db:r=db.execute("SELECT v FROM kv WHERE k=?",(k,)).fetchone()
        return decode(r[0]) if r else copy.deepcopy(default)
    def put(self,k,v):
        with self.db() as db:db.execute("INSERT OR REPLACE INTO kv VALUES(?,?)",(k,encode(v)))
    def secret(self):
        return decode(self.app.vault.read()["bootstrap"].get(SECRET_KEY,"{}"))
    def secret_change(self,fn):
        with self.lock:
            b=self.app.vault.read()["bootstrap"];d=decode(b.get(SECRET_KEY,"{}"));result=fn(d)
            self.app.vault.update("bootstrap",b,{**b,SECRET_KEY:encode(d)})
            return result
    def audit(self,actor,action,detail):
        with self.db() as db:
            db.execute("INSERT INTO audit VALUES(?,?,?,?)",(int(time.time()),str(actor)[:64],str(action)[:80],vault.redact(str(detail))[:180]))
            db.execute("DELETE FROM audit WHERE rowid NOT IN (SELECT rowid FROM audit ORDER BY rowid DESC LIMIT 2000)")
    def add_agent(self,name,role,actor):
        name=label(name);role=label(role,32)
        if role not in ("Unraid","Plex host","RackStation","Linux host","Other"):raise ValueError("Invalid host role.")
        token=secrets.token_urlsafe(32);id_=idgen()
        with self.lock,self.db() as db:
            if db.execute("SELECT count(*) FROM agents").fetchone()[0]>=MAX_AGENTS:raise ValueError("Agent limit reached.")
            db.execute("INSERT INTO agents VALUES(?,?,?,?,?,?,0)",(id_,name,digest(token),role,0,"{}"))
        self.audit(actor,"Enroll host",name)
        return {"id":id_,"token":token,"name":name}
    def clean_report(self,data):
        if not isinstance(data,dict):raise ValueError("Invalid report.")
        raw=data.get("metrics",{});metrics={}
        if not isinstance(raw,dict):raise ValueError("Invalid metrics.")
        for k,v in raw.items():
            if k in METRICS and number(v) and (not k.endswith("_percent") or v<=100):metrics[k]=round(v,3)
        containers=[]
        for r in data.get("containers",[])[:100] if isinstance(data.get("containers"),list) else []:
            try:
                cid=r["id"]
                if not CONTAINER.fullmatch(cid):continue
                containers.append({"id":cid,"name":label(r["name"],100),"image":label(r["image"],160),"state":label(r["state"],40),"health":label(r.get("health") or "unknown",40),"restart_allowed":r.get("restart_allowed") is True,"cpu_percent":r.get("cpu_percent") if number(r.get("cpu_percent")) else None,"memory_mb":r.get("memory_mb") if number(r.get("memory_mb")) else None})
            except (KeyError,ValueError,TypeError):continue
        log=data.get("logs",[])
        logs=[]
        # Only lifecycle state transitions supplied by the agent. No raw container logs/secrets.
        for r in log[:30] if isinstance(log,list) else []:
            try:logs.append({"name":label(r["name"],100),"state":label(r["state"],40)})
            except (KeyError,ValueError,TypeError):continue
        tails=[]
        for r in data.get("log_tail",[])[:4] if isinstance(data.get("log_tail"),list) else []:
            try:
                name=label(r["name"],100)
                if not any(x["name"]==name for x in containers):continue
                if not isinstance(r["lines"],list):continue
                lines=[vault.redact(re.sub(r"(?i)(authorization|password|passwd|token|api[_-]?key|secret)(\s*[:=]\s*|\s+)(?:Bearer\s+)?[^\s,;]+",r"\1= [redacted]",line[:300])) for line in r["lines"][:20] if isinstance(line,str)]
                tails.append({"name":name,"lines":lines})
            except (KeyError,ValueError,TypeError):continue
        return {"metrics":metrics,"containers":containers,"logs":logs,"log_tail":tails,"version":label(data.get("version","unknown"),32),"mount":label(data.get("mount","not configured"),100)}
    def ingest(self,auth,data,allow_job=True):
        if not isinstance(auth,str) or not auth.startswith("Bearer ") or len(auth)>128 or not isinstance(data,dict):return 401,{"error":"Agent authentication required."}
        aid=data.get("id")
        if not isinstance(aid,str) or not ID.fullmatch(aid):return 401,{"error":"Agent authentication required."}
        now=int(time.time())
        with self.lock,self.db() as db:
            row=db.execute("SELECT token,last,allow_restart FROM agents WHERE id=?",(aid,)).fetchone()
            if not row or not hmac.compare_digest(row[0],digest(auth[7:])):return 401,{"error":"Agent authentication required."}
            if now-row[1]<8:return 429,{"error":"Send reports at least eight seconds apart."}
            report=self.clean_report(data)
            result=data.get("result")
            if isinstance(result,dict) and isinstance(result.get("id"),str) and result.get("state") in ("succeeded","failed","denied"):
                db.execute("UPDATE jobs SET state=?,detail=? WHERE id=? AND agent=? AND state='dispatched'",(result["state"],"Agent reported "+result["state"],result["id"],aid))
            db.execute("UPDATE agents SET last=?,report=? WHERE id=?",(now,encode(report),aid))
            db.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?)",(aid,now-(now%60),encode(report["metrics"])))
            db.execute("DELETE FROM samples WHERE ts<?",(now-90*86400,))
            db.execute("UPDATE jobs SET state='expired' WHERE state IN ('queued','dispatched') AND requested<?",(now-180,))
            db.execute("DELETE FROM jobs WHERE state NOT IN ('queued','dispatched') AND requested<?",(now-90*86400,))
            job=None
            if allow_job and row[2] and not self.app.automation.blocked():
                q=db.execute("SELECT id,container FROM jobs WHERE agent=? AND state='queued' ORDER BY requested LIMIT 1",(aid,)).fetchone()
                if q:
                    if any(x["id"]==q[1] and x["state"]=="running" and x["restart_allowed"] for x in report["containers"]):
                        db.execute("UPDATE jobs SET state='dispatched' WHERE id=?",(q[0],));job={"id":q[0],"verb":"restart","container":q[1]}
                    else:db.execute("UPDATE jobs SET state='denied',detail='Local allowlist or running state changed' WHERE id=?",(q[0],))
        return 200,{"ok":True,"job":job}
    def agents(self):
        now=int(time.time())
        with self.db() as db:rows=db.execute("SELECT id,name,role,last,report,allow_restart FROM agents ORDER BY name").fetchall()
        return [{"id":i,"name":name,"role":role,"last":last,"state":"online" if last and now-last<=120 else "offline" if last else "pending","restart_enabled":bool(allow),**decode(report)} for i,name,role,last,report,allow in rows]
    def agent_scope(self,aid,enabled,actor):
        if type(enabled) is not bool:raise ValueError("Invalid permission.")
        with self.lock,self.db() as db:
            if not db.execute("UPDATE agents SET allow_restart=? WHERE id=?",(int(enabled),aid)).rowcount:raise ValueError("Unknown agent.")
            if not enabled:db.execute("UPDATE jobs SET state='canceled' WHERE agent=? AND state='queued'",(aid,))
        self.audit(actor,"Agent restart permission",aid+" "+str(enabled))
    def remove_agent(self,aid,actor):
        with self.lock,self.db() as db:
            db.execute("DELETE FROM agents WHERE id=?",(aid,));db.execute("UPDATE jobs SET state='canceled' WHERE agent=? AND state='queued'",(aid,))
        self.audit(actor,"Revoke agent",aid)
    def queue_restart(self,aid,cid,actor):
        if not isinstance(cid,str) or not CONTAINER.fullmatch(cid):raise ValueError("Invalid container ID.")
        if self.app.automation.blocked():raise ValueError("Writes paused or suspended.")
        with self.lock,self.db() as db:
            row=db.execute("SELECT last,report,allow_restart FROM agents WHERE id=?",(aid,)).fetchone()
            if not row or not row[2] or time.time()-row[0]>120:raise ValueError("Fresh telemetry and explicit agent restart permission required.")
            if not any(x["id"]==cid and x["state"]=="running" and x["restart_allowed"] for x in decode(row[1]).get("containers",[])):raise ValueError("Container is not in the agent's local restart allowlist.")
            if db.execute("SELECT 1 FROM jobs WHERE agent=? AND requested>? AND state IN ('queued','dispatched','succeeded')",(aid,int(time.time())-180)).fetchone():raise ValueError("Wait three minutes between agent restarts.")
            job=idgen();db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)",(job,aid,cid,int(time.time()),"queued",actor,"Awaiting next agent poll"))
        self.audit(actor,"Container restart queued",aid+"/"+cid[:12]);return job
    def host_history(self,aid):
        with self.db() as db:rows=db.execute("SELECT ts,metrics FROM samples WHERE agent=? AND ts>? ORDER BY ts DESC LIMIT 1440",(aid,int(time.time())-86400)).fetchall()
        return [{"ts":ts,**decode(v)} for ts,v in reversed(rows)]
    def rule_metrics(self):
        groups=defaultdict(list)
        roles={"Unraid":"unraid","Plex host":"plex_host","RackStation":"rackstation_host","Linux host":"linux","Other":"linux"}
        for a in self.agents():
            if a["state"]!="online":continue
            for k,v in a.get("metrics",{}).items():
                key="agent."+roles[a["role"]]+"."+k
                if key in automation.METRICS:groups[key].append(v)
        # Conservative aggregation for CPU/disk pressure, free space uses minimum.
        return {k:(min(v) if k.endswith("free_gb") else max(v)) for k,v in groups.items()}
    def metrics(self):
        lines=["# TYPE governarr_agent_online gauge","# TYPE governarr_agent_metric gauge"]
        for a in self.agents():
            i=a["id"];lines.append(f'governarr_agent_online{{agent="{i}"}} {int(a["state"]=="online")}')
            if a["state"]=="online":
                for k,v in a.get("metrics",{}).items():lines.append(f'governarr_agent_metric{{agent="{i}",field="{k}"}} {v}')
        return "\n".join(lines)+"\n"
    def snapshot_config(self):
        a=self.app
        with self.db() as db:profiles=[{"user":u,"name":n,"data":decode(d)} for u,n,d in db.execute("SELECT user,name,data FROM profiles")]
        return {"schedule":a.schedule.view(a.c.max_workers)["config"],"automation":a.automation.view()["policy"],"topology":copy.deepcopy(a.hub.config),"platform":{k:self.get(k) for k in ("updates","report_policy","public_status","plugins","backup_policy")},"profiles":profiles}
    def revision(self,actor):
        data=self.snapshot_config();data.pop("profiles",None);rid=idgen()
        with self.db() as db:
            db.execute("INSERT INTO revisions VALUES(?,?,?,?)",(rid,int(time.time()),actor,encode(data)))
            db.execute("DELETE FROM revisions WHERE rowid NOT IN (SELECT rowid FROM revisions ORDER BY rowid DESC LIMIT 50)")
        self.audit(actor,"Configuration checkpoint",rid);return rid
    def revision_data(self,rid):
        with self.db() as db:r=db.execute("SELECT data FROM revisions WHERE id=?",(rid,)).fetchone()
        if not r:raise ValueError("Unknown checkpoint.")
        return decode(r[0])
    def restore_section(self,rid,section,actor):
        # Restore one validated non-secret config section, never permissions/identities.
        d=self.revision_data(rid);a=self.app;self.revision(actor)
        if section=="schedule":
            current=a.schedule.view(a.c.max_workers);a.schedule.save(worker_schedule.validate(d["schedule"]), current["revision"]);a.queue_evaluation()
        elif section=="automation":
            if not a.automation.paused:raise ValueError("Pause automation before restoring policy.")
            current=a.automation.view();a.automation.save(automation.validate(d["automation"]),current["revision"])
        elif section=="topology":a.hub.save(d["topology"])
        else:raise ValueError("Choose schedule, automation or topology.")
        self.audit(actor,"Configuration section restored",section)
    def backup(self,passphrase):
        # Credential and configuration snapshots are authenticated together. No media, keys, logs or databases.
        data={"format":1,"created":int(time.time()),"config":self.snapshot_config(),"credentials":self.app.vault.read(True)}
        if "migration" in data["credentials"]:raise ValueError("Complete upgrade migration first.")
        salt=secrets.token_bytes(16);key=vault.derive(passphrase,salt)
        blob=vault.jsonbytes(vault.seal(key,"governarr-platform-backup",vault.B64(salt),data))
        checked=open_backup(blob,passphrase)
        if checked!=data:raise ValueError("Backup verification failed.")
        name="config-"+str(data["created"])+"-"+idgen()+".encrypted.json"
        vault.atomic(self.backups/name,blob)
        files=sorted(self.backups.glob("config-*.encrypted.json"),key=lambda x:x.stat().st_mtime,reverse=True)
        for p in files[10:]:
            if p.is_file() and not p.is_symlink():p.unlink()
        return name
    def backup_files(self):
        return [{"name":x.name,"bytes":x.stat().st_size,"created":int(x.stat().st_mtime)} for x in sorted(self.backups.glob("config-*.encrypted.json"),reverse=True)[:10] if x.is_file() and not x.is_symlink()]
    def backup_path(self,name):
        if not isinstance(name,str) or not re.fullmatch(r"config-\d+-[0-9a-f]{16}\.encrypted\.json",name):raise ValueError("Invalid backup name.")
        p=self.backups/name
        if p.is_symlink() or not p.is_file():raise ValueError("Backup unavailable.")
        return p
    def report(self,period):
        if period not in ("daily","weekly","monthly"):raise ValueError("Unknown period.")
        days={"daily":1,"weekly":7,"monthly":30}[period];v=self.app.hub.view(days);agents=self.agents()
        data={"period":period,"days":days,"created":int(time.time()),"availability":v["statistics"],"incidents":sum(x["resolved"] is None for x in v["incidents"]),"agents":[{"name":a["name"],"state":a["state"],"metrics":a.get("metrics",{})} for a in agents],"media":v["media"]}
        rid=idgen()
        with self.db() as db:
            db.execute("INSERT INTO reports VALUES(?,?,?,?)",(rid,data["created"],period,encode(data)))
            db.execute("DELETE FROM reports WHERE rowid NOT IN (SELECT rowid FROM reports ORDER BY rowid DESC LIMIT 60)")
        return rid
    def report_data(self,id_):
        with self.db() as db:r=db.execute("SELECT data FROM reports WHERE id=?",(id_,)).fetchone()
        if not r:raise ValueError("Unknown report.")
        return decode(r[0])
    def updates(self):
        rows=self.get("updates",[]);result=[]
        for r in rows:
            try:
                info=github_release(r["repo"]);result.append({**r,**info,"state":compare_version(r["current"],info["tag"]),"checked":int(time.time())})
            except Exception:result.append({**r,"state":"Release check failed","checked":int(time.time())})
        self.put("update_results",result)
    def status(self):
        cfg=self.get("public_status",{"enabled":False,"title":"Service status","services":[]})
        if not cfg["enabled"]:return None
        with self.app.hub.lock:rows=copy.deepcopy(self.app.hub.state)
        fresh=rows.get("timestamp") and time.time()-rows["timestamp"]<360
        return {"title":cfg["title"],"services":[{"name":r["label"],"state":"available" if fresh and rows["services"].get(r["id"],{}).get("state") in ("ok","reachable") else "unavailable" if fresh and rows["services"].get(r["id"],{}).get("state")=="error" else "unknown"} for r in cfg["services"]]}
    def save_plugin(self,data):
        # Declarative manifests only. Widgets reference existing allowlisted automation metrics.
        if not isinstance(data,dict):raise ValueError("Invalid plugin manifest.")
        name=label(data.get("name"));metric=data.get("metric")
        if metric not in automation.METRICS:raise ValueError("Unknown metric.")
        plugin={"id":idgen(),"name":name,"metric":metric,"description":label(data.get("description") or name,200),"dashboard":data.get("dashboard") is True}
        if data.get("rule") is not None:
            if not isinstance(data["rule"],dict):raise ValueError("Invalid rule template.")
            rule={**data["rule"],"id":idgen(),"enabled":False}
            draft=automation.defaults();draft["rules"]=[rule];plugin["rule"]=automation.validate(draft)["rules"][0]
        with self.lock:
            rows=self.get("plugins",[])
            if len(rows)>=32:raise ValueError("Plugin limit reached.")
            self.put("plugins",rows+[plugin])
        return plugin
    def save_profile(self,user,name,data):
        name=label(name,50)
        if not isinstance(data,dict) or len(encode(data))>20000:raise ValueError("Invalid dashboard profile.")
        with self.db() as db:
            if db.execute("SELECT count(*) FROM profiles WHERE user=?",(user,)).fetchone()[0]>=12 and not db.execute("SELECT 1 FROM profiles WHERE user=? AND name=?",(user,name)).fetchone():raise ValueError("Profile limit reached.")
            db.execute("INSERT OR REPLACE INTO profiles VALUES(?,?,?)",(user,name,encode(data)))
    def profiles(self,user):
        with self.db() as db:rows=db.execute("SELECT name,data FROM profiles WHERE user=? ORDER BY name",(user,)).fetchall()
        return [{"name":name,"data":decode(data)} for name,data in rows]
    def release_plan(self):
        with self.app.hub.lock:hub=copy.deepcopy(self.app.hub.state);deps=copy.deepcopy(self.app.hub.config["dependencies"])
        fresh=hub.get("timestamp") and time.time()-hub["timestamp"]<=360
        hour=datetime.now(ZoneInfo(self.app.schedule.status(self.app.c.max_workers)["timezone"])).hour
        result=[]
        for r in self.get("update_results",[]):
            service=r.get("service","");affected={b for a,b in deps if a==service}|{a for a,b in deps if b==service}
            if service:affected.add(service)
            states={n:hub.get("services",{}).get(n,{}).get("state","unknown") if fresh else "unknown" for n in sorted(affected)}
            start=r.get("window_start",1);end=r.get("window_end",6)
            in_window=start<=hour<end if start<end else hour>=start or hour<end
            result.append({**r,"maintenance_window_open":in_window,"dependencies":states,"preflight":"Review" if not states or any(v not in ("ok","reachable") for v in states.values()) or not in_window else "Observed dependencies healthy"})
        return result
    def view(self,user,admin=False):
        agents=self.agents()
        if not admin or not self.app.c.secure_cookie:
            for a in agents:a.pop("log_tail",None)
        with self.app.automation.connect() as db:latest=db.execute("SELECT ts,metrics FROM sim_samples ORDER BY ts DESC LIMIT 1").fetchone()
        values=decode(latest[1]) if latest and time.time()-latest[0]<=max(90,self.app.c.interval*4) else {}
        values.update(self.rule_metrics())
        plugins=[{**x,"value":values.get(x["metric"])} for x in self.get("plugins",[])]
        v={"agents":agents,"plugins":plugins,"profiles":self.profiles(user),"updates":self.release_plan(),"public_enabled":bool(self.get("public_status",{}).get("enabled")),"network":self.get("network",{"state":"not configured"})}
        with self.db() as db:
            v["reports"]=[{"id":i,"ts":ts,"period":p} for i,ts,p in db.execute("SELECT id,ts,period FROM reports ORDER BY ts DESC LIMIT 60")]
            if admin:
                v.update({"jobs":[dict(zip(("id","agent","container","requested","state","actor","detail"),r)) for r in db.execute("SELECT * FROM jobs ORDER BY requested DESC LIMIT 100")],"audit":[dict(zip(("ts","actor","action","detail"),r)) for r in db.execute("SELECT * FROM audit ORDER BY rowid DESC LIMIT 100")],"revisions":[{"id":i,"ts":ts,"actor":a} for i,ts,a in db.execute("SELECT id,ts,actor FROM revisions ORDER BY ts DESC LIMIT 50")],"backups":self.backup_files(),"backup_policy":self.get("backup_policy",{"enabled":False,"hour":3}),"report_policy":self.get("report_policy",{"daily":False,"weekly":False,"monthly":False,"hour":7}),"update_config":self.get("updates",[]),"status_config":self.get("public_status",{"enabled":False,"title":"Service status","services":[]}),"busy":self.work.locked(),"last_task":self.get("last_task",{}),"unifi_config":{k:v for k,v in self.secret().get("unifi",{}).items() if k in ("url","site")},"unifi_configured":bool(self.secret().get("unifi"))})
        return v
    def run_task(self,name,work):
        if not self.work.acquire(False):raise ValueError("Another background task is running.")
        def run():
            try:self.put("last_task",{"name":name,"state":"running","ts":int(time.time())});result=work();self.put("last_task",{"name":name,"state":"completed","ts":int(time.time()),"result":result})
            except Exception:self.put("last_task",{"name":name,"state":"failed","ts":int(time.time())})
            finally:self.work.release()
        threading.Thread(target=run,daemon=True).start()
    def tick(self):
        now=datetime.now(ZoneInfo(self.app.schedule.status(self.app.c.max_workers)["timezone"]))
        date=now.strftime("%Y-%m-%d");hour=now.hour
        bp=self.get("backup_policy",{});rp=self.get("report_policy",{})
        if bp.get("enabled") and hour>=bp.get("hour",3) and self.get("backup_day")!=date and not self.work.locked():
            pw=self.secret().get("backup_passphrase")
            if pw:
                self.put("backup_day",date);self.run_task("Scheduled backup",lambda:self.backup(pw));return
        for p,due in (("daily",True),("weekly",now.weekday()==0),("monthly",now.day==1)):
            if rp.get(p) and due and hour>=rp.get("hour",7) and self.get("report_"+p)!=date:
                self.put("report_"+p,date);self.report(p)
        if self.get("updates") and time.time()-self.get("updates_checked",0)>86400 and not self.work.locked():
            self.put("updates_checked",int(time.time()));self.run_task("Release checks",self.updates)
    def network_scan(self):
        if not self.network_lock.acquire(False):return
        def run():
            try:
                import network_ops
                cfg=self.secret().get("unifi")
                if not cfg:self.put("network",{"state":"not configured"});return
                result=network_ops.scan(cfg)
                if self.secret().get("unifi")==cfg:self.put("network",result)
            except Exception:self.put("network",{"state":"unavailable","timestamp":int(time.time()),"message":"Check UniFi API key, site, HTTPS certificate and network version."})
            finally:self.network_lock.release()
        threading.Thread(target=run,daemon=True).start()
    def loop(self):
        while True:
            try:
                self.tick()
                if self.secret().get("unifi") and time.time()-self.get("network",{}).get("timestamp",0)>120:self.network_scan()
            except Exception:pass
            self.wake.wait(60);self.wake.clear()

def open_backup(blob,pw):
    if len(blob)>32*1024*1024:raise ValueError("Backup too large.")
    env=decode(blob);key=vault.derive(pw,vault.unb64(env["id"]));data=vault.unseal(key,"governarr-platform-backup",env["id"],env,validator=lambda x:x,max_cipher=24*1024*1024)
    if data.get("format")!=1 or not isinstance(data.get("config"),dict):raise ValueError("Unknown backup format.")
    vault.structure(data["credentials"])
    return data

def action(app,session,body):
    if not isinstance(body,dict):raise ValueError("Invalid request.")
    p=app.platform;kind=body.get("action");actor=session["user"];role=session["role"];owner=role=="owner";admin=role in ("owner","administrator")
    if kind=="profile_save":p.save_profile(actor,body.get("name"),body.get("data"));return {"ok":True}
    if kind=="profile_remove":
        with p.db() as db:db.execute("DELETE FROM profiles WHERE user=? AND name=?",(actor,label(body.get("name"),50)))
        return {"ok":True}
    if kind=="totp_begin":return {"ok":True,"seed":app.federation.begin_totp(actor,body.get("password"))}
    if kind=="totp_confirm":
        app.federation.confirm_totp(actor,body.get("code"));app.sessions.revoke_user(actor);return {"ok":True,"message":"MFA enabled. Sign in again."}
    if kind=="totp_disable":
        app.federation.disable_totp(actor,body.get("password"),body.get("code"));app.sessions.revoke_user(actor);return {"ok":True,"message":"MFA disabled. Sign in again."}
    if not admin or body.get("confirm") is not True:raise PermissionError("Administrator and explicit confirmation required.")
    sensitive={"agent_enroll","agent_revoke","agent_scope","agent_restart","backup_create","backup_policy","oidc","restore","public_status","unifi_save"}
    if kind in sensitive:
        if not owner or not app.c.secure_cookie:raise PermissionError("Primary owner over HTTPS required.")
        pw=body.get("password")
        if not isinstance(pw,str) or not hmac.compare_digest(pw.encode(),app.c.password.encode()):raise PermissionError("Current owner password required.")
    if kind=="agent_enroll":return {"ok":True,**p.add_agent(body.get("name"),body.get("role"),actor)}
    if kind=="agent_revoke":p.remove_agent(identifier(body.get("id")),actor)
    elif kind=="agent_scope":p.agent_scope(identifier(body.get("id")),body.get("enabled"),actor)
    elif kind=="agent_restart":return {"ok":True,"id":p.queue_restart(identifier(body.get("id")),body.get("container"),actor)}
    elif kind=="revision":return {"ok":True,"id":p.revision(actor)}
    elif kind=="restore":
        with app.schedule_control_lock:
            if not app.automation.paused:raise ValueError("Pause automation before restoring configuration.")
            p.restore_section(identifier(body.get("id")),body.get("section"),actor)
        app.queue_evaluation();app.ops.wake.set()
    elif kind=="backup_create":
        pw=body.get("passphrase")
        if not isinstance(pw,str) or not 16<=len(pw)<=256:raise ValueError("Backup passphrase must be 16–256 characters.")
        p.run_task("Encrypted backup",lambda:p.backup(pw))
    elif kind=="backup_policy":
        enabled=body.get("enabled");hour=body.get("hour")
        if type(enabled) is not bool or type(hour) is not int or not 0<=hour<=23:raise ValueError("Invalid backup schedule.")
        pw=body.get("passphrase","")
        if enabled:
            if pw:
                if not isinstance(pw,str) or not 16<=len(pw)<=256:raise ValueError("Backup passphrase must be 16–256 characters.")
                p.secret_change(lambda d:d.update(backup_passphrase=pw));vault.register([pw])
            elif not p.secret().get("backup_passphrase"):raise ValueError("Enter a recovery passphrase.")
        else:p.secret_change(lambda d:d.pop("backup_passphrase",None))
        p.put("backup_policy",{"enabled":enabled,"hour":hour});p.wake.set()
    elif kind=="report":return {"ok":True,"id":p.report(body.get("period"))}
    elif kind=="report_policy":
        cfg={k:body.get(k) for k in ("daily","weekly","monthly","hour")}
        if any(type(cfg[k]) is not bool for k in ("daily","weekly","monthly")) or type(cfg["hour"]) is not int or not 0<=cfg["hour"]<=23:raise ValueError("Invalid report schedule.")
        p.put("report_policy",cfg);p.wake.set()
    elif kind=="updates_save":
        rows=body.get("rows")
        if not isinstance(rows,list) or len(rows)>30:raise ValueError("Use up to 30 release subscriptions.")
        checked=[]
        for r in rows:
            repo=r.get("repo")
            if not isinstance(repo,str) or len(repo)>160 or not REPO.fullmatch(repo):raise ValueError("Invalid repository.")
            service=r.get("service","")
            if not isinstance(service,str) or len(service)>64 or service and not ID.fullmatch(service):raise ValueError("Invalid monitored service ID.")
            start=r.get("window_start",1);end=r.get("window_end",6)
            if type(start) is not int or type(end) is not int or not 0<=start<=23 or not 0<=end<=23 or start==end:raise ValueError("Choose different maintenance window hours (0–23).")
            checked.append({"name":label(r.get("name")),"repo":repo,"current":label(r.get("current"),100),"service":service,"window_start":start,"window_end":end})
        p.put("updates",checked);p.put("update_results",[]);p.put("updates_checked",0);p.wake.set()
    elif kind=="updates_check":p.run_task("Release checks",p.updates)
    elif kind=="public_status":
        enabled=body.get("enabled");title=label(body.get("title"))
        rows=body.get("services")
        if type(enabled) is not bool or not isinstance(rows,list) or len(rows)>30:raise ValueError("Invalid status configuration.")
        known=set(app.hub.state.get("services",{}))
        result=[]
        for r in rows:
            if r.get("id") not in known:raise ValueError("Select a currently observed service.")
            result.append({"id":r["id"],"label":label(r.get("label"))})
        p.put("public_status",{"enabled":enabled,"title":title,"services":result})
    elif kind=="plugin_save":return {"ok":True,"plugin":p.save_plugin(body.get("manifest"))}
    elif kind=="plugin_remove":p.put("plugins",[x for x in p.get("plugins",[]) if x["id"]!=body.get("id")])
    elif kind=="unifi_save":
        import network_ops
        cfg=network_ops.validate(body,p.secret().get("unifi",{}))
        p.secret_change(lambda d:d.update(unifi=cfg))
        if cfg:vault.register([cfg["key"]])
        p.put("network",{"state":"waiting" if cfg else "not configured"});p.network_scan()
    elif kind=="unifi_refresh":p.network_scan()
    elif kind=="oidc":app.federation.configure(body)
    else:raise ValueError("Unknown operation.")
    p.audit(actor,kind,"Completed or queued")
    return {"ok":True,"message":"Saved or queued."}
