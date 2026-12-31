"""Infrastructure catalog, sampled availability, topology and operator diagnostics."""
import copy
import json
import math
import sqlite3
import statistics
import threading
import time
from collections import Counter,defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import community
import operations
import vault

def finite(x):return type(x) in (int,float) and math.isfinite(x)
def safe(s,n=80):return vault.redact(str(s))[:n]
DEFAULT_DEPS=[["tdarr","unraid"],["sonarr","unraid"],["radarr","unraid"],["lidarr","unraid"],["sabnzbd","unraid"],["tdarr","rackstation"],["sonarr","rackstation"],["radarr","rackstation"],["plex","plex_host"],["plex","rackstation"]]
class Hub:
    def __init__(self,app):
        self.app=app;self.lock=threading.RLock();self.scan_lock=threading.Lock();self.wake=threading.Event();self.path=Path(app.c.state_dir)/"infrastructure.sqlite3";self.settings_path=Path(app.c.state_dir)/"infrastructure.json"
        self.state={"timestamp":None,"services":{},"scan_running":False};self.config={"dependencies":DEFAULT_DEPS,"snoozed":{},"expected_versions":{},"threshold_ms":1000,"maintenance_until":0,"maintenance_note":""}
        if self.settings_path.exists():
            try:self.config=self.validate_config(json.loads(self.settings_path.read_text()))
            except Exception:pass
        self.media={"state":"idle","scanned":0};self.media_lock=threading.Lock()
        with self.connect() as d:
            d.executescript("""CREATE TABLE IF NOT EXISTS health(ts INTEGER,service TEXT,state TEXT,latency REAL,version TEXT,metrics TEXT,PRIMARY KEY(ts,service));
            CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,source TEXT,opened INTEGER,resolved INTEGER,affected TEXT,summary TEXT);
            CREATE INDEX IF NOT EXISTS health_service ON health(service,ts);""")
        self.path.chmod(0o600)
    def connect(self):return sqlite3.connect(self.path,timeout=8)
    def validate_config(self,d):
        if not isinstance(d,dict):raise ValueError("Invalid infrastructure configuration.")
        known=set(community.CATALOG)|{"unraid","rackstation","cache","plex_host","rackstation_host",*self.app.c.ops_apps,*self.app.c.ops_arr,"tdarr","sabnzbd","plex"}
        deps=d.get("dependencies",[])
        if not isinstance(deps,list) or len(deps)>150 or any(not isinstance(x,list) or len(x)!=2 or x[0] not in known or x[1] not in known or x[0]==x[1] for x in deps):raise ValueError("Dependencies must reference different known services.")
        edges=defaultdict(list)
        for a,b in deps:edges[a].append(b)
        visited=set()
        def visit(n,seen):
            if n in seen:raise ValueError("Dependency cycle detected.")
            if n in visited:return
            for child in edges[n]:visit(child,seen|{n})
            visited.add(n)
        for n in edges.copy():visit(n,set())
        snoozed=d.get("snoozed",{});expected=d.get("expected_versions",{})
        if not isinstance(snoozed,dict) or len(snoozed)>100 or any(not isinstance(k,str) or len(k)>100 or not finite(v) for k,v in snoozed.items()):raise ValueError("Invalid incident snooze.")
        if not isinstance(expected,dict) or len(expected)>100 or any(k not in known or not isinstance(v,str) or len(v)>80 for k,v in expected.items()):raise ValueError("Invalid expected versions.")
        limit=d.get("threshold_ms",1000);until=d.get("maintenance_until",0);note=d.get("maintenance_note","")
        if not finite(limit) or not 20<=limit<=60000 or not finite(until) or not isinstance(note,str) or len(note)>160:raise ValueError("Invalid threshold or maintenance window.")
        return {"dependencies":deps,"snoozed":snoozed,"expected_versions":expected,"threshold_ms":limit,"maintenance_until":until,"maintenance_note":note}
    def save(self,changes):
        with self.lock:
            updated=self.validate_config({**self.config,**changes})
            vault.atomic(self.settings_path,json.dumps(updated,separators=(",",":")).encode());self.config=updated
    def local(self):
        with self.app.lock:s=copy.deepcopy(self.app.snapshot)
        ops=self.app.ops.read();now=time.time();rows={}
        if s.get("state")=="ok" and now-s.get("timestamp",0)<=max(90,self.app.c.interval*4):
            t=s["telemetry"];rows["unraid"]={"name":"Primary host","state":"ok","metrics":{k:t[k] for k in ("cpu_percent","iowait_percent","network_percent","memory_used_gb") if finite(t.get(k))}}
            for n,key,label in (("rackstation","nas","RackStation mount"),("cache","cache","Transcode cache")):
                r=t.get(key,{})
                rows[n]={"name":label,"state":r.get("state","unknown"),"metrics":{k:r[k] for k in ("free_gb","total_gb","latency_ms") if finite(r.get(k))}}
            for n,r in s.get("services",{}).items():
                rows[n]={"name":r.get("name",n),"state":r.get("state","unknown"),"response_ms":r.get("response_ms"),"metrics":{k:v for k,v in r.items() if finite(v) and k in ("limit","fps","queued","importing","streams","transcodes","speed_mbps","cpu_percent","free_gb","disk_busy_percent","bandwidth_mbps")}}
                if isinstance(r.get("version"),str):rows[n]["metrics"]["version"]=safe(r["version"])
        if ops.get("state")=="ok" and now-ops.get("timestamp",0)<=max(360,self.app.c.ops_interval*3):
            for n,r in ops.get("services",{}).items():
                if n not in rows:rows[n]={"name":r.get("name",n),"state":r.get("state","unknown"),"response_ms":r.get("response_ms"),"metrics":{k:v for k,v in r.items() if finite(v)}}
        return rows
    def scan(self):
        if not self.scan_lock.acquire(blocking=False):return
        try:
            c=self.app.c;configured={n:cfg for n,cfg in c.community.items() if cfg[0]}
            with self.lock:self.state["scan_running"]=True
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures={n:pool.submit(community.probe,n,cfg,c.timeout) for n,cfg in configured.items()}
                results={n:f.result() for n,f in futures.items()}
            if c.community!=self.app.c.community:return
            results.update(self.local());now=int(time.time())
            if hasattr(self.app,"platform"):
                # Prefer direct host agents only when no native exporter is already healthy.
                for a in self.app.platform.agents():
                    role={"Plex host":"plex_host","RackStation":"rackstation_host"}.get(a["role"])
                    if role and results.get(role,{}).get("state")!="ok":
                        results[role]={"name":a["name"],"state":"ok" if a["state"]=="online" else "error" if a["state"]=="offline" else "unknown","metrics":a.get("metrics",{}) if a["state"]=="online" else {}}
            with self.lock:self.state={"timestamp":now,"services":results,"scan_running":False};cfg=copy.deepcopy(self.config)
            active={n:r for n,r in results.items() if r.get("state") not in ("not configured","starting","unknown")}
            with self.connect() as db:
                for n,r in active.items():
                    db.execute("INSERT OR REPLACE INTO health VALUES(?,?,?,?,?,?)",(now,n,r["state"],r.get("response_ms"),r.get("metrics",{}).get("version"),json.dumps(r.get("metrics",{}),separators=(",",":"))))
                db.execute("DELETE FROM health WHERE ts<?",(now-90*86400,))
                bad={n for n,r in active.items() if r["state"] not in ("ok","reachable")}
                graph=defaultdict(set)
                for source,dependency in cfg["dependencies"]:graph[source].add(dependency)
                def parents(n,seen=None):
                    seen=set() if seen is None else seen
                    for p in graph[n]:
                        if p not in seen:seen.add(p);parents(p,seen)
                    return seen
                roots=sorted(n for n in bad if not parents(n)&bad)
                current_ids=set()
                for n in roots:
                    affected=sorted(m for m in bad if m==n or n in parents(m));incident_id=n
                    current_ids.add(incident_id);summary=f"{safe(active[n]['name'])} unavailable; {len(affected)} affected observation(s). Dependency correlation, not proof of cause."
                    old=db.execute("SELECT resolved FROM incidents WHERE id=?",(incident_id,)).fetchone()
                    if not old or old[0] is not None:db.execute("INSERT OR REPLACE INTO incidents VALUES(?,?,?,?,?,?)",(incident_id,n,now,None,json.dumps(affected),summary))
                    else:db.execute("UPDATE incidents SET affected=?,summary=? WHERE id=?",(json.dumps(affected),summary,incident_id))
                # Resolve only if a fresh healthy reading exists, not on missing data.
                for id_,source in db.execute("SELECT id,source FROM incidents WHERE resolved IS NULL").fetchall():
                    if source in active and active[source]["state"] in ("ok","reachable"):db.execute("UPDATE incidents SET resolved=? WHERE id=?",(now,id_))
        except Exception:
            with self.lock:self.state["scan_running"]=False;self.state["scan_error"]="Infrastructure scan unavailable."
        finally:
            with self.lock:self.state["scan_running"]=False
            self.scan_lock.release()
    def loop(self):
        while True:
            self.scan();self.wake.wait(120);self.wake.clear()
    def view(self,days=7):
        with self.lock:
            state=copy.deepcopy(self.state);cfg=copy.deepcopy(self.config);media=copy.deepcopy(self.media)
        days=days if days in (1,7,30,90) else 7;start=int(time.time()-days*86400)
        with self.connect() as db:
            samples=db.execute("SELECT service,state,latency FROM health WHERE ts>=?",(start,)).fetchall()
            incidents=db.execute("SELECT id,source,opened,resolved,affected,summary FROM incidents ORDER BY opened DESC LIMIT 100").fetchall()
        stats={}
        latency=defaultdict(list)
        for n,status,ms in samples:
            s=stats.setdefault(n,{"samples":0,"healthy":0});s["samples"]+=1;s["healthy"]+=status in ("ok","reachable")
            if finite(ms):latency[n].append(ms)
        for n,s in stats.items():
            s["observed_availability"]=round(s["healthy"]/s["samples"]*100,1)
            values=sorted(latency[n]);s["p95_ms"]=round(values[min(len(values)-1,max(0,math.ceil(.95*len(values))-1))],1) if values else None
            s["adaptive_threshold_ms"]=round(max(100,s["p95_ms"]*2),1) if len(values)>=20 else None
        now=time.time();state.update({"statistics":stats,"days":days,"config":cfg,"incidents":[{"id":id_,"source":n,"opened":old,"resolved":end,"affected":json.loads(a),"summary":summary,"snoozed":cfg["snoozed"].get(id_,0)>now or cfg["maintenance_until"]>now} for id_,n,old,end,a,summary in incidents],"media":media,
            "catalog":list(community.CATALOG.values()),"configured":sum(bool(x[0]) for x in self.app.c.community.values())})
        return state
    def rule_metrics(self):
        with self.lock:
            timestamp=self.state.get("timestamp")
            if not timestamp or time.time()-timestamp>360:return self.app.platform.rule_metrics() if hasattr(self.app,"platform") else {}
            result={}
            for n,r in self.state["services"].items():
                if n not in community.CATALOG or not self.app.c.community[n][0]:continue
                prefix="community."+n+"."
                result[prefix+"state"]=r.get("state","unknown")
                if finite(r.get("response_ms")):result[prefix+"latency"]=r["response_ms"]
                metric=r.get("metrics",{}).get("custom_value")
                if r.get("state")=="ok" and finite(metric):result[prefix+"value"]=metric
            if hasattr(self.app,"platform"):result.update(self.app.platform.rule_metrics())
            return result
    def infrastructure_api(self):
        with self.lock:v=copy.deepcopy(self.state)
        with self.connect() as db:count=db.execute("SELECT count(*) FROM incidents WHERE resolved IS NULL").fetchone()[0]
        return {"timestamp":v["timestamp"],"services":{n:{"state":r.get("state"),"response_ms":r.get("response_ms"),"metrics":r.get("metrics",{})} for n,r in v["services"].items()},"open_incidents":count}

    def scan_media(self):
        if not self.media_lock.acquire(blocking=False):return False
        with self.lock:self.media={"state":"running","scanned":0}
        def run():
            counts=Counter();resolution=Counter();audio=Counter();hdr=Counter();scanned=0;truncated=False;bitrates=[];total_bytes=0;h264_bytes=0;guid_counts=Counter();size_known=0
            try:
                import xml.etree.ElementTree as ET
                import companion
                c=self.app.c
                if not all(c.plex):raise ValueError("Configure Plex first.")
                base,token=c.plex;headers={"X-Plex-Token":token,"Accept":"application/xml"}
                sections=ET.fromstring(companion.bounded_get(base+"/library/sections",c.timeout,headers))
                for section in sections.findall("Directory"):
                    key=section.get("key","");kind=section.get("type")
                    if kind not in ("movie","show") or not key.isdigit():continue
                    # type 4 obtains episodes, not show containers; bounded sample only.
                    offset=0
                    while scanned<1000:
                        query="?X-Plex-Container-Start="+str(offset)+"&X-Plex-Container-Size=100"+("&type=4" if kind=="show" else "&type=1")
                        tree=ET.fromstring(companion.bounded_get(base+"/library/sections/"+key+"/all"+query,c.timeout,headers))
                        items=tree.findall("Video")
                        if not items:break
                        for item in items:
                            if scanned>=1000:truncated=True;break
                            scanned+=1
                            guid=item.get("guid")
                            if guid:guid_counts[guid]+=1
                            m=item.find("Media")
                            if m is None:counts["Unknown"]+=1;continue
                            counts[safe(m.get("videoCodec","Unknown"),30)]+=1;resolution[safe(m.get("videoResolution","Unknown"),30)]+=1;audio[safe(m.get("audioCodec","Unknown"),30)]+=1
                            # Only explicitly reported range; not infer from HEVC.
                            try:
                                bitrate=int(m.get("bitrate","0"))
                                if bitrate>0:bitrates.append(bitrate)
                            except ValueError:pass
                            size=0
                            for media_part in m.findall("Part"):
                                try:size+=max(0,int(media_part.get("size","0")))
                                except ValueError:pass
                            if size>0:
                                size_known+=1;total_bytes+=size
                                if m.get("videoCodec","").lower() in ("h264","avc"):h264_bytes+=size
                            range_=m.get("videoDynamicRange") or item.get("videoDynamicRange") or "Not reported"
                            hdr[safe(range_,40)]+=1
                        with self.lock:self.media={"state":"running","scanned":scanned}
                        if len(items)<100:break
                        offset+=len(items)
                    if scanned>=1000:truncated=True;break
                with self.lock:self.media={"state":"ok","scanned":scanned,"truncated":truncated,"timestamp":int(time.time()),"codecs":dict(counts),"resolution":dict(resolution),"audio":dict(audio),"dynamic_range":dict(hdr),"average_bitrate_mbps":round(sum(bitrates)/len(bitrates)/1000,2) if bitrates else None,"size_known_items":size_known,"sampled_gb":round(total_bytes/1e9,2),"h264_sampled_gb":round(h264_bytes/1e9,2),"duplicate_guid_groups":sum(n>1 for n in guid_counts.values()),"hypothetical_30pct_savings_gb":round(h264_bytes*.3/1e9,2)}
            except Exception:
                with self.lock:self.media={"state":"error","scanned":scanned,"message":"Plex metadata scan unavailable. Check server and token."}
            finally:self.media_lock.release()
        threading.Thread(target=run,daemon=True).start();return True
