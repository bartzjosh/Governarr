"""Persistent declarative automation. Only allowlisted actions; no arbitrary commands.
Resource safety, local verification and live worker readback stay outside this engine.
"""
import contextlib
import copy
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

import vault
import community
import worker_schedule as ws

KINDS=("transcodecpu","transcodegpu","healthcheckcpu","healthcheckgpu")
LABELS=dict(zip(KINDS,("CPU transcode","GPU transcode","CPU health check","GPU health check")))
SERVICES=("tdarr","sonarr","radarr","lidarr","sabnzbd","plex","tautulli","prowlarr","seerr","wizarr","nexroll","agregarr","bazarr","tunarr","threadfin","prometheus","grafana","ollama","openwebui","homeassistant","maintainerr","profilarr","apprise","notifiarr","plex_host","rackstation_host")
PROVIDERS=("discord","slack","pushbullet","pushover","telegram","ntfy","apprise")
EVENT_TYPES=("rule_matched","rule_cleared","profile_changed","override_started","override_expired","override_cancelled","worker_verified","worker_failed","maintenance_verified","maintenance_failed","telemetry_failed","suspended","resumed","policy_saved")
SEVERITIES=("info","warning","error","critical")
METRICS={
 "host.cpu":("Unraid CPU (%)","number"),"host.iowait":("Unraid I/O wait (%)","number"),
 "host.network":("Unraid network utilization (%)","number"),"host.rx":("Network receive (Mbps)","number"),
 "host.tx":("Network send (Mbps)","number"),"host.memory":("Unraid memory used (GB)","number"),
 "cache.free":("Transcode cache free (GB)","number"),"nas.free":("RackStation free (GB)","number"),
 "nas.latency":("RackStation metadata latency (ms)","number"),"nas.mounted":("RackStation mounted","boolean"),
 "arr.activity":("Sonarr/Radarr combined import/scan activity","number"),"sab.speed":("SAB download speed (Mbps)","number"),
 "sab.post":("SAB post-processing jobs","number"),"plex.streams":("Plex active streams","number"),
 "plex.transcodes":("Plex active transcodes","number"),"tdarr.cpu":("Tdarr selected CPU workers","number"),
 "tdarr.fps":("Tdarr selected FPS","number"),"maintenance.queue":("Tracked Arr queue records","number"),
 "maintenance.proposals":("Maintenance proposals","number"),"maintenance.warnings":("SAB notices","number"),
 "clock.hour":("Hour in schedule time zone (0–23)","number"),"clock.weekday":("Weekday (0=Mon, 6=Sun)","number"),
}
for name in SERVICES:METRICS[name+".state"]=(name+" connection state","state")
for name in ("sonarr","radarr","lidarr"):
    for key,label in (("queued","queue count"),("importing","importing"),("health_errors","health errors"),("health_warnings","health warnings")):
        METRICS[name+"."+key]=(name+" "+label,"number")
for name,key,label in (("seerr","pending","pending requests"),("prowlarr","indexers","indexers"),("tautulli","streams","streams"),("rackstation_host","cpu_percent","CPU (%)"),("plex_host","cpu_percent","CPU (%)"),("bazarr","movies_wanted","missing movie subtitles"),("bazarr","episodes_wanted","missing episode subtitles")):
    METRICS[name+"."+key]=(name+" "+label,"number")
for name,row in community.CATALOG.items():
    for key,label,typ in (("state","connection state","state"),("latency","response time (ms)","number"),("value","custom numeric field","number")):
        METRICS["community."+name+"."+key]=(row["name"]+" "+label,typ)
for role in ("unraid","plex_host","rackstation_host","linux"):
    for field in ("cpu_percent","iowait_percent","memory_used_gb","rx_mbps","tx_mbps","disk_busy_percent","free_gb"):
        METRICS["agent."+role+"."+field]=(role.replace("_"," ").title()+" agent "+field.replace("_"," "),"number")
STATES=("ok","reachable","error","not configured","starting","stale","unknown")
MAX_CONFIG=32768
def ident():return secrets.token_hex(8)
def text(value,length=64):
    if not isinstance(value,str) or not value.strip() or len(value.strip())>length or any(ord(c)<32 or ord(c)==127 for c in value):raise ValueError("Enter a valid name or label.")
    return value.strip()
def integer(value,lo,hi,label):
    if type(value) is not int or not lo<=value<=hi:raise ValueError(label+f" must be {lo}–{hi}.")
    return value
def boolean(value,label):
    if type(value) is not bool:raise ValueError(label+" must be enabled or disabled.")
    return value
def id_value(value):
    if not isinstance(value,str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}",value):raise ValueError("Invalid ID.")
    return value
def caps(value):
    if not isinstance(value,dict) or set(value)-set(KINDS):raise ValueError("Invalid worker ceilings.")
    return {k:integer(v,0,8,"Worker ceiling") for k,v in value.items() if v is not None}
def unique_list(value,choices,max_len):
    if not isinstance(value,list) or len(value)>max_len or any(not isinstance(x,str) or x not in choices for x in value) or len(set(value))!=len(value):raise ValueError("Invalid selection.")
    return value[:]
def defaults():
    return {"enabled":False,"active_profile":"existing","profiles":[
      {"id":"existing","name":"Existing schedule","caps":{},"hold_maintenance":False},
      {"id":"throughput","name":"Maximum Throughput","caps":{},"hold_maintenance":False},
      {"id":"balanced","name":"Balanced","caps":{"transcodecpu":3,"transcodegpu":1,"healthcheckcpu":1,"healthcheckgpu":1},"hold_maintenance":False},
      {"id":"quiet","name":"Quiet Hours","caps":{"transcodecpu":1,"transcodegpu":0,"healthcheckcpu":1,"healthcheckgpu":0},"hold_maintenance":False},
      {"id":"maintenance","name":"Maintenance","caps":{"transcodecpu":0,"transcodegpu":0,"healthcheckcpu":2},"hold_maintenance":False}],
      "rules":[],"fleet":{"enabled":False,"budgets":{"transcodecpu":4},"nodes":[]},
      "failure":{"preflight_attempts":1,"readback_attempts":4,"retry_delay":2,"cooldown":180,"suspend_after":0},
      "notifications":{"enabled":False,"routes":[]}}
def validate(value):
    if not isinstance(value,dict):raise ValueError("Invalid automation policy.")
    enabled=boolean(value.get("enabled"),"Rule engine")
    profiles=value.get("profiles")
    if not isinstance(profiles,list) or not 1<=len(profiles)<=12:raise ValueError("Create 1–12 profiles.")
    p=[]
    for x in profiles:
        if not isinstance(x,dict):raise ValueError("Invalid profile.")
        p.append({"id":id_value(x.get("id")),"name":text(x.get("name")),"caps":caps(x.get("caps",{})),"hold_maintenance":boolean(x.get("hold_maintenance",False),"Hold maintenance")})
    if len({x["id"] for x in p})!=len(p) or value.get("active_profile") not in {x["id"] for x in p}:raise ValueError("Choose a unique, existing active profile.")
    rules=value.get("rules")
    if not isinstance(rules,list) or len(rules)>24:raise ValueError("Use up to 24 visual rules.")
    rr=[]
    for r in rules:
        if not isinstance(r,dict):raise ValueError("Invalid rule.")
        groups=r.get("groups")
        if not isinstance(groups,list) or not 1<=len(groups)<=4:raise ValueError("Each rule needs 1–4 OR groups.")
        gg=[]
        for g in groups:
            if not isinstance(g,list) or not 1<=len(g)<=6:raise ValueError("Each AND group needs 1–6 conditions.")
            cond=[]
            for c in g:
                if not isinstance(c,dict) or c.get("metric") not in METRICS:raise ValueError("Unknown condition metric.")
                k=c["metric"];typ=METRICS[k][1];op=c.get("op");v=c.get("value")
                if typ=="number":
                    if op not in ("gt","gte","lt","lte","eq","ne") or type(v) not in (int,float) or not math.isfinite(v) or abs(v)>1e9:raise ValueError("Invalid numeric condition.")
                elif typ=="boolean":
                    if op not in ("eq","ne") or type(v) is not bool:raise ValueError("Invalid boolean condition.")
                elif op not in ("eq","ne") or v not in STATES:raise ValueError("Invalid connection condition.")
                cond.append({"metric":k,"op":op,"value":v})
            gg.append(cond)
        a=r.get("actions")
        if not isinstance(a,dict):raise ValueError("Invalid rule actions.")
        severity=a.get("severity","warning")
        if severity not in SEVERITIES:raise ValueError("Invalid event severity.")
        cap=caps(a.get("caps",{}));hold=boolean(a.get("hold_maintenance",False),"Hold maintenance");notify=boolean(a.get("notify",False),"Notify")
        if not cap and not hold and not notify:raise ValueError("Each rule needs at least one action.")
        rr.append({"id":id_value(r.get("id")),"name":text(r.get("name")),"enabled":boolean(r.get("enabled"),"Rule"),
          "groups":gg,"actions":{"caps":cap,"hold_maintenance":hold,"notify":notify,"severity":severity}})
    if len({x["id"] for x in rr})!=len(rr):raise ValueError("Duplicate rule IDs.")
    fleet=value.get("fleet")
    if not isinstance(fleet,dict):raise ValueError("Invalid fleet.")
    budgets=caps(fleet.get("budgets",{}))
    nodes=fleet.get("nodes",[])
    if not isinstance(nodes,list) or len(nodes)>12:raise ValueError("Configure up to 12 fleet nodes.")
    nn=[]
    for n in nodes:
        if not isinstance(n,dict):raise ValueError("Invalid fleet node.")
        nn.append({"name":text(n.get("name"),80),"node_id":text(n.get("node_id"),128),"weight":integer(n.get("weight"),1,20,"Node weight"),
            "caps":caps(n.get("caps",{})),"verified":unique_list(n.get("verified",[]),KINDS,4)})
    if len({x["name"].casefold() for x in nn})!=len(nn) or len({x["node_id"] for x in nn})!=len(nn):raise ValueError("Fleet node names and IDs must be unique.")
    for n in nn:
        if set(n["verified"])-set(n["caps"]):raise ValueError("Verified types must have explicit per-node ceilings.")
    f=value.get("failure")
    if not isinstance(f,dict):raise ValueError("Invalid failure settings.")
    failure={"preflight_attempts":integer(f.get("preflight_attempts"),1,5,"Preflight read attempts"),
        "readback_attempts":integer(f.get("readback_attempts"),1,8,"Readback attempts"),
        "retry_delay":integer(f.get("retry_delay"),1,10,"Read retry delay"),
        "cooldown":integer(f.get("cooldown"),60,3600,"Minimum cooldown"),
        "suspend_after":integer(f.get("suspend_after"),0,30,"Consecutive unavailable evaluations")}
    n=value.get("notifications")
    if not isinstance(n,dict) or not isinstance(n.get("routes"),list) or len(n["routes"])>16:raise ValueError("Configure up to 16 notification routes.")
    routes=[]
    for r in n["routes"]:
        if not isinstance(r,dict) or r.get("minimum") not in SEVERITIES:raise ValueError("Invalid route.")
        events=unique_list(r.get("events",[]),EVENT_TYPES,len(EVENT_TYPES));providers=unique_list(r.get("providers",[]),PROVIDERS,len(PROVIDERS))
        if not events or not providers:raise ValueError("Select at least one event and destination for each notification route.")
        routes.append({"id":id_value(r.get("id")),"name":text(r.get("name")),"enabled":boolean(r.get("enabled"),"Notification route"),
          "events":events,"providers":providers,"minimum":r["minimum"],"cooldown":integer(r.get("cooldown"),60,86400,"Notification cooldown")})
    if len({r["id"] for r in routes})!=len(routes):raise ValueError("Duplicate route IDs.")
    return {"enabled":enabled,"active_profile":value["active_profile"],"profiles":p,"rules":rr,
            "fleet":{"enabled":boolean(fleet.get("enabled"),"Fleet"),"budgets":budgets,"nodes":nn},"failure":failure,
            "notifications":{"enabled":boolean(n.get("enabled"),"Notification routing"),"routes":routes}}

def finite(value):
    return value if type(value) in (int,float) and math.isfinite(value) else None
def metric_snapshot(t,s,ops,timezone,now=None,ops_fresh=True):
    now=time.time() if now is None else now
    dt=datetime.fromtimestamp(now,ws.zone(timezone))
    m={"clock.hour":dt.hour,"clock.weekday":dt.weekday()}
    for a,b in (("cpu","cpu_percent"),("iowait","iowait_percent"),("network","network_percent"),("rx","rx_mbps"),("tx","tx_mbps"),("memory","memory_used_gb")):m["host."+a]=finite(t.get(b))
    for a,b in (("cache","cache"),("nas","nas")):
        v=t.get(b,{})
        if v.get("state")=="ok":m[a+".free"]=finite(v.get("free_gb"))
    if t.get("nas",{}).get("state")=="ok":m["nas.latency"]=finite(t["nas"].get("latency_ms"))
    mount=t.get("mount")
    if isinstance(mount,dict) and type(mount.get("mounted")) is bool:m["nas.mounted"]=mount["mounted"]
    all_s={**(ops.get("services",{}) if ops_fresh else {}),**s}
    for name in SERVICES:
        v=all_s.get(name)
        if isinstance(v,dict):
            state=v.get("state")
            m[name+".state"]=state if state in STATES else "unknown"
            if state=="ok":
                for key in METRICS:
                    if key.startswith(name+".") and key!=name+".state":m[key]=finite(v.get(key.split(".",1)[1]))
    for key,name,field in (("sab.speed","sabnzbd","speed_mbps"),("sab.post","sabnzbd","post_processing"),("plex.streams","plex","streams"),("plex.transcodes","plex","transcodes"),("tdarr.cpu","tdarr","limit"),("tdarr.fps","tdarr","fps")):
        if all_s.get(name,{}).get("state")=="ok":m[key]=finite(all_s[name].get(field))
    if all(s.get(n,{}).get("state")=="ok" for n in ("sonarr","radarr")):
        m["arr.activity"]=sum(s[n].get("importing",0)+s[n].get("import_pending",0)+s[n].get("active_commands",0) for n in ("sonarr","radarr"))
    if ops_fresh and ops.get("state")=="ok":
        m.update({"maintenance.queue":finite(ops.get("queue_count")),"maintenance.proposals":finite(ops.get("candidate_count")),"maintenance.warnings":len(ops.get("warnings",[]))})
    return m

def condition(c,values):
    v=values.get(c["metric"]);want=c["value"];op=c["op"]
    if v is None:return None
    try:
        if op=="eq":return v==want
        if op=="ne":return v!=want
        if op=="gt":return v>want
        if op=="gte":return v>=want
        if op=="lt":return v<want
        if op=="lte":return v<=want
    except TypeError:return None
    return None
def rule_state(rule,values):
    if not rule["enabled"]:return "disabled"
    groups=[[condition(c,values) for c in g] for g in rule["groups"]]
    if any(all(v is True for v in g) for g in groups):return "matched"
    if any(False not in g and None in g for g in groups):return "unknown"
    return "not matched"

def evaluate(policy,values,base,hard,current,override=None,now=None):
    """Base = schedule/resource target, hard = resource ceiling, current = observed limits.
    Temporary override replaces profile/schedule for explicit types, never hard safety or rule caps.
    Rule/profile ceilings for previously unmanaged types only reduce observed limits."""
    now=time.time() if now is None else now
    target=dict(base);reasons=[];hold=False;matched=[]
    states={}
    profile=next(x for x in policy["profiles"] if x["id"]==policy["active_profile"])
    def cap(kind,value,why):
        ceiling=target.get(kind)
        if ceiling is None:ceiling=current.get(kind)
        if ceiling is not None:
            target[kind]=min(ceiling,value)
            if target[kind]<ceiling:reasons.append(why+" · "+LABELS[kind]+" ≤ "+str(value))
    if policy["enabled"]:
        for k,v in profile["caps"].items():cap(k,v,"Profile: "+profile["name"])
        hold=profile["hold_maintenance"]
    if override and override["started"]<=now<override["expires"]:
        for k,v in override["caps"].items():
            if hard.get(k) is not None:target[k]=min(v,hard[k]);reasons.append("Temporary override · "+LABELS[k]+" ≤ "+str(v))
    for r in policy["rules"]:
        result=rule_state(r,values) if policy["enabled"] else "disabled"
        states[r["id"]]=result
        if result=="matched":
            matched.append(r["id"]);a=r["actions"];hold=hold or a["hold_maintenance"]
            for k,v in a["caps"].items():cap(k,v,"Rule: "+r["name"])
        elif result=="unknown":
            # Unknown never authorizes a new action; conservative cap can prevent an increase
            # when a match cannot be ruled out, and hold automatic maintenance if applicable.
            a=r["actions"];hold=hold or a["hold_maintenance"]
            for k,v in a["caps"].items():cap(k,v,"Unknown evidence: "+r["name"])
    for k,v in target.items():
        if v is not None and hard.get(k) is not None:target[k]=min(v,hard[k])
    return {"targets":target,"matched":matched,"rule_states":states,"reasons":reasons,"hold_maintenance":hold,"profile":profile["name"]}

def overlaps(a,b):
    # Conservative conjunction feasibility: numeric ranges and enum/boolean equality.
    # 'ne' and missing observations can make a possible overlap narrower, not wider.
    ranges={};equal={};excluded={}
    for c in a+b:
        k=c["metric"];op=c["op"];v=c["value"]
        if METRICS[k][1]=="number":
            lo,li,hi,hi_i=ranges.get(k,(-math.inf,True,math.inf,True))
            if op in ("gt","gte","eq") and (v>lo or v==lo and op=="gt"):lo,li=v,op!="gt"
            if op in ("lt","lte","eq") and (v<hi or v==hi and op=="lt"):hi,hi_i=v,op!="lt"
            ranges[k]=lo,li,hi,hi_i
            if lo>hi or lo==hi and not(li and hi_i):return False
        if op=="eq":
            if k in equal and equal[k]!=v:return False
            equal[k]=v
        if op=="ne":excluded.setdefault(k,[]).append(v)
    return not any(v in excluded.get(k,[]) for k,v in equal.items())
def conflicts(policy,schedule=None):
    out=[];rules=[r for r in policy["rules"] if r["enabled"]]
    for i,a in enumerate(rules):
        for b in rules[i+1:]:
            common=set(a["actions"]["caps"])&set(b["actions"]["caps"])
            if any(a["actions"]["caps"][k]!=b["actions"]["caps"][k] for k in common) and any(overlaps(x,y) for x in a["groups"] for y in b["groups"]):
                out.append({"kind":"possible rule overlap","detail":a["name"]+" / "+b["name"]+" · lowest matching ceiling wins."})
    if schedule and schedule.get("enabled"):
        slots={}
        for r in schedule.get("rules",[]):
            if not r["enabled"]:continue
            start,end=ws.minute(r["start"]),ws.minute(r["end"])
            if r["all_day"]:start,end=0,1440
            elif end<start:end+=1440
            minutes={m%ws.WEEK for d in r["days"] for m in range(d*1440+start,d*1440+end)}
            for k,field in (("transcodecpu","workers"),*ws.EXTRA_TYPES.items()):
                v=r.get(field)
                if v is None:continue
                for old,other,oldmins in slots.get(k,[]):
                    if old!=v and minutes&oldmins:out.append({"kind":"schedule overlap","detail":other+" / "+r["name"]+" · "+LABELS[k]+": first rule wins."})
                slots.setdefault(k,[]).append((v,r["name"],minutes))
    return out[:100]

def fleet_allocate(fleet,observed,targets):
    """Weighted allocation of global budgets to explicit per-node capabilities.
    Missing, ambiguous or paused nodes make the affected fleet read-only."""
    if not fleet["enabled"]:return {"enabled":False,"rows":[],"ready":False,"issues":[]}
    rows=[];issues=[]
    for n in fleet["nodes"]:
        matches=[o for o in observed if o.get("node_id")==n["node_id"] and o.get("exact_name")==n["name"]]
        same_names=[o for o in observed if str(o.get("exact_name","")).casefold()==n["name"].casefold()]
        o=matches[0] if len(matches)==1 and len(same_names)==1 else None
        if not o or o.get("paused") is not False:
            issues.append(n["name"]+": disconnected, ambiguous or paused")
        row={**n,"observed":o.get("limits",{}) if o else {},"available":bool(o and o.get("paused") is False),"targets":{}}
        rows.append(row)
    if not rows:issues.append("No explicit fleet nodes configured")
    for k,budget in fleet["budgets"].items():
        global_target=targets.get(k)
        if global_target is None:continue
        budget=min(budget,global_target)
        eligible=[r for r in rows if k in r["caps"]]
        for r in eligible:
            if r["observed"].get(k) is None:issues.append(r["name"]+": missing "+LABELS[k]+" limit")
            r["targets"][k]=0
        for _ in range(budget):
            possible=[r for r in eligible if r["available"] and r["observed"].get(k) is not None and r["targets"][k]<r["caps"][k]]
            if not possible:break
            chosen=min(possible,key=lambda r:(r["targets"][k]/r["weight"],r["name"]))
            chosen["targets"][k]+=1
    return {"enabled":True,"rows":rows,"ready":not issues,"issues":list(dict.fromkeys(issues))}

class Engine:
    def __init__(self,state):
        self.path=Path(state)/"automation.json";self.dbpath=Path(state)/"automation.sqlite3"
        self.lock=threading.RLock();self.mutation_gate=threading.Lock();self.revision=ident();self.error=None
        self.policy=defaults();self.paused=False;self.suspended=False;self.override=None;self.failures=0;self.last={}
        self.inflight=0
        if self.path.exists():
            try:
                if self.path.is_symlink() or self.path.stat().st_size>MAX_CONFIG*2:raise ValueError()
                obj=json.loads(self.path.read_text());self.policy=validate(obj["policy"])
                self.paused=boolean(obj["paused"],"Emergency pause");self.suspended=boolean(obj.get("suspended",False),"Auto suspension")
                override=obj.get("override")
                if override is not None:
                    if not isinstance(override,dict) or type(override.get("started")) not in (int,float) or type(override.get("expires")) not in (int,float) or not 0<override["expires"]-override["started"]<=7*86400:raise ValueError()
                    self.override={"caps":caps(override["caps"]),"started":override["started"],"expires":override["expires"]}
            except (ValueError,OSError,KeyError,TypeError):
                self.error="Automation configuration invalid; all outbound writes paused. Repair by explicitly saving a valid policy.";self.paused=True
        with self.connect() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY,ts REAL,type TEXT,level TEXT,source TEXT,detail TEXT,route INTEGER);
              CREATE TABLE IF NOT EXISTS rule_stats(id TEXT PRIMARY KEY,checks INTEGER,hits INTEGER,last_state TEXT,last_checked REAL,last_match REAL);
              CREATE TABLE IF NOT EXISTS sim_samples(ts INTEGER PRIMARY KEY,metrics TEXT,base TEXT,hard TEXT,current TEXT);
              CREATE TABLE IF NOT EXISTS delivery(id INTEGER PRIMARY KEY,event_id INTEGER,route_id TEXT,provider TEXT,ts REAL,state TEXT,UNIQUE(event_id,route_id,provider));""")
            db.execute("UPDATE delivery SET state='unverified' WHERE state='sending'")
        self.dbpath.chmod(0o600)
        self.hold_maintenance=self.policy["enabled"]
    def connect(self):return sqlite3.connect(self.dbpath,timeout=5)
    def _persist(self,policy=None,paused=None,suspended=None,override=...):
        payload={"policy":self.policy if policy is None else policy,"paused":self.paused if paused is None else paused,
            "suspended":self.suspended if suspended is None else suspended,"override":self.override if override is ... else override}
        raw=json.dumps(payload,ensure_ascii=False,separators=(",",":")).encode()
        if len(raw)>MAX_CONFIG*2:raise ValueError("Automation policy is too large.")
        vault.atomic(self.path,raw)
        self.policy=payload["policy"];self.paused=payload["paused"];self.suspended=payload["suspended"];self.override=payload["override"]
        self.revision=ident()
    def event(self,kind,level,source,detail,route=True):
        try:
            with self.connect() as db:
                db.execute("INSERT INTO timeline(ts,type,level,source,detail,route) VALUES(?,?,?,?,?,?)",
                  (time.time(),kind,level,vault.redact(str(source))[:100],vault.redact(str(detail))[:350],int(route)))
                db.execute("DELETE FROM timeline WHERE ts<?",(time.time()-90*86400,))
                db.execute("DELETE FROM delivery WHERE ts<?",(time.time()-90*86400,))
        except sqlite3.Error:pass
    def timeline(self,limit=100,kind=None):
        with self.connect() as db:
            rows=db.execute("SELECT id,ts,type,level,source,detail FROM timeline "+("WHERE type=? " if kind else "")+"ORDER BY id DESC LIMIT ?",(kind,limit) if kind else (limit,)).fetchall()
        return [dict(zip(("id","ts","type","level","source","detail"),r)) for r in rows]
    def view(self):
        with self.lock:
            data={"policy":copy.deepcopy(self.policy),"revision":self.revision,"paused":self.paused,"suspended":self.suspended,"error":self.error,
                "override":copy.deepcopy(self.override),"last":copy.deepcopy(self.last),"failures":self.failures,"inflight":self.inflight,
                "hold_maintenance":self.hold_maintenance,"metrics":{k:{"label":v[0],"type":v[1]} for k,v in METRICS.items()},
                "kinds":LABELS,"providers":list(PROVIDERS),"event_types":list(EVENT_TYPES),"severities":list(SEVERITIES),"states":list(STATES)}
        with self.connect() as db:
            rows=db.execute("SELECT id,checks,hits,last_state,last_checked,last_match FROM rule_stats").fetchall()
            deliveries=db.execute("SELECT event_id,route_id,provider,ts,state FROM delivery ORDER BY id DESC LIMIT 50").fetchall()
        data["rule_stats"]=[dict(zip(("id","checks","hits","last_state","last_checked","last_match"),r)) for r in rows]
        data["deliveries"]=[dict(zip(("event_id","route_id","provider","ts","state"),r)) for r in deliveries]
        data["timeline"]=self.timeline();return data
    def save(self,policy,revision):
        new=validate(policy)
        with self.lock:
            if revision!=self.revision:raise ValueError("Automation policy changed. Reload before saving.")
            old=self.policy
            self._persist(policy=new)
            self.error=None
            self.hold_maintenance=True if new["enabled"] else False # wait for fresh evaluation before automatic maintenance
            self.event("policy_saved","info","Automation","Policy saved; existing write permissions unchanged.")
            if old["active_profile"]!=new["active_profile"]:self.event("profile_changed","info","Automation","Active profile changed.")
    def set_pause(self,paused):
        with self.lock:
            if not paused and self.error:raise ValueError("Repair invalid automation policy first.")
            if paused:
                self.paused=True # fail closed immediately, before durable write
            self._persist(paused=paused,suspended=False if not paused else self.suspended)
            if not paused:self.failures=0
            self.event("suspended" if paused else "resumed","warning" if paused else "info","Emergency pause","All new governed outbound mutations suspended." if paused else "Pause released; existing verification and controller latches remain.",route=not paused)
    def set_override(self,value,duration):
        c=caps(value)
        if not c:raise ValueError("Choose at least one override worker type.")
        duration=integer(duration,5,10080,"Override minutes")
        with self.lock:
            now=time.time();self._persist(override={"caps":c,"started":now,"expires":now+duration*60})
            self.event("override_started","info","Automation",f"Temporary override for {duration} minutes; hard resource safeguards retained.")
    def cancel_override(self):
        with self.lock:
            self._persist(override=None);self.event("override_cancelled","info","Automation","Temporary worker override cancelled.")
    def expire_override(self,now):
        with self.lock:
            if self.override and now>=self.override["expires"]:
                self._persist(override=None);self.event("override_expired","info","Automation","Temporary worker override expired; normal policy restored.")
    def blocked(self,automatic_maintenance=False):
        with self.lock:return bool(self.paused or self.suspended or self.error or automatic_maintenance and self.hold_maintenance)
    @contextlib.contextmanager
    def mutation(self,automatic_maintenance=False):
        # Do not hold the policy lock over network traffic. In-flight writes cannot
        # be recalled; pause blocks every new admission and is persisted immediately.
        with self.lock:
            allowed=not self.blocked(automatic_maintenance)
            if allowed:self.inflight+=1
        try:yield allowed
        finally:
            if allowed:
                with self.lock:self.inflight-=1
    def failure(self,ready):
        with self.lock:
            self.failures=0 if ready else self.failures+1
            threshold=self.policy["failure"]["suspend_after"]
            if threshold and self.failures>=threshold and not self.suspended:
                self.suspended=True
                self._persist(suspended=True);self.event("suspended","critical","Automation","Repeated unavailable evaluations; outbound writes suspended.",route=False)
    def evaluate(self,values,base,hard,current,now=None):
        now=time.time() if now is None else now
        with self.lock:
            self.expire_override(now);p=self.policy
            result=evaluate(p,values,base,hard,current,self.override,now)
            self.last={**result,"timestamp":now};self.hold_maintenance=result["hold_maintenance"]
            try:
                with self.connect() as db:
                    for r in p["rules"]:
                        state=result["rule_states"][r["id"]]
                        old=db.execute("SELECT last_state FROM rule_stats WHERE id=?",(r["id"],)).fetchone()
                        db.execute("""INSERT INTO rule_stats VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                            checks=checks+1,hits=hits+excluded.hits,last_state=excluded.last_state,last_checked=excluded.last_checked,
                            last_match=COALESCE(excluded.last_match,last_match)""",
                            (r["id"],1,int(state=="matched"),state,now,now if state=="matched" else None))
                        if state=="matched" and (not old or old[0]!="matched"):
                            db.execute("INSERT INTO timeline(ts,type,level,source,detail,route) VALUES(?,?,?,?,?,?)",(now,"rule_matched",r["actions"]["severity"],vault.redact(r["name"]),"Conditions matched; configured ceiling/hold evaluated.",int(r["actions"]["notify"])))
                        if old and old[0]=="matched" and state!="matched":
                            db.execute("INSERT INTO timeline(ts,type,level,source,detail,route) VALUES(?,?,?,?,?,?)",(now,"rule_cleared","info",vault.redact(r["name"]),"Rule no longer confirmed matched.",int(r["actions"]["notify"])))
                    db.execute("INSERT OR REPLACE INTO sim_samples VALUES(?,?,?,?,?)",(int(now),json.dumps(values),json.dumps(base),json.dumps(hard),json.dumps(current)))
                    db.execute("DELETE FROM sim_samples WHERE ts<?",(now-7*86400,))
            except sqlite3.Error:pass
            return result
    def sample_rows(self,start):
        with self.connect() as db:
            rows=db.execute("SELECT ts,metrics,base,hard,current FROM sim_samples WHERE ts>=? ORDER BY ts",(start,)).fetchall()
        stride=max(1,math.ceil(len(rows)/720))
        return [(r[0],*[json.loads(v) for v in r[1:]]) for r in rows[::stride]]
    def pending_delivery(self):
        # Route only new events after config save. delivery claims persist across restarts,
        # and outcomes that might have reached the provider are never resent.
        with self.lock:
            if self.blocked() or not self.policy["notifications"]["enabled"]:return None
            routes=copy.deepcopy(self.policy["notifications"]["routes"])
        with self.connect() as db:
            rows=db.execute("SELECT id,ts,type,level,source,detail FROM timeline WHERE route=1 AND ts>=? AND id>(SELECT COALESCE(MAX(id),0) FROM timeline WHERE type='policy_saved') ORDER BY id DESC LIMIT 200",(time.time()-86400,)).fetchall()
            for eid,ts,kind,level,source,detail in reversed(rows):
                for r in routes:
                    if not r["enabled"] or kind not in r["events"] or SEVERITIES.index(level)<SEVERITIES.index(r["minimum"]):continue
                    for provider in r["providers"]:
                        if db.execute("SELECT 1 FROM delivery WHERE event_id=? AND route_id=? AND provider=?",(eid,r["id"],provider)).fetchone():continue
                        previous=db.execute("SELECT MAX(ts) FROM delivery WHERE route_id=? AND provider=? AND state!='suppressed'",(r["id"],provider)).fetchone()[0]
                        state="suppressed" if previous and time.time()-previous<r["cooldown"] else "sending"
                        cursor=db.execute("INSERT OR IGNORE INTO delivery(event_id,route_id,provider,ts,state) VALUES(?,?,?,?,?)",(eid,r["id"],provider,time.time(),state))
                        if cursor.rowcount and state=="sending":return {"id":cursor.lastrowid,"provider":provider,"type":kind,"level":level,"source":source,"detail":detail,"route_id":r["id"]}
        return None
    def delivery_result(self,id_,state):
        with self.connect() as db:db.execute("UPDATE delivery SET state=? WHERE id=?",(state,id_))

def simulate(policy,rows):
    counts={r["id"]:{"name":r["name"],"matched":0,"unknown":0} for r in policy["rules"]}
    lower={k:0 for k in KINDS};matched_rows=[]
    for ts,values,base,hard,current in rows:
        r=evaluate(policy,values,base,hard,current,now=ts)
        for rid,state in r["rule_states"].items():
            if state in ("matched","unknown"):counts[rid][state]+=1
        for k in KINDS:
            prior=base.get(k);after=r["targets"].get(k)
            if prior is not None and after is not None and after<prior:lower[k]+=1
        if r["matched"] or any(state=="unknown" for state in r["rule_states"].values()):
            matched_rows.append({"ts":ts,"matched":[counts[id_]["name"] for id_ in r["matched"]],"targets":r["targets"],"unknown":sum(v=="unknown" for v in r["rule_states"].values())})
    return {"samples":len(rows),"rules":list(counts.values()),"lower_counts":lower,"examples":matched_rows[-40:]}
