#!/usr/bin/env python3
"""Outbound-only Linux agent; standard library. Never accepts arbitrary commands."""
import argparse,json,os,re,shutil,ssl,subprocess,time,urllib.request,urllib.parse
from pathlib import Path
VERSION="1.0.0"
CID=re.compile(r"^[a-f0-9]{64}$")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):return None
def read(p):
    try:return Path(p).read_text()
    except OSError:return ""
def cpu():
    line=next((x.split()[1:] for x in read("/proc/stat").splitlines() if x.startswith("cpu ")),[])
    if len(line)<5:return None
    v=list(map(int,line[:8]));return sum(v),v[3],v[4]
def net(iface):
    for l in read("/proc/net/dev").splitlines():
        if ":" in l:
            n,raw=l.split(":",1)
            if n.strip()==iface:
                x=raw.split();return int(x[0]),int(x[8])
def disk(dev):
    for l in read("/proc/diskstats").splitlines():
        x=l.split()
        if len(x)>13 and x[2]==dev:return (int(x[5]),int(x[9]),int(x[12]))
def sample(cfg,previous):
    now=time.monotonic();c=cpu();n=net(cfg.get("interface",""));d=disk(cfg.get("disk",""));current=(now,c,n,d);m={}
    if previous:
        elapsed=now-previous[0]
        if elapsed>0:
            if c and previous[1] and c[0]>previous[1][0]:
                total=c[0]-previous[1][0];idle=c[1]-previous[1][1];wait=c[2]-previous[1][2]
                if min(idle,wait)>=0:m.update(cpu_percent=max(0,min(100,100*(total-idle-wait)/total)),iowait_percent=max(0,min(100,100*wait/total)))
            if n and previous[2] and all(a>=b for a,b in zip(n,previous[2])):
                m.update(rx_mbps=(n[0]-previous[2][0])*8/elapsed/1e6,tx_mbps=(n[1]-previous[2][1])*8/elapsed/1e6)
            if d and previous[3] and all(a>=b for a,b in zip(d,previous[3])):
                m.update(disk_read_mbytes=(d[0]-previous[3][0])*512/elapsed/1e6,disk_write_mbytes=(d[1]-previous[3][1])*512/elapsed/1e6,disk_busy_percent=min(100,(d[2]-previous[3][2])/elapsed/10))
    mi={}
    for l in read("/proc/meminfo").splitlines():
        if ":" in l:
            k,v=l.split(":",1)
            try:mi[k]=int(v.split()[0])*1024
            except (ValueError,IndexError):pass
    if "MemTotal" in mi and "MemAvailable" in mi:m.update(memory_total_gb=mi["MemTotal"]/1e9,memory_used_gb=(mi["MemTotal"]-mi["MemAvailable"])/1e9)
    try:m["load1"]=os.getloadavg()[0];m["uptime_seconds"]=float(read("/proc/uptime").split()[0])
    except (OSError,ValueError,IndexError):pass
    mount=cfg.get("mount","")
    # Don't report the root filesystem as healthy if a configured data mount disappeared.
    if mount and os.path.ismount(mount):
        try:du=shutil.disk_usage(mount);m.update(free_gb=du.free/1e9,total_gb=du.total/1e9)
        except OSError:pass
    return m,current
def docker(args):
    # No shell, no user-provided arguments aside from validated full ID.
    r=subprocess.run(["docker",*args],capture_output=True,text=True,timeout=35,check=True)
    if len(r.stdout)>2_000_000:raise ValueError("Docker output too large")
    return r.stdout
def containers(cfg):
    if cfg.get("docker_monitor") is not True:return []
    allow=cfg.get("restart_allowlist",[])
    try:lines=docker(["ps","-a","--no-trunc","--format","{{json .}}"]).splitlines()
    except Exception:return []
    stats={}
    try:
        for line in docker(["stats","--no-stream","--no-trunc","--format","{{json .}}"]).splitlines():
            j=json.loads(line);stats[j.get("ID") or j.get("Container")]=j
    except Exception:pass
    rows=[]
    for line in lines[:100]:
        try:
            j=json.loads(line);cid=j["ID"];name=j["Names"]
            if not CID.fullmatch(cid):continue
            health="healthy" if "(healthy)" in j.get("Status","") else "unhealthy" if "(unhealthy)" in j.get("Status","") else "unknown"
            row={"id":cid,"name":name,"image":j["Image"],"state":j["State"],"health":health,"restart_allowed":name in allow and cfg.get("allow_restart") is True}
            s=stats.get(cid,{});cp=s.get("CPUPerc","").rstrip("%")
            if cp:row["cpu_percent"]=float(cp)
            mem=re.match(r"([\d.]+)\s*(B|kB|KiB|MB|MiB|GB|GiB)",s.get("MemUsage",""))
            if mem:row["memory_mb"]=float(mem[1])*{"B":1e-6,"kB":.001,"KiB":.001024,"MB":1,"MiB":1.048576,"GB":1000,"GiB":1073.741824}[mem[2]]
            rows.append(row)
        except (ValueError,KeyError,TypeError):continue
    return rows
def log_tail(cfg,rows):
    # Explicit local allowlist, default off. Redaction is best effort, not a secret detector.
    allowed=cfg.get("log_allowlist",[]);out=[]
    for row in [r for r in rows if r["name"] in allowed][:4]:
        try:
            raw=docker(["logs","--tail","20",row["id"]])
            lines=[]
            for line in raw.splitlines()[-20:]:
                line=re.sub(r"(?i)(authorization|password|passwd|token|api[_-]?key|secret)(\s*[:=]\s*|\s+)(?:Bearer\s+)?[^\s,;]+",r"\1= [redacted]",line)
                lines.append(line[:300])
            out.append({"name":row["name"],"lines":lines})
        except Exception:out.append({"name":row["name"],"lines":["Log tail unavailable."]})
    return out
def execute(cfg,job,seen):
    if not isinstance(job,dict) or not isinstance(job.get("id"),str):return None
    jid=job["id"];cid=job.get("container");status="denied"
    if jid in seen:return {"id":jid,"state":"denied"}
    seen.add(jid)
    if len(seen)>500:seen.clear();seen.add(jid)
    try:
        if job.get("verb")=="restart" and isinstance(cid,str) and CID.fullmatch(cid) and cfg.get("allow_restart") is True and cfg.get("docker_monitor") is True:
            # Reinspect exact immutable ID and running state; never restart another container by name.
            j=json.loads(docker(["inspect","--type","container","--format","{{json .}}",cid]))
            if j.get("Id")==cid and j.get("Name","").lstrip("/") in cfg.get("restart_allowlist",[]) and j.get("State",{}).get("Running") is True:
                status="failed";docker(["container","restart","--time","10",cid]);status="succeeded"
    except Exception:status="failed"
    return {"id":jid,"state":status}
def load(path):
    p=Path(path)
    if p.is_symlink() or p.stat().st_mode&0o077:raise ValueError("Agent config must be chmod 600 and not symlinked.")
    cfg=json.loads(p.read_text());u=urllib.parse.urlsplit(cfg["server"])
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.path not in ("","/") or u.query or u.fragment:raise ValueError("Set a trusted HTTPS Governarr base URL.")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}",cfg["id"]) or not isinstance(cfg["token"],str) or len(cfg["token"])<32:raise ValueError("Invalid agent identity.")
    cfg["server"]=cfg["server"].rstrip("/")
    cfg["interval"]=max(15,min(90,int(cfg.get("interval",30))))
    return cfg
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--config",required=True);ap.add_argument("--once",action="store_true");args=ap.parse_args()
    cfg=load(args.config);context=ssl.create_default_context(cafile=cfg.get("ca_file") or None)
    client=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    prev=None;result=None;seen=set();states={}
    while True:
        try:
            m,prev=sample(cfg,prev);cs=containers(cfg);logs=[{"name":x["name"],"state":x["state"]} for x in cs if states.get(x["id"])!=x["state"]];states={x["id"]:x["state"] for x in cs}
            body={"id":cfg["id"],"version":VERSION,"metrics":m,"mount":cfg.get("mount") or "not configured","containers":cs,"logs":logs,"log_tail":log_tail(cfg,cs),"result":result}
            req=urllib.request.Request(cfg["server"]+"/api/agent/report",data=json.dumps(body).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+cfg["token"]})
            with client.open(req,timeout=12) as r:
                raw=r.read(65537)
                if len(raw)>65536:raise ValueError("Invalid response")
                reply=json.loads(raw)
            result=execute(cfg,reply.get("job"),seen)
            print("Report accepted; "+str(len(cs))+" containers",flush=True)
        except Exception as exc:print("Report unavailable: "+type(exc).__name__,flush=True)
        if args.once:return
        time.sleep(cfg["interval"])
if __name__=="__main__":main()
