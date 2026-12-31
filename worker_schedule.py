"""Server-side weekly CPU worker ceilings; never sends Tdarr commands itself."""
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import copy
import json
import os
import re
import secrets
import tempfile
import threading
import time

DAY=1440
WEEK=7*DAY
MAX_RULES=32
MAX_BYTES=32768
DAYS=("Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday")
EXTRA_TYPES={"transcodegpu":"gpu_workers","healthcheckcpu":"health_cpu_workers","healthcheckgpu":"health_gpu_workers"}

def preset(zone="America/Chicago"):
    return {"enabled":True,"timezone":zone,"fallback":None,"rules":[
        {"name":"Overnight throughput","enabled":True,"days":list(range(7)),"start":"01:00","end":"06:00","all_day":False,"workers":4},
        {"name":"Weekend reduced load","enabled":True,"days":[5,6],"start":"00:00","end":"00:00","all_day":True,"workers":2},
        {"name":"Evenings and midnight","enabled":True,"days":list(range(7)),"start":"18:00","end":"01:00","all_day":False,"workers":2},
    ]}

def zone(value):
    if not isinstance(value,str) or not 1<=len(value)<=80 or not re.fullmatch(r"[A-Za-z0-9_+/-]+",value) or value.startswith("/") or ".." in value:
        raise ValueError("Enter a valid IANA time zone, e.g. America/Chicago.")
    try:return ZoneInfo(value)
    except (ZoneInfoNotFoundError,ValueError):raise ValueError("Time zone unavailable. Use an IANA name such as America/Chicago.") from None

def bool_value(v,name):
    if type(v) is not bool:raise ValueError(name+" must be enabled or disabled.")
    return v

def worker_value(v,name,optional=False):
    if optional and v is None:return None
    if type(v) is not int or not 0<=v<=8:raise ValueError(name+" must be between 0 and 8 CPU workers.")
    return v

def minute(value):
    if not isinstance(value,str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]",value):
        raise ValueError("Times must use HH:MM (00:00–23:59). Use All day for 24 hours.")
    return int(value[:2])*60+int(value[3:])

def validate(value):
    if not isinstance(value,dict):raise ValueError("Invalid schedule.")
    enabled=bool_value(value.get("enabled"),"Schedule")
    tz=value.get("timezone");zone(tz)
    fallback=worker_value(value.get("fallback"),"Default ceiling",True)
    extra_fallback=value.get("extra_fallback",{})
    if not isinstance(extra_fallback,dict) or set(extra_fallback)-set(EXTRA_TYPES):raise ValueError("Invalid extra worker defaults.")
    extra_fallback={k:worker_value(v,"Default "+k,True) for k,v in extra_fallback.items()}
    rules=value.get("rules")
    if not isinstance(rules,list) or len(rules)>MAX_RULES:raise ValueError("Use up to 32 schedule rules.")
    out=[]
    for i,r in enumerate(rules,1):
        if not isinstance(r,dict):raise ValueError("Invalid rule.")
        name=r.get("name")
        if not isinstance(name,str) or not 1<=len(name.strip())<=64 or any(ord(ch)<32 or ord(ch)==127 for ch in name):
            raise ValueError(f"Rule {i} needs a name (1–64 characters).")
        days=r.get("days")
        if not isinstance(days,list) or not days or any(type(d) is not int or d not in range(7) for d in days) or len(set(days))!=len(days):
            raise ValueError(f"Rule {i} needs one or more distinct weekdays.")
        all_day=bool_value(r.get("all_day"),"All day")
        st,en=minute(r.get("start")),minute(r.get("end"))
        if not all_day and st==en:raise ValueError(f"Rule {i}: choose different start/end or All day.")
        out.append({"name":name.strip(),"enabled":bool_value(r.get("enabled"),"Rule"),"days":sorted(days),"start":r["start"],"end":r["end"],"all_day":all_day,"workers":worker_value(r.get("workers"),f"Rule {i} CPU ceiling",True),**{key:worker_value(r[key],f"Rule {i} "+key,True) for key in EXTRA_TYPES.values() if key in r}})
    return {"enabled":enabled,"timezone":tz,"fallback":fallback,"rules":out,**({"extra_fallback":extra_fallback} if extra_fallback else {})}

class Plan:
    def __init__(self,value):
        self.value=validate(value);self.tz=zone(self.value["timezone"])
        self.slots=[(self.value["fallback"],None)]*WEEK if self.value["enabled"] else [(None,None)]*WEEK
        self.extra={k:[(self.value.get("extra_fallback",{}).get(k),None)]*WEEK if self.value["enabled"] else [(None,None)]*WEEK for k in EXTRA_TYPES}
        if not self.value["enabled"]:return
        # Top rule wins independently for each managed type. Null means no override in this rule.
        # Overnight time belongs to its starting weekday and wraps Sunday to Monday.
        for i,r in reversed(list(enumerate(self.value["rules"]))):
            if not r["enabled"]:continue
            st,en=minute(r["start"]),minute(r["end"])
            if r["all_day"]:st,en=0,DAY
            elif en<st:en+=DAY
            for d in r["days"]:
                for m in range(d*DAY+st,d*DAY+en):
                    if r["workers"] is not None:self.slots[m%WEEK]=(r["workers"],i)
                    for kind,key in EXTRA_TYPES.items():
                        if r.get(key) is not None:self.extra[kind][m%WEEK]=(r[key],i)
    def slot(self,ts):
        local=datetime.fromtimestamp(ts,self.tz)
        return self.slots[local.weekday()*DAY+local.hour*60+local.minute]
    def report(self,entry,maximum):
        workers,i=entry
        return {"ceiling":min(workers,maximum) if workers is not None else maximum,"requested":workers,"rule_index":i,
                "rule":self.value["rules"][i]["name"] if i is not None else ("Default policy" if workers is None else "Default schedule ceiling")}
    def extra_report(self,entry):
        workers,i=entry
        return {"ceiling":workers,"requested":workers,"rule_index":i,"rule":self.value["rules"][i]["name"] if i is not None else "Unmanaged" if workers is None else "Default schedule ceiling"}
    def status(self,maximum,ts=None,with_next=True):
        ts=time.time() if ts is None else ts
        local=datetime.fromtimestamp(ts,self.tz)
        index=local.weekday()*DAY+local.hour*60+local.minute
        entry=self.slots[index]
        out={**self.report(entry,maximum),"enabled":self.value["enabled"],"timezone":self.value["timezone"],
             "local_time":local.isoformat(timespec="minutes"),"next":None}
        out["worker_types"]={k:{**self.extra_report(v[index]),"next":None} for k,v in self.extra.items()}
        if with_next and self.value["enabled"]:
            pending={"transcodecpu":self.slots,**self.extra}
            pending={k:v for k,v in pending.items() if len(set(v))>1}
            start=(int(ts)//60+1)*60
            for t in range(start,start+8*24*3600,60):
                if not pending:break
                local_next=datetime.fromtimestamp(t,self.tz);idx=local_next.weekday()*DAY+local_next.hour*60+local_next.minute
                for k,slots in list(pending.items()):
                    if slots[idx]!=slots[index]:
                        info=self.report(slots[idx],maximum) if k=="transcodecpu" else self.extra_report(slots[idx])
                        dest=out if k=="transcodecpu" else out["worker_types"][k]
                        dest["next"]={**info,"timestamp":t,"local_time":local_next.isoformat(timespec="minutes")}
                        del pending[k]
        return out
    def weekly(self,maximum,kind="transcodecpu"):
        days=[]
        source=self.slots if kind=="transcodecpu" else self.extra[kind]
        report=(lambda entry:self.report(entry,maximum)) if kind=="transcodecpu" else self.extra_report
        for d in range(7):
            start=0;segments=[];slots=source[d*DAY:(d+1)*DAY]
            for end in range(1,DAY+1):
                if end==DAY or slots[end]!=slots[start]:
                    segments.append({"start":start,"end":end,**report(slots[start])})
                    start=end
            days.append({"day":DAYS[d],"segments":segments})
        return days

class WorkerSchedule:
    def __init__(self,state,preferred_zone):
        try:zone(preferred_zone)
        except ValueError:preferred_zone="America/Chicago"
        self.path=Path(state)/"tdarr-schedule.json";self.lock=threading.RLock()
        self.revision=secrets.token_urlsafe(18);self.error=None
        self.default=preset(preferred_zone)
        self.plan=Plan(self.default)
        self.original=None
        if self.path.exists() or self.path.is_symlink():
            try:
                self.original=self.read_bytes()
                self.plan=Plan(json.loads(self.original))
            except (OSError,ValueError,UnicodeError):
                self.error="Saved schedule is invalid. Repair it before automatic worker control can operate."
                self.plan=Plan({**self.default,"enabled":False})
    def read_bytes(self):
        if self.path.is_symlink() or not self.path.is_file() or self.path.stat().st_size>MAX_BYTES:raise ValueError("Schedule file is invalid.")
        return self.path.read_bytes()
    def view(self,maximum):
        with self.lock:
            return {"revision":self.revision,"config":copy.deepcopy(self.plan.value),"preset":copy.deepcopy(self.default),
                    "status":self.status(maximum),"week":self.plan.weekly(maximum),"week_by_type":{k:self.plan.weekly(maximum,k) for k in EXTRA_TYPES},"error":self.error,"maximum":maximum}
    def status(self,maximum,ts=None):
        with self.lock:
            report=self.plan.status(maximum,ts);report["revision"]=self.revision
            if self.error:report["error"]=self.error
            return report
    def preview(self,value,maximum):
        plan=Plan(value)
        return {"status":plan.status(maximum),"week":plan.weekly(maximum),"week_by_type":{k:plan.weekly(maximum,k) for k in EXTRA_TYPES}}
    def save(self,value,revision):
        with self.lock:
            if revision!=self.revision:raise ValueError("Schedule changed. Reload and try again.")
            plan=Plan(value)
            existing=self.read_bytes() if self.path.exists() or self.path.is_symlink() else None
            if existing!=self.original:raise ValueError("Schedule changed on disk. Restart before editing.")
            payload=(json.dumps(plan.value,indent=2)+"\n").encode()
            self.path.parent.mkdir(parents=True,exist_ok=True)
            fd,tmp=tempfile.mkstemp(prefix=".tdarr-schedule-",dir=self.path.parent)
            try:
                with os.fdopen(fd,"wb") as out:
                    out.write(payload);out.flush();os.fsync(out.fileno())
                os.replace(tmp,self.path)
                self.plan=plan;self.original=payload;self.error=None;self.revision=secrets.token_urlsafe(18)
            finally:
                if os.path.exists(tmp):os.unlink(tmp)
