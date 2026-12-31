"""Versioned, read-only and intentionally aggregate external API."""
import copy
import math
import time

PATHS=("status","telemetry","services","automation","history","infrastructure")
HOST_FIELDS=("cpu_percent","iowait_percent","network_percent","rx_mbps","tx_mbps","memory_used_gb","memory_total_gb")
STORAGE_FIELDS=("free_gb","total_gb","latency_ms")
SERVICE_FIELDS=("response_ms","limit","running_workers","fps","queued","queue_count","importing","import_pending",
    "active_commands","flagged","health_warnings","health_errors","wanted_missing","cutoff_unmet","downloading",
    "speed_mbps","post_processing","streams","transcodes","bandwidth_mbps","cpu_percent","iowait_percent",
    "memory_used_gb","rx_mbps","tx_mbps","disk_busy_percent","disk_read_mbytes","disk_write_mbytes","free_gb",
    "indexers","blocked","pending","channels","collections","active_collections","prerolls","schedules","targets","targets_up","targets_down","models_installed","models_running")
WORKER_TYPES=("transcodecpu","transcodegpu","healthcheckcpu","healthcheckgpu")
HISTORY_RANGES={"15m","1h","6h","24h","7d"}
def numbers(obj,fields):
    return {k:v for k in fields if type(v:=obj.get(k)) in (int,float) and math.isfinite(v)}
def state(obj):
    value=obj.get("state","unknown")
    return value if value in ("ok","reachable","error","not configured","starting","stale","mount missing or unknown") else "unknown"
def observation(obj,interval):
    timestamp=obj.get("timestamp")
    age=max(0,time.time()-timestamp) if type(timestamp) in (int,float) else None
    return {"state":state(obj),"timestamp":timestamp,"age_seconds":round(age,1) if age is not None else None,
            "fresh":obj.get("state")=="ok" and age is not None and age<=max(90,interval*4)}
def snapshot_view(app):
    with app.lock:snap=copy.deepcopy(app.snapshot)
    ops=app.ops.read()
    freshness=observation(snap,app.c.interval)
    maintenance=observation(ops,app.c.ops_interval)
    telemetry=snap.get("telemetry",{})
    hosts=numbers(telemetry,HOST_FIELDS)
    for name in ("cache","nas"):
        v=telemetry.get(name,{})
        hosts[name]={"state":state(v),**numbers(v,STORAGE_FIELDS)}
    mount=telemetry.get("mount")
    hosts["rackstation_mounted"]=mount.get("mounted") if isinstance(mount,dict) and type(mount.get("mounted")) is bool else None
    services={}
    for source,quality in ((snap.get("services",{}),freshness),(ops.get("services",{}),maintenance)):
        for name,v in source.items():
            if name in services or name not in ({"tdarr","sonarr","radarr","sabnzbd","plex","plex_host","rackstation_host","lidarr"}|set(app.c.ops_apps)):continue
            services[name]={"state":state(v),"sample_fresh":quality["fresh"],**numbers(v,SERVICE_FIELDS)}
    custom=ops.get("custom_services",[])
    maintenance.update({"mode":app.c.ops_mode,"queue_count":ops.get("queue_count",0) if maintenance["fresh"] else None,
        "candidate_count":ops.get("candidate_count",0) if maintenance["fresh"] else None,
        "warning_count":len(ops.get("warnings",[])) if maintenance["fresh"] else None,
        "custom_monitor_count":len(custom) if maintenance["fresh"] else None,
        "custom_monitor_healthy":sum(v.get("state")=="ok" for v in custom) if maintenance["fresh"] else None})
    rec=snap.get("recommendation",{});td=snap.get("services",{}).get("tdarr",{})
    saved=app.schedule.status(app.c.max_workers)
    # A new saved schedule must not look as though it was already evaluated.
    matched=rec.get("schedule",{}).get("revision")==saved.get("revision")
    fresh_rec=freshness["fresh"] and matched
    workers={}
    for k in WORKER_TYPES:
        info=snap.get("scheduled_workers",{}).get(k,{})
        scheduled={"ceiling":saved.get("ceiling")} if k=="transcodecpu" else saved.get("worker_types",{}).get(k,{})
        workers[k]={"current":td.get("limit") if k=="transcodecpu" else td.get("worker_limits",{}).get(k),
            "schedule_ceiling":scheduled.get("ceiling"),"target":(rec.get("target") if k=="transcodecpu" else info.get("target")) if fresh_rec else None}
    automation={"mode":app.c.mode,"control_access":app.access.td_mode(app.c),"schedule_enabled":saved["enabled"],"schedule_timezone":saved["timezone"],"evaluation":app.evaluation_view(),
        "recommendation_fresh":fresh_rec,"ready":bool(rec.get("ready")) if fresh_rec else False,"workers":workers,"maintenance":maintenance,"studio":{k:snap.get("automation_status",{}).get(k) for k in ("paused","suspended","rule_engine","matched","override_expires")}}
    return {"snapshot":freshness,"telemetry":hosts,"services":services,"automation":automation}

def resource(app,path,query):
    if path not in PATHS:return 404,{"error":"Unknown API resource","resources":list(PATHS)}
    if path=="infrastructure":return 200,{"api_version":1,"infrastructure":app.hub.infrastructure_api(),"agents":[{"id":a["id"],"role":a["role"],"state":a["state"],"metrics":a.get("metrics",{}) if a["state"]=="online" else {}} for a in app.platform.agents()]}
    if path=="history":
        period=query.get("range",["1h"])[0]
        if period not in HISTORY_RANGES:return 400,{"error":"Invalid range","allowed_ranges":sorted(HISTORY_RANGES)}
        return 200,{"api_version":1,"range":period,"rows":app.store.history(period)}
    view=snapshot_view(app)
    if path=="status":return 200,{"api_version":1,"version":app.snapshot.get("version"),**view}
    return 200,{"api_version":1,"snapshot":view["snapshot"],path:view[path]}
