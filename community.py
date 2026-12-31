"""Community-selected integrations. No discovery scans or arbitrary remote mutations.
Endpoint probes are explicitly separate from validated API telemetry.
"""
import concurrent.futures
import copy
import json
import math
import re
import time
import urllib.parse
import urllib.request
import operations
import vault

# id, label, category, suggested port, adapter, documented default path, auth, project link
ROWS=[
("docker","Docker Engine","Containers",None,"docker","/containers/json","none","https://docs.docker.com/reference/api/engine/"),
("portainer","Portainer","Containers",9443,"status","/api/status","apikey","https://docs.portainer.io/api/docs"),
("dockge","Dockge","Containers",5001,"http","/","none","https://github.com/louislam/dockge"),
("dozzle","Dozzle","Containers",8080,"http","/","none","https://dozzle.dev/"),
("komodo","Komodo","Containers",9120,"http","/","none","https://komo.do/"),
("kubernetes","Kubernetes","Containers",6443,"kube","/version","bearer","https://kubernetes.io/docs/reference/kubernetes-api/"),
("proxmox","Proxmox VE","Virtualization",8006,"proxmox","/api2/json/version","pve","https://pve.proxmox.com/pve-docs/api-viewer/"),
("proxmoxbackup","Proxmox Backup Server","Virtualization",8007,"proxmox","/api2/json/version","pbs","https://pbs.proxmox.com/docs/"),
("truenas","TrueNAS","Storage",443,"http","/","none","https://api.truenas.com/"),
("synology","Synology DSM","Storage",5001,"http","/","none","https://www.synology.com/en-us/dsm"),
("qnap","QNAP","Storage",443,"http","/","none","https://www.qnap.com/"),
("openmediavault","OpenMediaVault","Storage",80,"http","/","none","https://www.openmediavault.org/"),
("nodeexporter","Linux / NAS node exporter","Infrastructure",9100,"exporter","/metrics","bearer","https://github.com/prometheus/node_exporter"),
("netdata","Netdata","Monitoring",19999,"netdata","/api/v1/info","none","https://learn.netdata.cloud/"),
("glances","Glances","Monitoring",61208,"glances","/api/4/quicklook","bearer","https://glances.readthedocs.io/"),
("beszel","Beszel","Monitoring",8090,"http","/","none","https://beszel.dev/"),
("scrutiny","Scrutiny","Monitoring",8080,"http","/","none","https://github.com/AnalogJ/scrutiny"),
("uptimekuma","Uptime Kuma","Monitoring",3001,"http","/","none","https://github.com/louislam/uptime-kuma"),
("gatus","Gatus","Monitoring",8080,"gatus","/api/v1/endpoints/statuses","none","https://github.com/TwiN/gatus"),
("checkmk","Checkmk","Monitoring",443,"http","/","none","https://docs.checkmk.com/"),
("zabbix","Zabbix","Monitoring",80,"http","/","none","https://www.zabbix.com/documentation/"),
("speedtest","Speedtest Tracker","Monitoring",8080,"http","/","none","https://docs.speedtest-tracker.dev/"),
("unifi","UniFi Network","Network",443,"http","/","none","https://developer.ui.com/"),
("opnsense","OPNsense","Network",443,"http","/","none","https://docs.opnsense.org/development/api.html"),
("pfsense","pfSense","Network",443,"http","/","none","https://docs.netgate.com/pfsense/"),
("adguard","AdGuard Home","Network",3000,"http","/","none","https://github.com/AdguardTeam/AdGuardHome"),
("pihole","Pi-hole","Network",80,"http","/admin/","none","https://docs.pi-hole.net/api/"),
("technitium","Technitium DNS","Network",5380,"http","/","none","https://technitium.com/dns/"),
("tailscale","Tailscale","Network",None,"http","/","none","https://tailscale.com/kb/"),
("headscale","Headscale","Network",8080,"http","/health","none","https://headscale.net/"),
("traefik","Traefik","Network",8080,"traefik","/api/overview","bearer","https://doc.traefik.io/traefik/operations/api/"),
("npm","Nginx Proxy Manager","Network",81,"http","/","none","https://nginxproxymanager.com/"),
("caddy","Caddy reverse proxy","Network",None,"http","/","none","https://caddyserver.com/docs/"),
("qbittorrent","qBittorrent","Downloads",8080,"http","/","none","https://github.com/qbittorrent/qBittorrent/wiki"),
("transmission","Transmission","Downloads",9091,"http","/transmission/web/","none","https://transmissionbt.com/"),
("nzbget","NZBGet","Downloads",6789,"http","/","none","https://nzbget.com/"),
("deluge","Deluge","Downloads",8112,"http","/","none","https://deluge-torrent.org/"),
("autobrr","Autobrr","Downloads",7474,"http","/","none","https://autobrr.com/"),
("jackett","Jackett","Downloads",9117,"http","/","none","https://github.com/Jackett/Jackett"),
("jellyfin","Jellyfin","Media",8096,"media","/System/Info/Public","none","https://api.jellyfin.org/"),
("emby","Emby","Media",8096,"media","/emby/System/Info/Public","none","https://dev.emby.media/"),
("audiobookshelf","Audiobookshelf","Media",13378,"abs","/api/libraries","bearer","https://api.audiobookshelf.org/"),
("navidrome","Navidrome","Media",4533,"http","/","none","https://www.navidrome.org/"),
("immich","Immich","Media",2283,"immich","/api/server/version","apikey","https://api.immich.app/"),
("nextcloud","Nextcloud","Productivity",443,"nextcloud","/status.php","none","https://docs.nextcloud.com/"),
("syncthing","Syncthing","Storage",8384,"syncthing","/rest/system/status","apikey","https://docs.syncthing.net/dev/rest.html"),
("backrest","Backrest","Backups",9898,"http","/","none","https://github.com/garethgeorge/backrest"),
("kopia","Kopia","Backups",51515,"http","/","none","https://kopia.io/"),
("gitea","Gitea","Productivity",3000,"version","/api/v1/version","apikey","https://docs.gitea.com/api/"),
("paperless","Paperless-ngx","Productivity",8000,"paperless","/api/documents/","token","https://docs.paperless-ngx.com/api/"),
]
CATALOG={r[0]:dict(zip(("id","name","group","port","adapter","path","auth","docs"),r)) for r in ROWS}
assert len(CATALOG)==50
def key(n,k):return "COMMUNITY_"+n.upper()+"_"+k
def path_value(v):
    if not v:return ""
    if not isinstance(v,str) or len(v)>250 or not v.startswith("/") or v.startswith("//") or any(c in v for c in ("?","#","\\","\r","\n")) or any(ord(c)<32 for c in v):raise ValueError("Use a read-only path beginning /, without query or fragment.")
    return v
def dotted(obj,path):
    for key in path.split("."):
        if not isinstance(obj,dict) or key not in obj:return None
        obj=obj[key]
    return obj
def number(x):return x if type(x) in (int,float) and math.isfinite(x) else None
def scalar(x):return vault.redact(str(x))[:70] if isinstance(x,(str,int,float)) else None
def parse_native(adapter,obj):
    if adapter=="docker":
        if not isinstance(obj,list) or any(not isinstance(x,dict) or "State" not in x for x in obj):raise ValueError("Container list schema mismatch")
        rows=obj[:500];return {"containers":len(rows),"running":sum(x["State"]=="running" for x in rows),"stopped":sum(x["State"] in ("exited","dead","created") for x in rows),"unhealthy":sum("unhealthy" in str(x.get("Status","")).lower() for x in rows),"truncated":len(obj)>500}
    if adapter=="gatus":
        if not isinstance(obj,list):raise ValueError("Status schema mismatch")
        return {"endpoints":len(obj),"with_results":sum(bool(x.get("results")) for x in obj if isinstance(x,dict)),"failed_last_reported":sum(isinstance(x.get("results"),list) and bool(x["results"]) and isinstance(x["results"][-1],dict) and x["results"][-1].get("success") is False for x in obj if isinstance(x,dict))}
    if not isinstance(obj,dict):raise ValueError("JSON object required")
    if adapter=="media":
        if "Version" not in obj:raise ValueError("Media server schema mismatch")
        return {"version":scalar(obj["Version"])}
    if adapter=="abs":
        if not isinstance(obj.get("libraries"),list):raise ValueError("Libraries list missing")
        return {"libraries":len(obj["libraries"])}
    if adapter=="syncthing":
        if "uptime" not in obj:raise ValueError("Status schema mismatch")
        return {"uptime_seconds":number(obj.get("uptime")),"memory_bytes":number(obj.get("alloc")),"cpu_percent":number(obj.get("cpuPercent")),"goroutines":number(obj.get("goroutines"))}
    if adapter=="nextcloud":
        if type(obj.get("installed")) is not bool:raise ValueError("Nextcloud status missing")
        return {"version":scalar(obj.get("versionstring")),"installed":obj["installed"],"maintenance":bool(obj.get("maintenance")),"upgrade_required":bool(obj.get("needsDbUpgrade"))}
    if adapter=="immich":
        if not all(type(obj.get(k)) is int for k in ("major","minor","patch")):raise ValueError("Version schema mismatch")
        return {"version":".".join(str(obj[k]) for k in ("major","minor","patch"))}
    if adapter=="paperless":
        if type(obj.get("count")) is not int:raise ValueError("Count missing")
        return {"documents":obj["count"]}
    if adapter=="proxmox":obj=obj.get("data",{})
    if adapter=="glances":
        found={k:number(obj.get(k)) for k in ("cpu","mem","swap","load")}
        if not any(v is not None for v in found.values()):raise ValueError("Quicklook metrics missing")
        return found
    if adapter=="traefik":
        found={}
        for protocol in ("http","tcp","udp"):
            for kind in ("routers","services","middlewares"):
                value=dotted(obj,protocol+"."+kind+".total")
                if number(value) is not None:found[protocol+"_"+kind]=value
        if not found:raise ValueError("Overview counters missing")
        return found
    if adapter=="kube":v=obj.get("gitVersion")
    elif adapter=="status":v=obj.get("Version",obj.get("version"))
    else:v=obj.get("version")
    if not isinstance(v,str) or not v:raise ValueError("Version missing")
    return {"version":scalar(v)}
def probe(n,config,timeout):
    row=CATALOG[n];base,secret,override,metric=config
    out={"id":n,"name":row["name"],"group":row["group"],"state":"not configured","capability":"endpoint" if row["adapter"]=="http" or override else "api"}
    if not base:return out
    begin=time.monotonic();out["state"]="error"
    try:
        # Never connect Docker's unprotected TCP socket automatically; explicit restricted proxy only.
        path=path_value(override) if override else row["path"]
        url=base.rstrip("/")+path
        if not override and row["adapter"]=="docker":url+="?all=true&limit=500"
        if not override and row["adapter"]=="paperless":url+="?page_size=1"
        headers={"Accept":"*/*","Connection":"close"}
        if secret:
            mode=row["auth"]
            header,prefix={"apikey":("X-API-Key",""),"bearer":("Authorization","Bearer "),"token":("Authorization","Token "),"pve":("Authorization","PVEAPIToken="),"pbs":("Authorization","PBSAPIToken="),"none":("Authorization","Bearer ")}[mode]
            headers[header]=prefix+secret
        with operations.HTTP.open(urllib.request.Request(url,headers=headers,method="GET"),timeout=min(timeout,10)) as resp:
            out["http_status"]=resp.status
            if not 200<=resp.status<300:raise ValueError("Unexpected HTTP status")
            if out["capability"]=="endpoint" and not metric:out["state"]="reachable";return out
            raw=resp.read(2*1024*1024+1)
            if len(raw)>2*1024*1024:raise ValueError("Response exceeds limit")
        if not override and row["adapter"]=="exporter":
            metrics={}
            for line in raw.decode("utf-8").splitlines():
                if line.startswith(("node_memory_MemTotal_bytes ","node_memory_MemAvailable_bytes ","node_load1 ","node_boot_time_seconds ")):
                    k,v=line.split()[:2];metrics[k]=number(float(v))
            if not metrics:raise ValueError("node exporter metrics absent")
            out["metrics"]=metrics
        else:
            obj=json.loads(raw)
            if metric:
                v=number(dotted(obj,metric))
                if v is None:raise ValueError("Configured numeric field missing")
                out["metrics"]={"custom_value":v};out["capability"]="custom API"
            else:out["metrics"]=parse_native(row["adapter"],obj)
        out["state"]="ok"
    except Exception as e:out["error"]=operations.error(e)
    finally:out["response_ms"]=round((time.monotonic()-begin)*1000,1)
    return out

def metadata(n):
    row=CATALOG[n]
    return {"community":True,"capability":"Endpoint monitoring" if row["adapter"]=="http" else "API telemetry (read-only)","probe_path":row["path"],"auth":row["auth"],"docs":row["docs"]}
