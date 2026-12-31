"""Allowlisted integration dotenv overlay, separate from the host's privileged bootstrap .env."""
import copy
import ipaddress
import os
import secrets
import tempfile
import threading
import urllib.parse
import notifications
import community
import vault
from pathlib import Path

# label, group, field tuples (environment variable, visible label, type)
def pair(key,label,group,secret="API_KEY"):
    return (label,group,[(key+"_URL","Base URL","url"),(key+"_"+secret,"Plex token" if secret=="TOKEN" else "API key","secret")])
def probe(key,label,group):
    return (label,group,[(key+"_URL","Base URL","url")])
SERVICES={
    "tdarr":("Tdarr","Processing",[("TDARR_URL","Base URL","url"),("TDARR_API_KEY","API key","secret"),("TDARR_NODE_NAME","Control target node name","text"),("TDARR_FLEET_VIEW","Show all connected nodes","boolean"),("TDARR_PRO_CONTEXT","Tdarr Pro context (if licensed)","boolean")]),
    "sonarr":pair("SONARR","Sonarr","Processing"),
    "radarr":pair("RADARR","Radarr","Processing"),
    "lidarr":pair("LIDARR","Lidarr","Processing"),
    "sabnzbd":pair("SABNZBD","SABnzbd","Processing"),
    "prowlarr":pair("PROWLARR","Prowlarr","Discovery"),
    "seerr":pair("SEERR","Seerr","Discovery"),
    "plex":pair("PLEX","Plex","Playback & access","TOKEN"),
    "tautulli":pair("TAUTULLI","Tautulli","Playback & access"),
    "wizarr":pair("WIZARR","Wizarr","Playback & access"),
    "nexroll":pair("NEXROLL","NeXroll","Playback & access"),
    "agregarr":pair("AGREGARR","Agregarr","Playback & access"),
    "notifiarr":probe("NOTIFIARR","Notifiarr","Notifications"),
    "apprise":probe("APPRISE","Apprise","Notifications"),
    "bazarr":pair("BAZARR","Bazarr","Discovery"),
    "homeassistant":("Home Assistant","Infrastructure",[("HOMEASSISTANT_URL","Base URL","url"),("HOMEASSISTANT_API_KEY","Long-lived access token","secret")]),
    "tunarr":probe("TUNARR","Tunarr","Playback & access"),
    "threadfin":probe("THREADFIN","Threadfin","Playback & access"),
    "prometheus":probe("PROMETHEUS","Prometheus","Infrastructure"),
    "grafana":probe("GRAFANA","Grafana","Infrastructure"),
    "ollama":probe("OLLAMA","Ollama","Infrastructure"),
    "openwebui":probe("OPENWEBUI","Open WebUI","Infrastructure"),
    "maintainerr":probe("MAINTAINERR","Maintainerr","Discovery"),
    "profilarr":probe("PROFILARR","Profilarr","Discovery"),
    "apprise_notify":("Apprise delivery","Notifications",[("APPRISE_NOTIFY_URL","Saved notification endpoint","secret-url"),("APPRISE_USERNAME","Username","secret"),("APPRISE_PASSWORD","Password","secret")]),
}
for name,prefix,label in (("plex_host","PLEX_HOST","Plex server exporter"),("rackstation_host","RACKSTATION","RackStation exporter")):
    SERVICES[name]=(label,"Infrastructure",[(prefix+"_METRICS_URL","Full metrics URL","url"),(prefix+"_NET_IFACE","Network interface","text"),(prefix+"_MOUNTPOINT","Mountpoint","text"),(prefix+"_DISK_DEVICE","Disk device","text")])
for name,(label,fields) in notifications.PROVIDERS.items():SERVICES["notify_"+name]=(label+" delivery","Notifications",fields)
for n,r in community.CATALOG.items():
    prefix="COMMUNITY_"+n.upper()
    SERVICES[n]=(r["name"],r["group"],[(prefix+"_URL","Base URL","url"),(prefix+"_TOKEN","Optional API / proxy token","secret"),(prefix+"_PROBE","Custom read-only path (optional)","text"),(prefix+"_METRIC","Numeric JSON path (optional)","text")])
FIELDS={k:(name,kind) for name,(_,_,fields) in SERVICES.items() for k,_,kind in fields}


# Common local Docker/service endpoints. Explicit mappings and proxy addresses override suggestions.
DEFAULT_PORTS={"TDARR_URL":8266,"SONARR_URL":8989,"RADARR_URL":7878,"LIDARR_URL":8686,"SABNZBD_URL":8080,
               "PROWLARR_URL":9696,"SEERR_URL":5055,"PLEX_URL":32400,"TAUTULLI_URL":8181,"WIZARR_URL":5690,
               "NEXROLL_URL":9393,"AGREGARR_URL":7171,"NOTIFIARR_URL":5454,"APPRISE_URL":8000,"BAZARR_URL":6767,
               "HOMEASSISTANT_URL":8123,"TUNARR_URL":8000,"THREADFIN_URL":34400,"PROMETHEUS_URL":9090,
               "GRAFANA_URL":3000,"OLLAMA_URL":11434,"OPENWEBUI_URL":3000,"MAINTAINERR_URL":6246,"PROFILARR_URL":6868,
               "PLEX_HOST_METRICS_URL":9100,"RACKSTATION_METRICS_URL":9100}
DEFAULT_PORTS.update({community.key(n,"URL"):r["port"] for n,r in community.CATALOG.items() if r["port"]})
def normalize_address(key,value,previous=None):
    # Only newly edited regular service URLs receive suggestions; secret delivery URLs remain exact.
    if not isinstance(value,str) or len(value)>2048 or any(x in value for x in ("\u0085","\u2028","\u2029")) or any(ord(x)<32 or ord(x)==127 for x in value):
        return validated(key,value)
    value=value.strip()
    if FIELDS[key][1]!="url" or not value or value==previous:return validated(key,value)
    explicit="://" in value
    if not explicit:
        try:
            if ipaddress.ip_address(value).version==6:value="["+value+"]"
        except ValueError:pass
        value="http://"+value
    try:
        u=urllib.parse.urlsplit(value)
        explicit_port=u.port
        if u.scheme not in ("http","https") or not u.hostname or u.username is not None or u.password is not None or any(x.isspace() for x in value) or "\\" in value:raise ValueError()
    except ValueError:raise ValueError("Enter a valid HTTP(S) server address without embedded credentials.") from None
    try:literal_ip=ipaddress.ip_address(u.hostname or "") is not None
    except ValueError:literal_ip=False
    # Bare host/IP or explicit HTTP literal IP: standard LAN service port.
    use_default=not explicit or (u.scheme=="http" and (literal_ip or u.path in ("","/") and not u.query and not u.fragment))
    port=DEFAULT_PORTS.get(key)
    authority=u.netloc
    if use_default and explicit_port is None and port:authority+=":"+str(port)
    exporter=key.endswith("_METRICS_URL")
    if exporter:
        path=u.path
        if use_default and path in ("","/"):path="/metrics"
        return validated(key,urllib.parse.urlunsplit((u.scheme,authority,path,u.query,u.fragment)))
    # Direct, port-based integrations use a base origin, not a pasted UI route.
    # Explicit hostname-only proxy base paths are preserved. Existing values are unchanged.
    if explicit_port is not None or use_default:
        return validated(key,urllib.parse.urlunsplit((u.scheme,authority,"","","")))
    return validated(key,value)

def validated(key,value):
    if not isinstance(value,str) or len(value)>2048 or any(x in value for x in ("\u0085","\u2028","\u2029")) or any(ord(x)<32 or ord(x)==127 for x in value):
        raise ValueError("Invalid setting value; use a single line.")
    # Leading/trailing whitespace is never interpreted by this editor.
    value=value.strip()
    kind=FIELDS[key][1]
    if key.startswith("COMMUNITY_") and key.endswith("_PROBE"):community.path_value(value)
    if key.startswith("COMMUNITY_") and key.endswith("_METRIC") and value:
        import re
        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,7}",value):raise ValueError("Use a dotted JSON number path.")
    if kind=="boolean" and value not in ("yes","no"):raise ValueError("Choose yes or no.")
    if kind in ("url","secret-url") and value:
        try:
            u=urllib.parse.urlsplit(value)
            port=u.port
            if u.scheme not in ("http","https") or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment or any(x.isspace() for x in value) or "\\" in value:
                raise ValueError()
        except ValueError:raise ValueError("Enter an HTTP(S) URL without embedded credentials, query or fragment.") from None
        if kind=="url" and not key.endswith("_METRICS_URL"):value=value.rstrip("/")
    return value

def read_values(c):
    v={"TDARR_URL":c.tdarr,"TDARR_API_KEY":c.tdarr_key,"TDARR_NODE_NAME":c.node,"TDARR_FLEET_VIEW":"yes" if c.tdarr_fleet else "no","TDARR_PRO_CONTEXT":"yes" if c.tdarr_pro else "no",
       "SABNZBD_URL":c.sab[0],"SABNZBD_API_KEY":c.sab[1],"PLEX_URL":c.plex[0],"PLEX_TOKEN":c.plex[1],
       "APPRISE_NOTIFY_URL":c.apprise_notify_url,"APPRISE_USERNAME":c.apprise_user,"APPRISE_PASSWORD":c.apprise_password}
    v.update(c.notify_values)
    for n,values in c.community.items():
        for k,value in zip(("URL","TOKEN","PROBE","METRIC"),values):v[community.key(n,k)]=value
    for n,(url,key) in {**c.ops_arr,**c.ops_apps}.items():
        v[n.upper()+"_URL"]=url
        if n.upper()+"_API_KEY" in FIELDS:v[n.upper()+"_API_KEY"]=key
    for n,p in (("plex_host","PLEX_HOST"),("rackstation_host","RACKSTATION")):
        for key,value in zip(("METRICS_URL","NET_IFACE","MOUNTPOINT","DISK_DEVICE"),c.remote_hosts[n]):v[p+"_"+key]=value
    return v

def apply(c,v):
    c=copy.copy(c)
    c.tdarr,c.tdarr_key,c.node=v["TDARR_URL"],v["TDARR_API_KEY"],v["TDARR_NODE_NAME"]
    c.tdarr_fleet=v["TDARR_FLEET_VIEW"]=="yes";c.tdarr_pro=v["TDARR_PRO_CONTEXT"]=="yes"
    c.arr={n:(v[n.upper()+"_URL"],v[n.upper()+"_API_KEY"]) for n in ("sonarr","radarr")}
    c.ops_arr={**c.arr,"lidarr":(v["LIDARR_URL"],v["LIDARR_API_KEY"])}
    c.sab=(v["SABNZBD_URL"],v["SABNZBD_API_KEY"]);c.plex=(v["PLEX_URL"],v["PLEX_TOKEN"])
    c.ops_apps={n:(v[n.upper()+"_URL"],v.get(n.upper()+"_API_KEY","")) for n in c.ops_apps}
    c.remote_hosts={n:tuple(v[p+"_"+k] for k in ("METRICS_URL","NET_IFACE","MOUNTPOINT","DISK_DEVICE")) for n,p in (("plex_host","PLEX_HOST"),("rackstation_host","RACKSTATION"))}
    c.notify_values={k:v[k] for k in notifications.FIELDS}
    c.community={n:tuple(v[community.key(n,k)] for k in ("URL","TOKEN","PROBE","METRIC")) for n in community.CATALOG}
    c.apprise_notify_url,c.apprise_user,c.apprise_password=v["APPRISE_NOTIFY_URL"],v["APPRISE_USERNAME"],v["APPRISE_PASSWORD"]
    return c

def editable(c):
    return c.mode=="monitor" and c.ops_mode=="review" and not c.verified and not c.increase and not any(c.ops_verified.values()) and not any(c.extra_verified.values()) and not getattr(c,"fleet_verified",False)

class IntegrationSettings:
    def __init__(self,c,store=None):
        self.base=c
        self.baseline=read_values(c)
        self.store=store or vault.Vault(c.state_dir,getattr(c,"vault_key_dir",None))
        self.path=self.store.path
        self.lock=threading.RLock()
        self.revision=secrets.token_urlsafe(18)
        self.overrides=self.load()
        self.values={**self.baseline,**self.overrides}
        self.register_secrets(self.values)
    @staticmethod
    def register_secrets(values):
        vault.register(v for k,v in values.items() if FIELDS[k][1].startswith("secret"))
    def load(self):
        out=self.store.read()["integrations"]
        if any(k not in FIELDS for k in out):raise vault.VaultError("Unknown credential field in vault.")
        return {k:validated(k,v) for k,v in out.items()}
    def config(self):
        with self.lock:return apply(self.base,self.values)
    def view(self):
        with self.lock:
            cards=[]
            for name,(label,group,fields) in SERVICES.items():
                fs=[]
                for k,l,kind in fields:
                    v=self.values[k]
                    fs.append({"key":k,"label":l,"kind":kind,"value":"" if kind.startswith("secret") else v,"configured":bool(v),"override":k in self.overrides,**({"default_port":DEFAULT_PORTS.get(k),"default_path":"/metrics" if k.endswith("_METRICS_URL") else ""} if kind=="url" else {})})
                cards.append({**(community.metadata(name) if name in community.CATALOG else {}),"id":name,"label":label,"group":group,"fields":fs,"configured":bool(self.values[fields[0][0]]),"overridden":any(k in self.overrides for k,_,_ in fields),"http_credentials":any(kind.startswith("secret") and self.values[k] for k,_,kind in fields) and any(kind in ("url","secret-url") and self.values[k].startswith("http://") for k,_,kind in fields)})
            return {"revision":self.revision,"editable":editable(self.base),"services":cards}
    def draft(self,body):
        if not editable(self.base):raise ValueError("Disable control and all verified write scopes in the bootstrap .env before editing integrations.")
        if not isinstance(body,dict) or body.get("revision")!=self.revision:raise ValueError("Settings changed. Reload the editor and try again.")
        name=body.get("service")
        if not isinstance(name,str) or name not in SERVICES:raise ValueError("Unknown integration.")
        keys={k:kind for k,_,kind in SERVICES[name][2]}
        changes=body.get("values")
        if not isinstance(changes,dict) or any(k not in keys for k in changes):raise ValueError("Unknown integration field.")
        new=dict(self.values)
        for k,v in changes.items():new[k]=normalize_address(k,v,self.values[k]) if keys[k]=="url" else validated(k,v)
        # A changed credential destination never silently receives an existing stored secret.
        urls=[k for k,kind in keys.items() if kind in ("url","secret-url")]
        if any(new[k]!=self.values[k] for k in urls):
            for k,kind in keys.items():
                if kind=="secret" and self.values[k] and k not in changes:raise ValueError("The URL changed. Re-enter or explicitly clear the existing credentials.")
        # Preserve complete groups: URL blank intentionally disables a service, not a stale credential.
        first=SERVICES[name][2][0][0]
        if keys[first] in ("url","secret-url") and not new[first] and any(new[k] for k,kind in keys.items() if kind=="secret"):
            raise ValueError("Clear the saved credentials to disconnect this URL.")
        self.register_secrets(new)
        return name,new
    def persist(self,new):
        overrides={k:v for k,v in new.items() if v!=self.baseline[k]}
        self.store.update("integrations",self.overrides,overrides)
        self.overrides=overrides;self.values=new;self.revision=secrets.token_urlsafe(18)
        self.register_secrets(new)
        return apply(self.base,self.values)
