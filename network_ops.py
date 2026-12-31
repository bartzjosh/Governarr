"""UniFi Network integration API, read-only bounded samples; never disable TLS verification."""
import concurrent.futures,json,re,ssl,time,urllib.request,urllib.parse
from platform_ops import number
UUID=re.compile(r"^[0-9a-fA-F-]{36}$")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):return None
def validate(data,old):
    if data.get("enabled") is False:return {}
    url=data.get("url","").strip().rstrip("/")
    if "://" not in url:url="https://"+url
    u=urllib.parse.urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.path or u.query or u.fragment:raise ValueError("Use an HTTPS UniFi console base address.")
    token=data.get("key","")
    if not token and old.get("url")==url:token=old.get("key","")
    if not isinstance(token,str) or not 8<=len(token)<=500:raise ValueError("Enter the UniFi Network API key.")
    ca=data.get("ca","")
    if not ca and old.get("url")==url:ca=old.get("ca","")
    if not isinstance(ca,str) or len(ca)>20000:raise ValueError("Invalid CA certificate.")
    if ca:ssl.create_default_context(cadata=ca)
    site=data.get("site","")
    if site and (not isinstance(site,str) or not UUID.fullmatch(site)):raise ValueError("Enter a site UUID or leave blank.")
    return {"url":url,"key":token,"ca":ca,"site":site}
def scan(cfg):
    context=ssl.create_default_context(cadata=cfg["ca"] or None);base=cfg["url"]+"/proxy/network/integration/v1"
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    def get(path):
        start=time.monotonic()
        req=urllib.request.Request(base+path,headers={"X-API-Key":cfg["key"],"Accept":"application/json"})
        with opener.open(req,timeout=6) as r:raw=r.read(1_000_001)
        if len(raw)>1_000_000:raise ValueError("Response exceeds limit.")
        return json.loads(raw),round((time.monotonic()-start)*1000,1)
    site_data,lat=get("/sites?limit=100")
    sites=[{"id":r["id"],"name":str(r.get("name","Site"))[:100]} for r in site_data.get("data",[]) if isinstance(r.get("id"),str) and UUID.fullmatch(r["id"])]
    site=cfg.get("site") or (sites[0]["id"] if len(sites)==1 else None)
    if not site:return {"state":"choose site","sites":sites,"timestamp":int(time.time())}
    if not any(x["id"]==site for x in sites):raise ValueError("Site unavailable.")
    data,lat=get("/sites/"+site+"/devices?limit=100")
    rows=[]
    for d in data.get("data",[])[:100]:
        if not isinstance(d.get("id"),str) or not UUID.fullmatch(d["id"]):continue
        rows.append({"id":d["id"],"name":str(d.get("name") or d.get("model") or "Device")[:100],"model":str(d.get("model",""))[:80],"state":str(d.get("state","UNKNOWN"))[:40],"firmware":str(d.get("firmwareVersion",""))[:80],"update":d.get("firmwareUpdatable") is True})
    def statistics(row):
        try:
            v,ms=get("/sites/"+site+"/devices/"+row["id"]+"/statistics/latest")
            row["latency_ms"]=ms
            for k,out in (("cpuUtilizationPct","cpu_percent"),("memoryUtilizationPct","memory_percent"),("uptimeSec","uptime_seconds")):
                if number(v.get(k)):row[out]=v[k]
            for k,out in (("rxRateBps","rx_mbps"),("txRateBps","tx_mbps")):
                n=v.get("uplink",{}).get(k)
                if number(n):row[out]=round(n*8/1e6,3)
        except Exception:row["statistics"]="unavailable"
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:list(ex.map(statistics,[r for r in rows if r["state"]=="ONLINE"][:12]))
    return {"state":"ok","timestamp":int(time.time()),"sites":sites,"site":site,"devices":rows,"latency_ms":lat,"total":data.get("totalCount",len(rows)),"sample_limit":100,"statistics_limit":12}
