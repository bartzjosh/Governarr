import http.cookiejar
import re
import sqlite3
import time
import urllib.parse
import json
import os
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from unittest.mock import patch
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import companion as m

def config(**kw):
    with patch.dict(os.environ,{'UI_PASSWORD':'A-test-password-123', **kw},clear=True):
        return m.Config()

def data():
    t={'cpu_percent':93,'iowait_percent':2,'network_percent':10,
       'mount':{'mounted':True},'nas':{'state':'ok','free_gb':1000,'latency_ms':20},
       'cache':{'state':'ok','free_gb':1000,'latency_ms':1}}
    s={'tdarr':{'state':'ok','matched':True,'node_id':'node1','limit':4,'paused':False},
       'sonarr':{'state':'ok','name':'Sonarr'},
       'radarr':{'state':'ok','name':'Radarr'},
       'sabnzbd':{'state':'ok','name':'SABnzbd','speed_mbps':0}}
    return t,s

class PolicyTests(unittest.TestCase):
    def test_busy_cpu_alone(self):
        t,s=data()
        for cpu in (93,99,100):
            t['cpu_percent']=cpu
            self.assertEqual(m.recommendation(config(),t,s)['target'],4)
    def test_import_and_download(self):
        t,s=data();s['sonarr']['importing']=1
        self.assertEqual(m.recommendation(config(),t,s)['target'],2)
        t['cpu_percent']=99
        self.assertEqual(m.recommendation(config(),t,s)['target'],1)
        t,s=data();s['sabnzbd']['speed_mbps']=200
        self.assertEqual(m.recommendation(config(),t,s)['target'],2)
    def test_congestion(self):
        t,s=data();t['network_percent']=78
        self.assertEqual(m.recommendation(config(),t,s)['target'],1)
        t,s=data();t['iowait_percent']=20
        self.assertEqual(m.recommendation(config(),t,s)['target'],1)
        t,s=data();t['nas']['latency_ms']=700
        self.assertEqual(m.recommendation(config(),t,s)['target'],1)
    def test_space_missing_and_unverified(self):
        t,s=data();t['cache']['free_gb']=20
        self.assertEqual(m.recommendation(config(),t,s)['target'],0)
        t['nas']={'state':'stale'}
        self.assertFalse(m.recommendation(config(),t,s)['ready'])
        t,s=data();s['radarr']['state']='error'
        self.assertFalse(m.recommendation(config(),t,s)['ready'])
        t,s=data();t['mount']={'mounted':False};t['nas']={'state':'mount missing or unknown'}
        rec=m.recommendation(config(),t,s)
        self.assertEqual(rec['target'],0);self.assertFalse(rec['ready'])
    def test_monitor(self):
        t,s=data();ctl=m.Controller(config());calls=[]
        for _ in range(4): ctl.observe(s['tdarr'],{'target':1,'ready':True},lambda *a:calls.append(a))
        self.assertEqual(calls,[])
    def test_single_step_manual_change(self):
        c=config(CONTROL_MODE='auto',TDARR_CONTROL_VERIFIED='yes');ctl=m.Controller(c)
        t,s=data();td=s['tdarr'];calls=[]
        def cb(*a): calls.append(a);return a[-1]
        for _ in range(3): ctl.observe(td,{'target':1,'ready':True},cb)
        self.assertEqual(calls,[('node1',4,3)])
        td['limit']=2
        self.assertIn('Manual',ctl.observe(td,{'target':1,'ready':True},cb))
        self.assertEqual(len(calls),1)
    def test_initial_cooldown_on_fresh_host(self):
        c=config(CONTROL_MODE='auto',TDARR_CONTROL_VERIFIED='yes');ctl=m.Controller(c)
        _,s=data();calls=[]
        def cb(*a):calls.append(a);return a[-1]
        with patch.object(m.time,'monotonic',return_value=1):
            for _ in range(c.confirmations):ctl.observe(s['tdarr'],{'target':1,'ready':True},cb)
            self.assertEqual(calls,[('node1',4,3)])
            s['tdarr']['limit']=3
            for _ in range(c.confirmations):ctl.observe(s['tdarr'],{'target':1,'ready':True},cb)
            self.assertEqual(len(calls),1)
    def test_pause_missing_manual_zero(self):
        c=config(CONTROL_MODE='auto',TDARR_CONTROL_VERIFIED='yes',ALLOW_AUTO_INCREASE='yes')
        for paused,limit,ready in [(True,4,True),(None,4,True),(False,0,True),(False,4,False)]:
            ctl=m.Controller(c);_,s=data();td=s['tdarr'];td.update(paused=paused,limit=limit)
            calls=[]
            for _ in range(4): ctl.observe(td,{'target':2,'ready':ready},lambda *a:calls.append(a))
            self.assertEqual(calls,[])
    def test_no_auto_increase_default(self):
        ctl=m.Controller(config(CONTROL_MODE='auto',TDARR_CONTROL_VERIFIED='yes'))
        _,s=data();td=s['tdarr'];td['limit']=2
        self.assertIn('increases disabled',ctl.observe(td,{'target':4,'ready':True},lambda *a: self.fail('write')))
    def test_failed_verification_latches(self):
        ctl=m.Controller(config(CONTROL_MODE='auto',TDARR_CONTROL_VERIFIED='yes'));_,s=data();calls=[]
        for _ in range(10): ctl.observe(s['tdarr'],{'target':1,'ready':True},lambda *a: calls.append(a))
        self.assertEqual(len(calls),1);self.assertIsNotNone(ctl.fault)

class ParserTests(unittest.TestCase):
    def test_node_records(self):
        self.assertEqual(m.node_records({'abc':{'nodeName':'tdarr-worker','workerLimits':{'transcodecpu':4}}})[0][0],'abc')
        self.assertEqual(m.node_records({'data':{'nodes':[{'_id':'hello','nodeName':'tdarr-worker'}]}})[0][0],'hello')
    def test_host_metrics(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'metrics';p.write_text('cpu  10 0 4 50 2 1 2 0 0 0\n')
            self.assertEqual(m.cpu_read(p),(69,50,2))
            p.write_text('eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n')
            self.assertEqual(m.net_read(p,'auto'),('eth0',(1000,2000)))
            p.write_text('13 11 0:1 / /mnt/remotes/NAS\\040Library rw - cifs //NAS/Library rw\n')
            self.assertEqual(m.mounted(p,'/mnt/remotes/NAS Library'),{'mounted':True,'fstype':'cifs'})

class HTTPTests(unittest.TestCase):
    def test_http_auth_and_readonly(self):
        with tempfile.TemporaryDirectory() as d:
            c=config(STATE_DIR=d,PROMETHEUS_TOKEN="test-scrape-token-not-secret"); app=m.App(c)
            server=ThreadingHTTPServer(('127.0.0.1',0),m.Handler);server.app=app
            th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
            base='http://127.0.0.1:'+str(server.server_port)
            jar=http.cookiejar.CookieJar();client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
            try:
                self.assertEqual(client.open(base+'/healthz').status,200)
                self.assertTrue(client.open(base+'/').url.endswith('/login'))
                with self.assertRaises(urllib.error.HTTPError) as e: client.open(base+'/api/snapshot')
                self.assertEqual(e.exception.code,401); self.assertIsNone(e.exception.headers.get('WWW-Authenticate'))
                with self.assertRaises(urllib.error.HTTPError) as e: client.open(base+'/api/settings/tdarr-schedule')
                self.assertEqual(e.exception.code,401)
                page=client.open(base+'/login').read().decode()
                nonce=re.search(r'name="csrf" value="([^"]+)"',page)[1]
                def post(path,fields,headers=None):
                    return client.open(urllib.request.Request(base+path,data=urllib.parse.urlencode(fields).encode(),headers=headers or {}))
                with self.assertRaises(urllib.error.HTTPError) as e: post('/login',{'csrf':nonce,'username':c.user,'password':'wrong'})
                self.assertEqual(e.exception.code,401)
                page=client.open(base+'/login').read().decode(); nonce=re.search(r'name="csrf" value="([^"]+)"',page)[1]
                with self.assertRaises(urllib.error.HTTPError) as e: post('/login',{'csrf':nonce,'username':c.user,'password':c.password},{'Origin':'http://evil.invalid'})
                self.assertEqual(e.exception.code,403)
                response=post('/login',{'csrf':nonce,'username':c.user,'password':c.password},{'Origin':base})
                self.assertTrue(response.url.endswith('/')); html=response.read().decode()
                self.assertIn('Governarr',html)
                session=[v for v in jar if v.name=='mc_session'][0]
                self.assertTrue(session.has_nonstandard_attr('HttpOnly'))
                self.assertEqual(session.get_nonstandard_attr('SameSite'),'Strict')
                self.assertEqual(json.load(client.open(base+'/api/snapshot'))['mode'],'monitor')
                self.assertEqual(json.load(client.open(base+'/api/events')),[])
                self.assertIn(b'ts,cpu,iowait',client.open(base+'/api/history.csv?range=1h').read())
                with self.assertRaises(urllib.error.HTTPError) as e: post('/api/snapshot',{'anything':'else'})
                self.assertEqual(e.exception.code,405)
                with self.assertRaises(urllib.error.HTTPError) as e: client.open(base+'/metrics')
                self.assertEqual(e.exception.code,401)
                metrics=client.open(urllib.request.Request(base+'/metrics',headers={'Authorization':'Bearer '+c.prometheus_token})).read()
                self.assertIn(b'media_companion_snapshot_fresh 0',metrics)
                logout=re.search(r'name="csrf" value="([^"]+)"',html)[1]
                schedule=json.load(client.open(base+'/api/settings/tdarr-schedule'))
                schedule['config']['rules'][0]['workers']=3
                body={'config':schedule['config'],'revision':schedule['revision'],'confirm':True}
                def schedule_post(path,csrf=None):
                    headers={'Origin':base,'Content-Type':'application/json'}
                    if csrf:headers['X-CSRF-Token']=csrf
                    return client.open(urllib.request.Request(base+'/api/settings/tdarr-schedule/'+path,data=json.dumps(body).encode(),headers=headers))
                with self.assertRaises(urllib.error.HTTPError) as e:schedule_post('save')
                self.assertEqual(e.exception.code,403)
                self.assertEqual(schedule_post('preview',logout).status,200)
                self.assertFalse(app.schedule.path.exists())
                self.assertEqual(schedule_post('save',logout).status,200)
                self.assertTrue(app.schedule.path.exists())
                self.assertEqual(app.c.mode,'monitor')
                with self.assertRaises(urllib.error.HTTPError) as e: post('/logout',{'csrf':'invalid'})
                self.assertEqual(e.exception.code,403)
                self.assertTrue(post('/logout',{'csrf':logout}).url.endswith('/login'))
                with self.assertRaises(urllib.error.HTTPError) as e: client.open(base+'/api/snapshot')
                self.assertEqual(e.exception.code,401)
            finally: server.shutdown();server.server_close();th.join()
    def test_tdarr_actuator_contract_mock(self):
        c=config(TDARR_URL='http://example.invalid',TDARR_API_KEY='test-key')
        _,s=data()
        before=dict(s['tdarr']);after=dict(before,limit=3)
        with patch.object(m,'tdarr_snapshot',side_effect=[before,after]),patch.object(m,'request_json') as req,patch.object(m.time,'sleep'):
            self.assertEqual(m.apply_limit(c,'node1',4,3),3)
            self.assertEqual(req.call_args.kwargs['body'],{'data':{'nodeID':'node1','process':'decrease','workerType':'transcodecpu'}})

class ExtendedTests(unittest.TestCase):
    def test_plex_no_policy_throttle(self):
        t,s=data(); s['plex']={'state':'ok','streams':12,'transcodes':5}
        self.assertEqual(m.recommendation(config(),t,s)['target'],4)
    def test_plex_xml_aggregate(self):
        c=config(PLEX_URL='http://plex.invalid:32400',PLEX_TOKEN='test-token')
        xml=b'<MediaContainer size="2"><Video title="Private"><Player local="1" state="playing"/><Session bandwidth="8000"/></Video><Video><Player local="0" state="paused"/><Session bandwidth="2000"/><TranscodeSession videoDecision="transcode"/></Video></MediaContainer>'
        with patch.object(m,'bounded_get',return_value=xml) as mock:
            v=m.plex_snapshot(c)
            self.assertEqual((v['streams'],v['transcodes'],v['local'],v['remote'],v['bandwidth_mbps']),(2,1,1,1,10))
            self.assertNotIn('Private',str(v))
            self.assertIn('X-Plex-Token',mock.call_args.args[2])
    def test_remote_exporter(self):
        c=config(PLEX_HOST_METRICS_URL='http://example.invalid/metrics',PLEX_HOST_NET_IFACE='eth0',PLEX_HOST_MOUNTPOINT='/data')
        sample=b'node_cpu_seconds_total{cpu="0",mode="idle"} 200\nnode_cpu_seconds_total{cpu="0",mode="user"} 200\nnode_memory_MemTotal_bytes 8000000000\nnode_memory_MemAvailable_bytes 5000000000\nnode_network_receive_bytes_total{device="eth0"} 1000\nnode_filesystem_avail_bytes{device="/dev/sda",mountpoint="/data"} 1500000000000\n'
        with patch.object(m,'bounded_get',return_value=sample):
            r=m.RemoteMetrics(c).poll('plex_host')
            self.assertEqual(r['state'],'ok');self.assertEqual(r['free_gb'],1500);self.assertEqual(r['memory_used_gb'],3)
    def test_history_migration_and_event(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'metrics.sqlite3';now=int(time.time())
            with sqlite3.connect(p) as db:
                db.execute('CREATE TABLE samples(ts INTEGER PRIMARY KEY,cpu REAL,iowait REAL,rx REAL,tx REAL,workers INTEGER,target INTEGER,cache REAL,sab REAL)')
                db.execute('INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)',(now-60,95,1,5,6,4,4,2000,0))
            store=m.Store(p);old=store.history('1h')
            self.assertEqual(old[0]['cpu'],95);self.assertIsNone(old[0]['nas'])
            with sqlite3.connect(p) as db:
                self.assertEqual(len(db.execute("PRAGMA table_info(samples)").fetchall()),9)
            t,s=data();t.update(rx_mbps=3,tx_mbps=2,memory_used_gb=15)
            rec=m.recommendation(config(),t,s)
            snap={'timestamp':now,'state':'ok','mode':'monitor','telemetry':t,'services':s,'recommendation':rec}
            store.add(snap)
            self.assertEqual(len(store.history('1h')),2);self.assertEqual(store.events()[0]['source'],'Governarr')
            s['sonarr']['importing']=1;snap['recommendation']=m.recommendation(config(),t,s);snap['timestamp']+=1;store.add(snap)
            self.assertTrue(any(e['source']=='Policy' for e in store.events()))
            output=m.prometheus_metrics(snap,20)
            self.assertIn('media_companion_cpu_busy_percent 93',output)
            self.assertIn('media_companion_tdarr_workers_recommended 2',output)
    def test_arr_health_details(self):
        c=config(SONARR_URL='http://example.invalid:8989',SONARR_API_KEY='mock')
        insight=m.ArrInsights(c)
        with patch.object(m,'request_json',side_effect=[[{'type':'warning'},{'type':'error'}],{'totalRecords':123},{'totalRecords':4}]):
            insight.collect('sonarr')
        got=insight.sample('sonarr')
        self.assertEqual((got['health_warnings'],got['health_errors'],got['wanted_missing'],got['cutoff_unmet']),(1,1,123,4))
        self.assertEqual(got['details_state'],'ok')
    def test_login_rate_limit_expiry(self):
        sess=m.Sessions()
        self.assertTrue(all(sess.attempt('local') for _ in range(5)))
        self.assertFalse(sess.attempt('local'))
        sess.reset_attempts('local');self.assertTrue(sess.attempt('local'))
        token=sess.issue();self.assertIsNotNone(sess.lookup(token));sess.revoke(token);self.assertIsNone(sess.lookup(token))
if __name__=='__main__': unittest.main()
