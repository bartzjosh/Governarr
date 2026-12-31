import copy,json,tempfile,time,unittest
from unittest.mock import patch
from pathlib import Path
import automation as a
import companion as c
from test_companion import config,data

def rule(name="Rule",cap=2):
    return {"id":a.ident(),"name":name,"enabled":True,"groups":[[{"metric":"host.cpu","op":"gte","value":90},{"metric":"sab.speed","op":"gt","value":10}],[{"metric":"nas.mounted","op":"eq","value":False}]],"actions":{"caps":{"transcodecpu":cap},"hold_maintenance":True,"notify":True,"severity":"warning"}}

class Rules(unittest.TestCase):
    def test_and_or_unknown_and_overrides(self):
        p=a.defaults();p["enabled"]=True;p["rules"]=[rule()];p=a.validate(p)
        r=p["rules"][0]
        self.assertEqual(a.rule_state(r,{"host.cpu":99,"sab.speed":12,"nas.mounted":True}),"matched")
        self.assertEqual(a.rule_state(r,{"host.cpu":5,"nas.mounted":False}),"matched")
        self.assertEqual(a.rule_state(r,{"host.cpu":99,"nas.mounted":True}),"unknown")
        self.assertEqual(a.rule_state(r,{"host.cpu":5,"nas.mounted":True}),"not matched")
        x=a.evaluate(p,{"host.cpu":99,"nas.mounted":True},{"transcodecpu":4},{"transcodecpu":3},{"transcodecpu":4}, {"started":0,"expires":100,"caps":{"transcodecpu":8}},now=30)
        self.assertEqual(x["targets"]["transcodecpu"],2);self.assertTrue(x["hold_maintenance"]);self.assertFalse(x["matched"])
        p["rules"]=[];p["active_profile"]="quiet"
        x=a.evaluate(p,{},{"transcodecpu":4},{"transcodecpu":3},{"transcodecpu":4})
        self.assertEqual(x["targets"]["transcodecpu"],1)
    def test_conflicts_and_invalid_config(self):
        p=a.defaults();p["rules"]=[rule("A",2),rule("B",1)]
        self.assertTrue(a.conflicts(a.validate(p)))
        p["rules"][0]["groups"][0][0]["value"]=float("nan")
        with self.assertRaises(ValueError):a.validate(p)
    def test_simulate_no_mutation(self):
        p=a.defaults();p["enabled"]=True;p["rules"]=[rule()]
        before=copy.deepcopy(p)
        result=a.simulate(p,[(1,{"nas.mounted":False},{"transcodecpu":4},{"transcodecpu":4},{"transcodecpu":4})])
        self.assertEqual(result["lower_counts"]["transcodecpu"],1);self.assertEqual(result["rules"][0]["matched"],1);self.assertEqual(before,p)
    def test_fleet_budget_and_missing_node(self):
        p=a.defaults();f=p["fleet"];f["enabled"]=True
        f["nodes"]=[{"name":"A","node_id":"1","weight":1,"caps":{"transcodecpu":4},"verified":[]},{"name":"B","node_id":"2","weight":2,"caps":{"transcodecpu":4},"verified":[]}]
        observed=[{"node_id":n["node_id"],"exact_name":n["name"],"paused":False,"limits":{"transcodecpu":2}} for n in f["nodes"]]
        plan=a.fleet_allocate(f,observed,{"transcodecpu":4})
        self.assertTrue(plan["ready"]);self.assertEqual(sum(r["targets"]["transcodecpu"] for r in plan["rows"]),4)
        self.assertFalse(a.fleet_allocate(f,observed[:1],{"transcodecpu":4})["ready"])
        self.assertFalse(a.fleet_allocate(f,observed+[dict(observed[0])],{"transcodecpu":4})["ready"])

class Persistence(unittest.TestCase):
    def test_pause_persists_and_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            e=a.Engine(d);e.set_pause(True)
            with e.mutation() as allowed:self.assertFalse(allowed)
            e=a.Engine(d);self.assertTrue(e.paused);e.set_pause(False)
            with e.mutation() as allowed:self.assertTrue(allowed)
            self.assertEqual(e.inflight,0)
    def test_override_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            e=a.Engine(d);e.set_override({"transcodecpu":1},5)
            self.assertIsNotNone(a.Engine(d).override);e.expire_override(time.time()+301)
            self.assertIsNone(e.override);self.assertTrue(any(x["type"]=="override_expired" for x in e.timeline()))
    def test_suspension_and_routes(self):
        with tempfile.TemporaryDirectory() as d:
            e=a.Engine(d);p=a.defaults();p["failure"]["suspend_after"]=2
            p["notifications"]={"enabled":True,"routes":[{"id":"route","name":"Route","enabled":True,"events":["worker_failed"],"providers":["discord"],"minimum":"warning","cooldown":60}]}
            e.save(p,e.revision); e.event("worker_failed","error","Tdarr","Readback unverified")
            r=e.pending_delivery();self.assertEqual(r["provider"],"discord");e.delivery_result(r["id"],"unverified")
            e.event("worker_failed","error","Tdarr","Readback unverified")
            self.assertIsNone(e.pending_delivery())
            e.failure(False);e.failure(False);self.assertTrue(e.blocked());self.assertTrue(a.Engine(d).suspended)
    def test_stale_save_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            e=a.Engine(d);revision=e.revision;e.save(e.policy,revision)
            with self.assertRaises(ValueError):e.save(e.policy,revision)
    def test_app_control_pause_and_force_monitor(self):
        with tempfile.TemporaryDirectory() as d:
            app=c.App(config(STATE_DIR=d))
            status,view=app.automation_action({"paused":True,"confirm":True},"pause");self.assertEqual(status,200);self.assertTrue(view["view"]["paused"])
            with patch.object(c,"apply_limit") as call:
                with self.assertRaises(ValueError):app.worker_step("node1",4,3)
                call.assert_not_called()
            code,result=app.request_schedule_apply({"confirm":True})
            self.assertEqual(code,200);self.assertIn("Monitor only",result["message"])
            self.assertFalse(app.ops.notify_test()["ok"])
    def test_readback_retries_only_reads(self):
        cfg=config();cfg.auto_readback_attempts=4;cfg.auto_retry_delay=1
        td={"state":"ok","node_id":"node1","limit":4,"paused":False}
        with patch.object(c,"tdarr_snapshot",side_effect=[td,{"state":"error"},dict(td,limit=3)]),patch.object(c,"request_json") as post,patch.object(c.time,"sleep"):
            self.assertEqual(c.apply_limit(cfg,"node1",4,3),3);self.assertEqual(post.call_count,1)

class AutomationHTTP(unittest.TestCase):
    def test_authenticated_ui_endpoints_and_inline_structure(self):
        import urllib.request,urllib.error,urllib.parse,http.cookiejar,re,threading
        from http.server import ThreadingHTTPServer
        with tempfile.TemporaryDirectory() as d:
            cfg=config(STATE_DIR=d);app=c.App(cfg)
            server=ThreadingHTTPServer(("127.0.0.1",0),c.Handler);server.app=app
            th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
            base=f"http://127.0.0.1:{server.server_port}"
            client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            try:
                with self.assertRaises(urllib.error.HTTPError) as err:client.open(base+"/api/automation")
                self.assertEqual(err.exception.code,401)
                page=client.open(base+"/login").read().decode();nonce=re.search(r'name="csrf" value="([^"]+)"',page)[1]
                html=client.open(urllib.request.Request(base+"/login",data=urllib.parse.urlencode({"csrf":nonce,"username":cfg.user,"password":cfg.password}).encode(),headers={"Origin":base})).read().decode()
                csrf=re.search(r'name="csrf" value="([^"]+)"',html)[1]
                def post(action,payload,token=csrf):
                    return json.load(client.open(urllib.request.Request(base+"/api/automation/"+action,data=json.dumps(payload).encode(),headers={"Origin":base,"Content-Type":"application/json","X-CSRF-Token":token})))
                view=json.load(client.open(base+"/api/automation"))
                self.assertEqual(view["verification"]["mode"],"monitor")
                self.assertEqual(client.open(base+"/automation.js").status,200)
                draft=view["policy"];draft["enabled"]=True;draft["rules"]=[rule()]
                body={"policy":draft,"revision":view["revision"],"confirm":True}
                with self.assertRaises(urllib.error.HTTPError) as err:post("save",body,"bad")
                self.assertEqual(err.exception.code,403)
                self.assertTrue(post("save",body)["ok"])
                self.assertTrue(post("simulate",{"policy":draft,"range":"1h"})["ok"])
                self.assertTrue(post("pause",{"paused":True,"confirm":True})["view"]["paused"])
                self.assertTrue(json.load(client.open(base+"/api/snapshot"))["automation_status"]["paused"])
                self.assertFalse(post("pause",{"paused":False,"confirm":True})["view"]["paused"])
                self.assertEqual(post("override",{"caps":{"transcodecpu":1},"duration":60,"confirm":True})["view"]["override"]["caps"]["transcodecpu"],1)
                self.assertIsNone(post("cancel-override",{"confirm":True})["view"]["override"])
                self.assertEqual(html.count('id="dashboard-designer"'),1)
                self.assertLess(html.index('id="dashboard-designer"'),html.index('id="preferences"'))
                self.assertEqual(html.count('id="recommendation-controls"'),1)
                self.assertLess(html.index('id="recommendation-controls"'),html.index('id="preferences"'))
                ids=re.findall(r'\bid="([^"]+)"',html)
                self.assertEqual(len(ids),len(set(ids)))
            finally:server.shutdown();server.server_close();th.join()
