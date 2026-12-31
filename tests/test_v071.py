import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
import companion as m
import vault
from test_companion import config,data

class ScheduleEvaluationTests(unittest.TestCase):
    def test_save_and_force_while_poll_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=m.App(config(STATE_DIR=tmp))
            entered=threading.Event();release=threading.Event()
            def long_poll():
                entered.set()
                if not release.wait(3):raise RuntimeError("Test poll timeout")
            with patch.object(app,"_poll",side_effect=long_poll):
                th=threading.Thread(target=app.poll);th.start()
                try:
                    self.assertTrue(entered.wait(1))
                    self.assertTrue(app.poll_lock.locked())
                    self.assertTrue(app.evaluation_view()["running"])
                    view=app.schedule.view(4);view["config"]["rules"][0]["workers"]=3
                    code,result=app.edit_schedule({"config":view["config"],"revision":view["revision"],"confirm":True})
                    self.assertEqual(code,200);self.assertTrue(result["evaluation"]["queued"])
                    self.assertTrue(app.schedule.path.exists());self.assertTrue(app.wake.is_set())
                    code,result=app.request_schedule_apply({"confirm":True})
                    self.assertEqual(code,200);self.assertTrue(result["evaluation"]["queued"])
                    self.assertEqual(result["evaluation"]["requested"],1)
                    self.assertEqual(app.schedule.view(4)["config"]["rules"][0]["workers"],3)
                finally:release.set();th.join(3)
            self.assertTrue(app.wake.is_set())
            with patch.object(app,"_poll"):
                app.poll()
            v=app.evaluation_view()
            self.assertFalse(v["queued"]);self.assertFalse(v["running"]);self.assertEqual(v["finished"],1)
            self.assertIsNotNone(v["last_finished_at"]);self.assertEqual(v["last_result"],"completed")
            self.assertFalse(app.wake.is_set())
    def test_save_waits_for_active_control_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=m.App(config(STATE_DIR=tmp));view=app.schedule.view(4)
            view["config"]["rules"][0]["workers"]=3;result=[]
            body={"config":view["config"],"revision":view["revision"],"confirm":True}
            app.schedule_control_lock.acquire()
            th=threading.Thread(target=lambda:result.append(app.edit_schedule(body)));th.start()
            try:
                time.sleep(.05);self.assertFalse(app.schedule.path.exists());self.assertTrue(th.is_alive())
            finally:app.schedule_control_lock.release();th.join(2)
            self.assertEqual(result[0][0],200)
            self.assertEqual(app.edit_schedule(body)[0],400)
    def test_failed_poll_reports_status_and_keeps_queued_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=m.App(config(STATE_DIR=tmp))
            def fail():
                app.queue_evaluation();raise ValueError("Simulated failure")
            with patch.object(app,"_poll",side_effect=fail):
                with self.assertRaises(ValueError):app.poll()
            self.assertEqual(app.evaluation_view()["last_result"],"failed")
            self.assertTrue(app.evaluation_view()["queued"]);self.assertTrue(app.wake.is_set())

class ExternalAPITests(unittest.TestCase):
    token="test_api_token_"+("a"*40)
    alternate="test_api_token_"+("b"*40)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.app=m.App(config(STATE_DIR=self.tmp.name,EXTERNAL_API_TOKEN=self.token))
        t,s=data();s["tdarr"]["private_key"]="never-return-secret";s["tdarr"]["node_id"]="never-return-node";s["sonarr"]["title"]="never-return-title"
        rec=m.recommendation(self.app.c,t,s,self.app.schedule.status(4))
        self.app.snapshot={"state":"ok","version":m.VERSION,"timestamp":time.time(),"telemetry":t,"services":s,"recommendation":rec}
        self.app.ops.snapshot={"state":"ok","timestamp":time.time(),"mode":"review","queue_count":2,"candidate_count":1,"queues":[{"title":"never-return-queue"}],"candidates":[{"id":"never-return-action"}],"warnings":[{"message":"never-return-warning"}],"services":{}}
        server=ThreadingHTTPServer(("127.0.0.1",0),m.Handler);server.app=self.app
        th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
        self.addCleanup(lambda:(server.shutdown(),server.server_close(),th.join()))
        self.base="http://127.0.0.1:"+str(server.server_port)
    def call(self,path,headers=None,method="GET"):
        try:r=urllib.request.urlopen(urllib.request.Request(self.base+path,headers=headers or {},method=method),timeout=3)
        except urllib.error.HTTPError as e:r=e
        with r:return r.code,json.load(r)
    def test_read_scope_and_secrets(self):
        h={"Authorization":"Bearer "+self.token}
        self.assertEqual(self.call("/api/v1/status")[0],401)
        self.assertEqual(self.call("/api/v1/status?token="+self.token)[0],401)
        for route in ("status","telemetry","services","automation","history?range=1h"):
            code,result=self.call("/api/v1/"+route,h)
            self.assertEqual(code,200)
            self.assertNotIn("never-return-",json.dumps(result));self.assertNotIn(self.token,json.dumps(result))
        code,result=self.call("/api/v1/status",{"X-API-Key":self.token})
        self.assertEqual(code,200);self.assertTrue(result["snapshot"]["fresh"])
        self.assertEqual(result["telemetry"]["cpu_percent"],93)
        self.assertEqual(result["automation"]["workers"]["transcodecpu"]["current"],4)
        self.assertEqual(self.call("/api/v1/status",h,"POST")[0],405)
        self.assertEqual(self.call("/api/settings/integrations",h)[0],401)
        self.assertEqual(self.call("/api/settings/tdarr-schedule/save",h,"POST")[0],401)
        self.assertEqual(self.call("/api/security",h)[0],401)
        self.assertEqual(self.call("/api/v1/history?range=42d",h)[0],400)
        self.assertEqual(self.call("/api/v1/unknown",h)[0],404)
    def test_api_freshness_and_rate_limit(self):
        h={"Authorization":"Bearer "+self.token}
        self.app.snapshot["timestamp"]=time.time()-600
        _,out=self.call("/api/v1/status",h)
        self.assertFalse(out["snapshot"]["fresh"]);self.assertIsNone(out["automation"]["workers"]["transcodecpu"]["target"])
        with self.app.external_api_lock:self.app.external_api_calls=[time.monotonic()]*120
        self.assertEqual(self.call("/api/v1/status",h)[0],429)
    def test_api_token_rotation_and_disable(self):
        self.assertEqual(self.app.security_action({"confirm":True,"password":self.app.c.password,"token":self.alternate},"api-token")[0],403)
        self.app.vault.create({**vault.blank(),"bootstrap":{"UI_PASSWORD":self.app.c.password,"EXTERNAL_API_TOKEN":self.token}})
        self.app.c.secure_cookie=True
        self.assertEqual(self.app.security_action({"confirm":True,"password":"bad","token":self.alternate},"api-token")[0],403)
        self.assertEqual(self.app.security_action({"confirm":True,"password":self.app.c.password,"token":self.alternate},"api-token")[0],200)
        self.assertEqual(self.call("/api/v1/status",{"X-API-Key":self.token})[0],401)
        self.assertEqual(self.call("/api/v1/status",{"X-API-Key":self.alternate})[0],200)
        self.assertNotIn(self.alternate,self.app.vault.path.read_text())
        self.assertEqual(self.app.security_action({"confirm":True,"password":self.app.c.password},"api-disable")[0],200)
        self.assertEqual(self.call("/api/v1/status",{"X-API-Key":self.alternate})[0],404)

if __name__=="__main__":unittest.main()
