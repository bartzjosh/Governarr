import copy
import json
import tempfile
import unittest
import stat
import re
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo
import companion as m
import settings
import operations
import worker_schedule as ws
from test_companion import config,data

def at(y,mo,d,h,mi=0,fold=0):
    return datetime(y,mo,d,h,mi,tzinfo=ZoneInfo("America/Chicago"),fold=fold).timestamp()

class ScheduleTests(unittest.TestCase):
    def setUp(self):self.plan=ws.Plan(ws.preset())
    def test_requested_preset_boundaries(self):
        for d in (28,29,30,31): # Monday through Thursday, Dec 2026
            for h,mi,n in ((0,59,2),(1,0,4),(5,59,4),(6,0,4),(17,59,4),(18,0,2),(23,59,2)):
                self.assertEqual(self.plan.status(4,at(2026,12,d,h,mi),False)["ceiling"],n)
        for d in (26,27):
            for h,mi,n in ((0,59,2),(1,0,4),(5,59,4),(6,0,2),(17,59,2),(23,59,2)):
                self.assertEqual(self.plan.status(4,at(2026,12,d,h,mi),False)["ceiling"],n)
    def test_next_window_and_priority(self):
        s=self.plan.status(4,at(2026,12,26,0,59))
        self.assertEqual(s["next"]["ceiling"],4)
        self.assertEqual(s["next"]["timestamp"],at(2026,12,26,1))
        self.assertEqual(self.plan.status(3,at(2026,12,26,2),False)["ceiling"],3)
        v=ws.preset();v["rules"].reverse()
        self.assertEqual(ws.Plan(v).status(4,at(2026,12,26,2),False)["ceiling"],2)
    def test_cross_week_all_day_and_disabled(self):
        v=ws.preset();v["rules"]=[{"name":"Sunday night","days":[6],"enabled":True,"start":"23:00","end":"02:30","all_day":False,"workers":1}]
        p=ws.Plan(v);self.assertEqual(p.status(4,at(2026,12,28,2,29),False)["ceiling"],1)
        self.assertEqual(p.status(4,at(2026,12,28,2,30),False)["ceiling"],4)
        v["enabled"]=False;self.assertEqual(ws.Plan(v).status(4,at(2026,12,28,1),False)["ceiling"],4)
    def test_dst(self):
        # Spring forward skips 02:00 but the overnight ceiling remains 4.
        self.assertEqual(self.plan.status(4,at(2027,3,14,3,1),False)["ceiling"],4)
        # Fall back repeats 01:30; both occurrences get the same ceiling.
        self.assertEqual(self.plan.status(4,at(2027,11,7,1,30,0),False)["ceiling"],4)
        self.assertEqual(self.plan.status(4,at(2027,11,7,1,30,1),False)["ceiling"],4)
    def test_schedule_never_overrides_actual_safeguards(self):
        t,s=data();c=config();sc=self.plan.status(4,at(2026,12,26,2),False)
        self.assertEqual(m.recommendation(c,t,s,sc)["target"],4)
        t["network_percent"]=99
        self.assertEqual(m.recommendation(c,t,s,sc)["target"],1)
        t["cache"]["free_gb"]=1
        self.assertEqual(m.recommendation(c,t,s,sc)["target"],0)
        t,s=data();sc=self.plan.status(4,at(2026,12,26,12),False)
        self.assertEqual(m.recommendation(c,t,s,sc)["target"],2)
        self.assertFalse(m.recommendation(c,t,s,{"error":"invalid"})["ready"])
    def test_validation_rejects_unsafe(self):
        for edits in ({"timezone":"../etc/passwd"},{"enabled":"yes"},{"fallback":9},{"rules":[{"days":[]}]}):
            with self.assertRaises(ValueError):ws.Plan({**ws.preset(),**edits})
        v=ws.preset();v["rules"][0]["workers"]=True
        with self.assertRaises(ValueError):ws.Plan(v)
    def test_persistence_revision_preview_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            c=config(STATE_DIR=tmp);app=m.App(c)
            original=app.schedule.view(c.max_workers)
            draft=copy.deepcopy(original["config"]);draft["rules"][0]["workers"]=3
            self.assertEqual(app.edit_schedule({"config":draft},preview=True)[0],200)
            self.assertFalse(app.schedule.path.exists())
            self.assertEqual(app.edit_schedule({"config":draft,"revision":original["revision"]})[0],400)
            body={"config":draft,"revision":original["revision"],"confirm":True}
            self.assertEqual(app.edit_schedule(body)[0],200)
            self.assertEqual(stat.S_IMODE(app.schedule.path.stat().st_mode),0o600)
            self.assertEqual(m.App(c).schedule.view(4)["config"],draft)
            self.assertEqual(app.edit_schedule(body)[0],400)
            self.assertEqual(app.c.mode,"monitor")
            self.assertFalse(app.c.verified)
    def test_malformed_existing_schedule_blocks_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,"tdarr-schedule.json").write_text("not JSON")
            store=ws.WorkerSchedule(tmp,"America/Chicago")
            self.assertTrue(store.status(4).get("error"))
            self.assertFalse(store.status(4)["enabled"])

class AddressAndNexrollTests(unittest.TestCase):
    def test_address_completion(self):
        f=settings.normalize_address
        self.assertEqual(f("TDARR_URL","192.168.50.190"),"http://192.168.50.190:8266")
        self.assertEqual(f("SONARR_URL","192.168.50.190"),"http://192.168.50.190:8989")
        self.assertEqual(f("SONARR_URL","http://tower"),"http://tower:8989")
        self.assertEqual(f("PLEX_HOST_METRICS_URL","http://192.168.50.190"),"http://192.168.50.190:9100/metrics")
        self.assertEqual(f("RADARR_URL","http://192.168.50.190:7878/settings/general?x=y#tab"),"http://192.168.50.190:7878")
        self.assertEqual(f("RADARR_URL","192.168.50.190:8081/movies"),"http://192.168.50.190:8081")
        self.assertEqual(f("SONARR_URL","https://media.example.test/sonarr"),"https://media.example.test/sonarr")
        self.assertEqual(f("SONARR_URL","http://192.168.50.190:80/"),"http://192.168.50.190:80")
        self.assertEqual(f("SONARR_URL","::1"),"http://[::1]:8989")
        self.assertEqual(f("PLEX_HOST_METRICS_URL","192.168.50.190"),"http://192.168.50.190:9100/metrics")
        self.assertEqual(f("PLEX_HOST_METRICS_URL","http://host:9101/special"),"http://host:9101/special")
        self.assertEqual(f("SONARR_URL","http://host:8989/sonarr","http://host:8989/sonarr"),"http://host:8989/sonarr")
        for bad in ("http://user:password@host:8989/path","https://host:99999","host\\evil","host\nCONTROL_MODE=auto"):
            with self.assertRaises(ValueError):f("SONARR_URL",bad)
    def test_nexroll_secret_and_normalized_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=m.App(config(STATE_DIR=tmp,NEXROLL_URL="http://nexroll:9393",NEXROLL_API_KEY="test-private-key"))
            p={"service":"nexroll","revision":app.settings.revision,"values":{"NEXROLL_URL":"nexroll"},"confirm":True}
            self.assertEqual(app.edit_integration(p)[0],200)
            self.assertNotIn("test-private-key",json.dumps(app.settings.view()))
            p["revision"]=app.settings.revision;p["values"]["NEXROLL_URL"]="other"
            self.assertEqual(app.edit_integration(p)[0],400)
    def test_nexroll_readonly_get(self):
        c=config(NEXROLL_URL="http://nexroll:9393",NEXROLL_API_KEY="test-private-key")
        responses=[{"version":"2.4"},[{},{}],{"schedules":[{}]},{"active_schedules":[{}]}]
        with patch.object(operations,"request",side_effect=responses) as req:
            out=operations.service_probes(c,"nexroll")
            self.assertTrue(out["auth_verified"])
            self.assertEqual(out["prerolls"],2)
            self.assertEqual(out["schedules"],1)
            for call in req.call_args_list:
                self.assertEqual(call.args[2],"test-private-key")
                self.assertTrue(call.args[1].startswith("/external/"))
                self.assertEqual(call.kwargs.get("method","GET"),"GET")
            self.assertNotIn("test-private-key",json.dumps(out))
    def test_agregarr_readonly_collection_counts(self):
        c=config(AGREGARR_URL="http://agregarr:7171",AGREGARR_API_KEY="test-private-key")
        with patch.object(operations,"request",return_value={"collectionConfigs":[{"isActive":True},{"isActive":False}]}) as req:
            out=operations.service_probes(c,"agregarr")
            self.assertTrue(out["auth_verified"])
            self.assertEqual(out["collections"],2)
            self.assertEqual(out["active_collections"],1)
            self.assertEqual(req.call_args.args[1],"/api/v1/collections")
            self.assertEqual(req.call_args.args[2],"test-private-key")
            self.assertNotIn("test-private-key",json.dumps(out))
if __name__=="__main__":unittest.main()
