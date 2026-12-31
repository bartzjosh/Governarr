import json, tempfile, time, unittest, threading, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from unittest.mock import patch
import companion as c, identity, control_access, community, automation, vault
from test_companion import config

class NewFeatures(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.app=c.App(config(STATE_DIR=self.tmp.name,TDARR_URL="http://tdarr:8266",TDARR_API_KEY="tdarr-test-key",SONARR_URL="http://sonarr:8989",SONARR_API_KEY="sonarr-test-key"))
        self.cfg=self.app.c
    def test_catalog(self):
        self.assertEqual(len(community.CATALOG),50)
        self.assertEqual(sum(v["adapter"]!="http" for v in community.CATALOG.values()),18)
        self.assertIn("community.docker.state",automation.METRICS)
        self.assertEqual(community.parse_native("docker",[{"State":"running","Status":"Up","Names":["private"]}])["running"],1)
        with self.assertRaises(ValueError):community.parse_native("docker",{"bad":True})
        with self.assertRaises(ValueError):community.path_value("//other-server/")
    def test_control_verify_and_revoke(self):
        payload={"confirm":True,"password":self.cfg.password}
        t={"state":"ok","matched":True,"node_id":"id","node":"Node","limit":4,"paused":False}
        self.assertEqual(self.app.access_action(dict(payload,mode="auto",increase=True),"mode")[0],400)
        with patch.object(c,"tdarr_snapshot",return_value=t),patch.object(self.app,"worker_step") as step:
            code,probe=self.app.access_action({"kind":"transcodecpu"},"probe")
            self.assertEqual(code,200);step.assert_not_called()
            verify={**payload,**probe}
            self.assertEqual(self.app.access_action(dict(verify,current=3,desired=2),"verify")[0],400)
            step.assert_not_called()
            self.assertEqual(self.app.access_action(verify,"verify")[0],200)
            step.assert_called_once_with("id",4,3,"transcodecpu")
        self.assertEqual(self.app.access.td_mode(self.app.c),"manual")
        self.assertFalse(self.app.c.verified)
        self.assertEqual(self.app.request_schedule_apply({"confirm":True,"kind":"healthcheckcpu"})[0],200)
        self.assertEqual(self.app.manual_apply["kind"],"healthcheckcpu")
        self.assertEqual(self.app.access_action(dict(payload,mode="auto",increase=True),"mode")[0],200)
        self.assertTrue(self.app.c.verified and self.app.c.increase)
        self.assertFalse(self.app.access.node_matches(self.app.c,"changed"))
        self.assertEqual(self.app.access_action({"confirm":True},"revoke-all")[0],200)
        self.assertFalse(self.app.c.verified)
        self.assertEqual(control_access.Access(self.cfg.state_dir).td_mode(self.app.c),"read")
    def test_maintenance_scopes(self):
        access=self.app.access
        access.maintenance(self.cfg,"sonarr","arr_remove_failed","manual")
        self.assertTrue(access.allowed(self.cfg,"sonarr","arr_remove_failed"))
        self.assertFalse(access.allowed(self.cfg,"sonarr","arr_remove_failed",True))
        with self.assertRaises(ValueError):access.maintenance(self.cfg,"sabnzbd","sab_clear_warnings","auto")
        access.maintenance(self.cfg,"sabnzbd","sab_clear_warnings","manual")
        access.maintenance_verified(self.cfg,"sabnzbd","sab_clear_warnings")
        access.maintenance(self.cfg,"sabnzbd","sab_clear_warnings","auto")
        self.assertTrue(access.allowed(self.cfg,"sabnzbd","sab_clear_warnings",True))
        self.assertFalse(access.allowed(self.cfg,"sabnzbd","sab_archive_completed",True))
    def test_roles_and_scoped_keys(self):
        i=self.app.identity
        i.user({"action":"save","name":"jane","role":"viewer","enabled":True,"password":"Viewer-pass-123"},"admin")
        self.assertEqual(i.authenticate("JANE","Viewer-pass-123","admin","owner-password")["role"],"viewer")
        self.assertIsNone(i.authenticate("jane","incorrect","admin","owner-password"))
        self.assertEqual(i.authenticate("admin","café password","admin","café password")["role"],"owner")
        tok=i.api_key({"action":"add","name":"metrics","scopes":["telemetry"],"days":7})
        self.assertTrue(i.api_match(tok,"telemetry"));self.assertFalse(i.api_match(tok,"status"));self.assertFalse(i.api_match(tok,"automation"))
        self.assertNotIn(tok,json.dumps(i.data()))
        self.assertNotIn("Viewer-pass-123",json.dumps(i.data()))
        self.assertEqual(self.app.external_api_auth("Bearer "+tok,"","telemetry"),200)
        self.assertEqual(self.app.external_api_auth("Bearer "+tok,"","history"),401)
        kid=i.view()["keys"][0]["id"];i.api_key({"action":"remove","id":kid})
        self.assertFalse(i.api_match(tok,"telemetry"))
        session=self.app.sessions.issue("jane","viewer",True)
        self.assertGreater(self.app.sessions.lookup(session)["expires"]-time.monotonic(),6*86400)
        self.app.sessions.revoke_user("JANE");self.assertIsNone(self.app.sessions.lookup(session))
    def test_email_enrollment_and_one_time_reset(self):
        i=self.app.identity
        with patch.object(i,"send") as send:
            i.mail_begin({"address":"admin@example.net","sender":"admin@example.net","host":"smtp.example.net","port":587,"tls":"starttls","username":"admin@example.net","smtp_password":"mail-secret"})
            code=send.call_args.args[2].split()[-1]
        self.assertIsNone(i.view()["mail"])
        i.mail_confirm(code);self.assertTrue(i.view()["mail"]["verified"])
        self.assertNotIn("mail-secret",json.dumps(i.view()))
        with patch.object(i,"send") as send,patch.object(identity.threading,"Thread") as thread:
            thread.side_effect=lambda target,daemon: type("Run",(),{"start":lambda self:target()})()
            i.request_reset("admin@example.net")
            code=send.call_args.args[2].split()[-1]
        i.reset_password(code,"New-password-123")
        self.assertEqual(self.app.vault.read()["bootstrap"]["UI_PASSWORD"],"New-password-123")
        with self.assertRaises(ValueError):i.reset_password(code,"Another-password-123")
    def test_plex_link_and_single_use(self):
        i=self.app.identity
        with patch.object(i,"plex_request",side_effect=[{"id":5,"username":"Owner"},{"id":123,"code":"ABCD1234"},{"authToken":"temp-token"},{"id":5}]):
            i.plex_link("configured-token");nonce=i.plex_start(True)
            state,link=i.plex_page(nonce)
            self.assertTrue(link.startswith("https://app.plex.tv/auth"))
            self.assertTrue(i.plex_finish(nonce,state["csrf"]))
            with self.assertRaises(ValueError):i.plex_finish(nonce,state["csrf"])
        self.assertNotIn("temp-token",json.dumps(i.data()))
    def test_http_permission_boundary(self):
        i=self.app.identity
        i.user({"action":"save","name":"reader","role":"viewer","enabled":True,"password":"Reader-pass-123"},self.cfg.user)
        token=self.app.sessions.issue("reader","viewer");csrf=self.app.sessions.lookup(token)["csrf"]
        key=i.api_key({"action":"add","name":"infra","scopes":["infrastructure"],"days":30})
        server=ThreadingHTTPServer(("127.0.0.1",0),c.Handler);server.app=self.app
        th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
        self.addCleanup(lambda:(server.shutdown(),server.server_close(),th.join()))
        base="http://127.0.0.1:"+str(server.server_port)
        def call(path,headers,body=None):
            try:r=urllib.request.urlopen(urllib.request.Request(base+path,headers=headers,data=body),timeout=4)
            except urllib.error.HTTPError as e:r=e
            with r:return r.code
        h={"Cookie":"mc_session="+token,"Origin":base,"X-CSRF-Token":csrf,"Content-Type":"application/json"}
        self.assertEqual(call("/api/session",h),200)
        self.assertEqual(call("/api/settings/integrations",h),403)
        self.assertEqual(call("/api/identity",h),403)
        self.assertEqual(call("/api/access/verify",h,b"{}"),403)
        self.assertEqual(call("/api/access/batch",h,b"{}"),403)
        self.assertEqual(call("/api/settings/tdarr-schedule/apply",h,b'{"confirm":true}'),403)
        api={"Authorization":"Bearer "+key}
        self.assertEqual(call("/api/v1/infrastructure",api),200)
        self.assertEqual(call("/api/v1/telemetry",api),401)
        self.assertEqual(call("/api/v1/infrastructure",api,b"{}"),405)
        self.assertEqual(call("/api/settings/integrations",api),401)

if __name__=="__main__":unittest.main()
