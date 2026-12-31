import json
import http.cookiejar
import re
import threading
import urllib.request
import urllib.parse
import urllib.error
from http.server import ThreadingHTTPServer
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import companion as m
import settings
from test_companion import config

class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c=config(SONARR_URL="http://sonarr:8989",SONARR_API_KEY="private-sonarr",APPRISE_NOTIFY_URL="http://apprise:8000/notify/secret")
        self.c.state_dir=Path(self.tmp.name)
        self.app=m.App(self.c)
    def draft(self,name,values):
        return {"revision":self.app.settings.revision,"service":name,"values":values,"confirm":True}
    def test_save_and_reload_no_secret_exposure(self):
        body=self.draft("lidarr",{"LIDARR_URL":"http://lidarr:8686","LIDARR_API_KEY":"abc=secret#literal"})
        code,res=self.app.edit_integration(body)
        self.assertEqual(code,200);self.assertTrue(res["ok"])
        self.assertNotIn("abc=secret#literal",json.dumps(res))
        self.assertNotIn("private-sonarr",json.dumps(res))
        self.assertNotIn("/notify/secret",json.dumps(res))
        path=self.c.state_dir/"credentials.vault"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
        self.assertEqual(self.app.c.ops_arr["lidarr"],("http://lidarr:8686","abc=secret#literal"))
        self.assertEqual(m.App(self.c).c.ops_arr["lidarr"],self.app.c.ops_arr["lidarr"])
    def test_no_bootstrap_write_or_unknown_keys(self):
        for fields in ({"CONTROL_MODE":"auto"},{"LIDARR_URL":"http://host\nCONTROL_MODE=auto"},{"LIDARR_API_KEY":"a\u2028CONTROL_MODE=auto"},{"LIDARR_URL":"http://user:pass@host"},{"LIDARR_URL":"http://host?apikey=bad"}):
            self.assertEqual(self.app.edit_integration(self.draft("lidarr",fields))[0],400)
        self.assertFalse(self.app.settings.path.exists())
    def test_host_change_requires_secret(self):
        self.assertEqual(self.app.edit_integration(self.draft("sonarr",{"SONARR_URL":"http://other:8989"}))[0],400)
        self.assertEqual(self.app.edit_integration(self.draft("sonarr",{"SONARR_URL":"http://other:8989","SONARR_API_KEY":"new"}))[0],200)
        self.assertEqual(self.app.c.arr["sonarr"],("http://other:8989","new"))
    def test_secret_blank_only_when_explicit(self):
        self.assertEqual(self.app.edit_integration(self.draft("sonarr",{"SONARR_URL":"http://sonarr:8989"}))[0],200)
        self.assertEqual(self.app.c.arr["sonarr"][1],"private-sonarr")
        self.assertEqual(self.app.edit_integration(self.draft("sonarr",{"SONARR_URL":"","SONARR_API_KEY":""}))[0],200)
        self.assertEqual(self.app.c.arr["sonarr"],("",""))
        self.assertEqual(m.App(self.c).c.arr["sonarr"],("",""))
    def test_stale_revision_and_busy_lock(self):
        payload=self.draft("lidarr",{"LIDARR_URL":"http://lidarr:8686"})
        self.app.poll_lock.acquire()
        try:self.assertEqual(self.app.edit_integration(payload)[0],409)
        finally:self.app.poll_lock.release()
        self.assertEqual(self.app.edit_integration(payload)[0],200)
        self.assertEqual(self.app.edit_integration(payload)[0],400)
    def test_verified_scope_locks_editor(self):
        self.c.ops_verified["lidarr"]=True
        self.assertFalse(self.app.settings.view()["editable"])
        self.assertEqual(self.app.edit_integration(self.draft("lidarr",{"LIDARR_URL":"http://lidarr:8686"}))[0],400)
    def test_connection_test_read_only(self):
        with patch.object(m.operations,"fetch_arr_queue",return_value={"total":2}) as mock:
            code,result=self.app.edit_integration(self.draft("lidarr",{"LIDARR_URL":"http://lidarr:8686","LIDARR_API_KEY":"temp"}),test=True)
            self.assertEqual(code,200);self.assertTrue(result["ok"]);mock.assert_called_once()
        self.assertFalse(self.app.settings.path.exists())
    def test_http_settings_requires_session_and_csrf(self):
        server=ThreadingHTTPServer(("127.0.0.1",0),m.Handler);server.app=self.app
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(lambda:(server.shutdown(),server.server_close(),thread.join()))
        base="http://127.0.0.1:"+str(server.server_port)
        jar=http.cookiejar.CookieJar()
        client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        with self.assertRaises(urllib.error.HTTPError) as e:client.open(base+"/api/settings/integrations")
        self.assertEqual(e.exception.code,401)
        page=client.open(base+"/login").read().decode()
        nonce=re.search(r'name="csrf" value="([^"]+)"',page)[1]
        form=urllib.parse.urlencode({"csrf":nonce,"username":self.c.user,"password":self.c.password}).encode()
        page=client.open(urllib.request.Request(base+"/login",data=form,headers={"Origin":base})).read().decode()
        token=re.search(r'name="csrf" value="([^"]+)"',page)[1]
        resp=json.load(client.open(base+"/api/settings/integrations"))
        self.assertNotIn("private-sonarr",json.dumps(resp))
        payload=self.draft("lidarr",{"LIDARR_URL":"http://lidarr:8686","LIDARR_API_KEY":"secret-local"})
        def post(csrf,origin=base):
            return client.open(urllib.request.Request(base+"/api/settings/save",data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","Origin":origin,"X-CSRF-Token":csrf}))
        with self.assertRaises(urllib.error.HTTPError) as e:post("wrong")
        self.assertEqual(e.exception.code,403)
        with self.assertRaises(urllib.error.HTTPError) as e:post(token,"http://evil.invalid")
        self.assertEqual(e.exception.code,403)
        self.assertFalse(self.app.settings.path.exists())
        result=json.load(post(token));self.assertTrue(result["ok"]);self.assertNotIn("secret-local",json.dumps(result))
    def test_manual_file_change_conflict(self):
        self.app.settings.path.write_text("LIDARR_URL=http://manual:8686\n")
        self.assertEqual(self.app.edit_integration(self.draft("lidarr",{"LIDARR_URL":"http://other:8686"}))[0],409)
        self.assertEqual(self.app.settings.path.read_text(),"LIDARR_URL=http://manual:8686\n")

if __name__=="__main__":unittest.main()
