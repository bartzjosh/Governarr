import hashlib,json,os,ssl,tempfile,threading,time,unittest,urllib.request,urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
import companion as c
import managed_tls as tls
from test_companion import config

class ManagedTLS(unittest.TestCase):
    def test_certificate_scope_and_trial_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            clock=[time.time()]
            m=tls.ManagedTLS(d,"192.168.50.190",8788,clock=lambda:clock[0])
            staged=m.prepare()["candidate"]
            self.assertEqual(hashlib.sha256(m.download("candidate")).hexdigest().upper(),staged["fingerprint"])
            self.assertFalse(any(p.name=="ca.key" for p in Path(d).rglob("*")))
            self.assertEqual(m._bundle(staged["id"])["key"].stat().st_mode&0o777,0o600)
            self.assertIsNone(m.resolve())
            with self.assertRaises(ValueError):m.activate("wrong",True)
            with self.assertRaises(ValueError):m.activate(staged["fingerprint"],False)
            m.activate(staged["fingerprint"],True);self.assertEqual(m.resolve(),staged["id"])
            clock[0]+=tls.TRIAL_SECONDS+1
            self.assertIsNone(m.resolve());self.assertEqual(m.view()["candidate"]["id"],staged["id"])
            self.assertIsNone(m.view()["deadline"])
    def test_renewal_and_confirmed_transport(self):
        with tempfile.TemporaryDirectory() as d:
            clock=[time.time()];m=tls.ManagedTLS(d,"192.168.50.190",8788,clock=lambda:clock[0])
            first=m.prepare()["candidate"];m.activate(first["fingerprint"],True)
            with self.assertRaises(ValueError):m.confirm("wrong-id")
            m.confirm(first["id"]);clock[0]+=tls.TRIAL_SECONDS+1
            self.assertEqual(m.resolve(),first["id"])
            renewed=m.prepare()["candidate"];self.assertNotEqual(first["fingerprint"],renewed["fingerprint"])
            m.activate(renewed["fingerprint"],True);clock[0]+=tls.TRIAL_SECONDS+1
            self.assertEqual(m.resolve(),first["id"]);self.assertEqual(m.view()["candidate"]["id"],renewed["id"])
            m.activate(renewed["fingerprint"],True);m.confirm(renewed["id"])
            m.disable();self.assertIsNone(m.resolve());self.assertEqual(m.view()["candidate"]["id"],renewed["id"])
    def test_unsupported_bind_and_external_precedence(self):
        with tempfile.TemporaryDirectory() as d:
            for bind,mode in (("0.0.0.0","off"),("8.8.8.8","off"),("192.168.50.190","proxy"),("192.168.50.190","native")):
                m=tls.ManagedTLS(d,bind,8788,mode)
                self.assertFalse(m.view()["supported"]);self.assertIsNone(m.resolve())
                with self.assertRaises(ValueError):m.prepare()
    def test_confirmed_missing_key_fails_closed_but_trial_reverts(self):
        with tempfile.TemporaryDirectory() as d:
            m=tls.ManagedTLS(d,"192.168.50.190",8788)
            x=m.prepare()["candidate"];m.activate(x["fingerprint"],True)
            m._bundle(x["id"])["key"].unlink()
            self.assertIsNone(m.resolve())
            self.assertIsNone(m.view()["candidate"])
            self.assertNotEqual(m.prepare()["candidate"]["id"],x["id"])
        with tempfile.TemporaryDirectory() as d:
            m=tls.ManagedTLS(d,"192.168.50.190",8788)
            x=m.prepare()["candidate"];m.activate(x["fingerprint"],True);m.confirm(x["id"])
            m._bundle(x["id"])["key"].unlink()
            with self.assertRaises(ValueError):m.resolve()
    def test_owner_password_and_control_interlock(self):
        with tempfile.TemporaryDirectory() as d:
            app=c.App(config(STATE_DIR=d,BIND_IP="192.168.50.190"));app.transport_restart=lambda:None
            body={"password":app.c.password,"confirm":True}
            self.assertEqual(app.transport_action(dict(body,password="wrong"),"prepare")[0],403)
            code,res=app.transport_action(body,"prepare");self.assertEqual(code,200)
            ca=res["transport"]["candidate"]["fingerprint"]
            app.c.mode="auto"
            self.assertEqual(app.transport_action(dict(body,fingerprint=ca,trusted=True),"activate")[0],409)
            app.c.mode="monitor"
            self.assertEqual(app.transport_action(dict(body,fingerprint=ca,trusted=True),"activate")[0],200)
            self.assertTrue(app.transport_restart_pending)
            self.assertEqual(app.access_action({"confirm":True},"revoke-all")[0],409)
    def test_auth_http_to_verified_tls(self):
        with tempfile.TemporaryDirectory() as d,patch.object(tls,"valid_ip",return_value=True):
            cfg=config(STATE_DIR=d,BIND_IP="127.0.0.1")
            app=c.App(cfg);manager=app.tls_manager;event=threading.Event();app.transport_restart=event.set
            app.identity.user({"action":"save","name":"reader","role":"viewer","enabled":True,"password":"Reader-pass-123"},cfg.user)
            def browser(app,base,opener=None):
                opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
                def call(path,body=None,role="owner",csrf=True):
                    token=app.sessions.issue(cfg.user if role=="owner" else "reader",role)
                    h={"Cookie":"mc_session="+token,"Origin":base,"Content-Type":"application/json"}
                    if csrf:h["X-CSRF-Token"]=app.sessions.lookup(token)["csrf"]
                    req=urllib.request.Request(base+path,headers=h,data=json.dumps(body).encode() if body is not None else None)
                    try:r=opener.open(req,timeout=5)
                    except urllib.error.HTTPError as err:r=err
                    with r:return r.code,r.read()
                return call
            def start(app,context=None):
                server=ThreadingHTTPServer(("127.0.0.1",0),c.Handler);server.app=app
                if context:server.socket=context.wrap_socket(server.socket,server_side=True)
                thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
                self.addCleanup(lambda:(server.shutdown(),server.server_close(),thread.join()))
                manager.port=server.server_port
                return ("https" if context else "http")+"://127.0.0.1:"+str(server.server_port)
            base=start(app);call=browser(app,base);body={"confirm":True,"password":cfg.password}
            self.assertEqual(call("/api/security/https-prepare",body,"viewer")[0],403)
            self.assertEqual(call("/api/security/https-prepare",body,csrf=False)[0],403)
            code,data=call("/api/security/https-prepare",body);self.assertEqual(code,200)
            candidate=json.loads(data)["transport"]["candidate"]
            code,der=call("/api/security/https-ca-candidate");self.assertEqual(code,200)
            self.assertEqual(hashlib.sha256(der).hexdigest().upper(),candidate["fingerprint"])
            self.assertEqual(call("/api/security/https-ca-candidate",role="viewer")[0],403)
            self.assertEqual(call("/api/security/https-activate",dict(body,trusted=True,fingerprint=candidate["fingerprint"]))[0],200)
            self.assertTrue(event.wait(2))
            # Simulate Docker restart; run a real TLS socket with the persisted candidate.
            active=manager.resolve()
            cfg2=config(STATE_DIR=d,BIND_IP="127.0.0.1");cfg2.tls_mode="native";cfg2.secure_cookie=True
            app2=c.App(cfg2,tls_manager=manager,tls_active_id=active);app2.transport_restart=lambda:None
            base2=start(app2,manager.context(active))
            client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(manager._bundle(active)["ca"]))))
            call2=browser(app2,base2,client)
            self.assertEqual(manager.probe(),"https")
            self.assertEqual(app2.transport_action(body,"confirm",actual_tls=False)[0],403)
            self.assertEqual(call2("/api/automation/pause",{"paused":True,"confirm":True})[0],409)
            self.assertEqual(call2("/api/security/https-confirm",body)[0],200)
            self.assertIsNone(manager.view()["deadline"])
            self.assertEqual(call2("/api/security")[0],200)
            cfg2.mode="monitor"
            self.assertEqual(call2("/api/security/https-disable",body)[0],200)
            self.assertIsNone(manager.resolve())
if __name__=="__main__":unittest.main()
