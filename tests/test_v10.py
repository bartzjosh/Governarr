import base64,copy,importlib.util,json,os,tempfile,threading,time,unittest,urllib.request,urllib.error
from pathlib import Path
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import vault
import companion as c, platform_ops as p, platform_recovery as recovery, federated, network_ops
from test_companion import config
CID="a"*64
def report(aid):
    return {"id":aid,"version":"1.0.0","metrics":{"cpu_percent":92,"rx_mbps":44,"free_gb":1000,"bad":2},"containers":[{"id":CID,"name":"test","image":"test:1","state":"running","health":"healthy","restart_allowed":True}]}
class PlatformTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.app=c.App(config(STATE_DIR=self.tmp.name));self.p=self.app.platform
    def enrollment(self):
        return self.p.add_agent("Plex machine","Plex host","owner")
    def test_agents_auth_and_scope(self):
        a=self.enrollment();body=report(a["id"]);token="Bearer "+a["token"]
        self.assertEqual(self.p.ingest("Bearer wrong",body)[0],401)
        self.assertEqual(self.p.ingest(token,body),(200,{"ok":True,"job":None}))
        self.assertEqual(self.p.ingest(token,body)[0],429)
        self.assertNotIn("bad",self.p.agents()[0]["metrics"])
        self.assertEqual(self.p.rule_metrics()["agent.plex_host.cpu_percent"],92)
        self.assertIn("governarr_agent_online",self.p.metrics())
        self.assertNotIn(a["token"],self.p.dbpath.read_bytes().decode(errors="ignore"))
        with self.assertRaises(ValueError):self.p.queue_restart(a["id"],CID,"owner")
        self.p.agent_scope(a["id"],True,"owner")
        job=self.p.queue_restart(a["id"],CID,"owner")
        with self.p.db() as db:db.execute("UPDATE agents SET last=last-20")
        self.assertEqual(self.p.ingest(token,body)[1]["job"]["id"],job)
        with self.p.db() as db:db.execute("UPDATE agents SET last=last-20")
        self.assertIsNone(self.p.ingest(token,dict(body,result={"id":job,"state":"succeeded"}))[1]["job"])
        self.assertEqual(self.p.view("owner",True)["jobs"][0]["state"],"succeeded")
        self.p.remove_agent(a["id"],"owner");self.assertEqual(self.p.ingest(token,body)[0],401)
    def test_pause_blocks_agent_restart(self):
        a=self.enrollment();self.p.ingest("Bearer "+a["token"],report(a["id"]));self.p.agent_scope(a["id"],True,"owner");self.app.automation.set_pause(True)
        with self.assertRaises(ValueError):self.p.queue_restart(a["id"],CID,"owner")
    def test_profiles_and_backup_restore(self):
        d=vault.blank();d["bootstrap"]["UI_PASSWORD"]=self.app.c.password;self.app.vault.create(d)
        self.p.save_profile("alice","Media",{"cols":2});self.assertEqual(self.p.profiles("bob"),[])
        name=self.p.backup("strong backup phrase 123");path=self.p.backup_path(name)
        with self.assertRaises(Exception):p.open_backup(path.read_bytes(),"wrong recovery phrase 123")
        data=recovery.verify(path,"strong backup phrase 123")
        dest=Path(self.tmp.name)/"isolated";recovery.restore(data,dest)
        self.assertTrue((dest/"state"/"credentials.vault").is_file())
        self.assertTrue(json.loads((dest/"state"/"automation.json").read_text())["paused"])
        with self.assertRaises(ValueError):recovery.restore(data,dest)
    def test_plugin_rule_and_checkpoint(self):
        plugin=self.p.save_plugin({"name":"I/O","metric":"host.iowait","description":"Disk wait"})
        with self.assertRaises(ValueError):self.p.save_plugin({"name":"Bad","metric":"shell"})
        rid=self.p.revision("owner");self.assertNotIn("profiles",self.p.revision_data(rid))
        self.assertEqual(self.p.view("owner")["plugins"][0]["id"],plugin["id"])
        self.app.automation.set_pause(True);self.p.restore_section(rid,"schedule","owner")
    def test_reports_status_release(self):
        self.assertEqual(p.compare_version("v1.0.0","1.3.0"),"Update available")
        self.assertEqual(p.compare_version("edge","1.0.0"),"Compare tags manually")
        rid=self.p.report("daily");self.assertEqual(self.p.report_data(rid)["days"],1)
        self.assertIsNone(self.p.status())
        self.p.put("public_status",{"enabled":True,"title":"Status","services":[{"id":"plex","label":"Streaming"}]})
        self.app.hub.state={"timestamp":int(time.time()),"services":{"plex":{"state":"ok","private":"secret"}}}
        self.assertEqual(self.p.status(),{"title":"Status","services":[{"name":"Streaming","state":"available"}]})
    def test_totp_replay_and_oidc(self):
        self.app.c.secure_cookie=True;user=self.app.c.user;password=self.app.c.password
        f=self.app.federation;seed=f.begin_totp(user,password);code=federated.totp(seed,int(time.time()//30));f.confirm_totp(user,code)
        self.assertTrue(f.verify_totp(user,code));self.assertFalse(f.verify_totp(user,code));recovery.remove_mfa(self.tmp.name,self.app.vault.keys,user);self.assertTrue(f.verify_totp(user,""))
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()));jwk["kid"]="abc";jwk["alg"]="RS256"
        o={"issuer":"https://id.example","client_id":"governarr"};claims={"iss":o["issuer"],"aud":o["client_id"],"iat":int(time.time()),"exp":int(time.time()+60),"sub":"subject","nonce":"nonce"}
        token=jwt.encode(claims,key,algorithm="RS256",headers={"kid":"abc"})
        self.assertEqual(federated.validate_token(token,{"keys":[jwk]},o,"nonce")["sub"],"subject")
        with self.assertRaises(ValueError):federated.validate_token(token,{"keys":[jwk]},o,"wrong")
        with self.assertRaises(jwt.InvalidAudienceError):federated.validate_token(token,{"keys":[jwk]},{**o,"client_id":"other"},"nonce")
    def test_http_boundary(self):
        app=self.app;app.c.secure_cookie=True
        server=ThreadingHTTPServer(("127.0.0.1",0),c.Handler);server.app=app
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();self.addCleanup(lambda:(server.shutdown(),server.server_close(),thread.join()))
        base="http://127.0.0.1:"+str(server.server_port)
        def call(path,body=None,role=None,csrf=True,authorization=None):
            h={"Content-Type":"application/json"};data=json.dumps(body).encode() if body is not None else None
            if role:
                token=app.sessions.issue(app.c.user if role=="owner" else "reader",role)
                h["Cookie"]="mc_session="+token
                if csrf:h["X-CSRF-Token"]=app.sessions.lookup(token)["csrf"]
            if authorization:h["Authorization"]=authorization
            try:r=urllib.request.urlopen(urllib.request.Request(base+path,data=data,headers=h))
            except urllib.error.HTTPError as e:r=e
            with r:return r.status,json.loads(r.read())
        app.identity.user({"name":"reader","role":"viewer","enabled":True,"password":"readerpassword123","action":"save"},app.c.user)
        self.assertEqual(call("/api/platform")[0],401)
        self.assertEqual(call("/api/platform","",role="owner")[0],405)
        self.assertEqual(call("/api/platform",role="viewer")[0],200)
        body={"action":"agent_enroll","confirm":True,"name":"Plex","role":"Plex host","password":app.c.password}
        self.assertEqual(call("/api/platform/action",body,"viewer")[0],403)
        self.assertEqual(call("/api/platform/action",body,"owner",False)[0],403)
        code,a=call("/api/platform/action",body,"owner");self.assertEqual(code,200)
        self.assertEqual(call("/api/agent/report",report(a["id"]),authorization="Bearer "+a["token"])[0],200)
        self.assertEqual(call("/api/public-status")[0],404)
        self.assertEqual(call("/api/platform/action",{"action":"profile_save","name":"Test","data":{"cols":4}},"viewer")[0],200)
        self.assertEqual(self.p.profiles("reader")[0]["name"],"Test")
    def test_unifi_validation(self):
        cfg=network_ops.validate({"enabled":True,"url":"10.0.0.1","key":"secret123456"},{});self.assertEqual(cfg["url"],"https://10.0.0.1")
        with self.assertRaises(ValueError):network_ops.validate({"enabled":True,"url":"http://10.0.0.1","key":"secret123456"},{})
    def test_agent_allowlist(self):
        path=Path(__file__).parents[1]/"agent/governarr-agent.py";spec=importlib.util.spec_from_file_location("agent",path);agent=importlib.util.module_from_spec(spec);spec.loader.exec_module(agent)
        job={"id":"job","verb":"restart","container":CID}
        with patch.object(agent,"docker") as docker:
            self.assertEqual(agent.execute({"allow_restart":False},job,set())["state"],"denied");docker.assert_not_called()
        with patch.object(agent,"docker",side_effect=[json.dumps({"Id":CID,"Name":"/test","State":{"Running":True}}),"ok"]) as docker:
            self.assertEqual(agent.execute({"allow_restart":True,"docker_monitor":True,"restart_allowlist":["test"]},job,set())["state"],"succeeded")
            self.assertEqual(docker.call_args_list[-1].args[0],["container","restart","--time","10",CID])
if __name__=="__main__":unittest.main()
