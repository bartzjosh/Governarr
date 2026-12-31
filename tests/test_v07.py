import base64
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import companion as m
import vault
import vaultctl
import worker_schedule as ws
from test_companion import config,data
from test_v06 import at

PASSWORD="unique-test-password-2026"
PHRASE="test backup passphrase for recovery"

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.v=vault.Vault(self.root/"state",self.root/"keys")
        self.env=self.root/".env"
        self.env.write_text("UI_PASSWORD="+PASSWORD+"\nSONARR_URL=http://localhost:8989\nSONARR_API_KEY=bootstrap-secret-value\nCONTROL_MODE=monitor\n")
    def migrate(self):
        vaultctl.migrate(self.v,self.env)
        vaultctl.verify(self.v,self.env)
    def test_migration_removes_plaintext_preserves_overrides_and_custom(self):
        legacy=self.v.state/"integrations.env"
        legacy.write_text("SONARR_API_KEY=gui-override-secret\n")
        custom=self.v.state/"custom-integrations.json"
        custom.write_text(json.dumps([{"id":"a"*16,"name":"Health","url":"https://example.test/status","auth":"bearer","secret":"custom-secret-token","status":200}]))
        self.migrate()
        out=self.v.read(True)
        self.assertEqual(out["integrations"]["SONARR_API_KEY"],"gui-override-secret")
        self.assertEqual(out["custom"][0]["secret"],"custom-secret-token")
        self.assertNotIn("UI_PASSWORD",self.env.read_text())
        self.assertFalse(legacy.exists());self.assertFalse(custom.exists())
        for secret in (PASSWORD,"bootstrap-secret-value","gui-override-secret","custom-secret-token"):
            self.assertNotIn(secret,self.v.path.read_text())
        self.assertEqual(stat.S_IMODE(self.v.path.stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(self.v.keys.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE(next(self.v.keys.glob("*.key")).stat().st_mode),0o600)
        self.v.clear_migration()
        self.assertFalse(vaultctl.migrate(self.v,self.env))
        self.assertFalse(self.v.status()["migration_pending"])
    def test_rollback_retry(self):
        old=self.env.read_text()
        self.migrate();vaultctl.rollback(self.v,self.env)
        self.assertEqual(self.env.read_text(),old)
        self.migrate();self.v.clear_migration()
        self.assertFalse(self.v.status()["migration_pending"])
    def test_rotation_and_tamper(self):
        self.migrate();self.v.clear_migration()
        before=self.v.read(True);old_id=self.v.status()["key_id"]
        ciphertext=self.v.path.read_bytes()
        self.v.rotate()
        self.assertNotEqual(old_id,self.v.status()["key_id"])
        self.assertEqual(self.v.read(True)["bootstrap"],before["bootstrap"])
        self.assertNotEqual(ciphertext,self.v.path.read_bytes())
        self.assertEqual(len(list(self.v.keys.glob("*.key"))),1)
        e=json.loads(self.v.path.read_bytes());cipher=bytearray(base64.b64decode(e["ciphertext"]));cipher[-1]^=1;e["ciphertext"]=base64.b64encode(cipher).decode()
        vault.atomic(self.v.path,json.dumps(e).encode());corrupt=self.v.path.read_bytes()
        with self.assertRaises(vault.VaultError):self.v.read(True)
        self.assertEqual(self.v.path.read_bytes(),corrupt)
    def test_backup_restore_and_lost_key(self):
        self.migrate();self.v.clear_migration()
        blob=self.v.backup(PHRASE);self.assertNotIn(PASSWORD.encode(),blob)
        with self.assertRaises(vault.VaultError):vault.decode_backup(blob,"incorrect passphrase test")
        expected=self.v.read(True);old=self.v.path.read_bytes()
        next(self.v.keys.glob("*.key")).unlink()
        with self.assertRaises(vault.VaultError):self.v.read(True)
        with self.assertRaises(vault.VaultError):self.v.restore(blob,PHRASE,vaultctl.validate_payload)
        self.v.restore(blob,PHRASE,vaultctl.validate_payload,recover_unreadable=True)
        self.assertEqual(self.v.read(True),expected)
        self.assertEqual(next(self.v.state.glob("credentials.unreadable-*.vault")).read_bytes(),old)
    def test_concurrent_change_and_unsafe_permissions(self):
        self.migrate();self.v.clear_migration()
        old=self.v.read(True)["integrations"]
        self.v.update("integrations",old,{**old,"SONARR_API_KEY":"new-test-secret"})
        with self.assertRaises(vault.VaultError):self.v.update("integrations",old,old)
        self.v.keys.chmod(0o755)
        with self.assertRaises(vault.VaultError):self.v.read(True)
    def test_reauth_http_gate(self):
        self.migrate();self.v.clear_migration()
        c=config(STATE_DIR=str(self.v.state))
        app=m.App(c,self.v)
        self.assertEqual(app.security_action({"confirm":True,"password":c.password},"rotate")[0],403)
        proxy=config(STATE_DIR=str(self.v.state),UI_TLS_MODE="proxy")
        app=m.App(proxy,self.v)
        self.assertEqual(app.security_action({"confirm":True,"password":"incorrect"},"rotate")[0],403)
        self.assertEqual(app.security_action({"confirm":True,"password":proxy.password},"rotate")[0],200)
        self.assertIn("Sonarr",app.security_view()["insecure_integrations"])

class ExpandedScheduleTests(unittest.TestCase):
    def test_extra_worker_windows_independent(self):
        d=ws.preset();d["rules"][0]["gpu_workers"]=3;d["rules"][0]["health_cpu_workers"]=2
        d["extra_fallback"]={"healthcheckgpu":1}
        p=ws.Plan(d)
        overnight=p.status(4,at(2026,12,26,2),False)
        self.assertEqual(overnight["ceiling"],4)
        self.assertEqual(overnight["worker_types"]["transcodegpu"]["ceiling"],3)
        self.assertEqual(overnight["worker_types"]["healthcheckcpu"]["ceiling"],2)
        self.assertEqual(overnight["worker_types"]["healthcheckgpu"]["ceiling"],1)
        daytime=p.status(4,at(2026,12,26,12),False)
        self.assertIsNone(daytime["worker_types"]["transcodegpu"]["ceiling"])
        self.assertEqual(daytime["worker_types"]["healthcheckgpu"]["ceiling"],1)
        self.assertEqual(daytime["ceiling"],2)
    def test_force_apply_monitor(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=m.App(config(STATE_DIR=tmp))
            self.assertEqual(app.request_schedule_apply({})[0],400)
            code,result=app.request_schedule_apply({"confirm":True})
            self.assertEqual(code,200);self.assertTrue(app.wake.is_set())
            self.assertIn("no commands",result["message"])
            self.assertEqual(result["poll_seconds"],20)
            self.assertEqual(app.request_schedule_apply({"confirm":True})[0],200);self.assertEqual(app.evaluation_view()["requested"],1)
    def test_extra_worker_api_readback_and_safety(self):
        c=config()
        snapshots=[{"state":"ok","node_id":"node1","paused":False,"worker_limits":{"transcodegpu":1}},{"state":"ok","node_id":"node1","paused":False,"worker_limits":{"transcodegpu":2}}]
        with patch.object(m,"tdarr_snapshot",side_effect=snapshots),patch.object(m,"request_json") as req,patch.object(m.time,"sleep"):
            self.assertEqual(m.apply_limit(c,"node1",1,2,"transcodegpu"),2)
            self.assertEqual(req.call_args.kwargs["body"]["data"]["workerType"],"transcodegpu")
        with tempfile.TemporaryDirectory() as tmp:
            app=m.App(config(STATE_DIR=tmp))
            t,s=data();s["tdarr"]["worker_limits"]={"transcodegpu":3}
            d=ws.preset();d["rules"][0]["gpu_workers"]=3
            sc=ws.Plan(d).status(4,at(2026,12,26,2),False)
            t["network_percent"]=99
            rec=m.recommendation(app.c,t,s,sc)
            with patch.object(app,"worker_step") as write:
                out=app.observe_scheduled_workers(t,s,rec)
                self.assertEqual(out["transcodegpu"]["target"],1)
                self.assertFalse(out["transcodegpu"]["verified"])
                self.assertIsNone(out["healthcheckgpu"]["target"])
                write.assert_not_called()

if __name__=="__main__":unittest.main()
