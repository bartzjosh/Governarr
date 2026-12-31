import tempfile, unittest
from unittest.mock import patch
import companion as c
from test_companion import config

class PermissionBatch(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.app=c.App(config(STATE_DIR=self.tmp.name,TDARR_URL="http://tdarr:8266",TDARR_API_KEY="test-key",SONARR_URL="http://sonarr:8989",SONARR_API_KEY="sonarr-key",RADARR_URL="http://radarr:7878",RADARR_API_KEY="radarr-key"))
    def payload(self,changes):
        return dict(confirm=True,password=self.app.c.password,revision=self.app.access.revision,settings_revision=self.app.settings.revision,changes=changes)
    def maintenance(self,service,mode="manual",kind="arr_remove_failed"):
        return dict(action="maintenance",service=service,kind=kind,mode=mode)
    def test_batch_success_single_write(self):
        self.app.access.record_tdarr(self.app.c,"transcodecpu","node")
        p=self.payload([dict(action="mode",mode="auto",increase=True),self.maintenance("sonarr"),self.maintenance("radarr")])
        with patch.object(self.app.access,"save",wraps=self.app.access.save) as save:
            status,j=self.app.access_action(p,"batch")
            self.assertEqual(status,200,j);save.assert_called_once()
        self.assertTrue(self.app.c.verified and self.app.c.increase)
        self.assertTrue(self.app.access.allowed(self.app.c,"sonarr","arr_remove_failed"))
        self.assertTrue(self.app.access.allowed(self.app.c,"radarr","arr_remove_failed"))
        self.assertNotEqual(p["revision"],self.app.access.revision)
        self.assertEqual(self.app.access_action(p,"batch")[0],409)
    def test_all_or_nothing(self):
        p=self.payload([self.maintenance("sonarr"),dict(action="mode",mode="auto",increase=False)])
        with patch.object(self.app.access,"save",wraps=self.app.access.save) as save:
            self.assertEqual(self.app.access_action(p,"batch")[0],400);save.assert_not_called()
        self.assertIsNone(self.app.access.data)
        self.assertEqual(p["revision"],self.app.access.revision)
    def test_no_auth_or_confirmation(self):
        p=self.payload([self.maintenance("sonarr")])
        self.assertEqual(self.app.access_action(dict(p,password="wrong"),"batch")[0],403)
        self.assertEqual(self.app.access_action(dict(p,confirm=False),"batch")[0],400)
        self.assertIsNone(self.app.access.data)
    def test_stale_integration_and_invalid_scope(self):
        p=self.payload([self.maintenance("sonarr")])
        self.assertEqual(self.app.access_action(dict(p,settings_revision="stale"),"batch")[0],409)
        p["changes"]=[self.maintenance("sonarr"),self.maintenance("sonarr","read")]
        self.assertEqual(self.app.access_action(p,"batch")[0],400)
        p["changes"]=[self.maintenance("sonarr","auto")]
        self.assertEqual(self.app.access_action(p,"batch")[0],400)
        p["changes"]=[dict(action="verify")]
        self.assertEqual(self.app.access_action(p,"batch")[0],400)
        self.assertIsNone(self.app.access.data)
    def test_revocation_remains_immediate(self):
        self.assertEqual(self.app.access_action(self.payload([self.maintenance("sonarr")]),"batch")[0],200)
        self.assertEqual(self.app.access_action(dict(confirm=True),"revoke-all")[0],200)
        self.assertFalse(self.app.access.allowed(self.app.c,"sonarr","arr_remove_failed"))
    def test_unverified_automatic_maintenance_rejected(self):
        p=self.payload([self.maintenance("sonarr"),self.maintenance("sabnzbd","auto","sab_clear_warnings")])
        self.assertEqual(self.app.access_action(p,"batch")[0],400)
        self.assertIsNone(self.app.access.data)
