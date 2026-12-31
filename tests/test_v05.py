import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import companion as m
import settings
import custom
import notifications
from test_companion import config

class V05(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.c=config();self.c.state_dir=Path(self.tmp.name)
        self.app=m.App(self.c)
    def draft(self,**overrides):
        return {"revision":self.app.custom.revision,"name":"Example monitor","url":"https://example.test/health","auth":"bearer","secret":"private-test-token","status":200,"metric_path":"data.count","metric_label":"Count","unit":"items","confirm":True,**overrides}
    def test_custom_store_redacts_and_persists(self):
        c,r=self.app.edit_custom(self.draft(),"save")
        self.assertEqual(c,200)
        self.assertNotIn("private-test-token",json.dumps(r))
        self.assertEqual(stat.S_IMODE(self.app.custom.path.stat().st_mode),0o600)
        other=custom.Custom(self.c.state_dir)
        self.assertEqual(other.snapshot()[0]["secret"],"private-test-token")
        self.assertNotIn("private-test-token",json.dumps(other.view(True)))
    def test_custom_destination_change_blocks_retained_secret(self):
        self.assertEqual(self.app.edit_custom(self.draft(),"save")[0],200)
        row=self.app.custom.snapshot()[0]
        body=self.draft(id=row["id"],url="https://other.test/health")
        del body["secret"]
        self.assertEqual(self.app.edit_custom(body,"save")[0],400)
    def test_custom_invalid_input(self):
        for changes in ({"url":"http://user:password@host"},{"url":"http://host/?secret=1"},{"metric_path":"data[0]"},{"status":500}):
            self.assertEqual(self.app.edit_custom(self.draft(**changes),"save")[0],400)
    def test_custom_reader_only_get(self):
        row=self.app.custom.draft(self.draft())
        class Response:
            status=200
            def __enter__(self):return self
            def __exit__(self,*_):pass
            def read(self,n):return b'{"data":{"count":7}}'
        with patch.object(custom.operations.HTTP,"open",return_value=Response()) as mock:
            result=custom.inspect(row,2)
            self.assertEqual(result["value"],7)
            self.assertEqual(mock.call_args.args[0].method,"GET")
            self.assertNotIn("private-test-token",json.dumps(result))
    def test_events_filters_and_csv(self):
        store=self.app.store
        store.record_event("info","Tdarr","Running")
        store.record_event("error","Sonarr","Connection failed")
        store.record_event("warning","Sonarr","Multiple warnings")
        result=store.query_events({"source":["Sonarr"],"level":["problems"]})
        self.assertEqual(result["total"],2)
        self.assertEqual(store.query_events({"level":["error"],"search":["failed"]})["total"],1)
        self.assertEqual(store.query_events({"start":["1"],"end":["2"]})["total"],0)
        self.assertEqual(m.csv_safe(" =1+1"),"' =1+1")
        with self.assertRaises(ValueError):store.query_events({"start":["2"],"end":["1"]})
    def test_direct_notification_requires_confirmation(self):
        with patch.object(notifications,"send") as mock:
            self.assertEqual(self.app.notify_direct({"provider":"discord"})[0],400)
            mock.assert_not_called()
            code,r=self.app.notify_direct({"provider":"discord","confirm":True})
            self.assertEqual(code,200);self.assertTrue(r["ok"])
            self.assertEqual(self.app.notify_direct({"provider":"discord","confirm":True})[0],429)
    def test_provider_restricts_webhook_host(self):
        with self.assertRaises(ValueError):notifications.send({"DISCORD_WEBHOOK_URL":"https://untrusted.example/api/webhooks/x"},"discord",2)
    def test_help_all_environment_fields_and_assets(self):
        help_text=Path("static/help.html").read_text()
        for line in Path(".env.example").read_text().splitlines():
            if line and not line.startswith("#") and "=" in line:
                self.assertIn(line.partition("=")[0],help_text)
        for asset in ("favicon.ico","favicon-32.png","apple-touch-icon.png","governarr-icon.png","extras.js"):
            self.assertGreater(Path("static",asset).stat().st_size,0)
    def test_fleet_setting_is_read_only(self):
        res=self.app.edit_integration({"revision":self.app.settings.revision,"service":"tdarr","values":{"TDARR_FLEET_VIEW":"yes","TDARR_PRO_CONTEXT":"yes"},"confirm":True})
        self.assertEqual(res[0],200)
        self.assertTrue(self.app.c.tdarr_fleet);self.assertTrue(self.app.c.tdarr_pro)
        self.assertEqual(self.app.c.mode,"monitor")
        self.assertFalse(self.app.c.verified)
if __name__=="__main__":unittest.main()
