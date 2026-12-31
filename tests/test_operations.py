import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack
import operations as o
from test_companion import config

class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c=config(**{n.upper()+k:v for n in ('sonarr','radarr','lidarr','sabnzbd') for k,v in (('_URL','http://localhost:9999'),('_API_KEY','test-key'))},
                      FAILED_OBSERVATION_MINUTES='5')
        self.c.state_dir=Path(self.tmp.name)
        self.now=1800000000
        self.rows={n:[] for n in o.ARR_VERSIONS}
        self.history=[];self.warnings=[];self.active=[];self.imported=set()
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        def queue(c,n):return {'items':self.rows[n],'complete':True,'total':len(self.rows[n])}
        self.stack.enter_context(patch.object(o,'fetch_arr_queue',side_effect=queue))
        self.stack.enter_context(patch.object(o,'fetch_sab_queue',side_effect=lambda c:{'items':self.active,'complete':True}))
        self.stack.enter_context(patch.object(o,'fetch_sab_history',side_effect=lambda c:{'items':self.history,'complete':True}))
        self.stack.enter_context(patch.object(o,'fetch_warnings',side_effect=lambda c:self.warnings))
        self.stack.enter_context(patch.object(o,'fetch_import_evidence',side_effect=lambda c,n:self.imported))
        self.ops=o.Operations(self.c)
    def scan(self,offset=0):
        with patch.object(o.time,'time',return_value=self.now+offset):
            self.ops.publish(self.ops.collect(False))
        return self.ops.read()
    def failed(self,name='lidarr',**extra):
        self.rows[name]=[{'id':123,'title':'Example','downloadId':'SABnzbd_nzo_test','status':'failed','trackedDownloadState':'downloadFailed','size':100,'sizeleft':20,**extra}]
        self.history=[{'nzo_id':'SABnzbd_nzo_test','status':'Failed','completed':self.now-3600}]
    def completed(self,dl='done'):
        self.history=[{'nzo_id':dl,'status':'Completed','completed':self.now-4*86400,'name':'Example'}]
    def test_lidarr_failure_review_and_observation(self):
        self.failed()
        self.assertEqual(self.scan()['candidate_count'],0)
        s=self.scan(301)
        self.assertEqual(s['candidate_count'],1)
        self.assertEqual(s['candidates'][0]['source'],'lidarr')
        self.assertFalse(s['candidates'][0]['enabled'])
        self.assertFalse(self.ops.execute(s['candidates'][0]['id'])['ok'])
    def test_failed_never_pause_or_active(self):
        self.failed(status='paused')
        self.scan();self.assertEqual(self.scan(301)['candidate_count'],0)
        self.failed();self.active=[{'nzo_id':'SABnzbd_nzo_test'}]
        self.scan(302);self.assertEqual(self.scan(603)['candidate_count'],0)
    def test_import_pending_never_removed(self):
        self.failed(status='completed',trackedDownloadState='importPending',trackedDownloadStatus='warning')
        self.scan();self.assertEqual(self.scan(301)['candidate_count'],0)
    def test_missing_lidarr_blocks(self):
        self.completed();self.imported={'done'};self.c.ops_arr['lidarr']=('','')
        s=self.scan();self.assertEqual(s['history_eligible'],0);self.assertTrue(s['issues'])
    def test_maintenance_alerts_only_when_relevant(self):
        self.c.ops_arr['lidarr']=('','')
        initial=self.scan()
        self.assertTrue(initial['issues']);self.assertFalse(initial['applicable_issues'])
        self.completed()
        self.assertFalse(self.scan()['applicable_issues'])
        self.imported={'done'}
        self.assertTrue(self.scan()['applicable_issues'])
    def test_archive_requires_exact_import_and_absence(self):
        self.completed()
        self.assertEqual(self.scan()['history_eligible'],0)
        self.imported={'done'}
        self.assertEqual(self.scan()['history_eligible'],1)
        self.rows['lidarr']=[{'id':1,'downloadId':'done','status':'completed'}]
        self.assertEqual(self.scan()['history_eligible'],0)
        self.rows['lidarr']=[{'id':1,'status':'queued'}]
        self.assertEqual(self.scan()['history_eligible'],0)
    def test_manual_arr_request_is_scoped(self):
        self.c.ops_mode='manual';self.c.ops_verified['lidarr']=True
        self.failed();self.scan();candidate=self.scan(301)['candidates'][0]
        self.rows['lidarr']=[]
        with patch.object(o,'request',return_value={'http_status':200}) as req:
            self.assertTrue(self.ops.perform_locked(candidate)['ok'])
            self.assertEqual(req.call_args.args[1],'/api/v1/queue/123')
            self.assertEqual(req.call_args.kwargs['method'],'DELETE')
            self.assertEqual(req.call_args.kwargs['query'],{'removeFromClient':'false','blocklist':'false','skipRedownload':'true','changeCategory':'false'})
            self.ops.last_action=0
            self.assertFalse(self.ops.perform_locked(candidate)['ok'])
            self.assertEqual(req.call_count,1)
    def test_archive_preserves_files_and_verifies(self):
        self.c.ops_mode='manual';self.c.ops_verified['sabnzbd']=True
        self.completed();self.imported={'done'}
        candidate=self.scan()['candidates'][0]
        with patch.object(o,'sab',side_effect=[{'status':True},{'history':{'slots':[{'nzo_id':'done'}]}}]) as api:
            self.assertTrue(self.ops.perform_locked(candidate)['ok'])
            self.assertEqual(api.call_args_list[0].kwargs,{'name':'delete','value':'done','archive':1,'del_files':0})
    def test_warning_clear_auto_only_old_warnings(self):
        self.warnings=[{'stamp':self.now-90000,'level':'warning','text':'test','fingerprint':'abc'}]
        self.assertTrue(self.scan()['candidates'][0]['auto'])
        self.warnings.append({'stamp':self.now-90000,'level':'error','text':'error','fingerprint':'def'})
        self.assertFalse(self.scan()['candidates'][0]['auto'])
        self.assertEqual(len(self.scan()['warning_archive']),2)
    def test_attempt_no_blind_retry(self):
        self.c.ops_mode='manual';self.c.ops_verified['sabnzbd']=True
        self.completed();self.imported={'done'}
        candidate=self.scan()['candidates'][0]
        with patch.object(o,'sab',side_effect=TimeoutError) as api:
            self.assertFalse(self.ops.perform_locked(candidate)['ok'])
            self.ops.last_action=0
            self.assertFalse(self.ops.perform_locked(candidate)['ok'])
            self.assertEqual(api.call_count,1)
        self.assertEqual(self.ops.store.recent_audit()[0]['result'],'unverified')

if __name__=='__main__':unittest.main()
