"""Exercise bounded transport, exact context, and separate usage accounting."""
import concurrent.futures
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from ub_execute.runtime import Runtime
from ub_execute.tools import call, catalog
from ub_execute.mcp import _tool_call
from ub_execute.workflow_v2 import compile_workflow, candidate_fingerprint, record_transition, workflow_status
from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.efficiency_artifacts import bounded, artifact_read, publish, read_raw, wire_bytes
from ub_execute.workflow_v2.efficiency_context import context_prepare
from ub_execute.workflow_v2.efficiency_usage import usage_record, usage_report


class EfficiencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.store = str(self.root/'efficiency')
        self.runtime = Runtime(self.root/'server')

    def value(self, result):
        return json.loads(read_raw(self.store,result['artifact']['sha256']))

    def record(self, **overrides):
        value = {'operation_id':'response-1','operation':'implementation','kind':'delta','workflow_hash':'a'*64,
                 'task_id':'A','role':'implementation','model_id':'gpt-6-luna','source':'host_reported',
                 'outcome':'completed','context_mode':'clean',
                 'metrics':{'input_tokens':100,'cached_input_tokens':40,'output_tokens':20}}
        value.update(overrides)
        return value

    def prepared(self):
        from ub_execute.workflow_v2.packets import build_task_packet
        self.input = fixture(self.root)
        self.workflow = compile_workflow(self.input,self.root)
        self.journal = self.root/'journal.jsonl'
        self.candidate = candidate_fingerprint(self.workflow,self.root)
        record_transition(self.workflow,self.journal,None,'original-candidate',
                          {'type':'candidate','candidate_hash':self.candidate,'owner_agent_id':'original-owner'})
        return {'status':'ready','base_compiled':self.workflow,'effective_compiled':self.workflow,
                'task_packet':build_task_packet(self.workflow,'A',self.candidate), 'blocking_needs':[],
                'status_before_adoption':workflow_status(self.workflow,self.journal),
                'discovery_context':{'discovery_only':True}, 'retrieval_receipt':{'dense_used':True}}

    def test_unicode_pages_preserve_complete_result_and_bound_actual_mcp_wire(self):
        original = {'source':'quotes " and escapes \\ and Unicode Ω🙂\n'*1000,'blockers':['retain every blocker']}
        response = bounded(self.store,original,2048)
        self.assertFalse(response['complete_inline'])
        self.assertLessEqual(wire_bytes(response),2048)
        data = []; offset = 0
        while offset is not None:
            args = {'state_dir':self.store,'artifact_sha256':response['artifact']['sha256'],'offset':offset,'max_bytes':2048}
            rpc = _tool_call(self.runtime,{'name':'workflow_v2_artifact_read','arguments':args})
            self.assertFalse(rpc['isError'],rpc)
            self.assertLessEqual(len(json.dumps(rpc,ensure_ascii=False).encode())+256,2048)
            page = rpc['structuredContent'];data.append(page['text']);offset=page['next_offset']
        self.assertEqual(json.loads(''.join(data)),original)
        self.assertTrue(bounded(self.store,original,2048)['artifact_reused'])

    def test_artifact_tampering_symlink_and_bad_offsets_fail_closed(self):
        ref,_=publish(self.store,{'text':'Ω🙂'})
        with self.assertRaises(WorkflowError):artifact_read(self.store,'../private')
        raw=read_raw(self.store,ref['sha256']);middle=raw.index('Ω'.encode())+1
        with self.assertRaises(WorkflowError):artifact_read(self.store,ref['sha256'],middle)
        target=Path(self.store)/'results'/(ref['sha256']+'.json');target.write_bytes(b'changed')
        with self.assertRaises(WorkflowError):artifact_read(self.store,ref['sha256'])
        outside=self.root/'outside';outside.write_bytes(raw);target.unlink();target.symlink_to(outside)
        with self.assertRaises(WorkflowError):artifact_read(self.store,ref['sha256'])
        for maximum in (True,1,65537):
            with self.assertRaises(WorkflowError):bounded(self.store,{},maximum)

    def test_read_wrapper_cannot_execute_mutations_or_leak_raw_errors(self):
        with self.assertRaises(WorkflowError):
            call(self.runtime,'workflow_v2_bounded_call',{'state_dir':self.store,'request':{'name':'workflow_v2_adopt','arguments':{}}})
        args={'state_dir':self.store,'request':{'name':'workflow_v2_progress_check','arguments':{
            'workflow':{'input':{}},'events':[],'candidate_cycles':0,'repository_root':str(self.root)}}}
        response=call(self.runtime,'workflow_v2_bounded_call',args)
        self.assertTrue(self.value(response)['clear'])
        with patch('ub_execute.tools._dispatch_workflow_v2',side_effect=RuntimeError('private credential text')):
            response=call(self.runtime,'workflow_v2_bounded_call',args)
        self.assertEqual(self.value(response)['error_category'],'RuntimeError')
        for p in Path(self.store).rglob('*'):
            if p.is_file():self.assertNotIn(b'private credential text',p.read_bytes())

    def test_usage_delta_is_idempotent_concurrent_and_unknown_is_not_zero(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            rows=list(pool.map(lambda _:usage_record(self.store,self.record()),range(8)))
        self.assertEqual({r['sequence'] for r in rows},{1})
        with self.assertRaises(WorkflowError):usage_record(self.store,self.record(metrics={'output_tokens':21}))
        usage_record(self.store,self.record(operation_id='response-2',source='estimated',outcome='failed',metrics={'input_tokens':80}))
        usage_record(self.store,self.record(operation_id='response-3',outcome='running',metrics={}))
        report=self.value(usage_report(self.store,limit=1))
        self.assertIsNotNone(report['next_after']);self.assertIsNotNone(report['next_group_after'])
        all_groups=[];after=0;cutoff=report['through_sequence']
        while after is not None:
            page=self.value(usage_report(self.store,limit=1,group_after=after,through_sequence=cutoff))
            all_groups.extend(page['groups']);after=page['next_group_after']
        self.assertEqual(len(all_groups),3)
        for group in all_groups:
            self.assertIsNone(group['metrics']['subscription_credits_microunits']['total'])
        usage_record(self.store,self.record(operation_id='later'))
        self.assertEqual(sum(g['records'] for g in self.value(usage_report(self.store,through_sequence=cutoff))['groups']),3)

    def test_usage_rejects_raw_payloads_invalid_subsets_and_cumulative_counters(self):
        for data in (self.record(kind='cumulative'),self.record(metrics={'arguments':'raw'}),
                     self.record(metrics={'input_tokens':1,'cached_input_tokens':2}),
                     self.record(metrics={'duration_ms':True}),self.record(source='estimated',metrics={'subscription_credits_microunits':1}),
                     self.record(model_id='http://user:secret@example.invalid')):
            with self.subTest(data=data),self.assertRaises(WorkflowError):usage_record(self.store,data)

    def test_local_preparation_preserves_owner_history_contract_and_cache_identity(self):
        prepared=self.prepared();before=self.journal.read_bytes()
        with patch('ub_execute.workflow_v2.defaults.prepare_workflow',return_value=prepared):
            args={'workflow_input':self.input,'repository_root':str(self.root),'task_id':'A',
                  'state_path':str(self.journal),'state_dir':self.store}
            first=self.value(context_prepare(**args));second=self.value(context_prepare(**args))
            review=self.value(context_prepare(**args,role='security_governance'))
        self.assertEqual(self.journal.read_bytes(),before)
        self.assertEqual(first['agent_request']['owner_agent_id'],'original-owner')
        self.assertEqual(first['agent_request']['action'],'resume_original_owner')
        self.assertIsNone(first['agent_request']['model'])
        self.assertFalse(first['dispatch_authorized'])
        self.assertTrue(second['stable_prefix_reused'])
        self.assertEqual(first['stable_prefix_ref'],review['stable_prefix_ref'])
        self.assertEqual(review['agent_request']['fork_turns'],'none')
        self.assertFalse(review['agent_request']['host_spawn_verified'])
        self.assertEqual(review['status'],'blocked')
        contract=json.loads(read_raw(self.store,first['stable_prefix_ref']['sha256']))['task_contract']
        self.assertEqual(contract['requirements'],self.input['requirements'])
        self.assertEqual(contract['checks'],self.input['checks'])
        report=self.value(usage_report(self.store));self.assertTrue(report['groups'])
        self.assertIsNone(report['groups'][0]['metrics']['input_tokens']['total'])

    def test_fresh_blockers_source_changes_and_failed_telemetry_do_not_get_cached_away(self):
        prepared=self.prepared()
        with patch('ub_execute.workflow_v2.defaults.prepare_workflow',return_value=prepared), \
                patch('ub_execute.workflow_v2.efficiency_usage.usage_record',side_effect=OSError('Unavailable')):
            result=context_prepare(self.input,str(self.root),'A',str(self.journal),self.store)
            self.assertEqual(self.value(result)['status'],'prepared')
            prepared['status']='blocked';prepared['blocking_needs']=[{'id':'semantic_retrieval','reason':'Dense retrieval failed.'}]
            self.assertEqual(self.value(context_prepare(self.input,str(self.root),'A',str(self.journal),self.store))['status'],'blocked')
            (self.root/'src/one.py').write_text('print(2)\n')
            with self.assertRaisesRegex(WorkflowError,'source changed'):
                context_prepare(self.input,str(self.root),'A',str(self.journal),self.store)

    def test_real_preflight_keeps_missing_embeddings_blocked_without_changing_journal(self):
        self.prepared();before=self.journal.read_bytes()
        with patch.dict('os.environ',{'SPEC_RELAY_V2_PROFILE_PATH':'','SPEC_RELAY_V2_PARSER_CACHE':''}):
            response=call(self.runtime,'workflow_v2_context_prepare',{'workflow_input':self.input,
                'repository_root':str(self.root),'task_id':'A','state_path':str(self.journal),'state_dir':self.store})
        result=self.value(response);self.assertEqual(result['status'],'blocked')
        self.assertTrue(result['blocking_needs']);self.assertEqual(self.journal.read_bytes(),before)
        contract=json.loads(read_raw(self.store,result['stable_prefix_ref']['sha256']))
        self.assertEqual(contract['task_contract']['requirements'],self.input['requirements'])

    def test_catalog_retains_pinned_definitions_and_appends_efficiency_tools(self):
        fixture_path=Path(__file__).parent/'fixtures/workflow_v2_pre_defaults_catalog.json'
        expected=json.loads(fixture_path.read_text());self.assertEqual(catalog()[:len(expected)],expected)
        from ub_execute.efficiency_tools import DESCRIPTIONS
        self.assertEqual([x['name'] for x in catalog()][112:117],list(DESCRIPTIONS))

    def test_mcp_error_response_is_bounded_and_does_not_echo_underlying_payload(self):
        with patch('ub_execute.workflow_v2.efficiency_context.context_prepare',side_effect=RuntimeError('private-output-'*10000)):
            response=_tool_call(self.runtime,{'name':'workflow_v2_context_prepare','arguments':{
                'workflow_input':{},'repository_root':str(self.root),'task_id':'A',
                'state_path':str(self.root/'journal'),'state_dir':self.store}})
        self.assertTrue(response['isError'])
        self.assertLess(len(json.dumps(response).encode()),2048)
        self.assertNotIn('private-output',json.dumps(response))


class EfficiencyJourneyTests(unittest.TestCase):
    def test_local_packets_complete_the_original_frozen_workflow_without_new_journal_events(self):
        if os.environ.get('EFFICIENCY_JOURNEY_CHILD') != '1':
            env={**os.environ,'EFFICIENCY_JOURNEY_CHILD':'1','FROZEN_ADOPTION_TEST_CHILD':'1'}
            result=subprocess.run([sys.executable,'-m','unittest',
                'test_workflow_v2_efficiency.EfficiencyJourneyTests.test_local_packets_complete_the_original_frozen_workflow_without_new_journal_events'],
                capture_output=True,text=True,env=env,timeout=180)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            return
        import test_workflow_v2_frozen_adoption as frozen
        import ub_execute.workflow_v2.code_context as code_context
        helper=frozen.FrozenAdoptionIntegrationTests(methodName='test_parent_dispatch_integration_acceptance_retry_and_restart')
        helper.setUp();self.addCleanup(helper.doCleanups)
        observed=[]
        def prepare_with_efficiency():
            before=helper.state.read_bytes() if helper.state.exists() else None
            store=str(helper.root/'.state/efficiency')
            runtime=Runtime(helper.root/'.state/efficiency-server')
            with patch.object(code_context,'_profile',return_value=(helper.embedding_profile,helper.embedding_client,'unit-synthetic-transport')):
                response=_tool_call(runtime,{'name':'workflow_v2_context_prepare','arguments':{
                    'workflow_input':helper.value,'repository_root':str(helper.root),'task_id':'A',
                    'state_path':str(helper.state),'state_dir':store,'role':'curator','max_bytes':4096,
                    'prepare_options':{'safeguards_profile':helper.profile,'profile_path':str(helper.profile_path),
                                       'parser_cache_dir':str(helper.parser_cache)}}})
            self.assertFalse(response['isError'],response)
            envelope=response['structuredContent']
            self.assertLessEqual(wire_bytes(envelope),4096)
            manifest=json.loads(read_raw(store,envelope['artifact']['sha256']))
            self.assertEqual(manifest['status'],'prepared',manifest)
            self.assertEqual(manifest['agent_request']['fork_turns'],'none')
            self.assertFalse(manifest['dispatch_authorized'])
            self.assertEqual(before,helper.state.read_bytes() if helper.state.exists() else None)
            observed.append(manifest['stable_prefix_ref']['sha256'])
            return json.loads(read_raw(store,manifest['preparation_ref']['sha256']))
        with patch.object(helper,'_prepare',side_effect=prepare_with_efficiency):
            helper.test_parent_dispatch_integration_acceptance_retry_and_restart()
        self.assertGreaterEqual(len(observed),1)
