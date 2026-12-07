"""Parent transport rejects malformed requests without inventing execution."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.workflow_v2.contracts import WorkflowError,digest_json,sha256
from ub_execute.workflow_v2.parent_api import parent_action,parent_status,package_compile
from ub_execute import tools


class ParentApiTests(unittest.TestCase):
    def approved_package(self,root,*,acceptance_refs=None,acceptance=None,baseline_revision=None,planned_paths=()):
        from ub_execute.workflow_v2.execution_package import _artifact_hashes
        package=root/'.specs/example'
        package.mkdir(parents=True)
        artifacts={'spec.json':{'requirements':[{'id':'R1','behavior':'Return the doubled integer.','acceptance':['Two returns four.'] if acceptance is None else acceptance}],'decisions':[]},
                   'tasks.json':{'tasks':[{'id':'A','requirementIds':['R1'],'acceptanceRefs':['R1-AC01'] if acceptance_refs is None else acceptance_refs,
                         'dependencies':[],'targetFiles':[{'path':'src/value.py'}]}]},
                   'context.json':{},'context_manifest.json':{},'traceability_matrix.json':{}}
        artifacts['tasks.json']['tasks'][0]['targetFiles'].extend(
            {'path':path,'status':'planned'} for path in planned_paths)
        for name,value in artifacts.items():(package/name).write_text(json.dumps(value))
        (root/'src').mkdir();(root/'src/value.py').write_text('def double(value):\n    return value * 2\n')
        for args in [['init','-q'],['config','user.name','Fixture'],['config','user.email','fixture@example.invalid'],
                     ['add','.specs','src'],['-c','commit.gpgsign=false','commit','-qm','Initial fixture']]:
            subprocess.run(['git','-C',str(root),*args],check=True,capture_output=True)
        baseline={'repository_root':str(root),'git_sha':baseline_revision or subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()}
        policy={'schema':'bog-forge-execution-policy','version':1,'budgets':{'A':{'max_attempts':3,'max_calls':32}}}
        approval={'schema':'delegation-plan-review','version':1,'authority':'user','decision':'approved',
                  'reviewed_artifacts':{'spec':{'path':'.specs/example/spec.json','sha256':sha256((package/'spec.json').read_bytes())},
                   'package':{'.specs/example/'+name:{'sha256':sha256((package/name).read_bytes()),'bytes':(package/name).stat().st_size} for name in artifacts}}}
        receipt={'schema':'bog-forge-host-authority-receipt-v1','authority':'user','basis':'current_request',
                 'source_locator':'Unit-test approval fixture, not a real user approval.',
                 'approved_package_sha256':digest_json(_artifact_hashes(package)),
                 'approved_policy_sha256':digest_json(policy),'approved_baseline_sha256':digest_json(baseline)}
        return package_compile(str(package),str(root),{'approval':approval,'policy':policy,'baseline':baseline,'authority_receipt':receipt})

    def test_real_package_parent_resume_preserves_claim_and_counters(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            package=self.approved_package(root)
            state=str(root/'.state/parent')
            status=parent_action(state,'create',{'package':package})
            self.assertEqual(status['total_tasks'],1)
            claim=parent_action(state,'claim',{'task_id':'A','owner':'owner','claim_key':'claim-1'})
            self.assertEqual(claim['state'],'claimed')
            with self.assertRaisesRegex(WorkflowError,'prepared child'):
                parent_action(state,'dispatch',{'task_id':'A','owner':'owner','fence':claim['fence'],'child_id':'unprepared'})
            resumed=parent_action(state,'create',{'package':package})
            self.assertEqual(resumed['tasks'][0]['state'],'claimed')
            self.assertEqual(resumed['tasks'][0]['dispatches'],0)
            before={p.relative_to(root).as_posix():p.read_bytes() for p in (root/'.state/parent').rglob('*') if p.is_file()}
            self.assertFalse(parent_status(state)['full_spec_accepted'])
            after={p.relative_to(root).as_posix():p.read_bytes() for p in (root/'.state/parent').rglob('*') if p.is_file()}
            self.assertEqual(before,after)

    def test_read_status_does_not_create_missing_state(self):
        with tempfile.TemporaryDirectory() as root:
            state=Path(root)/'missing'
            with self.assertRaises(WorkflowError):parent_status(str(state))
            self.assertFalse(state.exists())

    def test_invalid_operation_types_do_not_mutate_state(self):
        with tempfile.TemporaryDirectory() as root:
            state=Path(root)/'missing'
            cases=[('unknown',{}),('claim',{'task_id':'A'}),
                   ('dispatch',{'task_id':'A','owner':'owner','fence':True,'child_id':'child'})]
            for operation,request in cases:
                with self.subTest(operation=operation),self.assertRaises(WorkflowError):
                    parent_action(str(state),operation,request)
                self.assertFalse(state.exists())

    def test_package_options_are_explicit(self):
        with self.assertRaises(WorkflowError):
            package_compile('/missing','/missing',{'authorize':True})

    def test_parent_call_reservations_preserve_budget_across_resume(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            package=self.approved_package(root)
            state=str(root/'.state/parent')
            parent_action(state,'create',{'package':package})
            request={'task_id':'A','call_key':'review-1','role':'review',
                     'agent_id':'/root/security_reviewer','requested_model':'gpt-6-luna','resources':{}}
            first=parent_action(state,'reserve_call',request)
            self.assertEqual(first['call_count'],1)
            repeated=parent_action(state,'reserve_call',request)
            self.assertTrue(repeated['replayed'])
            self.assertEqual(repeated['call_count'],1)
            with self.assertRaisesRegex(WorkflowError,'another assignment'):
                parent_action(state,'reserve_call',{**request,'agent_id':'/root/other_reviewer'})
            with self.assertRaises(WorkflowError):
                parent_action(state,'reserve_call',{**request,'task_id':'foreign','call_key':'foreign'})

    def test_cli_parent_action_creates_and_claims_real_state(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            package=self.approved_package(root)
            state=str(root/'.state/parent')
            request_path=root/'request.json'
            project=Path(__file__).resolve().parents[1]
            env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=str(project/'src'))
            for operation,request in [('create',{'package':package}),
                        ('claim',{'task_id':'A','owner':'owner','claim_key':'cli-claim'})]:
                request_path.write_text(json.dumps(request))
                result=subprocess.run([sys.executable,'-m','ub_execute.workflow_v2','parent-action',
                        '--state-dir',state,'--operation',operation,'--request',str(request_path)],
                        capture_output=True,text=True,env=env,cwd=project,timeout=30)
                self.assertEqual(result.returncode,0,result.stderr)
                value=json.loads(result.stdout)
                self.assertIsInstance(value,dict)
            self.assertEqual(parent_status(state)['tasks'][0]['state'],'claimed')

    def test_existing_permissive_parent_directory_is_rejected_before_publish(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            package=self.approved_package(root)
            state=root/'.state/parent'
            state.mkdir(parents=True,mode=0o755)
            state.chmod(0o755)
            with self.assertRaisesRegex(WorkflowError,'private'):
                parent_action(str(state),'create',{'package':package})
            self.assertFalse((state/'execution-package.json').exists())

    def test_parent_publication_never_exposes_partial_json_or_replaces_a_record(self):
        from ub_execute.workflow_v2.parent_run import _publish,_read
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'record.json'
            with patch('ub_execute.workflow_v2.parent_run.os.link',side_effect=OSError('simulated interruption')):
                with self.assertRaises(OSError):_publish(path,{'original':True})
            self.assertFalse(path.exists())
            _publish(path,{'original':True})
            self.assertEqual(_read(path),{'original':True})
            with self.assertRaises(FileExistsError):_publish(path,{'replacement':True})
            self.assertEqual(_read(path),{'original':True})

    def test_missing_requirement_or_canonical_criterion_links_prevent_admission(self):
        for options in ({'acceptance_refs':[]},
                        {'acceptance':['Two returns four.','Three returns six.']}):
            with self.subTest(options=options),tempfile.TemporaryDirectory() as folder:
                root=Path(folder).resolve()
                package=self.approved_package(root,**options)
                state=root/'.state/parent'
                with self.assertRaisesRegex(WorkflowError,'explicit task link'):
                    parent_action(str(state),'create',{'package':package})
                self.assertFalse(state.exists())
    def test_deep_parent_graph_does_not_depend_on_python_recursion_limit(self):
        from ub_execute.workflow_v2.parent_coordinator import validate_graph
        graph=[{'id':str(index),'dependencies':[str(index-1)] if index else [],
                'paths':['src/'+str(index)+'.py']} for index in range(4096)]
        self.assertEqual(len(validate_graph(graph)),4096)
        graph[0]['dependencies']=['4095']
        with self.assertRaisesRegex(WorkflowError,'cycle'):
            validate_graph(graph)

    def test_approved_but_unbound_baseline_cannot_create_parent_state(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            package=self.approved_package(root,baseline_revision='f'*40)
            self.assertTrue(package['approval_verified'])
            state=root/'.state/parent'
            with self.assertRaisesRegex(WorkflowError,'baseline'):
                parent_action(str(state),'create',{'package':package})
            self.assertFalse(state.exists())

    def test_added_tools_have_independent_catalog_objects(self):
        first=tools.catalog()
        tool=next(item for item in first if item['name']=='workflow_v2_parent_action')
        tool['inputSchema']['properties'].clear()
        current=next(item for item in tools.catalog() if item['name']=='workflow_v2_parent_action')
        self.assertEqual(set(current['inputSchema']['properties']),{'state_dir','operation','request'})
        status=next(item for item in tools.catalog() if item['name']=='workflow_v2_parent_status')
        self.assertTrue(status['annotations']['readOnlyHint'])


if __name__ == '__main__':
    unittest.main()
