"""Frozen namespace reads preserve original evidence and reject source edits."""
from copy import deepcopy
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import compile_workflow, candidate_fingerprint, record_transition, run_check, workflow_status
from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.frozen_workflow import bind_frozen_workflow, frozen_status
from ub_execute.workflow_v2.snapshot_execution import capture_snapshot


class FrozenWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'repo'
        self.root.mkdir()
        self.value = fixture(self.root)
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nOK")']
        self.workflow = compile_workflow(self.value, self.root)
        self.journal = self.root / '.state/journal.jsonl'
        self.candidate = candidate_fingerprint(self.workflow, self.root)
        ack = record_transition(self.workflow, self.journal, None, 'candidate',
                               {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'})
        check = run_check(self.workflow, 'core', self.root)
        record_transition(self.workflow, self.journal, ack['head'], 'check', {'type': 'check', 'evidence': check})
        for args in [['init', '-q'], ['config', 'user.email', 'fixture@example.invalid'],
                     ['config', 'user.name', 'Fixture'], ['add', 'src', 'tests', '.specs', 'context.md']]:
            result = subprocess.run(['git', '-C', str(self.root), *args],capture_output=True,text=True)
            if result.returncode:
                self.fail(result.stderr)
        subprocess.run(['git', '-c', 'commit.gpgsign=false', '-C', str(self.root), 'commit', '-qm', 'Frozen fixture'],check=True,capture_output=True)
        commit = subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'],text=True).strip()
        tracked = set(subprocess.check_output(['git', '-C', str(self.root), 'ls-files'],text=True).splitlines())
        records = {p.relative_to(self.root).as_posix():p.read_bytes() for p in (self.root/'.state').rglob('*')
                   if p.is_file() and p.relative_to(self.root).as_posix() not in tracked and not p.name.endswith('.lock')}
        self.snapshot = capture_snapshot(str(self.root), commit,
                         {key: 'a'*64 for key in ['package_sha256','approval_sha256','policy_sha256','evidence_sha256']},
                         str(Path(self.tmp.name)/'verification'), record_files=records,
                         record_bindings={'base_workflow':self.workflow,'base_compiled_sha256':digest_json(self.workflow),
                                          'journal_relative':'.state/journal.jsonl'})
        self.view = bind_frozen_workflow(self.workflow,self.snapshot,'.state/journal.jsonl')

    def test_original_mutation_does_not_change_frozen_evidence(self):
        prior = self.journal.read_bytes()
        frozen = frozen_status(self.view)['status']
        self.assertEqual(frozen['candidate'],self.candidate)
        self.assertTrue(frozen['required_gates']['candidate_current'])
        self.assertTrue(frozen['required_gates']['required_checks_pass'])
        path = self.root/'src/one.py'
        path.write_text('changed = True\n')
        self.assertFalse(workflow_status(self.workflow,self.journal)['required_gates']['candidate_current'])
        self.assertEqual(frozen_status(self.view)['status'],frozen)
        self.assertEqual(self.journal.read_bytes(),prior)

    def test_frozen_definition_cannot_weaken_the_contract(self):
        bad=deepcopy(self.view)
        bad['input']['checks']=[]
        with self.assertRaises(WorkflowError):frozen_status(bad)
        with self.assertRaises(WorkflowError):
            record_transition(self.view,self.journal,None,'invalid',{'type':'candidate'})

    def test_snapshot_record_tampering_blocks_read(self):
        path=Path(self.snapshot['workspace'])/'.state/journal.jsonl'
        path.chmod(0o600)
        path.write_text('')
        with self.assertRaises(WorkflowError):frozen_status(self.view)


if __name__ == '__main__':
    unittest.main()
