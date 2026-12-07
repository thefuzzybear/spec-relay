"""Recorded walkthrough artifacts must pass while current and fail after edits."""
import json
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import compile_workflow, candidate_fingerprint, record_transition, workflow_status
from ub_execute.workflow_v2.contracts import sha256


class WalkthroughStatusTests(unittest.TestCase):
    def test_valid_artifact_enables_gate_without_changing_event_schema(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            value = fixture(root)
            value['walkthrough'] = {'required': True, 'reason': 'Application acceptance requires a running build.'}
            workflow = compile_workflow(value, root)
            journal = root / '.state/task.jsonl'
            candidate = candidate_fingerprint(workflow, root)
            ack = record_transition(workflow, journal, None, 'candidate',
                                    {'type': 'candidate', 'owner_agent_id': 'owner', 'candidate_hash': candidate})
            artifact = root / '.state/walkthrough.json'
            artifact.write_text(json.dumps({'schema': 'workflow-v2-walkthrough', 'version': 1,
                                            'candidate_hash': candidate, 'passed': True,
                                            'requirement_ids': ['R1']}))
            record_transition(workflow, journal, ack['head'], 'walkthrough',
                              {'type': 'walkthrough', 'candidate_hash': candidate,
                               'artifact_path': '.state/walkthrough.json', 'artifact_sha256': sha256(artifact.read_bytes())})
            status = workflow_status(workflow, journal)
            self.assertTrue(status['required_gates']['walkthrough_pass'])
            self.assertFalse(status['complete'])
            artifact.write_text('{}')
            self.assertFalse(workflow_status(workflow, journal)['required_gates']['walkthrough_pass'])


if __name__ == '__main__':
    unittest.main()
