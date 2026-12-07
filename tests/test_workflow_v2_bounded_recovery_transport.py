"""Route explicit recovery requests without changing preceding tools."""
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.runtime import Runtime
from ub_execute.tools import call, catalog


class RecoveryTransportTests(unittest.TestCase):
    def test_explicit_recovery_routes_the_exact_request(self):
        request = {'workflow':{},'state_path':'/repo/.state/journal.jsonl','expected_head':'a'*64,
                   'idempotency_key':'recovery-once','owner_agent_id':'owner','orchestrator_id':'orchestrator',
                   'policy_ref':{'path':'.state/policy.json','sha256':'b'*64},
                   'diagnosis_refs':[{'path':'.state/diagnosis.json','sha256':'c'*64}],
                   'finding_ids':['TEST-TIMER-CLEANUP']}
        with tempfile.TemporaryDirectory() as directory:
            with patch('ub_execute.workflow_v2.recovery.authorize_recovery',return_value={'head':'d'*64}) as authorize:
                self.assertEqual(call(Runtime(directory),'workflow_v2_recovery_authorize',request),{'head':'d'*64})
                authorize.assert_called_once_with(**request)
        self.assertEqual(catalog()[[x['name'] for x in catalog()].index('workflow_v2_run_check_streams')-1]['name'],'workflow_v2_recovery_authorize')
