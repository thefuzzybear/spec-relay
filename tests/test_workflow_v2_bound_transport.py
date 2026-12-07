"""Keep the preceding proof tool separate from the additive support tool."""
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.runtime import Runtime
from ub_execute.tools import call, catalog


class BoundProofTransportTests(unittest.TestCase):
    def test_new_tool_routes_exact_arguments_without_changing_the_old_tool(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory)
            args = {'workflow':{},'contract_id':'proof','phase':'red','repository_root':'/repo'}
            with patch('ub_execute.workflow_v2.native_proofs.run_native_proof',return_value={'legacy':True}) as legacy:
                self.assertEqual(call(runtime,'workflow_v2_native_proof_run',args),{'legacy':True})
                legacy.assert_called_once_with({},'proof','red','/repo')
            args['support_inputs'] = ['vitest.setup.ts']
            with patch('ub_execute.workflow_v2.native_proofs.run_native_proof_bound',return_value={'bound':True}) as bound:
                self.assertEqual(call(runtime,'workflow_v2_native_proof_bound',args),{'bound':True})
                bound.assert_called_once_with(**args)
            names = [item['name'] for item in catalog()]
            self.assertEqual(names[names.index('workflow_v2_native_proof_bound'):names.index('workflow_v2_native_proof_bound')+2],[ 'workflow_v2_native_proof_bound','workflow_v2_recovery_authorize'])
            legacy = next(item for item in catalog() if item['name']=='workflow_v2_native_proof_run')
            self.assertEqual(legacy['inputSchema']['required'],['workflow','contract_id','phase','repository_root'])
