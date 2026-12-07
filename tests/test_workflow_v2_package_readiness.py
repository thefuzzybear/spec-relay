"""Read-only package admission diagnostics."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.package_readiness import inspect_package


class PackageReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.spec = {'requirements': [{'id': 'R1'}], 'decisions': []}
        self.pack = {'tasks': [{'id': 'A', 'requirementIds': ['R1'], 'dependencies': [], 'targetFiles': [{'path': 'src/a.py'}]},
                               {'id': 'B', 'requirementIds': ['R1'], 'dependencies': ['A'], 'targetFiles': [{'path': 'src/b.py'}]}]}
        self.write()

    def write(self):
        (self.root / 'spec.json').write_text(json.dumps(self.spec))
        (self.root / 'tasks.json').write_text(json.dumps(self.pack))

    def test_report_is_read_only_and_never_grants_approval(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        with patch.object(Path, 'write_text', side_effect=AssertionError('unexpected write')), \
                patch.object(Path, 'write_bytes', side_effect=AssertionError('unexpected write')), \
                patch.object(Path, 'mkdir', side_effect=AssertionError('unexpected directory creation')):
            result = inspect_package(str(self.root), str(self.root))
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(result['tasks'][1]['depends_on'], ['A'])
        self.assertIn('approval_not_checked', {x['code'] for x in result['blockers']})
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})

    def test_repository_target_symlink_and_package_symlink_are_detected(self):
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / 'nested').mkdir()
            (self.root / 'src').symlink_to(outside, target_is_directory=True)
            result = inspect_package(str(self.root), str(self.root))
            self.assertIn('target_symlink', {item['code'] for item in result['tasks'][0]['blockers']})
            (self.root / 'linked-package').symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(WorkflowError, 'repository symlink'):
                inspect_package(str(self.root / 'linked-package' / 'nested'), str(self.root))

    def test_unsupplied_repository_does_not_claim_target_checks(self):
        result = inspect_package(str(self.root))
        self.assertIsNone(result['repository_root'])
        self.assertIn('repository_not_checked', {item['code'] for item in result['blockers']})

    def test_cycles_missing_dependencies_and_unsafe_paths_fail(self):
        for change in ('cycle', 'missing', 'path'):
            with self.subTest(change=change):
                self.pack['tasks'][0]['dependencies'] = ['B'] if change == 'cycle' else ['C'] if change == 'missing' else []
                self.pack['tasks'][0]['targetFiles'][0]['path'] = '../outside' if change == 'path' else 'src/a.py'
                self.write()
                with self.assertRaises(WorkflowError):
                    inspect_package(str(self.root))

    def test_unresolved_decisions_and_unsupported_handoff_are_explicit(self):
        self.spec['decisions'] = [{'id': 'D8', 'status': 'open'}, {'id': 'D12', 'status': 'proposed'}]
        self.write()
        folder = self.root / 'spec-relay-v2'; folder.mkdir()
        (folder / 'handoff.json').write_text('{"schema":"wrong","version":1}')
        result = inspect_package(str(self.root))
        self.assertEqual({x['decision_id'] for x in result['blockers'] if x['code'] == 'decision_unresolved'}, {'D8', 'D12'})
        self.assertIn('handoff_unsupported', {x['code'] for x in result['blockers']})

    def test_duplicate_json_keys_and_wrong_shapes_fail(self):
        (self.root / 'tasks.json').write_text('{"tasks":[],"tasks":[]}')
        with self.assertRaises(WorkflowError):
            inspect_package(str(self.root))

    def test_handoff_directory_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / 'handoff.json').write_text('{}')
            (self.root / 'spec-relay-v2').symlink_to(outside, target_is_directory=True)
            with self.assertRaises(WorkflowError):
                inspect_package(str(self.root))
        (self.root / 'tasks.json').write_text('[]')
        with self.assertRaises(WorkflowError):
            inspect_package(str(self.root))

    def test_existing_packages_remain_blocked_without_mutation(self):
        base = Path('/Users/fuzzybear/.codex/worktrees/newton-feedback/backkr-staging/.specs')
        if not (base / 'newton-feedback/tasks.json').is_file() or not (base / 'in-app-help/tasks.json').is_file():
            self.skipTest('Local audit packages are unavailable.')
        newton = inspect_package(str(base / 'newton-feedback'))
        held_out = inspect_package(str(base / 'in-app-help'))
        self.assertEqual(len(newton['tasks']), 16)
        self.assertIn('handoff_unsupported', {x['code'] for x in newton['blockers']})
        self.assertEqual(len(held_out['tasks']), 13)
        self.assertIn('handoff_missing', {x['code'] for x in held_out['blockers']})
        decisions = {x['decision_id'] for x in held_out['blockers'] if x['code'] == 'decision_unresolved'}
        self.assertTrue({'D8', 'D12'} <= decisions)


if __name__ == '__main__':
    unittest.main()
