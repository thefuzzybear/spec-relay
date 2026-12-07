"""Test committed candidate observation and its authority limits."""
import copy
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.workflow_v2.candidate_snapshot import inspect_candidate, verify_candidate
from ub_execute.workflow_v2.contracts import WorkflowError


class CandidateSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'fixture')
        (self.root / 'example.txt').write_text('original\n')
        self.git('add', 'example.txt')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').strip()
        self.bindings = {k: 'a' * 64 for k in ('package_sha256', 'approval_sha256', 'policy_sha256', 'evidence_sha256')}

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True, stderr=subprocess.PIPE)

    def test_commit_observation_is_stable_even_when_live_file_changes(self):
        observed = inspect_candidate(str(self.root), self.commit, self.bindings)
        (self.root / 'example.txt').write_text('changed\n')
        self.assertTrue(verify_candidate(str(self.root), observed))
        self.assertFalse(observed['workspace_fenced'])
        self.assertFalse(observed['authority_verified'])
        self.assertFalse(observed['external_effects_fenced'])

    def test_rejects_changed_observation_and_approval_binding(self):
        observed = inspect_candidate(str(self.root), self.commit, self.bindings)
        for key, value in [('commit', 'b' * 40), ('tree', 'b' * 40), ('authority_verified', True)]:
            changed = copy.deepcopy(observed)
            changed[key] = value
            self.assertFalse(verify_candidate(str(self.root), changed))
        changed = copy.deepcopy(observed)
        changed['bindings']['approval_sha256'] = 'b' * 64
        self.assertFalse(verify_candidate(str(self.root), changed))

    def test_new_commit_changes_candidate_identity(self):
        old = inspect_candidate(str(self.root), self.commit, self.bindings)
        (self.root / 'example.txt').write_text('new\n')
        self.git('add', 'example.txt')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'next')
        new = inspect_candidate(str(self.root), self.git('rev-parse', 'HEAD').strip(), self.bindings)
        self.assertNotEqual(old['observation_sha256'], new['observation_sha256'])

    def test_symlink_tree_and_noncommit_are_rejected(self):
        os.symlink('example.txt', self.root / 'link')
        self.git('add', 'link')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'link')
        with self.assertRaisesRegex(WorkflowError, 'unsupported'):
            inspect_candidate(str(self.root), self.git('rev-parse', 'HEAD').strip(), self.bindings)
        with self.assertRaises(WorkflowError):
            inspect_candidate(str(self.root), 'c' * 40, self.bindings)

    def test_malformed_bindings_rejected(self):
        for binding in ({}, {**self.bindings, 'policy_sha256': 'x'}, {**self.bindings, 'extra': 'a' * 64}):
            with self.subTest(binding=binding), self.assertRaises(WorkflowError):
                inspect_candidate(str(self.root), self.commit, binding)

    def test_git_replacement_cannot_change_candidate_identity(self):
        before = inspect_candidate(str(self.root), self.commit, self.bindings)
        (self.root / 'example.txt').write_text('replacement\n')
        self.git('add', 'example.txt')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'replacement')
        replacement = self.git('rev-parse', 'HEAD').strip()
        self.git('replace', self.commit, replacement)
        self.assertEqual(before, inspect_candidate(str(self.root), self.commit, self.bindings))
        self.assertTrue(verify_candidate(str(self.root), before))

    def test_tree_entry_and_output_limits_fail_closed(self):
        with patch('ub_execute.workflow_v2.candidate_snapshot._MAX_TREE_ENTRIES', 0):
            with self.assertRaisesRegex(WorkflowError, 'limit'):
                inspect_candidate(str(self.root), self.commit, self.bindings)
        with patch('ub_execute.workflow_v2.candidate_snapshot._MAX_GIT_OUTPUT', 10):
            with self.assertRaisesRegex(WorkflowError, 'limit'):
                inspect_candidate(str(self.root), self.commit, self.bindings)

    def test_git_environment_cannot_redirect_repository(self):
        before = inspect_candidate(str(self.root), self.commit, self.bindings)
        with tempfile.TemporaryDirectory() as other:
            other_root = Path(other)
            subprocess.check_call(['git', 'init', '-q', str(other_root)])
            with patch.dict(os.environ, {'GIT_DIR': str(other_root / '.git'), 'GIT_WORK_TREE': str(other_root),
                                         'GIT_INDEX_FILE': str(other_root / 'index'),
                                         'GIT_OBJECT_DIRECTORY': str(other_root / '.git/objects')}):
                self.assertEqual(before, inspect_candidate(str(self.root), self.commit, self.bindings))


if __name__ == '__main__':
    unittest.main()
