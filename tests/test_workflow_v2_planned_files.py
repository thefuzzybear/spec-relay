"""Exercise planned-file setup with real parent claims and Git indexing."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.parent_api import parent_action
import test_workflow_v2_parent_api as fixtures


class PlannedFilesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.paths = ['src/new/helper.ts', 'src/new/helper.test.ts']
        package = fixtures.ParentApiTests().approved_package(self.root, planned_paths=self.paths)
        self.state = str(self.root / '.state/parent')
        parent_action(self.state,'create',{'package':package})
        claim = parent_action(self.state,'claim',{'task_id':'A','owner':'owner','claim_key':'claim'})
        self.request = {'task_id':'A','owner':'owner','fence':claim['fence'],
                        'repository_root':str(self.root),'paths':self.paths}

    def run_setup(self, **changes):
        return parent_action(self.state,'scaffold_planned',{**self.request, **changes})

    def test_empty_slots_are_indexed_audited_and_exactly_replayed(self):
        result = self.run_setup()
        self.assertFalse(result['execution_ready'])
        self.assertFalse(result['acceptance_evidence'])
        for path in self.paths:
            self.assertEqual((self.root/path).read_bytes(), b'')
        tracked = subprocess.check_output(['git','-C',str(self.root),'ls-files'],text=True)
        self.assertTrue(all(path in tracked.splitlines() for path in self.paths))
        self.assertEqual(result,self.run_setup())
        (self.root/self.paths[0]).write_text('export const value = 1;')
        with self.assertRaisesRegex(WorkflowError,'already exists or changed'):
            self.run_setup()

    def test_existing_files_symlinks_unknown_paths_and_stale_claim_cannot_write(self):
        for changes in ({'paths':['src/value.py']},{'paths':['src/unapproved.ts']},
                        {'paths':['../escape.ts']},{'owner':'other'},{'fence':0}):
            with self.subTest(changes=changes), self.assertRaises(WorkflowError):
                self.run_setup(**changes)
        outside = self.root/'outside'
        outside.mkdir()
        (self.root/'src/new').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(WorkflowError):
            self.run_setup()
        self.assertEqual(list(outside.iterdir()), [])

    def test_existing_empty_file_is_not_claimed_as_tool_creation(self):
        (self.root/'src/new').mkdir()
        (self.root/self.paths[0]).touch()
        with self.assertRaisesRegex(WorkflowError,'already exists'):
            self.run_setup()
        self.assertFalse((self.root/self.paths[1]).exists())

    def test_failure_after_creation_resumes_from_persisted_intent(self):
        from ub_execute.workflow_v2.planned_files import _git
        def interrupted(root, *args):
            if '--intent-to-add' in args:
                raise WorkflowError('Simulated index failure.')
            return _git(root,*args)
        with patch('ub_execute.workflow_v2.planned_files._git',side_effect=interrupted):
            with self.assertRaisesRegex(WorkflowError,'Simulated'):
                self.run_setup()
        result = self.run_setup()
        self.assertEqual([entry['bytes'] for entry in result['files']],[0,0])

    def test_staged_content_cannot_hide_beneath_an_empty_worktree_file(self):
        (self.root/'src/new').mkdir()
        path = self.root/self.paths[0]
        path.write_text('export const stale = true;')
        subprocess.run(['git','-C',str(self.root),'add','--',self.paths[0]],check=True)
        path.unlink()
        before = subprocess.check_output(['git','-C',str(self.root),'diff','--cached'])
        with self.assertRaisesRegex(WorkflowError,'unrelated staged content'):
            self.run_setup()
        self.assertFalse(path.exists())
        self.assertEqual(before,subprocess.check_output(['git','-C',str(self.root),'diff','--cached']))

    def test_magic_looking_paths_do_not_stage_an_unrelated_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            literal = ':(icase)foo'
            package = fixtures.ParentApiTests().approved_package(root, planned_paths=[literal])
            state = str(root/'.state/parent')
            parent_action(state,'create',{'package':package})
            claim = parent_action(state,'claim',{'task_id':'A','owner':'owner','claim_key':'claim'})
            (root/'Foo').write_text('unrelated content')
            parent_action(state,'scaffold_planned',{'task_id':'A','owner':'owner','fence':claim['fence'],
                                                   'repository_root':str(root),'paths':[literal]})
            indexed = subprocess.check_output(['git','-C',str(root),'ls-files'],text=True).splitlines()
            self.assertIn(literal,indexed)
            self.assertNotIn('Foo',indexed)
            self.assertEqual((root/'Foo').read_text(),'unrelated content')


if __name__ == '__main__':
    unittest.main()
