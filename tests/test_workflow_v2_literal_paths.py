"""Literal path behavior for bracketed application routes."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from ub_execute.workflow_v2.checks import _hash_path
from ub_execute.workflow_v2.code_context import _tracked_paths
from ub_execute.workflow_v2.contracts import WorkflowError, normalized_repo_path


class LiteralRoutePathTests(unittest.TestCase):
    def test_dynamic_route_segments_are_literal_names(self):
        for path in ('src/app/[id]/page.tsx', 'src/app/[...slug]/route.ts',
                     'src/app/[[...slug]]/page.tsx', 'src/[ab].tsx'):
            self.assertEqual(normalized_repo_path(path, 'scope'), path)

    def test_unsafe_or_pattern_paths_are_rejected(self):
        for path in ('../secret', '/absolute', 'src//file', 'src/./file',
                     'src/../file', 'src\\file', 'src/a\x00b', 'src/*.ts',
                     'src/?.ts', 'src/{a,b}.ts'):
            with self.subTest(path=path), self.assertRaises(WorkflowError):
                normalized_repo_path(path, 'scope')

    def test_fingerprints_use_only_the_literal_route_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dynamic = root / 'src/app/[id]/page.tsx'
            alternative = root / 'src/app/i/page.tsx'
            dynamic.parent.mkdir(parents=True)
            alternative.parent.mkdir(parents=True)
            dynamic.write_text('route')
            alternative.write_text('other')
            before = _hash_path(dynamic, root)
            alternative.write_text('different')
            self.assertEqual(_hash_path(dynamic, root), before)
            dynamic.write_text('changed')
            self.assertNotEqual(_hash_path(dynamic, root), before)

    def test_exact_selection_does_not_expand_bracket_patterns(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            for name in ('src/[ab].tsx', 'src/a.tsx', 'src/b.tsx'):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(name)
            subprocess.run(['git', '-C', str(root), 'add', '--all'], check=True)
            _, selected = _tracked_paths(root, ['src/[ab].tsx'])
            self.assertEqual(selected, ['src/[ab].tsx'])

    def test_literal_bracket_path_does_not_bypass_symlink_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'repo'
            root.mkdir()
            outside = Path(temp) / 'outside'
            outside.write_text('private')
            link = root / '[id]'
            link.symlink_to(outside)
            with self.assertRaises(WorkflowError):
                _hash_path(link, root)

class NativeCoverageLiteralTests(unittest.TestCase):
    def test_route_coverage_pattern_matches_literal_not_character_class(self):
        from ub_execute.workflow_v2.native_proofs import _literal_coverage_glob
        import json
        pattern = _literal_coverage_glob('src/app/[id]/page.tsx')
        matcher = '/Users/fuzzybear/backkr-coding/backkr-staging/node_modules/picomatch'
        if not Path(matcher).is_dir():
            self.skipTest('The installed Vitest glob matcher is unavailable.')
        script = 'const m=require(process.argv[1])(process.argv[2]); console.log(JSON.stringify([m(process.argv[3]),m(process.argv[4])]));'
        output = subprocess.check_output(['node', '-e', script, matcher, pattern,
            'src/app/[id]/page.tsx', 'src/app/i/page.tsx'], text=True)
        self.assertEqual(json.loads(output), [True, False])


if __name__ == '__main__':
    unittest.main()
