"""Regression checks for runtime overhead reductions."""
import random
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ub_execute.store import Store
from ub_execute import quality


class PerformanceTest(unittest.TestCase):
    def test_read_does_not_wait_for_a_writer_and_cannot_write(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            with store.transaction() as writer:
                store.put(writer, 'sample', {'id': 'one', 'value': 1})
            with store.transaction():
                with store.read() as reader:
                    self.assertEqual(store.get(reader, 'sample', 'one')['value'], 1)
                    with self.assertRaises(sqlite3.OperationalError):
                        reader.execute('DELETE FROM objects')

    def test_combined_fingerprints_match_separate_scopes_and_detect_edits(self):
        from ub_execute.workspace import fingerprint, fingerprints
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(['git', 'init', '-q', directory], check=True)
            (root / 'source.py').write_text('value = 1')
            (root / 'test.py').write_text('assert value == 1')
            scopes = [None, ['test.py'], ['absent.py']]
            expected = [fingerprint(root, scope) for scope in scopes]
            self.assertEqual(fingerprints(root, scopes), expected)
            (root / 'test.py').write_text('assert value == 2')
            changed = fingerprints(root, scopes)
            self.assertNotEqual(changed[0], expected[0])
            self.assertNotEqual(changed[1], expected[1])
            self.assertEqual(changed[2], expected[2])

    def test_crapper_parses_each_file_once(self):
        quality.load_tools()
        from crapper.languages import functions_in_file
        import crapper.analyze
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'sample.py'
            source.write_text('def add(a, b):\n    return a + b\n')
            bundle = Mock()
            bundle.percent_for.return_value = 100
            with patch('crapper.languages.functions_in_file', wraps=functions_in_file) as parse, \
                    patch('crapper.analyze.functions_in_file', parse):
                quality._crapper(root, [source], bundle)
                self.assertEqual(parse.call_count, 1)

    def test_dryer_matches_exhaustive_results(self):
        quality.load_tools()
        from dryer.model import Entry
        from dryer.scan import find_duplicates
        from dryer.shape import jaccard
        rng = random.Random(42)
        entries = [Entry('python', f'{i}.py', 1, 10, 20,
                         frozenset(str(n) for n in rng.sample(range(25), rng.randrange(26))))
                   for i in range(70)]
        for threshold in (0, .3, .8, 1):
            expected = {(a.file, b.file, jaccard(a.fingerprints, b.fingerprints))
                        for i, a in enumerate(entries) for b in entries[i + 1:]
                        if jaccard(a.fingerprints, b.fingerprints) >= threshold}
            actual = {(d.left.file, d.right.file, d.score) for d in find_duplicates(entries, threshold)}
            self.assertEqual(actual, expected)

    def test_dryer_skips_pairs_that_cannot_reach_threshold(self):
        quality.load_tools()
        from dryer.model import Entry
        from dryer.scan import find_duplicates
        from dryer.shape import jaccard
        entries = [Entry('python', 'a.py', 1, 10, 20, frozenset({'a'})),
                   Entry('python', 'b.py', 1, 10, 20, frozenset(str(i) for i in range(100)))]
        with patch('dryer.scan.jaccard', wraps=jaccard) as compare:
            self.assertEqual(find_duplicates(entries, .8), [])
            self.assertEqual(compare.call_count, 0)
