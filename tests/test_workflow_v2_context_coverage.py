"""Check bounded source-span receipts and exact span coverage."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.context_coverage import read_source_span, verify_context_coverage


class ContextCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source = self.root / 'src/example.tsx'
        self.source.parent.mkdir()
        self.source.write_text('alpha\nβeta\ngamma\ndelta\n', encoding='utf-8')
        self.source_sha = hashlib.sha256(self.source.read_bytes()).hexdigest()

    def read(self, start=1, end=2, path='src/example.tsx', source_sha=None):
        return read_source_span(self.root, path, start, end, source_sha or self.source_sha)

    def test_receipt_binds_exact_utf8_source_span(self):
        receipt = self.read()
        self.assertEqual(receipt['schema'], 'workflow-v2-source-span-receipt')
        self.assertEqual(receipt['version'], 1)
        self.assertEqual(receipt['text'], 'alpha\nβeta\n')
        self.assertEqual(receipt['span_sha256'], hashlib.sha256(receipt['text'].encode()).hexdigest())
        self.assertTrue(receipt['discovery_only'])
        self.assertEqual(receipt['source_sha256'], self.source_sha)
        self.assertEqual(len(receipt['receipt_sha256']), 64)

    def test_receipt_contains_no_more_than_16384_bytes(self):
        self.source.write_text('x' * 17000, encoding='utf-8')
        source_sha = hashlib.sha256(self.source.read_bytes()).hexdigest()
        with self.assertRaises(WorkflowError):
            self.read(1, 1, source_sha=source_sha)

    def test_rejects_stale_digest_and_out_of_range_lines(self):
        with self.assertRaises(WorkflowError):
            self.read(source_sha='0' * 64)
        with self.assertRaises(WorkflowError):
            self.read(4, 5)
        with self.assertRaises(WorkflowError):
            self.read(0, 1)

    def test_rejects_invalid_types_including_boolean_line_numbers(self):
        for root, path, start, end, digest in (
                (self.root, 'src/example.tsx', True, 1, self.source_sha),
                (self.root, 'src/example.tsx', 1, False, self.source_sha),
                (self.root, '../outside.ts', 1, 1, self.source_sha),
                (self.root, 'src/example.tsx', 1, 1, True),
                (None, 'src/example.tsx', 1, 1, self.source_sha)):
            with self.subTest(path=path, start=start, end=end):
                with self.assertRaises(WorkflowError):
                    read_source_span(root, path, start, end, digest)

    def test_rejects_generated_sensitive_and_unsupported_paths(self):
        for path in ('.state/secret.ts', 'node_modules/pkg/index.ts', '.env.local',
                     'src/credentials.ts', 'src/example.json'):
            with self.subTest(path=path):
                with self.assertRaises(WorkflowError):
                    self.read(path=path)

    def test_rejects_symlink_components_and_invalid_utf8(self):
        outside = self.root.parent / 'outside-context.ts'
        outside.write_text('outside\n', encoding='utf-8')
        linked_dir = self.root / 'linked'
        linked_dir.symlink_to(outside.parent, target_is_directory=True)
        digest = hashlib.sha256(outside.read_bytes()).hexdigest()
        with self.assertRaises(WorkflowError):
            self.read(path='linked/outside-context.ts', source_sha=digest)
        invalid = self.root / 'src/invalid.ts'
        invalid.write_bytes(b'valid\n\xff\n')
        with self.assertRaises(WorkflowError):
            self.read(path='src/invalid.ts', source_sha=hashlib.sha256(invalid.read_bytes()).hexdigest())

    def test_read_only_operation_does_not_change_repository_files(self):
        before = {path.relative_to(self.root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                  for path in self.root.rglob('*') if path.is_file()}
        self.read()
        after = {path.relative_to(self.root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in self.root.rglob('*') if path.is_file()}
        self.assertEqual(before, after)

    def test_verifier_accepts_complete_union_and_deduplicates_overlap(self):
        first = self.read(1, 3)
        overlap = self.read(3, 4)
        report = verify_context_coverage(self.root, [first, first, overlap], [
            {'path': 'src/example.tsx', 'source_sha256': self.source_sha, 'start_line': 1, 'end_line': 4},
        ])
        self.assertTrue(report['valid'])
        self.assertTrue(report['discovery_only'])
        self.assertEqual(len(report['covered_spans']), 1)
        self.assertEqual(report['covered_spans'][0]['start_line'], 1)
        self.assertEqual(report['covered_spans'][0]['end_line'], 4)

    def test_verifier_rejects_gaps_and_out_of_range_requirements(self):
        first = self.read(1, 2)
        last = self.read(4, 4)
        required = [{'path': 'src/example.tsx', 'source_sha256': self.source_sha,
                     'start_line': 1, 'end_line': 4}]
        with self.assertRaises(WorkflowError):
            verify_context_coverage(self.root, [first, last], required)
        outside = [{'path': 'src/example.tsx', 'source_sha256': self.source_sha,
                    'start_line': 1, 'end_line': 99}]
        with self.assertRaises(WorkflowError):
            verify_context_coverage(self.root, [first], outside)

    def test_verifier_rejects_forged_and_stale_receipts(self):
        receipt = self.read(1, 2)
        tampered = dict(receipt, text='forged')
        with self.assertRaises(WorkflowError):
            verify_context_coverage(self.root, [tampered], [
                {'path': 'src/example.tsx', 'source_sha256': self.source_sha, 'start_line': 1, 'end_line': 2},
            ])
        self.source.write_text('changed\n', encoding='utf-8')
        with self.assertRaises(WorkflowError):
            verify_context_coverage(self.root, [receipt], [
                {'path': 'src/example.tsx', 'source_sha256': self.source_sha, 'start_line': 1, 'end_line': 2},
            ])


if __name__ == '__main__':
    unittest.main()
