"""Regressions for native parser ownership, identity, and source spans."""

import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_workflow_v2_code_context import CodeContextCase, PARSER_CACHE, REPO
from test_workflow_v2_code_context_edges import FakeEmbedder
from ub_execute.workflow_v2 import WorkflowError, code_context


class ParserRuntimeIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.cache = Path(self.temp.name)
        self.grammar = self.cache / 'tree-sitter-language-pack/v1.23.1/libs/libtree_sitter_tsx.dylib'
        self.grammar.parent.mkdir(parents=True)
        self.grammar.write_bytes(b'grammar-one')
        self.binding = self.cache / 'binding.so'
        self.binding.write_bytes(b'binding-one')
        self.pack = self.cache / 'pack.so'
        self.pack.write_bytes(b'pack-one')
        import tree_sitter
        import tree_sitter._binding
        import tree_sitter_language_pack._native
        self.version = '0.26.1'
        self.stack = [
            patch('importlib.metadata.version', side_effect=lambda name: self.version if name == 'tree-sitter' else '1.23.1'),
            patch.object(tree_sitter, '__version__', '0.26.1'),
            patch.object(tree_sitter._binding, '__file__', str(self.binding)),
            patch.object(tree_sitter_language_pack._native, '__file__', str(self.pack)),
        ]
        for context in self.stack:
            context.start()
            self.addCleanup(context.stop)
        if hasattr(code_context._parser_identity, 'cache_clear'):
            code_context._parser_identity.cache_clear()
            self.addCleanup(code_context._parser_identity.cache_clear)

    def identity(self):
        return code_context._parser_identity('tsx', str(self.cache))

    def test_binding_binary_changes_invalidate_identity_without_process_restart(self):
        before = self.identity()
        self.binding.write_bytes(b'binding-two')
        self.assertNotEqual(before, self.identity())

    def test_pack_binary_and_grammar_changes_invalidate_identity(self):
        before = self.identity()
        self.pack.write_bytes(b'pack-two')
        changed_pack = self.identity()
        self.assertNotEqual(before, changed_pack)
        self.grammar.write_bytes(b'grammar-two')
        self.assertNotEqual(changed_pack, self.identity())

    def test_platform_changes_invalidate_identity(self):
        before = self.identity()
        with patch('platform.machine', return_value='different-architecture'):
            self.assertNotEqual(before, self.identity())

    def test_interpreter_abi_changes_invalidate_identity(self):
        before = self.identity()
        with patch('sysconfig.get_config_var', return_value='different-abi'):
            self.assertNotEqual(before, self.identity())

    def test_known_defective_or_loaded_mismatched_binding_is_rejected(self):
        self.version = '0.26.0'
        with self.assertRaisesRegex(WorkflowError, '0.26.0'):
            self.identity()
        self.version = '0.26.2'
        with self.assertRaisesRegex(WorkflowError, 'restart'):
            self.identity()


class ParserNativeSpanTests(CodeContextCase):
    def test_new_parser_identity_rebuilds_embeddings_and_preserves_old_generation(self):
        self.write_source('src/example.ts', 'export function example() { return 1; }\n')
        self.commit_sources()
        client = FakeEmbedder()
        original = code_context._parser_identity
        with patch.object(code_context, '_profile', return_value=(client.profile, None, 'profile_configured')), \
                patch.object(code_context, '_with_injected_client', return_value=(client.profile, client)):
            first = self.build(['src/example.ts'])
            warm = self.build(['src/example.ts'])
            with patch.object(code_context, '_parser_identity', side_effect=lambda language, cache: original(language, cache) + '-changed'):
                changed = self.build(['src/example.ts'])
        self.assertEqual(first['generation_sha256'], warm['generation_sha256'])
        self.assertEqual((first['embedding_requests'], warm['embedding_requests'], changed['embedding_requests']), (1, 0, 1))
        self.assertNotEqual(first['generation_sha256'], changed['generation_sha256'])
        self.assertEqual(code_context._read_generation(self.root.resolve(), self.state.resolve(), first['generation_sha256'])[0], first['generation_sha256'])

    def test_point_getters_preserve_reference_counts_above_small_integer_cache(self):
        # Hold the actual tuple integers. Exit directly on a broken binding to avoid another crash dialog.
        program = """
import json, os, sys
from tree_sitter import Point
p = Point(5001, 5002)
row, column = p[0], p[1]
anchors = [row, column] * 64
before = (sys.getrefcount(row), sys.getrefcount(column))
for _ in range(3):
    value = p.row
    del value
    value = p.column
    del value
after = (sys.getrefcount(row), sys.getrefcount(column))
print(json.dumps({'before': before, 'after': after}), flush=True)
os._exit(0 if before == after else 1)
"""
        result = subprocess.run([sys.executable, '-X', 'faulthandler', '-c', program],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        measured = json.loads(result.stdout)
        self.assertEqual(measured['before'], measured['after'])

    def test_native_typescript_and_tsx_spans_survive_indexing_and_normal_shutdown(self):
        paths = []
        for extension in ('ts', 'tsx'):
            for number in range(2):
                source = '// café 😀\r\n' + '\r\n' * 300
                for index in range(80):
                    body = f'return <span>{index}</span>;' if extension == 'tsx' else f'return {index};'
                    source += f'export function item_{index}() {{\r\n  {body}\r\n}}\r\n'
                source += 'export function oversized() {\r\n' + '  const padding = "' + 'x' * 13000 + '";\r\n  return padding;\r\n}\r\n'
                target = f'src/sample{number}.{extension}'
                self.write_source(target, source)
                paths.append(target)
        self.commit_sources()
        program = """
import gc, hashlib, json, pathlib, sqlite3, sys
from ub_execute.workflow_v2.code_context import code_index
root, state, cache, paths = sys.argv[1:]
paths = json.loads(paths)
for attempt in range(3):
    result = code_index(root, state, parser_cache_dir=cache, paths=paths)
    assert result['indexed_chunk_count'] == 320, result['indexed_chunk_count']
    assert len(result['unsupported_chunks']) == 4
    with sqlite3.connect(pathlib.Path(state) / 'code-context.sqlite3') as db:
        rows = db.execute('SELECT path,text,start_byte,end_byte,start_line,end_line,source_sha256 FROM chunks WHERE generation_sha256=?', (result['generation_sha256'],)).fetchall()
    assert len(rows) == 320
    for path, text, start, end, first, last, source_sha in rows:
        raw = (pathlib.Path(root) / path).read_bytes()
        assert text.encode() == raw[start:end]
        assert source_sha == hashlib.sha256(raw).hexdigest()
        assert first == raw[:start].count(b'\\n') + 1
        assert last == raw[:end - 1].count(b'\\n') + 1
        assert first > 256
    for span in result['unsupported_chunks']:
        raw = (pathlib.Path(root) / span['path']).read_bytes()
        start = raw.index(b'export function oversized')
        end = raw.rindex(b'}') + 1
        assert span['start_line'] == raw[:start].count(b'\\n') + 1
        assert span['end_line'] == raw[:end - 1].count(b'\\n') + 1
    gc.collect()
print(json.dumps({'chunks': 320, 'unsupported': 4, 'iterations': 3}))
"""
        env = dict(os.environ, PYTHONPATH=str(REPO / 'src') + os.pathsep + str(REPO / 'tests'))
        result = subprocess.run([sys.executable, '-X', 'faulthandler', '-c', program,
            str(self.root), str(self.state), str(PARSER_CACHE), json.dumps(paths)],
            capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)['chunks'], 320)

    def test_parser_change_during_embedding_cannot_publish_generation(self):
        self.write_source('src/example.ts', 'export function example() { return 1; }\n')
        self.commit_sources()
        original = code_context._parser_identity
        changed = False

        def identity(language, cache):
            return original(language, cache) + ('changed' if changed else '')

        def embed(*args):
            nonlocal changed
            changed = True
            return {}, {}, 0, 'unavailable', 'embedding_not_requested'

        with patch.object(code_context, '_parser_identity', side_effect=identity), \
                patch.object(code_context, '_embed_chunks', side_effect=embed):
            with self.assertRaisesRegex(WorkflowError, 'Parser identity changed'):
                self.build(['src/example.ts'])
        self.assertFalse((self.state / 'code-context.sqlite3').exists())


if __name__ == '__main__':
    unittest.main()
