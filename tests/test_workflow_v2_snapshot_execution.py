"""Test frozen candidate execution and Git ref compare-and-swap."""
import json
import os
import select
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.snapshot_execution import (
    capture_snapshot, compare_and_swap_ref, rebind_snapshot_record, run_command,
    run_check, validate_receipt, validate_snapshot, _sandbox_command,
)
import ub_execute.workflow_v2.snapshot_execution as snapshot_execution


class SnapshotExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'repo'
        self.root.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'fixture')
        (self.root / 'check.py').write_text('print("ok")\n')
        (self.root / 'source.txt').write_text('frozen\n')
        self.git('add', '.')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'one')
        self.commit = self.git('rev-parse', 'HEAD').strip()
        self.bindings = {key: 'a' * 64 for key in ('package_sha256', 'approval_sha256', 'policy_sha256', 'evidence_sha256')}
        self.verify = Path(self.tmp.name) / 'verify'
        self.snapshot = capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify))

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True, stderr=subprocess.PIPE)

    def test_snapshot_uses_frozen_bytes_after_worktree_mutation(self):
        self.assertTrue(validate_snapshot(self.snapshot, str(self.verify)))
        (self.root / 'source.txt').write_text('live mutation')
        self.assertEqual((Path(self.snapshot['workspace']) / 'source.txt').read_text(), 'frozen\n')
        self.assertTrue(validate_snapshot(self.snapshot, str(self.verify)))

    def test_many_files_use_one_batch_process_and_preserve_exact_bytes(self):
        for index in range(500):
            (self.root / f'bulk-{index:04}.txt').write_bytes(f'candidate {index}\n'.encode())
        self.git('add', '.')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'many files')
        commit = self.git('rev-parse', 'HEAD').strip()
        real_popen = subprocess.Popen
        batch_calls = []

        def counted_popen(command, *args, **kwargs):
            if 'cat-file' in command and '--batch' in command:
                batch_calls.append(command)
            return real_popen(command, *args, **kwargs)

        with patch.object(snapshot_execution.subprocess, 'Popen', side_effect=counted_popen):
            snapshot = capture_snapshot(str(self.root), commit, self.bindings, str(self.verify))
        self.assertEqual(len(batch_calls), 1)
        self.assertEqual((Path(snapshot['workspace']) / 'bulk-0499.txt').read_bytes(), b'candidate 499\n')

    def test_corrupt_batch_header_is_rejected(self):
        self._capture_with_fake_batch("import sys; sys.stdin.buffer.readline(); sys.stdout.buffer.write(b'bad header\\n'); sys.stdout.flush()")

    def test_oversized_batch_blob_is_rejected_from_header(self):
        script = ("import sys; oid=sys.stdin.buffer.readline().strip(); "
                  "sys.stdout.buffer.write(oid+b' blob 67108865\\n'); sys.stdout.flush()")
        self._capture_with_fake_batch(script, 'size limit')

    def test_batch_timeout_and_cancellation_reap_process(self):
        real_popen = subprocess.Popen
        batch_processes = []

        def tracked_popen(command, *args, **kwargs):
            process = real_popen(command, *args, **kwargs)
            if 'cat-file' in command and '--batch' in command:
                batch_processes.append(process)
            return process

        with patch.object(snapshot_execution.subprocess, 'Popen', side_effect=tracked_popen):
            with patch.object(snapshot_execution, '_GIT_BATCH_TIMEOUT_SECONDS', 0):
                with self.assertRaisesRegex(WorkflowError, 'timed out'):
                    capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify))
        self.assertTrue(batch_processes[-1].poll() is not None)

        event = threading.Event()
        event.set()
        with patch.object(snapshot_execution.subprocess, 'Popen', side_effect=tracked_popen):
            with self.assertRaisesRegex(WorkflowError, 'cancelled'):
                capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify),
                                 cancellation_event=event)
        self.assertTrue(batch_processes[-1].poll() is not None)

    def _capture_with_fake_batch(self, script, message='invalid object header'):
        real_popen = subprocess.Popen

        def fake_batch(command, *args, **kwargs):
            if 'cat-file' in command and '--batch' in command:
                return real_popen([sys.executable, '-c', script], *args, **kwargs)
            return real_popen(command, *args, **kwargs)

        with patch.object(snapshot_execution.subprocess, 'Popen', side_effect=fake_batch):
            with self.assertRaisesRegex(WorkflowError, message):
                capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify))

    def test_snapshot_mutation_is_detected(self):
        path = Path(self.snapshot['workspace']) / 'source.txt'
        path.chmod(0o644)
        path.write_text('changed')
        self.assertFalse(validate_snapshot(self.snapshot, str(self.verify)))

    def test_explicit_child_records_and_dependency_files_are_content_bound(self):
        dependency = Path(self.tmp.name) / 'deps'
        dependency.mkdir()
        (dependency / 'package.json').write_text('{"name":"pinned"}')
        snapshot = capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify),
                                   record_files={'child/.state/input.json': b'{"original":true}\n'},
                                   dependency_links={'node_modules': {'root': str(dependency),
                                                                      'files': ['package.json']}})
        self.assertTrue(validate_snapshot(snapshot, str(self.verify)))
        record = Path(snapshot['workspace']) / 'child/.state/input.json'
        self.assertEqual(record.read_bytes(), b'{"original":true}\n')
        self.assertFalse(record.stat().st_mode & 0o222)
        (dependency / 'package.json').write_text('{"name":"changed"}')
        self.assertFalse(validate_snapshot(snapshot, str(self.verify)))

    def test_output_link_is_separate_mutable_storage_and_target_is_bound(self):
        out = Path(self.tmp.name) / 'build-out'
        snapshot = capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify),
                                   output_links={'.next': str(out)})
        self.assertTrue(validate_snapshot(snapshot, str(self.verify)))
        (out / 'artifact.txt').write_text('build result')
        self.assertTrue(validate_snapshot(snapshot, str(self.verify)))
        alternate = Path(self.tmp.name) / 'alternate-out'
        alternate.mkdir()
        link = Path(snapshot['workspace']) / '.next'
        link.unlink()
        link.symlink_to(alternate)
        self.assertFalse(validate_snapshot(snapshot, str(self.verify)))

    def test_output_link_rejects_source_overlap_before_creating_target(self):
        out = Path(self.tmp.name) / 'must-not-exist'
        with self.assertRaisesRegex(WorkflowError, 'overlaps a source'):
            capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify),
                             output_links={'source.txt': str(out)})
        self.assertFalse(out.exists())

    def test_writer_during_check_invalidates_snapshot_bound_receipt(self):
        command = [sys.executable, '-c',
                   'import os,pathlib; p=pathlib.Path("source.txt"); os.chmod(p,0o644); p.write_text("tampered")']
        receipt = run_command(self.snapshot, command, require_sandbox=False)
        self.assertFalse(receipt['snapshot_valid'])
        self.assertFalse(validate_receipt(self.snapshot, receipt))

    def test_check_receipt_binds_snapshot_and_nonzero_exit(self):
        manifest = {'schema': 'workflow-v2-check-manifest', 'bindings': self.bindings,
                    'checks': [{'id': 'ok', 'argv': [sys.executable, 'check.py'], 'cwd': '.',
                                'environment': {'PATH': '/usr/bin:/bin'}}]}
        result = run_check(self.snapshot, 'ok', manifest, require_sandbox=False)
        self.assertTrue(result['passed'])
        self.assertFalse(result['receipt']['sandbox_enforced'])
        self.assertTrue(validate_receipt(self.snapshot, result['receipt']))
        self.assertFalse(validate_receipt({'manifest_sha256': 'f' * 64}, result['receipt']))
        failed = run_command(self.snapshot, [sys.executable, '-c', 'raise SystemExit(7)'], require_sandbox=False)
        self.assertEqual(failed['exit_code'], 7)
        self.assertFalse(validate_receipt(self.snapshot, {**failed, 'exit_code': 0}))

    def test_large_output_is_drained_and_durably_hashed(self):
        receipt = run_command(self.snapshot, [sys.executable, '-c', 'print("x" * 5000000)'],
                              require_sandbox=False)
        self.assertGreater(receipt['output_total_bytes'], receipt['output_bytes'])
        self.assertTrue(validate_receipt(self.snapshot, receipt))

    def test_launch_and_receipt_are_atomically_persisted_and_synced(self):
        real_fsync = os.fsync
        with patch('ub_execute.workflow_v2.snapshot_execution.os.fsync', wraps=real_fsync) as fsync:
            receipt = run_command(self.snapshot, ['/usr/bin/true'], require_sandbox=False)
        self.assertTrue(Path(receipt['launch_record']).is_file())
        self.assertTrue(Path(receipt['receipt_record']).is_file())
        self.assertGreaterEqual(fsync.call_count, 5)
        self.assertTrue(validate_receipt(self.snapshot, receipt))
        forged = {**receipt, 'sandbox_enforced': True}
        forged['receipt_sha256'] = digest_json({k: v for k, v in forged.items() if k != 'receipt_sha256'})
        self.assertFalse(validate_receipt(self.snapshot, forged))

    def test_coordinator_death_before_pid_persist_cannot_release_target(self):
        marker = Path(self.tmp.name) / 'must-not-run'
        execution_state = Path(self.tmp.name) / 'crash-execution'
        notify_read, notify_write = os.pipe()
        coordinator_code = r'''
import json, os, sys, time
import ub_execute.workflow_v2.snapshot_execution as se
from ub_execute.workflow_v2.snapshot_execution import run_command
real_popen = se.subprocess.Popen
notify_fd = int(sys.argv[3])
def intercept(argv, *args, **kwargs):
    process = real_popen(argv, *args, **kwargs)
    os.write(notify_fd, str(process.pid).encode() + b'\n')
    time.sleep(30)
    return process
se.subprocess.Popen = intercept
snapshot = json.load(open(sys.argv[1]))
target = [sys.executable, '-c', 'from pathlib import Path; import sys; Path(sys.argv[1]).write_text("ran")', sys.argv[2]]
run_command(snapshot, target, state_dir=sys.argv[4], require_sandbox=False)
'''
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'))
        coordinator = subprocess.Popen(
            [sys.executable, '-c', coordinator_code,
             str(Path(self.snapshot['workspace']) / '.candidate-snapshot.json'),
             str(marker), str(notify_write), str(execution_state)],
            env=env, pass_fds=(notify_write,), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        os.close(notify_write)
        try:
            ready, _, _ = select.select([notify_read], [], [], 10)
            self.assertTrue(ready, 'coordinator did not spawn the gated supervisor')
            child_pid_raw = os.read(notify_read, 64).strip()
            self.assertTrue(child_pid_raw.isdigit(), child_pid_raw)
            child_pid = int(child_pid_raw)
            coordinator.kill()
            coordinator.wait(timeout=5)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.02)
            self.assertFalse(marker.exists(), 'the target ran before the persisted launch was released')
            launch_records = list(execution_state.glob('*.json'))
            self.assertEqual(len(launch_records), 1)
            launch = json.loads(launch_records[0].read_text())
            self.assertIsNone(launch['pid'])
            self.assertEqual(launch['state'], 'starting')
        finally:
            os.close(notify_read)
            if coordinator.poll() is None:
                coordinator.kill()
                coordinator.wait(timeout=5)

    def test_writable_ancestor_of_snapshot_is_rejected(self):
        with self.assertRaisesRegex(WorkflowError, 'outside the candidate'):
            _sandbox_command(self.snapshot, ['true'], Path(self.snapshot['workspace']), (str(self.verify),), (), True)

    def test_cancel_reaps_process_group(self):
        event = threading.Event()
        timer = threading.Timer(0.15, event.set)
        timer.start()
        self.addCleanup(timer.cancel)
        receipt = run_command(self.snapshot, [sys.executable, '-c', 'import time; time.sleep(30)'],
                              cancellation_event=event, timeout_seconds=5, require_sandbox=False)
        self.assertTrue(receipt['cancelled'])
        self.assertTrue(receipt['reaped'])
        self.assertTrue(receipt['process_group_stopped'])
        self.assertTrue(validate_receipt(self.snapshot, receipt))

    def test_timeout_reaps_process_group(self):
        receipt = run_command(self.snapshot, [sys.executable, '-c', 'import time; time.sleep(30)'],
                              timeout_seconds=1, require_sandbox=False)
        self.assertTrue(receipt['timed_out'])
        self.assertTrue(receipt['reaped'])
        self.assertTrue(receipt['process_group_stopped'])
        self.assertTrue(validate_receipt(self.snapshot, receipt))

    @unittest.skipUnless(Path('/usr/bin/sandbox-exec').is_file(), 'macOS sandbox-exec is unavailable')
    def test_sandbox_denies_candidate_source_write(self):
        code = ('import os,pathlib,sys; p=pathlib.Path("source.txt"); '
                'exec("try:\\n os.chmod(p,0o644); p.write_text(\\\"tampered\\\")\\nexcept OSError:\\n sys.exit(0)\\nsys.exit(9)")')
        receipt = run_command(self.snapshot, [sys.executable, '-c', code], timeout_seconds=5,
                              require_sandbox=True, read_paths=('/opt/homebrew',))
        self.assertEqual(receipt['exit_code'], 0)
        self.assertTrue(receipt['snapshot_valid'])

    @unittest.skipUnless(Path('/usr/bin/sandbox-exec').is_file(), 'macOS sandbox-exec is unavailable')
    def test_sandbox_allows_only_declared_output_directory(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as parent:
            parent_path = Path(parent)
            output = parent_path / 'build-out'
            denied = parent_path / 'denied'
            denied.mkdir()
            snapshot = capture_snapshot(str(self.root), self.commit, self.bindings, str(self.verify),
                                        output_links={'.next': str(output)})
            code = ('import pathlib,socket,sys; pathlib.Path(".next/result").write_text("ok"); '
                    'p=pathlib.Path(sys.argv[1]); '
                    'exec("try:\\n p.write_text(\\\"bad\\\")\\n sys.exit(10)\\nexcept OSError: pass"); '
                    'p=pathlib.Path("source.txt"); '
                    'exec("try:\\n p.chmod(0o644); p.write_text(\\\"bad\\\")\\n sys.exit(11)\\nexcept OSError: pass"); '
                    's=socket.socket(); s.settimeout(.2); '
                    'exec("try:\\n s.connect((\\\"8.8.8.8\\\",53))\\n sys.exit(12)\\nexcept OSError: pass")')
            receipt = run_command(snapshot, [sys.executable, '-c', code, str(denied)],
                                  writable_paths=('.next',), read_paths=('source.txt',),
                                  timeout_seconds=10, require_sandbox=True)
            self.assertEqual(receipt['exit_code'], 0)
            self.assertTrue(receipt['sandbox_enforced'])
            self.assertEqual(receipt['writable_paths'], [str(output.resolve())])
            self.assertEqual(receipt['read_paths'], [str(Path(snapshot['workspace']) / 'source.txt')])
            self.assertEqual(receipt['sandbox_profile_sha256'], snapshot_execution.sha256(
                snapshot_execution._sandbox_profile([output.resolve()]).encode()))
            self.assertTrue((output / 'result').is_file())
            self.assertFalse((denied / 'bad').exists())
            self.assertTrue(validate_snapshot(snapshot, str(self.verify)))

    @unittest.skipUnless(Path('/usr/bin/sandbox-exec').is_file(), 'macOS sandbox-exec is unavailable')
    def test_sandbox_cleans_forked_process_group_at_timeout(self):
        code = 'import os,time; child=os.fork(); time.sleep(30) if child == 0 else time.sleep(.1)'
        receipt = run_command(self.snapshot, [sys.executable, '-c', code], timeout_seconds=1,
                              require_sandbox=True, read_paths=('/opt/homebrew',))
        self.assertTrue(receipt['timed_out'])
        self.assertTrue(receipt['reaped'])
        # A reaped leader is not sufficient when its process group remains
        # visible after the bounded cleanup window.
        self.assertFalse(receipt['process_group_stopped'])
        self.assertFalse(validate_receipt(self.snapshot, receipt))
        launch = json.loads(Path(receipt['launch_record']).read_text())
        self.assertEqual(launch['state'], 'uncertain')

    def test_manifest_change_during_execution_is_rejected(self):
        manifest = {'schema': 'workflow-v2-check-manifest', 'bindings': self.bindings,
                    'checks': [{'id': 'wait', 'argv': [sys.executable, '-c', 'import time; time.sleep(.25)'],
                                'cwd': '.', 'environment': {'PATH': '/usr/bin:/bin'}}]}
        original = manifest['checks'][0]['argv']
        def mutate():
            import time
            time.sleep(.1)
            manifest['checks'][0]['argv'] = [sys.executable, '-c', 'pass']
        thread = threading.Thread(target=mutate)
        thread.start()
        try:
            with self.assertRaisesRegex(WorkflowError, 'manifest changed'):
                run_check(self.snapshot, 'wait', manifest, require_sandbox=False)
        finally:
            thread.join()

    def test_ref_compare_and_swap_does_not_touch_worktree(self):
        before = (self.root / 'source.txt').read_text()
        self.git('update-ref', 'refs/heads/candidate', self.commit)
        result = compare_and_swap_ref(str(self.root), 'refs/heads/candidate', self.commit, self.commit)
        self.assertTrue(result['updated'])
        self.assertEqual((self.root / 'source.txt').read_text(), before)
        with self.assertRaisesRegex(WorkflowError, 'compare-and-swap'):
            compare_and_swap_ref(str(self.root), 'refs/heads/candidate', '0' * 40, self.commit)

    def test_rebind_is_a_new_projection_and_requires_review(self):
        old = {'repository_root': '/old/root', 'child_input_sha256': 'a' * 64}
        with self.assertRaises(WorkflowError):
            rebind_snapshot_record(old, '/new/root', {'reviewed': False})
        artifact = {'decision': 'approve', 'prior_record_sha256': digest_json(old),
                    'old_root': '/old/root', 'new_root': '/new/root'}
        contract = {'reviewed': True, 'old_root': '/old/root', 'new_root': '/new/root',
                    'prior_record_sha256': digest_json(old), 'review_artifact': artifact,
                    'review_artifact_sha256': digest_json(artifact)}
        projection = rebind_snapshot_record(old, '/new/root', contract)
        self.assertEqual(projection['prior_record'], old)
        self.assertEqual(old['repository_root'], '/old/root')

    def test_required_sandbox_fails_closed_when_missing(self):
        with patch('ub_execute.workflow_v2.snapshot_execution.Path.is_file', return_value=False):
            with self.assertRaisesRegex(WorkflowError, 'sandbox-exec'):
                _sandbox_command(self.snapshot, ['true'], Path(self.snapshot['workspace']), (), (), True)

    @unittest.skipUnless(Path('/usr/bin/sandbox-exec').is_file(), 'macOS sandbox-exec is unavailable')
    def test_macos_sandbox_exec_enforcement_probe_and_execution(self):
        receipt = run_command(self.snapshot, ['/usr/bin/true'], require_sandbox=True)
        self.assertEqual(receipt['exit_code'], 0)
        self.assertTrue(receipt['sandbox_enforced'])
        self.assertTrue(validate_receipt(self.snapshot, receipt))


if __name__ == '__main__':
    unittest.main()
