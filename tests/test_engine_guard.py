"""Disposable parent-death guard tests. No model or credentials are used."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(os.environ.get("UB_ENGINE_GUARD_BINARY"), "needs the native guard binary")
class EngineGuardTest(unittest.TestCase):
    def _worker(self, root, body, allow_fork=False):
        source, executable = root / "worker.c", root / "worker"
        source.write_text("#include <unistd.h>\nint main(void) { " + body + " }\n")
        subprocess.run(["/usr/bin/cc", str(source), "-o", str(executable)], check=True, capture_output=True)
        profile = root / "profile.sb"
        profile.write_text('(version 1)(import "/System/Library/Sandbox/Profiles/dyld-support.sb")'
            '(deny default)(allow process-exec)(allow file-read* (literal "' + str(executable) + '")'
            ' (subpath "/usr/lib") (subpath "/System/Library"))(allow sysctl-read)(allow syscall-unix syscall-mach)'
            + ('(allow process-fork)' if allow_fork else ''))
        return executable, profile

    def test_supervisor_death_closes_guard_pipe_and_kills_owned_worker(self):
        root = Path(tempfile.mkdtemp(prefix="guard-proof-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        executable, profile = self._worker(root, "for (;;) pause();")
        guard = os.environ["UB_ENGINE_GUARD_BINARY"]
        controller_code = ('import subprocess,sys,time; '
            'p=subprocess.Popen([sys.argv[1],"-f",sys.argv[2],sys.argv[3]],stdin=subprocess.PIPE,'
            'stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); print(p.pid,flush=True); time.sleep(60)')
        controller = subprocess.Popen([sys.executable, "-c", controller_code, guard, str(profile), str(executable)],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        sentinel = subprocess.Popen(["/bin/sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            guard_pid = int(controller.stdout.readline())
            deadline = time.monotonic() + 5
            worker_pid = None
            while time.monotonic() < deadline:
                result = subprocess.run(["/usr/bin/pgrep", "-P", str(guard_pid)], capture_output=True, text=True)
                if result.returncode == 0:
                    worker_pid = int(result.stdout.split()[0]); break
                time.sleep(.02)
            self.assertIsNotNone(worker_pid)
            os.kill(controller.pid, signal.SIGKILL)
            controller.wait(timeout=3)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try: os.kill(worker_pid, 0)
                except ProcessLookupError: break
                time.sleep(.02)
            else: self.fail("The owned worker survived the control pipe EOF.")
            self.assertIsNone(sentinel.poll())
        finally:
            if controller.poll() is None: controller.kill(); controller.wait(timeout=3)
            if sentinel.poll() is None: sentinel.terminate(); sentinel.wait(timeout=3)
            if controller.stdout is not None: controller.stdout.close()

    @unittest.skipUnless(os.environ.get("UB_NATIVE_TEST_LIBRARY"), "needs the test-only native fixture library")
    def test_native_supervisor_death_kills_owned_worker(self):
        code = ('import ctypes,sys,time; lib=ctypes.CDLL(sys.argv[1]); '
                'f=lib.sr_test_fixture; f.argtypes=[ctypes.POINTER(ctypes.c_uint64),ctypes.POINTER(ctypes.c_uint16)]; '
                'f.restype=ctypes.c_int; i=ctypes.c_uint64(); p=ctypes.c_uint16(); '
                'r=f(ctypes.byref(i),ctypes.byref(p)); print(r,flush=True); time.sleep(60)')
        controller = subprocess.Popen([sys.executable, "-c", code, os.environ["UB_NATIVE_TEST_LIBRARY"]],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=os.environ.copy())
        sentinel = subprocess.Popen(["/bin/sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertEqual(b"0", controller.stdout.readline().strip())
            def child_of(pid):
                result = subprocess.run(["/usr/bin/pgrep", "-P", str(pid)], capture_output=True, text=True)
                return int(result.stdout.split()[0]) if result.returncode == 0 else None
            guard_pid = child_of(controller.pid)
            self.assertIsNotNone(guard_pid)
            worker_pid = child_of(guard_pid)
            self.assertIsNotNone(worker_pid)
            os.kill(controller.pid, signal.SIGKILL)
            controller.wait(timeout=3)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try: os.kill(worker_pid, 0)
                except ProcessLookupError: break
                time.sleep(.02)
            else: self.fail("The guarded native worker survived its supervisor.")
            self.assertIsNone(sentinel.poll())
        finally:
            if controller.poll() is None: controller.kill(); controller.wait(timeout=3)
            if sentinel.poll() is None: sentinel.terminate(); sentinel.wait(timeout=3)
            if controller.stdout is not None: controller.stdout.close()

    def test_guard_does_not_signal_after_owned_worker_exits(self):
        root = Path(tempfile.mkdtemp(prefix="guard-exit-proof-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        executable, profile = self._worker(root, "return 0;")
        sentinel = subprocess.Popen(["/bin/sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        guard = subprocess.Popen([os.environ["UB_ENGINE_GUARD_BINARY"], "-f", str(profile), str(executable)],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertNotEqual(0, guard.wait(timeout=5))
            self.assertIsNone(sentinel.poll())
        finally:
            if guard.poll() is None: guard.kill(); guard.wait(timeout=3)
            if guard.stdin is not None: guard.stdin.close()
            if sentinel.poll() is None: sentinel.terminate(); sentinel.wait(timeout=3)

    def test_guard_kills_descendant_after_worker_exits(self):
        root = Path(tempfile.mkdtemp(prefix="guard-descendant-proof-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        executable, profile = self._worker(root, "if (fork() == 0) { for (;;) pause(); } sleep(2); return 0;", True)
        sentinel = subprocess.Popen(["/bin/sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        guard = subprocess.Popen([os.environ["UB_ENGINE_GUARD_BINARY"], "-f", str(profile), str(executable)],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            def child_of(pid):
                result = subprocess.run(["/usr/bin/pgrep", "-P", str(pid)], capture_output=True, text=True)
                return int(result.stdout.split()[0]) if result.returncode == 0 else None
            deadline = time.monotonic() + 2
            descendant = None
            while time.monotonic() < deadline:
                worker = child_of(guard.pid)
                if worker:
                    descendant = child_of(worker)
                    if descendant: break
                time.sleep(.02)
            self.assertIsNotNone(descendant)
            self.assertNotEqual(0, guard.wait(timeout=5))
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                result = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(descendant)], capture_output=True, text=True)
                if result.returncode != 0 or result.stdout.strip().startswith("Z"): break
                time.sleep(.02)
            else: self.fail("The descendant survived the worker exit.")
            self.assertIsNone(sentinel.poll())
        finally:
            if guard.poll() is None: guard.stdin.close(); guard.wait(timeout=5)
            elif guard.stdin is not None: guard.stdin.close()
            if sentinel.poll() is None: sentinel.terminate(); sentinel.wait(timeout=3)


if __name__ == "__main__": unittest.main()
