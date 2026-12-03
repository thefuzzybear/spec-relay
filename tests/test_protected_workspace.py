"""Host filesystem boundary checks against real macOS metadata."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.protected_workspace import ProtectedWorkspace, _check_fd, _filesystem, _libc


@unittest.skipUnless(sys.platform == "darwin", "The protected workspace adapter requires macOS.")
class ProtectedWorkspaceTests(unittest.TestCase):
    def volume(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            info = os.fstat(fd)
            return (info.st_dev, *_filesystem(_libc(), fd)[0])
        finally:
            os.close(fd)

    def test_system_directory_metadata_is_checked_with_macos_acl_and_volume_apis(self):
        fd = os.open("/usr/bin", os.O_RDONLY | os.O_DIRECTORY)
        try:
            volume = self.volume("/usr/bin")
            self.assertEqual(0, _check_fd(_libc(), fd, os.geteuid() + 1, {volume}, directory=True).st_uid)
            with self.assertRaisesRegex(AuthorityError, "unapproved filesystem"):
                _check_fd(_libc(), fd, os.geteuid() + 1, {(0, 0, 0)}, directory=True)
        finally:
            os.close(fd)

    def test_current_users_project_is_not_a_protected_workspace(self):
        project = Path(__file__).resolve().parents[1]
        volumes = tuple({self.volume("/"), self.volume("/Users"), self.volume(project)})
        workspace = ProtectedWorkspace(str(project), host_uid=os.geteuid() + 1, approved_volumes=volumes)
        with self.assertRaisesRegex(AuthorityError, "writable or owned"):
            workspace.open()
        self.assertFalse(workspace.current())

    def test_separate_uid_and_explicit_volume_bounds_are_required(self):
        with self.assertRaises(ValidationError):
            ProtectedWorkspace("/usr/bin", host_uid=os.geteuid(), approved_volumes=[self.volume("/")])
        with self.assertRaises(ValidationError):
            ProtectedWorkspace("/usr/../usr/bin", host_uid=os.geteuid() + 1, approved_volumes=[self.volume("/")])
        with self.assertRaises(ValidationError):
            ProtectedWorkspace("/usr/bin", host_uid=os.geteuid() + 1, approved_volumes=[])

    def test_host_owned_tree_pins_namespace_in_a_simulated_uid_boundary(self):
        project = Path(__file__).resolve().parents[1]
        volumes = tuple({self.volume("/"), self.volume("/Users"), self.volume(project)})
        with tempfile.TemporaryDirectory(dir=project) as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
            (root / "file.txt").write_text("baseline", encoding="utf-8")
            owner = os.geteuid()
            # This fixture simulates a different MCP UID. It is not host qualification.
            with patch("ub_execute.context_bundle.protected_workspace.os.geteuid", return_value=owner + 1), \
                 patch("ub_execute.context_bundle.protected_workspace._require_no_acl"):
                workspace = ProtectedWorkspace(str(root), host_uid=owner, approved_volumes=volumes)
                try:
                    workspace.open()
                    self.assertTrue(workspace.current())
                    identity = workspace.resource_identity()
                    info = root.stat()
                    self.assertEqual((info.st_dev, info.st_ino), (identity["device"], identity["inode"]))
                    self.assertEqual(list(self.volume(root)[1:]), identity["filesystem_id"])
                    (root / "new.txt").write_text("changed", encoding="utf-8")
                    self.assertFalse(workspace.current())
                    with self.assertRaises(AuthorityError):
                        workspace.resource_identity()
                finally:
                    workspace.close()
                (root / "new.txt").chmod(0o666)
                workspace = ProtectedWorkspace(str(root), host_uid=owner, approved_volumes=volumes)
                with self.assertRaisesRegex(AuthorityError, "writable or owned"):
                    workspace.open()
                (root / "new.txt").chmod(0o644)
                (root / "bad-link").symlink_to("/etc")
                workspace = ProtectedWorkspace(str(root), host_uid=owner, approved_volumes=volumes)
                with self.assertRaisesRegex(ValidationError, "symlink target is unsafe"):
                    workspace.open()

    def test_host_tree_rejects_a_chained_symlink_escape(self):
        project = Path(__file__).resolve().parents[1]
        volumes = tuple({self.volume("/"), self.volume("/Users"), self.volume(project)})
        with tempfile.TemporaryDirectory(dir=project) as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
            (root / "redirect").symlink_to(".")
            (root / "escape").symlink_to("redirect/../outside")
            owner = os.geteuid()
            with patch("ub_execute.context_bundle.protected_workspace.os.geteuid", return_value=owner + 1), \
                 patch("ub_execute.context_bundle.protected_workspace._require_no_acl"):
                workspace = ProtectedWorkspace(str(root), host_uid=owner, approved_volumes=volumes)
                with self.assertRaisesRegex(ValidationError, "escape"):
                    workspace.open()
                self.assertFalse(workspace.current())


if __name__ == "__main__":
    unittest.main()
