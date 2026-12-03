"""Test owner-pinned startup for the workspace writer service."""

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import sys
from unittest.mock import patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.workspace_writer_service import (
    _check_service_fd,
    _parse_config,
    _read_owner_file,
    _validate_database_path,
    _validate_socket_path,
    _verify_git_executable,
    compose_workspace_writer_service,
    run_workspace_writer_service,
)


class WorkspaceWriterServiceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.root.chmod(0o710)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.keys = self.root / "keys"
        self.keys.mkdir(mode=0o700)
        self.key = self.keys / "client.key"
        self.key.write_bytes(b"x" * 32)
        self.key.chmod(0o600)
        self.uid = os.geteuid()
        self.socket_gid = os.getegid()
        acl_patch = patch("ub_execute.context_bundle.workspace_writer_service._require_no_acl")
        self.acl_check = acl_patch.start()
        self.addCleanup(acl_patch.stop)
        self.client_uid = self.uid + 1000
        self.config = {
            "version": 1,
            "socket_path": str(self.root / "writer.sock"),
            "database_path": str(self.state / "writers.sqlite3"),
            "socket_gid": self.socket_gid,
            "clients": [{"uid": self.client_uid, "key_path": str(self.key),
                          "key_sha256": hashlib.sha256(b"x" * 32).hexdigest()}],
            "projects": [{
                "project_id": "project", "repository_root": str(self.root / "project"),
                "baseline_sha256": "a" * 64, "host_uid": self.uid,
                "approved_volume_paths": ["/"], "git_executable": str(self.root / "git"),
                "git_sha256": "b" * 64, "max_paths": 100, "max_inventory_bytes": 4096,
                "timeout_seconds": 120,
            }],
            "max_requests_per_window": 1000, "rate_window_seconds": 60.0,
            "request_timeout_seconds": 3.0,
        }

    def write_config(self):
        path = self.keys / "service.json"
        raw = json.dumps(self.config, separators=(",", ":")).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        return path, hashlib.sha256(raw).hexdigest()

    def test_cli_dispatches_workspace_writer_service(self):
        from ub_execute.cli import main
        args = ["ub-execute", "workspace-writer-serve", "--config", "/host/config",
                "--config-sha256", "a" * 64]
        with patch.object(sys, "argv", args), \
             patch("ub_execute.context_bundle.workspace_writer_service.run_workspace_writer_service") as run:
            main()
        run.assert_called_once_with("/host/config", "a" * 64)

    def _patch_project_probe(self):
        return (
            patch("ub_execute.context_bundle.workspace_writer_service._libc", return_value=object()),
            patch("ub_execute.context_bundle.workspace_writer_service._verify_git_executable"),
            patch("ub_execute.context_bundle.workspace_writer_service._project_registration",
                  side_effect=lambda project, _library: {
                      "binding": {"project_id": "project", "host_uid": project["host_uid"]},
                      "resource": {"device": 1, "inode": 2, "filesystem_id": [3, 4]},
                  }),
        )

    def test_owner_only_file_checks_exact_digest_and_rejects_group_access(self):
        expected = hashlib.sha256(b"x" * 32).hexdigest()
        self.assertEqual(b"x" * 32, _read_owner_file(self.key, 32, expected_sha256=expected, exact_size=32))
        with self.assertRaises(AuthorityError):
            _read_owner_file(self.key, 32, expected_sha256="0" * 64, exact_size=32)
        self.key.chmod(0o640)
        with self.assertRaises(AuthorityError):
            _read_owner_file(self.key, 32, expected_sha256=expected, exact_size=32)

    def test_owner_file_loader_rejects_symlinked_file_path(self):
        link = self.keys / "client-link.key"
        link.symlink_to(self.key)
        with self.assertRaises(AuthorityError):
            _read_owner_file(link, 32)

    def test_acl_denials_fail_closed_for_config_key_git_database_and_socket_paths(self):
        def deny_acl(_library, _fd):
            raise AuthorityError("ACL denied")

        self.acl_check.side_effect = deny_acl
        with self.assertRaises(AuthorityError):
            _read_owner_file(self.key, 32)
        git = self.root / "git"
        git.write_bytes(b"trusted git executable")
        git.chmod(0o700)
        with self.assertRaises(AuthorityError):
            _verify_git_executable(str(git), hashlib.sha256(git.read_bytes()).hexdigest())
        with self.assertRaises(AuthorityError):
            _validate_database_path(str(self.state / "writers.sqlite3"))
        with self.assertRaises(AuthorityError):
            _validate_socket_path(str(self.root / "writer.sock"), self.socket_gid)

    def test_socket_path_accepts_only_matching_group_search_permission(self):
        self.root.chmod(0o710)
        self.assertEqual(self.root / "writer.sock",
                         _validate_socket_path(str(self.root / "writer.sock"), self.socket_gid))
        with self.assertRaises(AuthorityError):
            _validate_socket_path(str(self.root / "writer.sock"), self.socket_gid + 1)
        for mode in (0o740, 0o730):
            self.root.chmod(mode)
            with self.assertRaises(AuthorityError):
                _validate_socket_path(str(self.root / "writer.sock"), self.socket_gid)
        self.root.chmod(0o700)

    def test_service_refuses_root_uid(self):
        with patch("ub_execute.context_bundle.workspace_writer_service.os.geteuid", return_value=0):
            with self.assertRaises(AuthorityError):
                _parse_config(self.config)

    def test_service_owned_directory_passes_service_side_acl_gate(self):
        fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with patch("ub_execute.context_bundle.workspace_writer_service._require_no_acl") as acl_check, \
                    patch("ub_execute.context_bundle.workspace_writer_service._filesystem",
                          return_value=((2, 3), b"apfs")):
                info = _check_service_fd(object(), fd, self.uid,
                                         {(os.fstat(fd).st_dev, 2, 3)}, directory=True)
            self.assertEqual(self.uid, info.st_uid)
            acl_check.assert_called_once_with(unittest.mock.ANY, fd)
        finally:
            os.close(fd)

    def test_config_uses_service_owned_workspace_and_derived_resource_identity(self):
        contexts = self._patch_project_probe()
        with contexts[0], contexts[1], contexts[2]:
            socket_path, database_path, socket_gid, keys, registrations = _parse_config(self.config)
        self.assertEqual(str(self.root / "writer.sock"), str(socket_path))
        self.assertEqual(str(self.state / "writers.sqlite3"), database_path)
        self.assertEqual(self.socket_gid, socket_gid)
        self.assertEqual(b"x" * 32, keys[self.client_uid])
        self.assertEqual({"device": 1, "inode": 2, "filesystem_id": [3, 4]}, registrations["project"]["resource"])
        self.assertEqual(self.uid, registrations["project"]["binding"]["host_uid"])

    def test_config_rejects_unknown_project_fields_and_same_uid_client(self):
        extra = json.loads(json.dumps(self.config))
        extra["projects"][0]["approved_volumes"] = [[1, 2, 3]]
        with patch("ub_execute.context_bundle.workspace_writer_service._libc", return_value=object()):
            with self.assertRaises(ValidationError):
                _parse_config(extra)
        same_uid = json.loads(json.dumps(self.config))
        same_uid["clients"][0]["uid"] = self.uid
        with self.assertRaises(ValidationError):
            _parse_config(same_uid)

    def test_composer_pins_config_and_starts_the_workspace_server(self):
        config_path, digest = self.write_config()
        server = object()
        contexts = self._patch_project_probe()
        with contexts[0], contexts[1], contexts[2], \
                patch("ub_execute.context_bundle.workspace_writer_service.WorkspaceWriterAuthority") as authority, \
                patch("ub_execute.context_bundle.workspace_writer_service.WorkspaceWriterAuthorityServer",
                      return_value=server) as server_type:
            result = compose_workspace_writer_service(config_path, digest)
        self.assertIs(server, result)
        authority.assert_called_once()
        server_type.assert_called_once()
        self.assertEqual(self.socket_gid, server_type.call_args.kwargs["socket_gid"])

    def test_entrypoint_closes_socket_without_releasing_active_leases(self):
        class FakeServer:
            closed = False
            released = False

            def serve_forever(self, poll_interval):
                return None

            def server_close(self):
                self.closed = True

        server = FakeServer()
        with patch("ub_execute.context_bundle.workspace_writer_service.compose_workspace_writer_service",
                   return_value=server):
            result = run_workspace_writer_service("/private/config.json", "a" * 64)
        self.assertEqual(0, result)
        self.assertTrue(server.closed)
        self.assertFalse(server.released)


if __name__ == "__main__":
    unittest.main()
