"""Exercise the native CryptoKit adapter with disposable host keys."""

import hashlib
import base64
import hmac
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import time
import unittest
from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.cryptokit_signer import CryptoKitEd25519Key, QualifiedCryptoKitEd25519Key
from ub_execute.context_bundle.cryptokit_qualification import (
    _DOMAIN, current_platform, inspect_helper_image, verify_qualification,
)
from ub_execute.context_bundle.cryptokit_qualification_authority import LocalCryptoKitQualificationAuthority
from ub_execute.context_bundle.cryptokit_provisioning_verifier import SystemSSHProvisioningVerifier
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json
from ub_execute.context_bundle.local_authority import OpenSSLEd25519Key


class CryptoKitSignerTests(unittest.TestCase):
    def test_platform_requires_a_sealed_read_only_snapshot(self):
        volume = {"Sealed": "Broken", "APFSSnapshot": True, "WritableVolume": False,
                  "APFSSnapshotUUID": "snapshot-1"}
        snapshot_seal = {"value": "Yes"}

        def run(args, **_kwargs):
            if args[0] == "/usr/sbin/diskutil":
                if args[1:] == ("apfs", "list"):
                    output = ("| Snapshot: snapshot-1\n| Snapshot Disk: disk1s1s1\n"
                              "| Snapshot Mount Point: /\n| Snapshot Sealed: "
                              + snapshot_seal["value"] + "\n").encode()
                else:
                    output = plistlib.dumps(volume)
            elif args[1:] == ("-productVersion",):
                output = b"26.0\n"
            elif args[1:] == ("-buildVersion",):
                output = b"25A1\n"
            elif args[1:] == ("status",):
                output = b"System Integrity Protection status: enabled.\n"
            else:
                output = b"Authenticated Root status: enabled\n"
            return subprocess.CompletedProcess(args, 0, stdout=output)

        with patch("ub_execute.context_bundle.cryptokit_qualification.platform.system", return_value="Darwin"), \
                patch("ub_execute.context_bundle.cryptokit_qualification.platform.machine", return_value="arm64"), \
                patch("ub_execute.context_bundle.cryptokit_qualification.subprocess.run", side_effect=run):
            self.assertEqual("snapshot-1", current_platform()["snapshot_uuid"])
            snapshot_seal["value"] = "Broken"
            with self.assertRaises(AuthorityError):
                current_platform()

    def test_native_signatures_interoperate_and_reject_changed_helper(self):
        swiftc, openssl, otool = (shutil.which(name) for name in ("swiftc", "openssl", "otool"))
        if not all((swiftc, openssl, otool)):
            self.skipTest("The macOS Swift, OpenSSL, and otool tools are required.")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="cryptokit-test-", dir=root.parents[2]) as directory:
            work = Path(directory)
            work.chmod(0o700)
            executable, private, public = work / "signer", work / "private.pem", work / "public.pem"
            env = {**os.environ, "CLANG_MODULE_CACHE_PATH": str(work / "module-cache")}
            subprocess.run([swiftc, "-o", str(executable), str(root / "native/authority/cryptokit_signer.swift")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, timeout=120)
            dependencies = subprocess.check_output([otool, "-L", str(executable)], text=True).splitlines()[1:]
            for dependency in dependencies:
                path = dependency.strip().split(" (", 1)[0]
                self.assertTrue(path.startswith(("/usr/lib/", "/System/Library/")), path)
            image = inspect_helper_image(executable.read_bytes())
            platform_identity = {"product_version": "test", "build_version": "test", "snapshot_uuid": "test"}
            platform_patch = patch("ub_execute.context_bundle.cryptokit_qualification.current_platform",
                                   return_value=platform_identity)
            platform_patch.start()
            self.addCleanup(platform_patch.stop)
            claims = {"version": 1, "status": "passed", "image": image, "platform": platform_identity,
                      "issued_at": time.time() - 10, "expires_at": time.time() + 3600}
            qualification_key = b"independent-test-provisioning-key"
            signature = hmac.new(qualification_key, _DOMAIN + canonical_json(claims), hashlib.sha256).digest()
            record = {"claims": claims, "signature": base64.b64encode(signature).decode()}

            class TestProvisioningVerifier:
                def verify(self, message, signature):
                    return hmac.compare_digest(signature, hmac.new(qualification_key, message, hashlib.sha256).digest())

            self.assertEqual(claims, verify_qualification(record, executable=executable,
                                                           verifier=TestProvisioningVerifier()))
            with self.assertRaises(AuthorityError):
                verify_qualification({**record, "claims": {**claims, "status": "failed"}},
                                     executable=executable, verifier=TestProvisioningVerifier())
            with self.assertRaises(AuthorityError):
                verify_qualification({**record, "claims": {**claims, "platform": {**platform_identity, "build_version": "other"}}},
                                     executable=executable, verifier=TestProvisioningVerifier())
            with self.assertRaises(AuthorityError):
                verify_qualification(record, executable=executable, verifier=TestProvisioningVerifier(),
                                     now=claims["expires_at"])
            with self.assertRaises(AuthorityError):
                inspect_helper_image(executable.read_bytes()[:100])
            bad_image = executable.read_bytes().replace(b"/usr/lib/libobjc.A.dylib", b"/tmp/lib/libobjc.A.dylib", 1)
            with self.assertRaises(AuthorityError):
                inspect_helper_image(bad_image)
            provisioning_key = work / "provisioning-key"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(provisioning_key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ssh_parts = Path(str(provisioning_key) + ".pub").read_text().split()
            allowed = work / "allowed-signers"
            allowed.write_text("spec-relay-qualification " + " ".join(ssh_parts[:2]) + "\n")
            qualification_message = work / "qualification-message"
            qualification_message.write_bytes(_DOMAIN + canonical_json(claims))
            subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(provisioning_key),
                            "-n", "spec-relay-cryptokit", str(qualification_message)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            provisioned_record = {"claims": claims, "signature": base64.b64encode(
                Path(str(qualification_message) + ".sig").read_bytes()).decode()}
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            private.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            original = OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)
            with patch("ub_execute.context_bundle.host_planning_runtime._require_no_acl"), \
                    patch("ub_execute.context_bundle.cryptokit_signer._require_no_acl"), \
                    patch("ub_execute.context_bundle.cryptokit_qualification.current_build",
                          return_value={"product_version": "test", "build_version": "test"}):
                provisioning_verifier = SystemSSHProvisioningVerifier(allowed_signers_path=allowed,
                    allowed_signers_sha256=hashlib.sha256(allowed.read_bytes()).hexdigest(), scratch_directory=work)
                authority = LocalCryptoKitQualificationAuthority(work / "qualification.sqlite3",
                    qualification_record=provisioned_record, executable=executable, verifier=provisioning_verifier)
                key = CryptoKitEd25519Key(public_key_path=public, public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=private,
                    executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                with patch.object(provisioning_verifier, "public_key", key.public_key):
                    with self.assertRaises(AuthorityError):
                        QualifiedCryptoKitEd25519Key(qualification_record=provisioned_record,
                            qualification_verifier=provisioning_verifier, admit_qualification=authority.admit,
                            public_key_path=public, public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(),
                            private_key_path=private, executable=executable,
                            executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                qualified = QualifiedCryptoKitEd25519Key(qualification_record=provisioned_record,
                    qualification_verifier=provisioning_verifier, admit_qualification=authority.admit,
                    public_key_path=public,
                    public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=private,
                    executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                signature = key.sign(b"exact signed data")
                self.assertTrue(original.verify(b"exact signed data", signature))
                self.assertTrue(key.verify(b"exact signed data", original.sign(b"exact signed data")))
                self.assertTrue(original.verify(b"qualified data", qualified.sign(b"qualified data")))
                with patch("ub_execute.context_bundle.cryptokit_signer.time.time", return_value=claims["expires_at"]):
                    with self.assertRaises(AuthorityError):
                        qualified.sign(b"expired qualification")
                self._exercise_cross_user_authority(work, openssl, executable, private, public,
                                                    provisioned_record, allowed, platform_identity)
                authority.revoke()
                with self.assertRaises(AuthorityError):
                    qualified.sign(b"revoked qualification")
                self.assertFalse(key.verify(b"different data", signature))
                with self.assertRaises(AuthorityError):
                    CryptoKitEd25519Key(public_key_path=public, public_key_sha256="0" * 64,
                        executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                other = work / "other.pem"
                subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(other)],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                other.chmod(0o600)
                with self.assertRaises(AuthorityError):
                    CryptoKitEd25519Key(public_key_path=public,
                        public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=other,
                        executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                os.link(executable, work / "signer-alias")
                with self.assertRaises(AuthorityError):
                    key.sign(b"exact signed data")

    def _exercise_cross_user_authority(self, work, openssl, executable, host_private, host_public,
                                       record, allowed, platform_identity):
        from test_local_authority import LocalAuthoritySocketTests
        from ub_execute.context_bundle.host_service_config import compose_authority_service
        from ub_execute.context_bundle.local_authority import DelegationPolicyV1, UnixSocketPlanningFreezeProvider
        from ub_execute.context_bundle.principal import PrincipalKeyGrantV1

        def generate(name):
            private, public = work / (name + ".private"), work / (name + ".public")
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            private.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)

        bootstrap, client_key, user_key = generate("bootstrap"), generate("client"), generate("user")
        policy = DelegationPolicyV1.approved(principal_uid=os.geteuid(), issuer="fixture",
            delegation_id="delegation-1", delegation_version=1,
            allowed_actions=("source_approval", "host_event_request.admit", "context_run_create", "context_task_claim",
                "context_task_submit", "context_task_accept", "context_run_history_binding", "context_run_history_read"),
            allowed_scopes=("source:approve", "host-event-ipc:context_event.commit",
                "host-event-ipc:context_history.binding", "host-event-ipc:context_history.read",
                "host-event-ipc:receipt.status"), expires_at=time.time() + 600, bootstrap_signer=bootstrap)
        foreign_uid = os.geteuid() + 10000
        grant = PrincipalKeyGrantV1.issue(public_key_path=client_key.public_key_path, principal_uid=foreign_uid,
            parent_policy_sha256=policy.policy_sha256, allowed_actions=("source_approval",),
            allowed_scopes=("source:approve",), expires_at=policy.expires_at - 1, bootstrap_signer=bootstrap)
        user_grant = PrincipalKeyGrantV1.issue(public_key_path=user_key.public_key_path, principal_uid=os.geteuid(),
            parent_policy_sha256=policy.policy_sha256, allowed_actions=policy.allowed_actions,
            allowed_scopes=policy.allowed_scopes, expires_at=policy.expires_at - 1, bootstrap_signer=bootstrap)
        socket_dir = work / "socket"
        socket_dir.mkdir(mode=0o710)
        socket_dir.chmod(0o710)
        socket_path = socket_dir / "authority.sock"
        record_path = work / "qualification.json"
        record_path.write_text(json.dumps(record))
        record_path.chmod(0o600)
        digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        config = {"version": 2, "socket_path": str(socket_path), "database_path": str(work / "authority.sqlite3"),
            "host_public_key_path": str(host_public), "host_public_key_sha256": digest(host_public),
            "host_private_key_path": str(host_private), "bootstrap_public_key_path": str(bootstrap.public_key_path),
            "bootstrap_public_key_sha256": digest(bootstrap.public_key_path), "policy": asdict(policy),
            "identity_mode": "keys", "principal_grants": [{"grant": asdict(item),
                "public_key_path": str(key.public_key_path), "public_key_sha256": digest(key.public_key_path)}
                for item, key in ((grant, client_key), (user_grant, user_key))],
            "cross_uid_socket_gid": os.getgid(), "cryptokit": {"helper_path": str(executable),
                "helper_sha256": digest(executable), "qualification_path": str(record_path),
                "qualification_sha256": digest(record_path), "allowed_signers_path": str(allowed),
                "allowed_signers_sha256": digest(allowed), "scratch_directory": str(work),
                "qualification_database_path": str(work / "qualification.sqlite3")}}
        config_path = work / "service-config.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        with patch("ub_execute.context_bundle.protected_workspace._require_no_acl"):
            service = compose_authority_service(config_path=config_path, config_sha256=digest(config_path)).start()
        try:
            unsafe_grant = PrincipalKeyGrantV1.issue(public_key_path=client_key.public_key_path,
                principal_uid=foreign_uid, parent_policy_sha256=policy.policy_sha256,
                allowed_actions=policy.allowed_actions, allowed_scopes=policy.allowed_scopes,
                expires_at=policy.expires_at - 1, bootstrap_signer=bootstrap)
            unsafe_config = {**config, "principal_grants": [
                {**config["principal_grants"][0], "grant": asdict(unsafe_grant)}, config["principal_grants"][1]]}
            unsafe_path = work / "unsafe-service-config.json"
            unsafe_path.write_text(json.dumps(unsafe_config))
            unsafe_path.chmod(0o600)
            with self.assertRaisesRegex(AuthorityError, "host-only authority actions"):
                compose_authority_service(config_path=unsafe_path, config_sha256=digest(unsafe_path))
            host_verifier = OpenSSLEd25519Key(public_key_path=host_public, openssl=openssl)
            provider = UnixSocketPlanningFreezeProvider(socket_path, host_verifier,
                principal_grant=grant, principal_signer=client_key,
                socket_owner_uid=os.geteuid(), socket_gid=os.getgid())
            target = LocalAuthoritySocketTests._target(SimpleNamespace(policy=policy))
            with patch("ub_execute.context_bundle.local_authority._peer_uid", return_value=foreign_uid):
                receipt = provider.issue_authority_receipt(target, operation_id="cross-user-operation",
                                                            operation_sha256="a" * 64)
                self.assertEqual(grant.principal_id, provider.verify_receipt(receipt).principal_id)
                with self.assertRaises(AuthorityError):
                    provider.issue_authority_receipt({**target, "scope": ["source:other"]},
                        operation_id="outside-scope", operation_sha256="d" * 64)
                unsigned = UnixSocketPlanningFreezeProvider(socket_path, host_verifier,
                    socket_owner_uid=os.geteuid(), socket_gid=os.getgid(),
                    principal_grant=grant, principal_signer=client_key)
                unsigned.principal_grant = None
                unsigned.principal_signer = None
                with self.assertRaises(AuthorityError):
                    unsigned.issue_authority_receipt(target, operation_id="unsigned", operation_sha256="e" * 64)
            with patch("ub_execute.context_bundle.local_authority._peer_uid", return_value=foreign_uid + 1):
                with self.assertRaises(AuthorityError):
                    provider.issue_authority_receipt(target, operation_id="wrong-user", operation_sha256="b" * 64)
            from ub_execute.context_bundle.contracts import CheckCatalog
            from ub_execute.context_bundle.host_config import compose_host_runtime
            openssl_path = Path(openssl).resolve()
            client_config = {"version": 1, "socket_path": str(socket_path),
                "host_public_key_path": str(host_public), "host_public_key_sha256": digest(host_public),
                "openssl_path": str(openssl_path), "openssl_sha256": digest(openssl_path),
                "check_catalog": [], "check_catalog_sha256": CheckCatalog(()).content_sha256,
                "authority_socket": {"owner_uid": os.geteuid(), "socket_gid": os.getgid()},
                "principal": {"grant": asdict(user_grant), "public_key_path": str(user_key.public_key_path),
                              "private_key_path": str(user_key.private_key_path)}}
            client_config_path = work / "client-config.json"
            client_config_path.write_text(json.dumps(client_config))
            client_config_path.chmod(0o600)
            runtime = compose_host_runtime(work / "client-state", False, config_path=client_config_path,
                                           config_sha256=digest(client_config_path))
            configured = runtime.context_authority_provider.issue_authority_receipt(
                target, operation_id="configured-user", operation_sha256="c" * 64)
            self.assertEqual(user_grant.principal_id,
                             runtime.context_authority_provider.verify_receipt(configured).principal_id)
            client_config["authority_cryptokit"] = config["cryptokit"]
            client_config["delivery_witness"] = {"public_key_path": str(host_public),
                "public_key_sha256": digest(host_public), "max_age_seconds": 120}
            client_config_path.write_text(json.dumps(client_config))
            with patch.object(OpenSSLEd25519Key, "sign", side_effect=AssertionError("OpenSSL signing is not permitted")), \
                    patch.object(OpenSSLEd25519Key, "verify", side_effect=AssertionError("OpenSSL verification is not permitted")):
                protected_runtime = compose_host_runtime(work / "protected-client-state", False,
                    config_path=client_config_path, config_sha256=digest(client_config_path))
                self.assertIsInstance(protected_runtime.context_delivery_verifier.signature_verifier,
                                      QualifiedCryptoKitEd25519Key)
                protected = protected_runtime.context_authority_provider.issue_authority_receipt(
                    target, operation_id="qualified-host-client", operation_sha256="f" * 64)
                self.assertEqual(user_grant.principal_id,
                    protected_runtime.context_authority_provider.verify_receipt(protected).principal_id)
                from ub_execute.context_bundle.host_event_service import compose_host_event_server
                from ub_execute.context_bundle.host_planning_runtime import HostPlanningRuntimeComposition
                from ub_execute.context_bundle.qualified_host_crypto import compose_qualified_host_crypto
                from ub_execute.context_bundle.run_workspace_host import ProtectedRunWorkspaceHost, RunWorkspaceSpec
                from ub_execute.context_bundle.workspace_writer_ipc import WorkspaceWriterIPCClient
                state_root = protected_runtime.store.root
                state_root.chmod(0o700)
                Path(protected_runtime.store.path).chmod(0o600)
                writer = WorkspaceWriterIPCClient(work / "writer.sock", b"w" * 32, server_uid=os.geteuid())
                spec = RunWorkspaceSpec("project", str(work), os.geteuid(), ((1, 2, 3),),
                    SimpleNamespace(baseline_sha256="a" * 64), object(), object(), object(), 100, 4096,
                    "/usr/bin/false", "b" * 64)
                planning = HostPlanningRuntimeComposition(protected_runtime, ProtectedRunWorkspaceHost((spec,), writer))
                make_key, _qualification = compose_qualified_host_crypto(config["cryptokit"])
                proof_verifier = make_key(user_key.public_key_path, digest(user_key.public_key_path))
                event_dir = work / "events"
                event_dir.mkdir(mode=0o710)
                event_dir.chmod(0o710)
                with patch("ub_execute.context_bundle.protected_workspace._require_no_acl"), \
                        patch("ub_execute.context_bundle.host_event_commit._require_no_acl"), \
                        patch("ub_execute.context_bundle.host_event_store_ipc._require_no_acl"):
                    event_server = compose_host_event_server(planning, socket_path=event_dir / "events.sock",
                        socket_gid=os.getgid(), client_keys={foreign_uid: b"c" * 32},
                        principal_ids_by_uid={foreign_uid: grant.principal_id},
                        proof_signer=protected_runtime.context_authority_provider.principal_signer,
                        proof_verifier=proof_verifier)
                    try:
                        event_server.start()
                        self.assertFalse(event_server.service.receipt_revoked(protected["receipt_id"]))
                    finally:
                        event_server.close()
                    from ub_execute.context_bundle.host_event_service import compose_configured_host_event_server
                    client_ipc_key = work / "event-client.key"
                    client_ipc_key.write_bytes(b"c" * 32)
                    client_ipc_key.chmod(0o600)
                    event_config = {"version": 1, "planning_state": str(state_root),
                        "runtime_config_path": str(client_config_path), "runtime_config_sha256": digest(client_config_path),
                        "socket_path": str(event_dir / "events.sock"), "socket_gid": os.getgid(),
                        "clients": [{"uid": foreign_uid, "key_path": str(client_ipc_key),
                                     "key_sha256": digest(client_ipc_key), "principal_id": grant.principal_id}],
                        "proof_public_key_path": str(user_key.public_key_path),
                        "proof_public_key_sha256": digest(user_key.public_key_path),
                        "proof_private_key_path": str(user_key.private_key_path), "cryptokit": config["cryptokit"]}
                    event_config_path = work / "event-config.json"
                    event_config_path.write_text(json.dumps(event_config))
                    event_config_path.chmod(0o600)
                    with patch("ub_execute.context_bundle.workspace_writer_service._require_no_acl"), \
                         patch.object(HostPlanningRuntimeComposition, "compose_configured", return_value=planning):
                        configured_server = compose_configured_host_event_server(event_config_path, digest(event_config_path))
                        try:
                            configured_server.start()
                            self.assertFalse(configured_server.service.receipt_revoked(protected["receipt_id"]))
                        finally:
                            configured_server.close()
            client_config["native_mlx"] = {}
            client_config_path.write_text(json.dumps(client_config))
            with self.assertRaisesRegex(Exception, "cannot start browser, engine, or partition"):
                compose_host_runtime(work / "unsafe-client-state", False, config_path=client_config_path,
                                     config_sha256=digest(client_config_path))
            del client_config["native_mlx"]
            client_config["authority_socket"]["socket_gid"] += 1
            client_config_path.write_text(json.dumps(client_config))
            with self.assertRaises(AuthorityError):
                compose_host_runtime(work / "wrong-client-state", False, config_path=client_config_path,
                                     config_sha256=digest(client_config_path))
        finally:
            service.close()


if __name__ == "__main__":
    unittest.main()
