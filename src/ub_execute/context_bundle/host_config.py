"""Opt-in composition of a provisioned local authority client.

The configuration is an operator-supplied trust anchor. It does not start an
authority service, provision credentials, or admit a retrieval engine.
"""

import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from .contracts import CheckCatalog, CheckDefinition
from .errors import AuthorityError, ValidationError
from .identity import _parse_json_strict_with_limit, parse_json_strict
from .local_authority import OpenSSLEd25519Key, UnixSocketPlanningFreezeProvider


def _read_file(path, *, maximum, private=False):
    path = Path(path)
    if not path.is_absolute():
        raise ValidationError("Host configuration paths must be absolute.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_size > maximum
                    or (private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077))):
                raise AuthorityError("Host configuration file permissions or size are invalid.")
            content = stream.read(maximum + 1)
    except OSError as exc:
        raise AuthorityError("A configured host file is unavailable.") from exc
    if len(content) > maximum:
        raise ValidationError("A configured host file exceeds its byte limit.")
    return content


def _pinned(path, digest, maximum, *, private=False):
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValidationError("Host file pins must use full SHA-256 digests.")
    content = _read_file(path, maximum=maximum, private=private)
    if hashlib.sha256(content).hexdigest() != digest:
        raise AuthorityError("A configured host file does not match its pinned digest.")
    return content


def _artifact_receipts(config):
    """Load an optional pinned capability file without expanding the host config limit."""
    external = config.get("profile_artifact_receipts_file")
    if external is None:
        return config.get("profile_artifact_receipts")
    if "profile_artifact_receipts" in config or not isinstance(external, dict) or set(external) != {"path", "sha256"}:
        raise ValidationError("Select one exact artifact receipt source.")
    limit = 8 * 1024 * 1024
    data = _pinned(external["path"], external["sha256"], limit, private=True)
    receipts = _parse_json_strict_with_limit(data, limit)
    if not isinstance(receipts, dict) or len(receipts) > 4096:
        raise ValidationError("Artifact capabilities need a bounded receipt mapping.")
    return receipts


def _compose_partition_hosts(runtime, state, performance_details, partition_hosts):
    from .partition_retrieval import PartitionedAdvisoryRetriever
    if (getattr(runtime, "context_user_managed_mlx", None) is None or not isinstance(partition_hosts, list)
            or not 1 <= len(partition_hosts) <= 32):
        raise ValidationError("Advisory partition hosts need a local server and a bounded host list.")
    children, entries = [], []
    for item in partition_hosts:
        if not isinstance(item, dict) or set(item) != {"config_path", "config_sha256"}:
            raise ValidationError("Each partition host needs an exact pinned configuration.")
        child = compose_host_runtime(state, performance_details, config_path=item["config_path"],
            config_sha256=item["config_sha256"], _allow_partition_hosts=False)
        child_client = getattr(child, "context_user_managed_mlx", None)
        if (child_client is None or child_client.wire_model_id != runtime.context_user_managed_mlx.wire_model_id
                or child_client._api_key != runtime.context_user_managed_mlx._api_key):
            raise AuthorityError("Every partition must use the same local model and credential.")
        children.append(child)
        entries.append((child.context_retriever, getattr(child, "context_advisory_index", None)))
    runtime.context_partition_retriever = PartitionedAdvisoryRetriever(tuple(entries), runtime.context_user_managed_mlx)
    runtime._context_partition_hosts = tuple(children)


class _PinnedHostVerifier:
    """Verify with an in-memory pinned public key and an explicitly pinned executable."""

    def __init__(self, public_key, executable, executable_sha256):
        self.public_key = public_key
        self.executable = executable
        self.executable_sha256 = executable_sha256

    def sign(self, message):
        raise AuthorityError("The local client has no signing key.")

    def verify(self, message, signature):
        _pinned(self.executable, self.executable_sha256, 64 * 1024 * 1024)
        with tempfile.TemporaryDirectory(prefix="ub-host-verify-") as directory:
            os.chmod(directory, 0o700)
            root = Path(directory)
            for name, content in (("key.pem", self.public_key), ("message", message), ("signature", signature)):
                path = root / name
                path.write_bytes(content)
                os.chmod(path, 0o600)
            try:
                result = subprocess.run([self.executable, "pkeyutl", "-verify", "-pubin", "-inkey", str(root / "key.pem"),
                    "-rawin", "-in", str(root / "message"), "-sigfile", str(root / "signature")],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=5, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                raise AuthorityError("The pinned host verifier is unavailable.") from exc
            return result.returncode == 0


def compose_host_runtime(state, performance_details, *, config_path, config_sha256, _allow_partition_hosts=True,
                         host_delivery_recipient_verifier=None, context_run_host=None,
                         context_recipient_authority=None, context_observed_read_host=None,
                         context_task_lifecycle_host=None):
    """Compose an existing local service with exact pinned public trust material."""
    from ..runtime import Runtime
    if ((context_recipient_authority is not None or context_observed_read_host is not None)
            and (context_recipient_authority is None
                 or context_recipient_authority is not host_delivery_recipient_verifier
                 or (context_observed_read_host is not None
                     and not callable(getattr(context_observed_read_host, "admit_observed_read", None))))):
        raise AuthorityError("Observed delivery needs the exact recipient and read-authority hosts.")
    raw = _pinned(config_path, config_sha256, 256 * 1024, private=True)
    config = parse_json_strict(raw)
    fields = {"version", "socket_path", "host_public_key_path", "host_public_key_sha256",
              "openssl_path", "openssl_sha256", "check_catalog", "check_catalog_sha256"}
    if (not isinstance(config, dict) or not fields <= set(config)
            or set(config) - fields - {"retrieval_query", "profile_artifact_receipts", "profile_artifact_receipts_file", "source_retrieval", "source_artifact_budget", "bundle_artifact_budget", "planning_authority", "delivery_witness", "principal", "walkthrough", "native_mlx", "user_managed_mlx", "advisory_partition_hosts", "authority_socket", "authority_cryptokit", "host_event_ipc", "baseline_capture_policy", "run_workspace"}
            or type(config["version"]) is not int or config["version"] != 1):
        raise ValidationError("Host configuration must use the exact version 1 fields.")
    if not _allow_partition_hosts and any(config.get(name) is not None for name in
            ("advisory_partition_hosts", "native_mlx", "walkthrough", "delivery_witness")):
        raise ValidationError("A partition host cannot start an engine or walkthrough, or contain partition hosts.")
    if not isinstance(config["check_catalog"], list) or len(config["check_catalog"]) > 4096:
        raise ValidationError("Host check catalog must use a bounded array.")
    try:
        catalog = CheckCatalog(tuple(CheckDefinition(**item) for item in config["check_catalog"]))
    except (TypeError, ValueError) as exc:
        raise ValidationError("Host check catalog contains an invalid definition.") from exc
    if catalog.content_sha256 != config["check_catalog_sha256"]:
        raise AuthorityError("Host check catalog does not match its pinned identity.")
    key = _pinned(config["host_public_key_path"], config["host_public_key_sha256"], 16384)
    _pinned(config["openssl_path"], config["openssl_sha256"], 64 * 1024 * 1024)
    socket_path = Path(config["socket_path"])
    if not socket_path.is_absolute():
        raise ValidationError("The local authority socket path must be absolute.")
    try:
        info = socket_path.lstat()
    except OSError as exc:
        raise AuthorityError("The local authority socket is unavailable.") from exc
    socket_authority = config.get("authority_socket")
    if socket_authority is None:
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise AuthorityError("The local authority socket must be owner-restricted.")
    else:
        if (not isinstance(socket_authority, dict) or set(socket_authority) != {"owner_uid", "socket_gid"}
                or type(socket_authority["owner_uid"]) is not int or socket_authority["owner_uid"] <= 0
                or type(socket_authority["socket_gid"]) is not int or socket_authority["socket_gid"] < 0
                or config.get("principal") is None):
            raise ValidationError("Cross-user authority needs an exact owner, socket group, and key principal.")
        try:
            parent = socket_path.parent.lstat()
        except OSError as exc:
            raise AuthorityError("The local authority socket directory is unavailable.") from exc
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != socket_authority["owner_uid"]
                or info.st_gid != socket_authority["socket_gid"] or stat.S_IMODE(info.st_mode) != 0o660
                or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != socket_authority["owner_uid"]
                or parent.st_gid != socket_authority["socket_gid"] or stat.S_IMODE(parent.st_mode) != 0o710):
            raise AuthorityError("The cross-user authority socket does not match its pinned owner and group.")
    host_crypto = config.get("authority_cryptokit")
    qualified_key = qualification = None
    if host_crypto is not None:
        if socket_authority is None or config.get("principal") is None:
            raise ValidationError("Qualified host authority needs a cross-user socket and key principal.")
        if any(config.get(name) is not None for name in ("walkthrough", "native_mlx", "advisory_partition_hosts")):
            raise ValidationError("The protected authority host cannot start browser, engine, or partition processes.")
        from .qualified_host_crypto import compose_qualified_host_crypto
        qualified_key, qualification = compose_qualified_host_crypto(host_crypto)
        verifier = qualified_key(config["host_public_key_path"], config["host_public_key_sha256"])
    else:
        verifier = _PinnedHostVerifier(key, config["openssl_path"], config["openssl_sha256"])
    principal_grant = principal_signer = None
    principal = config.get("principal")
    if principal is not None:
        from .principal import PrincipalKeyGrantV1
        if (not isinstance(principal, dict) or set(principal) != {"grant", "public_key_path", "private_key_path"}
                or not isinstance(principal["grant"], dict)):
            raise ValidationError("Principal configuration needs an exact grant and key paths.")
        grant = dict(principal["grant"])
        if (not isinstance(grant.get("allowed_actions"), list) or not isinstance(grant.get("allowed_scopes"), list)):
            raise ValidationError("Principal grant actions and scopes must use arrays.")
        grant["allowed_actions"], grant["allowed_scopes"] = tuple(grant["allowed_actions"]), tuple(grant["allowed_scopes"])
        try:
            principal_grant = PrincipalKeyGrantV1(**grant)
            if qualified_key is None:
                principal_signer = OpenSSLEd25519Key(public_key_path=principal["public_key_path"],
                    private_key_path=principal["private_key_path"], openssl=config["openssl_path"])
            else:
                public_sha = hashlib.sha256(_read_file(principal["public_key_path"], maximum=16384)).hexdigest()
                principal_signer = qualified_key(principal["public_key_path"], public_sha,
                                                 principal["private_key_path"])
        except (TypeError, ValueError) as exc:
            raise ValidationError("Principal grant or key configuration is invalid.") from exc
        if socket_authority is not None and principal_grant.principal_uid != os.geteuid():
            raise AuthorityError("The cross-user principal does not match the caller UID.")
    provider = UnixSocketPlanningFreezeProvider(socket_path, verifier,
        profile_artifact_receipts=_artifact_receipts(config),
        principal_grant=principal_grant, principal_signer=principal_signer,
        socket_owner_uid=None if socket_authority is None else socket_authority["owner_uid"],
        socket_gid=None if socket_authority is None else socket_authority["socket_gid"])
    if context_recipient_authority is not None and context_observed_read_host is None:
        from .local_observed_read import LocalObservedReadHost
        context_observed_read_host = LocalObservedReadHost(provider)
    query = config.get("retrieval_query")
    authorizer = profile = None
    if query is not None:
        from .local_retrieval_authority import LocalRetrievalAuthorizer
        from .retrieval import RetrievalNamespaceV1, RetrievalProfileV1, RetrievalRequestV1
        expected = {"namespace", "generation_id", "profile", "modes", "max_candidates", "receipt"}
        if not isinstance(query, dict) or set(query) != expected:
            raise ValidationError("Host query configuration must use the exact required fields.")
        try:
            namespace = RetrievalNamespaceV1(**query["namespace"])
            profile = RetrievalProfileV1(**query["profile"])
            authorizer = LocalRetrievalAuthorizer(provider, query["receipt"], namespace=namespace,
                generation_id=query["generation_id"], profile=profile, modes=query["modes"],
                max_candidates=query["max_candidates"])
            authorizer.authorize(RetrievalRequestV1(namespace, query["generation_id"], "startup", "document"))
        except (TypeError, KeyError) as exc:
            raise ValidationError("Host query configuration is invalid.") from exc
    walkthrough = _compose_walkthrough(config.get("walkthrough"), config["openssl_path"])
    runtime = Runtime(state, performance_details, context_authority_provider=provider,
                   context_run_host=context_run_host,
                   context_task_lifecycle_host=context_task_lifecycle_host,
                   context_recipient_authority=context_recipient_authority,
                   context_observed_read_host=context_observed_read_host,
                   context_planning_validation_inputs={"check_catalog": catalog},
                   context_retrieval_profile=profile, context_retrieval_authorizer=authorizer,
                   walkthrough_evidence_verifier=walkthrough,
                   context_delivery_verifier=_compose_delivery_witness(
                       config.get("delivery_witness"), config["openssl_path"], config["openssl_sha256"],
                       principal_grant, recipient_verifier=host_delivery_recipient_verifier,
                       qualified_key=qualified_key))
    if qualification is not None:
        runtime.context_host_crypto_qualification = qualification
    native_host = None
    try:
        capture_policy = config.get("baseline_capture_policy")
        if capture_policy is not None:
            from .capture import ExplicitBaselineCapturePolicy
            if (not isinstance(capture_policy, dict) or set(capture_policy) != {"policy_id", "allowed_paths"}
                    or not isinstance(capture_policy["allowed_paths"], list)):
                raise ValidationError("Baseline capture policy needs an ID and explicit path list.")
            runtime.context_baseline_capture_policy = ExplicitBaselineCapturePolicy(
                capture_policy["policy_id"], tuple(capture_policy["allowed_paths"]))
        if config.get("host_event_ipc") is not None:
            _compose_host_event_ipc(runtime, config["host_event_ipc"], config["openssl_path"],
                                    config["openssl_sha256"], principal_grant, qualified_key)
        if config.get("bundle_artifact_budget") is not None:
            from .storage import ProfileArtifactBudgetV1
            try:
                runtime.context_bundle_artifact_budget = ProfileArtifactBudgetV1(**config["bundle_artifact_budget"])
            except (TypeError, ValueError) as exc:
                raise ValidationError("Bundle artifact budget has invalid fields.") from exc
        if config.get("source_artifact_budget") is not None:
            from .storage import ProfileArtifactBudgetV1
            try:
                runtime.context_source_artifact_budget = ProfileArtifactBudgetV1(**config["source_artifact_budget"])
            except (TypeError, ValueError) as exc:
                raise ValidationError("Source artifact budget has invalid fields.") from exc
        if config.get("run_workspace") is not None:
            if context_run_host is not None:
                raise ValidationError("Select one run workspace host.")
            runtime.context_run_host = _compose_run_workspace_host(runtime, config["run_workspace"])
        if config.get("planning_authority") is not None:
            if config.get("source_retrieval") is not None:
                raise ValidationError("Select one planning authority configuration.")
            _compose_planning_authority(runtime, config["planning_authority"])
        native = config.get("native_mlx")
        if native is not None:
            from .native_mlx_host import NativeMlxHost
            from .local_engine_authority import EngineLaunchSpec
            from .rapid_mlx import RapidMlxEmbeddingClient
            fields = {"library_path", "library_sha256", "spec", "qualification_receipt", "launch_receipt", "run_receipt", "generation"}
            source = config.get("source_retrieval")
            if (not isinstance(native, dict) or set(native) != fields or not isinstance(source, dict)
                    or "profile_receipt" not in source or profile is None or authorizer is None):
                raise ValidationError("Native MLX needs exact host, source, and profile configuration.")
            try: spec = EngineLaunchSpec(**native["spec"])
            except (TypeError, ValueError) as exc: raise ValidationError("The native engine specification is invalid.") from exc
            native_host = NativeMlxHost(provider=provider, profile=profile, profile_receipt=source["profile_receipt"],
                spec=spec, qualification_receipt=native["qualification_receipt"], launch_receipt=native["launch_receipt"],
                run_receipt=native["run_receipt"], generation=native["generation"], library_path=native["library_path"],
                library_sha256=native["library_sha256"]).start()
            runtime.context_native_mlx_host = native_host
            runtime.context_retrieval_embedder = RapidMlxEmbeddingClient(profile, host="127.0.0.1", port=spec.port,
                attestor=native_host, locked_model_directory=spec.model_directory)
        manual = config.get("user_managed_mlx")
        if manual is not None:
            from .rapid_mlx import UserManagedRapidMlxClient
            if (native is not None or profile is None or not isinstance(manual, dict)
                    or set(manual) != {"api_key_path", "wire_model_id"}):
                raise ValidationError("User-managed MLX needs a profile, key path, and wire model ID.")
            runtime.context_user_managed_mlx = UserManagedRapidMlxClient(profile, **manual)
        if config.get("source_retrieval") is not None:
            from .host_index import compose_source_retrieval
            compose_source_retrieval(runtime, config["source_retrieval"])
        partition_hosts = config.get("advisory_partition_hosts")
        if partition_hosts is not None:
            _compose_partition_hosts(runtime, state, performance_details, partition_hosts)
        return runtime
    except BaseException:
        if native_host is not None: native_host.close()
        raise


def _compose_host_event_ipc(runtime, config, openssl, openssl_sha256, principal_grant, qualified_key):
    """Connect one run to a separately owned host event service."""
    from .delivery_witness import delivery_public_key_sha256
    from .host_event_runtime import HostHistoryAuthorizer, install_host_event_ipc
    from .host_event_store_ipc import HostEventStoreIPCClient
    from .public_planning import _target

    fields = {"socket_path", "server_uid", "key_path", "key_sha256", "proof_public_key_path",
              "proof_public_key_sha256", "history_target"}
    if (not isinstance(config, dict) or set(config) != fields or principal_grant is None
            or type(config["server_uid"]) is not int or config["server_uid"] <= 0
            or config["server_uid"] == os.geteuid()
            or not isinstance(config["socket_path"], str)
            or not os.path.isabs(config["socket_path"])
            or os.path.normpath(config["socket_path"]) != config["socket_path"]
            or len(os.fsencode(config["socket_path"])) > 100):
        raise ValidationError("Host event IPC needs exact socket, principal, and key settings.")
    key = _pinned(config["key_path"], config["key_sha256"], 4096, private=True)
    if len(key) < 32:
        raise ValidationError("The host event IPC key must contain at least 32 bytes.")
    proof_key = _pinned(config["proof_public_key_path"], config["proof_public_key_sha256"], 4096)
    if delivery_public_key_sha256(proof_key) == principal_grant.key_sha256:
        raise AuthorityError("The event proof key must differ from the client principal.")
    target = _target(config["history_target"])
    if target.policy_sha256 != principal_grant.parent_policy_sha256:
        raise AuthorityError("The event history target differs from the client grant.")
    verifier = (_PinnedHostVerifier(proof_key, openssl, openssl_sha256) if qualified_key is None
                else qualified_key(config["proof_public_key_path"], config["proof_public_key_sha256"]))
    history = HostHistoryAuthorizer(runtime.context_authority_provider, target)
    client = HostEventStoreIPCClient(config["socket_path"], key=key, server_uid=config["server_uid"])
    install_host_event_ipc(runtime, client, verifier,
                           authorize_history_binding=history.authorize_binding,
                           authorize_history_read=history.authorize_read)


def _compose_run_workspace_host(runtime, config):
    """Load a verified baseline and connect its protected workspace writer."""
    from .host_index import _configured_baseline
    from .run_workspace_host import compose_verified_run_workspace
    from .workspace_writer_ipc import WorkspaceWriterIPCClient

    fields = {"project_id", "repository_root", "host_uid", "approved_volumes", "baseline",
              "writer_socket_path", "writer_key_path", "writer_key_sha256", "max_paths",
              "max_inventory_bytes", "git_executable", "git_sha256", "timeout_seconds"}
    if (not isinstance(config, dict) or set(config) != fields
            or not isinstance(config["approved_volumes"], list)
            or any(not isinstance(volume, list) for volume in config["approved_volumes"])
            or not isinstance(config["writer_socket_path"], str)
            or not os.path.isabs(config["writer_socket_path"])
            or os.path.normpath(config["writer_socket_path"]) != config["writer_socket_path"]
            or len(os.fsencode(config["writer_socket_path"])) > 100):
        raise ValidationError("Run workspace needs exact baseline, writer, and workspace settings.")
    policy = getattr(runtime, "context_baseline_capture_policy", None)
    budget = getattr(runtime, "context_source_artifact_budget", None)
    if policy is None or budget is None:
        raise AuthorityError("Run workspace needs a configured capture policy and artifact budget.")
    key = _pinned(config["writer_key_path"], config["writer_key_sha256"], 32, private=True)
    if len(key) != 32:
        raise ValidationError("The workspace writer key must contain 32 bytes.")
    writer = WorkspaceWriterIPCClient(config["writer_socket_path"], key, server_uid=config["host_uid"])
    verifier = runtime._context_planning_store()
    return compose_verified_run_workspace(
        project_id=config["project_id"], repository_root=config["repository_root"], host_uid=config["host_uid"],
        approved_volumes=tuple(tuple(item) for item in config["approved_volumes"]),
        baseline=_configured_baseline(config["baseline"]), artifact_store=verifier._store,
        artifact_reader=verifier, budget=budget, policy=policy, writer_authority=writer,
        max_paths=config["max_paths"], max_inventory_bytes=config["max_inventory_bytes"],
        git_executable=config["git_executable"], git_sha256=config["git_sha256"],
        timeout_seconds=config["timeout_seconds"])


def _compose_delivery_witness(config, openssl, openssl_sha256, principal_grant, *, recipient_verifier=None,
                              qualified_key=None):
    if config is None:
        if recipient_verifier is not None:
            raise AuthorityError("A host recipient binding needs a configured delivery witness key.")
        return None
    from .delivery_witness import HostBoundDeliveryWitnessVerifier, SignedHostDeliveryWitnessVerifier, delivery_public_key_sha256
    fields = {"public_key_path", "public_key_sha256", "max_age_seconds"}
    if not isinstance(config, dict) or set(config) != fields:
        raise ValidationError("Delivery witness configuration needs exact host key and lifetime fields.")
    if principal_grant is None:
        raise AuthorityError("Delivery witness verification needs a separate caller credential.")
    key = _pinned(config["public_key_path"], config["public_key_sha256"], 4096)
    fingerprint = delivery_public_key_sha256(key)
    if fingerprint == principal_grant.key_sha256:
        raise AuthorityError("The delivery witness key must differ from the caller credential.")
    signature_verifier = (_PinnedHostVerifier(key, openssl, openssl_sha256) if qualified_key is None
                          else qualified_key(config["public_key_path"], config["public_key_sha256"]))
    if recipient_verifier is not None:
        return HostBoundDeliveryWitnessVerifier(signature_verifier, recipient_verifier,
                                                max_age_seconds=config["max_age_seconds"])
    return SignedHostDeliveryWitnessVerifier(signature_verifier, max_age_seconds=config["max_age_seconds"])


def _compose_planning_authority(runtime, config):
    """Use verified planning source proofs without enabling a retrieval index."""
    from .host_index import _classification
    fields = {"policy_sha256", "classification_contexts"}
    if not isinstance(config, dict) or set(config) != fields:
        raise ValidationError("Planning authority needs exact policy and classification fields.")
    policy = config["policy_sha256"]
    contexts = config["classification_contexts"]
    if (not isinstance(policy, str) or len(policy) != 64
            or any(char not in "0123456789abcdef" for char in policy)
            or not isinstance(contexts, dict) or len(contexts) > 4096
            or any(not isinstance(key, str) or not key.strip() for key in contexts)):
        raise ValidationError("Planning authority needs a policy digest and bounded source contexts.")
    parsed = {key: _classification(value) for key, value in contexts.items()}
    verifier = runtime._context_planning_store()
    # Verify the configured policy and ledger now, then reload it on every operation.
    verifier.load_verified_authority_index(policy_sha256=policy)
    runtime.context_planning_validation_inputs["classification_contexts"] = parsed
    runtime.context_planning_authority_policy = policy


def _compose_walkthrough(config, openssl):
    if config is None:
        return None
    from .walkthrough_artifacts import TaskDashboardObservationAdapter
    fields = {"artifact_directory", "fixture_directory", "database_path", "base_url", "timeout", "browser"}
    if not isinstance(config, dict) or set(config) != fields:
        raise ValidationError("Walkthrough configuration must use the exact required fields.")
    browser = config["browser"]
    host = None
    if isinstance(browser, dict) and browser.get("backend") == "docker-staged-v1":
        from .docker_staged_browser import DockerStagedBrowserHost, StagedBrowserObservationAdapter
        fields = {"backend", "docker_path", "docker_sha256", "docker_host", "seccomp_path", "fixture_source",
                  "fixture_sha256", "source_files", "script", "script_args", "steps", "output_directory",
                  "signing_public_key_path", "signing_public_key_sha256", "signing_private_key_path", "timeout"}
        if set(browser) != fields or config["database_path"] is not None:
            raise ValidationError("The staged browser configuration has invalid fields.")
        _pinned(browser["signing_public_key_path"], browser["signing_public_key_sha256"], 16384)
        _read_file(browser["signing_private_key_path"], maximum=16384, private=True)
        signer = OpenSSLEd25519Key(public_key_path=browser["signing_public_key_path"],
            private_key_path=browser["signing_private_key_path"], openssl=openssl)
        check = b"spec-relay/browser-key-match/v1"
        if not signer.verify(check, signer.sign(check)):
            raise AuthorityError("The browser private key does not match its pinned public key.")
        host = DockerStagedBrowserHost(docker=browser["docker_path"], docker_sha256=browser["docker_sha256"],
            docker_host=browser["docker_host"], seccomp=browser["seccomp_path"], fixture_source=browser["fixture_source"],
            fixture_sha256=browser["fixture_sha256"], fixture_directory=config["fixture_directory"],
            base_url=config["base_url"], output_directory=browser["output_directory"],
            source_files=browser["source_files"], script=browser["script"], script_args=browser["script_args"],
            steps=browser["steps"], signer=signer, timeout=browser["timeout"])
        try:
            host.start()
            return StagedBrowserObservationAdapter(artifact_directory=config["artifact_directory"],
                fixture_directory=config["fixture_directory"], browser_host=host, timeout=config["timeout"])
        except BaseException:
            host.close()
            raise
    if isinstance(browser, dict) and browser.get("backend") == "docker-fixture-v1":
        from .docker_dashboard_browser import DockerDashboardBrowserHost, DockerDashboardObservationAdapter
        fields = {"backend", "docker_path", "docker_sha256", "docker_host", "seccomp_path", "fixture_source",
                  "fixture_sha256", "step_titles", "step_statuses", "signing_public_key_path",
                  "signing_public_key_sha256", "signing_private_key_path", "timeout"}
        if set(browser) != fields:
            raise ValidationError("The isolated fixture configuration has invalid fields.")
        _pinned(browser["signing_public_key_path"], browser["signing_public_key_sha256"], 16384)
        _read_file(browser["signing_private_key_path"], maximum=16384, private=True)
        signer = OpenSSLEd25519Key(public_key_path=browser["signing_public_key_path"],
            private_key_path=browser["signing_private_key_path"], openssl=openssl)
        check = b"spec-relay/browser-key-match/v1"
        if not signer.verify(check, signer.sign(check)):
            raise AuthorityError("The browser private key does not match its pinned public key.")
        host = DockerDashboardBrowserHost(docker=browser["docker_path"], docker_sha256=browser["docker_sha256"],
            docker_host=browser["docker_host"], seccomp=browser["seccomp_path"], fixture_source=browser["fixture_source"],
            fixture_sha256=browser["fixture_sha256"], fixture_directory=config["fixture_directory"],
            database_path=config["database_path"], base_url=config["base_url"], step_titles=browser["step_titles"],
            step_statuses=browser["step_statuses"], signer=signer, timeout=browser["timeout"])
        try:
            host.start()
            return DockerDashboardObservationAdapter(artifact_directory=config["artifact_directory"],
                fixture_directory=config["fixture_directory"], database_path=config["database_path"],
                base_url=config["base_url"], timeout=config["timeout"], browser_host=host)
        except BaseException:
            host.close()
            raise
    if browser is not None:
        from .dashboard_browser_host import IsolatedDashboardBrowserHost
        fields = {"executable_path", "executable_sha256", "step_titles", "signing_public_key_path",
                  "signing_public_key_sha256", "signing_private_key_path", "timeout"}
        if not isinstance(browser, dict) or set(browser) != fields:
            raise ValidationError("Browser configuration must use the exact required fields.")
        if not isinstance(browser["executable_path"], str) or not Path(browser["executable_path"]).is_absolute():
            raise ValidationError("The browser executable path must be absolute.")
        _pinned(browser["signing_public_key_path"], browser["signing_public_key_sha256"], 16384)
        _read_file(browser["signing_private_key_path"], maximum=16384, private=True)
        signer = OpenSSLEd25519Key(public_key_path=browser["signing_public_key_path"],
            private_key_path=browser["signing_private_key_path"], openssl=openssl)
        check = b"spec-relay/browser-key-match/v1"
        if not signer.verify(check, signer.sign(check)):
            raise AuthorityError("The browser private key does not match its pinned public key.")
        host = IsolatedDashboardBrowserHost(executable=browser["executable_path"],
            executable_sha256=browser["executable_sha256"], fixture_directory=config["fixture_directory"],
            base_url=config["base_url"], step_titles=browser["step_titles"], signer=signer,
            timeout=browser["timeout"])
    return TaskDashboardObservationAdapter(artifact_directory=config["artifact_directory"],
        fixture_directory=config["fixture_directory"], database_path=config["database_path"],
        base_url=config["base_url"], timeout=config["timeout"], browser_host=host)
