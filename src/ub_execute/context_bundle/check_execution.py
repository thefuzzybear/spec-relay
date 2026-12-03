"""Resolve exact check commands from a frozen context plan."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import PurePosixPath
import stat
import sys
from typing import Mapping

from .errors import AuthorityError
from .identity import freeze_json


@dataclass(frozen=True)
class FrozenCheckExecutionV1:
    """One immutable check command resolved from a frozen host plan."""

    plan_stream: str
    plan_sha256: str
    catalog_sha256: str
    task_id: str
    check_id: str
    check_sha256: str
    execution_config: Mapping[str, object]
    executable_identity: Mapping[str, object]
    runner_requirements: tuple[str, ...]


class FrozenCheckExecutionResolver:
    """Resolve host-pinned check definitions without executing commands."""

    def __init__(self, planning_host):
        from .host_planning_runtime import HostPlanningRuntimeComposition

        if not isinstance(planning_host, HostPlanningRuntimeComposition):
            raise AuthorityError("Check resolution needs the composed host planning runtime.")
        self.planning_host = planning_host

    def resolve(self, plan_stream: str, task_id: str, check_id: str) -> FrozenCheckExecutionV1:
        from .contracts import CheckCatalog, check_definition_sha256

        host = self.planning_host
        host._check_state()
        state = host.runtime._context_planning_state(plan_stream)
        if state.get("frozen") is not True or state.get("stream") != plan_stream:
            raise AuthorityError("Check execution needs a frozen planning stream.")
        snapshot = host.runtime._context_planning_snapshot(plan_stream)
        catalog = host.runtime._context_planning_inputs().get("check_catalog")
        if (not isinstance(catalog, CheckCatalog)
                or snapshot.foundation.check_catalog_sha256 != catalog.content_sha256):
            raise AuthorityError("The frozen plan does not bind the configured check catalog.")
        if snapshot.review_content_sha256 != state.get("review_content_sha256"):
            raise AuthorityError("The frozen plan does not match its authenticated planning state.")
        task = next((item for item in snapshot.records if item.id == task_id), None)
        if task is None or task.kind != "task":
            raise AuthorityError("Check execution needs a task from the frozen plan.")
        declared = task.body.get("checks", ())
        if not isinstance(declared, (tuple, list)) or check_id not in declared:
            raise AuthorityError("The task does not declare this exact check.")
        definition = next((item for item in catalog.definitions if item.id == check_id), None)
        if definition is None or definition.owner != task_id:
            raise AuthorityError("The frozen catalog does not assign this check to the task.")
        if check_definition_sha256(definition) != definition.content_sha256:
            raise AuthorityError("The frozen check definition does not match its content digest.")
        if definition.execution_config is None:
            raise AuthorityError("The frozen check has no approved execution configuration.")
        if definition.execution_config["schema"] == "context-check-execution-v1":
            identity = _inspect_executable(
                definition.execution_config["executable"],
                definition.execution_config["executable_sha256"],
            )
            requirements = ("validate_or_replace_path_before_execution",
                            "revalidate_executable_identity_at_launch",
                            "enforce_the_frozen_isolation_policy",
                            "bind_execution_result_to_this_candidate")
        elif definition.execution_config["schema"] == "context-check-execution-v2":
            identity = {"image_ref": definition.execution_config["runtime"]["image_ref"],
                        "image_digest": definition.execution_config["runtime"]["image_digest"],
                        "executable": definition.execution_config["runtime"]["executable"],
                        "executable_sha256": definition.execution_config["runtime"]["executable_sha256"]}
            requirements = ("verify_digest_pinned_image_before_launch",
                            "revalidate_in_image_executable_at_launch",
                            "enforce_docker_network_and_mount_policy",
                            "remove_container_and_descendants_before_result_commit",
                            "bind_execution_result_to_this_candidate")
        else:
            raise AuthorityError("The frozen check execution schema is unsupported.")
        host._check_state()
        current_state = host.runtime._context_planning_state(plan_stream)
        current_snapshot = host.runtime._context_planning_snapshot(plan_stream)
        current_catalog = host.runtime._context_planning_inputs().get("check_catalog")
        if (current_state.get("frozen") is not True or current_state.get("stream") != plan_stream
                or current_state.get("event_head_sha256") != state.get("event_head_sha256")
                or current_state.get("review_content_sha256") != state.get("review_content_sha256")
                or current_snapshot.review_content_sha256 != snapshot.review_content_sha256
                or not isinstance(current_catalog, CheckCatalog)
                or current_catalog.content_sha256 != catalog.content_sha256):
            raise AuthorityError("The frozen plan or check catalog changed during resolution.")
        return FrozenCheckExecutionV1(
            plan_stream=plan_stream, plan_sha256=snapshot.review_content_sha256,
            catalog_sha256=catalog.content_sha256, task_id=task_id,
            check_id=check_id, check_sha256=definition.content_sha256,
            execution_config=freeze_json(definition.execution_config),
            executable_identity=freeze_json(identity),
            runner_requirements=requirements,
        )


def _inspect_executable(path: str, expected_sha256: str) -> dict[str, object]:
    """Hash one protected executable through no-follow descriptors."""
    from .protected_workspace import _libc, _require_no_acl

    if sys.platform != "darwin":
        raise AuthorityError("Executable checks need the qualified macOS ACL adapter.")
    if (not isinstance(path, str) or not path.startswith("/")
            or os.path.normpath(path) != path or path == "/"):
        raise AuthorityError("The frozen executable path is not normalized and absolute.")
    library = _libc()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors = []
    file_fd = None
    try:
        descriptors.append(os.open("/", flags))
        _require_no_acl(library, descriptors[0])
        for component in PurePosixPath(path).parts[1:-1]:
            descriptors.append(os.open(component, flags, dir_fd=descriptors[-1]))
            info = os.fstat(descriptors[-1])
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or stat.S_IMODE(info.st_mode) & 0o022):
                raise AuthorityError("An executable parent directory is not protected.")
            _require_no_acl(library, descriptors[-1])
        file_fd = os.open(PurePosixPath(path).name,
                          os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                          dir_fd=descriptors[-1])
        before = os.fstat(file_fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in {0, os.geteuid()}
                or stat.S_IMODE(before.st_mode) & 0o022 or not before.st_mode & 0o111
                or before.st_mode & (stat.S_ISUID | stat.S_ISGID)
                or before.st_size > 512 * 1024 * 1024):
            raise AuthorityError("The frozen executable is not a protected regular executable.")
        _require_no_acl(library, file_fd)
        digest = hashlib.sha256()
        while True:
            chunk = os.read(file_fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(file_fd)
        if ((before.st_dev, before.st_ino, before.st_uid, before.st_mode, before.st_size,
             before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_uid, after.st_mode, after.st_size,
                    after.st_mtime_ns, after.st_ctime_ns)
                or digest.hexdigest() != expected_sha256):
            raise AuthorityError("The executable changed or does not match its frozen SHA-256.")
        return {"path": path, "sha256": digest.hexdigest(), "device": str(before.st_dev),
                "inode": str(before.st_ino), "uid": before.st_uid, "mode": stat.S_IMODE(before.st_mode),
                "size": before.st_size}
    except OSError as exc:
        raise AuthorityError("The frozen executable path is unavailable or linked.") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for descriptor in reversed(descriptors):
            os.close(descriptor)
