"""Load and run the protected workspace writer service."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time

from .errors import AuthorityError, ValidationError
from .identity import parse_json_strict
from .baseline_staging import _check_link, _check_link_graph
from .protected_workspace import _filesystem, _identity, _libc, _require_no_acl
from .workspace_writer_authority import WorkspaceWriterAuthority
from .workspace_writer_ipc import WorkspaceWriterAuthorityServer


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_PROJECT_ID = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_CONFIG_BYTES = 256 * 1024
_KEY_BYTES = 32
_GIT_BYTES = 256 * 1024 * 1024
_CONFIG_FIELDS = {
    "version", "socket_path", "database_path", "socket_gid", "clients", "projects",
    "max_requests_per_window", "rate_window_seconds", "request_timeout_seconds",
}
_PROJECT_FIELDS = {
    "project_id", "repository_root", "baseline_sha256", "host_uid",
    "approved_volume_paths", "git_executable", "git_sha256", "max_paths",
    "max_inventory_bytes", "timeout_seconds",
}


def _safe_absolute_path(value, label, *, allow_root=False):
    if (not isinstance(value, str) or not value or "\0" in value or not os.path.isabs(value)
            or os.path.normpath(value) != value or (not allow_root and value == "/")):
        raise ValidationError(label + " must be an exact normalized absolute path.")
    return Path(value)


def _open_directory_chain(path):
    """Open an absolute directory path without following any component."""
    path = _safe_absolute_path(os.fspath(path), "Host directory path", allow_root=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors = [os.open("/", flags)]
    try:
        for component in path.parts[1:]:
            fd = os.open(component, flags, dir_fd=descriptors[-1])
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                os.close(fd)
                raise AuthorityError("A configured host path component is not a directory.")
            descriptors.append(fd)
        return descriptors
    except BaseException:
        for fd in reversed(descriptors):
            os.close(fd)
        raise


def _read_owner_file(path, maximum, *, expected_sha256=None, exact_size=None):
    """Read one stable owner-only regular file through nofollow parents."""
    path = _safe_absolute_path(os.fspath(path), "Host file path")
    parent_fds = _open_directory_chain(path.parent)
    fd = None
    library = _libc()
    try:
        for index, directory_fd in enumerate(parent_fds):
            info = os.fstat(directory_fd)
            mode = stat.S_IMODE(info.st_mode)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or mode & 0o022):
                raise AuthorityError("A host file parent is not protected from other writers.")
            if index == len(parent_fds) - 1 and (info.st_uid != os.geteuid() or mode & 0o077):
                raise AuthorityError("The host file directory must be owner-only.")
            _require_no_acl(library, directory_fd)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=parent_fds[-1])
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or mode & 0o077
                or before.st_nlink != 1 or before.st_size > maximum
                or (exact_size is not None and before.st_size != exact_size)):
            raise AuthorityError("The host file must be a bounded owner-only regular file.")
        _require_no_acl(library, fd)
        content = bytearray()
        while len(content) <= maximum:
            chunk = os.read(fd, min(65536, maximum + 1 - len(content)))
            if not chunk:
                break
            content.extend(chunk)
        after = os.fstat(fd)
        if (len(content) > maximum or
                (before.st_dev, before.st_ino, before.st_uid, before.st_mode, before.st_nlink,
                 before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_uid, after.st_mode, after.st_nlink,
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise AuthorityError("The host file changed during loading.")
        data = bytes(content)
        if exact_size is not None and len(data) != exact_size:
            raise AuthorityError("The host file has an unexpected byte length.")
        if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
            raise AuthorityError("The host file does not match its configured SHA-256.")
        return data
    except OSError as exc:
        raise AuthorityError("A configured host file is unavailable.") from exc
    finally:
        if fd is not None:
            os.close(fd)
        for parent_fd in reversed(parent_fds):
            os.close(parent_fd)


def _verify_git_executable(path, expected_sha256):
    path = _safe_absolute_path(path, "Git executable path")
    parent_fds = _open_directory_chain(path.parent)
    fd = None
    library = _libc()
    try:
        for directory_fd in parent_fds:
            info = os.fstat(directory_fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or stat.S_IMODE(info.st_mode) & 0o022):
                raise AuthorityError("A Git executable parent is writable by an untrusted identity.")
            _require_no_acl(library, directory_fd)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=parent_fds[-1])
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in {0, os.geteuid()}
                or before.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or not before.st_mode & 0o111 or before.st_size > _GIT_BYTES):
            raise AuthorityError("The pinned Git executable is not a trusted executable file.")
        _require_no_acl(library, fd)
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or digest.hexdigest() != expected_sha256):
            raise AuthorityError("The Git executable changed or does not match its pin.")
    except OSError as exc:
        raise AuthorityError("The pinned Git executable is unavailable.") from exc
    finally:
        if fd is not None:
            os.close(fd)
        for parent_fd in reversed(parent_fds):
            os.close(parent_fd)


def _validate_database_path(value):
    path = _safe_absolute_path(value, "Workspace authority database path")
    parent_fds = _open_directory_chain(path.parent)
    library = _libc()
    try:
        parent = os.fstat(parent_fds[-1])
        for fd in parent_fds:
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or stat.S_IMODE(info.st_mode) & 0o022):
                raise AuthorityError("The authority database parent chain is not protected.")
            _require_no_acl(library, fd)
        if (parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o077):
            raise AuthorityError("The authority database directory must be private to the service UID.")
        try:
            db_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                            dir_fd=parent_fds[-1])
        except FileNotFoundError:
            return str(path)
        try:
            info = os.fstat(db_fd)
            _require_no_acl(library, db_fd)
        finally:
            os.close(db_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise AuthorityError("The authority database file must be private to the service UID.")
        return str(path)
    except OSError as exc:
        raise AuthorityError("The authority database path is unavailable.") from exc
    finally:
        for fd in reversed(parent_fds):
            os.close(fd)


def _validate_socket_path(value, socket_gid):
    path = _safe_absolute_path(value, "Workspace writer socket path")
    parent_fds = _open_directory_chain(path.parent)
    library = _libc()
    try:
        for index, fd in enumerate(parent_fds):
            info = os.fstat(fd)
            mode = stat.S_IMODE(info.st_mode)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or mode & 0o022):
                raise AuthorityError("The workspace writer socket parent chain is not protected.")
            if index == len(parent_fds) - 1:
                group_search_only = mode == 0o710 and info.st_gid == socket_gid
                if info.st_uid != os.geteuid() or not group_search_only:
                    raise AuthorityError("The workspace writer socket directory must be private to the service UID and client group.")
            _require_no_acl(library, fd)
        try:
            os.stat(path.name, dir_fd=parent_fds[-1], follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AuthorityError("The configured workspace writer socket path already exists.")
        return path
    except OSError as exc:
        raise AuthorityError("The workspace writer socket path is unavailable.") from exc
    finally:
        for fd in reversed(parent_fds):
            os.close(fd)


def _derive_approved_volumes(paths, host_uid, library):
    chains = []
    try:
        volumes = set()
        for raw_path in paths:
            path = _safe_absolute_path(raw_path, "Approved volume path", allow_root=True)
            chain = _open_directory_chain(path)
            chains.append(chain)
            info = os.fstat(chain[-1])
            filesystem_id, _kind = _filesystem(library, chain[-1])
            volumes.add((info.st_dev, *filesystem_id))
        if not volumes or len(volumes) > 8:
            raise ValidationError("Approved volumes must identify one to eight filesystems.")
        for chain in chains:
            for fd in chain:
                _check_service_fd(library, fd, host_uid, volumes, directory=True)
        return tuple(sorted(volumes))
    except OSError as exc:
        raise AuthorityError("An approved volume path is unavailable.") from exc
    finally:
        for chain in reversed(chains):
            for fd in reversed(chain):
                os.close(fd)


def _check_service_fd(library, fd, service_uid, volumes, *, directory):
    info = os.fstat(fd)
    if ((directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and not stat.S_ISREG(info.st_mode))
            or info.st_uid not in {0, service_uid}
            or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise AuthorityError("A service workspace path is not owned by the trusted host boundary.")
    _require_no_acl(library, fd)
    filesystem_id, _kind = _filesystem(library, fd)
    if (info.st_dev, *filesystem_id) not in volumes:
        raise AuthorityError("A service workspace path crosses an unapproved filesystem.")
    return info


def _inspect_service_workspace(path, service_uid, volumes, *, max_nodes, timeout_seconds):
    """Inspect the service-owned tree with nofollow descriptors and ACL checks."""
    path = _safe_absolute_path(path, "Repository root")
    if service_uid != os.geteuid():
        raise AuthorityError("The workspace owner must be the trusted service UID.")
    library = _libc()
    chain = _open_directory_chain(path)
    names = path.parts[1:]
    identities = []
    try:
        for index, fd in enumerate(chain):
            info = _check_service_fd(library, fd, service_uid, set(map(tuple, volumes)), directory=True)
            if index == len(chain) - 1 and info.st_uid != service_uid:
                raise AuthorityError("The repository root must be owned by the trusted service UID.")
            identities.append(_identity(info))
        deadline = time.monotonic() + timeout_seconds
        stack = [(os.dup(chain[-1]), "", None)]
        links, count, link_bytes, git_directory = {}, 0, 0, False
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        try:
            while stack:
                parent, prefix, entries = stack[-1]
                if entries is None:
                    entries = os.scandir(parent)
                    stack[-1] = (parent, prefix, entries)
                try:
                    entry = next(entries)
                except StopIteration:
                    entries.close()
                    os.close(parent)
                    stack.pop()
                    continue
                name = entry.name
                count += 1
                if count > max_nodes or time.monotonic() >= deadline:
                    raise AuthorityError("The service workspace exceeds its startup inspection limits.")
                relative = f"{prefix}/{name}" if prefix else name
                before = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if stat.S_ISLNK(before.st_mode):
                    if relative == ".git" or relative.startswith(".git/") or before.st_uid not in {0, service_uid}:
                        raise AuthorityError("The service workspace contains an unsupported symlink.")
                    target = os.readlink(name, dir_fd=parent)
                    raw_target = os.fsencode(target)
                    link_bytes += len(raw_target)
                    if link_bytes > 16 * 1024 * 1024:
                        raise AuthorityError("Service workspace symlinks exceed the host byte limit.")
                    _check_link(relative, target, raw_target)
                    links[relative] = target
                    continue
                is_dir = stat.S_ISDIR(before.st_mode)
                if not is_dir and not stat.S_ISREG(before.st_mode):
                    raise AuthorityError("The service workspace contains an unsupported filesystem object.")
                if relative in {".git/objects/info/alternates", ".git/objects/info/http-alternates"}:
                    raise AuthorityError("The service workspace cannot use Git alternate object stores.")
                fd = os.open(name, file_flags | (os.O_DIRECTORY if is_dir else 0), dir_fd=parent)
                try:
                    checked = _check_service_fd(library, fd, service_uid, set(map(tuple, volumes)),
                                                directory=is_dir)
                    if (checked.st_dev, checked.st_ino) != (before.st_dev, before.st_ino):
                        raise AuthorityError("The service workspace changed during startup inspection.")
                    if relative == ".git":
                        if not is_dir:
                            raise AuthorityError("The service repository needs a direct Git directory.")
                        git_directory = True
                    if is_dir:
                        if len(stack) >= 128:
                            raise AuthorityError("The service workspace exceeds its supported path depth.")
                        stack.append((fd, relative, None))
                        fd = None
                finally:
                    if fd is not None:
                        os.close(fd)
            if not git_directory:
                raise AuthorityError("The service repository needs a direct Git directory.")
            _check_link_graph(links)
        finally:
            for fd, _prefix, entries in stack:
                if entries is not None:
                    entries.close()
                os.close(fd)
        if not _service_path_is_current(path, chain, names, identities, library, service_uid, volumes):
            raise AuthorityError("The service workspace root changed during startup inspection.")
        root = os.fstat(chain[-1])
        filesystem_id, _kind = _filesystem(library, chain[-1])
        return {"device": root.st_dev, "inode": root.st_ino, "filesystem_id": list(filesystem_id)}
    except OSError as exc:
        raise AuthorityError("The service workspace could not be inspected.") from exc
    finally:
        for fd in reversed(chain):
            os.close(fd)


def _service_path_is_current(path, chain, names, identities, library, service_uid, volumes):
    try:
        for index, fd in enumerate(chain):
            info = _check_service_fd(library, fd, service_uid, set(map(tuple, volumes)), directory=True)
            if _identity(info) != identities[index]:
                return False
            if index:
                named = os.stat(names[index - 1], dir_fd=chain[index - 1], follow_symlinks=False)
                if (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
                    return False
        return True
    except (OSError, AuthorityError):
        return False


def _project_registration(project, library):
    host_uid = project["host_uid"]
    volumes = _derive_approved_volumes(project["approved_volume_paths"], host_uid, library)
    resource = _inspect_service_workspace(
        project["repository_root"], host_uid, volumes,
        max_nodes=min(1_000_000, max(250_000, project["max_paths"] * 4)),
        timeout_seconds=project["timeout_seconds"],
    )
    binding = {
        "schema": "context-run-workspace-v1",
        "project_id": project["project_id"],
        "repository_root": project["repository_root"],
        "baseline_sha256": project["baseline_sha256"],
        "host_uid": host_uid,
        "approved_volumes": [list(volume) for volume in volumes],
        "git_executable": project["git_executable"],
        "git_sha256": project["git_sha256"],
        "max_paths": project["max_paths"],
        "max_inventory_bytes": project["max_inventory_bytes"],
    }
    return {"binding": binding, "resource": resource}


def _parse_config(config):
    if os.geteuid() == 0:
        raise AuthorityError("The workspace writer service must run as its dedicated non-root UID.")
    if (not isinstance(config, dict) or set(config) != _CONFIG_FIELDS
            or type(config.get("version")) is not int or config["version"] != 1):
        raise ValidationError("Workspace writer service needs the exact version 1 configuration fields.")
    if not isinstance(config["socket_path"], str):
        raise ValidationError("The workspace writer socket path is invalid.")
    if type(config["socket_gid"]) is not int or config["socket_gid"] < 0:
        raise ValidationError("The workspace writer socket needs a dedicated client group ID.")
    socket_path = _validate_socket_path(config["socket_path"], config["socket_gid"])
    database_path = _validate_database_path(config["database_path"])
    if (type(config["max_requests_per_window"]) is not int
            or not 1 <= config["max_requests_per_window"] <= 100000
            or type(config["rate_window_seconds"]) not in (int, float)
            or not 0.1 <= config["rate_window_seconds"] <= 3600
            or type(config["request_timeout_seconds"]) not in (int, float)
            or not 0.1 <= config["request_timeout_seconds"] <= 30):
        raise ValidationError("Workspace writer service limits are invalid.")
    clients = config["clients"]
    if not isinstance(clients, list) or not 1 <= len(clients) <= 256:
        raise ValidationError("Workspace writer clients must use a bounded non-empty list.")
    client_keys, key_digests = {}, set()
    for item in clients:
        if not isinstance(item, dict) or set(item) != {"uid", "key_path", "key_sha256"}:
            raise ValidationError("Each workspace writer client needs an exact UID and key pin.")
        uid = item["uid"]
        if type(uid) is not int or uid <= 0 or uid == os.geteuid() or uid in client_keys:
            raise ValidationError("Workspace writer client UIDs must be unique and separate from the service UID.")
        if not isinstance(item["key_sha256"], str) or not _SHA256.fullmatch(item["key_sha256"]):
            raise ValidationError("Workspace writer client keys need full SHA-256 pins.")
        key = _read_owner_file(item["key_path"], _KEY_BYTES,
                               expected_sha256=item["key_sha256"], exact_size=_KEY_BYTES)
        if item["key_sha256"] in key_digests:
            raise ValidationError("Each workspace writer client needs a distinct key.")
        key_digests.add(item["key_sha256"])
        client_keys[uid] = key
    projects = config["projects"]
    if not isinstance(projects, list) or not 1 <= len(projects) <= 1024:
        raise ValidationError("Workspace writer projects must use a bounded non-empty list.")
    ids, registrations = set(), {}
    library = _libc()
    for project in projects:
        if not isinstance(project, dict) or set(project) != _PROJECT_FIELDS:
            raise ValidationError("Each workspace writer project needs the exact registered fields.")
        project_id = project["project_id"]
        host_uid = project["host_uid"]
        if not isinstance(project_id, str) or not _PROJECT_ID.fullmatch(project_id) or project_id in ids:
            raise ValidationError("Workspace writer project IDs must be valid and unique.")
        ids.add(project_id)
        if type(host_uid) is not int or host_uid != os.geteuid():
            raise ValidationError("Workspace owners must match the trusted service UID.")
        project["repository_root"] = str(_safe_absolute_path(project["repository_root"], "Repository root"))
        project["git_executable"] = str(_safe_absolute_path(project["git_executable"], "Git executable path"))
        if (not isinstance(project["baseline_sha256"], str) or not _SHA256.fullmatch(project["baseline_sha256"])
                or not isinstance(project["git_sha256"], str) or not _SHA256.fullmatch(project["git_sha256"])):
            raise ValidationError("Workspace writer projects need exact baseline and Git SHA-256 pins.")
        if type(project["max_paths"]) is not int or not 1 <= project["max_paths"] <= 1_000_000:
            raise ValidationError("Workspace writer path limits are invalid.")
        if type(project["max_inventory_bytes"]) is not int or not 1 <= project["max_inventory_bytes"] <= 64 * 1024 * 1024:
            raise ValidationError("Workspace writer inventory limits are invalid.")
        if type(project["timeout_seconds"]) is not int or not 1 <= project["timeout_seconds"] <= 3600:
            raise ValidationError("Workspace writer inspection timeout is invalid.")
        volume_paths = project["approved_volume_paths"]
        if (not isinstance(volume_paths, list) or not 1 <= len(volume_paths) <= 8
                or any(not isinstance(path, str) for path in volume_paths)
                or len(set(volume_paths)) != len(volume_paths)):
            raise ValidationError("Projects need one to eight unique approved volume paths.")
        project["approved_volume_paths"] = [str(_safe_absolute_path(path, "Approved volume path", allow_root=True))
                                             for path in volume_paths]
        _verify_git_executable(project["git_executable"], project["git_sha256"])
        registrations[project_id] = _project_registration(project, library)
    return socket_path, database_path, config["socket_gid"], client_keys, registrations


def compose_workspace_writer_service(config_path, config_sha256):
    """Load pinned configuration and build the host-owned writer server."""
    if not isinstance(config_sha256, str) or not _SHA256.fullmatch(config_sha256):
        raise ValidationError("The workspace writer configuration needs a full SHA-256 pin.")
    raw = _read_owner_file(config_path, _CONFIG_BYTES, expected_sha256=config_sha256)
    config = parse_json_strict(raw)
    socket_path, database_path, socket_gid, client_keys, registrations = _parse_config(config)
    authority = WorkspaceWriterAuthority(database_path, registrations)
    return WorkspaceWriterAuthorityServer(
        socket_path, authority, client_keys, socket_gid=socket_gid,
        max_requests_per_window=config["max_requests_per_window"],
        rate_window_seconds=config["rate_window_seconds"],
        request_timeout_seconds=config["request_timeout_seconds"],
    )


def run_workspace_writer_service(config_path, config_sha256):
    """Serve requests until shutdown, then close IPC without releasing leases."""
    if threading.current_thread() is not threading.main_thread():
        raise ValidationError("The workspace writer service must run on the main thread.")
    server = compose_workspace_writer_service(config_path, config_sha256)
    stop = threading.Event()
    handlers = {}
    on_main_thread = True

    def request_stop(_signum, _frame):
        stop.set()

    if on_main_thread:
        for signum in (signal.SIGINT, signal.SIGTERM):
            handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, request_stop)

    failure = []

    def serve():
        try:
            server.serve_forever(poll_interval=0.2)
        except BaseException as exc:
            failure.append(exc)
            stop.set()

    thread = threading.Thread(target=serve, name="workspace-writer-ipc", daemon=False)
    thread.start()
    try:
        if on_main_thread:
            while thread.is_alive() and not stop.wait(0.2):
                pass
            if thread.is_alive():
                server.shutdown()
        else:
            thread.join()
        thread.join()
        if failure:
            raise failure[0]
    finally:
        if thread.is_alive():
            server.shutdown()
            thread.join()
        server.server_close()
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
    return 0
