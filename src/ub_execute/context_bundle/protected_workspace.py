"""Inspect a macOS workspace that is owned by a separate trusted host UID.

This proves only the filesystem boundary against the current non-root UID. It
does not fence the trusted owner, root, or privileged helpers. Run admission
also needs a host lease that serializes every trusted-owner writer.
"""

import ctypes
import errno
import os
from pathlib import Path
import stat
import sys
import time

from .errors import AuthorityError, ValidationError
from .baseline_staging import _check_link, _check_link_graph


class _DarwinStatFS(ctypes.Structure):
    _fields_ = [("bsize", ctypes.c_uint32), ("iosize", ctypes.c_int32),
                ("blocks", ctypes.c_uint64), ("bfree", ctypes.c_uint64), ("bavail", ctypes.c_uint64),
                ("files", ctypes.c_uint64), ("ffree", ctypes.c_uint64), ("fsid", ctypes.c_int32 * 2),
                ("owner", ctypes.c_uint32), ("type", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("subtype", ctypes.c_uint32), ("fstypename", ctypes.c_char * 16),
                ("mntonname", ctypes.c_char * 1024), ("mntfromname", ctypes.c_char * 1024),
                ("flags_ext", ctypes.c_uint32), ("reserved", ctypes.c_uint32 * 7)]


def _libc():
    if sys.platform != "darwin":
        raise AuthorityError("Protected workspace inspection requires the qualified macOS adapter.")
    library = ctypes.CDLL(None, use_errno=True)
    library.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    library.acl_get_fd_np.restype = ctypes.c_void_p
    library.acl_free.argtypes = [ctypes.c_void_p]
    library.acl_free.restype = ctypes.c_int
    library.fstatfs.argtypes = [ctypes.c_int, ctypes.POINTER(_DarwinStatFS)]
    library.fstatfs.restype = ctypes.c_int
    return library


def _require_no_acl(library, fd):
    ctypes.set_errno(0)
    acl = library.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
    if acl:
        library.acl_free(acl)
        raise AuthorityError("Protected workspace paths cannot have extended ACLs.")
    if ctypes.get_errno() != errno.ENOENT:
        raise AuthorityError("The host could not inspect a workspace ACL.")


def _filesystem(library, fd):
    value = _DarwinStatFS()
    if library.fstatfs(fd, ctypes.byref(value)) != 0:
        raise AuthorityError("The host could not identify the workspace filesystem.")
    if value.fstypename != b"apfs" or not value.flags & 0x1000 or value.owner != 0:
        raise AuthorityError("The workspace must use a root-mounted local APFS filesystem.")
    return tuple(value.fsid), value.fstypename


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_ctime_ns, info.st_mtime_ns)


def _check_fd(library, fd, host_uid, volumes, *, directory):
    info = os.fstat(fd)
    if ((directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and not stat.S_ISREG(info.st_mode))
            or info.st_uid not in {0, host_uid} or info.st_uid == os.geteuid()
            or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise AuthorityError("A workspace path is writable or owned outside the trusted host boundary.")
    _require_no_acl(library, fd)
    if (info.st_dev, *_filesystem(library, fd)[0]) not in volumes:
        raise AuthorityError("A workspace path crosses an unapproved filesystem.")
    return info


class ProtectedWorkspace:
    """Pin the path and verify that the current UID cannot change its tree.

    The host must approve the exact filesystem device and fsid tuples. The
    check rejects unapproved mounts and all extended ACLs. The caller must hold
    a separate trusted-owner writer lease while opening and using this view.
    """

    def __init__(self, path, *, host_uid, approved_volumes, max_nodes=250000,
                 max_symlink_bytes=16 * 1024 * 1024, deadline_seconds=120):
        try:
            raw = os.fspath(path)
        except TypeError as exc:
            raise ValidationError("Protected workspace needs an exact absolute path.") from exc
        if (not isinstance(raw, str) or not os.path.isabs(raw) or raw == "/"
                or os.path.normpath(raw) != raw or type(host_uid) is not int or host_uid <= 0
                or host_uid == os.geteuid() or not isinstance(approved_volumes, (list, tuple))
                or not approved_volumes or len(approved_volumes) > 8
                or any(not isinstance(item, (list, tuple)) or len(item) != 3
                       or any(type(value) is not int for value in item) for item in approved_volumes)
                or type(max_nodes) is not int or not 1 <= max_nodes <= 1000000
                or type(max_symlink_bytes) is not int or not 1 <= max_symlink_bytes <= 256 * 1024 * 1024
                or type(deadline_seconds) not in (int, float) or not 1 <= deadline_seconds <= 3600):
            raise ValidationError("Protected workspace needs an exact path, separate host UID, and finite limits.")
        self.path, self.host_uid, self.max_nodes = Path(raw), host_uid, max_nodes
        self.max_symlink_bytes = max_symlink_bytes
        self._approved_volumes = frozenset(tuple(item) for item in approved_volumes)
        self.deadline_seconds = deadline_seconds
        self._fds, self._names, self._identities, self._volumes = [], [], [], []
        self._library = None

    def open(self):
        if self._fds:
            raise AuthorityError("The protected workspace is already open.")
        self._library = _libc()
        deadline = time.monotonic() + self.deadline_seconds
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            root = os.open("/", flags)
            self._fds.append(root)
            self._identities.append(_identity(_check_fd(self._library, root, self.host_uid, self._approved_volumes,
                                                        directory=True)))
            self._volumes.append((os.fstat(root).st_dev, *_filesystem(self._library, root)[0]))
            for name in self.path.parts[1:]:
                if time.monotonic() >= deadline:
                    raise AuthorityError("Protected workspace inspection exceeded its deadline.")
                fd = os.open(name, flags, dir_fd=self._fds[-1])
                self._fds.append(fd)
                self._names.append(name)
                info = _check_fd(self._library, fd, self.host_uid, self._approved_volumes, directory=True)
                self._identities.append(_identity(info))
                self._volumes.append((info.st_dev, *_filesystem(self._library, fd)[0]))
            if os.fstat(self._fds[-1]).st_uid != self.host_uid:
                raise AuthorityError("The workspace root is not owned by the trusted host UID.")
            self._inspect_tree(self._fds[-1], self._volumes[-1], deadline)
            if not self.current():
                raise AuthorityError("The protected workspace changed during inspection.")
            return self
        except OSError as exc:
            self.close()
            raise AuthorityError("The protected workspace could not be inspected.") from exc
        except BaseException:
            self.close()
            raise

    def _inspect_tree(self, root_fd, workspace_volume, deadline):
        stack, count, git_directory, links, link_bytes = [(os.dup(root_fd), "", None)], 0, False, {}, 0
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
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
                if count > self.max_nodes or time.monotonic() >= deadline:
                    raise AuthorityError("Protected workspace inspection exceeded its host limits.")
                relative = f"{prefix}/{name}" if prefix else name
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    if relative == ".git" or relative.startswith(".git/") or info.st_uid not in {0, self.host_uid}:
                        raise AuthorityError("The workspace contains an unsupported Git or untrusted symlink.")
                    target = os.readlink(name, dir_fd=parent)
                    raw_target = os.fsencode(target)
                    link_bytes += len(raw_target)
                    if link_bytes > self.max_symlink_bytes:
                        raise AuthorityError("Workspace symlinks exceed the host byte limit.")
                    _check_link(relative, target, raw_target)
                    links[relative] = target
                    continue
                is_dir = stat.S_ISDIR(info.st_mode)
                if not is_dir and not stat.S_ISREG(info.st_mode):
                    raise AuthorityError("The workspace contains an unsupported filesystem object.")
                if relative in {".git/objects/info/alternates", ".git/objects/info/http-alternates"}:
                    raise AuthorityError("Git alternate object stores are not admitted.")
                fd = os.open(name, flags | (os.O_DIRECTORY if is_dir else 0), dir_fd=parent)
                try:
                    checked = _check_fd(self._library, fd, self.host_uid, {workspace_volume}, directory=is_dir)
                    if (checked.st_dev, checked.st_ino) != (info.st_dev, info.st_ino):
                        raise AuthorityError("The workspace changed during inspection.")
                    if relative == ".git":
                        if not is_dir:
                            raise AuthorityError("The workspace needs a private Git directory.")
                        git_directory = True
                    if is_dir:
                        if len(stack) >= 128:
                            raise AuthorityError("The workspace exceeds the supported path depth.")
                        stack.append((fd, relative, None))
                        fd = None
                finally:
                    if fd is not None:
                        os.close(fd)
            if not git_directory:
                raise AuthorityError("The workspace needs a private Git directory.")
            _check_link_graph(links)
        finally:
            for fd, _, entries in stack:
                if entries is not None:
                    entries.close()
                os.close(fd)

    def current(self):
        if not self._fds:
            return False
        try:
            for index, fd in enumerate(self._fds):
                info = _check_fd(self._library, fd, self.host_uid, self._approved_volumes, directory=True)
                volume = (info.st_dev, *_filesystem(self._library, fd)[0])
                if _identity(info) != self._identities[index] or volume != self._volumes[index]:
                    return False
                if index:
                    named = os.stat(self._names[index - 1], dir_fd=self._fds[index - 1], follow_symlinks=False)
                    if (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
                        return False
            return True
        except (OSError, AuthorityError):
            return False

    def resource_identity(self):
        """Return the pinned root device, inode, and filesystem ID."""
        if not self.current():
            raise AuthorityError("The protected workspace is no longer current.")
        identity, volume = self._identities[-1], self._volumes[-1]
        return {"device": identity[0], "inode": identity[1],
                "filesystem_id": [volume[1], volume[2]]}

    def close(self):
        for fd in reversed(self._fds):
            os.close(fd)
        self._fds.clear()
        self._names.clear()
        self._identities.clear()
        self._volumes.clear()
