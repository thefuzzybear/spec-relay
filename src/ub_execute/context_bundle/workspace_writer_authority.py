"""Durable writer arbitration for a separately isolated workspace host.

The host must protect this database and route every workspace writer through
this authority. This class is not an IPC server or an operating-system fence.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import uuid

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes

_BINDING_FIELDS = frozenset({"schema", "run_id", "project_id", "repository_root", "baseline_sha256",
                             "envelope_sha256", "host_uid", "approved_volumes", "git_executable", "git_sha256",
                             "max_paths", "max_inventory_bytes"})


class _Lease:
    guarantee = "through_commit"

    def __init__(self, authority, lease_id, binding_sha256, resource_sha256):
        self._authority, self._lease_id = authority, lease_id
        self.binding_sha256, self.resource_sha256 = binding_sha256, resource_sha256
        self._active = True

    def current(self):
        return self._active and self._authority._current(self)


class WorkspaceWriterAuthority:
    """Serialize host writers by registered filesystem identity.

    The protected host chooses the binding registration and resource identity.
    A retained lease never expires automatically. After a crash, only a host
    supervisor that has fenced the former holder may recover its resource.
    """

    def __init__(self, database_path, registrations):
        self.path = Path(database_path)
        if (not self.path.is_absolute() or not isinstance(registrations, dict) or not registrations
                or len(registrations) > 1024):
            raise ValidationError("Workspace authority needs a private database and registered projects.")
        self._registrations = {}
        for project, registration in registrations.items():
            item = json_value(registration)
            if (not isinstance(project, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", project)
                    or not isinstance(item, dict) or set(item) != {"binding", "resource"}
                    or not isinstance(item["binding"], dict) or not isinstance(item["resource"], dict)
                    or set(item["binding"]) != _BINDING_FIELDS - {"run_id", "envelope_sha256"}
                    or item["binding"].get("schema") != "context-run-workspace-v1"
                    or item["binding"].get("project_id") != project
                    or set(item["resource"]) != {"device", "inode", "filesystem_id"}
                    or type(item["resource"]["device"]) is not int or type(item["resource"]["inode"]) is not int
                    or not isinstance(item["resource"]["filesystem_id"], list)
                    or len(item["resource"]["filesystem_id"]) != 2
                    or any(type(value) is not int for value in item["resource"]["filesystem_id"])):
                raise ValidationError("A workspace registration is invalid.")
            self._registrations[project] = item
        self._lock = threading.RLock()
        self._owned = set()
        self._initialize()

    @contextmanager
    def _connect(self):
        parent = self.path.parent.stat()
        info = self.path.lstat()
        if (parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o077
                or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise AuthorityError("The workspace authority database is not private to the host.")
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            yield db
        finally:
            db.close()

    def _initialize(self):
        parent = self.path.parent.stat()
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o077:
            raise AuthorityError("The workspace authority database directory is not private to the host.")
        try:
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS workspace_writer_leases ("
                       "lease_id TEXT PRIMARY KEY, resource_sha256 TEXT NOT NULL, "
                       "binding_sha256 TEXT NOT NULL, status TEXT NOT NULL "
                       "CHECK(status IN ('held','released','recovered')), recovery_proof_sha256 TEXT)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS workspace_writer_one_holder "
                       "ON workspace_writer_leases(resource_sha256) WHERE status='held'")
            db.execute("CREATE TABLE IF NOT EXISTS workspace_writer_nonces ("
                       "principal_sha256 TEXT NOT NULL, nonce TEXT NOT NULL, "
                       "PRIMARY KEY(principal_sha256, nonce))")
            db.execute("CREATE TABLE IF NOT EXISTS workspace_writer_release_receipts ("
                       "lease_id TEXT PRIMARY KEY, binding_sha256 TEXT NOT NULL, "
                       "resource_sha256 TEXT NOT NULL, principal_sha256 TEXT NOT NULL)")

    def consume_request_nonce(self, principal_sha256, nonce):
        """Persist a host-authenticated request nonce before processing it.

        The global ledger permits one million requests for its lifetime. The
        IPC host must authenticate and rate-limit callers before this method.
        Rotate the host authority only after fencing all prior principals.
        """
        if (not isinstance(principal_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", principal_sha256)
                or not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce)):
            raise ValidationError("Host requests need an exact principal and nonce.")
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            highest = db.execute("SELECT rowid FROM workspace_writer_nonces ORDER BY rowid DESC LIMIT 1").fetchone()
            if highest is not None and highest[0] >= 1000000:
                db.rollback()
                raise AuthorityError("The host request nonce ledger is full.")
            try:
                db.execute("INSERT INTO workspace_writer_nonces VALUES (?,?)", (principal_sha256, nonce))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise AuthorityError("The host request nonce was already used.") from exc
            db.commit()

    @contextmanager
    def admit_workspace(self, binding):
        lease = self.acquire_workspace(binding)
        try:
            yield lease
        finally:
            self.release_workspace(lease)

    def acquire_workspace(self, binding):
        """Acquire a durable lease for an isolated host service."""
        binding = json_value(binding)
        if (not isinstance(binding, dict) or set(binding) != _BINDING_FIELDS
                or binding.get("schema") != "context-run-workspace-v1"
                or not isinstance(binding.get("run_id"), str)
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", binding["run_id"])
                or not isinstance(binding.get("envelope_sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", binding["envelope_sha256"])):
            raise ValidationError("Workspace admission needs an exact binding.")
        registration = self._registrations.get(binding.get("project_id"))
        if (registration is None or any(binding.get(key) != value
                                       for key, value in registration["binding"].items())):
            raise AuthorityError("The workspace binding does not match the host registration.")
        binding_sha256 = sha256_bytes(canonical_json(binding))
        resource_sha256 = sha256_bytes(canonical_json(registration["resource"]))
        lease_id = uuid.uuid4().hex
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("INSERT INTO workspace_writer_leases VALUES (?,?,?,'held',NULL)",
                           (lease_id, resource_sha256, binding_sha256))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise AuthorityError("Another writer holds this workspace.") from exc
            db.commit()
            self._owned.add(lease_id)
        return _Lease(self, lease_id, binding_sha256, resource_sha256)

    def release_workspace(self, lease, *, principal_sha256=None):
        """Release one exact lease held by this host authority."""
        if not isinstance(lease, _Lease) or lease._authority is not self:
            raise AuthorityError("The workspace lease belongs to another authority.")
        if (principal_sha256 is not None and (not isinstance(principal_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", principal_sha256))):
            raise ValidationError("A host release receipt needs an exact principal.")
        with self._lock, self._connect() as db:
            if not lease._active or lease._lease_id not in self._owned:
                raise AuthorityError("The workspace lease is not held by this authority.")
            db.execute("BEGIN IMMEDIATE")
            result = db.execute("UPDATE workspace_writer_leases SET status='released' WHERE resource_sha256=? "
                                "AND lease_id=? AND binding_sha256=? AND status='held'",
                                (lease.resource_sha256, lease._lease_id, lease.binding_sha256))
            if result.rowcount != 1:
                db.rollback()
                raise AuthorityError("The host could not release the exact workspace lease.")
            if principal_sha256 is not None:
                db.execute("INSERT INTO workspace_writer_release_receipts VALUES (?,?,?,?)",
                           (lease._lease_id, lease.binding_sha256, lease.resource_sha256, principal_sha256))
            db.commit()
            lease._active = False
            self._owned.remove(lease._lease_id)

    def was_released(self, lease_id, binding_sha256, resource_sha256, principal_sha256):
        """Check a durable release receipt for one authenticated host principal."""
        if (not isinstance(lease_id, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_id)
                or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in (binding_sha256, resource_sha256, principal_sha256))):
            raise ValidationError("A host release query needs exact lease and principal identities.")
        with self._lock, self._connect() as db:
            row = db.execute("SELECT binding_sha256,resource_sha256,principal_sha256 "
                             "FROM workspace_writer_release_receipts WHERE lease_id=?", (lease_id,)).fetchone()
        return row == (binding_sha256, resource_sha256, principal_sha256)

    def _current(self, lease):
        with self._lock:
            if lease._lease_id not in self._owned:
                return False
            with self._connect() as db:
                row = db.execute("SELECT lease_id,binding_sha256 FROM workspace_writer_leases "
                                 "WHERE resource_sha256=? AND status='held'", (lease.resource_sha256,)).fetchone()
            return row == (lease._lease_id, lease.binding_sha256)

    def held_leases(self):
        """List bounded lease identities for the trusted host supervisor."""
        with self._lock, self._connect() as db:
            rows = db.execute("SELECT lease_id,resource_sha256,binding_sha256 FROM workspace_writer_leases "
                              "WHERE status='held' ORDER BY lease_id LIMIT 1025").fetchall()
        if len(rows) > 1024:
            raise AuthorityError("The host has too many active workspace leases.")
        return tuple({"lease_id": row[0], "resource_sha256": row[1], "binding_sha256": row[2]}
                     for row in rows)

    def recover_abandoned(self, lease_id, supervisor):
        """Recover only while a trusted supervisor fences the former writer.

        The supervisor must fence every holder of the resource across all host
        processes. A process-local lock or elapsed timeout is not sufficient.
        The supervisor must hold that global fence through the database commit.
        """
        if (not isinstance(lease_id, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_id)
                or not callable(getattr(supervisor, "admit_writer_recovery", None))):
            raise ValidationError("Writer recovery needs an exact lease and trusted supervisor.")
        with self._lock:
            if lease_id in self._owned:
                raise AuthorityError("A live local writer lease cannot be recovered.")
            with self._connect() as db:
                row = db.execute("SELECT resource_sha256,binding_sha256,status FROM workspace_writer_leases "
                                 "WHERE lease_id=?", (lease_id,)).fetchone()
            if row is None or row[2] != "held":
                raise AuthorityError("The abandoned workspace lease is unavailable.")
            resource_sha256, binding_sha256, _ = row
            with supervisor.admit_writer_recovery(lease_id, resource_sha256, binding_sha256) as fence:
                proof = getattr(fence, "proof_sha256", None)

                def current():
                    return (getattr(fence, "guarantee", None) == "writer_stopped_through_commit"
                            and getattr(fence, "lease_id", None) == lease_id
                            and getattr(fence, "resource_sha256", None) == resource_sha256
                            and getattr(fence, "binding_sha256", None) == binding_sha256
                            and isinstance(proof, str) and re.fullmatch(r"[0-9a-f]{64}", proof) is not None
                            and getattr(fence, "proof_sha256", None) == proof
                            and callable(getattr(fence, "current", None)) and fence.current() is True)

                if not current():
                    raise AuthorityError("The supervisor did not fence the former workspace writer.")
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    if not current():
                        db.rollback()
                        raise AuthorityError("The workspace recovery fence changed.")
                    result = db.execute("UPDATE workspace_writer_leases SET status='recovered', recovery_proof_sha256=? "
                                        "WHERE lease_id=? AND resource_sha256=? AND binding_sha256=? "
                                        "AND status='held'", (proof, lease_id, resource_sha256, binding_sha256))
                    if result.rowcount != 1 or not current():
                        db.rollback()
                        raise AuthorityError("The abandoned workspace lease changed.")
                    db.commit()
