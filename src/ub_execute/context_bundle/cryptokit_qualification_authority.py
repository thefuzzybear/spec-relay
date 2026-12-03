"""Host-local, durable revocation fence for one qualified signing helper."""

from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import sqlite3
import time

from .cryptokit_qualification import verify_qualification
from .errors import AuthorityError, ValidationError
from .host_planning_runtime import _check_private_directory, _check_private_file
from .identity import canonical_json


class _QualificationLease:
    guarantee = "through_operation"

    def __init__(self, db, digest, expires_at):
        self._db, self.qualification_sha256, self._expires_at = db, digest, expires_at
        self._active = True

    def current(self):
        if not self._active or time.time() >= self._expires_at:
            return False
        row = self._db.execute("SELECT revoked FROM cryptokit_qualifications WHERE digest=?",
                               (self.qualification_sha256,)).fetchone()
        return row == (0,)


class LocalCryptoKitQualificationAuthority:
    """Hold a protected SQLite write fence while a helper operation runs.

    Only trusted host code may call ``revoke``. This class exposes no MCP or
    network interface and requires a separately trusted qualification verifier.
    """

    def __init__(self, database_path, *, qualification_record, executable, verifier):
        path = Path(database_path)
        if (not path.is_absolute() or ".." in path.parts or path.resolve() != path):
            raise ValidationError("The qualification ledger needs a normalized absolute path.")
        claims = verify_qualification(qualification_record, executable=executable, verifier=verifier)
        self.digest = hashlib.sha256(canonical_json(qualification_record)).hexdigest()
        self.expires_at = claims["expires_at"]
        self.path = path
        self._parent = _check_private_directory(path.parent)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        except OSError as exc:
            raise AuthorityError("The qualification ledger is unavailable.") from exc
        else:
            os.close(fd)
        self._file = _check_private_file(path)
        with closing(self._connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS cryptokit_qualifications "
                       "(digest TEXT PRIMARY KEY, revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))")
            db.execute("INSERT OR IGNORE INTO cryptokit_qualifications VALUES (?,0)", (self.digest,))
            db.commit()

    def _connect(self):
        _check_private_directory(self.path.parent, self._parent)
        _check_private_file(self.path, self._file)
        try:
            return sqlite3.connect(self.path, timeout=10, isolation_level=None)
        except sqlite3.Error as exc:
            raise AuthorityError("The qualification ledger is unavailable.") from exc

    @contextmanager
    def admit(self, digest):
        if digest != self.digest:
            raise AuthorityError("The signing operation names another qualification.")
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                lease = _QualificationLease(db, digest, self.expires_at)
                if lease.current() is not True:
                    raise AuthorityError("The signing helper qualification is revoked or expired.")
                try:
                    yield lease
                    if lease.current() is not True:
                        raise AuthorityError("The signing helper qualification changed during the operation.")
                    db.commit()
                finally:
                    lease._active = False
            except sqlite3.Error as exc:
                raise AuthorityError("The qualification lease is unavailable.") from exc

    def revoke(self):
        """Revoke this qualification after all held operations finish."""
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE cryptokit_qualifications SET revoked=1 WHERE digest=?", (self.digest,))
                db.commit()
            except sqlite3.Error as exc:
                raise AuthorityError("The qualification could not be revoked.") from exc
