"""Ed25519 operations through a pinned host-owned CryptoKit helper.

The operator must independently qualify the helper binary and its platform
libraries. This adapter does not provision a host or establish process isolation.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from .errors import AuthorityError, ValidationError
from .host_planning_runtime import _check_private_directory, _check_private_file
from .protected_workspace import _libc, _require_no_acl


_PUBLIC_PREFIX = bytes.fromhex("302a300506032b6570032100")
_PRIVATE_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_MAX_MESSAGE = 2 * 1024 * 1024


def _pem_key(content, label, prefix):
    if not isinstance(content, bytes) or len(content) > 4096:
        raise AuthorityError("The host signing key is invalid or too large.")
    lines = content.strip().splitlines()
    if (len(lines) < 3 or lines[0] != b"-----BEGIN " + label + b"-----"
            or lines[-1] != b"-----END " + label + b"-----"):
        raise AuthorityError("The host signing key has an invalid PEM format.")
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise AuthorityError("The host signing key has an invalid encoding.") from exc
    if len(der) != len(prefix) + 32 or not der.startswith(prefix):
        raise AuthorityError("The host signing key is not an Ed25519 key.")
    return der[len(prefix):]


class CryptoKitEd25519Key:
    """Use an explicitly pinned native helper and protected private key."""

    def __init__(self, *, public_key_path, public_key_sha256, private_key_path=None, executable, executable_sha256):
        executable = Path(executable)
        if (not executable.is_absolute() or ".." in executable.parts or executable.resolve() != executable
                or not isinstance(executable_sha256, str) or len(executable_sha256) != 64
                or any(character not in "0123456789abcdef" for character in executable_sha256)):
            raise ValidationError("The CryptoKit helper needs an absolute path and exact SHA-256 pin.")
        self.executable, self.executable_sha256 = executable, executable_sha256
        self._executable_parent = _check_private_directory(executable.parent, require_private_leaf=False)
        self._executable_identity = None
        self._check_executable()
        if (not isinstance(public_key_sha256, str) or len(public_key_sha256) != 64
                or any(character not in "0123456789abcdef" for character in public_key_sha256)):
            raise ValidationError("The host public key needs an exact SHA-256 pin.")
        self.public_key_path = Path(public_key_path)
        try:
            fd = os.open(public_key_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                content = stream.read(4097)
                if not stat.S_ISREG(info.st_mode) or hashlib.sha256(content).hexdigest() != public_key_sha256:
                    raise AuthorityError("The host public key differs from its pinned identity.")
                self.public_key = _pem_key(content, b"PUBLIC KEY", _PUBLIC_PREFIX)
        except OSError as exc:
            raise AuthorityError("The host public key is unavailable.") from exc
        self._check_public_key()
        self.private_key_path = None if private_key_path is None else Path(private_key_path)
        if self.private_key_path is not None:
            if (not self.private_key_path.is_absolute() or ".." in self.private_key_path.parts
                    or self.private_key_path.resolve() != self.private_key_path):
                raise AuthorityError("The host private key must use a protected absolute path.")
            self._key_parent = _check_private_directory(self.private_key_path.parent)
            self._key_identity = _check_private_file(self.private_key_path)
            challenge = b"spec-relay/cryptokit-key-match/v1"
            if not self.verify(challenge, self.sign(challenge)):
                raise AuthorityError("The host private key does not match its pinned public key.")

    def _check_public_key(self):
        pass

    def _check_executable(self):
        _check_private_directory(self.executable.parent, self._executable_parent, require_private_leaf=False)
        try:
            fd = os.open(self.executable, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                _require_no_acl(_libc(), stream.fileno())
                identity = (before.st_dev, before.st_ino, before.st_uid, stat.S_IMODE(before.st_mode))
                if (not stat.S_ISREG(before.st_mode) or before.st_uid not in {0, os.geteuid()}
                        or before.st_nlink != 1 or before.st_mode & 0o022 or not before.st_mode & 0o111
                        or before.st_size > 64 * 1024 * 1024
                        or self._executable_identity is not None and self._executable_identity != identity):
                    raise AuthorityError("The CryptoKit helper is not protected.")
                digest = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
                if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                        != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                        or digest.hexdigest() != self.executable_sha256):
                    raise AuthorityError("The CryptoKit helper differs from its pinned identity.")
                self._executable_identity = identity
        except OSError as exc:
            raise AuthorityError("The CryptoKit helper is unavailable.") from exc

    def sign(self, message):
        if self.private_key_path is None:
            raise AuthorityError("No host signing key is configured.")
        _check_private_directory(self.private_key_path.parent, self._key_parent)
        _check_private_file(self.private_key_path, self._key_identity)
        try:
            fd = os.open(self.private_key_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(fd, "rb") as stream:
                key = _pem_key(stream.read(4097), b"PRIVATE KEY", _PRIVATE_PREFIX)
        except OSError as exc:
            raise AuthorityError("The host private key is unavailable.") from exc
        result = self._call("sign", key, message)
        try:
            signature = base64.b64decode(result["signature"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthorityError("The CryptoKit helper returned an invalid signature.") from exc
        if set(result) != {"version", "signature"} or len(signature) != 64:
            raise AuthorityError("The CryptoKit helper returned an invalid signature.")
        return signature

    def verify(self, message, signature):
        if not isinstance(signature, bytes) or len(signature) != 64:
            return False
        result = self._call("verify", self.public_key, message, signature)
        if set(result) != {"version", "valid"} or type(result["valid"]) is not bool:
            raise AuthorityError("The CryptoKit helper returned an invalid verification result.")
        return result["valid"]

    def _call(self, operation, key, message, signature=None):
        if not isinstance(message, bytes) or len(message) > _MAX_MESSAGE:
            raise ValidationError("The signing message is invalid or too large.")
        request = {"version": 1, "operation": operation, "key": base64.b64encode(key).decode(),
                   "message": base64.b64encode(message).decode()}
        if signature is not None:
            request["signature"] = base64.b64encode(signature).decode()
        encoded = json.dumps(request).encode()
        self._check_executable()
        try:
            result = subprocess.run([str(self.executable)], input=encoded,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            if result.returncode != 0 or len(result.stdout) > 1024:
                raise AuthorityError("The CryptoKit helper rejected the operation.")
            value = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise AuthorityError("The CryptoKit helper is unavailable.") from exc
        if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1:
            raise AuthorityError("The CryptoKit helper returned an invalid response.")
        return value


class QualifiedCryptoKitEd25519Key(CryptoKitEd25519Key):
    """Use the helper only while an independent qualification remains current.

    Trusted host composition must pin the verifier and its provisioning key.
    """

    def __init__(self, *, qualification_record, qualification_verifier, admit_qualification, **kwargs):
        from .cryptokit_qualification import _DOMAIN, verify_qualification
        from .identity import canonical_json

        claims = verify_qualification(qualification_record, executable=kwargs["executable"],
                                      verifier=qualification_verifier)
        if claims["image"]["sha256"] != kwargs["executable_sha256"]:
            raise AuthorityError("The signing helper pin differs from its qualification.")
        if not callable(admit_qualification):
            raise AuthorityError("The signing helper needs a current qualification lease.")
        self._qualification_claims = canonical_json(claims)
        self._qualification_signature = base64.b64decode(qualification_record["signature"], validate=True)
        self._qualification_message = _DOMAIN + self._qualification_claims
        self._qualification_verifier = qualification_verifier
        self._qualification_issued = claims["issued_at"]
        self._qualification_expires = claims["expires_at"]
        self._qualification_build = {key: claims["platform"][key] for key in ("product_version", "build_version")}
        self._qualification_sha256 = hashlib.sha256(canonical_json(qualification_record)).hexdigest()
        self._admit_qualification = admit_qualification
        super().__init__(**kwargs)

    def _check_public_key(self):
        provisioning_key = getattr(self._qualification_verifier, "public_key", None)
        if (not isinstance(provisioning_key, bytes) or len(provisioning_key) != 32
                or provisioning_key == self.public_key):
            raise AuthorityError("The qualification needs a distinct pinned provisioning key.")

    def _check_executable(self):
        from .cryptokit_qualification import current_build

        super()._check_executable()
        now = time.time()
        if (not self._qualification_issued <= now < self._qualification_expires
                or self._qualification_verifier.verify(self._qualification_message, self._qualification_signature) is not True
                or current_build() != self._qualification_build
                or not self._qualification_issued <= time.time() < self._qualification_expires):
            raise AuthorityError("The signing helper qualification is no longer current.")

    def _call(self, operation, key, message, signature=None):
        with self._admit_qualification(self._qualification_sha256) as lease:
            if (getattr(lease, "guarantee", None) != "through_operation"
                    or getattr(lease, "qualification_sha256", None) != self._qualification_sha256
                    or not callable(getattr(lease, "current", None)) or lease.current() is not True):
                raise AuthorityError("The signing helper qualification lease is not current.")
            result = super()._call(operation, key, message, signature)
            if (lease.current() is not True
                    or not self._qualification_issued <= time.time() < self._qualification_expires):
                raise AuthorityError("The signing helper qualification lease changed during the operation.")
            return result
