"""Verify provisioning signatures with macOS's system SSH implementation."""

import base64
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from .errors import AuthorityError, ValidationError
from .host_planning_runtime import _check_private_directory


_IDENTITY = "spec-relay-qualification"
_NAMESPACE = "spec-relay-cryptokit"
_SSH_ED25519_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


class SystemSSHProvisioningVerifier:
    """Use one pinned provisioning key and a private host-owned scratch directory."""

    def __init__(self, *, allowed_signers_path, allowed_signers_sha256, scratch_directory):
        if (not isinstance(allowed_signers_sha256, str) or len(allowed_signers_sha256) != 64
                or any(item not in "0123456789abcdef" for item in allowed_signers_sha256)):
            raise ValidationError("The provisioning key needs an exact SHA-256 pin.")
        try:
            fd = os.open(allowed_signers_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(fd, "rb") as stream:
                info, content = os.fstat(stream.fileno()), stream.read(4097)
            if (not stat.S_ISREG(info.st_mode) or len(content) > 4096
                    or hashlib.sha256(content).hexdigest() != allowed_signers_sha256):
                raise AuthorityError("The provisioning key differs from its pinned identity.")
            fields = content.strip().split()
            if len(fields) != 3 or fields[:2] != [_IDENTITY.encode(), b"ssh-ed25519"]:
                raise AuthorityError("The provisioning key file has invalid signer fields.")
            decoded = base64.b64decode(fields[2], validate=True)
            if len(decoded) != len(_SSH_ED25519_PREFIX) + 32 or not decoded.startswith(_SSH_ED25519_PREFIX):
                raise AuthorityError("The provisioning key is not an Ed25519 key.")
        except (OSError, ValueError) as exc:
            raise AuthorityError("The provisioning key is unavailable or invalid.") from exc
        self.public_key = decoded[len(_SSH_ED25519_PREFIX):]
        self._allowed_signers = content
        self.scratch = Path(scratch_directory)
        if not self.scratch.is_absolute() or ".." in self.scratch.parts or self.scratch.resolve() != self.scratch:
            raise ValidationError("The provisioning verifier needs a protected absolute scratch directory.")
        self._scratch_identity = _check_private_directory(self.scratch)

    def verify(self, message, signature):
        if (not isinstance(message, bytes) or len(message) > 2 * 1024 * 1024
                or not isinstance(signature, bytes) or len(signature) > 4096):
            return False
        _check_private_directory(self.scratch, self._scratch_identity)
        try:
            with tempfile.TemporaryDirectory(prefix="qualification-verify-", dir=self.scratch) as directory:
                root = Path(directory)
                os.chmod(root, 0o700)
                signers, sigfile = root / "allowed-signers", root / "signature"
                for path, content in ((signers, self._allowed_signers), (sigfile, signature)):
                    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(content)
                result = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(signers),
                    "-I", _IDENTITY, "-n", _NAMESPACE, "-s", str(sigfile)], input=message,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
                return result.returncode == 0
        except (OSError, subprocess.SubprocessError) as exc:
            raise AuthorityError("The system provisioning verifier is unavailable.") from exc
