"""Verify an externally signed qualification for the macOS signing helper."""

import base64
import hashlib
import math
import os
from pathlib import Path
import platform
import plistlib
import re
import stat
import struct
import subprocess
import time

from .errors import AuthorityError
from .identity import canonical_json


_DOMAIN = b"spec-relay/cryptokit-helper-qualification/v1\0"
_ARM64 = 0x0100000C
_DEPENDENCY_COMMANDS = {0xC, 0x80000018, 0x8000001F, 0x80000023, 0x20}
_SYSTEM_DEPENDENCIES = {
    "/usr/lib/libSystem.B.dylib",
    "/usr/lib/libobjc.A.dylib",
    "/System/Library/Frameworks/CryptoKit.framework/Versions/A/CryptoKit",
    "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
    "/usr/lib/swift/libswiftCore.dylib",
    "/usr/lib/swift/libswiftCoreFoundation.dylib",
    "/usr/lib/swift/libswiftDispatch.dylib",
    "/usr/lib/swift/libswiftIOKit.dylib",
    "/usr/lib/swift/libswiftObjectiveC.dylib",
    "/usr/lib/swift/libswiftXPC.dylib",
    "/usr/lib/swift/libswift_Builtin_float.dylib",
}


def inspect_helper_image(content):
    """Inspect one arm64 executable and reject dynamic paths outside the fixed system set."""
    if not isinstance(content, bytes) or not 32 <= len(content) <= 64 * 1024 * 1024:
        raise AuthorityError("The signing helper image has an invalid size.")
    magic, cpu, _subtype, filetype, count, size, _flags, _reserved = struct.unpack_from("<IiiIIIII", content)
    if (magic != 0xFEEDFACF or cpu != _ARM64 or filetype != 2 or not 1 <= count <= 256
            or size > 1024 * 1024 or 32 + size > len(content)):
        raise AuthorityError("The signing helper must be one bounded arm64 Mach-O executable.")
    offset, end, uuid, dyld, dependencies = 32, 32 + size, None, None, []
    for _ in range(count):
        if offset + 8 > end:
            raise AuthorityError("The signing helper has truncated load commands.")
        command, length = struct.unpack_from("<II", content, offset)
        if length < 8 or length % 8 or offset + length > end:
            raise AuthorityError("The signing helper has malformed load commands.")
        if command in {0x8000001C, 0x27}:
            raise AuthorityError("The signing helper cannot use RPATH or loader environment commands.")
        if command == 0x1B:
            if uuid is not None or length != 24:
                raise AuthorityError("The signing helper has an invalid UUID command.")
            uuid = content[offset + 8:offset + 24].hex()
        if command in _DEPENDENCY_COMMANDS or command == 0xE:
            minimum = 24 if command in _DEPENDENCY_COMMANDS else 12
            if length < minimum:
                raise AuthorityError("The signing helper has a malformed loader path.")
            path_offset = struct.unpack_from("<I", content, offset + 8)[0]
            if not minimum <= path_offset < length:
                raise AuthorityError("The signing helper has a malformed loader path.")
            path_bytes = content[offset + path_offset:offset + length].split(b"\0", 1)
            if len(path_bytes) != 2:
                raise AuthorityError("The signing helper has an unterminated loader path.")
            try:
                path = path_bytes[0].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AuthorityError("The signing helper has an invalid loader path.") from exc
            if command == 0xE:
                if dyld is not None or path != "/usr/lib/dyld":
                    raise AuthorityError("The signing helper has an unapproved dynamic loader.")
                dyld = path
            elif path not in _SYSTEM_DEPENDENCIES or path in dependencies:
                raise AuthorityError("The signing helper has an unapproved library dependency.")
            else:
                dependencies.append(path)
        offset += length
    if (offset != end or uuid is None or dyld is None
            or "/System/Library/Frameworks/CryptoKit.framework/Versions/A/CryptoKit" not in dependencies):
        raise AuthorityError("The signing helper has incomplete load commands.")
    return {"sha256": hashlib.sha256(content).hexdigest(), "uuid": uuid,
            "architecture": "arm64", "load_commands_sha256": hashlib.sha256(content[32:end]).hexdigest(),
            "dependencies": sorted(dependencies)}


def current_platform():
    """Read the local macOS build and require system integrity protection."""
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise AuthorityError("The signing helper needs an arm64 macOS host.")
    def system_command(*args, max_bytes=1024):
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=5, check=False, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        except (OSError, subprocess.SubprocessError) as exc:
            raise AuthorityError("The macOS platform identity is unavailable.") from exc
        if result.returncode or len(result.stdout) > max_bytes:
            raise AuthorityError("The macOS platform identity is unavailable.")
        return result.stdout

    def system_text(*args):
        try:
            return system_command(*args).decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise AuthorityError("The macOS platform identity is invalid.") from exc
    version = system_text("/usr/bin/sw_vers", "-productVersion")
    build = system_text("/usr/bin/sw_vers", "-buildVersion")
    if (not version or not build
            or system_text("/usr/bin/csrutil", "status") != "System Integrity Protection status: enabled."
            or system_text("/usr/bin/csrutil", "authenticated-root", "status") != "Authenticated Root status: enabled"):
        raise AuthorityError("The signing helper requires an identified macOS build with system integrity protection.")
    try:
        volume = plistlib.loads(system_command("/usr/sbin/diskutil", "info", "-plist", "/", max_bytes=65536))
    except (ValueError, TypeError, plistlib.InvalidFileException) as exc:
        raise AuthorityError("The macOS system-volume identity is unavailable.") from exc
    if (not isinstance(volume, dict) or volume.get("APFSSnapshot") is not True or volume.get("WritableVolume") is not False
            or not isinstance(volume.get("APFSSnapshotUUID"), str) or not volume["APFSSnapshotUUID"]):
        raise AuthorityError("The mounted macOS system snapshot is not verified as sealed and read-only.")
    snapshot = volume["APFSSnapshotUUID"]
    report = system_command("/usr/sbin/diskutil", "apfs", "list", max_bytes=256 * 1024)
    try:
        lines = report.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise AuthorityError("The macOS snapshot seal status is unavailable.") from exc
    pattern = re.compile(r"^\s*[|+ -]*Snapshot:\s+" + re.escape(snapshot) + r"\s*$")
    matches = [index for index, line in enumerate(lines) if pattern.fullmatch(line)]
    if len(matches) != 1:
        raise AuthorityError("The mounted macOS snapshot is not in the APFS report.")
    following = lines[matches[0] + 1:matches[0] + 4]
    if (len(following) != 3
            or not re.fullmatch(r"\s*[|+ -]*Snapshot Disk:\s+\S+\s*", following[0])
            or not re.fullmatch(r"\s*[|+ -]*Snapshot Mount Point:\s+/\s*", following[1])
            or not re.fullmatch(r"\s*[|+ -]*Snapshot Sealed:\s+Yes\s*", following[2])):
        raise AuthorityError("The mounted macOS system snapshot is not verified as sealed and read-only.")
    return {"product_version": version, "build_version": build, "snapshot_uuid": volume["APFSSnapshotUUID"]}


def current_build():
    """Read the current operating-system build without inspecting the volume."""
    values = []
    for option in ("-productVersion", "-buildVersion"):
        try:
            result = subprocess.run(["/usr/bin/sw_vers", option], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            if result.returncode or len(result.stdout) > 128:
                raise AuthorityError("The macOS build identity is unavailable.")
            value = result.stdout.decode("ascii").strip()
            if not value:
                raise AuthorityError("The macOS build identity is unavailable.")
            values.append(value)
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
            raise AuthorityError("The macOS build identity is unavailable.") from exc
    return {"product_version": values[0], "build_version": values[1]}


def verify_qualification(record, *, executable, verifier, now=None):
    """Verify a provisioning signature and the exact current helper and platform."""
    if (not isinstance(record, dict) or set(record) != {"claims", "signature"}
            or not isinstance(record["claims"], dict) or not callable(getattr(verifier, "verify", None))):
        raise AuthorityError("The signing helper needs an external qualification record.")
    claims = record["claims"]
    if (set(claims) != {"version", "status", "image", "platform", "issued_at", "expires_at"}
            or type(claims["version"]) is not int or claims["version"] != 1 or claims["status"] != "passed"
            or type(claims["issued_at"]) not in (int, float) or type(claims["expires_at"]) not in (int, float)
            or not math.isfinite(claims["issued_at"]) or not math.isfinite(claims["expires_at"])):
        raise AuthorityError("The signing helper qualification has invalid claims.")
    instant = time.time() if now is None else now
    if not claims["issued_at"] <= instant < claims["expires_at"]:
        raise AuthorityError("The signing helper qualification is not current.")
    platform_identity = current_platform()
    if claims["platform"] != platform_identity:
        raise AuthorityError("The signing helper qualification does not match this host.")
    try:
        signature = base64.b64decode(record["signature"], validate=True)
        if verifier.verify(_DOMAIN + canonical_json(claims), signature) is not True:
            raise AuthorityError("The signing helper qualification signature is not trusted.")
        fd = os.open(Path(executable), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise AuthorityError("The signing helper must be a regular file.")
            content = stream.read(64 * 1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise AuthorityError("The signing helper changed during qualification.")
    except (OSError, ValueError, TypeError) as exc:
        raise AuthorityError("The signing helper qualification cannot be verified.") from exc
    if claims["image"] != inspect_helper_image(content):
        raise AuthorityError("The signing helper qualification does not match this host.")
    return claims
