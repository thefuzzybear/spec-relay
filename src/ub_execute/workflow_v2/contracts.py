"""Strict JSON and shared contracts for the local delegation workflow."""
import hashlib
import json
import math
import os
from pathlib import PurePosixPath


class WorkflowError(ValueError):
    """A workflow input or transition does not meet its contract."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise WorkflowError("JSON contains a duplicate key")
        result[key] = value
    return result


def _constant(_value):
    raise WorkflowError("JSON contains a non-finite number")


def _check_json(value):
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise WorkflowError("JSON floats are not supported")
    if isinstance(value, list):
        for item in value:
            _check_json(item)
        return
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        for item in value.values():
            _check_json(item)
        return
    raise WorkflowError("Value is not in the workflow JSON profile")


def strict_loads(raw):
    try:
        value = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except WorkflowError:
        raise
    except (TypeError, ValueError) as exc:
        raise WorkflowError("Input is not valid JSON") from exc
    _check_json(value)
    return value


def canonical_bytes(value):
    _check_json(value)
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise WorkflowError("Value cannot be encoded as workflow JSON") from exc


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest_json(value):
    return sha256(canonical_bytes(value))


def exact_keys(value, required, label, optional=()):
    if not isinstance(value, dict):
        raise WorkflowError(f"{label} must be an object")
    missing = set(required) - value.keys()
    extra = value.keys() - set(required) - set(optional)
    if missing or extra:
        raise WorkflowError(f"{label} has missing or unknown fields")


def string(value, label, nonempty=True):
    if not isinstance(value, str) or (nonempty and not value.strip()):
        raise WorkflowError(f"{label} must be a string")
    return value


def filesystem_path(value, label):
    """Accept only text paths at public JSON and API boundaries."""
    if not isinstance(value, (str, os.PathLike)):
        raise WorkflowError(f"{label} must be a filesystem path")
    try:
        path = os.fspath(value)
    except (TypeError, ValueError) as exc:
        raise WorkflowError(f"{label} must be a filesystem path") from exc
    if not isinstance(path, str) or not path or '\x00' in path:
        raise WorkflowError(f"{label} must be a filesystem path")
    return path


def string_list(value, label, allow_empty=False):
    if not isinstance(value, list) or (not allow_empty and not value) or any(not isinstance(v, str) or not v.strip() for v in value):
        raise WorkflowError(f"{label} must be a list of strings")
    return value


def normalized_repo_path(value, label):
    string(value, label)
    if '\x00' in value:
        raise WorkflowError(f"{label} cannot contain a NUL character")
    path = PurePosixPath(value)
    if value.startswith("/") or "\\" in value or any(part in ("", ".", "..") for part in value.split("/")) or path.as_posix() != value:
        raise WorkflowError(f"{label} must be a normalized repository-relative path")
    # Path fields are literal names, including Next.js route segments such as
    # [id] and [...slug]. Consumers must never interpret them as patterns.
    if any(char in value for char in "*?{}"):
        raise WorkflowError(f"{label} cannot contain a glob")
    return value


def unique_ids(items, label):
    seen = set()
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"] or item["id"] in seen:
            raise WorkflowError(f"{label} identifiers must be unique non-empty strings")
        seen.add(item["id"])
    return seen
