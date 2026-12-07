"""Local AST code context operations for workflow v2."""

from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import platform
import re
from pathlib import Path, PurePosixPath
import sqlite3
import subprocess
import sys
import sysconfig
import time

from .contracts import WorkflowError, digest_json
from ..store import WorkflowError as StoreWorkflowError


_POLICY = "ast-chunks-v2"
_RANKING = "exact-fts5-dense-rrf-v1"
_EMBEDDING_FRAME = "file-symbol-owner-context-v2-full-input-budget"
_EXTENSIONS = {".py": "python", ".ts": "typescript", ".tsx": "tsx", ".js": "javascript", ".jsx": "tsx", ".mjs": "javascript", ".cjs": "javascript"}
_GENERATED = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "build", "dist", "target", ".state", "coverage", "vendor"}
_SECRET_NAMES = {".env", ".env.local", ".env.production", "secrets", "secret", "credentials", "credential", "private", "id_rsa", "id_ed25519"}
_MAX_FILES = 4096
_MAX_FILE_BYTES = 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_MAX_CHUNKS = 20000
_MAX_CHUNK_BYTES = 12000
_MAX_QUERY_CHARS = 4096
_MAX_RESULT_COUNT = 100
_MAX_RESULT_CHARS = 100000
_MAX_TIMEOUT_SECONDS = 120
_DEFAULT_SEARCH_TIMEOUT_MS = 5000


class _HistoricalGenerationRequired(WorkflowError, StoreWorkflowError):
    """Share one boundary error type across API and tool callers."""


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _bounded_int(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise WorkflowError(f"{name} must be an integer from {low} to {high}.")
    return value


def _repository(root):
    if not isinstance(root, str) or not root or "\0" in root:
        raise WorkflowError("Repository root must be a non-empty path.")
    path = Path(root)
    if not path.is_absolute():
        raise WorkflowError("Repository root must be absolute.")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise WorkflowError("Repository root is unavailable.") from exc
    if not resolved.is_dir() or path.is_symlink():
        raise WorkflowError("Repository root must be a regular directory.")
    return resolved


def _state_path(root, state_dir):
    if not isinstance(state_dir, str) or not state_dir or "\0" in state_dir:
        raise WorkflowError("Code context state directory must be a non-empty path.")
    raw = Path(state_dir)
    if not raw.is_absolute():
        raise WorkflowError("Code context state directory must be absolute.")
    if ".." in raw.parts:
        raise WorkflowError("Code context state directory cannot use parent traversal.")
    lexical = Path(os.path.abspath(raw))
    try:
        resolved = raw.resolve(strict=False)
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise WorkflowError("Code context state directory must stay inside the repository.") from exc
    check_paths = [root / relative]
    try:
        lexical_relative = lexical.relative_to(root)
        check_paths.append(root / lexical_relative)
    except ValueError:
        # macOS may expose /private/var through the /var alias.
        pass
    for check_path in check_paths:
        current = root
        for part in check_path.relative_to(root).parts:
            current = current / part
            if current.is_symlink():
                raise WorkflowError("Code context state directory cannot use symlinks.")
    return resolved


def _tracked_inventory(root):
    try:
        result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkflowError("Git could not list tracked source files within the time limit.") from exc
    if result.returncode != 0 or len(result.stdout) > 8 * 1024 * 1024:
        raise WorkflowError("Git could not return a bounded tracked-file list.")
    try:
        tracked = {item.decode("utf-8", errors="strict") for item in result.stdout.split(b"\0") if item}
    except UnicodeDecodeError as exc:
        raise WorkflowError("Tracked paths must use valid UTF-8 names.") from exc
    if len(tracked) > _MAX_FILES * 4:
        raise WorkflowError("Repository has too many tracked paths for this index.")
    return tracked


def _tracked_paths(root, requested):
    tracked = _tracked_inventory(root)
    if requested is None:
        selected = sorted(path for path in tracked if Path(path).suffix.lower() in _EXTENSIONS and _allowed_path(path))
    else:
        if not isinstance(requested, (list, tuple)) or not 1 <= len(requested) <= _MAX_FILES:
            raise WorkflowError("Selected paths must contain between 1 and 4096 entries.")
        selected = []
        for value in requested:
            if not isinstance(value, str) or not value or "\0" in value:
                raise WorkflowError("Selected source paths must be non-empty strings.")
            item = PurePosixPath(value)
            if item.is_absolute() or ".." in item.parts or str(item) != value or value not in tracked:
                raise WorkflowError("Every selected source path must be a tracked repository-relative path.")
            if value not in selected:
                selected.append(value)
        selected.sort()
    if len(selected) > _MAX_FILES:
        raise WorkflowError("Selected source files exceed the configured limit.")
    return tracked, selected


def _allowed_path(value):
    parts = PurePosixPath(value).parts
    lowered = {part.casefold() for part in parts}
    if lowered & (_GENERATED | _SECRET_NAMES):
        return False
    if any(part.startswith(".env") or part.endswith((".pem", ".key", ".p12", ".pfx")) for part in lowered):
        return False
    return True


def _path_skip_reason(value):
    parts = {part.casefold() for part in PurePosixPath(value).parts}
    if parts & _GENERATED:
        return "skip-generated-path"
    if parts & _SECRET_NAMES or any(part.startswith(".env") or part.endswith((".pem", ".key", ".p12", ".pfx")) for part in parts):
        return "skip-sensitive-path"
    return None


def _read_source(root, relpath, total_remaining):
    path = root.joinpath(*PurePosixPath(relpath).parts)
    cursor = root
    for part in PurePosixPath(relpath).parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return None, "skip-symlink"
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
        info_before = path.stat(follow_symlinks=False)
        if not path.is_file() or info_before.st_size > min(_MAX_FILE_BYTES, total_remaining):
            return None, "skip-size-limit"
        raw = path.read_bytes()
        info_after = path.stat(follow_symlinks=False)
    except (OSError, ValueError):
        return None, "skip-unavailable"
    if (info_before.st_size != info_after.st_size or info_before.st_mtime_ns != info_after.st_mtime_ns
            or len(raw) != info_after.st_size):
        raise WorkflowError("Source changed while the code index read it.")
    try:
        raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None, "unsupported-encoding"
    return raw, None


def _line_offsets(raw):
    offsets = [0]
    for index, byte in enumerate(raw):
        if byte == 10:
            offsets.append(index + 1)
    return offsets


def _policy_sha(max_chunk_bytes):
    return _sha(_json_bytes({"id": _POLICY, "max_chunk_bytes": max_chunk_bytes,
                             "line_ranges": "1-based-inclusive", "byte_ranges": "utf8-half-open-no-trailing-newline",
                             "embedding_frame": _EMBEDDING_FRAME}))


def _parser_identity(language, parser_cache_dir):
    if language == "python":
        return f"stdlib-ast-python-{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    try:
        from importlib.metadata import version
        binding_version = version("tree-sitter")
        if binding_version == "0.26.0":
            raise WorkflowError("Tree-sitter 0.26.0 corrupts Point references. Install the corrected pinned binding.")
        import tree_sitter
        from tree_sitter import _binding
        from tree_sitter_language_pack import _native
        if tree_sitter.__version__ != binding_version:
            raise WorkflowError("The loaded Tree-sitter binding differs from its installed version. Please restart this process.")
        package_version = version("tree-sitter-language-pack")
        suffix = "tsx" if language == "tsx" else "typescript" if language == "typescript" else "javascript"
        library = Path(parser_cache_dir) / "tree-sitter-language-pack" / f"v{package_version}" / "libs" / f"libtree_sitter_{suffix}.dylib"
        if not library.is_file():
            library = Path(parser_cache_dir) / "tree-sitter-language-pack" / f"v{package_version}" / "libs" / f"libtree_sitter_{suffix}.so"
        identity = {
            "version": 2, "language": language,
            "binding_version": binding_version, "binding_sha256": _sha(Path(_binding.__file__).read_bytes()),
            "language_pack_version": package_version, "language_pack_sha256": _sha(Path(_native.__file__).read_bytes()),
            "grammar_sha256": _sha(library.read_bytes()),
            "interpreter": {"implementation": sys.implementation.name,
                            "version": list(sys.version_info[:3]), "cache_tag": sys.implementation.cache_tag,
                            "abi": sysconfig.get_config_var("SOABI")},
            "platform": {"system": platform.system(), "machine": platform.machine()},
        }
        return "tree-sitter-runtime-v2:" + _sha(_json_bytes(identity))
    except WorkflowError:
        raise
    except (OSError, ValueError, ImportError):
        return "parser-unavailable"


def _python_chunks(path, raw, source_sha, max_chunk_bytes, policy_sha):
    text = raw.decode("utf-8")
    try:
        module = ast.parse(text, filename=path)
    except (SyntaxError, ValueError, RecursionError):
        return [], "malformed-source", []
    offsets = _line_offsets(raw)
    found, unsupported = [], []

    def visit(node, parents):
        for child in getattr(node, "body", ()):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = child.name
                qualified = ".".join((*parents, name))
                first_decorator = min(child.decorator_list, key=lambda item: item.lineno) if child.decorator_list else None
                line = first_decorator.lineno if first_decorator is not None else child.lineno
                start_column = first_decorator.col_offset - 1 if first_decorator is not None else child.col_offset
                start = offsets[line - 1] + start_column
                end = offsets[child.end_lineno - 1] + child.end_col_offset
                if start < 0 or end <= start or end > len(raw):
                    raise WorkflowError("Python parser returned an invalid source span.")
                source = raw[start:end]
                parser_version = _parser_identity("python", None)
                body = getattr(child, "body", ())
                if len(source) <= max_chunk_bytes:
                    found.append(_chunk(path, qualified, name, "python", source, start, end, line,
                                        child.end_lineno, source_sha, parser_version, policy_sha))
                elif body:
                    first_body_start = offsets[body[0].lineno - 1] + body[0].col_offset
                    context_end = first_body_start
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and ast.get_docstring(child):
                        context_end = offsets[body[0].end_lineno - 1] + body[0].end_col_offset
                    embedding_context = raw[start:context_end].decode("utf-8")
                    group_start, previous_end, group_start_line = start, start, line
                    group_end_line = line
                    for statement in body:
                        part_start = offsets[statement.lineno - 1] + statement.col_offset
                        part_end = offsets[statement.end_lineno - 1] + statement.end_col_offset
                        if part_end - part_start > max_chunk_bytes:
                            if previous_end > group_start:
                                fragment = raw[group_start:previous_end]
                                found.append(_chunk(path, qualified, name, "python", fragment, group_start,
                                    previous_end, group_start_line, group_end_line, source_sha, parser_version,
                                    policy_sha, embedding_context))
                            unsupported.append({"path": path, "symbol": qualified,
                                                "start_line": statement.lineno,
                                                "end_line": statement.end_lineno,
                                                "status": "unsupported-oversize-syntax-node"})
                            group_start, previous_end, group_start_line = part_end, part_end, statement.end_lineno
                            continue
                        if part_end - group_start > max_chunk_bytes:
                            if previous_end > group_start:
                                fragment = raw[group_start:previous_end]
                                found.append(_chunk(path, qualified, name, "python", fragment, group_start,
                                    previous_end, group_start_line, group_end_line, source_sha, parser_version,
                                    policy_sha, embedding_context))
                            group_start, group_start_line = part_start, statement.lineno
                        previous_end, group_end_line = part_end, statement.end_lineno
                    if previous_end > group_start:
                        fragment = raw[group_start:previous_end]
                        found.append(_chunk(path, qualified, name, "python", fragment, group_start,
                            previous_end, group_start_line, group_end_line, source_sha, parser_version,
                            policy_sha, embedding_context))
                else:
                    unsupported.append({"path": path, "symbol": qualified, "start_line": line,
                                        "end_line": child.end_lineno, "status": "unsupported-oversize-syntax-node"})
                visit(child, (*parents, name))
    visit(module, ())
    return found, "parsed" if not unsupported else "partial-unsupported-chunks", unsupported


def _tree_chunks(path, raw, source_sha, language, parser_cache_dir, max_chunk_bytes, policy_sha):
    if not isinstance(parser_cache_dir, str) or not parser_cache_dir:
        return [], "parser-unavailable", []
    parser_identity = _parser_identity(language, parser_cache_dir)
    if parser_identity == "parser-unavailable":
        return [], "parser-unavailable", []
    try:
        from tree_sitter_language_pack import PackConfig, configure, downloaded_languages, get_parser
        configure(PackConfig(cache_dir=parser_cache_dir))
        if language not in downloaded_languages():
            return [], "parser-unavailable", []
        parser = get_parser(language)
    except Exception:
        return [], "parser-unavailable", []
    try:
        tree = parser.parse(raw)
    except Exception:
        return [], "partial-unsupported-chunks", _unsupported_source_spans(path, raw)
    root_node = tree.root_node
    if root_node.has_error:
        return [], "partial-unsupported-chunks", _unsupported_source_spans(path, raw)
    name_types = {"identifier", "property_identifier", "type_identifier"}
    definition_types = {"function_declaration", "generator_function_declaration", "class_declaration",
                        "method_definition", "method_declaration", "interface_declaration", "enum_declaration"}
    found, unsupported = [], []

    def walk(node, parents):
        is_definition = node.type in definition_types
        name_node = None
        if is_definition:
            name_node = next((child for child in node.children if child.type in name_types), None)
            if name_node is None:
                name_node = next((child for child in node.named_children if child.type in name_types), None)
        qualified = parents
        if is_definition and name_node is not None:
            name = raw[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="replace")
            qualified = (*parents, name)
            span_node = node.parent if node.parent is not None and node.parent.type == "export_statement" else node
            start, end = span_node.start_byte, span_node.end_byte
            if end > start and end - start <= max_chunk_bytes:
                fragment = raw[start:end]
                found.append(_chunk(path, ".".join(qualified), name, language, fragment, start, end,
                                    span_node.start_point.row + 1, span_node.end_point.row + 1, source_sha,
                                    parser_identity, policy_sha))
            elif end > start:
                unsupported.append({"path": path, "symbol": ".".join(qualified),
                                    "start_line": span_node.start_point.row + 1,
                                    "end_line": span_node.end_point.row + 1,
                                    "status": "unsupported-oversize-syntax-node"})
        for child in node.named_children:
            walk(child, qualified if is_definition and name_node is not None else parents)

    walk(root_node, ())
    return found, "cached-" + language + "-grammar" if not unsupported else "partial-unsupported-chunks", unsupported


def _unsupported_source_spans(path, raw):
    """Record bounded discovery receipts when syntax parsing cannot classify a file."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return [{"path": path, "symbol": "", "start_line": 1, "end_line": 1,
                 "status": "unsupported-invalid-encoding"}]
    lines = text.splitlines(keepends=True)
    result, start, selected = [], 1, []
    def emit(first, values):
        span_text = "".join(values)
        source_sha = _sha(raw)
        payload = {"schema": "workflow-v2-source-span-receipt", "version": 1,
            "path": path, "source_sha256": source_sha, "start_line": first,
            "end_line": first + len(values) - 1, "text": span_text,
            "span_sha256": _sha(span_text.encode("utf-8")), "discovery_only": True}
        receipt = {**payload, "receipt_sha256": digest_json(payload)}
        return {"path": path, "symbol": "", "start_line": payload["start_line"],
            "end_line": payload["end_line"], "status": "unsupported-malformed-syntax",
            "source_span_receipt": receipt}
    for line_number, line in enumerate(lines, 1):
        if len(line.encode("utf-8")) > 2400:
            if selected:
                result.append(emit(start, selected))
                selected = []
            result.append({"path": path, "symbol": "", "start_line": line_number,
                "end_line": line_number, "status": "unsupported-malformed-oversize-line"})
            start = line_number + 1
            continue
        if selected and len(("".join(selected) + line).encode("utf-8")) > 2400:
            result.append(emit(start, selected))
            selected = []
            start = line_number
        selected.append(line)
    if selected:
        result.append(emit(start, selected))
    return result


def _validate_unsupported_span(item, *, source_sha256=None, raw=None):
    first, last = item.get("start_line"), item.get("end_line")
    if type(first) is not int or type(last) is not int or not 1 <= first <= last:
        raise WorkflowError("Unsupported source span has invalid line bounds.")
    if item.get("status") != "unsupported-malformed-syntax":
        return
    receipt = item.get("source_span_receipt")
    fields = {"schema", "version", "path", "source_sha256", "start_line", "end_line",
              "text", "span_sha256", "discovery_only", "receipt_sha256"}
    if (set(item) != {"path", "symbol", "start_line", "end_line", "status", "source_span_receipt"}
            or not isinstance(receipt, dict) or set(receipt) != fields
            or receipt.get("schema") != "workflow-v2-source-span-receipt"
            or type(receipt.get("version")) is not int or receipt["version"] != 1
            or receipt.get("path") != item["path"] or receipt.get("start_line") != first
            or receipt.get("end_line") != last or receipt.get("discovery_only") is not True
            or not isinstance(receipt.get("text"), str)
            or _sha(receipt["text"].encode("utf-8")) != receipt.get("span_sha256")
            or digest_json({key: value for key, value in receipt.items() if key != "receipt_sha256"})
                != receipt.get("receipt_sha256")
            or (source_sha256 is not None and receipt.get("source_sha256") != source_sha256)):
        raise WorkflowError("Unsupported source span receipt is invalid.")
    if raw is not None:
        lines = raw.decode("utf-8").splitlines(keepends=True)
        if (receipt.get("source_sha256") != _sha(raw) or first < 1 or last > len(lines)
                or "".join(lines[first - 1:last]) != receipt["text"]):
            raise WorkflowError("Unsupported source span receipt does not match its source.")


def _chunk(path, qualified, symbol, language, raw, start, end, start_line, end_line, source_sha, parser_version,
           policy_sha, embedding_context=""):
    return {"path": path, "qualified_symbol": qualified, "symbol": symbol, "language": language,
            "text": raw.decode("utf-8"), "start_byte": start, "end_byte": end,
            "start_line": start_line, "end_line": end_line, "source_sha256": source_sha,
            "chunk_sha256": _sha(raw), "parser_version": parser_version, "chunking_policy": _POLICY,
            "chunking_policy_sha256": policy_sha, "embedding_context": embedding_context}


def _profile(profile_path):
    if profile_path is None:
        return None, None, "profile_unconfigured"
    if not isinstance(profile_path, str) or not profile_path or "\0" in profile_path:
        raise WorkflowError("Retrieval profile path must be an explicit file path.")
    path = Path(profile_path)
    try:
        if not path.is_absolute() or path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            return None, None, "profile_invalid"
        raw = path.read_bytes()
        value = json.loads(raw.decode("utf-8"))
        from ..context_bundle.retrieval import RetrievalProfileV1
        from ..context_bundle.local_engine_authority import MODEL_ID
        from ..context_bundle.rapid_mlx import UserManagedRapidMlxClient
        if not isinstance(value, dict):
            raise ValueError("profile must be an object")
        profile_value = value.get("profile")
        client_config = value.get("user_managed_mlx")
        if not isinstance(profile_value, dict):
            raise ValueError("profile section is absent")
        profile = RetrievalProfileV1(**profile_value)
        if profile.model_id != MODEL_ID or profile.dimension != 768:
            raise ValueError("profile does not match configured Gemma model")
        if not isinstance(client_config, dict) or set(client_config) - {"api_key_path", "wire_model_id"}:
            raise ValueError("user-managed MLX config is absent")
        wire_model_id = client_config.get("wire_model_id")
        api_key_path = client_config.get("api_key_path")
        if api_key_path is not None and (not isinstance(api_key_path, str) or "\0" in api_key_path):
            raise ValueError("API key path is invalid")
        return profile, UserManagedRapidMlxClient(profile, api_key_path=api_key_path,
                                                  wire_model_id=wire_model_id), "profile_configured"
    except ImportError:
        return None, None, "dependency_unavailable"
    except Exception:
        return None, None, "profile_invalid"


def _with_injected_client(profile, configured_client, embedding_client):
    client = embedding_client if embedding_client is not None else configured_client
    if profile is None and embedding_client is not None:
        candidate = getattr(embedding_client, "profile", None)
        try:
            from ..context_bundle.retrieval import RetrievalProfileV1
            from ..context_bundle.local_engine_authority import MODEL_ID
        except ImportError as exc:
            raise WorkflowError("The retrieval profile type is unavailable.") from exc
        if not isinstance(candidate, RetrievalProfileV1) or candidate.model_id != MODEL_ID or candidate.dimension != 768:
            raise WorkflowError("Injected embedding client must use the configured 768-dimension Gemma profile.")
        profile = candidate
    if profile is not None and embedding_client is not None:
        client_profile = getattr(embedding_client, "profile", None)
        if getattr(client_profile, "sha256", None) != profile.sha256:
            raise WorkflowError("Embedding client and declared profile identities differ.")
    return profile, client


def _limits(limits, profile):
    if limits is None:
        limits = {}
    if not isinstance(limits, dict) or set(limits) - {"max_files", "max_file_bytes", "max_total_bytes", "max_chunks", "max_chunk_bytes", "paths", "timeout_seconds"}:
        raise WorkflowError("Code index limits contain unknown fields.")
    defaults = {"max_files": _MAX_FILES, "max_file_bytes": _MAX_FILE_BYTES,
                "max_total_bytes": _MAX_TOTAL_BYTES, "max_chunks": _MAX_CHUNKS,
                "max_chunk_bytes": min(_MAX_CHUNK_BYTES, profile.max_document_chars if profile else _MAX_CHUNK_BYTES),
                "timeout_seconds": _MAX_TIMEOUT_SECONDS}
    ranges = {"max_files": (1, _MAX_FILES), "max_file_bytes": (256, _MAX_FILE_BYTES),
              "max_total_bytes": (1024, _MAX_TOTAL_BYTES), "max_chunks": (1, _MAX_CHUNKS),
              "max_chunk_bytes": (256, _MAX_CHUNK_BYTES), "timeout_seconds": (1, _MAX_TIMEOUT_SECONDS)}
    for key, (low, high) in ranges.items():
        defaults[key] = _bounded_int(limits.get(key, defaults[key]), key, low, high)
    if "paths" in limits:
        if not isinstance(limits["paths"], (list, tuple)):
            raise WorkflowError("Selected paths must be a list.")
    return defaults


def _check_database_path(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise WorkflowError("Code context database path must be a regular non-symlink file.")
    if any(path.with_name(path.name + suffix).is_symlink() for suffix in ("-journal", "-wal", "-shm")):
        raise WorkflowError("Code context database sidecars cannot use symlinks.")
    cursor = path.parent
    while cursor != cursor.parent:
        if cursor.is_symlink():
            raise WorkflowError("Code context database directories cannot use symlinks.")
        cursor = cursor.parent


def _database(path):
    try:
        _check_database_path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        connection = sqlite3.connect(str(path), timeout=5.0)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS generations(
                generation_sha256 TEXT PRIMARY KEY, metadata_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS generation_files(
                generation_sha256 TEXT NOT NULL, path TEXT NOT NULL, source_sha256 TEXT,
                language TEXT NOT NULL, parser_state TEXT NOT NULL,
                PRIMARY KEY(generation_sha256,path));
            CREATE TABLE IF NOT EXISTS chunks(
                generation_sha256 TEXT NOT NULL, chunk_id TEXT NOT NULL, path TEXT NOT NULL,
                symbol TEXT NOT NULL, qualified_symbol TEXT NOT NULL, language TEXT NOT NULL,
                text TEXT NOT NULL, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
                start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
                source_sha256 TEXT NOT NULL, chunk_sha256 TEXT NOT NULL, parser_version TEXT NOT NULL,
                chunking_policy_sha256 TEXT NOT NULL,
                PRIMARY KEY(generation_sha256,chunk_id));
            CREATE TABLE IF NOT EXISTS active_generation(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation_sha256 TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS embedding_cache(
                cache_key TEXT PRIMARY KEY, profile_sha256 TEXT NOT NULL,
                chunk_sha256 TEXT NOT NULL, path_prefix TEXT NOT NULL, vector_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS chunk_embedding(
                generation_sha256 TEXT NOT NULL, chunk_id TEXT NOT NULL, cache_key TEXT NOT NULL,
                PRIMARY KEY(generation_sha256,chunk_id));
            CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                generation_sha256 UNINDEXED, chunk_id UNINDEXED, path UNINDEXED,
                symbol, qualified_symbol, text);
        """)
        os.chmod(path, 0o600)
        return connection
    except (OSError, sqlite3.Error) as exc:
        raise WorkflowError("Code context database is unavailable.") from exc


def _deadline_expired(deadline):
    return deadline is not None and time.monotonic() >= deadline


def _check_deadline(deadline):
    if _deadline_expired(deadline):
        raise WorkflowError("Code context search timed out.")


def _remaining_timeout_ms(deadline):
    _check_deadline(deadline)
    if deadline is None:
        return _DEFAULT_SEARCH_TIMEOUT_MS
    return max(1, math.ceil((deadline - time.monotonic()) * 1000))


def _close_readonly_database(connection):
    try:
        connection.set_progress_handler(None, 0)
    except (AttributeError, sqlite3.Error):
        pass
    connection.close()


def _execute_query(connection, deadline, statement, parameters=()):
    if deadline is None:
        return connection.execute(statement, parameters)
    _check_deadline(deadline)
    connection.execute(f"PRAGMA busy_timeout={_remaining_timeout_ms(deadline)}")
    _check_deadline(deadline)
    try:
        cursor = connection.execute(statement, parameters)
        _check_deadline(deadline)
        return cursor
    except sqlite3.Error as exc:
        if _deadline_expired(deadline):
            raise WorkflowError("Code context search timed out.") from exc
        raise


def _readonly_database(path, *, deadline=None):
    _check_deadline(deadline)
    _check_database_path(path)
    if not path.is_file():
        raise WorkflowError("Code context index does not exist.")
    uri = path.as_uri() + "?mode=ro"
    connection = None
    try:
        remaining_ms = _remaining_timeout_ms(deadline)
        connection = sqlite3.connect(uri, uri=True, timeout=remaining_ms / 1000)
        if deadline is not None:
            connection.set_progress_handler(lambda: int(_deadline_expired(deadline)), 1000)
        connection.execute("PRAGMA query_only=ON")
        connection.execute(f"PRAGMA busy_timeout={_remaining_timeout_ms(deadline)}")
        _check_deadline(deadline)
        return connection
    except (sqlite3.Error, WorkflowError) as exc:
        if connection is not None:
            _close_readonly_database(connection)
        if isinstance(exc, WorkflowError):
            raise
        if _deadline_expired(deadline):
            raise WorkflowError("Code context search timed out.") from exc
        raise WorkflowError("Code context index cannot be read.") from exc


def _current_source_sha(root, path):
    raw, reason = _read_source(root, path, _MAX_FILE_BYTES)
    return _sha(raw) if raw is not None else None


def _verify_snapshot(root, selected_paths, tracked_paths, files, requested, deadline):
    if time.monotonic() > deadline:
        raise WorkflowError("Code indexing exceeded its time limit.")
    current_tracked, current_selected = _tracked_paths(root, requested)
    if current_tracked != tracked_paths or current_selected != selected_paths:
        raise WorkflowError("Tracked source inventory changed during indexing.")
    for file_record in files:
        if file_record["source_sha256"] is not None and _current_source_sha(root, file_record["path"]) != file_record["source_sha256"]:
            raise WorkflowError("Source changed during indexing. No generation was published.")


def _generation_sha(files, chunks, parser_states, profile_sha, chunking_policy_sha256,
                    embedding_snapshot_sha256, tracked_path_inventory_sha256):
    body = {"files": [{"path": item["path"], "source_sha256": item["source_sha256"],
                       "language": item["language"], "parser_state": item["parser_state"],
                       "parser_version": item.get("parser_version")} for item in files],
            "chunk_shas": sorted(item["chunk_sha256"] for item in chunks),
            "parser_states": parser_states, "parser_identities": sorted({item.get("parser_version", "unsupported") for item in files}),
            "profile_sha256": profile_sha, "chunking_policy": _POLICY,
            "chunking_policy_sha256": chunking_policy_sha256, "embedding_frame": _EMBEDDING_FRAME,
            "embedding_snapshot_sha256": embedding_snapshot_sha256, "ranking_policy": _RANKING,
            "tracked_path_inventory_sha256": tracked_path_inventory_sha256}
    return _sha(_json_bytes(body))


def code_index(repository_root, state_dir, profile_path=None, parser_cache_dir=None, *, paths=None, limits=None,
               embedding_client=None, include_failure_category=False):
    """Build one bounded code context generation from tracked source files."""
    root = _repository(repository_root)
    state = _state_path(root, state_dir)
    if type(include_failure_category) is not bool:
        raise WorkflowError("Embedding failure category option must be boolean.")
    profile, configured_client, profile_reason = _profile(profile_path)
    profile, client = _with_injected_client(profile, configured_client, embedding_client)
    bounds = _limits(limits, profile)
    requested = paths if paths is not None else (limits.get("paths") if isinstance(limits, dict) else None)
    tracked, selected = _tracked_paths(root, requested)
    tracked_path_inventory_sha256 = _sha(_json_bytes(sorted(tracked)))
    if len(selected) > bounds["max_files"]:
        raise WorkflowError("Selected paths exceed max_files.")
    deadline = time.monotonic() + bounds["timeout_seconds"]
    files, chunks, parser_states, skipped, unsupported_chunks = [], [], {}, [], []
    parser_pins = {}

    def verify_inputs():
        _verify_snapshot(root, selected, tracked, files, requested, deadline)
        for language, identity in parser_pins.items():
            if _parser_identity(language, parser_cache_dir) != identity:
                raise WorkflowError("Parser identity changed before generation publication.")
        if time.monotonic() > deadline:
            raise WorkflowError("Code indexing exceeded its time limit.")

    policy_sha = _policy_sha(bounds["max_chunk_bytes"])
    total_bytes = 0
    for relpath in selected:
        if time.monotonic() > deadline:
            raise WorkflowError("Code indexing exceeded its time limit.")
        language = _EXTENSIONS.get(Path(relpath).suffix.lower())
        if language is None or not _allowed_path(relpath):
            status = _path_skip_reason(relpath) or "unsupported-language"
            skipped.append({"path": relpath, "status": status})
            files.append({"path": relpath, "source_sha256": None,
                          "language": language or "unsupported", "parser_state": status})
            continue
        raw, reason = _read_source(root, relpath, min(bounds["max_file_bytes"], bounds["max_total_bytes"] - total_bytes))
        if raw is None:
            skipped.append({"path": relpath, "status": reason})
            files.append({"path": relpath, "source_sha256": None, "language": language, "parser_state": reason})
            parser_states[language] = "partial"
            continue
        total_bytes += len(raw)
        if total_bytes > bounds["max_total_bytes"]:
            raise WorkflowError("Selected source exceeds max_total_bytes.")
        source_sha = _sha(raw)
        parser_identity = _parser_identity(language, parser_cache_dir)
        if language in parser_pins and parser_pins[language] != parser_identity:
            raise WorkflowError("Parser identity changed during source parsing.")
        parser_pins[language] = parser_identity
        if language == "python":
            records, parse_state, unsupported = _python_chunks(relpath, raw, source_sha,
                                                               bounds["max_chunk_bytes"], policy_sha)
        else:
            records, parse_state, unsupported = _tree_chunks(relpath, raw, source_sha, language,
                parser_cache_dir, bounds["max_chunk_bytes"], policy_sha)
        if profile is not None and records:
            frame_overhead = max(len(_embedding_text(record)) - len(record["text"])
                                 + len(profile.document_prefix) for record in records)
            source_budget = min(bounds["max_chunk_bytes"], profile.max_document_chars - frame_overhead)
            if source_budget <= 0:
                raise WorkflowError("The complete embedding frame exceeds the configured input limit.")
            if any(len(_embedding_text(record)) + len(profile.document_prefix) > profile.max_document_chars
                   for record in records):
                for _ in range(8):
                    if time.monotonic() > deadline:
                        raise WorkflowError("Code indexing exceeded its time limit.")
                    if language == "python":
                        records, parse_state, unsupported = _python_chunks(
                            relpath, raw, source_sha, source_budget, policy_sha)
                    else:
                        records, parse_state, unsupported = _tree_chunks(
                            relpath, raw, source_sha, language, parser_cache_dir, source_budget, policy_sha)
                    oversized = [record for record in records if len(_embedding_text(record))
                                 + len(profile.document_prefix) > profile.max_document_chars]
                    if not oversized:
                        break
                    available = min(profile.max_document_chars - len(profile.document_prefix)
                                    - (len(_embedding_text(record)) - len(record["text"]))
                                    for record in oversized)
                    source_budget = min(source_budget - 1, available)
                    if source_budget <= 0:
                        raise WorkflowError("A complete syntax frame exceeds the configured embedding input limit.")
                else:
                    raise WorkflowError("A complete syntax frame exceeds the configured embedding input limit.")
        parser_states[language] = parse_state if language not in parser_states else parser_states[language]
        if time.monotonic() > deadline:
            raise WorkflowError("Code indexing exceeded its time limit.")
        files.append({"path": relpath, "source_sha256": source_sha, "language": language,
                      "parser_state": parse_state, "parser_version": parser_identity})
        unsupported_chunks.extend(unsupported)
        chunks.extend(records)
        for item in unsupported:
            _validate_unsupported_span(item, source_sha256=source_sha, raw=raw)
        if parse_state != "parsed" and not parse_state.startswith("cached-"):
            skipped.append({"path": relpath, "status": parse_state})
        for record in records:
            if record["parser_version"] != parser_identity:
                raise WorkflowError("Parser identity changed during source parsing.")
            if len(record["text"].encode("utf-8")) > bounds["max_chunk_bytes"]:
                raise WorkflowError("Parser returned a syntax chunk beyond max_chunk_bytes.")
    if len(chunks) > bounds["max_chunks"]:
        raise WorkflowError("Syntax chunks exceed max_chunks.")
    if not files:
        raise WorkflowError("No supported tracked source files were selected.")
    profile_sha = profile.sha256 if profile else None
    vectors, cache_keys, embedding_requests, semantic_state, embedding_reason = _embed_chunks(
        chunks, state, profile, client, deadline)
    embedding_snapshot_sha = (_sha(_json_bytes(sorted((chunk_id, _sha(_json_bytes(list(vector))))
        for chunk_id, vector in vectors.items()))) if vectors else None)
    generation = _generation_sha(files, chunks, parser_states, profile_sha, policy_sha,
                                 embedding_snapshot_sha, tracked_path_inventory_sha256)
    if time.monotonic() > deadline:
        raise WorkflowError("Code indexing exceeded its time limit.")
    # Recheck every selected source and the tracked inventory before publication.
    verify_inputs()
    metadata = {"generation_sha256": generation, "profile_sha256": profile_sha,
                "ranking_policy": _RANKING, "chunking_policy": _POLICY,
                "tracked_file_count": len(tracked), "selected_file_count": len(files),
                "tracked_path_inventory_sha256": tracked_path_inventory_sha256,
                "coverage": {"full_tracked_source_files": sum(1 for item in tracked
                    if Path(item).suffix.lower() in _EXTENSIONS and _allowed_path(item)),
                    "selected_source_files": len(files)},
                "indexed_chunk_count": len(chunks), "parser_states": parser_states,
                "chunking_policy_sha256": policy_sha,
                "parser_identities": sorted({item.get("parser_version", "unsupported") for item in files}),
                "files": files, "skipped": skipped, "unsupported_chunks": unsupported_chunks,
                "embedding_snapshot_sha256": embedding_snapshot_sha,
                "semantic_state": semantic_state,
                "semantic_reason": ("unqualified_local_embeddings" if semantic_state == "unqualified"
                                    else "embedding_failed" if client is not None and profile is not None
                                    and semantic_state == "unavailable" else profile_reason)}
    if include_failure_category:
        metadata["embedding_failure_category"] = (embedding_reason if semantic_state == "unavailable"
            and client is not None and profile is not None else None)
    database_path = state / "code-context.sqlite3"
    connection = _database(database_path)
    try:
        active = connection.execute("SELECT generation_sha256 FROM active_generation WHERE singleton=1").fetchone()
        exists = connection.execute("SELECT 1 FROM generations WHERE generation_sha256=?", (generation,)).fetchone()
        if not active or active[0] != generation:
            if exists:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("INSERT OR REPLACE INTO active_generation(singleton,generation_sha256) VALUES(1,?)", (generation,))
                verify_inputs()
                connection.commit()
        if (active and active[0] == generation) or exists:
            is_existing = True
        else:
            is_existing = False
    finally:
        connection.close()
    if is_existing:
        verify_inputs()
        return {**metadata, "reused_chunks": True, "embedding_requests": embedding_requests,
                "semantic_state": semantic_state}
    connection = _database(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("INSERT INTO generations(generation_sha256,metadata_json) VALUES(?,?)",
                           (generation, _json_bytes(metadata).decode("utf-8")))
        for file_record in files:
            connection.execute("INSERT INTO generation_files VALUES(?,?,?,?,?)",
                               (generation, file_record["path"], file_record["source_sha256"],
                                file_record["language"], file_record["parser_state"]))
        for record in chunks:
            chunk_id = _chunk_id(record)
            connection.execute("INSERT INTO chunks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (generation, chunk_id, record["path"], record["symbol"], record["qualified_symbol"],
                 record["language"], record["text"], record["start_byte"], record["end_byte"],
                 record["start_line"], record["end_line"], record["source_sha256"],
                 record["chunk_sha256"], record["parser_version"], record["chunking_policy_sha256"]))
            connection.execute("INSERT INTO chunks_fts VALUES(?,?,?,?,?,?)",
                               (generation, chunk_id, record["path"], record["symbol"],
                                record["qualified_symbol"], record["embedding_context"] + "\n" + record["text"]))
        _store_embeddings(connection, generation, chunks, vectors, cache_keys, profile_sha)
        verify_inputs()
        connection.execute("INSERT OR REPLACE INTO active_generation(singleton,generation_sha256) VALUES(1,?)", (generation,))
        connection.commit()
        os.chmod(database_path, 0o600)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return {**metadata, "reused_chunks": False, "embedding_requests": embedding_requests,
            "semantic_state": semantic_state}


def _store_embeddings(connection, generation, chunks, vectors, cache_keys, profile_sha):
    if profile_sha is None:
        return
    for record in chunks:
        chunk_id = _chunk_id(record)
        cache_key = cache_keys.get(chunk_id)
        vector = vectors.get(chunk_id)
        if cache_key and vector is not None:
            connection.execute("INSERT OR IGNORE INTO embedding_cache VALUES(?,?,?,?,?)",
                (cache_key, profile_sha, record["chunk_sha256"], record["path"],
                 _json_bytes(list(vector)).decode("utf-8")))
            connection.execute("INSERT OR REPLACE INTO chunk_embedding VALUES(?,?,?)", (generation, chunk_id, cache_key))


def _chunk_id(record):
    body = {key: record[key] for key in ("path", "qualified_symbol", "start_byte", "end_byte",
                                          "source_sha256", "chunk_sha256", "parser_version",
                                          "chunking_policy_sha256")}
    return _sha(_json_bytes(body))


def _valid_vector(vector, dimension):
    if (not isinstance(vector, (tuple, list)) or len(vector) != dimension
            or any(type(value) not in {int, float} or not math.isfinite(value) for value in vector)):
        return False
    norm = sum(float(value) * float(value) for value in vector)
    return abs(norm - 1.0) <= 0.01


def _embedding_text(record):
    return (f"File: {record['path']}\nSymbol: {record['qualified_symbol']}\n"
            f"Owner context: {record['embedding_context']}\n{record['text']}")


def _embedding_failure_category(exc):
    category = getattr(exc, "failure_category", None)
    if category in {"permission_denied", "connection_refused", "connection_failed", "timeout",
                    "cancelled", "auth_rejected", "rate_limited", "server_unavailable",
                    "http_rejected", "response_limit", "invalid_response", "input_limit", "request_failed"}:
        return category
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, PermissionError):
        return "permission_denied"
    return "request_failed"


def _embed_chunks(chunks, state, profile, client, deadline):
    if profile is None or client is None or not chunks:
        return {}, {}, 0, "unavailable", "embedding_unconfigured"
    vectors, cache_keys = {}, {}
    records_by_key = {}
    for record in chunks:
        embed_text = _embedding_text(record)
        if len(embed_text) + len(profile.document_prefix) > profile.max_document_chars:
            return {}, {}, 0, "unavailable", "input_limit"
        key = _sha(_json_bytes([profile.sha256, _sha(embed_text.encode("utf-8")), record["path"],
                                record["chunking_policy_sha256"], record["parser_version"], _EMBEDDING_FRAME]))
        cache_keys[_chunk_id(record)] = key
        records_by_key.setdefault(key, []).append(record)
    cache = {}
    cache_path = state / "code-context.sqlite3"
    if cache_path.exists():
        connection = _readonly_database(cache_path)
        try:
            cache_keys_to_read = sorted(records_by_key)
            for start in range(0, len(cache_keys_to_read), 256):
                if time.monotonic() >= deadline:
                    raise WorkflowError("Code indexing exceeded its time limit during embedding-cache lookup.")
                batch_keys = cache_keys_to_read[start:start + 256]
                placeholders = ",".join("?" for _ in batch_keys)
                statement = ("SELECT cache_key,profile_sha256,chunk_sha256,path_prefix,vector_json "
                             f"FROM embedding_cache WHERE cache_key IN ({placeholders})")
                for row in connection.execute(statement, tuple(batch_keys)):
                    try:
                        vector = json.loads(row[4])
                    except (TypeError, ValueError):
                        continue
                    members = records_by_key.get(row[0])
                    if (members and row[1] == profile.sha256
                            and all(row[2] == item["chunk_sha256"] and row[3] == item["path"]
                                    for item in members)
                            and _valid_vector(vector, profile.dimension)):
                        cache[row[0]] = tuple(vector)
        except sqlite3.Error as exc:
            raise WorkflowError("Embedding cache cannot be read safely.") from exc
        finally:
            connection.close()
    pending = []
    for key, members in records_by_key.items():
        cached = cache.get(key)
        if cached is not None:
            for record in members:
                vectors[_chunk_id(record)] = cached
        else:
            pending.append((key, members))
    requests = 0
    try:
        for start in range(0, len(pending), profile.max_batch):
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise TimeoutError("The complete indexing deadline expired.")
            batch = pending[start:start + profile.max_batch]
            representatives = [members[0] for _, members in batch]
            embed_texts = [_embedding_text(item) for item in representatives]
            if any(len(text) + len(profile.document_prefix) > profile.max_document_chars for text in embed_texts):
                return {}, {}, requests, "unavailable", "input_limit"
            result = client.embed_batch(embed_texts, prefix=profile.document_prefix,
                max_tokens=profile.max_query_tokens, timeout_ms=min(profile.timeout_ms, remaining_ms),
                cancellation=lambda: time.monotonic() >= deadline)
            requests += 1
            if not isinstance(result, (tuple, list)) or len(result) != len(batch):
                return {}, {}, requests, "unavailable", "invalid_response"
            for (_, members), vector in zip(batch, result):
                if not _valid_vector(vector, profile.dimension):
                    return {}, {}, requests, "unavailable", "invalid_response"
                normalized_vector = tuple(float(value) for value in vector)
                for record in members:
                    vectors[_chunk_id(record)] = normalized_vector
        return vectors, cache_keys, requests, "unqualified", "unqualified_local_embeddings"
    except Exception as exc:
        category = getattr(exc, "failure_category", None)
        if category not in {"permission_denied", "connection_refused", "connection_failed", "timeout",
                            "cancelled", "auth_rejected", "rate_limited", "server_unavailable",
                            "http_rejected", "response_limit", "invalid_response", "input_limit", "request_failed"}:
            category = "timeout" if isinstance(exc, TimeoutError) else "permission_denied" if isinstance(exc, PermissionError) else "request_failed"
        return {}, {}, requests, "unavailable", category


def _read_generation(root, state, generation_sha256, *, deadline=None):
    _check_deadline(deadline)
    database = state / "code-context.sqlite3"
    connection = _readonly_database(database, deadline=deadline)
    try:
        if generation_sha256 is None:
            row = _execute_query(connection, deadline,
                "SELECT generation_sha256 FROM active_generation WHERE singleton=1").fetchone()
            _check_deadline(deadline)
            if row is None:
                raise WorkflowError("Code context index has no active generation.")
            generation_sha256 = row[0]
        if not isinstance(generation_sha256, str) or len(generation_sha256) != 64:
            raise WorkflowError("Generation ID must be a SHA256 value.")
        metadata_row = _execute_query(connection, deadline,
            "SELECT metadata_json FROM generations WHERE generation_sha256=?",
            (generation_sha256,)).fetchone()
        _check_deadline(deadline)
        if metadata_row is None:
            raise WorkflowError("Requested code context generation does not exist.")
        metadata = json.loads(metadata_row[0])
        source_hashes = {item.get("path"): item.get("source_sha256")
                         for item in metadata.get("files", []) if isinstance(item, dict)}
        for item in metadata.get("unsupported_chunks", []):
            if not isinstance(item, dict) or item.get("path") not in source_hashes:
                raise WorkflowError("Unsupported source span has no source identity.")
            _validate_unsupported_span(item, source_sha256=source_hashes[item["path"]])
        return generation_sha256, metadata
    except sqlite3.Error as exc:
        if _deadline_expired(deadline):
            raise WorkflowError("Code context search timed out.") from exc
        raise WorkflowError("Code context generation query failed.") from exc
    finally:
        _close_readonly_database(connection)


def _freshness(root, path, source_sha):
    current = _current_source_sha(root, path)
    if current is None or current != source_sha:
        return "stale-for-deleted-or-edited-source"
    return "current"


def get_code_chunk(repository_root, state_dir, generation_sha256, chunk_id, *, historical=False):
    """Read one exact code chunk and report current source freshness."""
    if historical and generation_sha256 is None:
        raise _HistoricalGenerationRequired("Historical code reads require an exact generation SHA.")
    root = _repository(repository_root)
    state = _state_path(root, state_dir)
    if not isinstance(chunk_id, str) or not chunk_id or "\0" in chunk_id or type(historical) is not bool:
        raise WorkflowError("Chunk ID or historical flag is invalid.")
    generation, metadata = _read_generation(root, state, generation_sha256)
    active_generation, _ = _read_generation(root, state, None)
    connection = _readonly_database(state / "code-context.sqlite3")
    try:
        row = connection.execute("""SELECT chunk_id,path,symbol,qualified_symbol,language,text,start_byte,end_byte,
            start_line,end_line,source_sha256,chunk_sha256,parser_version FROM chunks
            WHERE generation_sha256=? AND chunk_id=?""", (generation, chunk_id)).fetchone()
    finally:
        _close_readonly_database(connection)
    if row is None:
        raise WorkflowError("Code chunk does not exist in the requested generation.")
    fresh = _freshness(root, row[1], row[10])
    effective_historical = historical or generation != active_generation
    if fresh != "current" and not effective_historical:
        raise WorkflowError("Code chunk is stale. Request its exact generation as historical to read it.")
    return {"generation_sha256": generation, "chunk_id": row[0], "path": row[1], "symbol": row[2],
            "qualified_symbol": row[3], "language": row[4], "text": row[5], "start_byte": row[6],
            "end_byte": row[7], "start_line": row[8], "end_line": row[9],
            "source_sha256": row[10], "chunk_sha256": row[11], "parser_version": row[12],
            "freshness": fresh, "historical": effective_historical or fresh != "current"}


def search_code(repository_root, state_dir, query, *, generation_sha256=None, profile_path=None,
                parser_cache_dir=None, embedding_client=None, max_candidates=None, max_result_chars=None,
                include_failure_category=False):
    """Search exact symbols and lexical code chunks in one generation."""
    started = time.monotonic()
    root = _repository(repository_root)
    state = _state_path(root, state_dir)
    if type(include_failure_category) is not bool:
        raise WorkflowError("Embedding failure category option must be boolean.")
    if not isinstance(query, str) or not query.strip() or "\0" in query or len(query) > _MAX_QUERY_CHARS:
        raise WorkflowError("Search query must be a non-empty bounded string.")
    profile, configured_client, profile_reason = _profile(profile_path)
    profile, client = _with_injected_client(profile, configured_client, embedding_client)
    timeout_ms = profile.timeout_ms if profile is not None else _DEFAULT_SEARCH_TIMEOUT_MS
    deadline = started + timeout_ms / 1000
    _check_deadline(deadline)
    if profile is not None and len(query) > profile.max_query_chars:
        raise WorkflowError("Search query exceeds the configured profile character limit.")
    limit = _bounded_int(max_candidates if max_candidates is not None else (profile.max_result_count if profile else 20),
                         "max_candidates", 1, min(_MAX_RESULT_COUNT, profile.max_result_count if profile else _MAX_RESULT_COUNT))
    char_limit = _bounded_int(max_result_chars if max_result_chars is not None else (profile.max_result_chars if profile else 12000),
                              "max_result_chars", 1, min(_MAX_RESULT_CHARS, profile.max_result_chars if profile else _MAX_RESULT_CHARS))
    generation, metadata = _read_generation(root, state, generation_sha256, deadline=deadline)
    active_generation, _ = _read_generation(root, state, None, deadline=deadline)
    if generation_sha256 is not None and generation != generation_sha256:
        raise WorkflowError("Requested generation identity changed.")
    if profile is not None and metadata.get("profile_sha256") != profile.sha256:
        raise WorkflowError("Search profile does not match the generation's embedding identity.")
    candidate_limit = min(profile.max_candidate_records if profile else 4096, 4096)
    database = state / "code-context.sqlite3"
    connection = _readonly_database(database, deadline=deadline)
    candidate_truncated = False
    try:
        _check_deadline(deadline)
        fields = "chunk_id,path,symbol,qualified_symbol,language,text,start_byte,end_byte,start_line,end_line,source_sha256,chunk_sha256,parser_version"
        exact_count = _execute_query(connection, deadline,
            "SELECT COUNT(*) FROM chunks WHERE generation_sha256=? AND (symbol=? COLLATE NOCASE OR qualified_symbol=? COLLATE NOCASE)",
            (generation, query, query)).fetchone()[0]
        _check_deadline(deadline)
        exact = _execute_query(connection, deadline,
            f"SELECT {fields} FROM chunks WHERE generation_sha256=? AND (symbol=? COLLATE NOCASE OR qualified_symbol=? COLLATE NOCASE) LIMIT ?",
            (generation, query, query, candidate_limit)).fetchall()
        _check_deadline(deadline)
        candidates = {row[0]: row for row in exact}
        candidate_truncated = exact_count > candidate_limit
        lexical_ids = []
        stop_words = {"the", "that", "for", "and", "with", "from", "this", "into", "one", "its", "how", "what", "where", "which"}
        terms = [term for term in re.findall(r"[A-Za-z0-9_]+", query) if len(term) > 1 and term.casefold() not in stop_words]
        if terms:
            _check_deadline(deadline)
            phrase = " OR ".join('"' + term.replace('"', '""') + '"' for term in terms[:32])
            lexical_budget = max(0, candidate_limit - len(exact)) if exact else max(1, candidate_limit // 2)
            found = _execute_query(connection, deadline,
                "SELECT chunk_id FROM chunks_fts WHERE chunks_fts MATCH ? AND generation_sha256=? "
                "ORDER BY bm25(chunks_fts,0.0,0.0,0.0,12.0,8.0,1.0) LIMIT ?",
                (phrase, generation, lexical_budget + 1)).fetchall()
            _check_deadline(deadline)
            candidate_truncated = candidate_truncated or len(found) > lexical_budget
            lexical_ids = [item[0] for item in found[:lexical_budget]]
        all_ids = list(dict.fromkeys([*candidates, *lexical_ids]))[:candidate_limit]
        if all_ids:
            _check_deadline(deadline)
            placeholders = ",".join("?" for _ in all_ids)
            result_rows = _execute_query(connection, deadline,
                f"SELECT {fields} FROM chunks WHERE generation_sha256=? AND chunk_id IN ({placeholders}) LIMIT ?",
                (generation, *all_ids, candidate_limit)).fetchall()
            _check_deadline(deadline)
            candidates.update({row[0]: row for row in result_rows})
        dense_ids = []
        semantic_state = "unavailable"
        semantic_reason = "exact_symbol_fast_path" if exact else profile_reason
        semantic_failure_category = None
        dense_budget = max(0, candidate_limit - len(candidates)) if not exact else 0
        if not exact and dense_budget and profile is not None and client is not None:
            try:
                _check_deadline(deadline)
                remaining_ms = _remaining_timeout_ms(deadline)
                query_vector = client.embed_batch([query], prefix=profile.code_query_prefix,
                    max_tokens=profile.max_query_tokens, timeout_ms=remaining_ms,
                    cancellation=lambda: _deadline_expired(deadline))[0]
                _check_deadline(deadline)
            except Exception as exc:
                if _deadline_expired(deadline):
                    raise WorkflowError("Code context search timed out.") from exc
                query_vector = None
                semantic_failure_category = _embedding_failure_category(exc)
            _check_deadline(deadline)
            if not _valid_vector(query_vector, profile.dimension):
                semantic_state = "unavailable"
                if semantic_failure_category is None:
                    semantic_failure_category = "invalid_response"
            else:
                dense_count = _execute_query(connection, deadline,
                    "SELECT COUNT(*) FROM chunk_embedding ce JOIN embedding_cache ec "
                    "ON ec.cache_key=ce.cache_key WHERE ce.generation_sha256=? AND ec.profile_sha256=?",
                    (generation, profile.sha256)).fetchone()[0]
                _check_deadline(deadline)
                candidate_truncated = candidate_truncated or dense_count > dense_budget
                vector_rows = _execute_query(connection, deadline, """SELECT c.chunk_id,ec.vector_json,c.path,c.symbol,
                    c.qualified_symbol,c.language,c.text,c.start_byte,c.end_byte,c.start_line,c.end_line,
                    c.source_sha256,c.chunk_sha256,c.parser_version FROM chunks c
                    JOIN chunk_embedding ce ON ce.generation_sha256=c.generation_sha256 AND ce.chunk_id=c.chunk_id
                    JOIN embedding_cache ec ON ec.cache_key=ce.cache_key
                    WHERE c.generation_sha256=? AND ec.profile_sha256=?
                    ORDER BY c.chunk_id LIMIT ?""", (generation, profile.sha256, dense_budget)).fetchall()
                _check_deadline(deadline)
                scores = []
                for row in vector_rows:
                    _check_deadline(deadline)
                    vector = json.loads(row[1])
                    if _valid_vector(vector, profile.dimension):
                        score = sum(float(left) * float(right) for left, right in zip(query_vector, vector))
                        _check_deadline(deadline)
                        scores.append((score, row[0]))
                        if row[0] not in candidates and len(candidates) < candidate_limit:
                            candidates[row[0]] = (row[0], *row[2:])
                dense_ids = [item[1] for item in sorted(scores, reverse=True)[:candidate_limit]]
                _check_deadline(deadline)
                semantic_state = "unqualified" if scores else "unavailable"
                semantic_reason = "unqualified_local_embeddings" if scores else "no_index_vectors"
    except sqlite3.Error as exc:
        if _deadline_expired(deadline):
            raise WorkflowError("Code context search timed out.") from exc
        raise WorkflowError("Code context search index query failed.") from exc
    finally:
        _close_readonly_database(connection)
    _check_deadline(deadline)
    if generation_sha256 is None:
        active_generation, _ = _read_generation(root, state, None, deadline=deadline)
        if active_generation != generation:
            raise WorkflowError("Active generation changed during search.")
    _check_deadline(deadline)
    is_historical_generation = generation != active_generation
    ranks = {}
    for ranking in (exact, [candidates[key] for key in lexical_ids if key in candidates],
                    [candidates[key] for key in dense_ids if key in candidates]):
        for position, row in enumerate(ranking, 1):
            _check_deadline(deadline)
            ranks[row[0]] = ranks.get(row[0], 0.0) + 1.0 / (60 + position)
    exact_ids = {row[0] for row in exact}
    order = sorted(ranks, key=lambda item: (item not in exact_ids, -ranks[item], candidates[item][1], item))
    hits, used_chars, truncated = [], 0, candidate_truncated
    for chunk_id in order:
        _check_deadline(deadline)
        if len(hits) >= limit:
            truncated = True
            break
        row = candidates[chunk_id]
        _check_deadline(deadline)
        freshness = _freshness(root, row[1], row[10])
        _check_deadline(deadline)
        if freshness != "current" and not is_historical_generation:
            raise WorkflowError("Indexed source changed. Rebuild before searching current code.")
        remaining = char_limit - used_chars
        if remaining <= 0:
            truncated = True
            break
        text = row[5]
        if len(text) > remaining:
            text = text[:remaining]
            truncated = True
        used_chars += len(text)
        hits.append({"chunk_id": row[0], "path": row[1], "symbol": row[2], "qualified_symbol": row[3],
                     "language": row[4], "text": text, "start_byte": row[6], "end_byte": row[7],
                     "start_line": row[8], "end_line": row[9], "source_sha256": row[10],
                     "chunk_sha256": row[11], "parser_version": row[12], "freshness": freshness,
                     "historical": is_historical_generation,
                     "relation_edges": []})
    _check_deadline(deadline)
    result = {"generation_sha256": generation, "hits": hits, "semantic_state": semantic_state,
            "semantic_reason": semantic_reason, "dense_used": bool(dense_ids),
            "status": "incomplete-budget" if truncated else "complete", "truncated": truncated,
            "candidate_count": len(candidates), "candidate_budget_exceeded": candidate_truncated,
            "result_chars": used_chars,
            "historical": is_historical_generation}
    if include_failure_category:
        result["embedding_failure_category"] = (semantic_failure_category if semantic_state == "unavailable"
            and profile is not None and client is not None and semantic_reason != "exact_symbol_fast_path" else None)
    return result
