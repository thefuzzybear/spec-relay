# Workflow v2 code context

## Purpose

The optional code index helps an owner find relevant source. It is separate from `context_bundle` storage, authority, and saved generations. It does not prove a requirement or replace a declared check.

The index stores source generations in a separate SQLite file at `.state/code-context/code-context.sqlite3`. Build it only with an explicit command. The workflow does not scan source at startup.

## Commands

Set `TARGET_ROOT` to the absolute target repository root. Set `WORKFLOW_SOURCE_ROOT` to the Spec Relay v2 source checkout.

```sh
workflow_v2() {
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$WORKFLOW_SOURCE_ROOT/src" \
    python3 -m ub_execute.workflow_v2 "$@"
}

CODE_STATE="$TARGET_ROOT/.state/code-context"
PARSER_CACHE="/absolute/path/to/the/existing/tree-sitter-cache"
workflow_v2 code-index --repo-root "$TARGET_ROOT" --state-dir "$CODE_STATE" \
  --parser-cache-dir "$PARSER_CACHE"
workflow_v2 search-code --repo-root "$TARGET_ROOT" --state-dir "$CODE_STATE" \
  --query "repair task packet owner"
workflow_v2 get-code-chunk --repo-root "$TARGET_ROOT" --state-dir "$CODE_STATE" \
  --chunk-id CHUNK_ID
```

Use `--paths` to select tracked repository-relative paths. The index skips symlinks, secrets, generated files, unsupported languages, and files above the size limit. It reports selected and full tracked source counts. Pass finite limits only when a task needs them.

Use an existing retrieval profile with `--profile PROFILE.json`. The file must contain `profile`, which is the exact `RetrievalProfileV1` object. It must also contain `user_managed_mlx` with `wire_model_id` and optional `api_key_path`. Do not create artifact hashes or store credentials in the profile.

The index can use the existing `UserManagedRapidMlxClient` when that profile exists. The command does not start a service. The default search stays lexical when the profile, optional package, or service is unavailable.

## Generations and results

Each generation binds the tracked selection, source SHA values, parser identity, chunk policy, retrieval profile SHA, embedding inputs, and ranking policy. The index publishes a generation only after it parses and checks every selected file. It checks source SHA values again before publication.

The Python parser uses the standard library AST module. The TypeScript and JavaScript parsers use cached Tree-sitter grammars. The index never downloads grammars. It reports malformed source, an unavailable parser, and syntax nodes that exceed the chunk limit.

### Native parser identity and dependency repair

The quality dependency pins Tree-sitter to version 0.26.1.
Version 0.26.0 has a Point reference-count defect. The index rejects it before native parsing.
The index also rejects a loaded binding whose version differs from installed metadata. Restart that process after updating its environment.

The `tree-sitter-runtime-v2` identity binds these components:

- The binding version and native binary SHA-256.
- The language-pack version and native binary SHA-256.
- The grammar language and binary SHA-256.
- The Python implementation, patch version, cache tag, and ABI.
- The operating system and machine architecture.

The index reads current dependency identities rather than retaining a process-wide identity cache.
It captures one identity for each parsed file and rechecks the identities before generation publication.
A change fails publication. It cannot create a ready generation with mixed parser identities.
The new identity changes chunk IDs, embedding cache keys, and generation identity even when source bytes remain unchanged.
Existing generations remain available as historical records. Do not relabel their evidence as current.

`tests/test_workflow_v2_parser_runtime.py` checks Point reference stability above the small-integer cache.
It indexes TypeScript and TSX sources with Unicode, CRLF, normal spans, and oversized spans beyond line 256.
The native test checks every returned span against source bytes, repeats indexing, collects garbage, and exits normally.
Other cases check dependency changes, embedding cache invalidation, historical generation retention, and publication rejection after a parser change.

Chunks use 1-based inclusive line ranges and 0-based half-open UTF-8 byte ranges. A chunk ends at its exact syntax span. Its byte range does not include a trailing newline. The result includes the source SHA, chunk SHA, parser identity, symbol, path, and source span.

The index keeps old generations. A search uses the active generation by default. A historical search must name an exact generation SHA. Historical results show their current source freshness. A current read fails when the source differs from its indexed SHA or no longer exists.

Search ranks exact symbols first. It combines SQLite FTS5 lexical results with optional dense Gemma results through reciprocal-rank fusion. The dense path checks the exact profile SHA and vector dimension. It reports `unqualified` when the user-managed service returns valid vectors. It reports `unavailable` with a reason when semantic search cannot run. It never reports host or model qualification.

The search uses bound SQLite parameters. It enforces query, candidate, result, chunk, file, and time limits. A result that hits a limit reports `incomplete-budget`. Search rejects stale active source. An explicit historical generation can return stale source with its freshness label.

## Local measurement

Compare AST retrieval with a full-file baseline on the same source revision, query fixture, model profile, and search limits. Record judged hits, returned bytes, embedding requests, and elapsed time for each mode. Keep repeated measurements paired by query. Report local results only. The article's reported metrics remain author claims and are not thresholds for this feature.
