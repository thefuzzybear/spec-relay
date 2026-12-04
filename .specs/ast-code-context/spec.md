# AST code context for workflow v2

## Goal

Add an explicit local code index to workflow v2. Use bounded syntax chunks, exact symbol lookup, lexical search, and optional local Gemma search. Keep the existing 768-dimension Gemma profile and SQLite storage.

Keep this index separate from `context_bundle` authority and saved generations. Do not change existing authority, host qualification, or indexes. Do not add MiniLM, LanceDB, a host, a new service, or another database. Do not start the model. The user starts the existing MLX service.

The article argues for syntax-aware chunks, incremental hashing, exact lookup, local semantic search, and discovery rules. The parent read the article and provided this summary. The article endpoint returned an access error to this agent. Its reported 97% token reduction and 8x speed are author claims. They are not results for this project.

## User-facing operations

Add these CLI operations under `python -m ub_execute.workflow_v2`:

- `code-index`: build or update a local code index from an explicit repository root and profile file.
- `search-code`: search the active generation by exact symbol, lexical query, and optional Gemma vector.
- `get-code-chunk`: read one exact chunk by generation ID and chunk ID.

Add the matching MCP tools `workflow_v2_code_index`, `workflow_v2_search_code`, and `workflow_v2_get_code_chunk`. Keep each tool schema strict and bounded. Add optional supporting results to `packets.py` only if needed. Existing mandatory task context stays intact.

The active generation is the default. A historical query must name its exact generation SHA. Mark historical results as historical. Check current source freshness before returning a chunk. Never return a deleted or changed chunk as current.

## Source discovery and parsing

Index only tracked, regular source files under the declared repository root. Apply an explicit path and file-size policy. Skip symlinks, secret paths, generated output, dependency caches, and files outside the supported language allowlist. Do not scan at process start. Build only on an explicit command.

Use Python's standard-library `ast` parser for Python. Use the already cached tree-sitter TypeScript and JavaScript grammars when available. Do not download grammars. Report malformed source and unsupported language or parser states. Do not silently fall back to whole-file chunks.

Create bounded chunks at syntax boundaries. Include the exact symbol name and source path. Store 1-based inclusive line ranges and exact 0-based half-open UTF-8 byte spans from the parser. Do not extend byte spans to include a trailing newline. Store source SHA, chunk SHA, language, parser version, and chunking policy SHA. Do not create an inferred call graph. If a syntax node cannot fit the declared size limit and cannot split at a safe child boundary, mark it unsupported.

## Index and search behavior

Store code generations and the embedding cache in a separate SQLite database under local workflow state. Keep old generations immutable. Publish the new active generation only after its records are complete.

Bind each generation to the tracked-file inventory, source SHAs, parser and chunk policy, exact `RetrievalProfileV1` SHA, and ranking policy. Reuse an unchanged chunk's vector only when its content, path prefix, and exact embedding-profile SHA match. An unchanged rebuild must request zero embeddings.

When a file changes, rebuild its affected chunks. Do not place deleted chunks in the new active generation. Preserve prior generations. Serve old chunks only from an explicitly requested historical generation, with current freshness marked false when source changed or disappeared.

Search exact symbol names first. Add SQLite lexical results. Use Gemma dense results when the configured profile and existing MLX endpoint work. Reuse `UserManagedRapidMlxClient` and the configured `RetrievalProfileV1` file. Do not invent model, tokenizer, checkpoint, or inference hashes. Keep the model ID and dimension at the existing Gemma configuration, 768.

The user-managed MLX client does not attest a host or model. Report semantic state as `unqualified` when it returns valid vectors. Report `unavailable` when the profile, optional dependency, endpoint, or response is unavailable. Exact and lexical search must remain usable in either state. Do not present semantic results as qualified evidence.

Use the profile's query, candidate, batch, timeout, result-count, and result-character limits. Return an explicit incomplete or budget-exceeded state when a limit truncates results. Use SQLite bound parameters for queries. Never interpolate query text into SQL.

Measure retrieval against a full-file baseline with the same fixture queries, source revision, model profile, and search budget. Report judged hits, result bytes, embedding requests, and elapsed time. Do not adopt the article's 97% or 8x claims as acceptance thresholds. Do not claim improvement without these local measurements.

## Acceptance

- Python and TypeScript fixtures return exact symbol names, line ranges, byte ranges, and source SHAs.
- A loop fixture returns its owning function chunk. The index does not invent call edges.
- A rebuild with unchanged sources and profile reuses chunks and requests zero embeddings.
- An edit updates the active generation. A deletion excludes the chunk from the active generation. Prior generations remain available only by exact generation SHA and show historical freshness.
- Exact and lexical search work when Gemma is unavailable. Valid Gemma results report `unqualified`.
- The workflow applies query, candidate, timeout, and output limits. Truncation reports incomplete status.
- Malformed source, missing grammar, unsupported files, profile mismatch, endpoint failure, and invalid vector responses have explicit states. None can claim semantic readiness.
- SQL storage and lookup use bound parameters.
- The fixture benchmark compares AST chunks with full-file results. It reports results without claiming the article's metrics.
- Existing `context_bundle` behavior and saved indexes remain unchanged.
- The implementation retains the five distinct Luna review roles and final Terra review required by workflow v2. These remain product gates. Do not execute the legacy UB lifecycle.

## Scope and checks

One implementation task owns these paths:

- New: `src/ub_execute/workflow_v2/code_context.py`
- New: `tests/test_workflow_v2_code_context.py`
- Change: `src/ub_execute/workflow_v2/__main__.py`
- Change: `src/ub_execute/tools.py`
- Optional change: `src/ub_execute/workflow_v2/packets.py`
- Update: `skills/spec-relay-workflow-v2/SKILL.md`
- New: `docs/workflow-v2-code-context.md`

Use the existing standard-library unittest runner. The plan adds this test file.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest test_workflow_v2_code_context
```

Do not install tools, download grammars, start a service, change Backkr or Spark data, or access Keychain. Keep CLI and MCP additions opt-in. Do not change existing tool definitions or defaults.
