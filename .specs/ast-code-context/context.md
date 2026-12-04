# AST code context: verified context

## Source contracts

- Base revision: `7f2f854bb18b15978ace5716c9e3f7a6a40cddcf`.
- Worktree: `/Users/fuzzybear/backkr-coding/ub-execute/.state/workflow-ast-context-20261204`.
- `src/ub_execute/context_bundle/index_sources.py:29-36` binds byte chunking to a policy SHA and complete UTF-8 boundaries.
- `src/ub_execute/context_bundle/index_sources.py:57-78` creates immutable byte chunks bound to exact baseline, path, offsets, and chunk SHA.
- `src/ub_execute/context_bundle/index_sources.py:97-108` defines bounded source and history budgets.
- `src/ub_execute/context_bundle/retrieval.py:28-58` defines exact Gemma model, prefix, chunk, ranking, and result limits in `RetrievalProfileV1`.
- `src/ub_execute/context_bundle/retrieval.py:304-355` stores immutable retrieval generations in SQLite with FTS5 and exact terms.
- `src/ub_execute/context_bundle/retrieval.py:863-905` ranks exact, lexical, and dense results and checks source freshness.
- `src/ub_execute/context_bundle/retrieval.py:1011-1054` keeps lexical search available when semantic search is unavailable and checks Gemma dimensions against the configured profile.
- `src/ub_execute/context_bundle/local_engine_authority.py:20-25,100-105` records the current EmbeddingGemma model identity and 768-dimension profile. Do not copy or invent new digests.
- `src/ub_execute/context_bundle/rapid_mlx.py:211-250` defines `UserManagedRapidMlxClient`. It cannot attest its server or model and does not satisfy host admission.
- `src/ub_execute/tools.py:75-90,300-331` holds tool descriptions, schemas, and workflow-v2 dispatch.
- `src/ub_execute/workflow_v2/__main__.py:20-65` defines current workflow-v2 CLI commands.
- `src/ub_execute/workflow_v2/packets.py` preserves required task context and can carry optional supporting code context.
- `tests/test_context_app_fixture.py:24-84` uses an owned server and temporary SQLite file. It checks frontend, backend, and fixture build IDs.
- `pyproject.toml` has no core dependencies. Tree-sitter is an optional quality extra. Cached TypeScript grammars exist at `/Users/fuzzybear/backkr-coding/ub-execute/.state/tree-sitter-v123/tree-sitter-language-pack/v1.23.1/libs`. Do not download grammars or install packages.

## Article evidence

The article endpoint returned an access error to this agent. The parent read the article. The parent supplied a summary of syntax-aware chunks, exact source ranges, SHA-based reuse and deletion, local semantic and exact lookup, discovery controls, and full-file measurement. The article reports a 97% token reduction and 8x speed. These are author claims, not local results or acceptance thresholds.

## Defaults selected for this draft

- Keep code context separate from existing `context_bundle` authority and index generations.
- Use explicit build and query operations. Do not scan the repository at startup.
- Use the existing configured Gemma profile and `UserManagedRapidMlxClient`. When the endpoint is down, report `unavailable`. When it returns vectors, report `unqualified`.
- Use exact symbol and SQLite lexical results even when semantic search is unavailable.
- Use 1-based inclusive line ranges and exact 0-based half-open UTF-8 parser spans. Byte spans exclude trailing newlines.
- Compare local retrieval with a full-file baseline. Report fixture results only. Do not assert the article's metrics.

## Boundaries

This context packet does not approve implementation or execute workflow reviews. The authoring task creates only the three `.specs/ast-code-context/` files. The separate implementation task must use Spec Relay v2, preserve the five Luna reviews, and obtain final Terra review before acceptance.
