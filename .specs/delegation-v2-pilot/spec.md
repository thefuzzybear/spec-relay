# Change footprint pilot

## Goal

Prove the local delegation workflow with a small repository utility. Use a disposable repository. Do not change Backkr or Spark.

## Requirements

- P1: Implement `summarize_paths(paths)`. Return counts by the first directory. Count root files under `.`. Sort result keys.
- P2: Count each exact path once. Preserve case. Do not read the filesystem.
- P3: Reject empty paths, absolute paths, parent traversal, dot components, empty components, backslashes, drive prefixes, and non-string entries. Raise `ValueError`.
- P4: Support an empty input with an empty result. Do not modify the input.

## Owned files

- `footprint.py`
- `test_footprint.py`

## Acceptance

Use behavioral tests for all requirements. Record a passing nonempty unittest execution through `run-check`. Obtain five independent Luna reviews and a later Terra challenge for the exact candidate. Use the original implementation owner for repairs. Close through the workflow only when all gates pass.

This CLI/library pilot has no app UI. An app walkthrough does not apply. A separate controlled repair exercise may use an explicitly labeled synthetic defect. Preserve the failed evidence and repair history.
