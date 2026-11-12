"""Compare deterministic runtime workloads with a Git revision. No live services are used."""
import argparse
import json
from pathlib import Path
import random
import statistics
import subprocess
import sys
import tempfile
import time
import types
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from ub_execute import quality, workspace


def baseline_module(revision, path, package):
    source = subprocess.check_output(['git', '-C', str(ROOT), 'show', f'{revision}:{path}'], text=True)
    module = types.ModuleType(package + '._benchmark_baseline')
    module.__package__ = package
    module.__file__ = str(ROOT / path)
    exec(compile(source, str(ROOT / path), 'exec'), module.__dict__)
    return module


def median_ms(operation, repeats):
    values = []
    for _ in range(repeats):
        started = time.perf_counter()
        operation()
        values.append((time.perf_counter() - started) * 1000)
    return round(statistics.median(values), 3)


def compare(name, before, after, repeats):
    old = median_ms(before, repeats)
    new = median_ms(after, repeats)
    return {'workload': name, 'before_ms': old, 'after_ms': new,
            'speedup': round(old / new, 2) if new else None}


def run(revision, repeats):
    quality.load_tools()
    from dryer.model import Entry
    from dryer.scan import find_duplicates
    old_quality = baseline_module(revision, 'src/ub_execute/quality.py', 'ub_execute')
    old_workspace = baseline_module(revision, 'src/ub_execute/workspace.py', 'ub_execute')
    old_scan = baseline_module(revision, 'vendor/dryer/src/dryer/scan.py', 'dryer')
    old_shape = baseline_module(revision, 'vendor/dryer/src/dryer/shape.py', 'dryer')
    old_scan.jaccard = old_shape.jaccard
    rng = random.Random(42)
    entries = [Entry('python', f'{i}.py', 1, 10, 20,
                     frozenset(str(n) for n in rng.sample(range(500), rng.randrange(5, 250))))
               for i in range(500)]
    assert old_scan.find_duplicates(entries, .8) == find_duplicates(entries, .8)
    results = [compare('Dryer: 500 forms, threshold 0.8',
                       lambda: old_scan.find_duplicates(entries, .8),
                       lambda: find_duplicates(entries, .8), repeats)]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        files = []
        for i in range(100):
            path = root / f'source{i}.py'
            path.write_text(''.join(f'def calc{n}(a, b):\n    return a + b\n\n' for n in range(20)))
            files.append(path)
        bundle = Mock()
        bundle.percent_for.return_value = 100
        assert old_quality._crapper(root, files, bundle) == quality._crapper(root, files, bundle)
        results.append(compare('Crapper: 100 files, 2,000 functions',
                               lambda: old_quality._crapper(root, files, bundle),
                               lambda: quality._crapper(root, files, bundle), repeats))
    expected = [old_workspace.fingerprint(ROOT), old_workspace.fingerprint(ROOT, ['tests/'])]
    assert workspace.fingerprints(ROOT, [None, ['tests/']]) == expected
    results.append(compare('Source and test fingerprints: UB repository',
                           lambda: [old_workspace.fingerprint(ROOT), old_workspace.fingerprint(ROOT, ['tests/'])],
                           lambda: workspace.fingerprints(ROOT, [None, ['tests/']]), repeats))
    return {'baseline_commit': subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', revision], text=True).strip(),
            'repeats': repeats, 'results': results,
            'scope': 'Local synthetic workloads and repository reads. These are not end-to-end run times.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', default='HEAD')
    parser.add_argument('--repeats', type=int, default=5)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error('Use at least one repetition.')
    print(json.dumps(run(args.baseline, args.repeats), indent=2))
