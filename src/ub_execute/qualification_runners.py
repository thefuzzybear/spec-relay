"""Generate bounded test invocations and derive evidence from runner summaries."""

import hashlib
import json
from pathlib import Path
import re

from .contracts import _checks, names, need
from .workspace import git, inside


def definition(tree, case, config):
    need(isinstance(config, dict), 'Provide a registered qualification runner configuration.')
    need(re.fullmatch(r'[A-Za-z0-9_-]+', case), 'The qualification runner requires a simple case ID.')
    runner = config.get('runner')
    if runner == 'unittest':
        argv, path = _unittest(case, config)
    elif runner == 'cargo_test':
        argv, path = _cargo(case, config)
        _cargo_manifest(tree, case, config['package'], path)
    else:
        raise ValueError('Use a supported unittest or cargo_test qualification runner.')
    need(inside(tree, path).is_file(), 'The registered case test source is missing.')
    git(tree, 'ls-files', '--error-unmatch', '--', path)
    check = dict(argv=argv, kind='command', timeout_seconds=config.get('timeout_seconds', 300), qualification_runner=runner)
    if 'environment_dependencies' in config:
        check['environment_dependencies'] = config['environment_dependencies']
    _checks({'case': check})
    return check


def _unittest(case, config):
    allowed = {'runner', 'test_path', 'timeout_seconds', 'environment_dependencies'}
    need(set(config) <= allowed, 'The unittest qualification configuration has unknown fields.')
    path = config.get('test_path', '')
    need(Path(path).name == f'test_{case}.py', 'The unittest path must identify its registered case.')
    return ['{python}', '-m', 'ub_execute.qualification_unittest', '--test-file', path], path


def _cargo(case, config):
    allowed = {'runner', 'package', 'features', 'timeout_seconds', 'environment_dependencies'}
    need(set(config) <= allowed, 'The Cargo qualification configuration has unknown fields.')
    package = config.get('package', '')
    need(isinstance(package, str) and re.fullmatch(r'[A-Za-z0-9_-]+', package), 'Provide the registered Cargo package.')
    features = config.get('features', [])
    names(features, 'Cargo features', empty=True)
    need(all(re.fullmatch(r'[A-Za-z0-9_-]+', item) for item in features), 'Use explicit Cargo feature names.')
    argv = ['cargo', 'test', '--offline', '--locked', '--no-default-features', '-p', package]
    if features:
        argv.extend(['--features', ','.join(features)])
    return [*argv, '--test', case, '--', '--test-threads=1'], f'tests/{case}.rs'


def _cargo_manifest(tree, case, package, path):
    import tomllib
    manifest = tomllib.loads(inside(tree, 'Cargo.toml').read_text())
    need(manifest.get('package', {}).get('name') == package, 'The qualification package must match the committed Cargo manifest.')
    targets = [item for item in manifest.get('test', []) if item.get('name') == case]
    if targets:
        need(len(targets) == 1 and targets[0].get('harness', True) is True
             and targets[0].get('path', path) == path, 'The qualification case requires its exact standard Cargo test harness.')
    else:
        need(manifest.get('package', {}).get('autotests', True) is True, 'The Cargo qualification target is not registered.')


def result(job):
    if 'qualification_case' not in job or job['status'] not in {'passed', 'failed'}:
        return
    try:
        output, error = _logs(job)
        counts = _counts(job['check']['qualification_runner'], output, error)
        status = _status(job, counts)
        command = json.dumps(job['check']['argv'], separators=(',', ':')).encode()
        report = dict(version=1, tool='qualification', case=job['qualification_case'], status=status,
                      executed=True, tests=counts, qualification_status='not_qualified',
                      command_digest=hashlib.sha256(command).hexdigest(),
                      stdout_digest=hashlib.sha256(output.encode()).hexdigest(),
                      stderr_digest=hashlib.sha256(error.encode()).hexdigest(),
                      source_fingerprint=job['fingerprint'], runner_fingerprint=job['runner_fingerprint'],
                      command_pid=job.get('command_pid'), exit_code=job['exit_code'])
        job.update(report=report, status=status)
    except (OSError, ValueError, TypeError, KeyError):
        job.update(status='error', error='The registered test runner produced no valid bounded qualification summary.')


def _logs(job):
    values = []
    for name in ('stdout.log', 'stderr.log'):
        path = Path(job['directory']) / name
        need(path.stat().st_size <= 1024 * 1024, 'Qualification logs exceed one MiB.')
        values.append(path.read_text())
    return values


def _counts(runner, output, error):
    if runner == 'cargo_test':
        matches = re.findall(r'^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out', output, re.M)
        need(bool(matches), 'The Cargo test summary is missing.')
        passed, failed, ignored, measured, filtered = map(int, matches[-1])
        return dict(passed=passed, failed=failed, skipped=ignored+measured+filtered)
    need(runner == 'unittest', 'Unknown qualification test runner.')
    matches = re.findall(r'^Ran (\d+) tests? in ', error, re.M)
    need(bool(matches), 'The unittest execution summary is missing.')
    endings = re.findall(r'^(OK|FAILED)(?: \(([^\n]*)\))?$', error, re.M)
    need(bool(endings), 'The unittest result is missing.')
    kind, details = endings[-1]
    counters = dict(re.findall(r'(expected failures|unexpected successes|skipped|failures|errors)=(\d+)', details))
    skipped = sum(int(counters.get(key, 0)) for key in ('skipped', 'expected failures', 'unexpected successes'))
    failed = 0 if kind == 'OK' else max(1, sum(int(counters.get(key, 0)) for key in ('failures', 'errors')))
    return dict(passed=max(0, int(matches[-1])-skipped-failed), failed=failed, skipped=skipped)


def _status(job, counts):
    if job['exit_code'] != 0 or counts['failed']:
        return 'failed'
    if counts['skipped'] or counts['passed'] <= 0:
        return 'unsupported'
    return 'passed'
