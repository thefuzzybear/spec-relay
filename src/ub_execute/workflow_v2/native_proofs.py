"""Native Vitest proof evidence for workflow-v2 safeguards profile version 2."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256, string

NATIVE_PROOF_SCHEMA = 'workflow-v2-native-proof-evidence'
NATIVE_RULES = {'proof.native-case.v1', 'proof.native-coverage.v1', 'proof.red-green.v1', 'proof.independent-oracle.v1'}
MAX_ARTIFACT = 8 * 1024 * 1024
MAX_OUTPUT = 65536
NATIVE_EVIDENCE_FIELDS = {'schema', 'version', 'contract_id', 'requirement_id', 'test_id', 'case_id', 'phase', 'profile_revision', 'workflow_hash',
    'candidate_hash', 'candidate_hash_after', 'runtime_sha256', 'runtime_sha256_after', 'selection_pattern', 'test_source_sha256', 'test_source_sha256_after',
    'target_source_sha256', 'target_source_sha256_after', 'runner_check_id', 'runtime_pins', 'runtime_pins_after', 'runner_sha256', 'coverage_source_root',
    'environment_sha256', 'fixture_sha256', 'oracle_sha256', 'artifacts', 'case_status', 'test_count', 'target_hits', 'exit_code', 'timed_out',
    'output_truncated', 'duration_ns', 'isolated_challenge', 'challenged_target_source_sha256', 'status', 'classification', 'evidence_hash'}


def _literal_coverage_glob(path):
    """Escape literal route brackets for Vitest's coverage glob parser."""
    normalized_repo_path(path, 'Native coverage path')
    return path.replace('[', r'\[').replace(']', r'\]')


def _native_command_check_matches(check, native):
    """Bind command checks to the exact Vitest invocation and copied inputs."""
    report = check.get('report')
    valid_report = (report == {'format': 'exit-zero', 'minimum_tests': 0}
                    or isinstance(report, dict) and report.get('format') == 'vitest-json'
                    and type(report.get('minimum_tests')) is int and report['minimum_tests'] >= 1)
    return (check.get('kind') == 'command' and check.get('runner') == 'command'
            and check.get('cwd') == '.' and check.get('argv') == native.get('argv')
            and check.get('environment') == native.get('environment')
            and valid_report
            and isinstance(check.get('inputs'), list) and isinstance(native.get('inputs'), list)
            and set(native['inputs']) <= set(check['inputs']))


def _native_runtime_pins(native, root, invocation, executable, deadline=None):
    _check_dependency_deadline(deadline)
    _native_runtime_preflight(native, root, invocation, executable)
    _check_dependency_deadline(deadline)
    entry = Path(native['argv'][1])
    if not entry.is_absolute():
        entry = root / entry
    entry = entry.resolve()
    if not entry.is_file():
        raise WorkflowError('Vitest entry script is missing')
    provider = root / 'node_modules/@vitest/coverage-v8/package.json'
    if provider.is_symlink() or not provider.is_file():
        raise WorkflowError('Installed V8 coverage provider is missing or unsafe')
    package_dir = provider.parent
    _check_dependency_deadline(deadline)
    node_bytes = Path(executable).read_bytes()
    _check_dependency_deadline(deadline)
    vitest_bytes = entry.read_bytes()
    vitest_package_digest = _directory_digest((root / 'node_modules/vitest').resolve(), deadline)
    _check_dependency_deadline(deadline)
    provider_digest = _directory_digest(package_dir, deadline)
    _check_dependency_deadline(deadline)
    return {'node_path': str(invocation), 'node_sha256': sha256(node_bytes),
            'vitest_path': str(entry), 'vitest_sha256': sha256(vitest_bytes),
            'vitest_package_sha256': vitest_package_digest,
            'coverage_provider_path': str(package_dir.resolve()), 'coverage_provider_sha256': provider_digest}


def _directory_digest(package_dir, deadline=None):
    digest = hashlib.sha256()
    files, pending = [], [package_dir]
    _check_dependency_deadline(deadline)
    while pending:
        _check_dependency_deadline(deadline)
        current = pending.pop()
        try:
            entries = os.scandir(current)
        except OSError as exc:
            raise WorkflowError('Installed V8 coverage provider cannot be scanned') from exc
        with entries:
            for entry in entries:
                _check_dependency_deadline(deadline)
                path = Path(entry.path)
                if entry.is_symlink():
                    raise WorkflowError('Installed V8 coverage provider cannot contain symlinks')
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    files.append(path)
    _check_dependency_deadline(deadline)
    files.sort()
    for path in files:
        _check_dependency_deadline(deadline)
        if path.is_symlink():
            raise WorkflowError('Installed V8 coverage provider cannot contain symlinks')
        if path.is_file():
            digest.update(path.relative_to(package_dir).as_posix().encode('utf-8') + b'\0')
            digest.update(path.read_bytes() + b'\0')
            _check_dependency_deadline(deadline)
    return digest.hexdigest()


def _native_runtime_preflight(native, root, invocation, executable):
    entry = Path(native['argv'][1])
    if not entry.is_absolute():
        entry = root / entry
    entry = entry.resolve()
    dependencies = (root / 'node_modules').resolve()
    vitest_dir = (root / 'node_modules/vitest').resolve()
    if (dependencies not in vitest_dir.parents or entry != vitest_dir / 'vitest.mjs'
            or not entry.is_file() or entry.is_symlink()):
        raise WorkflowError('Vitest entry script must be the installed Vitest package entry')
    if not Path(executable).is_file() or not os.access(invocation, os.X_OK):
        raise WorkflowError('Node.js runtime is missing or not executable')
    provider = root / 'node_modules/@vitest/coverage-v8/package.json'
    if (provider.is_symlink() or not provider.is_file() or provider.parent.is_symlink()
            or not provider.parent.is_dir() or dependencies not in provider.resolve().parents):
        raise WorkflowError('Installed V8 coverage provider is missing or unsafe')
    def metadata(path, expected, label):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise WorkflowError(f'Installed {label} package metadata is missing or unsafe')
        try:
            value = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, ValueError) as exc:
            raise WorkflowError(f'Installed {label} package metadata is invalid') from exc
        if (not isinstance(value, dict) or value.get('name') != expected
                or not isinstance(value.get('version'), str) or not value['version'].strip()):
            raise WorkflowError(f'Installed {label} package metadata is invalid')
        return value
    vitest = metadata(vitest_dir / 'package.json', 'vitest', 'Vitest')
    coverage = metadata(provider, '@vitest/coverage-v8', 'V8 coverage provider')
    if coverage['version'] != vitest['version']:
        raise WorkflowError('Installed V8 coverage provider version does not match Vitest')
    coverage_entry = provider.parent / 'dist/index.js'
    if coverage_entry.is_symlink() or not coverage_entry.is_file():
        raise WorkflowError('Installed V8 coverage provider entry is missing or unsafe')


def _test_pattern(case_id):
    special = set(r'\^$.*+?()[]{}|')
    return '^' + ''.join(('\\' + char) if char in special else char for char in case_id) + '$'


def _is_assertion_failure(case):
    messages = case.get('failureMessages')
    if isinstance(messages, list) and any(re.match(r'^\s*AssertionError(?::|\s|$)', message) for message in messages if isinstance(message, str)):
        return True
    details = case.get('failureDetails')
    if isinstance(details, list):
        for detail in details:
            if isinstance(detail, dict) and (detail.get('name') == 'AssertionError' or detail.get('constructor') == 'AssertionError'):
                return True
    return False


def _safe_input_path(root, value, label):
    relative = normalized_repo_path(value, label)
    path = root / relative
    if path.is_symlink() or not (path.is_file() or path.is_dir()) or root not in path.resolve().parents:
        raise WorkflowError(f'{label} is missing or unsafe')
    if path.is_dir():
        for current, directories, files in os.walk(path, followlinks=False):
            for name in directories + files:
                child = Path(current) / name
                if child.is_symlink() or root not in child.resolve().parents:
                    raise WorkflowError(f'{label} contains an unsafe symlink')
    return relative


def validate_native_profile(profile, workflow_input, root):
    """Validate the additive native profile. Version 1 remains owned by proofs.py."""
    if profile is None:
        return None
    required = {'schema', 'version', 'profile_id', 'profile_revision', 'ruleset_sha256', 'proof_contracts', 'progress', 'standards_profiles'}
    if not isinstance(profile, dict) or set(profile) != required or profile.get('schema') != 'workflow-v2-safeguards-profile' or type(profile.get('version')) is not int or profile['version'] != 2:
        raise WorkflowError('Unsupported native safeguards profile')
    revision = dict(profile)
    claimed = revision.pop('profile_revision')
    if claimed != digest_json(revision):
        raise WorkflowError('Native safeguards profile revision does not match its content')
    if profile['ruleset_sha256'] != sha256(json.dumps(sorted(NATIVE_RULES), separators=(',', ':')).encode()):
        raise WorkflowError('Native safeguards proof rule set is unsupported')
    string(profile['profile_id'], 'Safeguards profile id')
    requirements = {item['id']: item for item in workflow_input['requirements']}
    tests = {item['id']: item for item in workflow_input['tests']}
    tasks = {item['id']: item for item in workflow_input['tasks']}
    checks = {item['id']: item for item in workflow_input['checks']}
    contracts, covered, python_contracts = set(), set(), []
    validated_inputs, preflighted_runners = set(), set()
    all_declared_inputs = {path for check in checks.values() for path in check['inputs']}
    for item in profile['proof_contracts'] if isinstance(profile['proof_contracts'], list) else []:
        common_fields = {'id', 'requirement_id', 'test_id', 'case_id', 'runner_check_id', 'target_paths', 'fixture', 'oracle', 'expected_behavior', 'calibration', 'challenge'}
        native_contract = isinstance(item, dict) and 'native_runner' in item
        fields = common_fields | ({'native_runner'} if native_contract else
                                  ({'colocated_binding'} if isinstance(item, dict) and 'colocated_binding' in item else set()))
        if not isinstance(item, dict) or set(item) != fields:
            raise WorkflowError('Native proof contract fields are invalid')
        string(item['id'], 'Native proof contract id')
        if item['id'] in contracts:
            raise WorkflowError('Native proof contract ids must be unique')
        contracts.add(item['id'])
        req, test_id = item['requirement_id'], item['test_id']
        string(req, 'Native proof requirement id')
        string(test_id, 'Native proof test id')
        string(item['runner_check_id'], 'Native proof runner check id')
        if req not in requirements or test_id not in tests or test_id not in requirements[req]['test_ids'] or req not in tests[test_id]['requirement_ids']:
            raise WorkflowError('Native proof requirement and test links are invalid')
        covered.add(req)
        string(item['case_id'], 'Vitest full test name')
        check = checks.get(item['runner_check_id'])
        if not native_contract:
            if check is None or check['kind'] != 'unittest' or check['runner'] != 'unittest':
                raise WorkflowError('Python proof must bind an existing unittest check')
            python_contracts.append(item)
            continue
        native = item['native_runner']
        if not isinstance(native, dict) or set(native) != {'kind', 'argv', 'environment', 'inputs'} or native['kind'] != 'vitest-json-v1':
            raise WorkflowError('Native runner fields are invalid')
        argv, env, inputs = native['argv'], native['environment'], native['inputs']
        if not isinstance(argv, list) or len(argv) < 4 or any(not isinstance(arg, str) or not arg or '\x00' in arg for arg in argv) or Path(argv[0]).name not in {'node', 'node.exe'}:
            raise WorkflowError('Native runner must use a direct Node.js command')
        reserved = ('--reporter', '--outputFile', '--coverage', '--testNamePattern', '--testName')
        if len(argv) < 4 or argv[2] != 'run' or any(arg in {'-t', '-r'} or arg.startswith(reserved) and arg != '--reporter=json' or arg.startswith('-t=') or arg.startswith('--passWithNoTests') for arg in argv):
            raise WorkflowError('Native runner must declare Vitest run without generated report flags')
        if not isinstance(env, dict) or any(not isinstance(k, str) or not isinstance(v, str) or '\x00' in k + v for k, v in env.items()):
            raise WorkflowError('Native runner environment is invalid')
        if any(word in key.lower() for key in env for word in ('secret', 'token', 'password', 'credential', 'api_key')):
            raise WorkflowError('Native runner cannot embed credentials')
        if not isinstance(item['target_paths'], list) or not item['target_paths'] or any(not isinstance(path, str) or not path for path in item['target_paths']):
            raise WorkflowError('Native proof target paths are invalid')
        if not isinstance(inputs, list) or not inputs or any(not isinstance(path, str) or not path for path in inputs):
            raise WorkflowError('Native runner input paths are invalid')
        if (check is None or not ((check['kind'] == 'unittest' and check['runner'] == 'unittest')
                                  or _native_command_check_matches(check, native))):
            raise WorkflowError('Native proof must bind a required unittest or exact Vitest command check')
        if test_id not in tests or tests[test_id]['path'] not in inputs or not set(inputs) <= all_declared_inputs:
            raise WorkflowError('Native runner inputs must bind declared workflow check inputs')
        input_covers = lambda target: any(source == target or Path(source).suffix == '' and source in Path(target).parents for source in inputs)
        if tests[test_id]['path'] not in argv or 'vitest' not in Path(argv[1]).as_posix().lower() or not all(input_covers(path) for path in item['target_paths']):
            raise WorkflowError('Native command must run Vitest on the bound test and target sources')
        for path in inputs:
            if path not in validated_inputs:
                _safe_input_path(root, path, 'Native runner input')
                validated_inputs.add(path)
        for path in item['target_paths']:
            if path not in validated_inputs:
                _safe_input_path(root, path, 'Native proof target')
                validated_inputs.add(path)
        runner_key = (item['runner_check_id'], tuple(argv), json.dumps(env, sort_keys=True, separators=(',', ':')))
        if runner_key not in preflighted_runners:
            invocation, executable, _effective_env = _identity(native, check, root)
            _native_runtime_preflight(native, root, invocation, executable)
            preflighted_runners.add(runner_key)
        owners = [set(t['scope']) for t in tasks.values() if req in t['requirement_ids']]
        owned = set.union(*owners) if owners else set()
        if any(path not in owned or not input_covers(path) or Path(path).suffix.lower() not in {'.ts', '.tsx'} for path in item['target_paths']):
            raise WorkflowError('Native proof targets must be owned TypeScript inputs')
        for key in ('fixture', 'oracle'):
            ref = item[key]
            if not isinstance(ref, dict) or set(ref) != {'path', 'sha256', 'independent_source'}:
                raise WorkflowError(f'Native proof {key} reference is invalid')
            fixture_path = root / normalized_repo_path(ref['path'], f'Native proof {key}')
            if fixture_path.is_symlink() or not fixture_path.is_file() or root not in fixture_path.resolve().parents:
                raise WorkflowError(f'Native proof {key} must be a regular safe file')
            actual = sha256(fixture_path.read_bytes())
            if actual != ref['sha256']:
                raise WorkflowError(f'Native proof {key} digest is stale')
            string(ref['independent_source'], f'Native proof {key} independent source')
        string(item['expected_behavior'], 'Native expected behavior')
        if not isinstance(item['calibration'], dict) or set(item['calibration']) != {'known_good', 'known_bad', 'stale'} or any(not isinstance(v, str) or not v.strip() for v in item['calibration'].values()):
            raise WorkflowError('Native proof calibration is invalid')
        challenge = item['challenge']
        if not isinstance(challenge, dict) or set(challenge) != {'id', 'path', 'before_sha256', 'before_text', 'after_text', 'assertion'} or not isinstance(challenge.get('path'), str) or challenge['path'] not in item['target_paths']:
            raise WorkflowError('Native challenge fields are invalid')
        for key in ('id', 'before_text', 'after_text', 'assertion'):
            string(challenge[key], f'Native challenge {key}')
        if challenge['before_text'] == challenge['after_text'] or challenge['before_sha256'] != sha256(challenge['before_text'].encode()):
            raise WorkflowError('Native challenge source digest is invalid')
    if not profile['proof_contracts'] or covered != set(requirements):
        raise WorkflowError('Every requirement needs a native proof contract')
    if python_contracts:
        from .proofs import _validate_python_contracts
        pinned_adapter_paths = set()
        for standard in profile['standards_profiles']:
            if not isinstance(standard, dict):
                continue
            for adapter in standard.get('check_adapters', []):
                if not isinstance(adapter, dict):
                    continue
                for item in adapter.get('adapter_files', []):
                    if isinstance(item, dict) and isinstance(item.get('path'), str):
                        pinned_adapter_paths.add(item['path'])
        _validate_python_contracts(workflow_input, root, python_contracts,
                                   pinned_adapter_paths=pinned_adapter_paths)
    if profile['progress'] != {'repeat_limit': 2, 'maximum_candidate_cycles': 5} or not isinstance(profile['standards_profiles'], list):
        raise WorkflowError('Native safeguards progress or standards fields are invalid')
    return profile


def _identity(native, check, root):
    from .checks import _resolve_executable
    base = dict(check)
    base['argv'] = native['argv']
    base['environment'] = native['environment']
    base['cwd'] = check['cwd']
    invocation, executable, env = _resolve_executable(base, root)
    return invocation, executable, env


def _copy_inputs(root, inputs, destination, timeout_seconds):
    deadline = time.monotonic() + timeout_seconds
    def copy_file(source, target):
        _check_dependency_deadline(deadline)
        result = shutil.copy2(source, target)
        _check_dependency_deadline(deadline)
        return result
    for relative in sorted(set(inputs)):
        _check_dependency_deadline(deadline)
        source = root / relative
        if source.is_dir():
            def ignore_with_deadline(_directory, names):
                _check_dependency_deadline(deadline)
                return [name for name in names if name in {'.git', '.state', '__pycache__', 'node_modules'}
                        or name.endswith('.pyc') or name.startswith('.env')]
            shutil.copytree(source, destination / relative, dirs_exist_ok=True, copy_function=copy_file,
                            ignore=ignore_with_deadline)
            _check_dependency_deadline(deadline)
        elif source.is_file():
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            copy_file(source, target)
            _check_dependency_deadline(deadline)
    dependencies = root / 'node_modules'
    if dependencies.is_dir():
        if (destination / 'node_modules').exists() or (destination / 'node_modules').is_symlink():
            raise WorkflowError('Native dependency snapshot path already exists')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WorkflowError('Native proof snapshot exceeded the runner timeout')
        _copy_dependency_tree(dependencies, destination / 'node_modules', remaining)


def _check_dependency_deadline(deadline):
    if deadline is not None and time.monotonic() >= deadline:
        raise WorkflowError('Dependency snapshot exceeded the native proof timeout')


def _validate_dependency_links(source, deadline):
    _check_dependency_deadline(deadline)
    root = Path(source).resolve()
    if not root.is_dir():
        raise WorkflowError('Installed dependency tree is missing')
    links = []
    pending = [root]
    while pending:
        _check_dependency_deadline(deadline)
        current = pending.pop()
        try:
            entries = os.scandir(current)
        except OSError as exc:
            raise WorkflowError('Cannot scan installed dependency tree') from exc
        with entries:
            for entry in entries:
                _check_dependency_deadline(deadline)
                path = Path(entry.path)
                if entry.is_symlink():
                    try:
                        target = path.resolve(strict=True)
                    except (OSError, RuntimeError) as exc:
                        raise WorkflowError('Installed dependency tree contains an invalid symlink') from exc
                    _check_dependency_deadline(deadline)
                    if target != root and root not in target.parents:
                        raise WorkflowError('Installed dependency tree contains an external symlink')
                    links.append((path.relative_to(root), target.relative_to(root)))
                elif entry.is_dir(follow_symlinks=False):
                    pending.append(path)
    _check_dependency_deadline(deadline)
    return root, links


def _copy_dependency_portably(source, destination, deadline):
    _check_dependency_deadline(deadline)
    destination.mkdir()
    try:
        entries = os.scandir(source)
    except OSError as exc:
        raise WorkflowError('Cannot scan installed dependency tree') from exc
    with entries:
        for entry in entries:
            _check_dependency_deadline(deadline)
            source_path, target_path = Path(entry.path), destination / entry.name
            if entry.is_symlink():
                try:
                    target_path.symlink_to(os.readlink(source_path), target_is_directory=source_path.is_dir())
                except OSError as exc:
                    raise WorkflowError('Cannot copy installed dependency symlink') from exc
            elif entry.is_dir(follow_symlinks=False):
                _copy_dependency_portably(source_path, target_path, deadline)
                _check_dependency_deadline(deadline)
                shutil.copystat(source_path, target_path, follow_symlinks=False)
            elif entry.is_file(follow_symlinks=False):
                _check_dependency_deadline(deadline)
                shutil.copy2(source_path, target_path)
                _check_dependency_deadline(deadline)
            _check_dependency_deadline(deadline)
    _check_dependency_deadline(deadline)


def _rewrite_dependency_links(destination, links, deadline):
    for relative_link, relative_target in links:
        _check_dependency_deadline(deadline)
        link = destination / relative_link
        target = destination / relative_target
        if link.is_symlink():
            link.unlink()
        _check_dependency_deadline(deadline)
        try:
            present = target.exists()
        except (OSError, RuntimeError) as exc:
            raise WorkflowError('Dependency snapshot symlink target is invalid') from exc
        if not present:
            raise WorkflowError('Dependency snapshot symlink target is missing')
        link.symlink_to(os.path.relpath(target, link.parent), target_is_directory=target.is_dir())
        _check_dependency_deadline(deadline)


def _copy_dependency_tree(source, destination, timeout_seconds):
    """Copy dependencies into the proof snapshot, with no live writable links."""
    deadline = time.monotonic() + timeout_seconds
    source_root, links = _validate_dependency_links(source, deadline)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise WorkflowError('Dependency snapshot exceeded the native proof timeout')
    destination.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == 'darwin':
        try:
            result = subprocess.run(['/bin/cp', '-cR', str(source_root), str(destination)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                                    timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            if destination.exists():
                shutil.rmtree(destination, ignore_errors=True)
            raise WorkflowError('Dependency snapshot exceeded the native proof timeout') from exc
        if result.returncode != 0 and destination.exists():
            shutil.rmtree(destination)
        if result.returncode != 0:
            try:
                _copy_dependency_portably(source_root, destination, deadline)
            except (OSError, shutil.Error, WorkflowError) as exc:
                if destination.exists():
                    shutil.rmtree(destination, ignore_errors=True)
                raise WorkflowError('Cannot create a private dependency snapshot') from exc
    else:
        try:
            _copy_dependency_portably(source_root, destination, deadline)
        except (OSError, shutil.Error, WorkflowError) as exc:
            if destination.exists():
                shutil.rmtree(destination, ignore_errors=True)
            raise WorkflowError('Cannot create a private dependency snapshot') from exc
    # Rewrite every package link to its matching path inside the private copy.
    _rewrite_dependency_links(destination, links, deadline)
    copied_root, _copied_links = _validate_dependency_links(destination, deadline)
    if copied_root != destination.resolve():
        raise WorkflowError('Dependency snapshot root is invalid')


def _parse_json_report(data, case_id, target_paths, coverage_data, run_root=None):
    try:
        report = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkflowError('Vitest JSON report is malformed') from exc
    if not isinstance(report, dict) or not isinstance(coverage_data, dict):
        raise WorkflowError('Vitest report or coverage data has an invalid shape')
    results = report.get('testResults')
    if not isinstance(results, list):
        raise WorkflowError('Vitest JSON test results have an invalid shape')
    matches = []
    for suite in results:
        if not isinstance(suite, dict) or not isinstance(suite.get('assertionResults'), list):
            raise WorkflowError('Vitest JSON suite results have an invalid shape')
        for test in suite['assertionResults']:
            if not isinstance(test, dict):
                raise WorkflowError('Vitest JSON test case has an invalid shape')
            if test.get('fullName') == case_id:
                matches.append(test)
    all_cases = [test for suite in results if isinstance(suite, dict) for test in suite.get('assertionResults', []) if isinstance(test, dict)] if isinstance(results, list) else []
    if len(matches) != 1 or not all_cases or any(test is not matches[0] and test.get('status') not in {'skipped', 'pending', 'todo'} for test in all_cases):
        raise WorkflowError('Vitest did not run exactly one named native case')
    if type(report.get('numTotalTests')) is not int or report['numTotalTests'] != len(all_cases):
        raise WorkflowError('Vitest JSON test count does not match its cases')
    counts = {'passed': 0, 'failed': 0, 'pending': 0}
    for test in all_cases:
        state = test.get('status')
        if state == 'passed': counts['passed'] += 1
        elif state == 'failed': counts['failed'] += 1
        elif state in {'skipped', 'pending', 'todo'}: counts['pending'] += 1
        else: raise WorkflowError('Vitest reported an unknown case status')
    if any(type(report.get(field)) is not int or report[field] != count for field, count in (
            ('numPassedTests', counts['passed']), ('numFailedTests', counts['failed']), ('numPendingTests', counts['pending']))):
        raise WorkflowError('Vitest JSON counts do not match native case results')
    case = matches[0]
    status = case.get('status')
    if status not in {'passed', 'failed'}:
        raise WorkflowError('Native case was skipped, pending, or invalid')
    if status == 'failed' and not _is_assertion_failure(case):
        raise WorkflowError('Native failure is not a classified assertion failure')
    target_hits = []
    for target in target_paths:
        if run_root is None:
            expected_path = Path(target).as_posix()
        else:
            expected_path = (Path(run_root) / target).resolve().as_posix()
        entry = coverage_data.get(expected_path) if isinstance(coverage_data, dict) else None
        if not isinstance(entry, dict):
            continue
        counts = [value for group in ('s', 'f', 'b') if isinstance(entry.get(group), dict)
                  for value in entry[group].values() if type(value) is int]
        if any(value > 0 for value in counts):
            target_hits.append(target)
    return status, matches[0], target_hits


def run_native_proof(workflow, contract_id, phase, repository_root='.'):
    """Run one Vitest case with JSON output and V8 coverage in a private snapshot."""
    return _run_native_proof(workflow, contract_id, phase, repository_root, None)


def run_native_proof_bound(workflow, contract_id, phase, repository_root='.', support_inputs=None):
    """Run one native proof with exact Git-bound read-only support files."""
    if support_inputs is None:
        raise WorkflowError('Bound native proofs need an explicit support file list.')
    if isinstance(workflow, dict) and 'frozen_source' in workflow:
        raise WorkflowError('A frozen workflow is a read-only evidence view.')
    return _run_native_proof(workflow, contract_id, phase, repository_root, support_inputs)


def _run_native_proof(workflow, contract_id, phase, repository_root, support_inputs):
    """Run a native proof, with optional exact support file bindings."""
    if 'frozen_source' in workflow:
        raise WorkflowError('A frozen workflow is a read-only evidence view.')
    if support_inputs is not None:
        from .native_support import validate_support_files
        support_binding = validate_support_files(workflow, repository_root, support_inputs)
    else:
        support_binding = None
    from .compile import validate_compiled_workflow
    from .checks import candidate_fingerprint, _hash_path, _runtime_digest
    root = validate_compiled_workflow(workflow)
    if Path(repository_root).resolve() != Path(root).resolve():
        raise WorkflowError('Native proof repository root does not match workflow')
    profile = workflow['input'].get('safeguards_profile')
    validate_native_profile(profile, workflow['input'], root)
    from .native_amendments import validate_effective_amendment_metadata
    amendment = validate_effective_amendment_metadata(workflow, root)
    if amendment is not None:
        if support_binding is None:
            raise WorkflowError('Amended native proofs require the reviewed support file set.')
        expected_support = {item['path']: item['sha256'] for item in amendment['support_inputs']}
        if support_binding['files'] != expected_support or support_binding['source_commit'] != amendment['source_commit']:
            from .native_support import verify_support_binding
            if (support_binding['files'] != expected_support or
                    not verify_support_binding(workflow, root, amendment['source_commit'], expected_support)):
                raise WorkflowError('Amended native proof support does not match its reviewed file set.')
    contract = next((c for c in profile['proof_contracts'] if c['id'] == contract_id), None)
    if contract is None or phase not in {'red', 'green', 'known-good', 'known-bad'}:
        raise WorkflowError('Unknown native proof contract or phase')
    if 'native_runner' not in contract:
        if support_binding is not None:
            raise WorkflowError('Bound support files require a native proof contract.')
        from .proofs import run_python_proof
        return run_python_proof(workflow, contract_id, phase, root)
    check = next(c for c in workflow['input']['checks'] if c['id'] == contract['runner_check_id'])
    native = contract['native_runner']
    started = time.monotonic_ns()
    deadline = started / 1_000_000_000 + check['timeout_seconds']
    invocation, executable, environment = _identity(native, check, root)
    pins_before = _native_runtime_pins(native, root, invocation, executable, deadline)
    before = candidate_fingerprint(workflow, root)
    runtime_before = digest_json(_runtime_digest(root))
    test_path = next(t['path'] for t in workflow['input']['tests'] if t['id'] == contract['test_id'])
    test_sha = _hash_path(root / test_path, root)
    target_hashes = {p: _hash_path(root / p, root) for p in contract['target_paths']}
    inputs = sorted(set(native['inputs']) | set(contract['target_paths']))
    artifact_dir = root / '.state/workflow-v2-native-proof'
    artifact_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if artifact_dir.is_symlink() or root not in artifact_dir.resolve().parents:
        raise WorkflowError('Native proof artifact directory is unsafe')
    artifact_dir.chmod(0o700)
    with tempfile.TemporaryDirectory(prefix='workflow-v2-native-') as temp:
        runroot = Path(temp)
        remaining = check['timeout_seconds'] - (time.monotonic_ns() - started) / 1_000_000_000
        if remaining <= 0:
            raise WorkflowError('Native proof snapshot exceeded the runner timeout')
        _copy_inputs(root, inputs, runroot, remaining)
        if support_binding is not None:
            for relative, data in support_binding['contents'].items():
                target = runroot / relative
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    raise WorkflowError('Native support path overlaps a copied proof input.')
                target.write_bytes(data)
                target.chmod(0o400)
        installed_root = (root / 'node_modules').resolve()
        installed_entry = Path(native['argv'][1])
        if not installed_entry.is_absolute():
            installed_entry = root / installed_entry
        installed_entry = installed_entry.resolve()
        try:
            copied_entry = runroot / 'node_modules' / installed_entry.relative_to(installed_root)
        except ValueError as exc:
            raise WorkflowError('Vitest entry script is outside the copied dependency tree') from exc
        copied_provider = runroot / 'node_modules/@vitest/coverage-v8'
        _check_dependency_deadline(deadline)
        copied_entry_digest = sha256(copied_entry.read_bytes()) if copied_entry.is_file() else None
        _check_dependency_deadline(deadline)
        copied_provider_digest = _directory_digest(copied_provider, deadline) if copied_provider.is_dir() else None
        if (copied_entry_digest != pins_before['vitest_sha256'] or
                copied_provider_digest != pins_before['coverage_provider_sha256']):
            raise WorkflowError('Private dependency snapshot does not match the pinned Vitest runtime')
        challenge_sha = None
        isolated = phase == 'known-bad'
        if isolated:
            challenge = contract['challenge']
            target = runroot / challenge['path']
            content = target.read_text(encoding='utf-8')
            if content.count(challenge['before_text']) != 1:
                raise WorkflowError('Native fault challenge does not match one source location')
            target.write_text(content.replace(challenge['before_text'], challenge['after_text'], 1), encoding='utf-8')
            challenge_sha = _hash_path(target)
        report_path, coverage_dir = runroot / 'native-report.json', runroot / 'native-coverage'
        pattern = _test_pattern(contract['case_id'])
        selected_argv = [arg for arg in native['argv'][2:] if arg != '--reporter=json']
        command = [str(invocation), str(copied_entry), *selected_argv, f'--testNamePattern={pattern}', '--reporter=json', f'--outputFile={report_path}', '--coverage', '--coverage.provider=v8', '--coverage.reporter=json', '--coverage.reportOnFailure=true', f'--coverage.reportsDirectory={coverage_dir}', *[f'--coverage.include={_literal_coverage_glob(p)}' for p in contract['target_paths']]]
        run_env = dict(environment)
        process = subprocess.Popen(command, cwd=runroot, env=run_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        captured = bytearray()
        overflow = False
        def drain():
            nonlocal overflow
            while True:
                chunk = process.stdout.read(8192)
                if not chunk:
                    return
                if len(captured) < MAX_OUTPUT:
                    captured.extend(chunk[:MAX_OUTPUT - len(captured)])
                if len(captured) >= MAX_OUTPUT:
                    overflow = True
        reader = threading.Thread(target=drain, daemon=True); reader.start()
        timed_out = False
        try:
            remaining = check['timeout_seconds'] - (time.monotonic_ns() - started) / 1_000_000_000
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, check['timeout_seconds'])
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            timed_out = True
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait()
        except BaseException:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait(); raise
        reader.join(timeout=2)
        if reader.is_alive():
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.stdout.close(); reader.join(timeout=2)
        process.stdout.close()
        duration = time.monotonic_ns() - started
        raw = report_path.read_bytes() if report_path.is_file() and not report_path.is_symlink() and report_path.stat().st_size <= MAX_ARTIFACT else b''
        coverage_file = coverage_dir / 'coverage-final.json'
        coverage_raw = coverage_file.read_bytes() if coverage_file.is_file() and not coverage_file.is_symlink() and coverage_file.stat().st_size <= MAX_ARTIFACT else b''
        try: coverage = json.loads(coverage_raw.decode()) if coverage_raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError): coverage = {}
        try:
            status, native_case, hits = _parse_json_report(raw, contract['case_id'], contract['target_paths'], coverage, runroot)
        except WorkflowError:
            status, native_case, hits = 'invalid', {}, []
        after = candidate_fingerprint(workflow, root)
        runtime_after = digest_json(_runtime_digest(root))
        try:
            pins_after = _native_runtime_pins(native, root, invocation, executable, deadline)
        except WorkflowError:
            pins_after = {}
            timed_out = True
        test_after = _hash_path(root / test_path, root)
        target_after = {p: _hash_path(root / p, root) for p in contract['target_paths']}
        if support_binding is not None:
            from .native_support import validate_support_files
            support_after = validate_support_files(workflow, root, list(support_binding['files']))
            copied_support_after = {}
            for relative in support_binding['files']:
                copied = runroot / relative
                copied_support_after[relative] = (sha256(copied.read_bytes())
                    if copied.is_file() and not copied.is_symlink() and copied.stat().st_size <= MAX_ARTIFACT else None)
        else:
            support_after = None
            copied_support_after = None
        stable = (before == after and test_sha == test_after and target_hashes == target_after and
                  (support_binding is None or support_binding['files'] == support_after['files'] and
                   support_binding['source_commit'] == support_after['source_commit'] and
                   copied_support_after == support_binding['files']))
        duration = time.monotonic_ns() - started
        timed_out = timed_out or duration > check['timeout_seconds'] * 1_000_000_000
        expect_red = phase in {'red', 'known-bad'}
        valid = (not timed_out and not overflow and stable and pins_before == pins_after and bool(hits) and status == ('failed' if expect_red else 'passed') and
                 process.returncode == (1 if expect_red else 0) and bool(raw) and bool(coverage_raw) and (not isolated or challenge_sha is not None))
        refs = {}
        for name, data in (('report', raw), ('coverage', coverage_raw)):
            if data:
                digest = sha256(data); path = artifact_dir / f'{digest}.{name}.json'
                path.write_bytes(data); path.chmod(0o600); refs[name] = {'path': str(path.relative_to(root)), 'sha256': digest}
        evidence = {'schema': NATIVE_PROOF_SCHEMA, 'version': 1, 'contract_id': contract_id, 'requirement_id': contract['requirement_id'], 'test_id': contract['test_id'], 'case_id': contract['case_id'], 'phase': phase,
            'profile_revision': profile['profile_revision'], 'workflow_hash': workflow['workflow_hash'], 'candidate_hash': before, 'candidate_hash_after': after,
            'runtime_sha256': runtime_before, 'runtime_sha256_after': runtime_after,
            'selection_pattern': pattern,
            'test_source_sha256': test_sha, 'test_source_sha256_after': test_after, 'target_source_sha256': digest_json(target_hashes), 'target_source_sha256_after': digest_json(target_after),
            'runner_check_id': check['id'], 'runtime_pins': pins_before, 'runtime_pins_after': pins_after, 'runner_sha256': digest_json({'check_id': check['id'], 'argv': native['argv'], 'node_path': str(invocation), 'node_sha256': _hash_path(executable), 'environment_sha256': digest_json(environment), 'runtime_pins': pins_before}),
            'coverage_source_root': str(runroot),
            'environment_sha256': digest_json(environment), 'fixture_sha256': contract['fixture']['sha256'], 'oracle_sha256': contract['oracle']['sha256'],
            'artifacts': refs, 'case_status': status, 'test_count': 1, 'target_hits': hits, 'exit_code': process.returncode, 'timed_out': timed_out, 'output_truncated': overflow,
            'duration_ns': duration, 'isolated_challenge': isolated, 'challenged_target_source_sha256': challenge_sha, 'status': 'passed' if valid else 'blocked',
            'classification': 'semantic_red' if status == 'failed' and hits else 'green' if status == 'passed' and hits else 'invalid_proof', 'evidence_hash': None}
        if support_binding is not None:
            evidence.update({'support_source_commit': support_binding['source_commit'],
                             'support_inputs': support_binding['files'],
                             'support_inputs_after': support_after['files']})
        evidence['evidence_hash'] = digest_json({k:v for k,v in evidence.items() if k != 'evidence_hash'})
        return evidence


def validate_native_proof_evidence(workflow, evidence, repository_root):
    """Validate current native artifacts and the exact four-phase proof set."""
    from .compile import validate_compiled_workflow
    from .checks import candidate_fingerprint, _hash_path, _runtime_digest
    root = validate_compiled_workflow(workflow)
    if Path(repository_root).resolve() != Path(root).resolve():
        raise WorkflowError('Native proof repository root does not match workflow')
    profile = workflow['input'].get('safeguards_profile')
    validate_native_profile(profile, workflow['input'], root)
    from .native_amendments import validate_effective_amendment_metadata
    amendment = validate_effective_amendment_metadata(workflow, root)
    if not isinstance(evidence, list): raise WorkflowError('Native proof evidence must be a list')
    blockers, classes = [], {}
    current = candidate_fingerprint(workflow, root)
    runner_pin_cache = {}
    python_contracts = [c for c in profile['proof_contracts'] if 'native_runner' not in c]
    if python_contracts:
        from .proofs import _validate_python_proof_evidence
        python_ids = {c['id'] for c in python_contracts}
        checked_python = _validate_python_proof_evidence(workflow, [item for item in evidence if isinstance(item, dict) and item.get('contract_id') in python_ids], root, python_contracts)
        blockers.extend(checked_python.get('blockers', []))
        classes.update(checked_python.get('classifications', {}))
    for contract in (c for c in profile['proof_contracts'] if 'native_runner' in c):
        rows = [e for e in evidence if isinstance(e, dict) and e.get('contract_id') == contract['id']]
        by_phase = {p:[e for e in rows if e.get('phase') == p] for p in ('red','green','known-good','known-bad')}
        if any(len(by_phase[p]) != 1 for p in by_phase):
            blockers.append(f"Native proof {contract['id']} needs one record for each required phase."); classes[contract['id']] = 'invalid-proof'; continue
        test_path = next(t['path'] for t in workflow['input']['tests'] if t['id'] == contract['test_id'])
        current_targets = {p: _hash_path(root / p, root) for p in contract['target_paths']}
        check = next(c for c in workflow['input']['checks'] if c['id'] == contract['runner_check_id'])
        native = contract['native_runner']
        invocation, executable, environment = _identity(native, check, root)
        runner_key = (contract['runner_check_id'], tuple(native['argv']), json.dumps(native['environment'], sort_keys=True, separators=(',', ':')))
        if runner_key not in runner_pin_cache:
            runner_pin_cache[runner_key] = _native_runtime_pins(native, root, invocation, executable)
        runtime_pins = runner_pin_cache[runner_key]
        expected_runner = digest_json({'check_id': check['id'], 'argv': native['argv'], 'node_path': str(invocation), 'node_sha256': _hash_path(executable), 'environment_sha256': digest_json(environment), 'runtime_pins': runtime_pins})
        phase_support_binding = None
        for phase, vals in by_phase.items():
            item = vals[0]
            expected_status = 'failed' if phase in {'red','known-bad'} else 'passed'
            claimed = dict(item); digest = claimed.pop('evidence_hash', None)
            support_fields = {'support_source_commit', 'support_inputs', 'support_inputs_after'}
            has_support = support_fields <= set(item)
            fields_valid = set(item) == NATIVE_EVIDENCE_FIELDS or has_support and set(item) == NATIVE_EVIDENCE_FIELDS | support_fields
            if amendment is not None:
                expected_support = {entry['path']: entry['sha256'] for entry in amendment['support_inputs']}
                from .native_amendments import verify_amended_support_binding
                fields_valid = fields_valid and has_support and item.get('support_inputs') == expected_support and item.get('support_inputs_after') == expected_support and verify_amended_support_binding(workflow, root, amendment, item.get('support_source_commit'), expected_support)
            support_good = True
            if has_support:
                from .native_support import verify_support_binding
                support_good = (item.get('support_inputs') == item.get('support_inputs_after') and
                                verify_support_binding(workflow, root, item.get('support_source_commit'), item.get('support_inputs')))
                current_binding = item.get('support_inputs')
                if phase_support_binding is None:
                    phase_support_binding = current_binding
                elif phase_support_binding != current_binding:
                    support_good = False
            good = (fields_valid and support_good and item.get('schema') == NATIVE_PROOF_SCHEMA and type(item.get('version')) is int and item.get('version') == 1 and digest == digest_json(claimed) and item.get('status') == 'passed' and item.get('phase') == phase and
                item.get('workflow_hash') == workflow['workflow_hash'] and item.get('profile_revision') == profile['profile_revision'] and item.get('candidate_hash') == item.get('candidate_hash_after') and
                item.get('runtime_sha256') == item.get('runtime_sha256_after') == digest_json(_runtime_digest(root)) and item.get('runtime_pins') == item.get('runtime_pins_after') == runtime_pins and
                item.get('test_source_sha256') == item.get('test_source_sha256_after') and item.get('test_source_sha256') == _hash_path(root/test_path, root) and
                item.get('requirement_id') == contract['requirement_id'] and item.get('test_id') == contract['test_id'] and item.get('case_id') == contract['case_id'] and
                item.get('runner_check_id') == contract['runner_check_id'] and item.get('runtime_pins') == runtime_pins and item.get('runner_sha256') == expected_runner and item.get('environment_sha256') == digest_json(environment) and item.get('fixture_sha256') == contract['fixture']['sha256'] and item.get('oracle_sha256') == contract['oracle']['sha256'] and
                item.get('selection_pattern') == _test_pattern(contract['case_id']) and
                isinstance(item.get('target_hits'), list) and bool(item['target_hits']) and all(isinstance(path, str) for path in item['target_hits']) and len(item['target_hits']) == len(set(item['target_hits'])) and set(item['target_hits']) <= set(contract['target_paths']) and
                type(item.get('test_count')) is int and item.get('test_count') == 1 and type(item.get('exit_code')) is int and item.get('exit_code') == (1 if phase in {'red','known-bad'} else 0) and item.get('timed_out') is False and item.get('output_truncated') is False and type(item.get('duration_ns')) is int and item['duration_ns'] > 0)
            coverage_root = item.get('coverage_source_root')
            temp_root = Path(tempfile.gettempdir()).resolve()
            if (not isinstance(coverage_root, str) or not Path(coverage_root).is_absolute() or
                    Path(coverage_root).name.startswith('workflow-v2-native-') is False or
                    temp_root not in Path(coverage_root).resolve().parents):
                good = False
            artifact_data = {}
            artifacts = item.get('artifacts')
            if not isinstance(artifacts, dict) or set(artifacts) != {'report', 'coverage'}:
                good = False
                artifacts = {}
            for name, artifact in artifacts.items():
                if name not in {'report','coverage'} or not isinstance(artifact, dict) or set(artifact) != {'path','sha256'}:
                    good = False; continue
                path = root / normalized_repo_path(artifact['path'], 'Native artifact')
                if (path.is_symlink() or not path.is_file() or root not in path.resolve().parents or
                        path.stat().st_size > MAX_ARTIFACT or not isinstance(artifact['sha256'], str) or len(artifact['sha256']) != 64 or sha256(path.read_bytes()) != artifact['sha256']):
                    good = False
                else:
                    artifact_data[name] = path.read_bytes()
            if set(artifact_data) != {'report', 'coverage'}:
                good = False
            else:
                try:
                    coverage = json.loads(artifact_data['coverage'].decode('utf-8'))
                    parsed_status, _case, parsed_hits = _parse_json_report(artifact_data['report'], contract['case_id'], contract['target_paths'], coverage, coverage_root)
                    good = good and parsed_status == expected_status and parsed_hits == item.get('target_hits')
                except (WorkflowError, UnicodeDecodeError, json.JSONDecodeError):
                    good = False
            good = good and item.get('case_status') == expected_status and item.get('classification') == ('semantic_red' if expected_status == 'failed' else 'green')
            good = good and item.get('exit_code') == (1 if expected_status == 'failed' else 0)
            if phase == 'known-bad': good = good and item.get('isolated_challenge') is True and bool(item.get('challenged_target_source_sha256'))
            else: good = good and item.get('isolated_challenge') is False and item.get('challenged_target_source_sha256') is None
            if phase in {'green','known-good','known-bad'}: good = good and item.get('candidate_hash') == current
            if phase in {'green','known-good','known-bad'}:
                good = good and item.get('target_source_sha256') == digest_json(current_targets) and item.get('target_source_sha256_after') == digest_json(current_targets)
            if not good:
                blockers.append(f'Native proof {contract["id"]} has invalid {phase} evidence.'); break
        red, green = by_phase['red'][0], by_phase['green'][0]
        if red.get('test_source_sha256') != green.get('test_source_sha256') or red.get('runner_sha256') != green.get('runner_sha256') or red.get('oracle_sha256') != green.get('oracle_sha256'):
            blockers.append(f'Native proof {contract["id"]} red and green bindings differ.')
        if any(item.get('support_inputs') != red.get('support_inputs') for item in rows):
            blockers.append(f'Native proof {contract["id"]} phases have different support file bindings.')
        classes[contract['id']] = 'behavioral-proof' if not any(contract['id'] in b for b in blockers) else 'invalid-proof'
    return {'schema':'workflow-v2-native-proof-check','version':1,'valid':not blockers,'semantics_require_independent_review':True,'classifications':classes,'blockers':blockers}
