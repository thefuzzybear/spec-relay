"""Native Vitest proof evidence for workflow-v2 safeguards profile version 2."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import threading
import time

from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256, string

NATIVE_PROOF_SCHEMA = 'workflow-v2-native-proof-evidence'
NATIVE_RULES = {'proof.native-case.v1', 'proof.native-coverage.v1', 'proof.red-green.v1', 'proof.independent-oracle.v1'}
MAX_ARTIFACT = 8 * 1024 * 1024
MAX_OUTPUT = 65536


def _file(root, value, label):
    relative = normalized_repo_path(value, label)
    path = root / relative
    if path.is_symlink() or not (path.is_file() or path.is_dir()) or root not in path.resolve().parents:
        raise WorkflowError(f'{label} is missing or unsafe')
    if path.is_dir():
        from .checks import _hash_path
        return relative, _hash_path(path, root)
    return relative, sha256(path.read_bytes())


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
    contracts, covered = set(), set()
    for item in profile['proof_contracts'] if isinstance(profile['proof_contracts'], list) else []:
        fields = {'id', 'requirement_id', 'test_id', 'case_id', 'runner_check_id', 'target_paths', 'fixture', 'oracle', 'expected_behavior', 'calibration', 'challenge', 'native_runner'}
        if not isinstance(item, dict) or set(item) != fields:
            raise WorkflowError('Native proof contract fields are invalid')
        string(item['id'], 'Native proof contract id')
        if item['id'] in contracts:
            raise WorkflowError('Native proof contract ids must be unique')
        contracts.add(item['id'])
        req, test_id = item['requirement_id'], item['test_id']
        if req not in requirements or test_id not in tests or test_id not in requirements[req]['test_ids'] or req not in tests[test_id]['requirement_ids']:
            raise WorkflowError('Native proof requirement and test links are invalid')
        covered.add(req)
        string(item['case_id'], 'Vitest full test name')
        check = checks.get(item['runner_check_id'])
        if check is None or check['kind'] != 'unittest' or check['runner'] != 'unittest':
            raise WorkflowError('Native proof must bind an existing required unittest check')
        native = item['native_runner']
        if not isinstance(native, dict) or set(native) != {'kind', 'argv', 'environment', 'inputs'} or native['kind'] != 'vitest-json-v1':
            raise WorkflowError('Native runner fields are invalid')
        argv, env, inputs = native['argv'], native['environment'], native['inputs']
        if not isinstance(argv, list) or len(argv) < 4 or any(not isinstance(arg, str) or not arg or '\x00' in arg for arg in argv) or Path(argv[0]).name not in {'node', 'node.exe'}:
            raise WorkflowError('Native runner must use a direct Node.js command')
        if 'run' not in argv[1:] or any(arg.startswith(('--reporter', '--outputFile', '--coverage.')) for arg in argv):
            raise WorkflowError('Native runner must declare Vitest run without generated report flags')
        if not isinstance(env, dict) or any(not isinstance(k, str) or not isinstance(v, str) or '\x00' in k + v for k, v in env.items()):
            raise WorkflowError('Native runner environment is invalid')
        if any(word in key.lower() for key in env for word in ('secret', 'token', 'password', 'credential', 'api_key')):
            raise WorkflowError('Native runner cannot embed credentials')
        if not isinstance(inputs, list) or not inputs or test_id not in tests or tests[test_id]['path'] not in inputs or not set(inputs) <= set(check['inputs']):
            raise WorkflowError('Native runner inputs must bind the declared test and check inputs')
        if tests[test_id]['path'] not in argv or 'vitest' not in Path(argv[1]).as_posix().lower() or not set(item['target_paths']) <= set(inputs):
            raise WorkflowError('Native command must run Vitest on the bound test and target sources')
        for path in inputs:
            _file(root, path, 'Native runner input')
        if not isinstance(item['target_paths'], list) or not item['target_paths']:
            raise WorkflowError('Native proof needs target paths')
        owners = [set(t['scope']) for t in tasks.values() if req in t['requirement_ids']]
        owned = set.union(*owners) if owners else set()
        if any(path not in owned or path not in inputs or Path(path).suffix.lower() not in {'.ts', '.tsx'} for path in item['target_paths']):
            raise WorkflowError('Native proof targets must be owned TypeScript inputs')
        for path in item['target_paths']:
            _file(root, path, 'Native proof target')
        for key in ('fixture', 'oracle'):
            ref = item[key]
            if not isinstance(ref, dict) or set(ref) != {'path', 'sha256', 'independent_source'}:
                raise WorkflowError(f'Native proof {key} reference is invalid')
            _, actual = _file(root, ref['path'], f'Native proof {key}')
            if actual != ref['sha256']:
                raise WorkflowError(f'Native proof {key} digest is stale')
            string(ref['independent_source'], f'Native proof {key} independent source')
        string(item['expected_behavior'], 'Native expected behavior')
        if not isinstance(item['calibration'], dict) or set(item['calibration']) != {'known_good', 'known_bad', 'stale'} or any(not isinstance(v, str) or not v.strip() for v in item['calibration'].values()):
            raise WorkflowError('Native proof calibration is invalid')
        challenge = item['challenge']
        if not isinstance(challenge, dict) or set(challenge) != {'id', 'path', 'before_sha256', 'before_text', 'after_text', 'assertion'} or challenge['path'] not in item['target_paths']:
            raise WorkflowError('Native challenge fields are invalid')
        for key in ('id', 'before_text', 'after_text', 'assertion'):
            string(challenge[key], f'Native challenge {key}')
        if challenge['before_text'] == challenge['after_text'] or challenge['before_sha256'] != sha256(challenge['before_text'].encode()):
            raise WorkflowError('Native challenge source digest is invalid')
    if not contracts or covered != set(requirements):
        raise WorkflowError('Every requirement needs a native proof contract')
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


def _copy_inputs(root, inputs, destination):
    for relative in sorted(set(inputs)):
        source = root / relative
        if source.is_dir():
            shutil.copytree(source, destination / relative, dirs_exist_ok=True, ignore=shutil.ignore_patterns('.git', '.state', '__pycache__', '*.pyc', 'node_modules', '.env*'))
        elif source.is_file():
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
    dependencies = root / 'node_modules'
    if dependencies.is_dir() and not (destination / 'node_modules').exists():
        (destination / 'node_modules').symlink_to(dependencies, target_is_directory=True)


def _parse_json_report(data, case_id, target_paths, coverage_data):
    try:
        report = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkflowError('Vitest JSON report is malformed') from exc
    results = report.get('testResults') if isinstance(report, dict) else None
    matches = []
    for suite in results if isinstance(results, list) else []:
        for test in suite.get('assertionResults', []) if isinstance(suite, dict) else []:
            if test.get('fullName') == case_id:
                matches.append(test)
    if len(matches) != 1 or report.get('numTotalTests') != 1 or report.get('numPendingTests', 0) != 0:
        raise WorkflowError('Vitest did not run exactly one named native case')
    case = matches[0]
    status = case.get('status')
    if status not in {'passed', 'failed'}:
        raise WorkflowError('Native case was skipped, pending, or invalid')
    messages = '\n'.join(str(x) for x in case.get('failureMessages', []))
    if status == 'failed' and 'AssertionError' not in messages and 'AssertionError' not in json.dumps(case):
        # Jest JSON often carries matcher failures without a named class. A populated assertion failure is still required.
        if not any(marker in messages for marker in ('AssertionError', 'AssertionError:', 'expected ', 'to be ', 'to equal', 'to strictly equal')):
            raise WorkflowError('Native failure is not a classified assertion failure')
    target_hits = []
    for target in target_paths:
        entry = next((v for k, v in coverage_data.items() if Path(k).as_posix().endswith(target)), None)
        if not isinstance(entry, dict):
            continue
        counts = [value for group in entry.values() if isinstance(group, dict) for value in group.values() if isinstance(value, int)]
        if any(value > 0 for value in counts):
            target_hits.append(target)
    return status, matches[0], target_hits


def run_native_proof(workflow, contract_id, phase, repository_root='.'):
    """Run one Vitest case with JSON output and V8 coverage in a private snapshot."""
    from .compile import validate_compiled_workflow
    from .checks import candidate_fingerprint, _hash_path, _runtime_digest
    root = validate_compiled_workflow(workflow)
    if Path(repository_root).resolve() != Path(root).resolve():
        raise WorkflowError('Native proof repository root does not match workflow')
    profile = workflow['input'].get('safeguards_profile')
    validate_native_profile(profile, workflow['input'], root)
    contract = next((c for c in profile['proof_contracts'] if c['id'] == contract_id), None)
    if contract is None or phase not in {'red', 'green', 'known-good', 'known-bad'}:
        raise WorkflowError('Unknown native proof contract or phase')
    check = next(c for c in workflow['input']['checks'] if c['id'] == contract['runner_check_id'])
    native = contract['native_runner']
    invocation, executable, environment = _identity(native, check, root)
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
        _copy_inputs(root, inputs, runroot)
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
        command = [str(invocation), *native['argv'][1:], '--reporter=json', f'--outputFile={report_path}', '--coverage', '--coverage.provider=v8', '--coverage.reporter=json', '--coverage.reportOnFailure=true', f'--coverage.reportsDirectory={coverage_dir}', *[f'--coverage.include={p}' for p in contract['target_paths']]]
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
        started = time.monotonic_ns()
        try:
            process.wait(timeout=check['timeout_seconds'])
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
            status, native_case, hits = _parse_json_report(raw, contract['case_id'], contract['target_paths'], coverage)
        except WorkflowError:
            status, native_case, hits = 'invalid', {}, []
        after = candidate_fingerprint(workflow, root)
        runtime_after = digest_json(_runtime_digest(root))
        test_after = _hash_path(root / test_path, root)
        target_after = {p: _hash_path(root / p, root) for p in contract['target_paths']}
        stable = before == after and test_sha == test_after and target_hashes == target_after
        expect_red = phase in {'red', 'known-bad'}
        valid = (not timed_out and not overflow and stable and bool(hits) and status == ('failed' if expect_red else 'passed') and
                 process.returncode == (1 if expect_red else 0) and bool(raw) and bool(coverage_raw) and (not isolated or challenge_sha is not None))
        refs = {}
        for name, data in (('report', raw), ('coverage', coverage_raw)):
            if data:
                digest = sha256(data); path = artifact_dir / f'{digest}.{name}.json'
                path.write_bytes(data); path.chmod(0o600); refs[name] = {'path': str(path.relative_to(root)), 'sha256': digest}
        evidence = {'schema': NATIVE_PROOF_SCHEMA, 'version': 1, 'contract_id': contract_id, 'requirement_id': contract['requirement_id'], 'test_id': contract['test_id'], 'case_id': contract['case_id'], 'phase': phase,
            'profile_revision': profile['profile_revision'], 'workflow_hash': workflow['workflow_hash'], 'candidate_hash': before, 'candidate_hash_after': after,
            'runtime_sha256': runtime_before, 'runtime_sha256_after': runtime_after,
            'test_source_sha256': test_sha, 'test_source_sha256_after': test_after, 'target_source_sha256': digest_json(target_hashes), 'target_source_sha256_after': digest_json(target_after),
            'runner_check_id': check['id'], 'runner_sha256': digest_json({'check_id': check['id'], 'argv': native['argv'], 'node_path': str(invocation), 'node_sha256': _hash_path(executable), 'environment_sha256': digest_json(environment)}),
            'environment_sha256': digest_json(environment), 'fixture_sha256': contract['fixture']['sha256'], 'oracle_sha256': contract['oracle']['sha256'],
            'artifacts': refs, 'case_status': status, 'test_count': 1, 'target_hits': hits, 'exit_code': process.returncode, 'timed_out': timed_out, 'output_truncated': overflow,
            'duration_ns': duration, 'isolated_challenge': isolated, 'challenged_target_source_sha256': challenge_sha, 'status': 'passed' if valid else 'blocked',
            'classification': 'semantic_red' if status == 'failed' and hits else 'green' if status == 'passed' and hits else 'invalid_proof', 'evidence_hash': None}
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
    if not isinstance(evidence, list): raise WorkflowError('Native proof evidence must be a list')
    blockers, classes = [], {}
    current = candidate_fingerprint(workflow, root)
    for contract in profile['proof_contracts']:
        rows = [e for e in evidence if isinstance(e, dict) and e.get('contract_id') == contract['id']]
        by_phase = {p:[e for e in rows if e.get('phase') == p] for p in ('red','green','known-good','known-bad')}
        if any(len(by_phase[p]) != 1 for p in by_phase):
            blockers.append(f"Native proof {contract['id']} needs one record for each required phase."); classes[contract['id']] = 'invalid-proof'; continue
        test_path = next(t['path'] for t in workflow['input']['tests'] if t['id'] == contract['test_id'])
        current_targets = {p: _hash_path(root / p, root) for p in contract['target_paths']}
        check = next(c for c in workflow['input']['checks'] if c['id'] == contract['runner_check_id'])
        native = contract['native_runner']
        invocation, executable, environment = _identity(native, check, root)
        expected_runner = digest_json({'check_id': check['id'], 'argv': native['argv'], 'node_path': str(invocation), 'node_sha256': _hash_path(executable), 'environment_sha256': digest_json(environment)})
        for phase, vals in by_phase.items():
            item = vals[0]
            expected_status = 'failed' if phase in {'red','known-bad'} else 'passed'
            claimed = dict(item); digest = claimed.pop('evidence_hash', None)
            good = (item.get('schema') == NATIVE_PROOF_SCHEMA and item.get('version') == 1 and digest == digest_json(claimed) and item.get('status') == 'passed' and
                item.get('workflow_hash') == workflow['workflow_hash'] and item.get('profile_revision') == profile['profile_revision'] and item.get('candidate_hash') == item.get('candidate_hash_after') and
                item.get('runtime_sha256') == item.get('runtime_sha256_after') == digest_json(_runtime_digest(root)) and
                item.get('test_source_sha256') == item.get('test_source_sha256_after') and item.get('test_source_sha256') == _hash_path(root/test_path, root) and
                item.get('runner_check_id') == contract['runner_check_id'] and item.get('runner_sha256') == expected_runner and item.get('environment_sha256') == digest_json(environment) and item.get('fixture_sha256') == contract['fixture']['sha256'] and item.get('oracle_sha256') == contract['oracle']['sha256'] and
                item.get('target_hits') and item.get('test_count') == 1 and item.get('timed_out') is False and item.get('output_truncated') is False)
            artifact_data = {}
            for name, artifact in item.get('artifacts', {}).items():
                if name not in {'report','coverage'} or not isinstance(artifact, dict) or set(artifact) != {'path','sha256'}:
                    good = False; continue
                path = root / normalized_repo_path(artifact['path'], 'Native artifact')
                if path.is_symlink() or not path.is_file() or root not in path.resolve().parents or sha256(path.read_bytes()) != artifact['sha256']:
                    good = False
                else:
                    artifact_data[name] = path.read_bytes()
            if set(artifact_data) != {'report', 'coverage'}:
                good = False
            else:
                try:
                    coverage = json.loads(artifact_data['coverage'].decode('utf-8'))
                    parsed_status, _case, parsed_hits = _parse_json_report(artifact_data['report'], contract['case_id'], contract['target_paths'], coverage)
                    good = good and parsed_status == expected_status and parsed_hits == item.get('target_hits')
                except (WorkflowError, UnicodeDecodeError, json.JSONDecodeError):
                    good = False
            good = good and item.get('case_status') == expected_status and item.get('classification') == ('semantic_red' if expected_status == 'failed' else 'green')
            if phase == 'known-bad': good = good and item.get('isolated_challenge') is True and bool(item.get('challenged_target_source_sha256'))
            if phase in {'green','known-good','known-bad'}: good = good and item.get('candidate_hash') == current
            if phase in {'green','known-good','known-bad'}:
                good = good and item.get('target_source_sha256') == digest_json(current_targets) and item.get('target_source_sha256_after') == digest_json(current_targets)
            if not good:
                blockers.append(f'Native proof {contract["id"]} has invalid {phase} evidence.'); break
        red, green = by_phase['red'][0], by_phase['green'][0]
        if red.get('test_source_sha256') != green.get('test_source_sha256') or red.get('runner_sha256') != green.get('runner_sha256') or red.get('oracle_sha256') != green.get('oracle_sha256'):
            blockers.append(f'Native proof {contract["id"]} red and green bindings differ.')
        classes[contract['id']] = 'behavioral-proof' if not any(contract['id'] in b for b in blockers) else 'invalid-proof'
    return {'schema':'workflow-v2-native-proof-check','version':1,'valid':not blockers,'semantics_require_independent_review':True,'classifications':classes,'blockers':blockers}
