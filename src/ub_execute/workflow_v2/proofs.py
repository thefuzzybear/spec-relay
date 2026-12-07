"""Requirement-linked unittest proof records for workflow v2."""
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import tempfile
import threading

from .colocated_proofs import archive_source, archived_red_build_id, binding_snapshot, phase_binding, source_file_hash, validate_phase_binding
from .checks import _hash_path, _resolve_executable, candidate_fingerprint
from .compile import validate_compiled_workflow
from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256, string


PROOF_SCHEMA = 'workflow-v2-proof-evidence'
PROOF_RULES = {'proof.named-case.v1', 'proof.target-trace.v1', 'proof.red-green.v1', 'proof.independent-oracle.v1'}
MAX_RUNNER_OUTPUT = 65536


def _supported_unittest_command(argv):
    if not isinstance(argv, list) or not argv or not Path(argv[0]).name.lower().startswith('python'):
        return False
    index = 1
    while index < len(argv):
        argument = argv[index]
        if argument in {'-X', '-W'}:
            index += 2
            continue
        if argument.startswith(('-X', '-W')) or argument in {'-B', '-b', '-O', '-OO', '-u', '-q'}:
            index += 1
            continue
        if argument in {'-E', '-I', '-S', '-c'}:
            return False
        break
    return index + 1 < len(argv) and argv[index] == '-m' and argv[index + 1] == 'unittest'


def _file_digest(root, value, label):
    path = normalized_repo_path(value, label)
    target = root / path
    resolved = target.resolve()
    if target.is_symlink() or root not in resolved.parents or not resolved.is_file():
        raise WorkflowError(f"{label} is missing or unsafe")
    return path, sha256(resolved.read_bytes())


def validate_profile(profile, workflow_input, root, *, pinned_adapter_paths=()):
    """Validate requirement links and immutable proof source bindings."""
    if profile is None:
        return None
    required = {'schema', 'version', 'profile_id', 'profile_revision', 'ruleset_sha256', 'proof_contracts', 'progress', 'standards_profiles'}
    if not isinstance(profile, dict) or set(profile) != required:
        raise WorkflowError("Safeguards profile fields are invalid")
    if profile.get('schema') != 'workflow-v2-safeguards-profile' or type(profile.get('version')) is not int or profile['version'] != 1:
        raise WorkflowError("Unsupported safeguards profile")
    string(profile['profile_id'], 'Safeguards profile id')
    string(profile['profile_revision'], 'Safeguards profile revision')
    revision_source = dict(profile)
    claimed_revision = revision_source.pop('profile_revision')
    if claimed_revision != digest_json(revision_source):
        raise WorkflowError("Safeguards profile revision does not match its content")
    if profile['ruleset_sha256'] != sha256(json.dumps(sorted(PROOF_RULES), separators=(',', ':')).encode()):
        raise WorkflowError("Safeguards proof rule set is unsupported")
    if not isinstance(profile['proof_contracts'], list) or not profile['proof_contracts']:
        raise WorkflowError("Safeguards profile needs requirement-linked proof contracts")
    requirements = {item['id']: item for item in workflow_input['requirements']}
    tests = {item['id']: item for item in workflow_input['tests']}
    checks = {item['id']: item for item in workflow_input['checks']}
    ids = set()
    covered_requirements = set()
    for contract in profile['proof_contracts']:
        fields = {'id', 'requirement_id', 'test_id', 'case_id', 'runner_check_id', 'target_paths', 'fixture', 'oracle',
                  'expected_behavior', 'calibration', 'challenge'}
        if not isinstance(contract, dict) or set(contract) not in (fields, fields | {'colocated_binding'}):
            raise WorkflowError("Proof contract fields are invalid")
        string(contract['id'], 'Proof contract id')
        if contract['id'] in ids:
            raise WorkflowError("Proof contract ids must be unique")
        ids.add(contract['id'])
        requirement_id, test_id = contract['requirement_id'], contract['test_id']
        if requirement_id not in requirements or test_id not in tests:
            raise WorkflowError("Proof contract references an unknown requirement or test")
        if test_id not in requirements[requirement_id]['test_ids'] or requirement_id not in tests[test_id]['requirement_ids']:
            raise WorkflowError("Proof contract requirement and test links are not reciprocal")
        covered_requirements.add(requirement_id)
        string(contract['case_id'], 'Python unittest case id')
        check = checks.get(contract['runner_check_id'])
        if not check or check['kind'] != 'unittest' or check['runner'] != 'unittest':
            raise WorkflowError("Proof contract must name a current unittest runner")
        if not _supported_unittest_command(check['argv']):
            raise WorkflowError("Proof contract runner must use the declared Python unittest command")
        if tests[test_id]['path'] not in check['inputs']:
            raise WorkflowError("Proof runner does not include the linked test source")
        _file_digest(root, tests[test_id]['path'], 'Proof test source')
        if not isinstance(contract['target_paths'], list) or not contract['target_paths']:
            raise WorkflowError("Proof contract needs target source paths")
        task_scopes = [set(task['scope']) for task in workflow_input['tasks'] if requirement_id in task['requirement_ids']]
        owned = set.union(*task_scopes) if task_scopes else set()
        if any(path not in owned or path not in check['inputs'] for path in contract['target_paths']):
            raise WorkflowError("Proof target paths must be owned and included by the declared runner")
        for path in contract['target_paths']:
            _file_digest(root, path, 'Proof target source')
        for key in ('fixture', 'oracle'):
            reference = contract[key]
            if not isinstance(reference, dict) or set(reference) != {'path', 'sha256', 'independent_source'}:
                raise WorkflowError(f"Proof {key} reference fields are invalid")
            path, actual = _file_digest(root, reference['path'], f"Proof {key}")
            if reference['sha256'] != actual:
                raise WorkflowError(f"Proof {key} digest is stale")
            string(reference['independent_source'], f"Proof {key} independent source")
        string(contract['expected_behavior'], 'Expected behavior')
        if not isinstance(contract['calibration'], dict) or set(contract['calibration']) != {'known_good', 'known_bad', 'stale'}:
            raise WorkflowError("Proof calibration must name known-good, known-bad, and stale fixtures")
        if any(not isinstance(value, str) or not value.strip() for value in contract['calibration'].values()):
            raise WorkflowError("Proof calibration fixture ids must be non-empty strings")
        challenge = contract['challenge']
        if not isinstance(challenge, dict) or set(challenge) != {'id', 'path', 'before_sha256', 'before_text', 'after_text', 'assertion'}:
            raise WorkflowError("Proof fault challenge fields are invalid")
        challenge_path = normalized_repo_path(challenge['path'], 'Proof challenge target')
        if challenge_path not in contract['target_paths']:
            raise WorkflowError("Proof challenge must bind one declared target source")
        for field in ('id', 'before_text', 'after_text', 'assertion'):
            string(challenge[field], f"Proof challenge {field}")
        if challenge['before_sha256'] != sha256(challenge['before_text'].encode('utf-8')):
            raise WorkflowError("Proof challenge must bind its exact source pattern")
        check['environment']
        binding_snapshot(contract, tests[test_id]['path'], check, root)
        if ('colocated_binding' in contract and tests[test_id]['path'] in pinned_adapter_paths and
                contract['colocated_binding'].get('red_source_snapshot') is None):
            raise WorkflowError('A co-located adapter proof needs an archived red source snapshot')
    if covered_requirements != set(requirements):
        raise WorkflowError("Every declared requirement must have a linked proof contract")
    progress = profile['progress']
    if not isinstance(progress, dict) or set(progress) != {'repeat_limit', 'maximum_candidate_cycles'}:
        raise WorkflowError("Safeguards progress policy fields are invalid")
    if type(progress['repeat_limit']) is not int or progress['repeat_limit'] != 2 or type(progress['maximum_candidate_cycles']) is not int or progress['maximum_candidate_cycles'] != 5:
        raise WorkflowError("Safeguards progress policy exceeds the fixed limits")
    return profile


def _validate_python_contracts(workflow_input, root, contracts, *, pinned_adapter_paths=()):
    """Validate Python contracts from a mixed native profile with v1 rules."""
    if not contracts:
        return None
    if not isinstance(contracts, list) or any(not isinstance(item, dict) or 'native_runner' in item for item in contracts):
        raise WorkflowError("Python proof contract subset is invalid")
    requirement_ids = {item.get('requirement_id') for item in contracts}
    requirements = [item for item in workflow_input['requirements'] if item['id'] in requirement_ids]
    if len(requirements) != len(requirement_ids):
        raise WorkflowError("Python proof contract references an unknown requirement")
    profile = {
        'schema': 'workflow-v2-safeguards-profile', 'version': 1,
        'profile_id': 'native-python-contract-subset', 'profile_revision': '',
        'ruleset_sha256': sha256(json.dumps(sorted(PROOF_RULES), separators=(',', ':')).encode()),
        'proof_contracts': contracts,
        'progress': {'repeat_limit': 2, 'maximum_candidate_cycles': 5},
        'standards_profiles': [],
    }
    profile['profile_revision'] = digest_json({key: value for key, value in profile.items() if key != 'profile_revision'})
    subset_input = dict(workflow_input)
    subset_input['requirements'] = requirements
    return validate_profile(profile, subset_input, root, pinned_adapter_paths=pinned_adapter_paths)


_SITECUSTOMIZE = r'''import atexit, json, os, sys, traceback, unittest
case_id = os.environ['WORKFLOW_V2_CASE_ID']
restricted_root = os.environ.get('WORKFLOW_V2_RESTRICTED_INPUT_ROOT')
policy_violations = []
if restricted_root:
    import os.path
    from pathlib import Path
    root = os.path.realpath(restricted_root)
    allowed_roots = ([root, os.path.realpath(os.path.dirname(__file__)),
                      os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)] +
                     [os.path.realpath(path) for path in json.loads(os.environ.get('WORKFLOW_V2_RUNTIME_ROOTS', '[]'))])
    read_only = {os.path.realpath(item if os.path.isabs(item) else os.path.join(root, item))
                 for item in json.loads(os.environ.get('WORKFLOW_V2_READ_ONLY_PATHS', '[]'))}
    def inside(path):
        try:
            value = os.path.realpath(os.fsdecode(path))
            return any(value == base or value.startswith(base + os.sep) for base in allowed_roots)
        except (TypeError, ValueError):
            return False
    def is_read_only(path):
        value = os.path.realpath(os.fsdecode(path))
        return value in read_only
    def inside_run_root(path):
        try:
            value = os.path.realpath(os.fsdecode(path))
            return value == root or value.startswith(root + os.sep)
        except (TypeError, ValueError):
            return False
    def deny(category, message):
        policy_violations.append(category)
        raise PermissionError(message)
    def restricted_audit(event, args):
        if event == 'open':
            path = args[0]
            mode = args[1] if len(args) > 1 else None
            flags = args[2] if len(args) > 2 else 0
            writing = isinstance(mode, str) and any(flag in mode for flag in 'wax+')
            writing = writing or isinstance(flags, int) and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if isinstance(path, int) or not inside(path):
                deny('filesystem_outside_private_root', 'Co-located proof access is outside its private input root')
            if writing and not inside_run_root(path):
                deny('write_outside_private_run_root', 'Co-located proof output must stay in its private run root')
            if writing and is_read_only(path):
                deny('write_to_bound_input', 'Co-located proof cannot modify a bound input')
        elif event == 'os.symlink':
            deny('symlink_creation', 'Co-located proof cannot create symlinks')
        elif event == 'os.link':
            deny('hardlink_creation', 'Co-located proof cannot create hard links')
        elif event in {'os.mkdir', 'os.remove', 'os.rmdir', 'os.chmod', 'os.chown', 'os.truncate'}:
            if not args or not inside_run_root(args[0]):
                deny('write_outside_private_run_root', 'Co-located proof output must stay in its private run root')
            if event != 'os.mkdir' and is_read_only(args[0]):
                deny('write_to_bound_input', 'Co-located proof cannot modify a bound input')
        elif event in {'os.rename', 'os.replace'}:
            if len(args) < 2 or not inside_run_root(args[0]) or not inside_run_root(args[1]):
                deny('write_outside_private_run_root', 'Co-located proof output must stay in its private run root')
            if is_read_only(args[0]) or is_read_only(args[1]):
                deny('write_to_bound_input', 'Co-located proof cannot modify a bound input')
        elif event.startswith('socket.') or event in {'subprocess.Popen', 'os.system', 'os.exec', 'os.spawn', 'os.putenv', 'os.unsetenv'}:
            deny('process_network_or_environment_mutation', 'Co-located proof cannot use process, network, or environment mutation APIs')
    original_path_stat, original_path_exists = Path.stat, Path.exists
    def checked_path_stat(path, *args, **kwargs):
        if not inside(path):
            deny('metadata_outside_private_root', 'Co-located proof cannot inspect metadata outside its private root')
        return original_path_stat(path, *args, **kwargs)
    def checked_path_exists(path, *args, **kwargs):
        if not inside(path):
            deny('metadata_outside_private_root', 'Co-located proof cannot inspect metadata outside its private root')
        return original_path_exists(path, *args, **kwargs)
    Path.stat, Path.exists = checked_path_stat, checked_path_exists
    def checked_path_type(method):
        def checked(path, *args, **kwargs):
            if not inside(path):
                deny('metadata_outside_private_root', 'Co-located proof cannot inspect metadata outside its private root')
            return method(path, *args, **kwargs)
        return checked
    for method_name in ('is_file', 'is_dir', 'is_symlink'):
        setattr(Path, method_name, checked_path_type(getattr(Path, method_name)))
    for method_name in ('exists', 'lexists', 'isfile', 'isdir'):
        method = getattr(os.path, method_name, None)
        if method is not None:
            setattr(os.path, method_name, checked_path_type(method))
    sys.addaudithook(restricted_audit)
targets = {os.path.realpath(item) for item in json.loads(os.environ['WORKFLOW_V2_TARGETS'])}
selected_spans = json.loads(os.environ.get('WORKFLOW_V2_TARGET_SPANS', 'null'))
def is_target(filename, line, name=None):
    if os.path.realpath(filename) not in targets:
        return False
    if selected_spans is None:
        return True
    return any(item['start_line'] <= line <= item['end_line'] and (name is None or name == item['name'] or name.startswith(item['name'] + '.<locals>.')) for item in selected_spans)
report_path = os.environ['WORKFLOW_V2_REPORT_PATH']
state = {'case_count': 0, 'outcome': None, 'exception_type': None, 'exception_in_target': False,
         'test_body_ran': False, 'target_hits': set(), 'skipped': 0, 'failures': 0, 'errors': 0,
         'policy_violations': policy_violations}
original_run = unittest.TestCase.run
def traced_run(test, result=None):
    if test.id() != case_id:
        # Restricted proof selects one case. Required checks still run the full suite.
        if restricted_root:
            return result if result is not None else test.defaultTestResult()
        return original_run(test, result)
    state['case_count'] += 1
    method = getattr(test, test._testMethodName)
    test_code = getattr(method, '__code__', None)
    previous_trace = sys.gettrace()
    def tracer(frame, event, arg):
        if event == 'line':
            filename = os.path.realpath(frame.f_code.co_filename)
            if frame.f_code is test_code:
                state['test_body_ran'] = True
            if is_target(filename, frame.f_lineno, frame.f_code.co_qualname) and frame.f_code.co_name != '<module>':
                state['target_hits'].add(filename)
        return tracer
    sys.settrace(tracer)
    original_add_error = result.addError if result is not None else None
    original_add_subtest = getattr(result, 'addSubTest', None) if result is not None else None
    def belongs_to_selected(current_test):
        seen = set()
        while current_test is not None and id(current_test) not in seen:
            if current_test is test:
                return True
            seen.add(id(current_test))
            parent = getattr(current_test, 'test_case', None)
            if parent is None or parent is current_test:
                break
            current_test = parent
        return False
    def record_exception(err):
        if isinstance(err, tuple) and len(err) == 3:
            state['exception_type'] = err[0].__name__
            state['exception_in_target'] = any(is_target(frame.filename, frame.lineno)
                                               for frame in traceback.extract_tb(err[2]))
    def record_error(current_test, err):
        if belongs_to_selected(current_test):
            record_exception(err)
        return original_add_error(current_test, err)
    def record_subtest(current_test, subtest, err):
        if err is not None and (belongs_to_selected(current_test) or belongs_to_selected(subtest)):
            record_exception(err)
        return original_add_subtest(current_test, subtest, err)
    try:
        if result is None:
            result = test.defaultTestResult()
        original_add_error = result.addError
        if original_add_subtest is None:
            original_add_subtest = getattr(result, 'addSubTest', None)
        result.addError = record_error
        if original_add_subtest is not None:
            result.addSubTest = record_subtest
        original_run(test, result)
    finally:
        sys.settrace(previous_trace)
        if original_add_error is not None:
            result.addError = original_add_error
        if original_add_subtest is not None:
            result.addSubTest = original_add_subtest
    failures = [item for item in getattr(result, 'failures', []) if belongs_to_selected(item[0])]
    errors = [item for item in getattr(result, 'errors', []) if belongs_to_selected(item[0])]
    skipped = [item for item in getattr(result, 'skipped', []) if belongs_to_selected(item[0])]
    state['failures'] += len(failures)
    state['errors'] += len(errors)
    state['skipped'] += len(skipped)
    if failures:
        state['outcome'] = 'failed'
    elif errors:
        state['outcome'] = 'error'
    elif skipped:
        state['outcome'] = 'skipped'
    else:
        state['outcome'] = 'passed'
    return result
unittest.TestCase.run = traced_run
def write_report():
    report = {'stage': 'complete' if state['case_count'] == 1 else 'case_not_run',
              'case_id': case_id, 'tests_run': state['case_count'], 'outcome': state['outcome'],
              'exception_type': state['exception_type'], 'exception_in_target': state['exception_in_target'],
              'test_body_ran': state['test_body_ran'], 'target_hits': sorted(state['target_hits']),
              'skipped': state['skipped'], 'failures': state['failures'], 'errors': state['errors'],
              'policy_violations': sorted(set(state['policy_violations']))}
    with open(report_path, 'w', encoding='utf-8') as stream:
        json.dump(report, stream, sort_keys=True, separators=(',', ':'))
atexit.register(write_report)
'''


def _copy_runner_inputs(workflow, check, root, destination, *, include_task_scope=True):
    paths = set(check['inputs'])
    for contract in workflow['input'].get('safeguards_profile', {}).get('proof_contracts', []):
        if 'colocated_binding' in contract:
            paths.update(contract[key]['path'] for key in ('fixture', 'oracle'))
            snapshot = contract['colocated_binding'].get('red_source_snapshot')
            if isinstance(snapshot, dict) and isinstance(snapshot.get('path'), str):
                paths.add(snapshot['path'])
    # This dependency closure is also hashed by checks._runtime_paths.
    if (root / 'src/ub_execute/workflow_v2/contracts.py').is_file():
        paths.add('src/ub_execute')
    if include_task_scope:
        for task in workflow['input']['tasks']:
            paths.update(task['scope'])
    for relative in sorted(paths):
        source = root / relative
        target = destination / relative
        if source.is_dir():
            shutil.copytree(source, target, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns('.git', '.state', '__pycache__', '*.pyc', 'node_modules'))
        elif source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)


def run_python_proof(workflow, contract_id, phase, repository_root='.'):
    """Execute one named unittest case with source tracing and bounded output."""
    if 'frozen_source' in workflow:
        raise WorkflowError('A frozen workflow is a read-only evidence view.')
    root = validate_compiled_workflow(workflow)
    from .compile import compile_workflow
    profile = compile_workflow(workflow['input'], root)['input'].get('safeguards_profile')
    if profile is None:
        raise WorkflowError("Workflow has no safeguards profile")
    contract = next((item for item in profile['proof_contracts'] if item['id'] == contract_id), None)
    if contract is None:
        raise WorkflowError("Unknown proof contract")
    if profile.get('version') == 2 and 'native_runner' in contract:
        raise WorkflowError("Native proof contracts require the native proof runner")
    if phase not in {'red', 'green', 'known-good', 'known-bad'}:
        raise WorkflowError("Unsupported proof phase")
    test = next(item for item in workflow['input']['tests'] if item['id'] == contract['test_id'])
    check = next(item for item in workflow['input']['checks'] if item['id'] == contract['runner_check_id'])
    invocation, executable, environment = _resolve_executable(check, root)
    before_candidate = candidate_fingerprint(workflow, root)
    test_path = root / test['path']
    root_test_sha_before = _hash_path(test_path, root)
    target_hashes_before = {path: _hash_path(root / path, root) for path in contract['target_paths']}
    binding_before = binding_snapshot(contract, test['path'], check, root)
    challenge_copy = phase == 'known-bad'
    with tempfile.TemporaryDirectory(prefix='ub-proof-') as temporary:
        run_root = root
        challenged_source_sha = None
        if binding_before is not None or challenge_copy:
            run_root = Path(temporary).resolve()
            _copy_runner_inputs(workflow, check, root, run_root, include_task_scope=binding_before is None)
        if binding_before is not None and phase == 'red' and 'red_source_snapshot' in contract['colocated_binding']:
            from .colocated_proofs import read_source_snapshot
            red_source = read_source_snapshot(root, contract['colocated_binding']['red_source_snapshot'])
            (run_root / test['path']).write_bytes(red_source)
        if challenge_copy:
            challenge = contract['challenge']
            target = run_root / challenge['path']
            if binding_before is not None:
                data = target.read_bytes()
                before, after = challenge['before_text'].encode('utf-8'), challenge['after_text'].encode('utf-8')
                if data.count(before) != 1:
                    raise WorkflowError("Selected fault challenge does not match one source location")
                target.write_bytes(data.replace(before, after, 1))
            else:
                text = target.read_text(encoding='utf-8')
                if text.count(challenge['before_text']) != 1:
                    raise WorkflowError("Selected fault challenge does not match one source location")
                target.write_text(text.replace(challenge['before_text'], challenge['after_text'], 1), encoding='utf-8')
            challenged_source_sha = _hash_path(target)
        if binding_before is not None:
            (run_root / '.workflow-v2-proof-report').parent.mkdir(parents=True, exist_ok=True)
        run_binding = binding_snapshot(contract, test['path'], check, run_root)
        if binding_before is not None and run_binding['sha256'] != binding_before['sha256']:
            raise WorkflowError('Co-located fault challenge changes immutable proof inputs')
        phase_test_path = run_root / test['path']
        run_test_sha_before = _hash_path(phase_test_path, run_root if binding_before is not None or challenge_copy else root)
        test_sha_before = (source_file_hash(red_source, test['path'])
                           if binding_before is not None and phase == 'red' and 'red_source_snapshot' in contract['colocated_binding']
                           else root_test_sha_before)
        source_snapshot = archive_source(root, phase_test_path.read_bytes()) if binding_before is not None else None
        target_paths = [str(run_root / path) for path in contract['target_paths']]
        adapter_dir = Path(temporary) / 'proof-adapter'
        adapter_dir.mkdir(mode=0o700)
        adapter = adapter_dir / 'sitecustomize.py'
        adapter.write_text(_SITECUSTOMIZE, encoding='utf-8')
        report_path = run_root / '.workflow-v2-proof-report' if binding_before is not None else Path(temporary) / 'runner-report.json'
        command = [str(invocation), *check['argv'][1:]]
        run_env = dict(environment)
        run_env['PYTHONDONTWRITEBYTECODE'] = '1'
        original_pythonpath = run_env.get('PYTHONPATH', '')
        runtime_pythonpath = os.pathsep.join(run_binding['runtime_roots']) if binding_before is not None else ''
        pythonpath_parts = [str(adapter_dir)]
        if runtime_pythonpath:
            pythonpath_parts.append(runtime_pythonpath)
        if original_pythonpath:
            pythonpath_parts.append(original_pythonpath)
        run_env['PYTHONPATH'] = os.pathsep.join(pythonpath_parts)
        run_env['WORKFLOW_V2_CASE_ID'] = contract['case_id']
        run_env['WORKFLOW_V2_TARGETS'] = json.dumps(target_paths)
        run_env['WORKFLOW_V2_REPORT_PATH'] = str(report_path)
        if binding_before is not None:
            # Span positions can differ for red and a fault copy. Names stay frozen.
            run_env['WORKFLOW_V2_TARGET_SPANS'] = json.dumps(run_binding['target_spans'])
            run_env['WORKFLOW_V2_RESTRICTED_INPUT_ROOT'] = str(run_root)
            run_env['WORKFLOW_V2_READ_ONLY_PATHS'] = json.dumps(run_binding['read_only_paths'])
            run_env['WORKFLOW_V2_RUNTIME_ROOTS'] = json.dumps(run_binding['runtime_roots'])
        runner_environment = dict(run_env)
        runner_environment.pop('WORKFLOW_V2_TARGET_SPANS', None)
        normalized_pythonpath = ['<proof-adapter>']
        if runtime_pythonpath:
            normalized_pythonpath.extend(run_binding['runtime_roots'])
        if original_pythonpath:
            normalized_pythonpath.append(original_pythonpath)
        runner_environment['PYTHONPATH'] = os.pathsep.join(normalized_pythonpath)
        runner_environment['WORKFLOW_V2_TARGETS'] = json.dumps([f'<run-root>/{path}' for path in contract['target_paths']])
        runner_environment['WORKFLOW_V2_REPORT_PATH'] = '<private-runner-report>'
        if binding_before is not None:
            runner_environment['WORKFLOW_V2_RESTRICTED_INPUT_ROOT'] = '<run-root>'
            runner_environment['WORKFLOW_V2_READ_ONLY_PATHS'] = json.dumps(run_binding['read_only_paths'])
            runner_environment['WORKFLOW_V2_RUNTIME_ROOTS'] = json.dumps(run_binding['runtime_roots'])
        environment_sha = digest_json(runner_environment)
        adapter_sha = sha256(adapter.read_bytes())
        process = subprocess.Popen(command, cwd=run_root, env=run_env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        captured = bytearray()
        output_state = {'total': 0, 'overflow': False}
        def drain_output():
            while True:
                chunk = process.stdout.read(8192)
                if not chunk:
                    break
                output_state['total'] += len(chunk)
                remaining = MAX_RUNNER_OUTPUT - len(captured)
                if remaining > 0:
                    captured.extend(chunk[:remaining])
                if output_state['total'] > MAX_RUNNER_OUTPUT:
                    output_state['overflow'] = True
        reader = threading.Thread(target=drain_output, daemon=True)
        reader.start()
        timed_out = False
        try:
            process.wait(timeout=check['timeout_seconds'])
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        reader.join(timeout=2)
        if reader.is_alive():
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.stdout.close()
            reader.join(timeout=2)
        process.stdout.close()
        report_raw = b''
        try:
            if (not timed_out and not output_state['overflow'] and report_path.is_file() and not report_path.is_symlink() and
                    report_path.stat().st_size <= MAX_RUNNER_OUTPUT):
                report_raw = report_path.read_bytes()
                report = json.loads(report_raw.decode('utf-8'))
            else:
                report = {}
        except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
            raise WorkflowError("Proof runner returned malformed evidence") from exc
        run_test_sha_after = _hash_path(run_root / test['path'], run_root if binding_before is not None or challenge_copy else root)
    after_candidate = candidate_fingerprint(workflow, root)
    root_test_sha_after = _hash_path(test_path, root)
    test_sha_after = (run_test_sha_after if binding_before is not None and phase == 'red' and
                      'red_source_snapshot' in contract['colocated_binding'] else root_test_sha_after)
    target_hashes_after = {path: _hash_path(root / path, root) for path in contract['target_paths']}
    binding_after = binding_snapshot(contract, test['path'], check, root)
    stable = (binding_before == binding_after and root_test_sha_before == root_test_sha_after and
              run_test_sha_before == run_test_sha_after and target_hashes_before == target_hashes_after and
              before_candidate == after_candidate)
    outcome = report.get('outcome')
    policy_violations = report.get('policy_violations', [])
    policy_clean = isinstance(policy_violations, list) and not policy_violations
    semantic_red = (policy_clean and report.get('stage') == 'complete' and report.get('tests_run') == 1 and report.get('test_body_ran') is True and
                    bool(report.get('target_hits')) and (outcome == 'failed' or outcome == 'error' and report.get('exception_in_target') is True))
    green = (policy_clean and report.get('stage') == 'complete' and report.get('tests_run') == 1 and report.get('test_body_ran') is True and
             bool(report.get('target_hits')) and outcome == 'passed' and report.get('skipped') == 0 and report.get('failures') == 0 and report.get('errors') == 0)
    valid = (stable and policy_clean and not timed_out and not output_state['overflow'] and
             ((phase == 'red' and semantic_red) or (phase in {'green', 'known-good'} and green) or
              (phase == 'known-bad' and semantic_red and challenge_copy)))
    invoked_argv = [str(invocation), *check['argv'][1:]]
    runner_sha = digest_json({'check_id': check['id'], 'argv': check['argv'], 'invoked_argv': invoked_argv, 'executable': str(invocation),
                              'executable_sha256': _hash_path(executable), 'adapter_sha256': adapter_sha,
                              'environment_sha256': environment_sha})
    source_sha = (digest_json({test['path']: run_test_sha_before}) if binding_before is not None and phase == 'red' and
                  'red_source_snapshot' in contract['colocated_binding'] else digest_json(target_hashes_before))
    build_id = (archived_red_build_id(workflow['workflow_hash'], before_candidate, runner_sha,
                                      source_sha, source_snapshot)
                if binding_before is not None and phase == 'red' and 'red_source_snapshot' in contract['colocated_binding']
                else before_candidate if not challenge_copy else digest_json({'workflow_hash': workflow['workflow_hash'], 'source_sha256': source_sha, 'challenge': contract['challenge']['id']}))
    evidence = {'schema': PROOF_SCHEMA, 'version': 1, 'contract_id': contract_id, 'requirement_id': contract['requirement_id'],
            'test_id': contract['test_id'], 'case_id': contract['case_id'], 'phase': phase,
            'known_good_fixture_id': contract['calibration']['known_good'],
            'known_bad_fixture_id': contract['calibration']['known_bad'],
            'stale_fixture_id': contract['calibration']['stale'],
            'status': 'passed' if valid else 'blocked', 'classification': 'semantic_red' if semantic_red else 'green' if green else 'invalid_proof',
            'profile_revision': profile['profile_revision'], 'workflow_hash': workflow['workflow_hash'],
            'candidate_hash': before_candidate, 'candidate_hash_after': after_candidate,
            'test_source_sha256': test_sha_before, 'test_source_sha256_after': test_sha_after,
            'target_source_sha256': source_sha,
            'target_source_sha256_after': (digest_json({test['path']: run_test_sha_after})
                                           if binding_before is not None and phase == 'red' and
                                           'red_source_snapshot' in contract['colocated_binding']
                                           else digest_json(target_hashes_after)),
            'root_test_source_sha256': root_test_sha_before, 'root_test_source_sha256_after': root_test_sha_after,
            'executed_test_source_sha256': run_test_sha_before, 'executed_test_source_sha256_after': run_test_sha_after,
            'build_id': build_id, 'runner_check_id': check['id'], 'runner_sha256': runner_sha,
            'invoked_argv': invoked_argv,
            'environment_sha256': environment_sha, 'fixture_path': contract['fixture']['path'],
            'fixture_sha256': contract['fixture']['sha256'], 'oracle_path': contract['oracle']['path'],
            'oracle_sha256': contract['oracle']['sha256'], 'runner_report_sha256': sha256(report_raw),
            'challenged_target_source_sha256': challenged_source_sha, 'process_exit_code': process.returncode,
            'timed_out': timed_out, 'output_truncated': output_state['overflow'],
            'runner_stage': report.get('stage'), 'observed_case_id': report.get('case_id'),
            'case_outcome': outcome, 'test_count': report.get('tests_run', 0), 'target_hits': report.get('target_hits', []),
            'skipped_count': report.get('skipped', 0), 'failure_count': report.get('failures', 0), 'error_count': report.get('errors', 0),
            'test_body_ran': report.get('test_body_ran') is True, 'exception_type': report.get('exception_type'),
            'exception_in_target': report.get('exception_in_target') is True, 'isolated_challenge': challenge_copy,
            'policy_violations': sorted(set(policy_violations)) if isinstance(policy_violations, list) else ['invalid_policy_report'],
            'evidence_hash': None}
    if binding_before is not None:
        evidence['immutable_inputs_sha256'] = binding_before['sha256']
        evidence['immutable_inputs_sha256_after'] = binding_after['sha256']
        evidence['colocated_execution'] = phase_binding(contract, source_snapshot, run_binding['target_spans'], adapter_sha, runner_environment)
    evidence['evidence_hash'] = digest_json({key: value for key, value in evidence.items() if key != 'evidence_hash'})
    return evidence


def validate_proof_evidence(workflow, evidence, repository_root):
    """Check red/green evidence bindings. Return blockers; do not certify semantics."""
    root = validate_compiled_workflow(workflow)
    if Path(repository_root).resolve() != root:
        raise WorkflowError("Proof repository root does not match the compiled workflow")
    profile = workflow['input'].get('safeguards_profile')
    if profile is None:
        raise WorkflowError("Workflow has no safeguards profile")
    if profile.get('version') == 2:
        from .native_proofs import validate_native_proof_evidence
        return validate_native_proof_evidence(workflow, evidence, repository_root)
    return _validate_python_proof_evidence(workflow, evidence, root, profile['proof_contracts'])


def _validate_python_proof_evidence(workflow, evidence, root, contracts):
    """Validate Python proof evidence for the supplied contract subset."""
    if not isinstance(evidence, list):
        raise WorkflowError("Proof evidence must be a list")
    profile = workflow['input']['safeguards_profile']
    blockers = []
    classifications = {}
    current_candidate = candidate_fingerprint(workflow, root)
    for contract in contracts:
        test_path = next(item['path'] for item in workflow['input']['tests'] if item['id'] == contract['test_id'])
        check = next(item for item in workflow['input']['checks'] if item['id'] == contract['runner_check_id'])
        current_binding = binding_snapshot(contract, test_path, check, root)
        source_key = 'immutable_inputs_sha256' if current_binding is not None else 'test_source_sha256'
        expected_source = current_binding['sha256'] if current_binding is not None else _hash_path(root / test_path, root)
        items = [item for item in evidence if isinstance(item, dict) and item.get('contract_id') == contract['id']]
        required_phases = ('red', 'green', 'known-good', 'known-bad')
        phases = {phase: [item for item in items if item.get('phase') == phase] for phase in required_phases}
        if any(len(phases[phase]) != 1 for phase in phases):
            blockers.append(f"Proof {contract['id']} needs semantic red, green, known-good, and isolated known-bad runs.")
            test_path = next(item['path'] for item in workflow['input']['tests'] if item['id'] == contract['test_id'])
            red_items = phases['red']
            green_items = phases['green']
            if red_items and red_items[0].get(source_key) != expected_source:
                classifications[contract['id']] = 'stale-proof-pair'
            elif green_items and green_items[0].get('candidate_hash') != current_candidate:
                classifications[contract['id']] = 'stale-build'
            else:
                classifications[contract['id']] = 'invalid-proof'
            continue
        red, green, known_good, known_bad = (phases[phase][0] for phase in required_phases)
        blocker_count = len(blockers)
        check = next(item for item in workflow['input']['checks'] if item['id'] == contract['runner_check_id'])
        invocation, executable, base_environment = _resolve_executable(check, root)
        expected_invoked_argv = [str(invocation), *check['argv'][1:]]
        expected_environment = dict(base_environment)
        expected_environment['PYTHONDONTWRITEBYTECODE'] = '1'
        original_pythonpath = expected_environment.get('PYTHONPATH', '')
        expected_runtime_path = os.pathsep.join(current_binding['runtime_roots']) if current_binding is not None else ''
        expected_pythonpath = ['<proof-adapter>']
        if expected_runtime_path:
            expected_pythonpath.append(expected_runtime_path)
        if original_pythonpath:
            expected_pythonpath.append(original_pythonpath)
        expected_environment['PYTHONPATH'] = os.pathsep.join(expected_pythonpath)
        expected_environment['WORKFLOW_V2_CASE_ID'] = contract['case_id']
        expected_environment['WORKFLOW_V2_TARGETS'] = json.dumps([f'<run-root>/{path}' for path in contract['target_paths']])
        expected_environment['WORKFLOW_V2_REPORT_PATH'] = '<private-runner-report>'
        if current_binding is not None:
            expected_environment['WORKFLOW_V2_RESTRICTED_INPUT_ROOT'] = '<run-root>'
            expected_environment['WORKFLOW_V2_READ_ONLY_PATHS'] = json.dumps(current_binding['read_only_paths'])
            expected_environment['WORKFLOW_V2_RUNTIME_ROOTS'] = json.dumps(current_binding['runtime_roots'])
        expected_environment_sha = digest_json(expected_environment)
        for item in (red, green, known_good, known_bad):
            claimed = dict(item)
            evidence_hash = claimed.pop('evidence_hash', None)
            phase = item.get('phase')
            red_phase = phase in {'red', 'known-bad'}
            outcome_valid = ((item.get('case_outcome') == 'failed' or
                              item.get('case_outcome') == 'error' and item.get('exception_in_target') is True)
                             if red_phase else item.get('case_outcome') == 'passed')
            expected_exit = 0 if phase in {'green', 'known-good'} else 1
            valid_execution = (item.get('runner_stage') == 'complete' and item.get('observed_case_id') == contract['case_id'] and
                               outcome_valid and item.get('process_exit_code') == expected_exit and
                               item.get('timed_out') is False and item.get('output_truncated') is False and
                               item.get('test_count') == 1 and item.get('test_body_ran') is True and
                               isinstance(item.get('target_hits'), list) and bool(item['target_hits']) and
                               item.get('policy_violations') == [] and
                               isinstance(item.get('runner_report_sha256'), str) and len(item['runner_report_sha256']) == 64 and
                               item.get('candidate_hash') == item.get('candidate_hash_after') and
                               item.get('target_source_sha256') == item.get('target_source_sha256_after'))
            if current_binding is not None:
                valid_execution = valid_execution and validate_phase_binding(item, contract, test_path, check, root, current_binding, sha256(_SITECUSTOMIZE.encode('utf-8')), expected_environment) and item.get('immutable_inputs_sha256') == expected_source and item.get('immutable_inputs_sha256_after') == expected_source and item.get('test_source_sha256') == item.get('test_source_sha256_after')
            if phase in {'green', 'known-good'}:
                valid_execution = valid_execution and item.get('skipped_count') == 0 and item.get('failure_count') == 0 and item.get('error_count') == 0
            if phase == 'known-bad':
                valid_execution = valid_execution and item.get('isolated_challenge') is True and isinstance(item.get('challenged_target_source_sha256'), str)
            expected_runner_sha = digest_json({'check_id': check['id'], 'argv': check['argv'],
                                               'invoked_argv': expected_invoked_argv, 'executable': str(invocation),
                                               'executable_sha256': _hash_path(executable),
                                               'adapter_sha256': sha256(_SITECUSTOMIZE.encode('utf-8')),
                                               'environment_sha256': expected_environment_sha})
            if (item.get('schema') != PROOF_SCHEMA or type(item.get('version')) is not int or item.get('version') != 1 or
                    evidence_hash != digest_json(claimed) or item.get('status') != 'passed' or not valid_execution or
                    item.get('workflow_hash') != workflow['workflow_hash'] or item.get('profile_revision') != profile['profile_revision'] or
                    item.get('contract_id') != contract['id'] or item.get('requirement_id') != contract['requirement_id'] or
                    item.get('test_id') != contract['test_id'] or item.get('case_id') != contract['case_id'] or
                    item.get('runner_check_id') != check['id'] or item.get('invoked_argv') != expected_invoked_argv or
                    item.get('runner_sha256') != expected_runner_sha or
                    item.get('environment_sha256') != expected_environment_sha or
                    item.get('known_good_fixture_id') != contract['calibration']['known_good'] or
                    item.get('known_bad_fixture_id') != contract['calibration']['known_bad'] or
                    item.get('stale_fixture_id') != contract['calibration']['stale']):
                blockers.append(f"Proof {contract['id']} has invalid evidence provenance.")
                break
        if red.get('classification') != 'semantic_red' or green.get('classification') != 'green':
            blockers.append(f"Proof {contract['id']} lacks an executed semantic red and green outcome.")
        if (known_good.get('classification') != 'green' or known_good.get('status') != 'passed' or
                known_bad.get('classification') != 'semantic_red' or known_bad.get('status') != 'passed' or
                known_bad.get('isolated_challenge') is not True):
            blockers.append(f"Proof {contract['id']} failed its frozen known-good or isolated fault calibration.")
        for calibration in (green, known_good, known_bad):
            if (calibration.get('candidate_hash') != current_candidate or calibration.get('candidate_hash_after') != current_candidate or
                    calibration.get('target_source_sha256') != calibration.get('target_source_sha256_after') or
                    calibration.get('process_exit_code') != (1 if calibration.get('phase') == 'known-bad' else 0) or calibration.get('test_count') != 1 or
                    not calibration.get('target_hits') or calibration.get('test_body_ran') is not True):
                blockers.append(f"Proof {contract['id']} calibration does not execute the current candidate.")
                break
        if known_bad.get('candidate_hash') != known_good.get('candidate_hash'):
            blockers.append(f"Proof {contract['id']} known-bad challenge does not bind the known-good candidate.")
        for key in (source_key, 'runner_check_id', 'runner_sha256', 'environment_sha256', 'fixture_sha256', 'oracle_sha256'):
            if red.get(key) != green.get(key):
                blockers.append(f"Proof {contract['id']} changed {key} between red and green.")
        test_path = next(item['path'] for item in workflow['input']['tests'] if item['id'] == contract['test_id'])
        if red.get(source_key) != expected_source:
            blockers.append(f"Proof {contract['id']} test source does not match the frozen test input.")
            classifications[contract['id']] = 'stale-proof-pair'
        if (green.get('candidate_hash') != green.get('candidate_hash_after') or green.get('target_source_sha256') != green.get('target_source_sha256_after') or
                green.get('candidate_hash') != current_candidate):
            blockers.append(f"Proof {contract['id']} green source or build changed during execution.")
            classifications.setdefault(contract['id'], 'stale-build')
        if not red.get('target_hits') or not green.get('target_hits') or red.get('test_body_ran') is not True or green.get('test_body_ran') is not True:
            blockers.append(f"Proof {contract['id']} did not execute its named case against the target.")
        classifications.setdefault(contract['id'], 'behavioral-proof' if len(blockers) == blocker_count else 'invalid-proof')
    return {'schema': 'workflow-v2-proof-check', 'version': 1, 'valid': not blockers,
            'semantics_require_independent_review': True, 'classifications': classifications, 'blockers': blockers}
