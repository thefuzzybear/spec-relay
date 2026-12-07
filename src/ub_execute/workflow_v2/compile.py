"""Compile strict workflow input into a frozen local definition."""
from pathlib import Path
import re

from .contracts import WorkflowError, canonical_bytes, digest_json, exact_keys, filesystem_path, normalized_repo_path, sha256, string, string_list, strict_loads, unique_ids

TOP = {'schema', 'version', 'workflow_id', 'repository', 'spec', 'context', 'requirements', 'tests', 'tasks', 'routing', 'checks', 'walkthrough', 'constraints', 'canonicalization'}
ROLES = ['intent_requirements', 'components_workflows', 'data_evidence', 'security_governance', 'implementation_resilience']
_CREDENTIAL_MARKERS = {'password', 'passwd', 'pwd', 'secret', 'token', 'credential', 'credentials', 'authorization', 'auth', 'bearer'}
_KEY_CONTEXTS = {'api', 'access', 'private', 'secret', 'session', 'client', 'consumer', 'signing', 'encryption', 'ssh', 'jwt', 'aws', 'azure', 'gcp', 'google', 'kms', 'oauth', 'db', 'database', 'tls', 'cert', 'certificate'}
_KEY_COMPOUNDS = ('apikey', 'accesskey', 'privatekey', 'secretkey', 'sessionkey', 'clientkey', 'consumerkey', 'signingkey', 'encryptionkey', 'sshkey', 'jwtkey', 'awskey', 'azurekey', 'gcpkey', 'googlekey', 'kmskey', 'oauthkey', 'dbkey', 'databasekey', 'tlskey', 'certkey')


def _credential_name(value):
    parts = re.findall(r'[a-z0-9]+', value.casefold())
    compact = ''.join(parts)
    if any(part in _CREDENTIAL_MARKERS for part in parts):
        return True
    if any(marker in compact for marker in ('password', 'passwd', 'credential', 'authorization', 'bearertoken', 'accesstoken', 'refreshtoken', 'sessiontoken', 'sessionid')):
        return True
    has_key = 'key' in parts or any(compound in compact for compound in _KEY_COMPOUNDS)
    return has_key and any(context in parts or context in compact for context in _KEY_CONTEXTS)


def _list(value, label):
    if not isinstance(value, list):
        raise WorkflowError(f"{label} must be a list")
    return value


def _sha(value, label):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise WorkflowError(f"{label} must be a lowercase SHA-256 digest")


def _acyclic(tasks):
    visiting, done = set(), set()
    def visit(node):
        if node in visiting:
            raise WorkflowError("Task dependencies contain a cycle")
        if node in done:
            return
        visiting.add(node)
        for dependency in tasks[node]['depends_on']:
            if dependency not in tasks:
                raise WorkflowError("Task dependency references an unknown task")
            visit(dependency)
        visiting.remove(node)
        done.add(node)
    for task_id in tasks:
        visit(task_id)
    if done != set(tasks):
        raise WorkflowError("Task dependency graph does not cover every task")


def _validate_check(check, *, safeguards_enabled=False):
    exact_keys(check, {'id', 'kind', 'argv', 'cwd', 'environment', 'prerequisites', 'inputs', 'report', 'timeout_seconds', 'runner'}, 'check')
    string(check['id'], 'check id')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', check['id']):
        raise WorkflowError("Check id has unsafe characters")
    if not isinstance(check['kind'], str) or check['kind'] not in ('unittest', 'command', 'quality-suite'):
        raise WorkflowError("Unsupported check kind")
    if not isinstance(check['runner'], str) or check['runner'] != check['kind']:
        raise WorkflowError("Check runner must match its result kind")
    if not isinstance(check['argv'], list) or not check['argv'] or any(not isinstance(x, str) or not x or '\x00' in x for x in check['argv']):
        raise WorkflowError("Check argv must be a non-empty string array")
    for index, argument in enumerate(check['argv']):
        option = argument[2:] if argument.startswith('--') else argument
        option_name = option.split('=', 1)[0]
        sensitive = _credential_name(option_name)
        token_value = re.match(r'(?i)^(?:sk-[A-Za-z0-9_-]{12,}|gh[oprsu]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})$', argument)
        previous_name = check['argv'][index - 1].lstrip('-').split('=', 1)[0] if index > 0 else ''
        if sensitive or token_value or (index > 0 and _credential_name(previous_name)):
            raise WorkflowError("Check argv cannot contain credential flags or values")
    if check['cwd'] != '.':
        normalized_repo_path(check['cwd'], 'check cwd')
    if not isinstance(check['environment'], dict) or any(not isinstance(k, str) or not k or '=' in k or '\x00' in k or not isinstance(v, str) or '\x00' in v or _credential_name(k) or re.match(r'(?i)^(?:sk-[A-Za-z0-9_-]{12,}|gh[oprsu]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})$', v) for k, v in check['environment'].items()):
        raise WorkflowError("Check environment must map strings to strings")
    string_list(check['prerequisites'], 'check prerequisites')
    if not isinstance(check['inputs'], list) or not check['inputs']:
        raise WorkflowError("Check inputs must name files or directories")
    for path in check['inputs']:
        normalized_repo_path(path, 'check input')
    if len(set(check['inputs'])) != len(check['inputs']):
        raise WorkflowError("Check input paths must be unique")
    exact_keys(check['report'], {'format', 'minimum_tests'}, 'check report')
    formats = {'unittest': {'unittest-text'}, 'command': {'process-exit-and-help-usage', 'vitest-json'}, 'quality-suite': {'quality-suite-json'}}
    if safeguards_enabled:
        formats['command'].add('exit-zero')
    if not isinstance(check['report']['format'], str) or check['report']['format'] not in formats[check['kind']]:
        raise WorkflowError("Unsupported report format for check kind")
    if type(check['report']['minimum_tests']) is not int or check['report']['minimum_tests'] < 0:
        raise WorkflowError("minimum_tests must be a non-negative integer")
    if check['report']['format'] == 'vitest-json' and check['report']['minimum_tests'] < 1:
        raise WorkflowError('Vitest checks require a positive minimum test count')
    timeout = check['timeout_seconds']
    if type(timeout) is not int or timeout < 1 or timeout > 300:
        raise WorkflowError("Check timeout must be from 1 to 300 seconds")


def compile_workflow(value, repo_root='.'):
    """Validate input and bind every mandatory context item to bytes on disk."""
    canonical_bytes(value)
    exact_keys(value, TOP, 'workflow input', optional={'safeguards_profile'})
    if not isinstance(value['schema'], str) or type(value['version']) is not int or value['schema'] != 'spec-relay-workflow-v2-input' or value['version'] != 2:
        raise WorkflowError("Unsupported workflow schema or version")
    string(value['workflow_id'], 'workflow id')
    exact_keys(value['repository'], {'root', 'base_revision'}, 'repository')
    root = Path(filesystem_path(repo_root, 'Supplied repository root')).resolve()
    declared_root = Path(filesystem_path(value['repository']['root'], 'Declared repository root'))
    if not declared_root.is_absolute() or declared_root.resolve() != root:
        raise WorkflowError("Supplied repository root does not match the declared root")
    string(value['repository']['base_revision'], 'base revision')
    exact_keys(value['spec'], {'path', 'sha256', 'approval_ref'}, 'spec')
    spec_path = normalized_repo_path(value['spec']['path'], 'spec path')
    _sha(value['spec']['sha256'], 'spec sha256')
    approval = string(value['spec']['approval_ref'], 'spec approval reference')
    if approval.lower().startswith('pending') or approval.lower() in {'none', 'unapproved'}:
        raise WorkflowError("Spec approval reference is unresolved")
    match = re.fullmatch(r'sha256:([0-9a-f]{64})', approval)
    if not match:
        raise WorkflowError("Spec approval reference must bind an approved review digest")
    contexts = _list(value['context'], 'context')
    if not contexts or not unique_ids(contexts, 'context'):
        raise WorkflowError("At least one context item is required")
    spec_file = (root / spec_path).resolve()
    if spec_file != root and root not in spec_file.parents:
        raise WorkflowError("Spec path escapes the repository")
    if not spec_file.is_file() or sha256(spec_file.read_bytes()) != value['spec']['sha256']:
        raise WorkflowError("Spec file does not match its declared SHA-256")
    approval_found = False
    state_dir = root / '.state'
    for candidate in sorted(state_dir.glob('*.json')) if state_dir.is_dir() else []:
        resolved = candidate.resolve()
        if root not in resolved.parents or not resolved.is_file() or sha256(resolved.read_bytes()) != match.group(1):
            continue
        try:
            record = strict_loads(resolved.read_text(encoding='utf-8'))
        except WorkflowError:
            continue
        if not isinstance(record, dict):
            continue
        artifacts = record.get('reviewed_artifacts')
        if not isinstance(artifacts, dict):
            continue
        spec_binding = artifacts.get('spec')
        if not isinstance(spec_binding, dict):
            continue
        schema = record.get('schema')
        version_valid = (schema == 'delegation-pilot-spec-approval-v1' and 'version' not in record) or (type(record.get('version')) is int and record.get('version') == 1)
        approved_schemas = {'delegation-plan-review', 'delegation-plan-clarification-review', 'delegation-pilot-spec-approval-v1'}
        if isinstance(schema, str) and schema in approved_schemas and version_valid and record.get('decision') == 'approved' and spec_binding.get('path') == spec_path and spec_binding.get('sha256') == value['spec']['sha256']:
            approval_found = True
            break
    if not approval_found:
        raise WorkflowError("Approved review does not bind the declared spec SHA")
    context_contents = []
    for item in contexts:
        exact_keys(item, {'id', 'path', 'sha256', 'required'}, 'context item')
        path = normalized_repo_path(item['path'], 'context path')
        _sha(item['sha256'], 'context sha256')
        if type(item['required']) is not bool:
            raise WorkflowError("Context required must be boolean")
        file_path = (root / path).resolve()
        if file_path != root and root not in file_path.parents:
            raise WorkflowError("Context path escapes the repository")
        if not file_path.is_file() or sha256(file_path.read_bytes()) != item['sha256']:
            raise WorkflowError("Context item is missing or stale")
        context_contents.append({'id': item['id'], 'path': path, 'sha256': item['sha256'], 'required': item['required'], 'content': file_path.read_text(encoding='utf-8')})
    requirements, tests, tasks = (_list(value[k], k) for k in ('requirements', 'tests', 'tasks'))
    if not requirements or not tests or not tasks:
        raise WorkflowError("At least one requirement, behavior test, and task is required")
    req_ids, test_ids, task_ids = unique_ids(requirements, 'requirement'), unique_ids(tests, 'test'), unique_ids(tasks, 'task')
    for req in requirements:
        exact_keys(req, {'id', 'statement', 'test_ids', 'task_ids'}, 'requirement')
        string(req['statement'], 'requirement statement')
        if not string_list(req['test_ids'], 'requirement test links') or not string_list(req['task_ids'], 'requirement task links'):
            raise WorkflowError("Requirements must link tests and tasks")
        if not set(req['test_ids']) <= test_ids or not set(req['task_ids']) <= task_ids:
            raise WorkflowError("Requirement link references an unknown item")
    test_map = {item['id']: item for item in tests}
    task_map = {item['id']: item for item in tasks}
    for req in requirements:
        for linked in (test_map[test_id].get('requirement_ids') for test_id in req['test_ids']):
            if not isinstance(linked, list) or any(not isinstance(item, str) for item in linked):
                raise WorkflowError("Test requirement links must be string arrays")
        for linked in (task_map[task_id].get('requirement_ids') for task_id in req['task_ids']):
            if not isinstance(linked, list) or any(not isinstance(item, str) for item in linked):
                raise WorkflowError("Task requirement links must be string arrays")
        if any(req['id'] not in test_map[test_id].get('requirement_ids', []) for test_id in req['test_ids']):
            raise WorkflowError("Requirement and test links must be reciprocal")
        if any(req['id'] not in task_map[task_id].get('requirement_ids', []) for task_id in req['task_ids']):
            raise WorkflowError("Requirement and task links must be reciprocal")
    for test in tests:
        exact_keys(test, {'id', 'path', 'behavior', 'requirement_ids'}, 'test')
        normalized_repo_path(test['path'], 'test path')
        string(test['behavior'], 'test behavior')
        if not string_list(test['requirement_ids'], 'test requirement links') or not set(test['requirement_ids']) <= req_ids:
            raise WorkflowError("Test link references an unknown requirement")
    ownership = {}
    task_map = {task['id']: task for task in tasks}
    for task in tasks:
        exact_keys(task, {'id', 'description', 'requirement_ids', 'test_ids', 'depends_on', 'scope', 'retry_limit', 'resource_ceiling'}, 'task')
        string(task['description'], 'task description')
        if type(task['retry_limit']) is not int or task['retry_limit'] < 1 or task['retry_limit'] > 3:
            raise WorkflowError("Task retry limit is invalid")
        exact_keys(task['resource_ceiling'], {'parallel_implementation_owners', 'review_roles', 'max_command_timeout_seconds'}, 'resource ceiling')
        limits = task['resource_ceiling']
        if any(type(limits[key]) is not int or limits[key] < 1 for key in limits) or limits['parallel_implementation_owners'] != 1 or limits['review_roles'] != 6 or limits['max_command_timeout_seconds'] > 300:
            raise WorkflowError("Task resource ceiling is invalid")
        for field, valid in (('requirement_ids', req_ids), ('test_ids', test_ids)):
            if not string_list(task[field], field) or not set(task[field]) <= valid:
                raise WorkflowError("Task links are incomplete or invalid")
        string_list(task['depends_on'], 'task dependencies', allow_empty=True)
        paths = string_list(task['scope'], 'task scope')
        for path in paths:
            normalized_repo_path(path, 'scope path')
            if path in ownership:
                raise WorkflowError("A scoped file has duplicate ownership")
            ownership[path] = task['id']
    for test in tests:
        if test['path'] not in ownership:
            raise WorkflowError("Behavior test file must have an exact task owner")
    _acyclic(task_map)
    if not value['constraints'] or not isinstance(value['constraints'], list) or any(not isinstance(x, str) or not x.strip() for x in value['constraints']):
        raise WorkflowError("Coding constraints must be explicit")
    routing = value['routing']
    exact_keys(routing, {'context_curator', 'implementation_owner', 'luna_review_model', 'luna_review_roles', 'terra_adversarial_model', 'terra_after'}, 'routing')
    for key in ('context_curator', 'implementation_owner', 'luna_review_model', 'terra_adversarial_model'):
        string(routing[key], key)
    if routing['context_curator'] != 'gpt-6-luna' or routing['implementation_owner'] != 'gpt-6-luna' or routing['luna_review_model'] != 'gpt-6-luna' or routing['terra_adversarial_model'] != 'gpt-6.1-terra':
        raise WorkflowError("Routing models do not match the approved v2 policy")
    if routing['luna_review_roles'] != ROLES or routing['terra_after'] != ['required_checks_pass', 'five_luna_reviews_pass']:
        raise WorkflowError("Review roles or Terra ordering do not match the required policy")
    checks = _list(value['checks'], 'checks')
    if not checks:
        raise WorkflowError("At least one required check is required")
    unique_ids(checks, 'check')
    for check in checks:
        _validate_check(check, safeguards_enabled='safeguards_profile' in value)
        if check['timeout_seconds'] > min(task['resource_ceiling']['max_command_timeout_seconds'] for task in tasks):
            raise WorkflowError("Check timeout exceeds the declared resource ceiling")
    exact_keys(value['walkthrough'], {'required', 'reason'}, 'walkthrough')
    if type(value['walkthrough']['required']) is not bool:
        raise WorkflowError("Walkthrough required must be boolean")
    string(value['walkthrough']['reason'], 'walkthrough reason')
    canon = value['canonicalization']
    exact_keys(canon, {'profile', 'encoding', 'object_keys', 'whitespace', 'unicode', 'reject', 'digest'}, 'canonicalization')
    expected_canon = {'profile': 'workflow-v2-canonical-json-v1', 'encoding': 'UTF-8', 'object_keys': 'sorted-unicode', 'whitespace': 'none', 'unicode': 'unescaped', 'reject': ['duplicate-keys', 'floats', 'non-finite-numbers', 'non-json-values'], 'digest': 'sha256'}
    if canon != expected_canon:
        raise WorkflowError("Unsupported canonical JSON profile")
    for task in tasks:
        if not set(task['requirement_ids']) or not set(task['test_ids']):
            raise WorkflowError("Every task must link requirements and tests")
        if any(not set(test_map[test_id]['requirement_ids']) & set(task['requirement_ids']) for test_id in task['test_ids']):
            raise WorkflowError("Task and test links must share a linked requirement")
    if 'safeguards_profile' in value:
        from .proofs import validate_profile
        from .standards import validate_profiles
        profile = value['safeguards_profile']
        if isinstance(profile, dict) and profile.get('version') == 2:
            from .native_proofs import validate_native_profile
            validate_native_profile(profile, value, root)
        else:
            validate_profile(profile, value, root)
        validate_profiles(value['safeguards_profile']['standards_profiles'], value, root)
    return {'schema': 'spec-relay-workflow-v2-compiled', 'version': 2, 'workflow_id': value['workflow_id'], 'revision': value['repository']['base_revision'],
            'workflow_hash': digest_json(value), 'repository_root': str(root), 'input': value, 'context_contents': context_contents, 'spec_path': spec_path}


def validate_compiled_workflow(workflow):
    """Reject edited compiled input and stale frozen context bindings."""
    if not isinstance(workflow, dict):
        raise WorkflowError("Compiled workflow envelope is invalid")
    if 'frozen_source' in workflow:
        from .frozen_workflow import validate_frozen_workflow
        return validate_frozen_workflow(workflow)
    fields = {'schema', 'version', 'workflow_id', 'revision', 'workflow_hash', 'repository_root', 'input', 'context_contents', 'spec_path'}
    exact_keys(workflow, fields, 'compiled workflow', optional={'native_amendment'})
    if workflow.get('schema') != 'spec-relay-workflow-v2-compiled' or type(workflow.get('version')) is not int or workflow.get('version') != 2:
        raise WorkflowError("Compiled workflow envelope is invalid")
    value = workflow.get('input')
    root = Path(filesystem_path(workflow.get('repository_root'), 'Compiled repository root')).resolve()
    if not root.is_absolute():
        raise WorkflowError("Compiled workflow repository root is invalid")
    fresh = compile_workflow(value, root)
    derived = {'workflow_id': fresh['workflow_id'], 'revision': fresh['revision'], 'workflow_hash': fresh['workflow_hash'],
               'spec_path': fresh['spec_path'], 'context_contents': fresh['context_contents']}
    if any(workflow.get(key) != expected for key, expected in derived.items()) or Path(filesystem_path(value['repository']['root'], 'Declared repository root')).resolve() != root:
        raise WorkflowError("Compiled workflow fields do not match strict input validation")
    if 'native_amendment' in workflow:
        from .native_amendments import validate_effective_amendment_metadata
        validate_effective_amendment_metadata(workflow, root)
    return root
