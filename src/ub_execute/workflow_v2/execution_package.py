"""Deterministic, read-only compilation of Bog Forge execution packages.

Compilation validates package structure and records blockers. It does not
prepare, adopt, dispatch, or claim that evidence exists.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess

from .contracts import WorkflowError, canonical_bytes, digest_json, exact_keys, normalized_repo_path, sha256
from .approval_envelope import verify_host_authority_receipt
from .package_readiness import _load, inspect_package
from .package_projection import validate_projections

_PACKAGE_FIELDS = {'schema', 'version', 'status', 'execution_ready', 'package_root',
                   'repository_root', 'artifact_sha256', 'spec_sha256', 'task_pack_sha256',
                   'package_sha256', 'policy_sha256', 'baseline_sha256', 'approval_verified',
                   'host_receipt_bound', 'projection_set_sha256', 'projection_validation',
                   'projection_slots', 'derived_execution_map', 'graph', 'tasks', 'blockers',
                   'admission_inputs', 'execution_package_sha256'}
_ADMISSION_INPUT_FIELDS = {'approval', 'authority_receipt', 'policy', 'baseline',
                           'projections', 'parent_capabilities'}
_MAX_EXECUTION_PACKAGE_BYTES = 64 * 1024 * 1024


def _artifact_hashes(package):
    result = {}
    for name in ('spec.json', 'tasks.json', 'context.json', 'context_manifest.json',
                 'traceability_matrix.json', 'spec-relay-v2/handoff.json',
                 'spec-relay-v2/task-map.json'):
        _value, digest = _load(package, name, required=False)
        if digest is not None:
            result[name] = digest
    total = 0
    count = 0
    for folder, directories, files in os.walk(package, followlinks=False):
        folder_path = Path(folder)
        for name in directories:
            if (folder_path / name).is_symlink():
                raise WorkflowError('Package artifacts cannot use directory symlinks.')
        for name in files:
            path = folder_path / name
            if path.is_symlink() or not path.is_file():
                raise WorkflowError('Package artifacts cannot use file symlinks.')
            relative = path.relative_to(package).as_posix()
            raw = path.read_bytes()
            total += len(raw)
            count += 1
            if total > 64 * 1024 * 1024 or count > 4096:
                raise WorkflowError('The execution package exceeds its artifact limits.')
            result[relative] = hashlib.sha256(raw).hexdigest()
    return result


def _links(task, requirements):
    """Return explicit structural links; never synthesize oracle evidence."""
    linked = []
    declared_acceptance = task.get('acceptanceRefs', [])
    if not isinstance(declared_acceptance, list) or any(not isinstance(value, str) for value in declared_acceptance):
        raise WorkflowError(f"Task {task['id']} has invalid acceptance references")
    if len(declared_acceptance) != len(set(declared_acceptance)):
        raise WorkflowError(f"Task {task['id']} has duplicate acceptance references")
    for req_id in task['requirementIds']:
        req = requirements[req_id]
        acceptance = req.get('acceptance')
        if not isinstance(acceptance, list):
            acceptance = []
        acceptance_items = []
        for index, statement in enumerate(acceptance, 1):
            if not isinstance(statement, str) or not statement.strip():
                raise WorkflowError(f"Requirement {req_id} has an invalid acceptance criterion")
            aid = f'{req_id}-AC{index:02d}'
            acceptance_items.append({'id': aid, 'statement_sha256': digest_json(statement)})
        referenced = [item for item in acceptance_items if item['id'] in declared_acceptance]
        linked.append({'requirement_id': req_id,
                       'statement_sha256': digest_json(req.get('behavior', req.get('text', ''))),
                       'acceptance': referenced,
                       'acceptance_link_status': 'linked' if referenced else 'missing',
                       'oracle_status': 'not_bound',
                       'evidence_status': 'not_materialized'})
    known_acceptance = {acceptance['id'] for entry in linked for acceptance in entry['acceptance']}
    unknown = set(declared_acceptance) - known_acceptance
    if unknown:
        raise WorkflowError(f"Task {task['id']} has acceptance references outside its requirement links")
    return linked


def _proof_links(task, projection):
    profile = projection.get('safeguards_profile') if isinstance(projection, dict) else None
    contracts = profile.get('proof_contracts') if isinstance(profile, dict) else None
    if not isinstance(contracts, list):
        return []
    links = []
    for proof in contracts:
        if not isinstance(proof, dict):
            continue
        requirement_id = proof.get('requirement_id')
        oracle = proof.get('oracle')
        links.append({'proof_id': proof.get('id'), 'requirement_id': requirement_id,
                      'expected_behavior': proof.get('expected_behavior'),
                      'expected_behavior_sha256': digest_json(proof.get('expected_behavior'))
                      if isinstance(proof.get('expected_behavior'), str) else None,
                      'oracle_path': oracle.get('path') if isinstance(oracle, dict) else None,
                      'oracle_sha256': oracle.get('sha256') if isinstance(oracle, dict) else None,
                      'oracle_independent_source': oracle.get('independent_source') if isinstance(oracle, dict) else None,
                      'semantic_review_status': 'review_required',
                      'current_binding_status': 'bound' if isinstance(requirement_id, str) and
                      isinstance(oracle, dict) and isinstance(oracle.get('sha256'), str) and
                      isinstance(proof.get('expected_behavior'), str) else 'incomplete'})
    return links


def _approval_matches(approval, repository, package_root, artifact_hashes):
    """Check approval paths and hashes against one exact repository package."""
    if not isinstance(approval, dict) or approval.get('decision') != 'approved' or approval.get('authority') != 'user':
        return False
    schema = approval.get('schema')
    if schema == 'delegation-plan-review':
        if type(approval.get('version')) is not int or approval['version'] != 1:
            return False
    elif schema == 'delegation-pilot-spec-approval-v1':
        # This adapter accepts the historical unversioned record. The current
        # host receipt still supplies exact package, policy, and baseline hashes.
        if 'version' in approval and (type(approval['version']) is not int or approval['version'] != 1):
            return False
    else:
        return False
    reviewed = approval.get('reviewed_artifacts')
    spec_binding = reviewed.get('spec') if isinstance(reviewed, dict) else None
    if (not isinstance(spec_binding, dict) or spec_binding.get('path') != package_root + '/spec.json'
            or spec_binding.get('sha256') != artifact_hashes.get('spec.json')):
        return False
    declared = reviewed.get('package', {})
    if not isinstance(declared, dict):
        return False
    for path, binding in declared.items():
        if (not isinstance(path, str) or not isinstance(binding, dict)
                or not isinstance(binding.get('sha256'), str)
                or not re.fullmatch(r'[a-f0-9]{64}', binding['sha256'])
                or type(binding.get('bytes')) is not int or binding['bytes'] < 0):
            return False
        try:
            normalized_repo_path(path, 'approval artifact path')
            if not path.startswith(package_root + '/'):
                return False
            candidate = repository
            for part in Path(path).parts:
                candidate = candidate / part
                if candidate.is_symlink():
                    return False
            if not candidate.is_file():
                return False
            raw = candidate.read_bytes()
        except (OSError, TypeError, ValueError, WorkflowError):
            return False
        if hashlib.sha256(raw).hexdigest() != binding['sha256']:
            return False
        if len(raw) != binding['bytes']:
            return False
    if declared:
        required = {package_root + '/spec.json', package_root + '/tasks.json'}
        if not required <= set(declared):
            return False
    # Legacy review records bind only the spec. The explicit host receipt below
    # supplies the package and policy bindings for that schema adapter.
    return True


def _valid_receipt(receipt, package_sha, policy_sha, baseline_sha):
    return verify_host_authority_receipt(receipt, package_sha256=package_sha,
                                         policy_sha256=policy_sha,
                                         baseline_sha256=baseline_sha)


def _validate_policy(policy, task_ids):
    allowed_policy_fields = {'schema', 'version', 'budgets', 'final_acceptance', 'integration_ref'}
    if (not isinstance(policy, dict) or not {'schema', 'version', 'budgets'} <= set(policy)
            or set(policy) - allowed_policy_fields
            or policy.get('schema') != 'bog-forge-execution-policy'
            or type(policy.get('version')) is not int or policy.get('version') != 1
            or not isinstance(policy.get('budgets'), dict)):
        return None, [{'code': 'approved_budget_missing', 'owner': 'planning', 'evidence_ref': None,
                       'resolution': 'Bind finite resource limits for every task.'}]
    budgets = policy['budgets']
    if set(budgets) != set(task_ids):
        return None, [{'code': 'budget_task_set_mismatch', 'owner': 'planning', 'evidence_ref': None,
                       'resolution': 'Set one budget for each task and no other task.'}]
    allowed = {'max_attempts', 'max_calls', 'max_tokens', 'spend_microusd', 'max_seconds'}
    for task_id, budget in budgets.items():
        if (not isinstance(budget, dict) or not {'max_attempts', 'max_calls'} <= set(budget) or set(budget) - allowed
                or any(type(value) is not int or value <= 0 for value in budget.values())):
            return None, [{'code': 'invalid_task_budget', 'task_id': task_id, 'owner': 'planning',
                           'evidence_ref': None, 'resolution': 'Use positive finite integer budget limits.'}]
    return budgets, []


def validate_integration_ref(repository_root, ref, *, reject_checked_out=True):
    """Check a configured integration ref before expected-old Git CAS."""
    if (not isinstance(ref, str) or not
            (ref.startswith('refs/spec-relay/') or ref.startswith('refs/heads/'))):
        raise WorkflowError('The integration ref must use refs/spec-relay/ or refs/heads/.')
    result = subprocess.run(['git', '-C', str(repository_root), 'check-ref-format', ref],
                            capture_output=True, text=True, timeout=5, check=False)
    if result.returncode != 0:
        raise WorkflowError('The integration ref name is invalid.')
    checked_out = False
    if reject_checked_out:
        worktrees = subprocess.run(['git', '-C', str(repository_root), 'worktree', 'list', '--porcelain'],
                                   capture_output=True, text=True, timeout=5, check=False)
        if worktrees.returncode != 0:
            raise WorkflowError('Checked-out worktree refs cannot be inspected.')
        checked_out = any(line == 'branch ' + ref for line in worktrees.stdout.splitlines())
        if checked_out:
            raise WorkflowError('The integration ref cannot be the checked-out branch.')
    return {'ref': ref, 'checked_out': checked_out}


def _current_dirty_manifest(repository_root):
    try:
        changed = subprocess.run(['git', '-C', str(repository_root), 'diff', 'HEAD', '--name-only', '-z'],
                                 capture_output=True, timeout=10, check=False)
        untracked = subprocess.run(['git', '-C', str(repository_root), 'ls-files', '--others',
                                    '--exclude-standard', '-z'], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkflowError('The repository dirty state cannot be read.') from exc
    if changed.returncode != 0 or untracked.returncode != 0:
        raise WorkflowError('The repository dirty state cannot be read.')
    changed_paths = {value.decode('utf-8') for value in changed.stdout.split(b'\0') if value}
    untracked_paths = {value.decode('utf-8') for value in untracked.stdout.split(b'\0') if value}
    entries = []
    for path in sorted(changed_paths | untracked_paths):
        normalized_repo_path(path, 'dirty file path')
        target = Path(repository_root) / path
        if target.is_symlink():
            raise WorkflowError('Dirty files cannot be symlinks.')
        if not target.exists():
            entry = {'path': path, 'status': 'deleted', 'sha256': None}
        elif not target.is_file():
            raise WorkflowError('Dirty paths must name regular files.')
        else:
            entry = {'path': path, 'status': 'added' if path in untracked_paths else 'modified',
                     'sha256': sha256(target.read_bytes())}
        entries.append(entry)
    return entries


def _validate_baseline(baseline, repository_root, *, verify_dirty=True):
    if not isinstance(baseline, dict):
        return False
    root = baseline.get('repository_root')
    revision = baseline.get('git_sha')
    if (not isinstance(root, str) or not Path(root).is_absolute()
            or Path(root).resolve() != Path(repository_root).resolve()
            or not isinstance(revision, str)
            or re.fullmatch(r'(?:[a-f0-9]{40}|[a-f0-9]{64})', revision) is None):
        return False
    try:
        result = subprocess.run(['git', 'rev-parse', '--verify', 'HEAD'], cwd=repository_root,
                                capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0 or result.stdout.strip() != revision:
        return False
    if 'dirty_manifest' in baseline and verify_dirty:
        dirty = baseline['dirty_manifest']
        if not isinstance(dirty, list) or dirty != _current_dirty_manifest(repository_root):
            return False
    return True


def compile_execution_package(package_dir, repository_root, *, projections=None,
                              approval=None, authority_receipt=None, policy=None,
                              baseline=None, parent_capabilities=None, _verify_dirty_state=True):
    """Compile a deterministic execution package and return structured blockers.

    ``authority_receipt`` is a cooperative host receipt tied to the current
    user instruction. It is not a signature. Execution readiness remains false
    until proof, review, runner, baseline, and runtime capabilities are bound.
    """
    report = inspect_package(str(package_dir), str(repository_root))
    package = Path(package_dir).resolve()
    repository = Path(repository_root).resolve()
    spec, spec_hash = _load(package, 'spec.json')
    pack, task_hash = _load(package, 'tasks.json')
    requirements = {item['id']: item for item in spec['requirements']}
    canonical = {item['id']: item for item in pack['tasks']}
    artifact_hashes = _artifact_hashes(package)
    package_root = package.relative_to(repository).as_posix()
    package_sha = digest_json(artifact_hashes)
    task_ids = [item['id'] for item in pack['tasks']]
    budget_map, budget_errors = _validate_policy(policy, task_ids)
    if isinstance(policy, dict) and 'integration_ref' in policy:
        try:
            validate_integration_ref(repository, policy['integration_ref'], reject_checked_out=False)
        except (WorkflowError, OSError, subprocess.SubprocessError) as exc:
            budget_errors = list(budget_errors) + [{'code': 'integration_ref_invalid', 'owner': 'planning',
                                                    'evidence_ref': None, 'resolution': str(exc)}]
    policy_sha = digest_json(policy) if isinstance(policy, dict) else None
    baseline_ok = _validate_baseline(baseline, repository, verify_dirty=_verify_dirty_state)
    baseline_sha = digest_json(baseline) if isinstance(baseline, dict) else None
    receipt_ok = _valid_receipt(authority_receipt, package_sha, policy_sha, baseline_sha)
    approval_ok = (_approval_matches(approval, repository, package_root, artifact_hashes)
                   and receipt_ok)
    all_acceptance_ids = set()
    for requirement in spec['requirements']:
        acceptance = requirement.get('acceptance', [])
        if not isinstance(acceptance, list):
            raise WorkflowError(f"Requirement {requirement['id']} has an invalid acceptance list")
        for index, statement in enumerate(acceptance, 1):
            if not isinstance(statement, str) or not statement.strip():
                raise WorkflowError(f"Requirement {requirement['id']} has an invalid acceptance criterion")
            all_acceptance_ids.add(f"{requirement['id']}-AC{index:02d}")
    tasks = []
    graph = []
    linked_acceptance_ids = set()
    for item in pack['tasks']:
        task_id = item['id']
        declared = []
        for field in ('targetFiles', 'testFiles'):
            for entry in item.get(field, []):
                if isinstance(entry, dict) and isinstance(entry.get('path'), str):
                    declared.append(entry['path'])
        tdd = item.get('tdd', {})
        if isinstance(tdd, dict):
            for entry in tdd.get('testFiles', []):
                if isinstance(entry, dict) and isinstance(entry.get('path'), str):
                    declared.append(entry['path'])
        scope = sorted(set(declared))
        kind = 'manual' if item.get('phase') in ('manual', 'human') or (isinstance(tdd, dict) and tdd.get('kind') == 'manual') else 'automated'
        blockers = []
        if not receipt_ok:
            blockers.append({'code': 'host_authority_receipt_missing', 'owner': 'host', 'evidence_ref': None,
                             'resolution': 'Bind the current user instruction to the exact package digest.'})
        if not approval_ok:
            blockers.append({'code': 'package_approval_missing', 'owner': 'user', 'evidence_ref': None,
                             'resolution': 'Provide approval bound to the compiled package and policy.'})
        if kind == 'manual':
            blockers.append({'code': 'manual_task_requires_evidence_contract', 'owner': 'planning', 'evidence_ref': None,
                             'resolution': 'Define a supported human evidence contract.'})
        if not scope:
            blockers.append({'code': 'task_scope_missing', 'owner': 'planning', 'evidence_ref': None,
                             'resolution': 'Declare exact repository-relative task paths.'})
        blockers.extend(budget_errors)
        if not baseline_ok:
            blockers.append({'code': 'repository_baseline_unbound', 'owner': 'host', 'evidence_ref': None,
                             'resolution': 'Bind the repository root and current Git revision.'})
        projection_set = projections if isinstance(projections, dict) and projections.get('schema') == 'bog-forge-v2-task-projections' else None
        projection = projection_set.get('inputs', {}).get(task_id) if projection_set and isinstance(projection_set.get('inputs'), dict) else None
        if projection is None:
            blockers.append({'code': 'task_projection_missing', 'owner': 'compiler', 'evidence_ref': None,
                             'resolution': 'Provide one exact single-task workflow projection.'})
        elif not isinstance(projection, dict) or not isinstance(projection.get('safeguards_profile'), dict) or not projection['safeguards_profile'].get('proof_contracts'):
            blockers.append({'code': 'proof_oracle_contract_missing', 'owner': 'proof_setup', 'evidence_ref': None,
                             'resolution': 'Bind supported proof, independent oracle, and calibration evidence.'})
        if (not isinstance(parent_capabilities, dict) or parent_capabilities.get('status') != 'validated'
                or not isinstance(parent_capabilities.get('runtime_sha256'), str)
                or not re.fullmatch(r'[a-f0-9]{64}', parent_capabilities['runtime_sha256'])
                or parent_capabilities.get('projection_set_sha256') != (digest_json(projections) if isinstance(projections, dict) else None)):
            blockers.append({'code': 'parent_runtime_capability_unverified', 'owner': 'runtime', 'evidence_ref': None,
                             'resolution': 'Validate the projection against supported runtime capabilities.'})
        requirement_links = _links(item, requirements)
        linked_acceptance_ids.update(acceptance['id'] for link in requirement_links
                                     for acceptance in link['acceptance'])
        for link in requirement_links:
            if not link['acceptance']:
                blockers.append({'code': 'task_requirement_acceptance_missing',
                                 'requirement_id': link['requirement_id'], 'owner': 'planning',
                                 'evidence_ref': None,
                                 'resolution': 'Link at least one canonical acceptance criterion to this task requirement.'})
        tasks.append({'id': task_id, 'kind': kind, 'dependencies': list(item['dependencies']),
                      'requirement_ids': list(item['requirementIds']), 'scope': scope,
                      'requirement_links': requirement_links,
                      'proof_links': _proof_links(item, projection),
                      'budget': budget_map.get(task_id) if budget_map else None,
                      'projection': projection, 'status': 'blocked' if blockers else 'structure_ready',
                      'blockers': blockers})
        graph.append({'id': task_id, 'dependencies': list(item['dependencies']), 'scope': scope})
    orphan_acceptance = sorted(all_acceptance_ids - linked_acceptance_ids)
    for criterion_id in orphan_acceptance:
        report['blockers'].append({'code': 'acceptance_criterion_unlinked',
                                   'criterion_id': criterion_id,
                                   'reason': 'Every canonical acceptance criterion must link to a task.'})
    projection_validation = None
    if projections is not None:
        try:
            projection_validation = validate_projections(str(package), str(repository_root), projections)
        except WorkflowError as exc:
            projection_validation = {'status': 'invalid', 'error': str(exc)}
            for task in tasks:
                task['blockers'].append({'code': 'projection_contract_invalid', 'owner': 'compiler',
                                         'evidence_ref': None, 'resolution': str(exc)})
    derived_handoff = bool(projection_validation and projection_validation.get('status') == 'blocked_not_authorized'
                           and isinstance(projections, dict))
    decision_blockers = [b for b in report['blockers'] if b['code'] == 'decision_unresolved']
    for task in tasks:
        task['blockers'].extend({'code': 'unresolved_product_decision', 'decision_id': b['decision_id'], 'owner': 'user',
                                 'evidence_ref': None, 'resolution': 'Record the approved decision disposition.'}
                                for b in decision_blockers)
    report_blockers = [b for b in report['blockers']
                       if b['code'] not in ('approval_not_checked', 'execution_compiler_unavailable')
                       and not (derived_handoff and b['code'] in ('handoff_missing', 'handoff_unsupported', 'handoff_bindings_unverified'))]
    if not approval_ok:
        report_blockers.append({'code': 'approval_or_receipt_binding_failed',
                                'reason': 'Approval, package, policy, and baseline must share one current user receipt.'})
    blockers = report_blockers + [{'code': b['code'], 'task_id': task['id'], 'owner': b.get('owner'),
                                             'evidence_ref': b.get('evidence_ref'), 'resolution': b.get('resolution')}
                                            for task in tasks for b in task['blockers']]
    projection_sha = digest_json(projections) if isinstance(projections, dict) else None
    for task in tasks:
        task['status'] = 'blocked' if task['blockers'] else 'projection_validated'
    result = {'schema': 'bog-forge-execution-package', 'version': 1,
              'status': 'package_validated' if projection_validation and projection_validation.get('status') == 'blocked_not_authorized' and not decision_blockers else ('approved' if approval_ok else 'blocked'),
              'execution_ready': False, 'package_root': package_root,
              'repository_root': str(Path(repository_root).resolve()),
              'artifact_sha256': artifact_hashes, 'spec_sha256': spec_hash, 'task_pack_sha256': task_hash,
              'package_sha256': package_sha, 'policy_sha256': policy_sha,
              'baseline_sha256': baseline_sha,
              'approval_verified': approval_ok, 'host_receipt_bound': receipt_ok,
              'projection_set_sha256': projection_sha, 'projection_validation': projection_validation,
              'projection_slots': [{'task_id': task['id'], 'required_scope': task['scope'],
                                    'required_requirement_ids': task['requirement_ids'],
                                    'slot_sha256': digest_json({'task_id': task['id'], 'scope': task['scope'],
                                                                'requirement_ids': task['requirement_ids']})}
                                   for task in tasks],
              'derived_execution_map': {'schema': 'bog-forge-derived-execution-map', 'version': 1,
                                        'source_task_pack_sha256': task_hash,
                                        'source_handoff_sha256': artifact_hashes.get('spec-relay-v2/handoff.json'),
                                        'projection_set_sha256': projection_sha, 'tasks': graph},
              'graph': graph, 'tasks': tasks, 'blockers': blockers,
              'admission_inputs': {'approval': approval, 'authority_receipt': authority_receipt,
                                   'policy': policy, 'baseline': baseline,
                                   'projections': projections, 'parent_capabilities': parent_capabilities}}
    result['execution_package_sha256'] = digest_json(result)
    # This compiler deliberately has no path to execution readiness: independent
    # semantic review and snapshot fencing are outside package compilation.
    return result


def validate_execution_package(package):
    """Replay package admission against current source files and exact saved inputs.

    This proves that the package fields match the current package and inputs. It
    does not authenticate a host receipt or prove that its user source is true.
    A trusted parent must check those authority claims before dispatch.
    """
    try:
        raw = canonical_bytes(package)
    except WorkflowError as exc:
        raise WorkflowError('The execution package is not canonical JSON.') from exc
    if len(raw) > _MAX_EXECUTION_PACKAGE_BYTES:
        raise WorkflowError('The execution package exceeds its size limit.')
    exact_keys(package, _PACKAGE_FIELDS, 'Execution package')
    if (package['schema'] != 'bog-forge-execution-package'
            or type(package['version']) is not int or package['version'] != 1
            or type(package['execution_ready']) is not bool
            or package['execution_ready'] is not False):
        raise WorkflowError('The execution package schema or readiness state is unsupported.')
    if (not isinstance(package['repository_root'], str) or not Path(package['repository_root']).is_absolute()
            or not isinstance(package['package_root'], str)):
        raise WorkflowError('The execution package root binding is invalid.')
    try:
        normalized_repo_path(package['package_root'], 'execution package root')
    except WorkflowError as exc:
        raise WorkflowError('The execution package root binding is invalid.') from exc
    inputs = package['admission_inputs']
    exact_keys(inputs, _ADMISSION_INPUT_FIELDS, 'Execution package admission inputs')
    expected_digest = digest_json({key: value for key, value in package.items()
                                   if key != 'execution_package_sha256'})
    if package['execution_package_sha256'] != expected_digest:
        raise WorkflowError('The execution package digest is invalid.')
    replay = compile_execution_package(
        str(Path(package['repository_root']) / package['package_root']),
        package['repository_root'], projections=inputs['projections'],
        approval=inputs['approval'], authority_receipt=inputs['authority_receipt'],
        policy=inputs['policy'], baseline=inputs['baseline'],
        parent_capabilities=inputs['parent_capabilities'], _verify_dirty_state=False)
    if canonical_bytes(replay) != raw:
        raise WorkflowError('The execution package does not match current package files and admission inputs.')
    return {'valid': True, 'execution_package_sha256': expected_digest,
            'execution_ready': False, 'authority_authenticated': False}
