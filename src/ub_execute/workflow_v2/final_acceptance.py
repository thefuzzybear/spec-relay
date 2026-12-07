"""Read-only final acceptance gate for one verified parent candidate."""
from pathlib import Path
from pathlib import PurePosixPath
import re
import stat

from . import checks
from .contracts import WorkflowError, digest_json, exact_keys, normalized_repo_path, sha256, strict_loads
from .execution_package import validate_execution_package
from .snapshot_execution import validate_receipt, validate_snapshot

_LUNA_ROLES = frozenset({'intent_requirements', 'components_workflows', 'data_evidence',
                         'security_governance', 'implementation_resilience'})
_CHECK_FIELDS = {'id', 'kind', 'argv', 'cwd', 'environment', 'timeout_seconds', 'report',
                 'writable_paths', 'read_paths'}
_MANIFEST_CHECK_FIELDS = {'id', 'argv', 'cwd', 'environment', 'timeout_seconds',
                          'writable_paths', 'read_paths'}
_REVIEW_FIELDS = {'schema', 'version', 'model_family', 'role', 'reviewer_id', 'decision',
                  'source_sha256', 'commit', 'checks_sha256', 'requested_model',
                  'reported_model', 'report_source', 'cost', 'model_attested',
                  'walkthrough_sha256', 'observation_source', 'tool_refs'}
_WALKTHROUGH_FIELDS = {'schema', 'version', 'status', 'served_build_commit',
                       'source_sha256', 'criteria'}
_CRITERION_FIELDS = {'criterion_id', 'status', 'served_build_commit', 'mode', 'evidence'}
_EVIDENCE_FIELDS = {'path', 'sha256', 'media_type'}
_MAX_FINAL_CHECK_OUTPUT = 4 * 1024 * 1024


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def _fail(code, reason, **data):
    return {'code': code, 'reason': reason, **data}


def _final_contract(policy):
    contract = policy.get('final_acceptance') if isinstance(policy, dict) else None
    if not isinstance(contract, dict):
        return None, _fail('final_acceptance_policy_missing',
                           'The approved policy has no final acceptance contract.')
    try:
        exact_keys(contract, {'schema', 'version', 'checks', 'review_roles', 'terra_role', 'walkthrough_required'},
                   'Final acceptance contract')
    except WorkflowError as exc:
        return None, _fail('final_acceptance_policy_invalid', str(exc))
    if (contract['schema'] != 'bog-forge-final-acceptance-v1'
            or type(contract['version']) is not int or contract['version'] != 1
            or contract['review_roles'] != sorted(_LUNA_ROLES)
            or contract['terra_role'] != 'final_challenge'
            or contract['walkthrough_required'] is not True):
        return None, _fail('final_acceptance_policy_invalid', 'The final acceptance contract fields are unsupported.')
    if not isinstance(contract['checks'], list) or not contract['checks']:
        return None, _fail('final_acceptance_checks_missing', 'The final acceptance contract must name checks.')
    seen = set()
    supported = {'unittest': {'unittest-text'},
                 'command': {'process-exit-and-help-usage', 'exit-zero', 'vitest-json'},
                 'quality-suite': {'quality-suite-json'}}
    for item in contract['checks']:
        try:
            exact_keys(item, _CHECK_FIELDS, 'Final acceptance check')
        except WorkflowError as exc:
            return None, _fail('final_acceptance_check_invalid', str(exc))
        if (not isinstance(item['id'], str) or not item['id'] or item['id'] in seen
                or not isinstance(item['kind'], str) or item['kind'] not in supported
                or not isinstance(item['report'], dict)
                or set(item['report']) != {'format', 'minimum_tests'}
                or not isinstance(item['report']['format'], str)
                or item['report']['format'] not in supported[item['kind']]
                or type(item['report']['minimum_tests']) is not int or item['report']['minimum_tests'] < 0
                or not isinstance(item['argv'], list) or not item['argv']
                or any(not isinstance(arg, str) or not arg for arg in item['argv'])
                or not isinstance(item['cwd'], str)
                or (item['cwd'] != '.' and _unsafe_relative_path(item['cwd']))
                or not isinstance(item['environment'], dict)
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in item['environment'].items())
                or type(item['timeout_seconds']) is not int or not 1 <= item['timeout_seconds'] <= 300
                or not isinstance(item['writable_paths'], list)
                or any(not isinstance(path, str) or not path or PurePosixPath(path).is_absolute()
                       or any(part in ('', '.', '..') for part in path.split('/'))
                       for path in item['writable_paths'])
                or len(item['writable_paths']) != len(set(item['writable_paths']))
                or not isinstance(item['read_paths'], list)
                or any(not isinstance(path, str) or not path or
                       (not Path(path).is_absolute() and _unsafe_relative_path(path))
                       for path in item['read_paths'])
                or len(item['read_paths']) != len(set(item['read_paths']))):
            return None, _fail('final_acceptance_check_invalid', 'A final acceptance check has invalid values.')
        seen.add(item['id'])
    return contract, None


def _canonical_criteria(execution_package):
    root = Path(execution_package['repository_root'])
    package_dir = root / execution_package['package_root']
    spec_path = package_dir / 'spec.json'
    if spec_path.is_symlink() or not spec_path.is_file():
        raise WorkflowError('The canonical spec file is unavailable.')
    raw = spec_path.read_bytes()
    if sha256(raw) != execution_package['spec_sha256']:
        raise WorkflowError('The canonical spec digest does not match the execution package.')
    spec = strict_loads(raw.decode('utf-8'))
    requirements = spec.get('requirements') if isinstance(spec, dict) else None
    if not isinstance(requirements, list):
        raise WorkflowError('The canonical spec has no requirements list.')
    criteria = {}
    for requirement in requirements:
        if not isinstance(requirement, dict) or not isinstance(requirement.get('id'), str):
            raise WorkflowError('A canonical requirement is invalid.')
        acceptance = requirement.get('acceptance', [])
        if not isinstance(acceptance, list):
            raise WorkflowError('A requirement acceptance list is invalid.')
        for index, statement in enumerate(acceptance, 1):
            criterion_id = f"{requirement['id']}-AC{index:02d}"
            if criterion_id in criteria:
                raise WorkflowError('Canonical acceptance criterion IDs are duplicated.')
            criteria[criterion_id] = {'requirement_id': requirement['id'],
                                      'statement_sha256': digest_json(statement)}
    if not criteria:
        raise WorkflowError('The canonical spec has no acceptance criteria.')
    return criteria


def _unsafe_relative_path(path):
    try:
        normalized_repo_path(path, 'final check path')
        return False
    except WorkflowError:
        return True


def _check_cwd(snapshot, check):
    workspace = Path(snapshot['workspace']).resolve(strict=True)
    if check['cwd'] == '.':
        return workspace
    cwd = (workspace / check['cwd']).resolve(strict=True)
    if cwd != workspace and workspace not in cwd.parents:
        raise WorkflowError('A final check working directory escapes the snapshot.')
    return cwd


def _resolved_check_path(snapshot, check, path):
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = _check_cwd(snapshot, check) / candidate
    return candidate.resolve(strict=True)


def _receipt_matches_check(receipt, snapshot, check):
    """Bind a valid host receipt to the exact approved argv, env, and cwd."""
    if (receipt.get('argv_sha256') != digest_json(check['argv'])
            or receipt.get('environment_sha256') != digest_json(check['environment'])):
        return False
    try:
        launch = strict_loads(Path(receipt['launch_record']).read_text(encoding='utf-8'))
        return (isinstance(launch, dict)
                and launch.get('cwd') == str(_check_cwd(snapshot, check)))
    except (OSError, ValueError, TypeError, KeyError, WorkflowError):
        return False


def _check_manifest(contract, snapshot, check_manifest, check_results):
    if not isinstance(check_manifest, dict) or set(check_manifest) != {'schema', 'bindings', 'checks'}:
        raise WorkflowError('The final check manifest is invalid.')
    if (check_manifest.get('schema') != 'workflow-v2-check-manifest'
            or check_manifest['bindings'] != snapshot['source']['bindings']
            or not isinstance(check_manifest['checks'], list)):
        raise WorkflowError('The final check manifest does not bind this snapshot.')
    expected = {item['id']: item for item in contract['checks']}
    actual = {}
    for item in check_manifest['checks']:
        if not isinstance(item, dict) or set(item) != _MANIFEST_CHECK_FIELDS:
            raise WorkflowError('A manifest check has invalid fields.')
        if not isinstance(item.get('id'), str) or item['id'] in actual:
            raise WorkflowError('Manifest check IDs must be unique.')
        actual[item['id']] = item
    if set(actual) != set(expected):
        raise WorkflowError('The final check manifest does not match the approved check set.')
    for check_id, policy_check in expected.items():
        manifest_check = actual[check_id]
        for field in _MANIFEST_CHECK_FIELDS:
            if manifest_check[field] != policy_check[field]:
                raise WorkflowError(f'Check {check_id} does not match the approved manifest contract.')
        output_links = {item['path']: item['target'] for item in snapshot.get('output_links', [])}
        if any(path not in output_links for path in policy_check['writable_paths']):
            raise WorkflowError(f'Check {check_id} writable paths must name declared snapshot output links.')
        cwd = _check_cwd(snapshot, policy_check)
        for path in policy_check['writable_paths']:
            target = Path(output_links[path])
            if (target.is_symlink() or not target.is_dir()
                    or stat.S_IMODE(target.stat().st_mode) & 0o077):
                raise WorkflowError(f'Check {check_id} output target is not private.')
            if _resolved_check_path(snapshot, policy_check, path) != target.resolve(strict=True):
                raise WorkflowError(f'Check {check_id} output path does not resolve to its declared output link.')
    if not isinstance(check_results, list):
        raise WorkflowError('Check results must be a list.')
    result_by_id = {}
    for result in check_results:
        if not isinstance(result, dict) or set(result) != {'check_id', 'manifest_sha256', 'receipt', 'passed'}:
            raise WorkflowError('A check result has invalid fields.')
        check_id = result['check_id']
        if check_id not in expected or check_id in result_by_id:
            raise WorkflowError('Each approved check must have one result.')
        result_by_id[check_id] = result
    if set(result_by_id) != set(expected):
        raise WorkflowError('A required final check result is missing.')
    manifest_sha = digest_json(check_manifest)
    receipts = []
    parsed_reports = []
    for check_id in sorted(expected):
        result = result_by_id[check_id]
        receipt = result['receipt']
        policy_check = expected[check_id]
        expected_writable = [str(_resolved_check_path(snapshot, policy_check, path))
                             for path in policy_check['writable_paths']]
        expected_read = [str(_resolved_check_path(snapshot, policy_check, path))
                         for path in policy_check['read_paths']]
        if (result['manifest_sha256'] != manifest_sha or result['passed'] is not True
                or not validate_receipt(snapshot, receipt)
                or not _receipt_matches_check(receipt, snapshot, policy_check)
                or receipt.get('sandbox_enforced') is not True
                or receipt.get('timed_out') is not False or receipt.get('cancelled') is not False
                or receipt.get('exit_code') != 0 or receipt.get('snapshot_valid') is not True
                or receipt.get('output_total_bytes') != receipt.get('output_bytes')
                or receipt.get('output_bytes', _MAX_FINAL_CHECK_OUTPUT + 1) > _MAX_FINAL_CHECK_OUTPUT
                or receipt.get('writable_paths') != expected_writable
                or receipt.get('read_paths') != expected_read):
            raise WorkflowError(f'Check {check_id} has no current clean sandbox receipt.')
        log_path = Path(receipt['log_path'])
        if log_path.is_symlink() or not log_path.is_file():
            raise WorkflowError(f'Check {check_id} output log is unavailable.')
        output = log_path.read_bytes().decode('utf-8', errors='replace')
        passed, parsed = checks._parse_report(expected[check_id], output, receipt['exit_code'])
        if not passed:
            raise WorkflowError(f'Check {check_id} report failed validation: {parsed.get("reason")}.')
        receipts.append({'check_id': check_id, 'receipt_sha256': receipt['receipt_sha256']})
        parsed_reports.append({'check_id': check_id, 'report': parsed})
    check_receipts_sha = digest_json({'manifest_sha256': manifest_sha, 'receipts': receipts})
    return {'manifest_sha256': manifest_sha, 'check_receipts_sha256': check_receipts_sha,
            'check_ids': sorted(expected), 'parsed_reports': parsed_reports}


def _review_reports(reports, *, snapshot, checks_sha256, walkthrough_sha256,
                    walkthrough_criteria, owners):
    if not isinstance(reports, list) or len(reports) != 6:
        raise WorkflowError('Final acceptance needs five Luna reviews and one Terra challenge.')
    luna = {}
    reviewers = set()
    terra_position = None
    for index, report in enumerate(reports):
        if not isinstance(report, dict):
            raise WorkflowError('A review report is invalid.')
        family, role = report.get('model_family'), report.get('role')
        if family == 'luna' and isinstance(role, str) and role in _LUNA_ROLES:
            exact_keys(report, _REVIEW_FIELDS, 'Luna review report')
            if role in luna:
                raise WorkflowError('A Luna review role is duplicated.')
            luna[role] = report
        elif family == 'terra' and role == 'final_challenge':
            exact_keys(report, _REVIEW_FIELDS | {'luna_report_sha256s', 'check_receipts_sha256'}, 'Terra review report')
            if 'terra' in luna:
                raise WorkflowError('A Terra challenge is duplicated.')
            luna['terra'] = report
            terra_position = index
        else:
            raise WorkflowError('A review report has an unsupported family or role.')
    if set(luna) != _LUNA_ROLES | {'terra'}:
        raise WorkflowError('The final reviews do not contain each required role.')
    if terra_position != 5:
        raise WorkflowError('The Terra challenge must follow all five Luna reviews.')
    luna_hashes = {}
    for role in sorted(_LUNA_ROLES):
        report = luna[role]
        _validate_review_binding(report, family='luna', role=role, snapshot=snapshot,
                                 checks_sha256=checks_sha256, walkthrough_sha256=walkthrough_sha256,
                                 walkthrough_criteria=walkthrough_criteria, owners=owners)
        reviewer = report['reviewer_id']
        if reviewer in reviewers:
            raise WorkflowError('Each review must have a distinct reviewer.')
        reviewers.add(reviewer)
        luna_hashes[role] = digest_json(report)
    terra = luna['terra']
    _validate_review_binding(terra, family='terra', role='final_challenge', snapshot=snapshot,
                             checks_sha256=checks_sha256, walkthrough_sha256=walkthrough_sha256,
                             walkthrough_criteria=walkthrough_criteria, owners=owners)
    if terra['reviewer_id'] in reviewers:
        raise WorkflowError('The Terra reviewer must be distinct from all Luna reviewers.')
    if terra.get('luna_report_sha256s') != luna_hashes or terra.get('check_receipts_sha256') != checks_sha256:
        raise WorkflowError('The Terra challenge does not bind all current Luna reviews and check receipts.')
    return {'luna_report_sha256s': luna_hashes, 'terra_report_sha256': digest_json(terra),
            'reviewer_ids': sorted(reviewers | {terra['reviewer_id']}),
            'model_provenance': [{'role': report['role'], 'model_family': report['model_family'],
                                  'requested_model': report['requested_model'],
                                  'reported_model': report['reported_model'],
                                  'report_source': report['report_source'],
                                  'cost': report['cost'], 'model_attested': False,
                                  'observation_source': report['observation_source'],
                                  'tool_refs': report['tool_refs']}
                                 for report in reports]}


def _validate_review_binding(report, *, family, role, snapshot, checks_sha256,
                             walkthrough_sha256, walkthrough_criteria, owners):
    cost = report.get('cost') if isinstance(report, dict) else None
    cost_valid = cost == 'unknown'
    if isinstance(cost, dict) and set(cost) == {'unit', 'amount'}:
        cost_valid = (cost.get('unit') == 'microusd' and type(cost.get('amount')) is int
                      and cost['amount'] >= 0)
    requested_model = report.get('requested_model', '') if isinstance(report, dict) else ''
    family_match = (isinstance(requested_model, str)
                    and re.search(r'(?:^|[^a-z0-9])' + re.escape(family) + r'(?:$|[^a-z0-9])',
                                  requested_model.casefold()) is not None)
    if (report.get('schema') != 'bog-forge-final-review-v1'
            or type(report.get('version')) is not int or report['version'] != 1
            or report.get('model_family') != family or report.get('role') != role
            or report.get('decision') != 'approved'
            or report.get('source_sha256') != snapshot['source_sha256']
            or report.get('commit') != snapshot['source']['commit']
            or report.get('checks_sha256') != checks_sha256
            or report.get('walkthrough_sha256') != walkthrough_sha256
            or not isinstance(report.get('reviewer_id'), str) or not report['reviewer_id'].strip()
            or report['reviewer_id'] in owners
            or not isinstance(report.get('requested_model'), str) or not report['requested_model'].strip()
            or not family_match
            or (report.get('reported_model') is not None and
                (not isinstance(report['reported_model'], str) or not report['reported_model'].strip()))
            or not isinstance(report.get('report_source'), str) or not report['report_source'].strip()
            or not isinstance(report.get('observation_source'), str) or not report['observation_source'].strip()
            or not cost_valid
            or report.get('model_attested') is not False):
        raise WorkflowError(f'The {role} review does not bind current evidence or uses a task owner.')
    refs = report.get('tool_refs')
    if not isinstance(refs, list) or len(refs) != len(walkthrough_criteria):
        raise WorkflowError(f'The {role} review does not name every walkthrough artifact.')
    seen = set()
    expected = {criterion_id: artifact for criterion_id, artifact in walkthrough_criteria.items()}
    for ref in refs:
        exact_keys(ref, {'criterion_id', 'artifact_path', 'artifact_sha256', 'tool'}, 'Review tool reference')
        criterion_id = ref['criterion_id']
        if (criterion_id not in expected or criterion_id in seen
                or ref['artifact_path'] != expected[criterion_id]['path']
                or ref['artifact_sha256'] != expected[criterion_id]['sha256']
                or not isinstance(ref['tool'], str) or not ref['tool'].strip()):
            raise WorkflowError(f'The {role} review tool references do not bind walkthrough artifacts.')
        seen.add(criterion_id)


def _walkthrough(walkthrough, criteria, *, snapshot, private_root):
    if not isinstance(walkthrough, dict):
        raise WorkflowError('A served-build walkthrough is required.')
    exact_keys(walkthrough, _WALKTHROUGH_FIELDS, 'Served-build walkthrough')
    if (walkthrough['schema'] != 'bog-forge-served-build-walkthrough-v1'
            or type(walkthrough['version']) is not int or walkthrough['version'] != 1
            or walkthrough['status'] != 'passed'
            or walkthrough['served_build_commit'] != snapshot['source']['commit']
            or walkthrough['source_sha256'] != snapshot['source_sha256']
            or not isinstance(walkthrough['criteria'], list)):
        raise WorkflowError('The walkthrough does not bind the current served build.')
    root = Path(private_root)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise WorkflowError('The walkthrough artifact root must be a private directory.')
    if stat.S_IMODE(root.stat().st_mode) & 0o077:
        raise WorkflowError('The walkthrough artifact root permissions are not private.')
    artifacts = {}
    for item in walkthrough['criteria']:
        exact_keys(item, _CRITERION_FIELDS, 'Walkthrough criterion')
        criterion_id = item['criterion_id']
        if criterion_id not in criteria or criterion_id in artifacts:
            raise WorkflowError('Walkthrough criterion IDs must match the canonical spec exactly.')
        if (item['status'] != 'passed' or item['served_build_commit'] != snapshot['source']['commit']
                or item['mode'] != 'browser_walkthrough'):
            raise WorkflowError(f'Criterion {criterion_id} lacks served-build browser evidence.')
        evidence = item['evidence']
        exact_keys(evidence, _EVIDENCE_FIELDS, 'Walkthrough artifact')
        if (not isinstance(evidence['path'], str) or not Path(evidence['path']).is_absolute()
                or not _digest(evidence['sha256'])
                or evidence['media_type'] not in ('image/png', 'image/jpeg', 'video/webm', 'application/json')):
            raise WorkflowError(f'Criterion {criterion_id} has invalid private artifact metadata.')
        path = Path(evidence['path'])
        if path.is_symlink() or not path.is_file():
            raise WorkflowError(f'Criterion {criterion_id} artifact is not a regular file.')
        private_root = root.resolve(strict=True)
        if '..' in path.parts:
            raise WorkflowError(f'Criterion {criterion_id} artifact path is unsafe.')
        try:
            relative = path.relative_to(private_root)
        except ValueError as exc:
            raise WorkflowError(f'Criterion {criterion_id} artifact is outside the private root.') from exc
        current = private_root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise WorkflowError(f'Criterion {criterion_id} artifact path contains a symlink.')
        resolved = path.resolve(strict=True)
        if private_root not in resolved.parents:
            raise WorkflowError(f'Criterion {criterion_id} artifact is outside the private root.')
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077 or sha256(path.read_bytes()) != evidence['sha256']:
            raise WorkflowError(f'Criterion {criterion_id} artifact digest or permissions are invalid.')
        artifacts[criterion_id] = {'path': evidence['path'], 'sha256': evidence['sha256']}
    if set(artifacts) != set(criteria):
        missing = sorted(set(criteria) - set(artifacts))
        raise WorkflowError(f'The walkthrough omits canonical acceptance criteria: {", ".join(missing)}.')
    return {'served_build_commit': snapshot['source']['commit'], 'criteria': artifacts,
            'walkthrough_sha256': digest_json(walkthrough)}


def validate_final_acceptance(parent, snapshot, check_manifest, check_results,
                              review_reports, walkthrough):
    """Validate task, check, review, and served-build evidence without side effects.

    ``parent`` must map ``coordinator``, ``execution_package``,
    ``accepted_evidence_sha256``, and ``private_artifact_root`` to current host
    records. A passing report does not write the parent's durable acceptance marker.
    """
    blockers = []
    result = {'schema': 'bog-forge-final-acceptance-report', 'version': 1,
              'full_spec_accepted': False, 'blockers': blockers}
    try:
        if not isinstance(parent, dict):
            raise WorkflowError('Final acceptance parent inputs must be an object.')
        execution_package = parent.get('execution_package')
        validate_execution_package(execution_package)
        policy = execution_package['admission_inputs']['policy']
        contract, blocker = _final_contract(policy)
        if blocker:
            blockers.append(blocker)
            return result
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get('workspace'), str):
            raise WorkflowError('A current candidate snapshot is required.')
        if not validate_snapshot(snapshot, Path(snapshot['workspace']).parent):
            raise WorkflowError('The candidate snapshot is not current.')
        bindings = snapshot['source']['bindings']
        approval_sha = digest_json({'approval': execution_package['admission_inputs']['approval'],
                                    'authority_receipt': execution_package['admission_inputs']['authority_receipt']})
        if (bindings.get('package_sha256') != execution_package['package_sha256']
                or bindings.get('approval_sha256') != approval_sha
                or bindings.get('policy_sha256') != execution_package['policy_sha256']
                or bindings.get('evidence_sha256') != parent.get('accepted_evidence_sha256')
                or not _digest(parent.get('accepted_evidence_sha256'))):
            raise WorkflowError('The snapshot does not bind the current package, policy, baseline, and task evidence.')
        coordinator = parent.get('coordinator')
        if coordinator is None or not callable(getattr(coordinator, 'completion', None)):
            raise WorkflowError('A parent coordinator with current completion checks is required.')
        completion = coordinator.completion()
        task_ids = {task['id'] for task in execution_package['tasks']}
        statuses = coordinator.status()
        if (completion.get('tasks_complete') is not True or completion.get('blockers')
                or {item.get('id') for item in statuses} != task_ids
                or any(item.get('state') != 'accepted' for item in statuses)):
            raise WorkflowError('Every canonical task must have current verified acceptance.')
        expected_graph = {item['id']: {'dependencies': item['dependencies'], 'paths': item['scope']}
                          for item in execution_package['graph']}
        if coordinator.graph != expected_graph:
            raise WorkflowError('The parent coordinator graph differs from the approved execution package.')
        owners = {item.get('owner') for item in statuses if isinstance(item.get('owner'), str)}
        check_evidence = _check_manifest(contract, snapshot, check_manifest, check_results)
        criteria = _canonical_criteria(execution_package)
        walkthrough_report = _walkthrough(walkthrough, criteria, snapshot=snapshot,
                                           private_root=parent.get('private_artifact_root'))
        reviews = _review_reports(review_reports, snapshot=snapshot,
                                  checks_sha256=check_evidence['check_receipts_sha256'],
                                  walkthrough_sha256=walkthrough_report['walkthrough_sha256'],
                                  walkthrough_criteria=walkthrough_report['criteria'], owners=owners)
        result.update({'full_spec_accepted': True, 'status': 'accepted',
                       'snapshot_sha256': snapshot['manifest_sha256'],
                       'execution_package_sha256': execution_package['execution_package_sha256'],
                       'check_evidence': check_evidence, 'review_evidence': reviews,
                       'walkthrough_evidence': walkthrough_report, 'blockers': []})
        return result
    except (WorkflowError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        blockers.append(_fail('final_acceptance_blocked', str(exc)))
        result['status'] = 'blocked'
        return result
