"""Check approval bindings for a host-provided package snapshot.

The host owns both snapshot acquisition and the approval authority verifier.
This module does not authenticate a user or make a workflow executable.
"""
import json
import re

from .contracts import WorkflowError, digest_json, exact_keys, normalized_repo_path, sha256

_REQUIRED = frozenset({'spec.json', 'tasks.json', 'context.json', 'context_manifest.json',
                       'traceability_matrix.json', 'spec-relay-v2/handoff.json'})
_MAX_ARTIFACTS = 4096
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_MAX_CONTRACT_DEPTH = 64
_MAX_CONTRACT_NODES = 100000
_MAX_CONTRACT_BYTES = 4 * 1024 * 1024


def _bounded_contract(value):
    """Reject cycles and oversized JSON before canonical serialization."""
    stack = [(value, 0, False)]
    active = set()
    nodes = 0
    byte_count = 0
    while stack:
        item, depth, leaving = stack.pop()
        if leaving:
            active.remove(id(item))
            continue
        nodes += 1
        if nodes > _MAX_CONTRACT_NODES or depth > _MAX_CONTRACT_DEPTH:
            raise WorkflowError('The approval contract exceeds the structure limit.')
        if isinstance(item, str):
            if len(item) > _MAX_CONTRACT_BYTES:
                raise WorkflowError('The approval contract exceeds the byte limit.')
            try:
                byte_count += len(item.encode('utf-8'))
            except UnicodeEncodeError as exc:
                raise WorkflowError('The approval contract contains invalid text.') from exc
        elif item is None or type(item) in (bool, int):
            # Bound integer encoding without converting an arbitrarily large value.
            if type(item) is int and item.bit_length() > 4096:
                raise WorkflowError('The approval contract integer exceeds the limit.')
        elif isinstance(item, (list, dict)):
            if id(item) in active:
                raise WorkflowError('The approval contract cannot contain a cycle.')
            children = len(item) * (2 if isinstance(item, dict) else 1)
            if children > _MAX_CONTRACT_NODES - nodes:
                raise WorkflowError('The approval contract exceeds the structure limit.')
            active.add(id(item))
            stack.append((item, depth, True))
            if isinstance(item, dict):
                for key, child in item.items():
                    if not isinstance(key, str):
                        raise WorkflowError('The approval contract keys must be text.')
                    stack.append((key, depth + 1, False))
                    stack.append((child, depth + 1, False))
            else:
                stack.extend((child, depth + 1, False) for child in item)
            if len(stack) > _MAX_CONTRACT_NODES + _MAX_CONTRACT_DEPTH:
                raise WorkflowError('The approval contract exceeds the structure limit.')
        else:
            raise WorkflowError('The approval contract must contain JSON values.')
        if byte_count > _MAX_CONTRACT_BYTES:
            raise WorkflowError('The approval contract exceeds the byte limit.')
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    if len(encoded) > _MAX_CONTRACT_BYTES:
        raise WorkflowError('The approval contract exceeds the byte limit.')


def build_approval_subject(artifacts, policy, graph, projections, baseline):
    """Digest all supplied artifacts and the complete execution contract."""
    if not isinstance(artifacts, dict) or not _REQUIRED <= artifacts.keys() or len(artifacts) > _MAX_ARTIFACTS:
        raise WorkflowError('The approval snapshot needs all required package artifacts.')
    if any(not isinstance(value, dict) or not value for value in (policy, graph, projections, baseline)):
        raise WorkflowError('The approval policy, graph, projections, and baseline must be nonempty objects.')
    for value in (policy, graph, projections, baseline):
        _bounded_contract(value)
    total = 0
    manifest = {}
    for path, raw in artifacts.items():
        normalized_repo_path(path, 'Approval artifact path')
        if not isinstance(raw, bytes):
            raise WorkflowError('Approval artifact contents must be bytes.')
        total += len(raw)
        if total > _MAX_TOTAL_BYTES:
            raise WorkflowError('The approval snapshot exceeds the size limit.')
        manifest[path] = {'sha256': sha256(raw), 'byte_length': len(raw)}
    return {'schema': 'bog-forge-execution-approval-subject', 'version': 1,
            'artifacts': manifest, 'policy_sha256': digest_json(policy),
            'graph_sha256': digest_json(graph), 'projections_sha256': digest_json(projections),
            'baseline_sha256': digest_json(baseline)}


def verify_approval_envelope(envelope, *, artifacts, policy, graph, projections, baseline, authority_verifier):
    """Verify a host-supplied authority receipt against one exact snapshot.

    The authority verifier must independently resolve and check the approval
    reference. A matching digest or a local approval file alone is not proof of
    user intent. The caller must provide a stable snapshot and recheck it at use.
    """
    exact_keys(envelope, {'schema', 'version', 'decision', 'subject_sha256', 'authority_ref'}, 'Approval envelope')
    if (envelope['schema'] != 'bog-forge-approval-envelope' or type(envelope['version']) is not int
            or envelope['version'] != 1 or envelope['decision'] != 'approved'
            or not isinstance(envelope['subject_sha256'], str)
            or not re.fullmatch(r'[a-f0-9]{64}', envelope['subject_sha256'])
            or not isinstance(envelope['authority_ref'], str) or not envelope['authority_ref'].strip()
            or len(envelope['authority_ref']) > 1024 or not callable(authority_verifier)):
        raise WorkflowError('The approval envelope or authority verifier is invalid.')
    subject = build_approval_subject(artifacts, policy, graph, projections, baseline)
    subject_sha = digest_json(subject)
    envelope_sha = digest_json(envelope)
    if envelope['subject_sha256'] != subject_sha:
        raise WorkflowError('The approval envelope does not bind the current execution subject.')
    if authority_verifier(envelope['authority_ref'], subject_sha, envelope_sha) is not True:
        raise WorkflowError('The approval authority could not be verified.')
    after = build_approval_subject(artifacts, policy, graph, projections, baseline)
    if digest_json(after) != subject_sha or digest_json(envelope) != envelope_sha:
        raise WorkflowError('The approval subject changed during verification.')
    return {'schema': 'bog-forge-approval-binding-result', 'version': 1,
            'status': 'binding_verified', 'subject_sha256': subject_sha,
            'envelope_sha256': envelope_sha, 'execution_ready': False,
            'limitations': ['host_snapshot_not_fenced', 'semantic_review_not_verified',
                            'runtime_preparation_not_verified']}


def verify_host_authority_receipt(receipt, *, package_sha256, policy_sha256, baseline_sha256):
    """Check a cooperative host receipt against exact package, policy, and baseline digests.

    This check validates caller bindings. It does not authenticate the host or
    establish a signature. The caller must obtain the receipt from the current
    user request through its trusted local authority path.
    """
    fields = {'schema', 'authority', 'basis', 'source_locator', 'approved_package_sha256',
              'approved_policy_sha256', 'approved_baseline_sha256'}
    try:
        exact_keys(receipt, fields, 'Host authority receipt')
    except WorkflowError:
        return False
    if (receipt['schema'] != 'bog-forge-host-authority-receipt-v1'
            or receipt['authority'] != 'user' or receipt['basis'] != 'current_request'
            or not isinstance(receipt['source_locator'], str) or not receipt['source_locator'].strip()
            or receipt['approved_package_sha256'] != package_sha256
            or receipt['approved_policy_sha256'] != policy_sha256
            or receipt['approved_baseline_sha256'] != baseline_sha256):
        return False
    for value in (package_sha256, policy_sha256, baseline_sha256):
        if not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value):
            return False
    return True
