"""JSON command line interface for delegation workflow v2."""
import argparse
import sys
from pathlib import Path

from . import (WorkflowError, build_repair_packet, build_task_packet, canonical_bytes, check_standards,
               compile_workflow, evaluate_progress, record_transition, run_check, run_python_proof,
               run_check_streams, strict_loads, validate_proof_evidence, workflow_status)
from .contracts import filesystem_path


def _read(path):
    return strict_loads(Path(filesystem_path(path, 'Input file path')).read_text(encoding='utf-8'))


def _emit(value):
    sys.stdout.buffer.write(canonical_bytes(value) + b'\n')


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ub_execute.workflow_v2', description='Run the local delegation workflow v2.')
    sub = parser.add_subparsers(dest='operation', required=True)
    package_parser = sub.add_parser('package-readiness', help='Inspect a Bog Forge package without changing state.')
    package_parser.add_argument('--package-dir', required=True)
    package_parser.add_argument('--repo-root')
    package_compile_parser = sub.add_parser('package-compile', help='Compile an approved package and exact task contracts without dispatch.')
    package_compile_parser.add_argument('--package-dir', required=True)
    package_compile_parser.add_argument('--repo-root', required=True)
    package_compile_parser.add_argument('--options')
    parent_status_parser = sub.add_parser('parent-status', help='Read one durable parent run without changing its state.')
    parent_status_parser.add_argument('--state-dir', required=True)
    parent_action_parser = sub.add_parser('parent-action', help='Apply one validated parent operation with its original task identities.')
    parent_action_parser.add_argument('--state-dir', required=True)
    parent_action_parser.add_argument('--operation', dest='parent_operation', required=True)
    parent_action_parser.add_argument('--request', required=True)
    frozen_status_parser = sub.add_parser('frozen-status', help='Verify original child gates against frozen source and evidence.')
    frozen_status_parser.add_argument('--workflow', required=True)
    repository_check_parser = sub.add_parser('repository-check', help='Execute a declared lint and typecheck manifest with current source fingerprints.')
    repository_check_parser.add_argument('--repo-root', required=True)
    repository_check_parser.add_argument('--manifest', required=True)
    source_span_parser = sub.add_parser('source-span', help='Read one exact bounded source span with its current whole-file digest.')
    source_span_parser.add_argument('--root', required=True)
    source_span_parser.add_argument('--path', required=True)
    source_span_parser.add_argument('--start-line', required=True, type=int)
    source_span_parser.add_argument('--end-line', required=True, type=int)
    source_span_parser.add_argument('--expected-source-sha256', required=True)
    compile_parser = sub.add_parser('compile', help='Validate and compile workflow input.')
    compile_parser.add_argument('--input', required=True)
    compile_parser.add_argument('--repo-root', required=True)
    task_parser = sub.add_parser('task-packet', help='Build a deterministic task packet.')
    task_parser.add_argument('--workflow', required=True)
    task_parser.add_argument('--task-id', required=True)
    task_parser.add_argument('--candidate-revision', required=True)
    task_parser.add_argument('--evidence')
    repair_parser = sub.add_parser('repair-packet', help='Build a repair packet for the original owner.')
    repair_parser.add_argument('--workflow', required=True)
    repair_parser.add_argument('--task-id', required=True)
    repair_parser.add_argument('--candidate-revision', required=True)
    repair_parser.add_argument('--state', required=True)
    repair_parser.add_argument('--findings', required=True)
    repair_parser.add_argument('--evidence')
    status_parser = sub.add_parser('status', help='Read current workflow gates.')
    status_parser.add_argument('--workflow', required=True)
    status_parser.add_argument('--state', required=True)
    transition_parser = sub.add_parser('transition', help='Append one checked state transition.')
    transition_parser.add_argument('--workflow', required=True)
    transition_parser.add_argument('--state', required=True)
    transition_parser.add_argument('--expected-head')
    transition_parser.add_argument('--idempotency-key', required=True)
    transition_parser.add_argument('--event', required=True)
    recovery_parser = sub.add_parser('recovery-authorize', help='Authorize one bounded second recovery from a JSON request.')
    recovery_parser.add_argument('--workflow', required=True)
    recovery_parser.add_argument('--state', required=True)
    recovery_parser.add_argument('--request', required=True)
    check_parser = sub.add_parser('run-check', help='Run one exact declared check.')
    check_parser.add_argument('--workflow', required=True)
    check_parser.add_argument('--check-id', required=True)
    check_parser.add_argument('--repo-root', required=True)
    check_parser.add_argument('--log-dir')
    streams_parser = sub.add_parser('run-check-streams', help='Run one exact declared check with separate output streams.')
    streams_parser.add_argument('--workflow', required=True)
    streams_parser.add_argument('--check-id', required=True)
    streams_parser.add_argument('--repo-root', required=True)
    streams_parser.add_argument('--log-dir')
    proof_run = sub.add_parser('proof-run', help='Run one named unittest proof phase.')
    proof_run.add_argument('--workflow', required=True)
    proof_run.add_argument('--contract-id', required=True)
    proof_run.add_argument('--phase', required=True, choices=['red', 'green', 'known-good', 'known-bad'])
    proof_run.add_argument('--repo-root', required=True)
    proof_check = sub.add_parser('proof-check', help='Check red/green proof evidence.')
    proof_check.add_argument('--workflow', required=True)
    proof_check.add_argument('--evidence', required=True)
    proof_check.add_argument('--repo-root', required=True)
    progress_check = sub.add_parser('progress-check', help='Check persistent repeated-outcome history.')
    progress_check.add_argument('--workflow', required=True)
    progress_check.add_argument('--history', required=True)
    progress_check.add_argument('--candidate-cycles', required=True, type=int)
    progress_check.add_argument('--repo-root', required=True)
    standards_check = sub.add_parser('standards-check', help='Check one task language profile.')
    standards_check.add_argument('--workflow', required=True)
    standards_check.add_argument('--task-id', required=True)
    standards_check.add_argument('--repo-root', required=True)
    standards_check.add_argument('--check-evidence')
    standards_check.add_argument('--candidate-cycle', type=int, default=1)
    index_parser = sub.add_parser('code-index', help='Build or update a local AST code index.')
    index_parser.add_argument('--repo-root', required=True)
    index_parser.add_argument('--state-dir', required=True)
    index_parser.add_argument('--profile')
    index_parser.add_argument('--parser-cache-dir')
    index_parser.add_argument('--paths', nargs='*')
    index_parser.add_argument('--max-files', type=int)
    index_parser.add_argument('--max-file-bytes', type=int)
    index_parser.add_argument('--max-total-bytes', type=int)
    index_parser.add_argument('--max-chunks', type=int)
    index_parser.add_argument('--max-chunk-bytes', type=int)
    index_parser.add_argument('--timeout-seconds', type=int)
    search_parser = sub.add_parser('search-code', help='Search the active or exact historical code index.')
    search_parser.add_argument('--repo-root', required=True)
    search_parser.add_argument('--state-dir', required=True)
    search_parser.add_argument('--query', required=True)
    search_parser.add_argument('--generation-sha256')
    search_parser.add_argument('--profile')
    search_parser.add_argument('--max-candidates', type=int)
    search_parser.add_argument('--max-result-chars', type=int)
    chunk_parser = sub.add_parser('get-code-chunk', help='Read one exact code chunk.')
    chunk_parser.add_argument('--repo-root', required=True)
    chunk_parser.add_argument('--state-dir', required=True)
    chunk_parser.add_argument('--generation-sha256')
    chunk_parser.add_argument('--chunk-id', required=True)
    chunk_parser.add_argument('--historical', action='store_true')
    prepare_parser = sub.add_parser('prepare', help='Prepare embedding context and required safeguards by default.')
    prepare_parser.add_argument('--input', required=True)
    prepare_parser.add_argument('--repo-root', required=True)
    prepare_parser.add_argument('--task-id', required=True)
    prepare_parser.add_argument('--state', required=True)
    prepare_parser.add_argument('--safeguards-profile')
    prepare_parser.add_argument('--profile')
    prepare_parser.add_argument('--parser-cache-dir')
    prepare_parser.add_argument('--paths', nargs='*')
    adopt_parser = sub.add_parser('adopt', help='Adopt prepared defaults without replacing the existing run.')
    adopt_parser.add_argument('--input', required=True)
    adopt_parser.add_argument('--repo-root', required=True)
    adopt_parser.add_argument('--task-id', required=True)
    adopt_parser.add_argument('--state', required=True)
    adopt_parser.add_argument('--proposal', required=True)
    adopt_parser.add_argument('--expected-head')
    adopt_parser.add_argument('--idempotency-key', required=True)
    adopt_parser.add_argument('--owner-agent-id', required=True)
    native_parser = sub.add_parser('native-proof-run', help='Run one declared native proof phase.')
    native_parser.add_argument('--workflow', required=True)
    native_parser.add_argument('--contract-id', required=True)
    native_parser.add_argument('--phase', required=True, choices=['red', 'green', 'known-good', 'known-bad'])
    native_parser.add_argument('--repo-root', required=True)
    native_bound_parser = sub.add_parser('native-proof-bound', help='Run one native proof phase with exact Git-bound support files.')
    native_bound_parser.add_argument('--workflow', required=True)
    native_bound_parser.add_argument('--contract-id', required=True)
    native_bound_parser.add_argument('--phase', required=True, choices=['red', 'green', 'known-good', 'known-bad'])
    native_bound_parser.add_argument('--repo-root', required=True)
    native_bound_parser.add_argument('--support-inputs', required=True)
    amendment_prepare_parser = sub.add_parser('native-amendment-prepare', help='Prepare one approved native proof amendment proposal.')
    amendment_prepare_parser.add_argument('--input', '--workflow', dest='input', required=True, help='Path to the raw approved base input JSON.')
    amendment_prepare_parser.add_argument('--repo-root', required=True)
    amendment_prepare_parser.add_argument('--state', required=True)
    amendment_prepare_parser.add_argument('--request', required=True)
    amendment_adopt_parser = sub.add_parser('native-amendment-adopt', help='Adopt one reviewed native proof amendment proposal.')
    amendment_adopt_parser.add_argument('--input', '--workflow', dest='input', required=True, help='Path to the raw approved base input JSON.')
    amendment_adopt_parser.add_argument('--repo-root', required=True)
    amendment_adopt_parser.add_argument('--state', required=True)
    amendment_adopt_parser.add_argument('--proposal', required=True)
    amendment_adopt_parser.add_argument('--expected-head', required=True)
    amendment_adopt_parser.add_argument('--idempotency-key', required=True)
    amendment_adopt_parser.add_argument('--owner-agent-id', required=True)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'package-compile':
            from .parent_api import package_compile
            _emit(package_compile(args.package_dir,args.repo_root,_read(args.options) if args.options else None))
        elif args.operation == 'parent-status':
            from .parent_api import parent_status
            _emit(parent_status(args.state_dir))
        elif args.operation == 'parent-action':
            from .parent_api import parent_action
            _emit(parent_action(args.state_dir,args.parent_operation,_read(args.request)))
        elif args.operation == 'frozen-status':
            from .frozen_workflow import frozen_status
            _emit(frozen_status(_read(args.workflow)))
        elif args.operation == 'repository-check':
            from .repository_check import run_repository_check
            result=run_repository_check(args.repo_root,args.manifest)
            _emit(result['receipt'])
            return 0 if result['passed'] else 1
        elif args.operation == 'source-span':
            from .context_coverage import read_source_span
            _emit(read_source_span(args.root, args.path, args.start_line, args.end_line,
                                   args.expected_source_sha256))
        elif args.operation == 'compile':
            _emit(compile_workflow(_read(args.input), args.repo_root))
        elif args.operation == 'task-packet':
            evidence = _read(args.evidence) if args.evidence else []
            _emit(build_task_packet(_read(args.workflow), args.task_id, args.candidate_revision, evidence))
        elif args.operation == 'repair-packet':
            evidence = _read(args.evidence) if args.evidence else []
            _emit(build_repair_packet(_read(args.workflow), args.task_id, args.candidate_revision, args.state, _read(args.findings), evidence))
        elif args.operation == 'status':
            _emit(workflow_status(_read(args.workflow), args.state))
        elif args.operation == 'transition':
            _emit(record_transition(_read(args.workflow), args.state, args.expected_head, args.idempotency_key, _read(args.event)))
        elif args.operation == 'recovery-authorize':
            from .recovery import authorize_recovery
            request = _read(args.request)
            if not isinstance(request, dict) or set(request) != {'expected_head', 'idempotency_key', 'owner_agent_id', 'orchestrator_id', 'policy_ref', 'diagnosis_refs', 'finding_ids'}:
                raise WorkflowError("Recovery authorization request fields are invalid")
            _emit(authorize_recovery(_read(args.workflow), args.state, **request))
        elif args.operation == 'run-check':
            _emit(run_check(_read(args.workflow), args.check_id, args.repo_root, args.log_dir))
        elif args.operation == 'run-check-streams':
            _emit(run_check_streams(_read(args.workflow), args.check_id, args.repo_root, args.log_dir))
        elif args.operation == 'proof-run':
            _emit(run_python_proof(_read(args.workflow), args.contract_id, args.phase, args.repo_root))
        elif args.operation == 'proof-check':
            _emit(validate_proof_evidence(_read(args.workflow), _read(args.evidence), args.repo_root))
        elif args.operation == 'progress-check':
            _emit(evaluate_progress(_read(args.workflow), _read(args.history), args.candidate_cycles, args.repo_root))
        elif args.operation == 'standards-check':
            evidence = _read(args.check_evidence) if args.check_evidence else []
            _emit(check_standards(_read(args.workflow), args.task_id, args.repo_root, evidence, args.candidate_cycle))
        elif args.operation == 'package-readiness':
            from .package_readiness import inspect_package
            _emit(inspect_package(args.package_dir, args.repo_root))
        elif args.operation == 'code-index':
            from .code_context import code_index
            limits = {key: value for key, value in {
                'max_files': args.max_files, 'max_file_bytes': args.max_file_bytes,
                'max_total_bytes': args.max_total_bytes, 'max_chunks': args.max_chunks,
                'max_chunk_bytes': args.max_chunk_bytes, 'timeout_seconds': args.timeout_seconds,
            }.items() if value is not None}
            _emit(code_index(args.repo_root, args.state_dir, args.profile, args.parser_cache_dir,
                             paths=args.paths, limits=limits))
        elif args.operation == 'search-code':
            from .code_context import search_code
            _emit(search_code(args.repo_root, args.state_dir, args.query,
                generation_sha256=args.generation_sha256, profile_path=args.profile,
                max_candidates=args.max_candidates, max_result_chars=args.max_result_chars))
        elif args.operation == 'get-code-chunk':
            from .code_context import get_code_chunk
            _emit(get_code_chunk(args.repo_root, args.state_dir, args.generation_sha256,
                                 args.chunk_id, historical=args.historical))
        elif args.operation == 'prepare':
            from .defaults import prepare_workflow
            _emit(prepare_workflow(_read(args.input), args.repo_root, args.task_id, args.state,
                                  safeguards_profile=_read(args.safeguards_profile) if args.safeguards_profile else None,
                                  profile_path=args.profile, parser_cache_dir=args.parser_cache_dir, paths=args.paths))
        elif args.operation == 'adopt':
            from .defaults import adopt_workflow
            _emit(adopt_workflow(_read(args.input), args.repo_root, args.task_id, args.state,
                                proposal_ref=_read(args.proposal), expected_head=args.expected_head,
                                idempotency_key=args.idempotency_key, owner_agent_id=args.owner_agent_id))
        elif args.operation == 'native-proof-run':
            from .native_proofs import run_native_proof
            _emit(run_native_proof(_read(args.workflow), args.contract_id, args.phase, args.repo_root))
        elif args.operation == 'native-proof-bound':
            from .native_proofs import run_native_proof_bound
            _emit(run_native_proof_bound(_read(args.workflow), args.contract_id, args.phase,
                                         args.repo_root, _read(args.support_inputs)))
        elif args.operation == 'native-amendment-prepare':
            from .native_amendments import prepare_native_amendment
            _emit(prepare_native_amendment(_read(args.input), args.repo_root, args.state, _read(args.request)))
        elif args.operation == 'native-amendment-adopt':
            from .native_amendments import adopt_native_amendment
            _emit(adopt_native_amendment(_read(args.input), args.repo_root, args.state,
                                         _read(args.proposal), args.expected_head,
                                         args.idempotency_key, args.owner_agent_id))
        return 0
    except (WorkflowError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
