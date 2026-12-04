"""JSON command line interface for delegation workflow v2."""
import argparse
import sys
from pathlib import Path

from . import (WorkflowError, build_repair_packet, build_task_packet, canonical_bytes, check_standards,
               compile_workflow, evaluate_progress, record_transition, run_check, run_python_proof,
               strict_loads, validate_proof_evidence, workflow_status)
from .contracts import filesystem_path


def _read(path):
    return strict_loads(Path(filesystem_path(path, 'Input file path')).read_text(encoding='utf-8'))


def _emit(value):
    sys.stdout.buffer.write(canonical_bytes(value) + b'\n')


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ub_execute.workflow_v2', description='Run the local delegation workflow v2.')
    sub = parser.add_subparsers(dest='operation', required=True)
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
    check_parser = sub.add_parser('run-check', help='Run one exact declared check.')
    check_parser.add_argument('--workflow', required=True)
    check_parser.add_argument('--check-id', required=True)
    check_parser.add_argument('--repo-root', required=True)
    check_parser.add_argument('--log-dir')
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
    args = parser.parse_args(argv)
    try:
        if args.operation == 'compile':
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
        elif args.operation == 'run-check':
            _emit(run_check(_read(args.workflow), args.check_id, args.repo_root, args.log_dir))
        elif args.operation == 'proof-run':
            _emit(run_python_proof(_read(args.workflow), args.contract_id, args.phase, args.repo_root))
        elif args.operation == 'proof-check':
            _emit(validate_proof_evidence(_read(args.workflow), _read(args.evidence), args.repo_root))
        elif args.operation == 'progress-check':
            _emit(evaluate_progress(_read(args.workflow), _read(args.history), args.candidate_cycles, args.repo_root))
        elif args.operation == 'standards-check':
            evidence = _read(args.check_evidence) if args.check_evidence else []
            _emit(check_standards(_read(args.workflow), args.task_id, args.repo_root, evidence, args.candidate_cycle))
        return 0
    except (WorkflowError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
