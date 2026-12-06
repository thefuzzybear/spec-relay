"""Local operator commands and MCP transport entry point."""

import argparse
import json
import os
from pathlib import Path
import sys

from .runtime import Runtime
from .contracts import need
from .tools import call, catalog


def build_parser():
    parser = argparse.ArgumentParser(description="Execute reviewed specs with native Codex agents.")
    parser.add_argument("--state", default=os.environ.get("UB_EXECUTE_STATE", str(Path(__file__).resolve().parents[2] / ".state")))
    parser.add_argument("--performance-details", action="store_true", default=False)
    parser.add_argument("--context-host-config", help="Use an explicitly pinned local authority configuration.")
    parser.add_argument("--context-host-config-sha256", help="SHA-256 of the exact host configuration file.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve")
    sub.add_parser("serve-v2", help="Serve the default Spec Relay v2 workflow instructions.")
    sub.add_parser("tools")
    for name in ("authority-prepare", "authority-serve", "workspace-writer-serve", "host-event-serve"):
        authority = sub.add_parser(name)
        authority.add_argument("--config", required=True)
        authority.add_argument("--config-sha256", required=True)
    invoke = sub.add_parser("call")
    invoke.add_argument("name")
    group = invoke.add_mutually_exclusive_group(required=True)
    group.add_argument("--args")
    group.add_argument("--args-file")
    quality = sub.add_parser("quality")
    quality.add_argument("--tool", required=True, choices=["crapper", "dryer", "mutator"])
    quality.add_argument("--root", default=".")
    quality.add_argument("--paths", nargs="+", required=True)
    quality.add_argument("--coverage-json", default="[]")
    quality.add_argument("--coverage-files", nargs="+", default=["coverage/lcov.info"])
    quality.add_argument("--test-json", default="null")
    quality.add_argument("--test-plan-json", default="{}")
    quality.add_argument("--timeout", type=float, default=300)
    quality.add_argument("--workers", type=int, default=2)
    suite = sub.add_parser("quality-suite")
    suite.add_argument("--root", default=".")
    suite.add_argument("--paths", nargs="+", required=True)
    suite.add_argument("--coverage-json", default="[]")
    suite.add_argument("--coverage-files", nargs="+", default=["coverage/lcov.info"])
    suite.add_argument("--test-json", default="null")
    suite.add_argument("--test-plan-json", default="{}")
    suite.add_argument("--timeout", type=float, default=300)
    suite.add_argument("--workers", type=int, default=2)
    setup = sub.add_parser("quality-setup")
    setup.add_argument("languages", nargs="+", default=["python"])
    coordinator = sub.add_parser('coordinator')
    operations = coordinator.add_subparsers(dest='operation', required=True)
    apply = operations.add_parser('apply')
    apply.add_argument('--proposal-id', required=True)
    apply.add_argument('--capability-file', required=True)
    apply.add_argument('--reason', required=True)
    recover = operations.add_parser('recover')
    recover.add_argument('--workspace-id', required=True)
    recover.add_argument('--resolution', choices=['retry'])
    recover.add_argument('--reason', required=True)
    reconcile = operations.add_parser('reconcile')
    reconcile.add_argument('--workspace-id', required=True)
    reconcile.add_argument('--capability-file', required=True)
    reconcile.add_argument('--expected-fingerprint', required=True)
    reconcile.add_argument('--actual-fingerprint', required=True)
    reconcile.add_argument('--stopped-attempt', action='append', default=[])
    reconcile.add_argument('--native-writers-stopped', action='store_true', required=True)
    reconcile.add_argument('--reason', required=True)
    rebind = operations.add_parser('rebind-database')
    rebind.add_argument('--workspace-id', required=True)
    rebind.add_argument('--capability-file', required=True)
    rebind.add_argument('--target-database-config-file', required=True)
    rebind.add_argument('--source-identity', required=True)
    rebind.add_argument('--source-fingerprint', required=True)
    rebind.add_argument('--target-identity', required=True)
    rebind.add_argument('--target-fingerprint', required=True)
    rebind.add_argument('--stopped-attempt', action='append', default=[])
    rebind.add_argument('--native-writers-stopped', action='store_true', required=True)
    rebind.add_argument('--reason', required=True)
    rebind_recover = operations.add_parser('recover-database-rebind')
    rebind_recover.add_argument('--workspace-id', required=True)
    rebind_recover.add_argument('--capability-file', required=True)
    supervisor = sub.add_parser("supervise")
    supervisor.add_argument("--run-id", required=True)
    supervisor.add_argument("--thread-id", required=True)
    supervisor.add_argument("--max-turns", type=int, default=10)
    supervisor.add_argument("--max-seconds", type=float, default=3600)
    return parser


def execute(args):
    if args.command == "tools":
        return {"tools": catalog()}
    if args.command == "call":
        raw = args.args if args.args is not None else Path(args.args_file).read_text()
        runtime = _runtime(args)
        try:
            return call(runtime, args.name, json.loads(raw))
        finally:
            _close_runtime(runtime)
    if args.command == "authority-prepare":
        from .context_bundle.host_service_config import compose_authority_service
        compose_authority_service(config_path=args.config, config_sha256=args.config_sha256)
        return {"status": "prepared"}
    if args.command == 'coordinator':
        return _coordinator(args)
    if args.command == "quality":
        from .quality import analyze
        return analyze(args.tool, args.root, args.paths, json.loads(args.coverage_json), args.coverage_files,
                       json.loads(args.test_json), args.timeout, args.workers,
                       json.loads(args.test_plan_json))
    if args.command == "quality-suite":
        from .quality import analyze_suite
        return analyze_suite(args.root, args.paths, json.loads(args.coverage_json), args.coverage_files,
                             json.loads(args.test_json), args.timeout, args.workers,
                             json.loads(args.test_plan_json))
    if args.command == "quality-setup":
        from .quality import setup_parsers
        return setup_parsers(args.languages)
    from .supervisor import supervise
    return supervise(Runtime(args.state, args.performance_details), args.run_id, args.thread_id, args.max_turns, args.max_seconds)



def _coordinator(args):
    runtime = Runtime(args.state)
    if args.operation == 'apply':
        return runtime.coordinator_apply(args.proposal_id, _capability(args.capability_file), args.reason)
    if args.operation == 'reconcile':
        return runtime.coordinator_reconcile(args.workspace_id, _capability(args.capability_file), args.expected_fingerprint, args.actual_fingerprint, args.stopped_attempt, args.native_writers_stopped, args.reason)
    if args.operation == 'rebind-database':
        source_identity = json.loads(args.source_identity)
        target_identity = json.loads(args.target_identity)
        target_database = read_private_json(args.target_database_config_file)
        return runtime.coordinator_rebind_database(args.workspace_id, _capability(args.capability_file),
            source_identity, args.source_fingerprint, target_database, target_identity, args.target_fingerprint,
            args.stopped_attempt, args.native_writers_stopped, args.reason)
    if args.operation == 'recover-database-rebind':
        return runtime.coordinator_recover_database_rebind(args.workspace_id, _capability(args.capability_file))
    return runtime.coordinator_recover(args.workspace_id, args.reason, args.resolution)


def _runtime(args):
    if bool(args.context_host_config) != bool(args.context_host_config_sha256):
        raise ValueError("Host configuration and its exact SHA-256 are both required.")
    if args.context_host_config:
        from .context_bundle.host_config import compose_host_runtime
        return compose_host_runtime(args.state, args.performance_details,
            config_path=args.context_host_config, config_sha256=args.context_host_config_sha256)
    return Runtime(args.state, args.performance_details)


def _close_runtime(runtime):
    adapter = getattr(runtime, "walkthrough_evidence_verifier", None)
    host = getattr(adapter, "browser_host", None)
    if host is not None:
        host.close()


def _serve_authority(args):
    import signal
    import threading
    from .context_bundle.host_service_config import compose_authority_service
    service = compose_authority_service(config_path=args.config, config_sha256=args.config_sha256)
    stopped = threading.Event()
    previous = {sig: signal.signal(sig, lambda *_: stopped.set()) for sig in (signal.SIGINT, signal.SIGTERM)}
    started = False
    try:
        service.start()
        started = True
        print(json.dumps({"status": "listening"}), flush=True)
        stopped.wait()
    finally:
        if started:
            service.close()
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _capability(filename):
    path = Path(filename)
    need(not path.is_symlink(), 'Use a private coordinator capability file.')
    need(not path.stat().st_mode & 0o077, 'Use a private coordinator capability file.')
    return path.read_text().strip()


def read_private_json(filename):
    path = Path(filename)
    need(not path.is_symlink() and not path.stat().st_mode & 0o077, 'Use a private coordinator configuration file.')
    value = json.loads(path.read_text())
    need(isinstance(value, dict), 'Use an object in the private coordinator configuration file.')
    return value

def main():
    args = build_parser().parse_args()
    try:
        if args.command in {"serve", "serve-v2"}:
            from .mcp import serve
            runtime = _runtime(args)
            try:
                if args.command == "serve-v2":
                    serve(runtime, workflow_v2_defaults=True)
                else:
                    serve(runtime)
            finally:
                _close_runtime(runtime)
            return
        if args.command == "authority-serve":
            _serve_authority(args)
            return
        if args.command == "workspace-writer-serve":
            from .context_bundle.workspace_writer_service import run_workspace_writer_service
            run_workspace_writer_service(args.config, args.config_sha256)
            return
        if args.command == "host-event-serve":
            from .context_bundle.host_event_service import run_configured_host_event_server
            run_configured_host_event_server(args.config, args.config_sha256)
            return
        result = execute(args)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if args.command in {"quality", "quality-suite"} and result["status"] != "passed":
            raise SystemExit(2)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
