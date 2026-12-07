"""Task-scoped Python, TypeScript, and SQLite standards profiles."""
import ast
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tokenize
from pathlib import Path

from .checks import candidate_fingerprint
from .compile import validate_compiled_workflow
from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256, string


RULES = {
    'python': {'PY.CAST', 'PY.ANY', 'PY.SUPPRESSION', 'PY.PUBLIC-ANNOTATIONS'},
    'typescript': {'TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'},
    'sql': {'SQL.BOUND-PARAMS', 'SQL.AUTHZ-POSITIVE', 'SQL.AUTHZ-NEGATIVE', 'SQL.QUERY-COUNT', 'SQL.BOUNDS', 'SQL.PLAN'},
}
CORE_BANS = {'PY.CAST', 'PY.ANY', 'PY.SUPPRESSION', 'TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION', 'SQL.BOUND-PARAMS'}
EXTENSIONS = {'python': {'.py'}, 'typescript': {'.ts', '.tsx'}, 'sql': {'.sql'}}
CHECK_ROLES = {'unit', 'quality', 'parser', 'lint', 'typecheck', 'authorization_positive', 'authorization_negative', 'query_count', 'bounds', 'plan'}
REQUIRED_RULES = {
    'python': {'PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'},
    'typescript': {'TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'},
    'sql': {'SQL.BOUND-PARAMS', 'SQL.AUTHZ-POSITIVE', 'SQL.AUTHZ-NEGATIVE', 'SQL.QUERY-COUNT', 'SQL.BOUNDS'},
}


def validate_profiles(profiles, workflow_input, root):
    if not isinstance(profiles, list):
        raise WorkflowError("Standards profiles must be a list")
    tasks = {item['id']: item for item in workflow_input['tasks']}
    checks = {item['id']: item for item in workflow_input['checks']}
    profile_version = (workflow_input.get('safeguards_profile') or {}).get('version', 1)
    proof_ids = {item['id'] for item in (workflow_input.get('safeguards_profile') or {}).get('proof_contracts', [])}
    seen = set()
    for profile in profiles:
        base_fields = {'language', 'task_ids', 'paths', 'rule_ids', 'checks', 'exceptions', 'sql_cases', 'proof_contract_ids'}
        if not isinstance(profile, dict) or not isinstance(profile.get('language'), str) or profile.get('language') not in RULES:
            raise WorkflowError("Language profile fields are invalid")
        language = profile['language']
        fields = base_fields | ({'parser_module'} if language == 'typescript' else set())
        if language == 'typescript' and profile_version == 2:
            fields.add('check_adapters')
        if set(profile) != fields:
            raise WorkflowError("Language profile fields are invalid")
        task_ids, paths, rule_ids = profile['task_ids'], profile['paths'], profile['rule_ids']
        if not isinstance(task_ids, list) or not task_ids or any(not isinstance(task_id, str) or task_id not in tasks for task_id in task_ids):
            raise WorkflowError("Language profile task IDs are invalid")
        if any((language, task_id) in seen for task_id in task_ids):
            raise WorkflowError("A task can have only one profile per language")
        seen.update((language, task_id) for task_id in task_ids)
        expected_paths = {path for task_id in task_ids for path in tasks[task_id]['scope'] if Path(path).suffix.lower() in EXTENSIONS[language]}
        if not isinstance(paths, list) or set(paths) != expected_paths or len(paths) != len(expected_paths):
            raise WorkflowError("Language profile must name every applicable scoped path")
        for path in paths:
            normalized_repo_path(path, 'Standards profile path')
            target = (root / path).resolve()
            if root not in target.parents or not target.is_file():
                raise WorkflowError("Standards profile path is missing or unsafe")
        if not isinstance(rule_ids, list) or not rule_ids or any(not isinstance(rule, str) or rule not in RULES[language] for rule in rule_ids):
            raise WorkflowError("Language profile rule IDs are unsupported")
        if len(set(rule_ids)) != len(rule_ids):
            raise WorkflowError("Language profile rule IDs must be unique")
        if not REQUIRED_RULES[language] <= set(rule_ids):
            raise WorkflowError("Language profile omits one or more required safety rules")
        if not isinstance(profile['checks'], list):
            raise WorkflowError("Language profile checks must be a list")
        roles = set()
        for reference in profile['checks']:
            if (not isinstance(reference, dict) or set(reference) != {'id', 'role'} or not isinstance(reference.get('id'), str) or
                    reference.get('id') not in checks or not isinstance(reference.get('role'), str) or reference.get('role') not in CHECK_ROLES):
                raise WorkflowError("Language profile check reference is invalid")
            roles.add(reference['role'])
            check = checks[reference['id']]
            if not set(paths) <= set(check['inputs']):
                raise WorkflowError("Standards check must fingerprint every applicable path")
            if language == 'typescript' and profile_version == 1 and (check['kind'] != 'command' or check['report']['format'] != 'exit-zero'):
                raise WorkflowError("TypeScript parser, lint, and type checks need an exact exit-zero command")
        if language == 'python' and 'unit' not in roles:
            raise WorkflowError("Python profile needs an existing unit-test check")
        if language == 'typescript':
            parser_module = profile['parser_module']
            if not isinstance(parser_module, str) or not Path(parser_module).is_absolute():
                raise WorkflowError("TypeScript profile needs an absolute configured TypeScript parser module")
            parser_path = Path(parser_module)
            if parser_path.is_symlink() or not parser_path.is_file():
                raise WorkflowError("Configured TypeScript parser module is missing or unsafe")
            if profile_version == 2:
                installed_parser = root / 'node_modules/typescript/lib/typescript.js'
                if not installed_parser.is_file() or parser_path.resolve() != installed_parser.resolve():
                    raise WorkflowError("Version 2 TypeScript parser must be the installed TypeScript module")
                _validate_native_ts_adapters(profile, checks, root)
        if language == 'sql':
            if not isinstance(profile['proof_contract_ids'], list) or any(item not in proof_ids for item in profile['proof_contract_ids']):
                raise WorkflowError("SQL profiles must link supported proof contracts")
            _validate_sql_cases(profile, root)
            if any(case['require_plan'] for case in profile['sql_cases']) and 'SQL.PLAN' not in rule_ids:
                raise WorkflowError("SQL profiles must include SQL.PLAN when a case requires a measured plan")
        elif profile['sql_cases'] or profile['proof_contract_ids']:
            raise WorkflowError("Only SQL profiles can include SQL cases and proof links")
        if not isinstance(profile['exceptions'], list):
            raise WorkflowError("Standards exceptions must be a list")
        for exception in profile['exceptions']:
            required = {'rule_id', 'path', 'reason', 'approval_ref', 'expires_after_candidate_cycle'}
            if not isinstance(exception, dict) or set(exception) != required:
                raise WorkflowError("Standards exception fields are invalid")
            if not isinstance(exception['rule_id'], str) or not isinstance(exception['path'], str):
                raise WorkflowError("Standards exception rule and path must be strings")
            if exception['rule_id'] in CORE_BANS:
                raise WorkflowError("A scoped exception cannot waive a core type-safety or SQL-value ban")
            if exception['rule_id'] not in RULES[language] or exception['path'] not in paths:
                raise WorkflowError("Standards exception is outside its exact rule or path")
            for field in ('reason', 'approval_ref'):
                string(exception[field], f"Standards exception {field}")
            if type(exception['expires_after_candidate_cycle']) is not int or not 1 <= exception['expires_after_candidate_cycle'] <= 5:
                raise WorkflowError("Standards exception expiry must be within five candidate cycles")
    return profiles


def _native_receipt_contract(check):
    if (check.get('kind') == 'unittest' and
            check.get('report', {}).get('format') == 'unittest-text'):
        return 'legacy'
    if (check.get('kind') == 'command' and check.get('runner') == 'command' and
            check.get('report') == {'format': 'exit-zero', 'minimum_tests': 0}):
        return 'manifest'
    return None


def _validate_native_ts_adapters(profile, checks, root):
    adapters = profile.get('check_adapters')
    refs = profile['checks']
    roles = {item['role'] for item in refs}
    check_ids = {item['id'] for item in refs}
    if roles != {'parser', 'lint', 'typecheck'} or len(refs) != 3 or len(check_ids) != 1:
        raise WorkflowError("Version 2 TypeScript checks must share one native repository check")
    check_id = next(iter(check_ids))
    check = checks[check_id]
    contract = _native_receipt_contract(check)
    command_runner = contract == 'manifest'
    if contract is None:
        raise WorkflowError("Version 2 TypeScript adapter must bind a pinned repository check")
    if not isinstance(adapters, list) or len(adapters) != 1:
        raise WorkflowError("Version 2 TypeScript profile needs one exact native adapter binding")
    binding = adapters[0]
    if not isinstance(binding, dict) or set(binding) != {'check_id', 'adapter_files', 'fingerprint_paths', 'receipt_schema'}:
        raise WorkflowError("Native adapter binding fields are invalid")
    if binding['check_id'] != check_id or binding['receipt_schema'] != 'command-receipt-v1':
        raise WorkflowError("Native adapter binding does not match its repository check")
    files = binding['adapter_files']
    if not isinstance(files, list) or not files:
        raise WorkflowError("Native adapter binding needs immutable adapter files")
    paths = []
    for item in files:
        if not isinstance(item, dict) or set(item) != {'path', 'sha256'}:
            raise WorkflowError("Native adapter file fields are invalid")
        path = normalized_repo_path(item['path'], 'Native adapter path')
        target = root / path
        current = root
        linked = False
        for part in path.split('/'):
            current = current / part
            linked = linked or current.is_symlink()
        if linked or root not in target.resolve().parents or not target.is_file():
            raise WorkflowError("Native adapter file is missing or unsafe")
        if not isinstance(item['sha256'], str) or sha256(target.read_bytes()) != item['sha256']:
            raise WorkflowError("Native adapter file digest is stale")
        paths.append(path)
    if len(paths) != len(set(paths)) or not set(paths) <= set(check['inputs']):
        raise WorkflowError("Native adapter files must be unique declared check inputs")
    if command_runner:
        from .repository_check import REPOSITORY_CHECK_SHIM
        shim_paths = [path for path in paths if path.endswith('.py')]
        manifest_paths = [path for path in paths if path.endswith('.json')]
        argv = check['argv']
        executable = Path(argv[0]).name.removesuffix('.exe') if argv else ''
        python_executable = (executable in {'python', 'python3'} or
                             executable.startswith('python3.') and executable[8:].isdigit())
        if (len(paths) != 2 or len(shim_paths) != 1 or len(manifest_paths) != 1 or
                any(not path.startswith('.state/') for path in paths) or
                not python_executable or
                len(argv) != 3 or argv[1] != shim_paths[0] or argv[2] != manifest_paths[0]):
            raise WorkflowError("Native TypeScript command must invoke its private manifest shim")
        shim = (root / shim_paths[0]).read_text(encoding='utf-8')
        if shim != REPOSITORY_CHECK_SHIM:
            raise WorkflowError("Native TypeScript command shim does not call the pinned repository runner")
        if not set(manifest_paths) <= set(check['inputs']):
            raise WorkflowError("Native TypeScript manifest must be a declared check input")
    fingerprint_paths = binding['fingerprint_paths']
    if not isinstance(fingerprint_paths, list) or not fingerprint_paths:
        raise WorkflowError("Native adapter needs ordered source fingerprint paths")
    for path in fingerprint_paths:
        normalized_repo_path(path, 'Native fingerprint path')
    if len(set(fingerprint_paths)) != len(fingerprint_paths) or not set(fingerprint_paths) <= set(check['inputs']):
        raise WorkflowError("Native fingerprint paths must be unique declared check inputs")
    if not all(_covered_path(path, fingerprint_paths) for path in profile['paths']):
        raise WorkflowError("Native adapter must fingerprint every scoped TypeScript path")


def _covered_path(path, roots):
    candidate = Path(path)
    for name in roots:
        root = Path(name)
        if name == path or (root.suffix == '' and root in candidate.parents):
            return True
    return False


def _native_source_fingerprint(root, paths):
    digest = hashlib.sha256()
    for name in paths:
        target = root / name
        if target.is_symlink() or not target.exists() or root not in target.resolve().parents:
            raise WorkflowError("Native fingerprint input is missing or unsafe")
        if target.is_file():
            files = [target]
        elif target.is_dir():
            files = sorted((item for item in target.rglob('*') if item.is_file() and not item.is_symlink()),
                           key=lambda item: item.relative_to(root).as_posix())
        else:
            raise WorkflowError("Native fingerprint input is not a file or directory")
        if not files:
            raise WorkflowError("Native fingerprint input is empty")
        for item in files:
            if item.is_symlink() or root not in item.resolve().parents:
                raise WorkflowError("Native fingerprint file is unsafe")
            digest.update(item.relative_to(root).as_posix().encode('utf-8'))
            digest.update(b'\0')
            digest.update(item.read_bytes())
            digest.update(b'\0')
    return digest.hexdigest()


def _native_check_receipt(workflow, check_evidence, binding, root, current):
    from .state import _check_evidence
    if not _check_evidence(workflow, check_evidence, root, current) or check_evidence.get('status') != 'passed':
        return False
    logs = check_evidence.get('raw_logs')
    log = logs.get('stdout') if isinstance(logs, dict) else check_evidence.get('raw_log')
    try:
        from .frozen_workflow import physical_read_path
        output = physical_read_path(workflow,log['path'],root).read_text(encoding='utf-8')
    except (OSError, TypeError, KeyError):
        return False
    keys = {'native_exit_code', 'report_path', 'report_sha256', 'source_fingerprint_before', 'source_fingerprint_after'}
    receipts = []
    for line in output.splitlines():
        try:
            value = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(value, dict) and set(value) == keys:
            receipts.append(value)
    if len(receipts) != 1:
        return False
    receipt = receipts[0]
    if type(receipt['native_exit_code']) is not int or receipt['native_exit_code'] != 0:
        return False
    if not isinstance(receipt['report_path'], str) or not isinstance(receipt['report_sha256'], str):
        return False
    try:
        check = next((item for item in workflow['input']['checks'] if item['id'] == binding['check_id']), None)
        contract = _native_receipt_contract(check) if check is not None else None
        if contract is None:
            return False
        # Legacy adapters may pin ordinary JSON config. Only the validated
        # command-runner contract gives a JSON file manifest semantics.
        manifest_paths = ([item['path'] for item in binding['adapter_files'] if item['path'].endswith('.json')]
                          if contract == 'manifest' else [])
        if contract == 'manifest' and len(manifest_paths) != 1:
            return False
        report_name = normalized_repo_path(receipt['report_path'], 'Native report path')
        report_path = root / report_name
        current = root
        linked = False
        for part in report_name.split('/'):
            current = current / part
            linked = linked or current.is_symlink()
        if linked or root not in report_path.resolve().parents or not report_path.is_file():
            return False
        if report_path.stat().st_mode & 0o077:
            return False
        report = report_path.read_bytes()
        if not report.strip() or len(report) > 1024 * 1024 or sha256(report) != receipt['report_sha256']:
            return False
        fingerprint = _native_source_fingerprint(root, binding['fingerprint_paths'])
        if not manifest_paths:
            return (receipt['source_fingerprint_before'] == fingerprint and
                    receipt['source_fingerprint_after'] == fingerprint)
        if report_path.parent.stat().st_mode & 0o077:
            return False
        if not report_name.startswith('.state/workflow-v2-repository-check/'):
            return False
        from .contracts import strict_loads
        payload = strict_loads(report)
        if (not isinstance(payload, dict) or
                set(payload) != {'schema', 'version', 'manifest_sha256', 'paths',
                                 'source_fingerprint_before', 'source_fingerprint_after',
                                 'commands', 'passed', 'duration_ns'} or
                payload.get('schema') != 'workflow-v2-repository-check-report' or
                type(payload.get('version')) is not int or payload['version'] != 1 or
                payload.get('passed') is not True or type(payload.get('duration_ns')) is not int or
                payload['duration_ns'] <= 0 or
                payload.get('source_fingerprint_before') != receipt['source_fingerprint_before'] or
                payload.get('source_fingerprint_after') != receipt['source_fingerprint_after']):
            return False
        from .repository_check import _load_manifest
        manifest, manifest_hash = _load_manifest(root, manifest_paths[0])
        if (payload.get('manifest_sha256') != manifest_hash or
                manifest['paths'] != binding['fingerprint_paths'] or
                payload.get('paths') != binding['fingerprint_paths']):
            return False
        rows = payload.get('commands')
        if not isinstance(rows, list) or len(rows) != len(manifest['commands']):
            return False
        row_fields = {'role', 'argv', 'environment_sha256', 'timeout_seconds', 'exit_code',
                      'timed_out', 'output_truncated', 'output_bytes', 'output_sha256',
                      'output', 'duration_ns'}
        for row, command in zip(rows, manifest['commands']):
            if (not isinstance(row, dict) or set(row) != row_fields or
                    row.get('role') != command['role'] or row.get('argv') != command['argv'] or
                    row.get('environment_sha256') != digest_json(command['environment']) or
                    row.get('timeout_seconds') != command['timeout_seconds'] or
                    row.get('exit_code') != 0 or row.get('timed_out') is not False or
                    row.get('output_truncated') is not False or
                    type(row.get('output_bytes')) is not int or row['output_bytes'] < 0 or
                    not isinstance(row.get('output_sha256'), str) or len(row['output_sha256']) != 64 or
                    not isinstance(row.get('output'), str) or
                    row.get('output_bytes') != len(row['output'].encode('utf-8')) or
                    row.get('output_sha256') != sha256(row['output'].encode('utf-8')) or
                    type(row.get('duration_ns')) is not int or row['duration_ns'] <= 0):
                return False
    except (OSError, WorkflowError):
        return False
    return (receipt['source_fingerprint_before'] == fingerprint and
            receipt['source_fingerprint_after'] == fingerprint)


def _validate_sql_cases(profile, root):
    if not isinstance(profile['sql_cases'], list):
        raise WorkflowError("SQL cases must be a list")
    required = {'id', 'query_path', 'schema_path', 'data_path', 'params_positive', 'expected_positive',
                'params_negative', 'expected_negative', 'max_rows', 'max_fixture_rows', 'require_plan'}
    for case in profile['sql_cases']:
        if not isinstance(case, dict) or set(case) != required:
            raise WorkflowError("SQL case fields are invalid")
        for field in ('query_path', 'schema_path', 'data_path'):
            normalized_repo_path(case[field], f"SQL {field}")
            target = (root / case[field]).resolve()
            if target.is_symlink() or root not in target.parents or not target.is_file():
                raise WorkflowError("SQL query or in-memory fixture file is unsafe")
        if case['query_path'] not in profile['paths']:
            raise WorkflowError("SQL query must be in exact task scope")
        for field in ('params_positive', 'params_negative', 'expected_positive', 'expected_negative'):
            if not isinstance(case[field], list):
                raise WorkflowError("SQL positive and negative cases must use arrays")
        if not case['params_positive'] or not case['params_negative'] or case['params_positive'] == case['params_negative']:
            raise WorkflowError("SQL authorization cases need distinct bound parameter sets")
        if not case['expected_positive'] or case['expected_negative']:
            raise WorkflowError("SQL authorization cases need positive rows and no negative rows")
        if type(case['max_rows']) is not int or case['max_rows'] < 1 or type(case['max_fixture_rows']) is not int or case['max_fixture_rows'] < 1:
            raise WorkflowError("SQL row and fixture bounds must be positive integers")
        if type(case['require_plan']) is not bool:
            raise WorkflowError("SQL plan requirement must be boolean")


def _python_violations(path, text, selected, exceptions, candidate_cycle):
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as exc:
        return [{'rule_id': 'PY.SYNTAX', 'line': exc.lineno or 1, 'message': 'Python source does not parse.'}]
    imports = {}
    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == 'typing':
            for alias in node.names:
                imports[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name.split('.')[0]] = alias.name
    if 'PY.CAST' in selected:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and (isinstance(node.func, ast.Name) and imports.get(node.func.id) == 'cast' or
                                               isinstance(node.func, ast.Attribute) and node.func.attr == 'cast' and isinstance(node.func.value, ast.Name) and imports.get(node.func.value.id) == 'typing'):
                violations.append({'rule_id': 'PY.CAST', 'line': node.lineno, 'message': 'typing.cast is not allowed.'})
    if 'PY.ANY' in selected:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and (node.id == 'Any' or imports.get(node.id) == 'Any'):
                violations.append({'rule_id': 'PY.ANY', 'line': node.lineno, 'message': 'Any is not allowed.'})
            if isinstance(node, ast.Attribute) and node.attr == 'Any' and isinstance(node.value, ast.Name) and imports.get(node.value.id) == 'typing':
                violations.append({'rule_id': 'PY.ANY', 'line': node.lineno, 'message': 'typing.Any is not allowed.'})
    if 'PY.SUPPRESSION' in selected:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT and any(marker in token.string.lower() for marker in ('type: ignore', 'noqa', 'pyright: ignore', 'pylint: disable')):
                violations.append({'rule_id': 'PY.SUPPRESSION', 'line': token.start[0], 'message': 'Type or lint suppression is not allowed.'})
    if 'PY.PUBLIC-ANNOTATIONS' in selected:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith('_'):
                missing = [arg.arg for arg in node.args.args if arg.annotation is None and arg.arg not in {'self', 'cls'}]
                if node.returns is None or missing:
                    violations.append({'rule_id': 'PY.PUBLIC-ANNOTATIONS', 'line': node.lineno, 'message': 'Public functions need parameter and return annotations.'})
    for violation in violations[:]:
        waiver = next((item for item in exceptions if item['rule_id'] == violation['rule_id'] and item['path'] == path and candidate_cycle <= item['expires_after_candidate_cycle']), None)
        if waiver:
            violations.remove(violation)
    return violations


_TS_ANALYZER = r'''const fs = require('fs');
const ts = require(process.argv[1]);
const filename = process.argv[2];
const selected = new Set(JSON.parse(process.argv[3]));
const source = fs.readFileSync(filename, 'utf8');
const scriptKind = /\.tsx$/i.test(filename) ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
const file = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, scriptKind);
const findings = [];
const line = node => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
const containsAny = node => {
  let found = false;
  const visit = child => { if (child.kind === ts.SyntaxKind.AnyKeyword) found = true; ts.forEachChild(child, visit); };
  visit(node); return found;
};
const isAsConst = node => node.type && node.type.kind === ts.SyntaxKind.TypeReference && node.type.typeName && node.type.typeName.getText(file) === 'const';
const visit = node => {
  if ((ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) && selected.has('TS.ASSERTION') && !isAsConst(node))
    findings.push({rule_id:'TS.ASSERTION', line:line(node), message:'Unchecked type assertions are not allowed.'});
  if ((ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) && node.type && containsAny(node.type) && selected.has('TS.ANY'))
    findings.push({rule_id:'TS.ANY', line:line(node), message:'Explicit any assertions are not allowed.'});
  if ((ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) && (ts.isAsExpression(node.expression) || ts.isTypeAssertionExpression(node.expression)) && selected.has('TS.DOUBLE-ASSERTION'))
    findings.push({rule_id:'TS.DOUBLE-ASSERTION', line:line(node), message:'Double assertions are not allowed.'});
  if (ts.isNonNullExpression(node) && selected.has('TS.NON-NULL'))
    findings.push({rule_id:'TS.NON-NULL', line:line(node), message:'Non-null assertions are not allowed.'});
  ts.forEachChild(node, visit);
};
visit(file);
if (selected.has('TS.SUPPRESSION')) {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, source);
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) {
    if ((token === ts.SyntaxKind.SingleLineCommentTrivia || token === ts.SyntaxKind.MultiLineCommentTrivia) &&
        /@ts-(?:ignore|expect-error|nocheck)|eslint-disable|@typescript-eslint\/ban-ts-comment/i.test(scanner.getTokenText()))
      findings.push({rule_id:'TS.SUPPRESSION', line:file.getLineAndCharacterOfPosition(scanner.getTokenPos()).line + 1, message:'Compiler or lint suppressions are not allowed.'});
  }
}
console.log(JSON.stringify({parse_diagnostics:file.parseDiagnostics.length, findings}));
'''


def _typescript_violations(path, parser_module, selected):
    node = shutil.which('node')
    parser_path = Path(parser_module)
    if not node or parser_path.is_symlink() or not parser_path.is_file():
        return None
    parser_sha = sha256(parser_path.read_bytes())
    process = subprocess.run([node, '-e', _TS_ANALYZER, str(parser_path), str(path), json.dumps(sorted(selected))],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False,
                             env={'PATH': os.environ.get('PATH', os.defpath), 'LC_ALL': 'C'})
    if process.returncode != 0:
        return None
    try:
        report = json.loads(process.stdout.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(report, dict) or type(report.get('parse_diagnostics')) is not int or not isinstance(report.get('findings'), list):
        return None
    findings = [{'rule_id': 'TS.PARSE', 'line': 1, 'message': 'TypeScript parser reported syntax errors.'}] if report['parse_diagnostics'] else []
    findings.extend(item for item in report['findings'] if isinstance(item, dict) and item.get('rule_id') in selected)
    node_path = Path(node).resolve()
    return findings, {'parser_module': str(parser_path.resolve()), 'parser_sha256': parser_sha,
                      'node_path': str(node_path), 'node_sha256': sha256(node_path.read_bytes())}


def _sql_case(root, case):
    schema = (root / case['schema_path']).read_text(encoding='utf-8')
    data = (root / case['data_path']).read_text(encoding='utf-8')
    query = (root / case['query_path']).read_text(encoding='utf-8').strip()
    connection = sqlite3.connect(':memory:')
    remaining_instructions = [100_000]
    denied_actions = {sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH, sqlite3.SQLITE_PRAGMA}
    def authorize(action, first, second, database, source):
        if action in denied_actions or action == sqlite3.SQLITE_FUNCTION and (second or '').lower() == 'load_extension':
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    def limit_work():
        remaining_instructions[0] -= 1000
        return int(remaining_instructions[0] < 0)
    connection.set_authorizer(authorize)
    connection.set_progress_handler(limit_work, 1000)
    try:
        connection.executescript(schema)
        connection.executescript(data)
        table_names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        fixture_rows = sum(connection.execute(f'SELECT COUNT(*) FROM "{name.replace(chr(34), chr(34)*2)}"').fetchone()[0] for name in table_names)
        if fixture_rows > case['max_fixture_rows']:
            raise WorkflowError("SQL fixture exceeds its row bound")
        actual_positive = connection.execute(query, case['params_positive']).fetchmany(case['max_rows'] + 1)
        actual_negative = connection.execute(query, case['params_negative']).fetchmany(case['max_rows'] + 1)
        if len(actual_positive) > case['max_rows'] or len(actual_negative) > case['max_rows']:
            raise WorkflowError("SQL result exceeds its row bound")
        if [list(row) for row in actual_positive] != case['expected_positive'] or [list(row) for row in actual_negative] != case['expected_negative']:
            raise WorkflowError("SQL authorization positive or negative fixture did not match")
        plan = []
        if case['require_plan']:
            plan = [list(row) for row in connection.execute('EXPLAIN QUERY PLAN ' + query, case['params_positive']).fetchall()]
            if not plan:
                raise WorkflowError("Required SQLite query plan evidence is empty")
        return {'case_id': case['id'], 'status': 'passed', 'fixture_statement_count': 2,
                'plan_statement_count': int(bool(case['require_plan'])),
                'fixture_rows': fixture_rows, 'positive_rows': len(actual_positive), 'negative_rows': len(actual_negative),
                'plan_sha256': digest_json(plan) if plan else None}
    except sqlite3.Error as exc:
        return {'case_id': case['id'], 'status': 'blocked', 'reason': type(exc).__name__}
    finally:
        connection.close()


def check_standards(workflow, task_id, repository_root='.', check_evidence=None, candidate_cycle=1):
    root = validate_compiled_workflow(workflow)
    if Path(repository_root).resolve() != root:
        raise WorkflowError("Standards repository root does not match the compiled workflow")
    profile = workflow['input'].get('safeguards_profile')
    if profile is None:
        return {'schema': 'workflow-v2-standards-report', 'version': 1, 'required': False, 'status': 'not_required', 'findings': []}
    task = next((item for item in workflow['input']['tasks'] if item['id'] == task_id), None)
    if task is None:
        raise WorkflowError("Unknown standards task id")
    if check_evidence is not None and not isinstance(check_evidence, list):
        raise WorkflowError("Standards check evidence must be a list")
    if type(candidate_cycle) is not int or not 1 <= candidate_cycle <= 5:
        raise WorkflowError("Standards candidate cycle must be from one to five")
    evidence = check_evidence or []
    from .state import _check_evidence
    current = candidate_fingerprint(workflow, root)
    by_id = {item.get('check_id'): item for item in evidence if isinstance(item, dict)}
    base_check_validation = {}
    native_receipt_validation = {}
    findings = []
    results = []
    applicable = [item for item in profile['standards_profiles'] if task_id in item['task_ids']]
    extensions = {Path(path).suffix.lower() for path in task['scope']}
    expected_languages = {language for language, suffixes in EXTENSIONS.items() if extensions & suffixes}
    configured_languages = {item['language'] for item in applicable}
    for missing in sorted(expected_languages - configured_languages):
        findings.append({'language': missing, 'status': 'unsupported', 'reason': 'No task-specific language profile is configured.'})
    for item in applicable:
        missing_checks = []
        native_bindings = {binding['check_id']: binding for binding in item.get('check_adapters', [])}
        for check_ref in item['checks']:
            check = next((check for check in workflow['input']['checks'] if check['id'] == check_ref['id']), None)
            result = by_id.get(check_ref['id'])
            if check_ref['id'] not in base_check_validation:
                base_check_validation[check_ref['id']] = bool(
                    check is not None and result is not None and
                    _check_evidence(workflow, result, root, current) and result.get('status') == 'passed')
            valid_check = base_check_validation[check_ref['id']]
            binding = native_bindings.get(check_ref['id'])
            if binding is not None:
                receipt_key = (check_ref['id'], digest_json(binding))
                if receipt_key not in native_receipt_validation:
                    native_receipt_validation[receipt_key] = bool(
                        valid_check and _native_check_receipt(workflow, result, binding, root, current))
                valid_check = native_receipt_validation[receipt_key]
            if not valid_check and check_ref['id'] not in missing_checks:
                missing_checks.append(check_ref['id'])
        if missing_checks:
            findings.append({'language': item['language'], 'status': 'blocked', 'reason': 'Required current checks are missing or stale.', 'check_ids': missing_checks})
        violations = []
        if item['language'] == 'python':
            for path in item['paths']:
                violations.extend({'path': path, **entry} for entry in _python_violations(path, (root / path).read_text(encoding='utf-8'), set(item['rule_ids']), item['exceptions'], candidate_cycle))
        elif item['language'] == 'typescript':
            roles = {check['role'] for check in item['checks']}
            if not {'parser', 'lint', 'typecheck'} <= roles:
                findings.append({'language': 'typescript', 'status': 'unsupported', 'reason': 'Configured parser, lint, and typecheck runners are required.'})
            for path in item['paths']:
                result = _typescript_violations(root / path, item['parser_module'], set(item['rule_ids']))
                if result is None:
                    findings.append({'language': 'typescript', 'status': 'unsupported', 'reason': 'Configured TypeScript parser could not run.'})
                    break
                entries, parser_identity = result
                results.append({'language': 'typescript', 'path': path, **parser_identity})
                violations.extend({'path': path, **entry} for entry in entries)
        elif item['language'] == 'sql':
            roles = {check['role'] for check in item['checks']}
            if not {'authorization_positive', 'authorization_negative', 'query_count', 'bounds'} <= roles:
                findings.append({'language': 'sql', 'status': 'unsupported', 'reason': 'SQL authorization, query-count, and bound runners are required.'})
            sql_results = [_sql_case(root, case) for case in item['sql_cases']]
            results.extend(sql_results)
            violations.extend({'case_id': result['case_id'], 'rule_id': 'SQL.FIXTURE', 'message': result.get('reason', 'SQL fixture failed.')} for result in sql_results if result['status'] != 'passed')
            if any(case['require_plan'] for case in item['sql_cases']) and 'plan' not in roles:
                findings.append({'language': 'sql', 'status': 'unsupported', 'reason': 'A required measured-plan runner is missing.'})
        findings.extend({'language': item['language'], 'status': 'blocked', **violation} for violation in violations)
        if not violations and not missing_checks:
            results.append({'language': item['language'], 'status': 'passed', 'paths': item['paths'], 'rule_ids': item['rule_ids']})
    blockers = [item for item in findings if item['status'] != 'passed']
    report = {'schema': 'workflow-v2-standards-report', 'version': 1, 'workflow_hash': workflow['workflow_hash'],
              'candidate_hash': current, 'candidate_cycle': candidate_cycle, 'task_id': task_id,
              'status': 'passed' if not blockers else 'blocked',
              'results': results, 'findings': findings, 'unsupported': any(item['status'] == 'unsupported' for item in findings)}
    report['evidence_hash'] = digest_json(report)
    return report
