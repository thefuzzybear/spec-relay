"""Create audited empty slots for explicitly planned task files."""
import os
from pathlib import Path, PurePosixPath
import stat

from .candidate_snapshot import _git
from .contracts import WorkflowError, digest_json, sha256, strict_loads
from .parent_run import _publish, _read


def _directory(root, parts):
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts:
            try:
                os.mkdir(part, mode=0o755, dir_fd=descriptor)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def scaffold_planned(parent, task_id, owner, fence, repository_root, paths):
    """Create no implementation and grant no execution or acceptance evidence."""
    if (not isinstance(repository_root, str) or not Path(repository_root).is_absolute()
            or '\x00' in repository_root or type(fence) is not int or fence <= 0
            or not isinstance(paths, list) or not paths or len(paths) > 256
            or any(not isinstance(path, str) or not path for path in paths)
            or len(paths) != len(set(paths))):
        raise WorkflowError('The planned-file request is invalid.')
    for path in paths:
        parts = PurePosixPath(path).parts
        if (path != PurePosixPath(path).as_posix() or path.startswith('/')
                or any(part in ('.', '..', '.git', '.state') for part in parts)
                or '\x00' in path or '\\' in path):
            raise WorkflowError('A planned file path is unsafe.')
    root = Path(repository_root)
    if root.resolve() != root or not root.is_dir():
        raise WorkflowError('The planned-file repository is unsafe.')
    common = _git(str(root), 'rev-parse', '--git-common-dir').strip()
    expected = _git(parent.package['repository_root'], 'rev-parse', '--git-common-dir').strip()
    if (root / os.fsdecode(common)).resolve() != (Path(parent.package['repository_root']) / os.fsdecode(expected)).resolve():
        raise WorkflowError('The planned files must use the admitted Git repository.')
    package_root = Path(parent.package['repository_root']) / parent.package['package_root']
    task_path = package_root / 'tasks.json'
    current = task_path
    while current != current.parent:
        if current.is_symlink():
            raise WorkflowError('The approved task pack path contains a symlink.')
        current = current.parent
    raw = task_path.read_bytes()
    if sha256(raw) != parent.package['artifact_sha256']['tasks.json']:
        raise WorkflowError('The approved task pack changed.')
    pack = strict_loads(raw)
    task = next((item for item in pack['tasks'] if item['id'] == task_id), None)
    admitted = next((item for item in parent.package['tasks'] if item['id'] == task_id), None)
    if task is None or admitted is None:
        raise WorkflowError('The planned-file task is unknown.')
    entries = task.get('targetFiles', []) + task.get('testFiles', []) + task.get('tdd', {}).get('testFiles', [])
    planned = {entry['path'] for entry in entries if isinstance(entry, dict) and entry.get('status') == 'planned'}
    if any(path not in planned or path not in admitted['scope'] for path in paths):
        raise WorkflowError('Every created file must be explicitly planned in the approved task.')
    head = _git(str(root), 'rev-parse', 'HEAD').decode().strip()
    baseline = parent.package['admission_inputs']['baseline']['git_sha']
    _git(str(root), 'merge-base', '--is-ancestor', baseline, head)
    # Pin the claim while publishing files. A dispatch cannot race this setup.
    parent.coordinator.db.execute('BEGIN IMMEDIATE')
    try:
        row = parent.coordinator.db.execute('SELECT state,owner,fence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
        if row != ('claimed', owner, fence):
            raise WorkflowError('Planned files require the current undispatched task claim.')
        records = parent.directory / 'planned-files'
        records.mkdir(mode=0o700, exist_ok=True)
        if records.is_symlink() or stat.S_IMODE(records.stat().st_mode) & 0o077:
            raise WorkflowError('Planned-file records must use a private directory.')
        request = {'task_id':task_id,'owner':owner,'fence':fence,'repository_root':str(root),
                   'paths':sorted(paths),'base_commit':head,'execution_package_sha256':parent.identity}
        intent = records / (digest_json(request) + '.json')
        existing = intent.exists()
        # Validate every existing target before any creation. A durable intent
        # permits recovery only for the empty files from an interrupted call.
        for path in paths:
            current = root
            for part in PurePosixPath(path).parts:
                current = current / part
                if current.is_symlink():
                    raise WorkflowError('A planned file path contains a symlink.')
            if current.exists() and (not existing or not current.is_file() or current.stat().st_size != 0):
                raise WorkflowError('A planned file already exists or changed.')
            if _git(str(root), '--literal-pathspecs', 'ls-tree', '-z', head, '--', path):
                raise WorkflowError('A planned file already exists in the candidate commit.')
            index = _git(str(root), '--literal-pathspecs', 'ls-files', '--stage', '-z', '--', path)
            empty_entry = b'100644 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 0\t' + path.encode() + b'\0'
            if index and (not existing or index != empty_entry):
                raise WorkflowError('A planned file already has unrelated staged content.')
        if existing:
            if _read(intent) != request:
                raise WorkflowError('The planned-file intent changed.')
        else:
            _publish(intent, request)
        for path in sorted(paths):
            parts = PurePosixPath(path).parts
            directory = _directory(str(root), parts[:-1])
            try:
                try:
                    fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o644, dir_fd=directory)
                except FileExistsError:
                    if not existing:
                        raise WorkflowError('A planned file appeared during creation.')
                    fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
                try:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_size != 0:
                        raise WorkflowError('A planned file changed during creation.')
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(directory)
            finally:
                os.close(directory)
        _git(str(root), '--literal-pathspecs', 'add', '--intent-to-add', '--', *sorted(paths))
        result = {'schema':'workflow-v2-planned-files','version':1,'request':request,
                  'files':[{'path':path,'sha256':sha256(b''),'bytes':0} for path in sorted(paths)],
                  'execution_ready':False,'acceptance_evidence':False}
        receipt = records / (digest_json(request) + '-receipt.json')
        if receipt.exists():
            if _read(receipt) != result:
                raise WorkflowError('The planned-file receipt changed.')
        else:
            _publish(receipt, result)
        parent.coordinator.db.commit()
        return result
    except WorkflowError:
        parent.coordinator.db.rollback()
        raise
    except (OSError, ValueError) as exc:
        parent.coordinator.db.rollback()
        raise WorkflowError('Planned-file creation failed. Preserve its intent before retry.') from exc
    except BaseException:
        parent.coordinator.db.rollback()
        raise
