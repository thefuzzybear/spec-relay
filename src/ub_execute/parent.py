"""Attach prepared parents and lend their environment to isolated task worktrees."""

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import fcntl
from urllib.parse import urlsplit, urlunsplit

from .store import WorkflowError, identifier
from .workspace import git, require_clean, relative_path, selected, fingerprint
from .parent_database import (DATABASE_KEYS, database_identity, inspect_database, private_write,
                              provision, read_environment, refresh_grants, sanitized_environment, schema_command,
                              clone_worker_environment, create_check_database, drop_check_database)
from .parent_leases import ParentLeases
from .node_runtime import inspect_node, VERSION_FILES
from .processes import is_locked


def require(condition, message):
    if not condition:
        raise WorkflowError(message)


def digest_files(root, paths):
    result = {}
    for name in paths:
        path = Path(root) / name
        require(not path.is_symlink() and path.is_file(), 'A dependency manifest is missing or substituted.')
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def common_dir(root):
    return str((Path(root) / git(root, 'rev-parse', '--git-common-dir')).resolve())


class ParentManager:
    def __init__(self, runtime):
        self.runtime = runtime
        self.store = runtime.store
        self.leases = ParentLeases()

    def _directory(self, workspace_id):
        return self.store.root / 'parents' / workspace_id

    def _config(self, workspace):
        directory = self._directory(workspace['id'])
        require(not (directory / 'database-rebind.intent').exists(), 'Recover the pending database rebind before using this workspace.')
        return read_environment_config(directory / 'config.json')

    def _workspace(self, db, workspace_id):
        return self.store.get(db, 'parent_workspace', workspace_id)

    def _identity(self, workspace):
        path = workspace['parent_path']
        require(str(Path(path).resolve()) == git(path,'rev-parse','--show-toplevel'), 'The parent path is no longer its Git root.')
        require(common_dir(path) == workspace['common_dir'], 'The parent Git identity changed.')
        require(git(path,'symbolic-ref','--short','HEAD') == workspace['branch'], 'The parent branch changed.')

    def attach(self, parent_path, config, reason):
        require(isinstance(config,dict), 'Provide parent configuration as an object.')
        require(isinstance(reason,str) and reason.strip(), 'Provide an attachment reason.')
        path = str(Path(parent_path).expanduser().resolve())
        require(git(path,'rev-parse','--show-toplevel') == path, 'Use the prepared parent Git root.')
        require_clean(path)
        branch = git(path,'symbolic-ref','--short','HEAD')
        identity = common_dir(path)
        workspace_id = 'workspace-' + hashlib.sha256((identity + '\0' + path).encode()).hexdigest()[:24]
        directory = self._directory(workspace_id)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory,0o700)
        config = self._attachment_config(path,config)
        resolved_dependency = self._attachment_dependencies(path,config)
        database_config = config.get('database')
        lease = None
        if database_config:
            database_config = dict(database_config)
            database_config.setdefault('admin_env_file',str(Path(path)/'.env'))
            if not database_config.get('expected_identity'):
                admin = read_environment(database_config['admin_env_file'])
                database_config['expected_identity'] = database_identity(admin.get('DATABASE_URL'))
            config['database'] = database_config
            resource = self._database_resource({'database_identity':database_config['expected_identity']})
            lease = self.leases.acquire([(resource,'exclusive')],{'workspace_id':workspace_id,'operation':'workspace_attach'})
        try:
            require(not (directory / 'database-rebind.intent').exists(), 'Recover the pending database rebind before attachment.')
            self._attach_prepared(path,config,reason,branch,identity,workspace_id,directory,resolved_dependency)
        finally:
            self.leases.release(lease)
        return self.context(workspace_id)

    def _attach_prepared(self,path,config,reason,branch,identity,workspace_id,directory,resolved_dependency):
        database = self._attachment_database(path,config,directory)
        probe = inspect_database(database,path)
        manifests = digest_files(path,config['manifest_paths'])
        node = inspect_node(path,resolved_dependency)
        with self.store.transaction() as db:
            require(not (directory / 'database-rebind.intent').exists(), 'Recover the pending database rebind before attachment.')
            old = self._previous_attachment(db,workspace_id,probe,manifests,node)
            workspace = self._attachment_record(workspace_id,path,identity,branch,resolved_dependency,manifests,old,probe,database,node)
            self._save_attachment_config(directory,config)
            self.store.put(db,'parent_workspace',workspace)
            self.store.event(db,workspace_id,'workspace_attached',reason,{'workspace_id':workspace_id})

    def _attachment_config(self,path,config):
        config = dict(config)
        config.setdefault('adapter','generic')
        require(config['adapter'] in {'generic','backkr'}, 'Use the generic or Backkr parent adapter.')
        paths = config.get('manifest_paths', [name for name in ('package.json','package-lock.json','yarn.lock','pnpm-lock.yaml',*VERSION_FILES) if (Path(path)/name).is_file()])
        require(isinstance(paths,list), 'Use relative dependency manifest paths.')
        require(all(self._valid_manifest_path(name) for name in paths), 'Use relative dependency manifest paths.')
        config['manifest_paths'] = paths
        self._check_local_packages(path)
        return config

    @staticmethod
    def _valid_manifest_path(name):
        return isinstance(name,str) and not Path(name).is_absolute() and '..' not in Path(name).parts

    @staticmethod
    def _check_local_packages(path):
        package = Path(path)/'package.json'
        if not package.exists():
            return
        manifest = json.loads(package.read_text())
        require(not manifest.get('workspaces'), 'Linked workspace packages require a child source adapter.')
        for group in ('dependencies','devDependencies','optionalDependencies'):
            require(all(not str(value).startswith(('file:','link:','workspace:')) for value in manifest.get(group,{}).values()), 'A linked local package requires a child source adapter.')

    @staticmethod
    def _attachment_dependencies(path,config):
        dependency = Path(path) / config.get('dependency_dir','node_modules')
        require(dependency.is_dir() or not config['manifest_paths'], 'The prepared parent dependency installation is missing.')
        if not dependency.is_dir():
            return None
        for entry in dependency.rglob('*'):
            if entry.is_symlink():
                require(entry.resolve().is_relative_to(dependency.resolve()), 'A local package resolves outside the dependency installation.')
        return str(dependency.resolve())

    @staticmethod
    def _attachment_database(path,config,directory):
        database = config.get('database')
        if not database:
            return database
        database = dict(database)
        database.setdefault('admin_env_file',str(Path(path)/'.env'))
        if not database.get('expected_identity'):
            admin = read_environment(database['admin_env_file'])
            database['expected_identity'] = database_identity(admin.get('DATABASE_URL'))
        database = provision(database,directory)
        config['database'] = database
        return database

    def _previous_attachment(self,db,workspace_id,probe,manifests,node):
        try:
            old = self._workspace(db,workspace_id)
        except WorkflowError:
            return None
        require(old['status'] == 'ready', 'Reconcile the parent before attachment.')
        require(old['database_identity'] == (probe['identity'] if probe else None), 'The attached database identity changed.')
        if self._dependency_changed(old,manifests,node):
            lease = self.leases.acquire([(self._dependency_resource(old),'exclusive')],{'workspace_id':workspace_id,'operation':'dependency_update'})
            self.leases.release(lease)
        if probe and old['schema_fingerprint'] != probe['schema_fingerprint']:
            raise WorkflowError('The actual schema changed outside the coordinator. Reconcile the parent.')
        return old

    @staticmethod
    def _attachment_generations(old,probe,manifests,node):
        if old:
            return {'dependency_generation':old['dependency_generation'] + ParentManager._dependency_changed(old,manifests,node),
                    'schema_generation':old['schema_generation'],'data_generation':old.get('data_generation',0)}
        return {'dependency_generation':1,'schema_generation':1 if probe else 0,'data_generation':0}

    @staticmethod
    def _dependency_changed(old,manifests,node):
        return old['manifest_digests'] != manifests or old.get('node_runtime') != node

    def _attachment_record(self,workspace_id,path,identity,branch,target,manifests,old,probe,database,node):
        enforcement = 'none'
        if database:
            enforcement = 'custom_probe' if database.get('probe_argv') else 'postgres_role'
        return {'id':workspace_id,'run_id':workspace_id,'parent_path':path,'common_dir':identity,'branch':branch,
                'source_commit':git(path,'rev-parse','HEAD'),'dependency_target':target,
                'manifest_digests':manifests,'node_runtime':node,**self._attachment_generations(old,probe,manifests,node),
                'schema_fingerprint':probe['schema_fingerprint'] if probe else None,
                'database_identity':probe['identity'] if probe else None,
                'capability_level':'cooperative','database_enforcement':enforcement,'status':'ready'}

    @staticmethod
    def _save_attachment_config(directory,config):
        private_write(directory/'config.json',config)
        capability_file = directory/'coordinator.capability'
        if not capability_file.exists():
            private_write(capability_file,secrets.token_urlsafe(48))
            capability_file.write_text(json.loads(capability_file.read_text()))

    def _dependency_resource(self, workspace):
        return 'dependency:' + str(workspace['dependency_target'] or workspace['parent_path'])

    def _database_resource(self, workspace):
        identity = dict(workspace['database_identity']) if workspace['database_identity'] else None
        if identity and identity.get('host') in {'localhost','127.0.0.1','::1'}:
            identity['host'] = 'loopback'
        return 'database:' + json.dumps(identity,sort_keys=True)

    def context(self, workspace_id):
        with self.store.transaction() as db:
            workspace = self._workspace(db,workspace_id)
        if workspace['database_identity']:
            workspace['data_generation'] = self.leases.data_generation(self._database_resource(workspace))
        resources = [self._dependency_resource(workspace),self._database_resource(workspace)]
        return {**workspace,'leases':self.leases.active(resources), 'isolation_notice':'Native agents share operating system access. Database roles restrict the supplied worker credential. A separate sandbox or broker is required for hard isolation.'}

    def prepare_child(self, db, run, attempt, config_override=None):
        if not run.get('workspace_id'):
            return None
        workspace = self._workspace(db,run['workspace_id'])
        self._identity(workspace)
        require(workspace['status'] == 'ready', 'The parent environment requires reconciliation.')
        config = config_override or self._config(workspace)
        child = Path(attempt['worktree']).resolve()
        self._check_child_identity(child,workspace,config)
        links = self._child_links(child,workspace,config)
        private_dir = self._child_private_directory(child,config)
        values = self._child_database_values(config,workspace)
        app = self._child_app(config,attempt)
        if app:
            values.update({'PORT':str(app['port']),'NEXT_PUBLIC_APP_URL':app['origin'],'APP_URL':app['origin']})
        values.update({'NEXT_BUILD_DIR':str(child/'.next'),'XDG_CACHE_HOME':str(private_dir/'cache'), 'npm_config_cache':str(private_dir/'npm-cache'),'UB_CRON_DISABLED':'1'})
        environment_file = private_dir/'worker.env.json'
        require(not environment_file.exists() or attempt.get('parent_environment',{}).get('workspace_id') == workspace['id'], 'Do not overwrite an existing private child environment.')
        private_write(environment_file,values)
        attempt['parent_environment'] = {'workspace_id':workspace['id'],'dependency_generation':workspace['dependency_generation'],'schema_generation':workspace['schema_generation'],'source_commit':workspace['source_commit'],'links':links,'ownership':'borrowed','released':False,'app':app,'node_runtime':workspace.get('node_runtime')}
        return attempt['parent_environment']

    @staticmethod
    def _check_child_identity(child,workspace,config):
        require(common_dir(child) == workspace['common_dir'], 'The child belongs to another Git repository.')
        require(child != Path(workspace['parent_path']), 'The parent cannot be its own child.')
        require(inspect_node(workspace['parent_path'],workspace['dependency_target']) == workspace.get('node_runtime'), 'Reattach the changed Node runtime before preparing a child.')
        require(digest_files(child,config['manifest_paths']) == workspace['manifest_digests'], 'The child dependency manifests differ from the prepared installation.')
        require(digest_files(workspace['parent_path'],config['manifest_paths']) == workspace['manifest_digests'], 'The parent dependency manifest generation changed.')

    @staticmethod
    def _child_links(child,workspace,config):
        if not workspace['dependency_target']:
            return []
        link = child / config.get('dependency_dir','node_modules')
        require(link.parent.resolve().is_relative_to(child), 'The dependency link escapes the child.')
        if link.is_symlink():
            require(str(link.resolve()) == workspace['dependency_target'], 'Do not overwrite an existing dependency link.')
        else:
            require(not link.exists(), 'Do not overwrite an existing dependency target.')
            link.symlink_to(workspace['dependency_target'],target_is_directory=True)
        return [{'path':str(link),'target':workspace['dependency_target'],'ownership':'borrowed'}]

    def _child_private_directory(self,child,config):
        private_dir = child / '.ub-parent'
        require(not private_dir.is_symlink(), 'The child private directory must not be a symlink.')
        private_dir.mkdir(exist_ok=True,mode=0o700)
        os.chmod(private_dir,0o700)
        self._ignore_child_outputs(child,config)
        return private_dir

    @staticmethod
    def _ignore_child_outputs(child,config):
        # The shared info exclude contains output paths without private values.
        exclude = Path(git(child,'rev-parse','--git-path','info/exclude'))
        if not exclude.is_absolute():
            exclude = child / exclude
        exclude.parent.mkdir(parents=True,exist_ok=True)
        existing = exclude.read_text() if exclude.exists() else ''
        ignores = ['.ub-parent/',config.get('dependency_dir','node_modules'),'.next/']
        with exclude.open('a') as stream:
            for pattern in ignores:
                if pattern not in existing.splitlines():
                    stream.write('\n' + pattern + '\n')

    @staticmethod
    def _child_database_values(config,workspace):
        if not config.get('database'):
            return {}
        inspect_database(config['database'],workspace['parent_path'])
        supplied = read_environment(config['database']['worker_env_file'])
        return {key:value for key,value in supplied.items() if key in DATABASE_KEYS or key.endswith('DATABASE_URL')}

    def _child_app(self,config,attempt):
        app = config.get('app',{})
        if not app:
            return None
        prior = attempt.get('parent_environment',{}).get('app')
        if prior:
            return prior
        base,count = self._child_port_range(app)
        parsed = self._child_origin(app)
        return self._lease_child_port(attempt,base,count,parsed)

    @staticmethod
    def _child_port_range(app):
        base = app.get('port',3000)
        count = app.get('port_count',1000)
        require(isinstance(base,int) and isinstance(count,int) and base > 0 and count > 0 and base + count <= 65536, 'Assign a valid child app port range.')
        return base,count

    @staticmethod
    def _child_origin(app):
        parsed = urlsplit(app.get('origin','http://127.0.0.1'))
        require(parsed.scheme == 'http' and parsed.hostname in {'localhost','127.0.0.1','::1'} and not parsed.username, 'Assign a local child app origin.')
        return parsed

    def _lease_child_port(self,attempt,base,count,parsed):
        offset = int(hashlib.sha256(attempt['id'].encode()).hexdigest()[:8],16) % count
        for index in range(count):
            port = base + (offset + index) % count
            try:
                lease = self.leases.acquire([('app-port:' + str(port),'exclusive')],{'attempt_id':attempt['id'],'state':str(self.store.root)})
                host = '[' + parsed.hostname + ']' if ':' in parsed.hostname else parsed.hostname
                return {'port':port,'origin':urlunsplit(('http',host + ':' + str(port),'','','')),'lease_id':lease}
            except WorkflowError:
                continue
        raise WorkflowError('The child app port range has no available lease.')

    def _default_dependencies(self,workspace):
        return ['dependencies'] + (['database'] if workspace['database_identity'] else [])

    def environment_evidence(self, db, run, attempt=None, dependencies=None):
        if not run.get('workspace_id'):
            return None
        workspace = self._workspace(db,run['workspace_id'])
        self._identity(workspace)
        dependencies = self._default_dependencies(workspace) if dependencies is None else dependencies
        require(isinstance(dependencies,list) and set(dependencies) <= {'source','dependencies','database','data','http'}, 'Unknown check environment dependency.')
        require(workspace['status'] == 'ready', 'The parent environment requires reconciliation.')
        config = self._config(workspace)
        actual_source = git(workspace['parent_path'],'rev-parse','HEAD')
        if 'dependencies' in dependencies:
            self._check_dependency_generation(workspace,config,attempt)
        if set(dependencies) & {'database','data'}:
            self._check_database_generation(workspace,config)
        self._check_child_generations(workspace,attempt,dependencies)
        if 'data' in dependencies:
            workspace['data_generation'] = self.leases.data_generation(self._database_resource(workspace))
        evidence = self._capture_environment(workspace,dependencies,actual_source)
        if 'http' in dependencies:
            evidence.update(self._capture_http(attempt))
        return evidence

    @staticmethod
    def _check_dependency_generation(workspace,config,attempt):
        require(digest_files(workspace['parent_path'],config['manifest_paths']) == workspace['manifest_digests'], 'The actual dependency generation changed. Attach the updated installation.')
        require(inspect_node(workspace['parent_path'],workspace['dependency_target']) == workspace.get('node_runtime'), 'The actual Node runtime changed. Reattach the parent environment.')
        if workspace['dependency_target']:
            require(str((Path(workspace['parent_path'])/config.get('dependency_dir','node_modules')).resolve()) == workspace['dependency_target'], 'The shared dependency target changed.')
            if attempt:
                child_link = Path(attempt['worktree'])/config.get('dependency_dir','node_modules')
                require(child_link.is_symlink() and str(child_link.resolve()) == workspace['dependency_target'], 'The child dependency link changed.')

    @staticmethod
    def _check_database_generation(workspace,config):
        require(workspace['database_identity'] is not None,'This check requires an attached database.')
        probe = inspect_database(config['database'],workspace['parent_path'])
        require(probe['schema_fingerprint'] == workspace['schema_fingerprint'], 'The actual database schema changed. Reconcile the parent.')

    @staticmethod
    def _check_child_generations(workspace,attempt,dependencies):
        child_context = attempt.get('parent_environment') if attempt else None
        if child_context:
            for name,key in [('dependencies','dependency_generation'),('database','schema_generation'),('data','schema_generation')]:
                if name in dependencies:
                    require(child_context[key] == workspace[key], 'Refresh the stale child environment before this check.')

    @staticmethod
    def _capture_environment(workspace,dependencies,actual_source):
        fields = {'source':['source_commit'],'dependencies':['dependency_generation','manifest_digests','dependency_target','node_runtime'],
                  'database':['database_identity','schema_generation','schema_fingerprint'],'data':['data_generation','schema_generation'], 'http':['source_commit']}
        evidence = {'workspace_id':workspace['id'],'dependencies':dependencies}
        for dependency in dependencies:
            for key in fields[dependency]:
                evidence[key] = actual_source if key == 'source_commit' else workspace[key]
        return evidence

    @staticmethod
    def _capture_http(attempt):
        require(attempt is not None and attempt.get('app_server'), 'HTTP evidence requires an owned child app server.')
        server = attempt['app_server']
        if 'fingerprint' in server:
            require(server['fingerprint'] == fingerprint(attempt['worktree']) and server['commit'] == git(attempt['worktree'],'rev-parse','HEAD'), 'Restart the child server after its source revision changes.')
        return {'attempt_id':attempt['id'],'app_server':json.loads(json.dumps(server)),
                'child_commit':git(attempt['worktree'],'rev-parse','HEAD')}

    def validate_evidence(self, db, run, evidence):
        if evidence is None:
            return not run.get('workspace_id')
        try:
            attempt = self.store.get(db,'attempt',evidence['attempt_id']) if evidence.get('attempt_id') else None
            current = self.environment_evidence(db,run,attempt,evidence['dependencies'])
            return current == evidence
        except (WorkflowError,OSError,KeyError):
            return False

    def acquire_check(self, db, run, job, attempt=None):
        if not run.get('workspace_id'):
            return
        argv = job['check'].get('argv',[])
        blocked = ('db:push','db:migrate','migrate','migration','prisma','drizzle-kit','createdb','dropdb','psql','install','update','prune','rebuild','codegen')
        require(not any(any(token == word or token.startswith(word + ':') for word in blocked) for token in argv), 'Schema and shared dependency commands require the parent coordinator.')
        workspace = self._workspace(db,run['workspace_id'])
        dependencies = job['check'].get('environment_dependencies')
        job['environment'] = self.environment_evidence(db,run,attempt,dependencies)
        resources = self._check_resources(workspace,job['environment']['dependencies'])
        owner = self._lease_owner(job)
        lease_id = self.leases.acquire(resources,owner)
        job['environment_lease_id'] = lease_id
        job['environment_lease_claim'] = {'id':lease_id,'resources':[list(item) for item in resources],'owner':owner}
        job['environment_lease_verified'] = False
        if 'data' in job['environment']['dependencies']:
            try:
                database = self._config(workspace).get('database')
                require(database is not None,'A data check requires an attached database.')
                job['isolated_database'] = create_check_database(database)
            except Exception:
                self.leases.release(lease_id)
                job['environment_lease_id'] = None
                job['environment_lease_claim'] = None
                raise

    def _check_resources(self,workspace,names):
        resources = []
        if 'dependencies' in names:
            resources.append((self._dependency_resource(workspace),'shared'))
        if set(names) & {'database','data'}:
            resources.append((self._database_resource(workspace),'exclusive' if 'data' in names else 'shared'))
        return resources

    def _lease_owner(self,job):
        return {'job_id':job['id'],'run_id':job['run_id'],'state':str(self.store.root)}

    def _owns_claim(self,job):
        claim = job.get('environment_lease_claim') or {}
        if claim.get('owner') != self._lease_owner(job):
            return False
        if claim.get('id') != job.get('environment_lease_id'):
            return False
        return self.leases.owns(claim['id'],claim['resources'],claim['owner'])

    def check_lease(self,db,run,job):
        if not run.get('workspace_id'):
            return True
        if not self._owns_claim(job):
            return False
        workspace = self._workspace(db,run['workspace_id'])
        evidence = job.get('environment') or {}
        resources = self._check_resources(workspace,evidence.get('dependencies',[]))
        return job['environment_lease_claim']['resources'] == [list(item) for item in resources]

    def attest_check(self,db,run,job):
        if not run.get('workspace_id'):
            return
        if not self.check_lease(db,run,job) or not self.validate_evidence(db,run,job.get('environment')):
            job.update(status='invalidated',environment_lease_verified=False,error='The environment lease or evidence changed before result recording.')
            return
        job['environment_lease_verified'] = True
        job['environment_lease_receipt'] = json.loads(json.dumps(job['environment_lease_claim']))

    def accepts_check(self,db,run,job):
        if not self.validate_evidence(db,run,job.get('environment')):
            return False
        if not run.get('workspace_id'):
            return True
        claim = job.get('environment_lease_claim') or {}
        return (job.get('environment_lease_verified') is True and job.get('environment_lease_receipt') == claim
                and claim.get('owner') == self._lease_owner(job))

    def release_check(self, db, job):
        lease_id = job.get('environment_lease_id')
        evidence = job.get('environment') or {}
        if not lease_id and not job.get('isolated_database'):
            return
        owns_lease = bool(lease_id and self._owns_claim(job))
        if lease_id and not owns_lease:
            self._lost_check_lease(job,evidence)
        if job.get('isolated_database'):
            try:
                workspace = self._workspace(db,evidence['workspace_id'])
                database = self._config(workspace).get('database')
                require(database is not None,'The isolated check database configuration is missing.')
                drop_check_database(database,job['isolated_database'])
                job['isolated_database'] = None
                job.pop('isolated_database_cleanup_required',None)
            except Exception:
                job.update(status='error',error='The isolated check database could not be removed.',isolated_database_cleanup_required=True)
        if owns_lease:
            self.leases.release(lease_id)
            job['environment_lease_id'] = None

    def _lost_check_lease(self,job,evidence):
        job['environment_lease_verified'] = False
        job['error'] = 'The recorded environment lease is missing or has another owner.'
        if job.get('status') not in {'cancelled','interrupted'}:
            job['status'] = 'invalidated'
        if 'data' in evidence.get('dependencies',[]) and job.get('started_at') and not job.get('isolated_database'):
            self._invalidate_lost_data(job,evidence)
        job['environment_lease_id'] = None

    def _invalidate_lost_data(self,job,evidence):
        claim = job.get('environment_lease_claim') or {}
        for resource,mode in claim.get('resources',[]):
            if resource.startswith('database:') and mode == 'exclusive':
                evidence['data_generation'] = self.leases.invalidate_data(resource)

    def worker_environment(self, job, inherited=None):
        with self.store.transaction() as db:
            run = self.store.get(db,'run',job['run_id'])
            if not run.get('workspace_id'):
                return dict(os.environ if inherited is None else inherited)
            attempt = self.store.get(db,'attempt',job['attempt_id']) if job.get('attempt_id') else None
            workspace = self._workspace(db,run['workspace_id'])
        if attempt:
            source = Path(attempt['worktree'])/'.ub-parent'/'worker.env.json'
            values = read_environment(source)
        else:
            config = self._config(workspace)
            values = read_environment(config['database']['worker_env_file']) if config.get('database') else {}
            values = {key:value for key,value in values.items() if key in DATABASE_KEYS}
        if job.get('isolated_database'):
            source_database = (workspace.get('database_identity') or {}).get('database')
            values = clone_worker_environment(values,job['isolated_database'],source_database)
        return sanitized_environment(values,inherited)

    def schema_request(self, attempt_id, proposal, reason):
        require(isinstance(proposal,dict), 'Provide a schema proposal object.')
        require(isinstance(proposal.get('commit'),str) and isinstance(proposal.get('expected_fingerprint'),str), 'Record the proposal commit and expected schema fingerprint.')
        require(set(proposal) <= {'commit','expected_fingerprint','description','pre_checks','patch','schema_paths'}, 'The schema proposal contains unsupported fields.')
        with self.store.transaction() as db:
            attempt = self.store.get(db,'attempt',attempt_id)
            run = self.store.get(db,'run',attempt['run_id'])
            workspace = self._workspace(db,run['workspace_id'])
            require(workspace['database_identity'] is not None,'Attach a database before requesting a schema change.')
            require_clean(attempt['worktree'])
            revision = git(attempt['worktree'],'rev-parse','--verify',proposal['commit'] + '^{commit}')
            require(revision == git(attempt['worktree'],'rev-parse','HEAD'), 'Commit the current schema proposal before requesting review.')
            proposal = {**proposal,'commit':revision}
            config = self._config(workspace)
            scope = proposal.get('schema_paths',[])
            require(isinstance(scope,list), 'Provide schema paths as a list.')
            allowed = config.get('schema_paths',['src/server/db/schema/','prisma/','drizzle/'])
            for name in scope:
                relative_path(name.rstrip('/'))
                require(selected(name,allowed), 'The proposal schema path is outside the coordinator whitelist.')
            changed = [] if revision == attempt.get('base_commit') else git(attempt['worktree'],'diff-tree','--no-commit-id','--name-only','--root','-r',revision).splitlines()
            require(all(selected(name,scope) for name in changed), 'The proposal commit contains changes outside its reviewed schema scope.')
            record = {'id':identifier('schema'),'run_id':run['id'],'attempt_id':attempt_id,'workspace_id':workspace['id'],
                      'proposal':proposal,'prior_fingerprint':workspace['schema_fingerprint'],'schema_generation':workspace['schema_generation'],'status':'requested','author':attempt.get('agent_id',attempt_id)}
            self.store.put(db,'schema_proposal',record)
            self.store.event(db,run['id'],'schema_requested',reason,{'proposal_id':record['id']})
            return record

    def schema_review(self, proposal_id, reviewer_id, reason):
        with self.store.transaction() as db:
            record = self.store.get(db,'schema_proposal',proposal_id)
            require(record['status'] == 'requested','Review a requested schema proposal.')
            require(reviewer_id and reviewer_id != record['author'], 'Use an independent schema reviewer.')
            run = self.store.get(db, 'run', record['run_id'])
            assignment = self.runtime._assignment(db, run, reviewer_id, 'schema_review', proposal_id)
            record.update(status='reviewed',reviewer_id=reviewer_id)
            record.update(model_assignment_id=assignment['id'] if assignment else None,
                          requested_model=assignment['requested_model'] if assignment else None,
                          reported_model=assignment['reported_model'] if assignment else None,
                          model_source=assignment['model_source'] if assignment else None,
                          model_reference=assignment['model_reference'] if assignment else None)
            self.store.put(db,'schema_proposal',record)
            self.store.event(db,record['run_id'],'schema_reviewed',reason,{'proposal_id':proposal_id,'reviewer_id':reviewer_id})
            return record

    def schema_apply(self, proposal_id, capability, reason, stage=None):
        with self.store.transaction() as db:
            record = self.store.get(db,'schema_proposal',proposal_id)
            require(record['status'] in {'reviewed','applied'}, 'The schema proposal requires review before application.')
            workspace = self._workspace(db,record['workspace_id'])
            stored = (self._directory(workspace['id'])/'coordinator.capability').read_text().strip()
            # This is an authenticated CLI guard, not isolation from agents with the same filesystem access.
            require(isinstance(capability,str) and secrets.compare_digest(capability,stored), 'The coordinator capability is invalid.')
            if record['status'] == 'applied':
                return record
            self._identity(workspace)
            require_clean(workspace['parent_path'])
            require(workspace['status'] == 'ready', 'Reconcile the previous schema intent before application.')
            require(record['schema_generation'] == workspace['schema_generation'], 'The proposal schema generation is stale.')
            lease = self.leases.acquire([(self._database_resource(workspace),'exclusive')], {'proposal_id':proposal_id,'operation':'schema_apply'})
            try:
                probe = inspect_database(self._config(workspace)['database'],workspace['parent_path'])
                require(probe['schema_fingerprint'] == record['prior_fingerprint'] == workspace['schema_fingerprint'], 'The actual schema fingerprint differs from the reviewed baseline. Reconcile the parent before application.')
            except BaseException:
                # No source staging or schema command ran. The reviewed proposal remains unchanged.
                self.leases.release(lease)
                raise
            record.update(status='applying',lease_id=lease, prior_fingerprint=workspace['schema_fingerprint'],intent_at=time.time())
            workspace['status'] = 'reconciliation_required'
            self.store.put(db,'schema_proposal',record)
            self.store.put(db,'parent_workspace',workspace)
            self.store.event(db,record['run_id'],'schema_apply_intent',reason,{'proposal_id':proposal_id,'database_identity':workspace['database_identity']})
        try:
            if stage:
                stage(record,workspace)
                with self.store.transaction() as db:
                    stored_record = self.store.get(db,'schema_proposal',proposal_id)
                    record = {**record,**stored_record}
            require(git(workspace['parent_path'],'merge-base','--is-ancestor',record.get('staged_commit',record['proposal']['commit']),'HEAD') == '', 'Integrate the reviewed proposal into the parent first.')
            schema_command(self._config(workspace),workspace['parent_path'])
            recovery = self.recover(workspace['id'],reason)
            require(not recovery.get('recovery_required'), 'The schema fingerprint requires reconciliation before retrying.')
        except BaseException:
            # Keep the exclusive lease until the actual schema resolves the recorded intent.
            raise
        with self.store.transaction() as db:
            return self.store.get(db,'schema_proposal',proposal_id)

    def recover(self, workspace_id, reason, resolution=None):
        with self.store.transaction() as db:
            workspace = self._workspace(db,workspace_id)
            self._identity(workspace)
            config = self._config(workspace)
            probe = inspect_database(config.get('database'),workspace['parent_path'])
            records = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='schema_proposal'")]
            pending = [record for record in records if record['workspace_id'] == workspace_id and record['status'] == 'applying']
            if not pending:
                require(not probe or probe['schema_fingerprint'] == workspace['schema_fingerprint'], 'An unrecorded schema change requires coordinator reconciliation.')
                return workspace
            require(len(pending) == 1, 'Multiple schema intents require coordinator reconciliation.')
            record = pending[0]
            actual = probe['schema_fingerprint']
            expected = record['proposal']['expected_fingerprint']
            if actual != expected:
                if resolution == 'retry' and actual == record['prior_fingerprint']:
                    workspace.update(status='ready')
                    workspace.pop('recovery_state',None)
                    record['status'] = 'reviewed'
                    self.store.put(db,'schema_proposal',record)
                    self.store.put(db,'parent_workspace',workspace)
                    self.leases.release(record.get('lease_id'))
                    self.store.event(db,record['run_id'],'schema_retry_authorized',reason,{'proposal_id':record['id']})
                    return workspace
                workspace['recovery_state'] = 'not_applied' if actual == record['prior_fingerprint'] else 'partially_applied'
                self.store.put(db,'parent_workspace',workspace)
                # Keep the intent and lease. An explicit coordinator decision is required.
                return {**workspace,'recovery_required':True}
            workspace.pop('recovery_state',None)
            refresh_grants(config.get('database'))
            inspect_database(config.get('database'),workspace['parent_path'])
            workspace.update(schema_fingerprint=actual,schema_generation=workspace['schema_generation'] + 1, status='ready', source_commit=git(workspace['parent_path'],'rev-parse','HEAD'))
            record.update(status='applied',applied_at=time.time(),schema_generation=workspace['schema_generation'])
            self.store.put(db,'parent_workspace',workspace)
            self.store.put(db,'schema_proposal',record)
            self.store.event(db,record['run_id'],'schema_applied',reason,{'proposal_id':record['id'],'schema_generation':workspace['schema_generation']})
            self.leases.release(record.get('lease_id'))
            return workspace

    def reconcile(self, workspace_id, capability, expected_fingerprint, actual_fingerprint, stopped_attempt_ids, native_writers_stopped, reason):
        """Adopt an inspected out-of-band schema without changing the database."""
        require(isinstance(reason, str) and reason.strip(), 'Provide a reconciliation reason.')
        require(native_writers_stopped is True, 'Confirm that every native writer for this workspace has stopped.')
        require(isinstance(expected_fingerprint, str) and expected_fingerprint, 'Provide the expected prior schema fingerprint.')
        require(isinstance(actual_fingerprint, str) and actual_fingerprint, 'Provide the observed schema fingerprint.')
        with self.store.transaction() as db:
            workspace = self._workspace(db, workspace_id)
            resource = self._database_resource(workspace)
        lease = self.leases.acquire([(resource, 'exclusive')], {'workspace_id':workspace_id,'operation':'schema_reconcile'})
        try:
            with self.store.transaction() as db:
                workspace = self._workspace(db, workspace_id)
                self._identity(workspace)
                capability_file = self._directory(workspace_id) / 'coordinator.capability'
                stored = capability_file.read_text().strip()
                require(isinstance(capability, str) and secrets.compare_digest(capability, stored), 'The coordinator capability is invalid.')
                require(workspace['status'] == 'ready', 'Recover the existing schema intent before reconciliation.')
                require(workspace.get('schema_fingerprint') == expected_fingerprint, 'The expected prior fingerprint differs from the recorded parent fingerprint.')
                records = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='schema_proposal'")]
                require(not any(item.get('workspace_id') == workspace_id and item.get('status') in {'requested', 'reviewed', 'applying'} for item in records), 'An active schema intent blocks reconciliation.')
                runs = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='run'")]
                run_ids = {item['id'] for item in runs if item.get('workspace_id') == workspace_id}
                attempts = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='attempt'") if json.loads(row[0]).get('run_id') in run_ids]
                required_attestations = {item['id'] for item in attempts if item.get('status') in {'running', 'submitted'}}
                require(isinstance(stopped_attempt_ids, list) and all(isinstance(value, str) for value in stopped_attempt_ids), 'Attest stopped attempts with a list of attempt IDs.')
                require(len(stopped_attempt_ids) == len(set(stopped_attempt_ids)) and set(stopped_attempt_ids) == required_attestations,
                        'Attest every nonterminal attempt exactly once after its native writer has stopped.')
                jobs = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='job'") if json.loads(row[0]).get('run_id') in run_ids]
                require(not any(item.get('status') in {'queued', 'running'} for item in jobs), 'An active check blocks reconciliation.')
                require(not any(self.runtime._worker_alive(item) for item in jobs), 'A check worker is still active.')
                for job in jobs:
                    directory = Path(job.get('directory', ''))
                    require(not any(is_locked(directory / name) for name in ('worker.lock', 'command.lock')), 'A check worker is still active.')
                config = self._config(workspace)
                probe = inspect_database(config.get('database'), workspace['parent_path'])
                require(probe is not None, 'Attach a database before reconciliation.')
                require(probe.get('identity') == workspace.get('database_identity'), 'The actual database identity differs from the attached parent.')
                require(probe.get('worker_restricted') is True and not probe.get('hazards'), 'The worker role has unsafe privileges.')
                require(probe.get('schema_fingerprint') == actual_fingerprint, 'The actual schema fingerprint differs from the supplied fingerprint.')
                workspace.update(schema_fingerprint=actual_fingerprint, schema_generation=workspace['schema_generation'] + 1)
                self.store.put(db, 'parent_workspace', workspace)
                self.store.event(db, workspace_id, 'schema_reconciled', reason,
                                 {'expected_fingerprint':expected_fingerprint, 'actual_fingerprint':actual_fingerprint,
                                  'schema_generation':workspace['schema_generation'],
                                  'native_writers_stopped':native_writers_stopped,
                                  'stopped_attempt_ids':sorted(stopped_attempt_ids)})
                return workspace
        finally:
            self.leases.release(lease)

    def rebind_database(self, workspace_id, capability, expected_old_identity, expected_old_fingerprint,
                        target_database, expected_new_identity, expected_new_fingerprint,
                        stopped_attempt_ids, native_writers_stopped, reason):
        with self._database_rebind_lock(workspace_id):
            return self._rebind_database_locked(workspace_id, capability, expected_old_identity,
                                                expected_old_fingerprint, target_database,
                                                expected_new_identity, expected_new_fingerprint,
                                                stopped_attempt_ids, native_writers_stopped, reason)

    def _rebind_database_locked(self, workspace_id, capability, expected_old_identity, expected_old_fingerprint,
                                target_database, expected_new_identity, expected_new_fingerprint,
                                stopped_attempt_ids, native_writers_stopped, reason):
        """Rebind a workspace to an independently prepared, unchanged database."""
        require(isinstance(reason, str) and reason.strip(), 'Provide a database rebind reason.')
        require(native_writers_stopped is True, 'Confirm that every native writer for this workspace has stopped.')
        require(isinstance(stopped_attempt_ids, list) and all(isinstance(value, str) for value in stopped_attempt_ids),
                'Attest stopped attempts with a list of attempt IDs.')
        require(len(stopped_attempt_ids) == len(set(stopped_attempt_ids)), 'List each stopped attempt ID once.')
        directory = self._directory(workspace_id)
        intent_path = directory / 'database-rebind.intent'
        require(not intent_path.exists(), 'Recover the pending database rebind before starting another rebind.')
        with self.store.transaction() as db:
            workspace = self._workspace(db, workspace_id)
        self._check_rebind_capability(workspace_id, capability)
        self._identity(workspace)
        require(git(workspace['parent_path'], 'rev-parse', 'HEAD') == workspace.get('source_commit'),
                'Reconcile the parent source commit before database rebind.')
        config = read_environment_config(directory / 'config.json')
        require(config.get('database') is not None, 'Attach a source database before rebind.')
        require(config['database'].get('expected_identity') == expected_old_identity == workspace.get('database_identity'),
                'The expected source database identity differs from the recorded identity.')
        require(workspace.get('schema_fingerprint') == expected_old_fingerprint,
                'The expected source fingerprint differs from the recorded fingerprint.')
        require(isinstance(target_database, dict), 'Provide the target database configuration as an object.')
        target = dict(target_database)
        target.setdefault('admin_env_file', str(Path(workspace['parent_path']) / '.env'))
        require(target.get('expected_identity') == expected_new_identity, 'The target config identity differs from the expected identity.')
        self._validate_rebind_target(target, expected_new_identity)
        probe_old = inspect_database(config['database'], workspace['parent_path'])
        probe_new = inspect_database(target, workspace['parent_path'])
        require(probe_old and probe_old.get('identity') == expected_old_identity and
                probe_old.get('schema_fingerprint') == expected_old_fingerprint,
                'The source database probe differs from the exact expected identity or fingerprint.')
        require(probe_new and probe_new.get('identity') == expected_new_identity and
                probe_new.get('schema_fingerprint') == expected_new_fingerprint,
                'The target database probe differs from the exact expected identity or fingerprint.')
        require(probe_old.get('worker_restricted') is True and not probe_old.get('hazards'),
                'The source worker role has unsafe privileges.')
        require(probe_new.get('worker_restricted') is True and not probe_new.get('hazards'),
                'The target worker role has unsafe privileges.')
        require(expected_new_identity != expected_old_identity, 'The target database must have a different exact identity.')
        owner = {'workspace_id':workspace_id, 'operation':'database_rebind'}
        lease_id = 'rebind-' + secrets.token_hex(20)
        resources = sorted({self._database_resource({**workspace, 'database_identity':identity})
                            for identity in (expected_old_identity, expected_new_identity)})
        intent = {'intent_id':'intent-' + secrets.token_hex(24),
                  'workspace_id':workspace_id, 'lease_id':lease_id, 'resources':resources, 'owner':owner,
                  'source_identity':expected_old_identity, 'source_fingerprint':expected_old_fingerprint,
                  'source_database':config['database'],
                  'target_identity':expected_new_identity, 'target_fingerprint':expected_new_fingerprint,
                  'target_database':target, 'stopped_attempt_ids':sorted(stopped_attempt_ids),
                  'native_writers_stopped':True, 'reason':reason}
        intent['intent_digest'] = _rebind_intent_digest(intent)
        intent['intent_signature'] = self._rebind_intent_signature(capability, intent)
        _atomic_private_json(intent_path, intent)
        return self._recover_database_rebind_locked(workspace_id, capability)

    def recover_database_rebind(self, workspace_id, capability):
        with self._database_rebind_lock(workspace_id):
            return self._recover_database_rebind_locked(workspace_id, capability)

    def _recover_database_rebind_locked(self, workspace_id, capability):
        directory = self._directory(workspace_id)
        intent_path = directory / 'database-rebind.intent'
        require(intent_path.is_file() and not intent_path.is_symlink(), 'There is no valid pending database rebind.')
        intent = read_environment_config(intent_path)
        digest = _rebind_intent_digest({key:value for key,value in intent.items()
                                        if key not in {'intent_digest','intent_signature'}})
        require(secrets.compare_digest(str(intent.get('intent_digest','')), digest),
                'The private database rebind intent digest is invalid.')
        require(secrets.compare_digest(str(intent.get('intent_signature','')),
                                       self._rebind_intent_signature(capability, {**intent,'intent_digest':digest})),
                'The private database rebind intent signature is invalid.')
        require(isinstance(intent.get('resources'), list) and len(intent['resources']) == 2,
                'The private rebind intent has invalid database resources.')
        require(intent.get('workspace_id') == workspace_id, 'The database rebind intent belongs to another workspace.')
        self._check_rebind_capability(workspace_id, capability)
        lease_id = self.leases.acquire([(resource, 'exclusive') for resource in intent['resources']],
                                       intent['owner'], lease_id=intent['lease_id'])
        completed = False
        try:
            with self.store.transaction() as db:
                workspace = self._workspace(db, workspace_id)
                self._identity(workspace)
                require(git(workspace['parent_path'], 'rev-parse', 'HEAD') == workspace.get('source_commit'),
                        'Reconcile the parent source commit before database rebind recovery.')
                require(intent['native_writers_stopped'] is True, 'The native writer stop attestation is missing.')
                require(workspace.get('database_identity') in (intent['source_identity'], intent['target_identity']),
                        'The workspace database identity changed during rebind recovery.')
                config_path = directory / 'config.json'
                current = read_environment_config(config_path)
                if workspace.get('database_identity') == intent['source_identity']:
                    require(current.get('database', {}).get('expected_identity') in (intent['source_identity'], intent['target_identity']),
                            'The source configuration changed during database rebind recovery.')
                else:
                    require(current.get('database', {}).get('expected_identity') == intent['target_identity'],
                            'The target configuration changed during database rebind recovery.')
                self._check_rebind_quiescence(db, workspace, intent)
                runs = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='run'")]
                old_probe = inspect_database(self._rebind_source_config(intent), workspace['parent_path'])
                new_probe = inspect_database(intent['target_database'], workspace['parent_path'])
                require(old_probe and old_probe.get('identity') == intent['source_identity'] and
                        old_probe.get('schema_fingerprint') == intent['source_fingerprint'],
                        'The source database changed during rebind recovery.')
                require(new_probe and new_probe.get('identity') == intent['target_identity'] and
                        new_probe.get('schema_fingerprint') == intent['target_fingerprint'],
                        'The target database changed during rebind recovery.')
                for probe in (old_probe, new_probe):
                    require(probe.get('worker_restricted') is True and not probe.get('hazards'),
                            'A database worker role has unsafe privileges.')
                target_resource = self._database_resource({'database_identity':intent['target_identity']})
                data_generation = self.leases.advance_data_generation_once(target_resource, intent['intent_id'])
                if workspace.get('database_identity') == intent['source_identity']:
                    current['database'] = intent['target_database']
                    _atomic_private_json(config_path, current)
                    workspace.update(database_identity=intent['target_identity'],
                                     schema_fingerprint=intent['target_fingerprint'],
                                     schema_generation=workspace['schema_generation'] + 1,
                                     data_generation=data_generation)
                    self.store.put(db, 'parent_workspace', workspace)
                    self.store.event(db, workspace_id, 'workspace_database_rebound', intent['reason'],
                                     {'source_identity':intent['source_identity'],
                                      'target_identity':intent['target_identity'],
                                      'source_fingerprint':intent['source_fingerprint'],
                                      'target_fingerprint':intent['target_fingerprint'],
                                      'schema_generation':workspace['schema_generation'],
                                      'data_generation':workspace['data_generation'],
                                      'native_writers_stopped':True,
                                      'stopped_attempt_ids':intent['stopped_attempt_ids']})
                # Update clean children from their recorded worker environments.
                run_by_id = {item['id']:item for item in runs}
                attempts = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='attempt'")]
                target_config = dict(current)
                target_config['database'] = intent['target_database']
                for attempt in attempts:
                    run = run_by_id.get(attempt.get('run_id'))
                    if not run or run.get('workspace_id') != workspace_id or not attempt.get('parent_environment'):
                        continue
                    try:
                        require_clean(attempt['worktree'])
                    except WorkflowError:
                        continue
                    self.prepare_child(db, run, attempt, config_override=target_config)
                    self.store.put(db, 'attempt', attempt)
            self.leases.release(lease_id)
            intent_path.unlink()
            completed = True
            return workspace
        finally:
            if completed:
                self.leases.release(lease_id)

    def _rebind_source_config(self, intent):
        # The source config is included in the private intent for recovery after
        # the live config file moves to the target database.
        require(isinstance(intent.get('source_database'), dict), 'The private rebind intent has no source config.')
        return intent['source_database']

    def _validate_rebind_target(self, config, expected_identity):
        worker_file = Path(config.get('worker_env_file',''))
        require(worker_file.is_file() and not worker_file.is_symlink() and not worker_file.stat().st_mode & 0o077,
                'Prepare a private restricted worker environment for the target database.')
        worker = read_environment(worker_file)
        require(worker.get('DATABASE_URL'), 'The target worker environment has no database URL.')
        require(database_identity(worker['DATABASE_URL']) == expected_identity,
                'The target worker credential does not point to the exact target database.')
        admin_file = Path(config.get('admin_env_file',''))
        require(admin_file.is_file() and not admin_file.is_symlink() and not admin_file.stat().st_mode & 0o077,
                'Prepare a private coordinator environment for the target database.')
        admin = read_environment(admin_file)
        require(admin.get('DATABASE_URL') and database_identity(admin['DATABASE_URL']) == expected_identity,
                'The target coordinator credential does not point to the exact target database.')

    def _rebind_intent_signature(self, capability, intent):
        payload = intent['intent_id'] + ':' + intent['intent_digest']
        return hmac.new(str(capability).encode(), payload.encode(), hashlib.sha256).hexdigest()

    @contextmanager
    def _database_rebind_lock(self, workspace_id):
        directory = self._directory(workspace_id)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_path = directory / 'database-rebind.lock'
        require(not lock_path.is_symlink(), 'The database rebind lock must not be a symlink.')
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def _check_rebind_capability(self, workspace_id, capability):
        capability_file = self._directory(workspace_id) / 'coordinator.capability'
        require(not capability_file.is_symlink() and not capability_file.stat().st_mode & 0o077,
                'Use a private coordinator capability file.')
        require(secrets.compare_digest(str(capability), capability_file.read_text().strip()),
                'The coordinator capability is invalid.')

    def _check_rebind_quiescence(self, db, workspace, intent):
        records = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='schema_proposal'")]
        require(not any(item.get('workspace_id') == workspace['id'] and item.get('status') in {'requested','reviewed','applying'} for item in records),
                'An active schema intent blocks database rebind.')
        runs = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='run'")]
        run_ids = {item['id'] for item in runs if item.get('workspace_id') == workspace['id']}
        attempts = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='attempt'")]
        required = {item['id'] for item in attempts if item.get('run_id') in run_ids and item.get('status') in {'running','submitted'}}
        require(set(intent['stopped_attempt_ids']) == required and len(intent['stopped_attempt_ids']) == len(required),
                'Attest every nonterminal attempt exactly once after its native writer has stopped.')
        jobs = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='job'")]
        jobs = [item for item in jobs if item.get('run_id') in run_ids]
        require(not any(item.get('status') in {'queued','running'} or self.runtime._worker_alive(item) for item in jobs),
                'An active check blocks database rebind.')
        for job in jobs:
            path = Path(job.get('directory', ''))
            require(not any(is_locked(path / name) for name in ('worker.lock','command.lock')),
                    'A check worker is still active.')
        services = [json.loads(row[0]) for row in db.execute("SELECT data FROM objects WHERE kind='service'")]
        require(not any(item.get('run_id') in run_ids and item.get('status') not in {'released','stopped'} for item in services),
                'An active child service blocks database rebind.')

    def refresh(self, run_id, attempt_id, reason):
        with self.store.transaction() as db:
            run = self.store.get(db,'run',run_id)
            attempt = self.store.get(db,'attempt',attempt_id)
            require(attempt['run_id'] == run_id,'The child belongs to another run.')
            require_clean(attempt['worktree'])
            workspace = self._workspace(db,run['workspace_id'])
            self._identity(workspace)
            require(workspace['status'] == 'ready','Reconcile the parent environment before refresh.')
            require(git(attempt['worktree'],'merge-base','--is-ancestor',git(workspace['parent_path'],'rev-parse','HEAD'),'HEAD') == '', 'Reconcile the child with the current parent commit before refresh.')
            parent_head = git(workspace['parent_path'],'rev-parse','HEAD')
            attempt.setdefault('original_base_commit',attempt['base_commit'])
            attempt['base_commit'] = parent_head
            workspace['source_commit'] = parent_head
            self.store.put(db,'parent_workspace',workspace)
            self.prepare_child(db,run,attempt)
            self.store.put(db,'attempt',attempt)
            self.store.event(db,run_id,'workspace_refreshed',reason,{'attempt_id':attempt_id,'workspace_id':workspace['id']})
            return attempt['parent_environment']

    def release_child(self, db, attempt):
        environment = attempt.get('parent_environment')
        if not environment:
            return {'released':True,'links':[]}
        if environment.get('app'):
            self.leases.release(environment['app'].get('lease_id'))
        environment['released'] = True
        self.store.put(db,'attempt',attempt)
        return {'released':True,'links':environment.get('links',[])}


def read_environment_config(path):
    path = Path(path)
    require(not path.is_symlink() and not path.stat().st_mode & 0o077, 'The parent configuration must remain private.')
    return json.loads(path.read_text())


def _rebind_intent_digest(intent):
    payload = json.dumps(intent, sort_keys=True, separators=(',',':')).encode()
    return hashlib.sha256(payload).hexdigest()


def _atomic_private_json(path, value):
    path = Path(path)
    require(not path.is_symlink(), 'A private configuration path must not be a symlink.')
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(json.dumps(value, sort_keys=True) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
