# Prepared parent workspaces

Use this mode after your repository workflow prepares a feature worktree, dependency installation, and local database.
The prepared parent becomes the integration target. UB Execute borrows it and never removes it through run cleanup.

## Attach

Install PostgreSQL support when you use the built-in role probe:

```sh
.venv/bin/pip install -e '.[postgres]'
```

Call `workspace_attach` with the prepared parent path, a configuration object, and a reason.
Store credential values in private files. Pass only file references through MCP.

```json
{
  "parent_path": "/absolute/feature-worktree",
  "config": {
    "adapter": "generic",
    "dependency_dir": "node_modules",
    "schema_paths": ["prisma/"],
    "database": {
      "admin_env_file": "/absolute/feature-worktree/.env",
      "expected_identity": {
        "host": "127.0.0.1",
        "port": 5432,
        "database": "feature_database"
      },
      "schema_apply_argv": ["npm", "run", "db:push"]
    },
    "app": {
      "port": 43000,
      "port_count": 100,
      "origin": "http://127.0.0.1:43000"
    }
  },
  "reason": "Use the prepared feature environment."
}
```

Credential files must have mode `600`. They can contain dotenv entries or a JSON object of string values.
The built-in adapter provisions a restricted worker role when `worker_env_file` is absent.
Alternatively, supply an existing private worker file through `database.worker_env_file`.
The probe checks the actual database and effective worker privileges.

The default worker role permits reads. Set `database.data_write` to `true` only when the test policy requires data writes.
Workers cannot create permanent schema objects or inherit owner privileges through the supplied credential.
Every effective connection key must target the recorded local database.

For Backkr, use `adapter: "backkr"` and the prepared feature worktree's private environment file.
The coordinator invokes `npm run db:push` from that parent.
The existing Backkr helper retains its baseline, snapshot, and migration rules.
Do not invoke `backkr-agents prepare` for a child. That operation creates a staging-based database.

Add these fields to the execution bundle:

```json
{
  "workspace_mode": "attached_parent",
  "workspace_id": "workspace-ID"
}
```

Set `repository` to the prepared parent path. Each new child starts from the current parent integration commit.
Without these fields, standalone execution retains its separate integration worktree.

## Child environment

Children link `node_modules` to the parent's resolved installation.
The runtime records dependency manifests and checks each dependency generation.
For Node dependencies, it records the actual executable, version, engine declaration, `.nvmrc`, and `.node-version`.
A runtime identity change invalidates dependency evidence and requires parent attachment and child refresh.
Repository preparation must select a compatible Node version. The runtime records declared constraints without evaluating semver ranges.
It rejects linked workspace packages that can resolve application code from the parent.
Such repositories require a specific source adapter.

Children receive private `.ub-parent/worker.env.json` files.
Checks clear inherited secrets and conflicting database settings before they read that file.
The generated environment assigns child paths for supported build outputs and caches.
Configure repository tools to honor those paths.
Tools that write inside shared `node_modules` require an adapter before worker execution.
Child cron jobs remain disabled by default.

The optional app configuration allocates distinct child ports.
Start and stop apps through your repository's service workflow.
Register the actual child process with `service_register` before dependent checks.
The registration retains environment leases until `service_release` checks that the process ended.
A registration is an ownership attestation. It does not prove that a process serves the expected source.
Check the child's behavior and source revision during review.

For Backkr, reserve and release child services through `backkr-agents`.
Run them with the generated worker environment. Do not copy the parent's full environment into a child.
Use `check_start` for bounded commands that need the generated environment and recorded leases.

Declare `environment_dependencies` on checks:

| Value | Evidence dependency |
| --- | --- |
| `source` | Current parent source commit |
| `dependencies` | Dependency target, manifests, and generation |
| `database` | Database identity, actual schema fingerprint, and generation |
| `data` | Shared mutable data generation and an exclusive writer lease |
| `http` | Registered child server and child commit |

Attached checks default to dependencies and the configured database.
Use `[]` for pure unit checks that do not consume the shared environment.
Workers check exact lease ownership before dispatch, after execution, and before result recording.
Completed evidence retains the verification receipt after normal lease release.
A lost data writer advances the data epoch without releasing another owner.
Data writers advance the shared data generation, including failed and interrupted writers.
An earlier data result cannot satisfy acceptance after another writer changes that generation.

## Schema changes

1. The worker commits a schema-only proposal within the configured schema paths.
2. The worker calls `schema_change_request` with that commit and the expected schema fingerprint.
3. A native independent reviewer checks the proposal and records `schema_review`.
4. The parent stops affected services and waits for database readers and writers to release their leases.
5. The parent invokes the coordinator CLI.
6. The coordinator journals intent, integrates the schema commit, applies it, and probes the actual result.
7. Children reconcile their clean branches with the current parent commit, then call `workspace_refresh`.
8. Workers rerun affected checks before task submission and acceptance.

Obtain the expected fingerprint from a coordinator-controlled test database with the intended schema.
Do not infer it from an exit message or an incremented counter.

```sh
.venv/bin/python -m ub_execute --state /absolute/state coordinator apply \
  --proposal-id schema-ID \
  --capability-file /absolute/state/parents/workspace-ID/coordinator.capability \
  --reason "Apply the independently reviewed schema proposal."
```

Schema application is absent from the shared MCP catalog.
The CLI checks a private coordinator capability file.
Native agents share operating system access. They can read files available to that user.
The reported capability level is `cooperative`. Hard isolation requires a separate sandbox or credential broker.

The runtime records provisional schema commits. Final task integration does not apply those original commits twice.
Resolve Git conflicts through the normal repository workflow. The runtime preserves them.

After an interrupted application, inspect the actual schema through the coordinator:

```sh
.venv/bin/python -m ub_execute --state /absolute/state coordinator recover \
  --workspace-id workspace-ID --reason "Inspect interrupted schema application."
```

A matching expected fingerprint completes the recorded intent.
A partial result retains the exclusive lease and requires reconciliation.
Use `--resolution retry` only after inspection checks that the database still matches the prior fingerprint.
The coordinator also checks its Git staging journal before repeating work.

Use `coordinator reconcile` only when the database schema changed outside the coordinator. The operation does not change the database. It requires the recorded prior fingerprint and the fingerprint from a fresh coordinator probe. It also requires the coordinator capability file. It rejects active schema proposals, checks, workers, and database leases.

Before you run the command, stop each native writer for the workspace. Pass each nonterminal attempt ID with `--stopped-attempt`. The IDs must match all `running` and `submitted` attempts across active and paused runs. The command preserves run and attempt records. It also checks for live check processes and active leases.

```sh
.venv/bin/python -m ub_execute --state /absolute/state coordinator reconcile \
  --workspace-id workspace-ID \
  --capability-file /absolute/state/parents/workspace-ID/coordinator.capability \
  --expected-fingerprint recorded-prior-fingerprint \
  --actual-fingerprint freshly-probed-actual-fingerprint \
  --native-writers-stopped \
  --stopped-attempt attempt-ID \
  --reason "Adopt the inspected out-of-band schema."
```

The coordinator checks the parent Git identity, database identity, and restricted worker role. It records an audit event and advances the schema generation. Earlier evidence remains stored with its original generation.

## Database rebind

Use a coordinator rebind only when a prepared parent must move from one unchanged local test database to another. The operation does not clone, write, or delete either database. Prepare the target database and its restricted worker credential before the rebind.

The coordinator requires the exact recorded source identity and schema fingerprint. It probes both databases. It requires the exact target identity and schema fingerprint. Both worker roles must pass the restricted privilege probe. The source and target identities must differ.

Stop every native writer and child service. Pass each running or submitted attempt ID once. The coordinator rejects active schema intents, checks, and database leases. It also checks worker and command locks.

Keep the target database configuration in a private JSON file with mode `600`. It must contain the database configuration object used by `workspace_attach`. Its `worker_env_file` and `admin_env_file` must exist and have mode `600`. Both URLs must point to the exact target identity. The worker probe must confirm restricted privileges. The coordinator does not provision grants or change either database during rebind. Do not put passwords or URLs in command arguments. The capability file must also have mode `600`.

```sh
.venv/bin/python -m ub_execute --state /absolute/state coordinator rebind-database \
  --workspace-id workspace-ID \
  --capability-file /absolute/state/parents/workspace-ID/coordinator.capability \
  --target-database-config-file /absolute/private/target-database.json \
  --source-identity '{"host":"127.0.0.1","port":5432,"database":"isolated_staging"}' \
  --source-fingerprint recorded-source-fingerprint \
  --target-identity '{"host":"127.0.0.1","port":5432,"database":"feature_test"}' \
  --target-fingerprint observed-target-fingerprint \
  --native-writers-stopped \
  --stopped-attempt attempt-ID \
  --reason "Use the prepared feature test database."
```

The coordinator serializes rebinds for one workspace. It stores a private, signed recovery intent before it changes the workspace. It locks both database identities with one recoverable lease. It then writes the target config atomically and updates the workspace in one state transaction. If the process stops during this sequence, workspace operations remain blocked until recovery completes.

Recover with the same private capability file:

```sh
.venv/bin/python -m ub_execute --state /absolute/state coordinator recover-database-rebind \
  --workspace-id workspace-ID \
  --capability-file /absolute/state/parents/workspace-ID/coordinator.capability
```

Recovery probes both databases again and checks the saved identities and fingerprints. It rejects any change. It refreshes clean children that already have a parent environment. Dirty children need a clean Git state and an explicit `workspace_refresh` call. Schema and data generations advance. Earlier evidence stays stored with its original generations. Runs, tasks, attempts, and commits stay unchanged.

Dependency installation remains a parent operation.
Stop dependency readers before installation. Reattach the updated parent to advance its generation.
Refresh clean children before their next dependency check.


One state store coordinates normal attached runs and updates their shared parent revision.
Local state stores share database leases and mutable data generations on the same machine.
A schema update from another store invalidates stale evidence and blocks stale application before dispatch.
It does not automatically adopt the other store's schema journal. Coordinate explicit reconciliation before continuing that workspace.
