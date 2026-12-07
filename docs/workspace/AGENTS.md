# Spec Relay workspace rules

- Read this workspace's README before selecting a checkout or runtime.
- Spec Relay changes require explicit user authorization for that maintenance task.
- Application approval and orchestrator decisions do not authorize tool repairs.
- Pause the affected spec and report the blocker before any proposed tool change. Wait for the user.
- Follow `source/docs/workspace/tool-change-policy.md`, including its protection of skills, configuration, releases, and copied runtimes.
- Use `source/` only for separately authorized Spec Relay maintenance.
- Treat `repository/` as shared Git storage and the preserved legacy checkout.
- Keep older dirty work in `archive/` or `history/` until its explicit task authorizes integration.
- Use the recorded release SHA for each existing run.
- Keep installed runtime files and release contents unchanged unless deployment is separately authorized.
- Preserve original journals, task owners, candidate counters, repair counters, and validation gates.
- Keep application code in its application checkout. Use `runs/` for navigation.
- Retain compatibility links while historical records reference their old paths.
- Keep private evidence and environment files out of commits.
- Keep Keychain closed and use the existing user-managed embedding service.
- Feature implementation remains paused until the user resumes it.
- Ask before deleting a worktree, branch, canonical history, or preserved work.
