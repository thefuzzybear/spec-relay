# Spec Relay workspace rules

- Read this workspace's README before selecting a checkout or runtime.
- Use `source/` for new Spec Relay development.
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
