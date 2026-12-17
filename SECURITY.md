# Security policy

Report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab). Do not open a public
issue. Expect an acknowledgement within a few days.

## Engineering rules
- No secrets in the repository: configuration comes from environment variables or secret files; only
  `.env.example` is committed. Secrets are never logged.
- All external input (HTTP, CLI, files, env, third-party APIs) is validated at the boundary and rejected by default.
- SQL uses bound parameters only; subprocesses get argument arrays, never a shell string.
- Authorization is enforced server-side on every request: deny by default, and every query is scoped to its project.
- Outbound requests to user-supplied targets go through the guarded client (allowlist, no internal ranges, TLS
  verification always on).
- `unsafe` is forbidden in the workspace; dependencies are pinned by `Cargo.lock` and checked by `cargo deny` and
  `cargo audit` in CI.
