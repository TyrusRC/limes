# Contributing

## Workflow
1. Branch from `main`: `feat/<topic>`, `fix/<topic>`, `chore/<topic>`. Never push to `main` directly.
2. Keep commits small and focused, in Conventional Commits format with an imperative subject under about 72
   characters that explains the why (`feat: add the job queue claim query`).
3. Open a pull request; CI (format, clippy, tests, cargo-deny, cargo-audit) must pass before merging.
4. Do not force-push shared branches.

## Definition of done
- Tests cover the new behaviour; a bug fix starts with a failing regression test.
- `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` are clean.
- A security pass for anything touching auth, input, files, network or secrets (see `SECURITY.md`).

## Commit identity
Use your GitHub noreply address (`<id>+<login>@users.noreply.github.com`), never a work or personal email.
