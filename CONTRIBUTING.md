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

## Contribution license and sign-off
Limes is released under AGPL-3.0-or-later and the maintainer also offers it under separate commercial terms (see
`README.md`). To make that possible, every contribution needs both of the following:

1. **Developer Certificate of Origin 1.1** (<https://developercertificate.org>): sign every commit off with
   `git commit -s`, which adds `Signed-off-by: Name <noreply address>`. This certifies you wrote the change or have
   the right to submit it.
2. **License grant:** by opening a pull request you agree that your contribution is licensed to the project under
   AGPL-3.0-or-later and that you also grant the maintainer a perpetual, worldwide, irrevocable, non-exclusive,
   royalty-free license to use, modify, sublicense and relicense it, including under proprietary commercial terms.
   You keep the copyright in your contribution.

Pull requests with unsigned commits, or from people who do not agree to the grant, cannot be merged.
