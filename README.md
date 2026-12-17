# Limes

Attack-surface management platform, written in Rust.

Status: early development (milestone M0, foundations). See `docs/` for the architecture plan.

## Develop
```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
See `CONTRIBUTING.md` and `SECURITY.md`.

## License
Limes is dual-licensed.

- **Open source:** AGPL-3.0-or-later (see `LICENSE`). If you modify Limes and let other people use it over a network,
  you must offer them the source of your modified version.
- **Commercial:** if you want to use or modify Limes without the AGPL obligations (for example a private fork run as a
  service for customers), a commercial license is available. Open a GitHub issue titled "Commercial license" on this
  repository and the maintainer will get in touch.

Contributions are accepted under the terms in `CONTRIBUTING.md`.
