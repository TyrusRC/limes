# Limes

Attack-surface management platform, written in Rust.

Status: early development. See `docs/` for the architecture plan.

## Quickstart (Docker Compose)
```
git clone <this repository> limes && cd limes
cp .env.example .env
mkdir -p secrets && umask 077
openssl rand -base64 32 > secrets/secret_key          # 32 random bytes, base64
openssl rand -hex 24 > secrets/postgres_password
printf 'postgres://limes:%s@postgres:5432/limes' "$(cat secrets/postgres_password)" > secrets/database_url
docker compose up -d --build
docker compose run --rm web admin create-user --username admin --global-admin   # prompts for a password
```
Open <http://127.0.0.1:8080>, sign in, create a project, add a root domain under Assets (kind `root_domain`),
then start a scan from Scans and watch the run. The server listens on loopback only; for HTTPS see
`docs/web-deployment.md` and the `tls` profile. Only scan assets you are authorised to test.

More: `docs/configuration.md`, `docs/operations.md`, `docs/security-model.md`.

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
