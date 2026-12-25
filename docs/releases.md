# Releases

Each release publishes one linux/amd64 image, `ghcr.io/tyrusrc/limes:<version>`, signed with
[cosign](https://docs.sigstore.dev/) (keyless) and with GitHub attestations for its build provenance and its SBOM
(SPDX JSON, also attached to the GitHub release). No release exists until the first `v*.*.*` tag is published; until
then build from source as in `README.md`.

The examples use version `0.1.0`; use the one you are installing. You need Docker with Compose and Buildx, `git`,
[cosign](https://github.com/sigstore/cosign) 3 or later and the [GitHub CLI](https://cli.github.com/), signed in
(`gh auth login`).

## Static binaries
The GitHub release also carries `limes-x86_64-unknown-linux-musl`, `limes-aarch64-unknown-linux-musl` and
`SHA256SUMS`. Verify a download before you run it:
```
gh release download "v$VERSION" --repo TyrusRC/limes --pattern 'limes-*' --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify limes-x86_64-unknown-linux-musl --repo TyrusRC/limes \
  --signer-workflow TyrusRC/limes/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION"
```
The binary alone is not a complete install: the web interface's static files are still looked up at the path of the
build machine, and the scanner tools are not included. `.github/workflows/install-test.yml` installs a release on clean
Debian and Ubuntu containers after publishing (it can also be started by hand).

## Verify the image
Get the digest of the version, then verify and run that digest, so that a moved tag cannot change what you run.
```
VERSION=0.1.0
IMAGE=ghcr.io/tyrusrc/limes
DIGEST=$(docker buildx imagetools inspect "$IMAGE:$VERSION" --format '{{.Manifest.Digest}}')

# Signature: made by the release workflow of this repository, for this tag.
cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity "https://github.com/TyrusRC/limes/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Build provenance.
gh attestation verify "oci://$IMAGE@$DIGEST" --repo TyrusRC/limes \
  --signer-workflow TyrusRC/limes/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION"

# SBOM: verify it and save the attested copy.
gh attestation verify "oci://$IMAGE@$DIGEST" --repo TyrusRC/limes \
  --signer-workflow TyrusRC/limes/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION" \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --format json --jq '.[0].verificationResult.statement.predicate' > sbom.spdx.json
```
Do not use the image if a command fails.

The SBOM is made by scanning the built image (Syft). It lists what the scanner can recognise there, such as Debian
packages and Go binaries. Do not read it as the list of Rust crates compiled into `limes` (that is `Cargo.lock` at the
release tag) or of the nuclei templates.

## Install
Check out the tag: `compose.yaml` and the image belong together.
```
git clone --branch "v$VERSION" https://github.com/TyrusRC/limes.git && cd limes
```
Then follow the Quickstart in `README.md` to create `.env` and the secret files, and before starting add the verified
image to `.env`:
```
echo "LIMES_IMAGE=$IMAGE@$DIGEST" >> .env
```
In place of the Quickstart's `docker compose up -d --build`, run:
```
docker compose pull
docker compose up -d --no-build
```
Never pass `--build` when you want the released image: it builds from your checkout instead. Create the first user as
in the Quickstart. For HTTPS add `--profile tls` to both commands (`docs/web-deployment.md`).

## Upgrade
Read `CHANGELOG.md` first and verify the new image as above. Migrations are forward-only, so take a backup before you
change anything; do not expect an older version to work on a migrated database.
```
docker compose exec -T postgres pg_dump -U limes -Fc limes > limes-$(date +%F).dump
```
Keep that file and the instance secret key safe (see "Backup and restore" in `docs/operations.md`). Then:
```
git fetch --tags && git checkout "v$VERSION"
# edit .env: set LIMES_IMAGE to the new image@digest
docker compose pull
docker compose stop web worker
docker compose up -d --no-build
```
The `migrate` service runs `limes migrate`, and `web` and `worker` start only after it succeeds. If they do not start,
see `docker compose logs migrate`.

## Cutting a release
1. In a pull request: set `version` in `bins/limes/Cargo.toml` (and `Cargo.lock`), and give the version's section in
   `CHANGELOG.md` its date: `## [X.Y.Z] - YYYY-MM-DD`. Merge it with CI green.
2. Tag that commit on `main` and push the tag: `git tag -s vX.Y.Z && git push origin vX.Y.Z`.
3. `.github/workflows/release.yml` checks the tag, version and changelog, then publishes the image, signature,
   attestations and GitHub release. It does not run the tests again. A suffix such as `v0.2.0-rc.1` makes a
   pre-release; it needs the same version in `Cargo.toml` and its own changelog section.
4. After the first release only: make sure the `limes` package is public in its GitHub package settings, then run the
   verification above from a machine that is not logged in to `ghcr.io`.
