# syntax=docker/dockerfile:1
#
# One image for every role (`limes serve | worker | migrate | admin | check-config`). No Python, no package
# manager at run time, non-root, and it works with a read-only root filesystem.
#
# Base images are pinned by digest. To refresh: see "Refreshing pinned versions" in docs/operations.md.

# rust:1.98.1-slim-trixie (the toolchain version matches rust-toolchain.toml)
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS build
# The static asset directory is located at run time through a path fixed at compile time
# (CARGO_MANIFEST_DIR), so the runtime image copies it to this same absolute path.
WORKDIR /build
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked -p limes \
    && install -D target/release/limes /out/limes

# debian:trixie-slim
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tools
# Every version and checksum is REQUIRED (scripts/fetch-tools.sh refuses to run without them). The checksums are
# those of the linux/amd64 release assets, copied from each project's published checksums file.
ARG SUBFINDER_VERSION=2.17.0
ARG SUBFINDER_SHA256=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG DNSX_VERSION=1.3.1
ARG DNSX_SHA256=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
ARG HTTPX_VERSION=1.13.1
ARG HTTPX_SHA256=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866
ARG KATANA_VERSION=1.9.0
ARG KATANA_SHA256=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f
ARG GAU_VERSION=2.2.4
ARG GAU_SHA256=10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9
ARG VIGIL_VERSION=0.1.1
ARG VIGIL_SHA256=7b7edb38bd2f2e8d74af9d677de7c36bae52f75e2711ab9a3c8cd34159b73cf3
# SHA-256 of the `groma_linux_amd64` asset, from its published `.sha256` file. Changes with every version.
ARG GROMA_VERSION=0.2.0
ARG GROMA_SHA256=0e67db807531950890525aa32a13198dada3319bbbee908f5279c2aeaadeb08b
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
# The signed CVE templates: the tag's source archive, checksum from the release's checksums file. They change only
# with this pin; nuclei never updates them.
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
ARG NUCLEI_TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/fetch-tools.sh scripts/unsafe-templates.awk scripts/intrusive-templates.awk scripts/protocol-templates.awk scripts/denied-templates.txt scripts/allow-templates.sh scripts/allowed-templates.txt scripts/gated-templates.txt /usr/local/bin/
RUN SUBFINDER_VERSION="$SUBFINDER_VERSION" SUBFINDER_SHA256="$SUBFINDER_SHA256" \
    DNSX_VERSION="$DNSX_VERSION" DNSX_SHA256="$DNSX_SHA256" \
    HTTPX_VERSION="$HTTPX_VERSION" HTTPX_SHA256="$HTTPX_SHA256" \
    KATANA_VERSION="$KATANA_VERSION" KATANA_SHA256="$KATANA_SHA256" \
    GAU_VERSION="$GAU_VERSION" GAU_SHA256="$GAU_SHA256" \
    VIGIL_VERSION="$VIGIL_VERSION" VIGIL_SHA256="$VIGIL_SHA256" \
    GROMA_VERSION="$GROMA_VERSION" GROMA_SHA256="$GROMA_SHA256" \
    NUCLEI_VERSION="$NUCLEI_VERSION" NUCLEI_SHA256="$NUCLEI_SHA256" \
    NUCLEI_TEMPLATES_VERSION="$NUCLEI_TEMPLATES_VERSION" NUCLEI_TEMPLATES_SHA256="$NUCLEI_TEMPLATES_SHA256" \
    fetch-tools.sh /out/tools

# The screenshot renderer (`--target renderer`, compose profile `screenshots`): the headless build of Chrome, pinned by
# version and SHA-256. Google publishes no checksum file, so the value is the one of the archive as downloaded when the
# version was chosen (docs/operations.md). linux/amd64 only.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS chrome
ARG CHROME_VERSION=159.0.8154.112
ARG CHROME_SHA256=698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL --proto '=https' --tlsv1.2 -o /tmp/chrome.zip \
        "https://storage.googleapis.com/chrome-for-testing-public/${CHROME_VERSION}/linux64/chrome-headless-shell-linux64.zip" \
    && echo "${CHROME_SHA256}  /tmp/chrome.zip" | sha256sum -c - \
    && unzip -q /tmp/chrome.zip -d /tmp \
    && mv /tmp/chrome-headless-shell-linux64 /out

# Only the browser and the service that drives it. The browser's libraries come from the distribution and, like
# nmap's, are not pinned one by one.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS renderer
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates fonts-liberation libasound2t64 \
        libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 libdbus-1-3 libexpat1 libgbm1 libglib2.0-0t64 \
        libnspr4 libnss3 libudev1 libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 \
        libxrandr2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin limes
COPY --from=build /out/limes /usr/local/bin/limes
COPY --from=chrome /out /opt/chrome
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/limes"]
CMD ["renderer"]

# The application image. It is last so that a build without `--target` makes it.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# ca-certificates: TLS verification for outbound requests. nmap: the optional fallback that identifies services groma
# could not (`LIMES_NMAP_FALLBACK`); it is the distribution package of the pinned base image, linked into the tools
# directory so every scanner is run by one absolute path.
# nmap is pinned to the version the trixie archive holds for this base image (checked against
# api.ftp-master.debian.org/madison?package=nmap&s=trixie: 7.95+dfsg-3). Limits: apt resolves it from the live
# archive, not from the base image digest, so a trixie point release that replaces this version makes the build fail
# until the pin is bumped here on purpose (the failure is the intended signal); the libraries nmap depends on are
# not pinned individually, and apt's signature check is the only integrity guarantee for the package itself.
ARG NMAP_VERSION=7.95+dfsg-3
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates "nmap=${NMAP_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin limes
COPY --from=build /out/limes /usr/local/bin/limes
COPY --from=tools /out/tools /opt/limes/tools
RUN ln -s /usr/bin/nmap /opt/limes/tools/nmap
COPY --from=build /build/crates/limes-web/static /build/crates/limes-web/static
ENV LIMES_TOOLS_DIR=/opt/limes/tools \
    LIMES_WORK_DIR=/work
# Job directories are scratch space; mount a tmpfs or volume here (compose.yaml does) when the root is read-only.
RUN install -d -o limes -g limes -m 0700 /work
USER 10001:10001
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/limes"]
CMD ["check-config"]
