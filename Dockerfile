# syntax=docker/dockerfile:1
#
# heimdall container image (spec specs/0011-container-image.md).
#
#   docker build -t heimdall .                  # full: includes gcloud + gke-gcloud-auth-plugin
#   docker build --target slim -t heimdall:slim .
#   docker run --rm heimdall checks

ARG PYTHON_IMAGE=python-base
ARG UV_IMAGE=uv-base

# Explicit FROM references let Dependabot update the pinned base images.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS python-base
FROM ghcr.io/astral-sh/uv:0.13.16@sha256:492bbd8e3e2c99944a4c1d7b27710e89394d969552b744997797029223094c09 AS uv-base

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
ENV UV_LINK_MODE=copy \
    UV_PYTHON=/usr/local/bin/python3.13 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/heimdall
WORKDIR /src
# Dependencies first so source changes don't invalidate this layer.
COPY pyproject.toml uv.lock ./
COPY packages ./packages
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project
COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable
# The runtime user can't write bytecode, and compiling every module (Prowler
# bundles AWS/Azure/OCI SDKs) adds ~900 MB. Cache only what our scans import.
RUN set -e; export PATH="/opt/heimdall/bin:${PATH}"; \
    heimdall checks > /dev/null; \
    trivy --version > /dev/null; \
    prowler --version > /dev/null; \
    for provider in gcp kubernetes github; do prowler "${provider}" --list-checks > /dev/null; done; \
    python -c "import google.auth, googleapiclient.discovery, github, kubernetes.client, heimdall.providers.gcp.discovery"

FROM ${PYTHON_IMAGE} AS slim
ARG HEIMDALL_UID=10001
LABEL org.opencontainers.image.title="heimdall" \
      org.opencontainers.image.description="Read-only security assessment CLI for GCP, GKE and GitHub" \
      org.opencontainers.image.source="https://github.com/nicce/security-assesssment-gcp"
# HOME and /work are world-writable (sticky) so `--user "$(id -u):$(id -g)"` works too.
# tzdata lets `-e TZ=...` set the timestamp used in default report file names.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid "${HEIMDALL_UID}" --user-group --create-home \
        --home-dir /home/heimdall --shell /usr/sbin/nologin heimdall \
    && mkdir -p /work \
    && chmod 1777 /home/heimdall /work
COPY --from=builder /opt/heimdall /opt/heimdall
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/heimdall-entrypoint
ENV PATH="/opt/heimdall/bin:${PATH}" \
    HOME=/home/heimdall \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /work
USER ${HEIMDALL_UID}:${HEIMDALL_UID}
ENTRYPOINT ["heimdall-entrypoint"]
CMD ["--help"]

# Default target: adds the Google Cloud CLI so kubeconfigs created by
# `gcloud container clusters get-credentials` work for the GKE in-cluster scan.
FROM slim AS full
ARG HEIMDALL_UID=10001
ARG GCLOUD_CLI_VERSION=589.0.0-0
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
    && curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg \
        | gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg \
    && gpg --show-keys --with-colons /usr/share/keyrings/cloud.google.gpg \
        | grep -q '^fpr:::::::::35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3:$' \
    && echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" \
        > /etc/apt/sources.list.d/google-cloud-sdk.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        "google-cloud-cli=${GCLOUD_CLI_VERSION}" \
        "google-cloud-cli-gke-gcloud-auth-plugin=${GCLOUD_CLI_VERSION}" \
    && apt-get purge -y --auto-remove curl gnupg \
    && rm -rf /var/lib/apt/lists/*
ENV PATH="${PATH}:/usr/lib/google-cloud-sdk/bin" \
    CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK=1 \
    CLOUDSDK_CORE_DISABLE_PROMPTS=1
USER ${HEIMDALL_UID}:${HEIMDALL_UID}
