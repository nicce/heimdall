# syntax=docker/dockerfile:1
#
# secassess container image (spec specs/0011-container-image.md).
#
#   docker build -t secassess .                  # full: includes gcloud + gke-gcloud-auth-plugin
#   docker build --target slim -t secassess:slim .
#   docker run --rm secassess checks

ARG PYTHON_IMAGE=python:3.11-slim-trixie@sha256:e88e9763f943ec1834f992a4b51e0f24500486803e8bc534e5767af9ea65f6ce
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.7.6@sha256:c467e9b5da1e763ee5841f9ae51020d11569ca08991a05367ceca6eda0be9b16

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy \
    UV_PYTHON=/usr/local/bin/python3.11 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/secassess
WORKDIR /src
# Dependencies first so source changes don't invalidate this layer.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --all-extras --no-install-project
COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --all-extras --no-editable
# The runtime user can't write bytecode, and compiling every module (Prowler
# bundles AWS/Azure/OCI SDKs) adds ~900 MB. Cache only what our scans import.
RUN set -e; export PATH="/opt/secassess/bin:${PATH}"; \
    secassess checks > /dev/null; \
    prowler --version > /dev/null; \
    for provider in gcp kubernetes github; do prowler "${provider}" --list-checks > /dev/null; done; \
    python -c "import google.auth, googleapiclient.discovery, github, kubernetes.client, secassess.providers.gcp.discovery"

FROM ${PYTHON_IMAGE} AS slim
ARG SECASSESS_UID=10001
LABEL org.opencontainers.image.title="secassess" \
      org.opencontainers.image.description="Read-only security assessment CLI for GCP, GKE and GitHub" \
      org.opencontainers.image.source="https://github.com/nicce/security-assesssment-gcp"
# HOME and /work are world-writable (sticky) so `--user "$(id -u):$(id -g)"` works too.
# tzdata lets `-e TZ=...` set the timestamp used in default report file names.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid "${SECASSESS_UID}" --user-group --create-home \
        --home-dir /home/secassess --shell /usr/sbin/nologin secassess \
    && mkdir -p /work \
    && chmod 1777 /home/secassess /work
COPY --from=builder /opt/secassess /opt/secassess
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/secassess-entrypoint
ENV PATH="/opt/secassess/bin:${PATH}" \
    HOME=/home/secassess \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /work
USER ${SECASSESS_UID}:${SECASSESS_UID}
ENTRYPOINT ["secassess-entrypoint"]
CMD ["--help"]

# Default target: adds the Google Cloud CLI so kubeconfigs created by
# `gcloud container clusters get-credentials` work for the GKE in-cluster scan.
FROM slim AS full
ARG SECASSESS_UID=10001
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
USER ${SECASSESS_UID}:${SECASSESS_UID}
