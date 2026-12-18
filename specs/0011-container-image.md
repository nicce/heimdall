# 0011 - Container image

- **Status**: Implemented (install and extras amended by [0018](0018-trivy-integration.md):
  no extras, `uv sync --locked`, Trivy bundled)
- **Created**: 2026-10-15
- **Related**: specs [0007](0007-github-actions-workflow-checks.md) (zizmor/actionlint),
  [0008](0008-project-quality-and-cli-polish.md) (CI quality gate),
  [0010](0010-prowler-integration.md) (Prowler engine, in-cluster scan)

## Context

`heimdall` is meant to run in CI/CD pipelines such as GitHub Actions as well as on
an assessor's workstation. A local install needs Python 3.13, uv, the provider
extras, Prowler and, for the GKE in-cluster scan, the Google Cloud CLI with
`gke-gcloud-auth-plugin`. A container image bundles all of this so the CLI
behaves the same everywhere with one `docker run`.

## Goals

- A `Dockerfile` that builds the CLI from the locked dependencies with every
  extra and external tool it uses, so scans in a container match a local
  `uv sync --all-extras` install.
- A default `full` image that includes the Google Cloud CLI and
  `gke-gcloud-auth-plugin`, and a smaller `slim` target without them.
- Documented, read-only credential passing for GCP, GKE and GitHub, locally
  and in GitHub Actions.
- CI that builds both targets and smoke-tests them.

## Non-goals

- Publishing images to a registry, image signing or SBOM attestation.
- Multi-architecture release builds (the image builds natively on amd64 and arm64).
- Changing CLI behaviour; the container runs the unmodified CLI.

## Requirements

- **REQ-0011-01**: The repository MUST provide a `Dockerfile` at its root whose
  image entrypoint runs `heimdall` with the container arguments, so
  `docker run IMAGE ARGS` behaves as `heimdall ARGS`.
- **REQ-0011-02**: All base images MUST be pinned by tag and digest. The uv
  image MUST use the same uv version as CI. CI MUST derive that version from
  the Dockerfile and fail if it cannot identify exactly one valid pinned uv image.
- **REQ-0011-03**: The image MUST install dependencies from `uv.lock` with
  `--locked` and no development dependencies, on Python 3.13
  (`.python-version`), and the project itself MUST be installed non-editable.
- **REQ-0011-04**: The image MUST run as a non-root user by default, and MUST
  also work when started with an arbitrary `--user` UID (writable `HOME` and
  working directory).
- **REQ-0011-05**: The working directory MUST be `/work`, so default reports
  are written to `/work/.reports` and can be collected with a bind mount.
- **REQ-0011-06**: `prowler`, `zizmor` and `actionlint` MUST be resolvable in
  the image without extra configuration.
- **REQ-0011-07**: The default (last) build stage MUST be the `full` target and
  MUST install pinned `google-cloud-cli` and
  `google-cloud-cli-gke-gcloud-auth-plugin` packages from Google's signed apt
  repository. The `slim` target MUST NOT include them.
- **REQ-0011-08**: The build context MUST exclude credentials, scan output,
  virtual environments and VCS data through `.dockerignore`.
- **REQ-0011-09**: The image MUST NOT contain credentials; they are supplied at
  run time through environment variables or read-only mounts.
- **REQ-0011-10**: CI MUST build both targets and smoke-test the CLI, the
  external analyzers and, for `full`, the Google Cloud CLI and auth plugin.
- **REQ-0011-11**: The README MUST document building the image and running
  each scan with credentials, including a GitHub Actions example.
- **REQ-0011-12**: When the gcloud configuration directory is not writable and
  `gcloud` is installed, the entrypoint MUST run the CLI with `CLOUDSDK_CONFIG`
  pointing to a private (`0700`), writable copy without the `logs` directory,
  and MUST NOT modify the mounted directory. Otherwise it MUST leave
  `CLOUDSDK_CONFIG` unchanged.

## Design

Multi-stage `Dockerfile`:

| Stage | Base | Purpose |
|-------|------|---------|
| `uv` | `ghcr.io/astral-sh/uv:<version>@sha256:…` | Source of the pinned uv binary and CI uv version |
| `builder` | `python:3.13-slim-trixie@sha256:…` | `uv sync --locked --no-dev --no-editable` into `/opt/heimdall` (dependencies first for layer caching), then warms the bytecode cache |
| `slim` | same Python base | Copies `/opt/heimdall`, puts its `bin/` on `PATH`, `tzdata`, user `heimdall` (UID 10001), `WORKDIR /work`, `ENTRYPOINT ["heimdall-entrypoint"]` |
| `full` (default) | `slim` | Adds `google-cloud-cli` and `google-cloud-cli-gke-gcloud-auth-plugin` (`GCLOUD_CLI_VERSION` build argument; Google's apt key fingerprint is verified) and puts `/usr/lib/google-cloud-sdk/bin` on `PATH` |

The virtual environment's interpreter is the base image's `/usr/local/bin/python3.13`,
which is identical in the builder and runtime stages. Prowler is found next to
that interpreter (spec 0010) and the analyzers on `PATH` (spec 0007). The
builder installs a C compiler and headers for dependencies without Linux wheels;
the runtime stages do not include them.

The quality workflow extracts the version from the digest-pinned `uv-base`
stage once and shares it with its quality and security jobs. Dependabot can
therefore update the image without a separate CI version change.

Bytecode: the runtime user can't write `.pyc` files, but compiling every module
(`UV_COMPILE_BYTECODE`) adds ~900 MB because Prowler depends on the AWS, Azure
and OCI SDKs. The builder instead runs `heimdall checks`, `prowler --version`
and `prowler {gcp,kubernetes,github} --list-checks` and imports the Google,
GitHub and Kubernetes clients, so only modules used by our scans are cached
(~75 MB). That halves Prowler start-up time compared with no cache.

`docker/entrypoint.sh` (`heimdall-entrypoint`) execs `heimdall "$@"`. Its one
other job is REQ-0011-12: `gke-gcloud-auth-plugin` calls
`gcloud config config-helper`, which fails on a read-only config directory
because it writes its credential cache and logs. Copying the config lets
users mount their host config read-only. Prowler already forwards
`CLOUDSDK_CONFIG` to its subprocess (spec 0010), and google-auth also reads ADC
from it.

`HOME` (`/home/heimdall`) and `/work` are mode `1777` so the image works with
`--user "$(id -u):$(id -g)"`, which is needed when the bind-mounted working
directory is owned by another UID (for example on Linux CI runners).

Credentials at run time:

| Scan | Container input |
|------|-----------------|
| `scan gcp`, `scan gke` (API) | `GOOGLE_APPLICATION_CREDENTIALS` pointing to a read-only mounted credential file, or the host gcloud config mounted read-only at `/home/heimdall/.config/gcloud` |
| `scan gke` in-cluster | Additionally the kubeconfig at `/home/heimdall/.kube/config` (read-only); with `gke-gcloud-auth-plugin` kubeconfigs also the gcloud config (`full` only). Token-based kubeconfigs (e.g. `get-gke-credentials`) work in `slim` too |
| `scan github` | `-e GITHUB_TOKEN` (or `GH_TOKEN`) |

## Verification

Run on 2026-10-15 (colima, arm64) against the same targets locally and in
the container. Finding sets (check, status, resource) were identical:

- `scan github --repo <own public repo>`: 65 findings, also as `--user` host UID, `slim --inline`.
- `scan gcp --project <sandbox> --engine all`: 199 findings.
- `scan gke --check prowler.gke.in_cluster_scan --kube-context …`: the API
  server saw the same user identity locally and in `full` (before the
  entrypoint copy, the read-only mount made the container anonymous).

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] Quality gate passes (lint, format, type check, tests).
- [x] Both targets build and pass the smoke tests locally and in CI.
- [x] Related docs updated.

## Test plan

- `tests/test_container.py` statically verifies the `Dockerfile` and
  `.dockerignore` (REQ-0011-01 to -09, -11), and runs `docker/entrypoint.sh`
  with fake `gcloud`/`heimdall` executables (REQ-0011-12). The shell's `PATH`
  contains only the test executables and the required `mktemp`/`tar` utilities,
  so a host-installed `gcloud` cannot affect the missing-gcloud cases. All four
  combinations of gcloud availability and config writability are covered.
- The `container` CI job builds `slim` and `full` and runs `--version`,
  `checks`, `prowler --version`, `zizmor --version`, `actionlint -version`,
  and for `full` `gcloud --version` and `gke-gcloud-auth-plugin --version`,
  also as an arbitrary UID (REQ-0011-04, -06, -07, -10).

## Open questions

- Publishing to GHCR with signed, versioned tags is a follow-up.
