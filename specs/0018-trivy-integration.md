# 0018 - Trivy integration (images, repositories, IaC and cluster workloads)

- **Status**: Implemented
- **Created**: 2026-12-08
- **Related**: specs [0005](0005-gke-api-security-baseline.md),
  [0007](0007-github-actions-workflow-checks.md),
  [0010](0010-prowler-integration.md) (external engine pattern),
  [0011](0011-container-image.md), [0014](0014-cross-engine-finding-groups.md),
  [0015](0015-finding-engine-provenance.md);
  [Trivy](https://github.com/aquasecurity/trivy) (Apache-2.0);
  [Trivy Kubernetes target](https://trivy.dev/docs/latest/target/kubernetes/)

## Context

Prowler (spec 0010) assesses *configuration* of cloud and Kubernetes control
planes. It does not inspect *content*: vulnerabilities in container images and
dependencies, secrets committed to repositories or baked into images, or
misconfigurations in IaC and manifests before they are deployed. Spec 0005
explicitly left image contents and workload assessment as future work and
noted that `trivy k8s` was experimental.

Trivy covers that gap: vulnerability, secret, misconfiguration and license
scanning for container images, filesystems/repositories, IaC (Terraform,
Kubernetes manifests, Helm, Dockerfile) and live Kubernetes clusters.

Differences from Prowler that shape the design:

| Aspect | Prowler | Trivy |
|--------|---------|-------|
| Distribution | Python package, pinned in the `prowler` extra | Go binary with no upstream PyPI package; wrapped in our own platform wheel (REQ-0018-02) |
| Targets | Derived from the cloud scope (projects, org, kube context) | Needs explicit artefacts (image refs, repo paths/URLs) or a kube context |
| Output | OCSF JSON | Trivy JSON (`--format json`, schema version 2), `Results[].Vulnerabilities/Misconfigurations/Secrets` |
| Vulnerability DB | None | Downloads a vulnerability DB (OCI artefact) at run time |
| Live cluster scan | Read-only | `trivy k8s` is experimental and, with its default node collector, **creates namespaces and Jobs**; **not used** (REQ-0018-24) |

Like Prowler, Trivy is an **engine** (`trivy`), not a provider. It produces
findings for the existing `gke` and `github` targets.

## Goals

- Run `trivy` as a read-only subprocess and normalise its JSON into `Finding`s.
- Assess three target kinds: container images used by GKE workloads or held in
  Artifact Registry; GitHub repositories (IaC misconfiguration, secrets,
  dependency vulnerabilities, optionally licences); and live GKE cluster
  workload manifests (misconfiguration) and images, using only stable Trivy
  interfaces (no `trivy k8s`).
- Hide the engine from the user: they choose *what* to scan (images, repos,
  cluster workloads), not which tool does it. Trivy is a default engine like
  Prowler.
- Reuse the engine mechanics of spec 0010 (discovery, allow-listed environment,
  timeouts, ERROR/SKIPPED semantics, provenance per spec 0015).
- Keep every existing scan working unchanged when Trivy is absent.

## Non-goals

- Importing Trivy as a library; running Trivy Operator or deploying anything in
  a cluster.
- Trivy's own report formats, SBOM generation, signing/attestation, and its
  cloud scanning (`trivy aws`).
- Mapping or de-duplicating Trivy findings against native or Prowler findings
  (spec 0014 covers cross-engine grouping; Trivy results stay separate).
- Replacing native checks with external tools. That is a separate decision
  tracked on the project roadmap and is not part of this spec.
- Downloading Trivy at run time, or a `heimdall tools install` command (the
  wheel carries the binary; the vulnerability DB is a separate matter, see
  REQ-0018-04).
- Rewriting heimdall in another language; the Python package stays.

## Requirements

### Packaging and discovery

Goal: `uv sync` / `uv tool install heimdall-sec` followed by `heimdall scan ...`
works with no further installation steps. This amends REQ-0010-02 and the
"optional extras" convention in `AGENTS.md`.

- **REQ-0018-01**: `heimdall` MUST NOT import Trivy. The executable is located
  by `--trivy-path`, then `HEIMDALL_TRIVY_PATH`, then the `trivy` executable
  next to the running Python interpreter (installed by REQ-0018-02), then
  `PATH`.
- **REQ-0018-02**: Trivy MUST be distributed as a Python package in this
  repository (a uv workspace member, working name `heimdall-trivy`) that
  contains a pinned Trivy release binary and exposes it as a `trivy` console
  script, following the approach of the `zizmor` and `actionlint-py` wheels.
  Its build step MUST select the release asset for the target OS/architecture,
  verify it against a SHA-256 checksum committed in the repository (not one
  fetched alongside the asset), and fail the build on mismatch. Built wheels
  MUST carry the matching platform tag. The package MUST NOT download anything
  at run time. Supported platforms: Linux and macOS on x86-64 and arm64;
  others fall back to REQ-0018-03.
- **REQ-0018-06**: The default install MUST include everything needed for the
  default engines. The Google API clients, `github` tools (`zizmor`,
  `actionlint-py`, `certifi`), `prowler` and `heimdall-trivy` MUST be
  unconditional dependencies of `heimdall-sec`, so `uv sync`, `uv tool install
  heimdall-sec` and `pip install heimdall-sec` need no extras. The `gcp`,
  `github` and `prowler` extras MUST be removed (a deliberate breaking change
  in the 0.x series), and every in-repo use MUST be updated in the same
  change: `uv sync --locked --all-extras` in `.github/workflows/quality.yml`,
  the `--all-extras` flags in the `Dockerfile`, and the `uv sync --all-extras`
  and `pip install 'heimdall-sec[...]'` instructions in `README.md`,
  `AGENTS.md` and `docs/`. Provider SDKs MUST
  still be imported lazily and `heimdall checks` MUST NOT require them to be
  importable. Prowler keeps its `python_full_version < '3.14'` marker; on
  other interpreters Prowler checks yield `SKIPPED` (REQ-0010-03).
- **REQ-0018-07**: The only external tool that cannot be a Python dependency is
  `gcloud` (needed only for the GKE in-cluster kubeconfig workflow); it stays
  documented as optional and bundled in the `full` container target.
- **REQ-0018-08**: Updating the pinned Trivy version MUST require changing one
  documented constant (version plus per-platform checksums) used by both the
  wheel build and the tested-version check (REQ-0018-05); a test MUST fail if
  they diverge.
- **REQ-0018-09**: The repository's uv lock and container installation MUST
  exclude Prowler's Huawei Cloud SDK packages, which are not needed for the
  supported providers. CI MUST use a uv version supporting these exclusions,
  and tests MUST verify that the excluded packages are absent from the lock.
  The README MUST explain that uv exclusions are project-specific and do not
  change Prowler's published dependencies for tool installs or pip; metadata
  checks in the project environment report the excluded dependencies as missing.
- **REQ-0018-03**: If the executable is missing, Trivy checks MUST yield
  `SKIPPED` with an installation hint; all other engines MUST still run
  (as REQ-0010-03/43). `heimdall checks` MUST list Trivy checks without Trivy
  installed.
- **REQ-0018-04**: The vulnerability and misconfiguration databases are fetched
  by Trivy from its configured registries. The integration MUST pass
  `--skip-db-update` when `--trivy-offline` (or `HEIMDALL_TRIVY_OFFLINE=1`) is
  set, and MUST otherwise leave Trivy's default behaviour. A DB download
  failure MUST produce an `ERROR` finding with a sanitized reason, not a crash.
  The DB cache directory MUST be configurable (`--trivy-cache-dir`) and default
  to a Trivy-managed user cache, never the repository.
- **REQ-0018-05**: The integration MUST record `trivy --version` as
  `engine_version` in evidence. A version other than the tested one
  (documented constant) MUST produce a `WARN`, not a failure.

### Invocation

- **REQ-0018-10**: The subprocess MUST use an argument list (no shell), a finite
  timeout (default 1800 s, configurable) and bounded stdout/stderr capture.
- **REQ-0018-11**: Output MUST be requested as JSON to a private temporary file
  and the directory removed after parsing. Progress output and telemetry
  MUST be disabled (`--quiet`, `--disable-telemetry`).
- **REQ-0018-12**: The subprocess environment MUST be an allow-list like
  REQ-0010-12: `PATH`, `HOME`, `TRIVY_*` cache/offline settings set by
  heimdall, certificate/proxy/locale/temp variables, `KUBECONFIG` for cluster
  scans, ADC variables only for Artifact Registry access, and registry
  credentials only as specified in REQ-0018-23. Other secrets MUST NOT be passed.
- **REQ-0018-13**: Trivy's "findings present" exit code MUST NOT be an error;
  timeouts, other non-zero exits and unparsable output MUST yield an explicit
  `ERROR` with a sanitized stderr tail (at most 500 characters). Heimdall MUST
  NOT pass `--exit-code`.
- **REQ-0018-14**: The integration MUST NOT use any option or default that
  mutates the target or its environment. In particular the `trivy k8s`
  command MUST NOT be used (it is experimental upstream and its default node
  collector creates a namespace and Jobs in the cluster), and no flag may pull
  images into a Docker daemon or push results anywhere.
- **REQ-0018-15**: Raw Trivy result payloads (file contents, secret matches,
  code snippets) MUST NOT be reproduced in findings. Secret findings MUST NOT
  include the matched value, and Trivy's `Match`/`Code` fields MUST be dropped.

### Targets

- **REQ-0018-20**: Image scanning MUST run `trivy image` once per image
  reference, with `--scanners vuln,secret` by default, and MUST use the image
  reference (digest-qualified when available) as the finding resource.
- **REQ-0018-21**: Image references MUST come from explicit `--image` values
  (repeatable) and, for `scan gke`, from the images of running workloads,
  read-only through the Kubernetes API in the kube contexts of REQ-0010-41
  (suppressed by `--no-in-cluster`). Artifact Registry enumeration is
  deferred to a later spec.
- **REQ-0018-22**: For `scan github`, repository content scanning MUST run
  `trivy repo` (remote clone) per repository with
  `--scanners vuln,secret,misconfig` by default and `license` only when
  `--scan-licenses` is given. It MUST run only for repositories named with
  `--repo`; scanning every repository of `--org` MUST require the explicit
  opt-in flag `--scan-all-repos` because it clones each repository.
  Existing archived/forks exclusions apply where Trivy supports them.
- **REQ-0018-23**: Credentials for private registries or repositories MUST
  reach Trivy only through environment variables (`GITHUB_TOKEN`/`GH_TOKEN`
  for repositories; `TRIVY_USERNAME`/`TRIVY_PASSWORD` or ADC for registries),
  never arguments, and never logged.
- **REQ-0018-24**: `scan gke` MUST assess live workloads without
  `trivy k8s`: the integration lists workload kinds (Pod, Deployment,
  StatefulSet, DaemonSet, Job, CronJob) read-only through the Kubernetes API
  once per kube context (REQ-0010-41/46/47 apply for discovery and `SKIPPED`
  messages), writes only those manifests to a private temporary directory
  (never Secrets, ConfigMaps or other kinds), runs `trivy config` over it and
  removes the directory afterwards. Image scanning of the same workloads
  follows REQ-0018-20/21. RBAC assessment remains Prowler's (spec 0010).

### Normalisation

- **REQ-0018-30**: Each Trivy result MUST map to one `Finding` with check ID
  `trivy.<scanner>.<trivy_id>` where `<scanner>` is `vuln`, `secret`,
  `misconfig` or `license` and `<trivy_id>` is the CVE/AVD/secret-rule ID.
  Trivy misconfiguration `PASS` entries are mapped to `PASS`; vulnerabilities
  and secrets are always `FAIL`. Trivy-suppressed results (`.trivyignore`,
  VEX) MUST map to `SKIPPED`.
- **REQ-0018-31**: Trivy severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`UNKNOWN`)
  MUST map to the core severities, with `UNKNOWN` mapping to `INFO`.
- **REQ-0018-32**: The resource MUST be the scanned artefact plus the affected
  target/package or file path (for example `image@sha256:…/pkg@version`), and
  references MUST include the CVE/AVD IDs and Trivy's primary URL. Fixed
  version, when present, MUST be included as remediation text.
- **REQ-0018-33**: Because one image can yield thousands of vulnerability
  records, the check MUST accept `--min-vuln-severity` (default `HIGH`) and
  `--ignore-unfixed`, which are passed to Trivy and not applied post-hoc, so the finding volume is bounded by default. The report MUST show
  the effective filter.
- **REQ-0018-34**: Malformed individual records MUST yield an `ERROR` finding
  for that record without aborting the rest.
- **REQ-0018-35**: Findings MUST carry `Finding.engine = "trivy"` via the check
  metadata (spec 0015) and `provider` of the invoking scan.

### CLI

- **REQ-0018-40**: `trivy` MUST be a registered engine, selectable with
  `--engine trivy` and included in `--engine all`, on `scan gke`, `scan github`
  and `scan all`.
- **REQ-0018-41**: Like Prowler, `trivy` MUST be in the default engine set
  (`DEFAULT_ENGINES`) of `scan gke`, `scan github` and `scan all`, so users
  select what to scan, not the tool. Its checks run whenever the scan has
  content to assess (explicit `--image`, running GKE workloads, `--repo`
  repositories, `--scan-all-repos`). When there is nothing to assess (for
  example `scan github --org X` without `--repo`/`--scan-all-repos`), the
  Trivy checks MUST report `SKIPPED` with a reason naming the flag that
  enables them, and MUST NOT produce an `ERROR`.
- **REQ-0018-42**: Default report filenames follow REQ-0010-49 (`trivy` or
  `all` engine prefix).
- **REQ-0018-43**: Content-scan options (`--image`, `--scan-all-repos`,
  `--scan-licenses`, `--min-vuln-severity`, `--ignore-unfixed`) MUST be errors
  when `--engine` excludes `trivy`, rather than silently ignored, as in spec
  0017. Tool-operational options keep the tool name: `--trivy-path`,
  `--trivy-cache-dir`, `--trivy-offline`.

### Documentation

- **REQ-0018-50**: `docs/permissions.md` MUST list the Kubernetes `list`
  permissions needed to read workload kinds (no Secrets, no `create`), registry
  read access and the GitHub token scope for repository scanning.
- **REQ-0018-51**: `docs/controls.md` MUST state that Trivy results are
  third-party content findings, not CIS control mappings, and that no benchmark
  version is claimed for them.
- **REQ-0018-52**: `README.md` and `AGENTS.md` MUST document the engine, the
  one-step install (replacing "install the extra for the provider you need"
  and the "no unconditional runtime dependencies" convention), offline
  operation and that `trivy k8s` is deliberately not used. Specs 0010 (REQ-0010-02) and
  0011 MUST be annotated as amended by this spec.
- **REQ-0018-53**: The Dockerfile MUST install Trivy through the same package
  (REQ-0018-02), so the pinned version and checksum are shared, the `container`
  CI job MUST smoke-test `trivy --version`, and the image MUST NOT contain a
  vulnerability DB or credentials.

## Check catalog

| Registered check | Used by | Findings |
|------------------|---------|----------|
| `trivy.image.scan` | `scan gke`, `scan all` | `trivy.vuln.<CVE>`, `trivy.secret.<rule>` |
| `trivy.repo.scan` | `scan github`, `scan all` | `trivy.vuln.*`, `trivy.secret.*`, `trivy.misconfig.<AVD>`, `trivy.license.*` |
| `trivy.workload.config_scan` | `scan gke`, `scan all` | `trivy.misconfig.<AVD>` |

## Design

```text
packages/heimdall-trivy/      # uv workspace member: wheel bundling the pinned Trivy binary
├── pyproject.toml            # platform-tagged wheel, `trivy` console script
├── trivy_pin.py              # version + per-platform SHA-256 (single source of truth)
└── hatch_build.py            # build hook: fetch asset, verify checksum, embed binary
src/heimdall/engines/trivy/
├── runner.py        # discovery, allow-listed env, subprocess, timeout, temp dir
├── parser.py        # Trivy JSON -> Finding, severity/status mapping
├── workloads.py     # read-only workload listing: image refs + manifest export (no Secrets)
└── checks.py        # registered dynamic checks (finding_prefix="trivy")
```

Same dynamic-check approach as spec 0010: one registered check per target
kind runs the subprocess and yields many findings, with `finding_prefix` so ids
are `trivy.*`. `ENGINES` gains `TRIVY = "trivy"`. Core is unchanged apart from
that and the CLI options.

Image discovery reads pod specs (`list` on pods/workload controllers) and
resolves tags to digests only from `status.containerStatuses[].imageID`; it
never contacts a registry itself.

## Acceptance criteria

- [ ] All `MUST` requirements have at least one test referencing their ID.
- [ ] Tests use recorded Trivy JSON fixtures and a fake executable; no live calls.
- [ ] Missing executable, DB failure, timeout, non-zero exit and malformed output covered.
- [ ] A test proves no invocation uses `trivy k8s` and that exported manifests contain only workload kinds.
- [ ] A test proves secret values never appear in findings.
- [ ] Quality gate passes; container job smoke-tests Trivy.
- [ ] Docs updated.

## Test plan

- Parser tests on fixtures: vuln, secret, misconfig PASS/FAIL, suppressed,
  unknown severity, malformed record, large result bounded by filters.
- Runner tests with a stub script: argument list, allow-listed env, timeout,
  exit codes, cleanup, stderr truncation, offline flag.
- Image discovery tests on fake pod-spec responses (digest resolution, init
  containers, duplicates).
- CLI tests for Trivy in the default set, `SKIPPED` (not ERROR) when there is
  nothing to scan, `--engine all`, and content-scan options with `--engine`
  excluding `trivy`.

## Open questions

1. **Default engine membership** (resolved): Trivy is a default engine like
   Prowler; the user chooses what to scan, not the tool (REQ-0018-41).
2. **GitHub repositories** (resolved): content scanning needs `--repo` or the
   explicit `--scan-all-repos` opt-in (REQ-0018-22).
3. **Artifact Registry** (resolved): enumeration is deferred; first iteration
   scans explicit `--image` values and running-workload images.
4. **Trivy version** (resolved): pin the latest release at implementation time
   (v0.77.0 as of 2026-12-08) unless a technical issue is found; checksums
   committed in the repo (REQ-0018-02). Provenance verification (cosign/SLSA)
   is not required.
4a. **Publishing** (resolved): installs from a git checkout come first
   (`uv sync` builds `heimdall-trivy` locally and downloads the
   checksum-verified Trivy asset at build time). Publishing `heimdall-sec` and
   the wheel to a package index, and signed images, are a follow-up spec.
4b. **Install size** (resolved): the default install pulls Prowler's large
   dependency tree and a ~100 MB Trivy binary. Accepted for now; revisit if
   install size becomes a problem.
5. **`trivy k8s`** (resolved): no experimental interfaces. Cluster workloads are
   assessed with `trivy image` plus `trivy config` over exported workload
   manifests (REQ-0018-24).
6. **Exact CLI flags and JSON field names** MUST be verified against the pinned
   Trivy version before implementation, as was done for Prowler.
