# 0010 - Prowler integration (external GCP and Kubernetes scanner)

- **Status**: Implemented
- **Created**: 2026-10-13
- **Related**: specs [0001](0001-core-scaffold.md), [0003](0003-gcp-foundation-checks.md),
  [0005](0005-gke-api-security-baseline.md), [0007](0007-github-actions-workflow-checks.md)
  (external tool pattern), [0009](0009-benchmark-catalogs.md);
  [Prowler](https://github.com/prowler-cloud/prowler);
  [Prowler GCP authentication](https://docs.prowler.com/user-guide/providers/gcp/authentication)

## Context

Prowler is an Apache-2.0 multi-cloud scanner with a large GCP check set mapped to
CIS GCP and other frameworks, and a separate Kubernetes provider that assesses
in-cluster RBAC and pod security. The latter is the open item of roadmap step 5.
The native `gcp` and `gke` providers must not be rewritten; Prowler is
used as an external engine, in the same way as `zizmor` and `actionlint` in
spec 0007.

Prowler is not a provider (providers are named after the target: `gcp`, `gke`,
`github`). It is an **engine** that produces findings for the existing targets.

Prowler pins a large dependency tree (for example `google-api-python-client`,
`kubernetes`, `pydantic`, `pandas`, `cryptography`). It is installed through
the optional `prowler` extra, like `zizmor` and `actionlint`, but it is run as
an **external executable** via a subprocess and never imported, so its
internals are not part of the `heimdall` API. Prowler 5.44.0 pins
`google-api-python-client==2.163.0`, so the `gcp` extra floor is lowered from
`>=2.201.0` to `>=2.163.0` to keep the extras co-installable.

## Goals

- Run `prowler` as a read-only subprocess and normalise its machine-readable
  output into `Finding`s.
- Preserve Prowler's native check ID and compliance mappings as references.
- Avoid duplicate reporting for controls already covered by native checks.
- Keep `scan gcp` and `scan gke` working unchanged when Prowler is absent.

## Non-goals

- Importing Prowler as a library, or running it in a container (the executable
  location is configurable, so an operator can use either).
- Re-implementing Prowler checks natively, or mapping/merging Prowler and
  native findings (later spec; native may eventually be replaced by Prowler,
  which is Apache-2.0 licensed).
- Prowler providers other than `gcp` and `kubernetes` (AWS, Azure, GitHub, ...).
- Prowler's own report formats, dashboard, SaaS upload and mutelist management.
- Installing or downloading Prowler during a scan.

## Requirements

### Packaging and discovery

- **REQ-0010-01**: `heimdall` MUST NOT import Prowler. Prowler is located as an
  executable: `--prowler-path`, then `HEIMDALL_PROWLER_PATH`, then the
  `prowler` executable next to the running Python interpreter, then `PATH`.
- **REQ-0010-02** *(amended by [0018](0018-trivy-integration.md): the `prowler` extra no longer
  exists; Prowler is an unconditional dependency pinned the same way)*: The optional `prowler` extra MUST install `prowler` pinned to
  an exact version (initially `5.44.0`, restricted to Python < 3.14 as Prowler
  requires), so `uv sync --all-extras` provides the executable. It MUST NOT be
  downloaded or installed during a scan. The `gcp` and `prowler` extras MUST be
  co-installable. Operators MAY use a separate Prowler installation through
  REQ-0010-01.
- **REQ-0010-03**: If the executable is missing, Prowler checks MUST yield
  `SKIPPED` with an installation hint, and all native checks MUST still run.
- **REQ-0010-04**: The integration MUST record the output of `prowler --version`
  as `engine_version` in each finding's evidence. A version other than the
  tested one (documented constant, currently 5.55.x) MUST produce a `WARN`, not
  a failure.

### Invocation

- **REQ-0010-10**: The subprocess MUST be started with an argument list (no
  shell), a finite timeout (default 1800 s, configurable), and bounded
  stdout/stderr capture.
- **REQ-0010-11**: Output MUST be written to a private temporary directory using
  Prowler's JSON-OCSF output mode, with banner and progress output disabled,
  and the directory MUST be removed after parsing. The `--quota-project` option
  is passed to Prowler as `GOOGLE_CLOUD_QUOTA_PROJECT`.
- **REQ-0010-12**: The subprocess environment MUST be an allow-list: `PATH`,
  `HOME`, ADC variables (`GOOGLE_APPLICATION_CREDENTIALS`,
  `GOOGLE_CLOUD_QUOTA_PROJECT`, `CLOUDSDK_CONFIG`) and `KUBECONFIG`,
  certificate and proxy settings (`SSL_CERT_FILE`, `SSL_CERT_DIR`,
  `REQUESTS_CA_BUNDLE`, `HTTP(S)_PROXY`, `NO_PROXY`) and locale/temp variables.
  The directory of the Prowler executable is prepended to `PATH` so Prowler
  finds helper tools (zizmor) installed beside it. Other secrets MUST NOT be
  passed. The GitHub token is the only exception (REQ-0010-60).
- **REQ-0010-13**: Prowler's "findings present" exit code MUST NOT be treated as
  an error; timeouts, other non-zero exits and unparsable output MUST produce
  an explicit `ERROR` finding including a sanitized stderr tail (at most 500
  characters).
- **REQ-0010-14**: `scan` MUST add only read-only, scope-selecting arguments
  (projects/organisation for GCP; context/namespace for Kubernetes). The
  integration MUST NOT enable any Prowler option that mutates resources.
- **REQ-0010-15**: Prowler's own file output MUST NOT include secrets from the
  environment. Raw OCSF resource payloads MUST NOT be reproduced in findings.

### Normalisation

- **REQ-0010-20**: Each Prowler result MUST map to one `Finding` with check ID
  `prowler.<provider>.<prowler_check_id>`. Prowler `PASS`/`FAIL` map to
  `PASS`/`FAIL`, `MANUAL` to `MANUAL`, and muted results to `SKIPPED`.
- **REQ-0010-21**: Severity MUST be mapped from Prowler severity
  (`critical`/`high`/`medium`/`low`/`informational`) to the core severities.
- **REQ-0010-22**: The resource MUST be the resource UID (else name) Prowler
  reports, with the project in evidence, and references MUST include the
  Prowler check ID and every compliance requirement ID it reports.
- **REQ-0010-23**: Evidence MUST contain only the engine, engine version, Prowler
  check ID, region, project and namespace. The finding message is Prowler's
  status text truncated to 500 characters.
- **REQ-0010-24**: Malformed individual records MUST yield an `ERROR` finding for
  that record without aborting the rest.

### De-duplication (deferred)

- **REQ-0010-30**: Native and Prowler findings MUST remain separate in this
  iteration. Prowler findings are identified by the `prowler.` check ID prefix
  and a `engine` field in evidence, so overlaps are visible. Mapping Prowler
  checks to native checks is deferred to a later spec.

### CLI

- **REQ-0010-40**: `heimdall scan gcp` and `heimdall scan gke` MUST accept
  `--engine NAME` (repeatable) and `--engine all`. The default MUST be
  `prowler`. `all` runs every registered engine (currently `native` and
  `prowler`; engines added later are included automatically). `--engine native`
  restores the native-only behaviour. Engine names are open-ended, not a fixed
  pair.
- **REQ-0010-41**: `scan gke` with the `prowler` engine MUST also run Prowler's
  Kubernetes provider for in-cluster assessment (RBAC, pod security), since no
  native in-cluster checks exist yet, once per `--kube-context` (repeatable).
  When no `--kube-context` is given, contexts named
  `gke_<project>_<location>_<cluster>` (the gcloud convention) in the
  kubeconfig (`KUBECONFIG`, else `~/.kube/config`) for clusters in scope are
  used (REQ-0010-46). No separate
  `scan kubernetes` command is added. `--cluster` filters Prowler's GKE
  cluster results by `LOCATION/NAME`.
- **REQ-0010-60**: `scan github` MUST support the `prowler` engine through
  `prowler.github.scan`, which runs Prowler's GitHub provider with
  `--organization` for `--org` and `--repository` for each `--repo`. The token
  from `GITHUB_TOKEN`/`GH_TOKEN` MUST reach Prowler only as the environment
  variable `GITHUB_PERSONAL_ACCESS_TOKEN`, never in arguments.
- **REQ-0010-61**: `prowler` is the default engine for `scan github`. The
  zizmor and actionlint analysers (spec 0007) belong to a separate `analyzers`
  engine that is part of the default engine set (`prowler`, `analyzers`).
  Prowler 5.44's own zizmor check cannot read the pinned zizmor's JSON
  (`verbatim_path` vs `given_path`) and also reports a false `PASS` when its
  clone fails, so `prowler.github.scan` MUST pass `--no-github-actions`. Native-only filters (`--exclude-repo`,
  `--include-archived`, `--include-forks`, `--min-approvals`) do not apply to
  Prowler.
- **REQ-0010-62**: A successful Prowler invocation that writes error-level
  diagnostics to stderr MUST produce an invocation-scoped `ERROR` finding in
  addition to any normalized records. The finding MUST identify the invocation
  scope without inventing a check or resource association, and MUST NOT expose
  raw diagnostic text. Parseable records MUST still be retained. Such a finding
  MUST mark the provider run as errored in a combined assessment. Empty stderr
  MUST NOT be treated as proof that every check produced a result; missing
  results remain unknown and require manual review.
- **REQ-0010-63**: For an explicit GitHub organization scope, if Prowler emits
  no `organization_members_mfa_required` result for that organization,
  including when it emits results only for other organizations in a combined
  organization/repository scope, Heimdall MUST query the read-only organization
  endpoint. A missing or non-boolean
  `two_factor_requirement_enabled` value or a `FeatureUnavailableError` MUST
  produce an organization-scoped `SKIPPED` finding; other API errors MUST
  produce an organization-scoped `ERROR`. If the value is available, Heimdall
  MUST NOT synthesize a `PASS` or `FAIL`; Prowler remains responsible for
  evaluating the setting.
- **REQ-0010-46**: Context discovery MUST be read-only: it only reads kubeconfig
  files and MUST NOT run `gcloud`, fetch credentials or modify any kubeconfig.
  Explicit `--kube-context` values replace discovery.
- **REQ-0010-47**: If no context matches, the in-cluster check MUST report
  `SKIPPED` with the exact `gcloud container clusters get-credentials ...`
  command per cluster (at most five listed), `--kube-context` and
  `--no-in-cluster`. A matched context that cannot reach its cluster yields an
  `ERROR` for that context only.
- **REQ-0010-48**: `scan gke --no-in-cluster` MUST NOT run or report the
  in-cluster check.
- **REQ-0010-44**: `--check` ids given without `--engine` MUST search all
  engines, so a native check id still runs under the Prowler default.
- **REQ-0010-45**: `heimdall checks --engine NAME` MUST filter the catalog and
  the JSON catalog MUST include each check's `engine`.
- **REQ-0010-49**: Default report filenames MUST be
  `.reports/<engine>-<provider>-YYMMDD-HHMMSS.<extension>`, replacing the
  `report-` prefix specified in specs 0003, 0005 and 0006. The engine prefix
  MUST reflect the selected check metadata after all filters: the engine name
  for one engine, `all` for multiple engines, and `none` for no selected checks.
  Skipped/error checks still count as selected. Explicit `--output` paths and
  `--inline` behavior MUST remain unchanged.
- **REQ-0010-43**: When Prowler is unavailable, the scan MUST continue with any
  other selected engines (REQ-0010-03) and report `SKIPPED` findings for
  Prowler; it MUST NOT silently fall back to native checks.
- **REQ-0010-42**: `heimdall checks` MUST list Prowler-backed checks without
  requiring Prowler to be installed.

### Documentation

- **REQ-0010-50**: `docs/permissions.md` MUST list Prowler's required roles
  (`roles/viewer`, `roles/serviceusage.serviceUsageConsumer`, a custom role with
  `storage.buckets.getIamPolicy`, a quota project) and note that these exceed
  `roles/iam.securityReviewer`.
- **REQ-0010-51**: `docs/controls.md` MUST state that Prowler results are
  third-party, that Prowler is the default engine, and that native and Prowler
  coverage overlaps without a mapping yet.
- **REQ-0010-52**: `README.md` MUST document the `prowler` extra, the `--engine`
  option and the lowered `gcp` extra floor.
- **REQ-0010-53**: The roadmap MUST be updated when implemented.

## Check catalog

| Registered check | Used by | Findings |
|------------------|---------|----------|
| `prowler.gcp.scan` | `scan gcp` | `prowler.gcp.<prowler_check_id>` |
| `prowler.gke.cluster_scan` | `scan gke` | `prowler.gcp.<prowler_check_id>` (`--service gke`) |
| `prowler.gke.in_cluster_scan` | `scan gke --kube-context` | `prowler.kubernetes.<prowler_check_id>` |

## Core changes

- `CheckMetadata.engine` (default `native`) and `Registry.select(engines=...)`.
- `CheckMetadata.finding_prefix`: a dynamic check may emit findings whose ids
  start with this prefix (`prowler.gcp`, `prowler.kubernetes`) instead of only
  its own id, and its minimum severity is applied per finding rather than to
  the check (`--min-severity`).
- The `gcp` extra floor was lowered to `google-api-python-client>=2.163.0`.

## Design

```text
src/heimdall/engines/prowler/
├── runner.py        # discovery, allow-listed env, subprocess, timeout, temp dir
└── parser.py        # OCSF JSON -> Finding, severity and status mapping
```

Prowler checks are dynamic, so they are produced by one registered check per
target (`prowler.gcp`, `prowler.kubernetes`) that runs the subprocess once
and yields many findings, rather than one registered check per Prowler rule.
`Runner` converts unexpected exceptions to `ERROR` as usual. The engine package
has no provider SDK imports, so `heimdall checks` works without Prowler.

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] Tests use recorded OCSF fixtures and a fake executable; no live calls.
- [x] Missing executable, timeout, non-zero exit and malformed output paths are
      covered.
- [x] Quality gate passes (lint, format, type check, tests).
- [x] Docs updated.

## Test plan

- Packaging test asserts the pinned `prowler==` requirement and the `prowler`
  extra.
- Parser tests on OCSF fixtures: PASS, FAIL, MANUAL, muted, malformed record.
- Runner tests with a stub script: argument list, allow-listed environment,
  timeout, exit codes, temp directory cleanup, stderr truncation.
- CLI tests for the `--engine` default (`prowler`), `all`, restricting to one engine, and
  in-cluster Prowler checks under `scan gke`.

## Open questions

- Exact Prowler CLI flags and OCSF field names (output mode, quiet/no-banner,
  exit-code override, organisation selection, check/compliance fields) MUST be
  verified against Prowler 5.44.0 before implementation; they are not assumed
  here.
- Mapping between Prowler and native checks (deferred, see REQ-0010-30).
