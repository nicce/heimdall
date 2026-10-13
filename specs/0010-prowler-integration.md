# 0010 - Prowler integration (external GCP and Kubernetes scanner)

- **Status**: Draft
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
internals are not part of the `secassess` API. Prowler 5.44.0 pins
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
- Re-implementing Prowler checks natively.
- Prowler providers other than `gcp` and `kubernetes` (AWS, Azure, GitHub, ...).
- Prowler's own report formats, dashboard, SaaS upload and mutelist management.
- Installing or downloading Prowler during a scan.

## Requirements

### Packaging and discovery

- **REQ-0010-01**: `secassess` MUST NOT import Prowler. Prowler is located as an
  executable: `--prowler-path`, then `SECASSESS_PROWLER_PATH`, then the
  `prowler` executable next to the running Python interpreter, then `PATH`.
- **REQ-0010-02**: The optional `prowler` extra MUST install `prowler` pinned to
  an exact version (initially `5.44.0`, restricted to Python < 3.14 as Prowler
  requires), so `uv sync --all-extras` provides the executable. It MUST NOT be
  downloaded or installed during a scan. The `gcp` and `prowler` extras MUST be
  co-installable. Operators MAY use a separate Prowler installation through
  REQ-0010-01.
- **REQ-0010-03**: If the executable is missing, Prowler checks MUST yield
  `SKIPPED` with an installation hint, and all native checks MUST still run.
- **REQ-0010-04**: The integration MUST record the executable path and the
  output of `prowler --version` in scan metadata. A version other than the
  tested one (documented constant, initially 5.44.x) MUST produce a `WARN`, not
  a failure.

### Invocation

- **REQ-0010-10**: The subprocess MUST be started with an argument list (no
  shell), a finite timeout (default 1800 s, configurable), and bounded
  stdout/stderr capture.
- **REQ-0010-11**: Output MUST be written to a private temporary directory using
  Prowler's JSON-OCSF output mode, with banner and progress output disabled,
  and the directory MUST be removed after parsing.
- **REQ-0010-12**: The subprocess environment MUST be an allow-list: `PATH`,
  `HOME`, ADC variables (`GOOGLE_APPLICATION_CREDENTIALS`,
  `GOOGLE_CLOUD_QUOTA_PROJECT`, `CLOUDSDK_CONFIG`) and `KUBECONFIG`. GitHub
  tokens and other secrets MUST NOT be passed.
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
- **REQ-0010-22**: The resource MUST be the canonical resource name Prowler
  reports (for GCP, project and resource name), and references MUST include the
  Prowler check ID and every compliance requirement ID it reports.
- **REQ-0010-23**: Evidence MUST contain only Prowler status text and region or
  location, truncated to 200 characters.
- **REQ-0010-24**: Malformed individual records MUST yield an `ERROR` finding for
  that record without aborting the rest.

### De-duplication

- **REQ-0010-30**: A versioned mapping file (`benchmarks/prowler-map.yaml`)
  MUST map Prowler check IDs to native check IDs. A Prowler `FAIL`/`PASS`
  for a mapped check on the same resource MUST be reported as `corroborates`
  evidence on the native finding rather than a separate finding.
- **REQ-0010-31**: Disagreement between a native and a mapped Prowler result
  MUST be reported as `WARN` with both results in evidence.
- **REQ-0010-32**: Prowler checks without a mapping MUST be reported
  separately, labelled as Prowler-only coverage.

### CLI

- **REQ-0010-40**: `secassess scan gcp` and `secassess scan gke` MUST accept
  `--engine NAME` (repeatable) with `all` as the default. `all` runs every
  registered engine (currently `native` and `prowler`); engines added later are
  included automatically. `--engine native` or `--engine prowler` restricts the
  scan. Engine names are open-ended, not a fixed pair.
- **REQ-0010-41**: `scan gke` with the `prowler` engine MUST also run Prowler's
  Kubernetes provider for in-cluster assessment (RBAC, pod security), since no
  native in-cluster checks exist yet. No separate `scan kubernetes` command is
  added.
- **REQ-0010-43**: When Prowler is unavailable under the default `all`, the scan
  MUST continue with the remaining engines (REQ-0010-03); an explicitly
  requested `--engine prowler` with Prowler unavailable MUST report `SKIPPED`
  findings and a non-zero exit only if the CLI already does so for `SKIPPED`.
- **REQ-0010-42**: `secassess checks` MUST list Prowler-backed checks without
  requiring Prowler to be installed.

### Documentation

- **REQ-0010-50**: `docs/permissions.md` MUST list Prowler's required roles
  (`roles/viewer`, `roles/serviceusage.serviceUsageConsumer`, a custom role with
  `storage.buckets.getIamPolicy`, a quota project) and note that these exceed
  `roles/iam.securityReviewer`.
- **REQ-0010-51**: `docs/controls.md` MUST state that Prowler results are
  third-party and describe the native/Prowler overlap using the mapping file.
- **REQ-0010-52**: `README.md` MUST document the `prowler` extra, the `--engine`
  option and the lowered `gcp` extra floor.
- **REQ-0010-53**: The roadmap MUST be updated when implemented.

## Check catalog

| Check ID | Ref | Severity | Required evaluation |
|----------|-----|----------|---------------------|
| `prowler.gcp.<id>` | Prowler check ID plus reported CIS/other IDs | per Prowler | One finding per Prowler result. |
| `prowler.kubernetes.<id>` | Prowler check ID plus reported CIS/other IDs | per Prowler | One finding per Prowler result. |

## Design

```text
src/secassess/engines/prowler/
├── runner.py        # discovery, allow-listed env, subprocess, timeout, temp dir
├── parser.py        # OCSF JSON -> Finding, severity and status mapping
└── dedupe.py        # prowler-map.yaml based merge with native findings
src/secassess/benchmarks/prowler-map.yaml
```

Prowler checks are dynamic, so they are produced by one registered check per
target (`prowler.gcp`, `prowler.kubernetes`) that runs the subprocess once
and yields many findings, rather than one registered check per Prowler rule.
`Runner` converts unexpected exceptions to `ERROR` as usual. The engine package
has no provider SDK imports, so `secassess checks` works without Prowler.

## Acceptance criteria

- [ ] All `MUST` requirements have at least one test referencing their ID.
- [ ] Tests use recorded OCSF fixtures and a fake executable; no live calls.
- [ ] Missing executable, timeout, non-zero exit and malformed output paths are
      covered.
- [ ] Quality gate passes (lint, format, type check, tests).
- [ ] Docs updated.

## Test plan

- Packaging test asserts the pinned `prowler==` requirement and the `prowler`
  extra.
- Parser tests on OCSF fixtures: PASS, FAIL, MANUAL, muted, malformed record.
- Runner tests with a stub script: argument list, allow-listed environment,
  timeout, exit codes, temp directory cleanup, stderr truncation.
- De-duplication tests: corroborate, disagree, unmapped.
- CLI tests for the `--engine` default (`all`), restricting to one engine, and
  in-cluster Prowler checks under `scan gke`.

## Open questions

- Exact Prowler CLI flags and OCSF field names (output mode, quiet/no-banner,
  exit-code override, organisation selection, check/compliance fields) MUST be
  verified against Prowler 5.44.0 before implementation; they are not assumed
  here.
- Should the first iteration include de-duplication (REQ-0010-30..32) or ship
  Prowler as additive findings only and add the mapping in a follow-up? Without
  de-duplication, the default `all` reports overlapping native and Prowler
  findings for the same control, so the first iteration would need to label
  them clearly.
