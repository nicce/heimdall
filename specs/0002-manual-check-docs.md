# 0002 – Manual review checklists

- **Status**: Implemented
- **Created**: 2026-10-07
- **Related**: AGENTS.md roadmap step 3, spec [0001](0001-core-scaffold.md)

## Context

Many controls cannot be verified by API calls alone. They need human judgement about architecture, processes, organisational context or intent (for example "is the resource hierarchy aligned with the org structure?" or "who approves production deployments?"). CIS also marks several controls as *Manual*. Reviewers need a consistent, reusable checklist per scope that tells them what to check, how, what good looks like and what evidence to collect.

The checklists should be structured so they can later be loaded by tooling, for example to emit `MANUAL` findings in reports or to build the coverage matrix in `docs/controls.md`.

## Goals

- One manual-review checklist per scope:
  - GCP foundation & landing zone
  - GCP workloads & GKE
  - GitHub & GitHub Actions
- A consistent, machine-parseable entry format with stable IDs.
- An index page explaining how to run a manual review and how entries are structured.
- An automated test that validates the structure of all checklists.

## Non-goals

- Automated checks (roadmap steps 4–6).
- Loading checklists into the runner or emitting `MANUAL` findings (future spec).
- `docs/controls.md` coverage matrix and `docs/permissions.md` (roadmap step 7).
- Reproducing CIS benchmark text. Entries reference control IDs and summarise in our own words only (CIS content is licensed).

## Requirements

- **REQ-0002-01**: Checklists MUST exist at `docs/manual-checks/gcp-foundation.md`, `docs/manual-checks/gcp-workloads-gke.md` and `docs/manual-checks/github-actions.md`. An index MUST exist at `docs/manual-checks/README.md` and link to all three.
- **REQ-0002-02**: Each entry MUST be a level-3 heading of the form ``### `<id>` – <title>``. The `<id>` MUST match the check ID pattern from REQ-0001-15 and start with `manual.<provider>.<scope>.` where the prefix is `manual.gcp.foundation.`, `manual.gcp.gke.` or `manual.github.actions.`, matching the file it is in.
- **REQ-0002-03**: Entry IDs MUST be unique across all checklists.
- **REQ-0002-04**: Each entry MUST contain these bold-labelled fields, in order: **Severity** (a `Severity` value from spec 0001), **References**, **Why it matters**, **How to verify**, **Expected state**, **Evidence to collect**. None of them may be empty.
- **REQ-0002-05**: **References** MUST cite at least one control: a CIS benchmark section or control ID with the benchmark name, or a named vendor best-practice source (Google Cloud, GitHub, OpenSSF, SLSA).
- **REQ-0002-06**: Each checklist MUST state which benchmark versions it references.
- **REQ-0002-07**: Each checklist SHOULD cover these areas:
  - **GCP foundation**: resource hierarchy, identity and access governance, privileged and break-glass access, networking and segmentation, logging and detection, key management, org policies, incident response, billing and quotas.
  - **GKE / workloads**: cluster architecture and isolation, workload identity and RBAC, secrets, supply chain and images, runtime security, data protection, exposure and ingress.
  - **GitHub**: org governance, access and identity, branch and review policies, Actions workflow security, runners, secrets and OIDC to GCP, third-party apps and actions, release and deployment.
- **REQ-0002-08**: AGENTS.md's manual check template MUST match the field list in REQ-0002-04.

## Design

```
docs/manual-checks/
├── README.md               # how to run a manual review, entry format, ID scheme, index
├── gcp-foundation.md
├── gcp-workloads-gke.md
└── github-actions.md
```

Entry format:

```markdown
### `manual.gcp.foundation.resource_hierarchy` – Resource hierarchy reflects trust boundaries

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 §1; Google Cloud enterprise foundations blueprint – resource hierarchy
- **Why it matters**: ...
- **How to verify**: ...
- **Expected state**: ...
- **Evidence to collect**: ...
```

- **IDs use the same pattern as automated checks** (`manual.` namespace). This lets future tooling register them as checks that emit `MANUAL` findings without renaming.
- **Benchmark references use section numbers** (for example `CIS GKE v1.6.0 §4.1`) unless the exact control ID is certain. Reviewers MUST confirm IDs against the licensed benchmark version they use. Each checklist says so.
- **How to verify** gives concrete console paths, `gcloud`/`kubectl`/`gh` commands (read-only) and interview questions.
- A pytest module (`tests/docs/test_manual_checks.py`) parses the Markdown and enforces REQ-0002-01 to -06 and -08.

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] Quality gate passes (lint, format, type check, tests).
- [x] AGENTS.md and README.md link to the checklists.

## Test plan

`tests/docs/test_manual_checks.py` reads the four Markdown files and:

- asserts the files and index links exist (01)
- extracts headings and asserts the ID format and prefix (02) and uniqueness (03)
- asserts fields are present, ordered and non-empty, and that Severity is valid (04)
- asserts References name a known framework (05)
- asserts the benchmark version statement is present (06)
- asserts the AGENTS.md template lists the same fields (08)

REQ-0002-07 is a SHOULD, verified by review.

## Open questions

- None.
