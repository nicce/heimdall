# Manual review checklists

Some controls can't be verified by API calls alone. They depend on architecture intent, processes, organisational context or approved exceptions. These checklists tell a reviewer what to check, how to check it, what good looks like, and what evidence to collect. They complement the automated `heimdall` checks; they don't replace them.

| Scope | Checklist |
|-------|-----------|
| GCP foundation & landing zone | [gcp-foundation.md](gcp-foundation.md) |
| GCP workloads & GKE | [gcp-workloads-gke.md](gcp-workloads-gke.md) |
| GitHub & GitHub Actions | [github-actions.md](github-actions.md) |

## Running a manual review

1. **Scope.** Agree on the organisation, folders, projects, clusters, GitHub organisations and repositories in scope, plus the benchmark versions you are assessing against.
2. **Access.** Use read-only access only, such as `roles/iam.securityReviewer`, `roles/cloudasset.viewer`, `roles/container.clusterViewer` and a read-only GitHub token. Every command in these checklists is read-only.
3. **Automated first.** Run the automated scan first so the manual review can focus on judgement calls and on confirming automated findings. Treat missing external-scanner results as unknown, not `PASS`; error-level Prowler diagnostics make the invocation incomplete, and omitted settings still require manual verification.
4. **Interview.** Many entries include questions for platform, security and application owners. Record who answered and when.
5. **Record the result.** For each entry, record a status (`PASS`, `FAIL`, `WARN`, or `SKIPPED` with a reason), the evidence references and any agreed remediation and owner.
6. **Protect evidence.** Screenshots, exports and policy dumps may contain sensitive identifiers. Store them in the engagement's secure evidence store, **never in this repository**.

## Entry format

Every entry follows this structure (validated by `tests/docs/test_manual_checks.py`, spec [0002](../../specs/0002-manual-check-docs.md)):

```markdown
### `manual.<provider>.<scope>.<slug>` – Short title

- **Severity**: CRITICAL | HIGH | MEDIUM | LOW | INFO
- **References**: Benchmark section/control IDs and vendor guidance
- **Why it matters**: The risk this control addresses
- **How to verify**: Console paths, read-only commands and interview questions
- **Expected state**: What good looks like
- **Evidence to collect**: What to keep to support the conclusion
```

- **IDs** follow the same pattern as automated check IDs, in the `manual.` namespace, so tooling can later report them as `MANUAL` findings. IDs are stable: never rename one. Retire an entry by marking it deprecated instead.
- **Severity** shows the impact if the control is missing. It uses the same scale as the automated checks.
- **References** give CIS section numbers (for example `CIS GKE v1.5.0 §4.1`) unless the exact control ID is certain. CIS renumbers controls between releases, so confirm IDs against the licensed benchmark version you use. Entries summarise controls in our own words and don't reproduce CIS text.

## Contributing

Add or change entries in the relevant checklist, keep the field order exactly as shown above, and run the quality gate (see [AGENTS.md](../../AGENTS.md)).
