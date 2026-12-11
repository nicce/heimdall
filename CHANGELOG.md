# Changelog

## [0.2.0]

### Added

- Add Trivy 0.77.0 content scanning for container images, GitHub repositories
  and GKE workload manifests. Trivy runs by default for GKE, GitHub and combined
  assessments; see the [content scanning guide](README.md#content-scanning-trivy)
  for targets, credentials and offline options.
- Bundle a checksum-verified Trivy executable for supported Linux and macOS
  platforms. A standard install now includes the scanner tools and Google SDKs.
- Add repository security scanning with zizmor, Bandit and Prowler IaC, and
  configure Dependabot updates.

### Changed and migration notes

- **Breaking:** Retire overlapping native GCP, GKE and GitHub checks in favor
  of Prowler or zizmor. Native-only scans no longer assess the retired
  settings. Replacement checks can differ in scope, permissions, behavior and
  findings; some coverage has no equivalent replacement. Review the
  [retirement mapping and gaps](specs/0019-native-check-retirement.md), update
  explicit check filters and policy decisions, and reassess resource identities.
  Old IDs are not translated automatically.
- **Breaking:** Remove the `--monitoring-project` option. Prowler handles
  aggregated logging differently; see the retirement mapping above.
- **Breaking:** Remove the `gcp`, `github` and `prowler` installation extras.
  Install without extras; scanner dependencies are now included by default.
- Update dependencies and CI actions. Replace the CodeQL workflow with explicit
  security scans.

### Fixed

- Match service account email domains on domain boundaries rather than
  substrings.

### Known limitations

- Scanner replacements are not necessarily equivalent and may omit findings
  when settings are unavailable. Review the documented gaps and manual checks.
- Signed container images are not published to a registry.

[0.2.0]: https://github.com/nicce/heimdall/compare/v0.1.0...v0.2.0
