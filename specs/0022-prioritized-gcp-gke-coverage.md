# 0022 - Restore prioritized GCP/GKE coverage

- **Status**: Accepted
- **Created**: 2026-12-15
- **Related**: [0003](0003-gcp-foundation-checks.md),
  [0005](0005-gke-api-security-baseline.md),
  [0019](0019-native-check-retirement.md),
  [ROADMAP](../ROADMAP.md)

## Context

The Prowler 5.55.0 triage in spec 0019 identified several important gaps in
external scanner coverage. This spec adds narrow, read-only native checks for
those gaps without claiming equivalence with Prowler or restoring retired
check IDs. Existing Prowler findings remain available as supplementary
evidence.

## Goals

- Detect the prioritized firewall, Cloud SQL, audit-logging, DNS-policy and
  GKE configuration gaps through the relevant Google Cloud APIs.
- Preserve per-resource error and unavailable-data outcomes; never infer a
  secure result from missing evidence.
- Keep retired native check IDs retired so existing policies and filters do
  not silently acquire new behavior.

## Non-goals

- Replace or disable Prowler checks.
- Assess Kubernetes API objects, workload state, or node-local state.
- Assess every firewall protocol, every Cloud SQL public-access path, or all
  possible audit-log exemptions beyond the specified cases.

## Requirements

- **REQ-0022-01**: The native checks MUST use only the IDs in the control table
  below. Retired IDs recorded in spec 0019 MUST remain unregistered; new checks
  MUST NOT alias, migrate, or silently reuse their policy/filter identities.
- **REQ-0022-02**: The numeric-TCP firewall check MUST report enabled ingress
  allow rules whose effective sources include `0.0.0.0/0` or `::/0`, use
  numeric IP protocol `6`, and expose TCP port 22 or 3389. When source ranges
  are omitted or empty and neither `sourceTags` nor `sourceServiceAccounts` is
  set, it MUST apply GCP's default source range `0.0.0.0/0`. It MUST treat an
  omitted or empty ports list as all ports, support port ranges, and ignore
  disabled, egress, and deny-only rules. Uninterpretable port entries MUST
  produce an explicit non-PASS result.
- **REQ-0022-03**: The Cloud SQL check MUST report an instance when any
  `settings.ipConfiguration.authorizedNetworks[].value` parses as the IPv6-wide
  range `::/0`, including equivalent CIDR spellings. An instance without that
  range MUST pass; an empty project MUST receive a project-scoped pass. Missing
  `ipConfiguration` data MUST be `SKIPPED`, and malformed CIDRs or
  authorized-network entries MUST produce an explicit non-PASS result.
- **REQ-0022-04**: GKE cluster checks MUST assess
  `privateClusterConfig.enablePrivateNodes` and `shieldedNodes.enabled`.
  Explicit `true` MUST pass, explicit `false` MUST fail, and a missing field
  MUST produce `SKIPPED`, never `PASS`.
- **REQ-0022-05**: The GKE node-pool service-account check MUST evaluate every
  exposed node pool. An omitted or empty service account, the literal
  `default`, or a Compute Engine default service-account email matching
  `<digits>-compute@developer.gserviceaccount.com` MUST fail. A non-default
  service account MUST pass. An Autopilot cluster with no exposed node pools
  MUST produce the existing cluster-scoped `SKIPPED` result.
- **REQ-0022-06**: The GKE integrity-monitoring check MUST evaluate
  `config.shieldedInstanceConfig.enableIntegrityMonitoring` for every exposed
  node pool. Explicit `true` MUST pass, explicit `false` MUST fail, and a
  missing field MUST produce `SKIPPED`.
- **REQ-0022-07**: The audit-logging check MUST inspect the project IAM policy
  and every known ancestor policy. It MUST pass only when the policies provide
  `DATA_READ` and `DATA_WRITE` audit logging through an `allServices` config
  and no applicable audit config exempts members from either required log
  type. Missing required log types or an exemption MUST fail. An API error while reading any policy
  MUST produce an `ERROR`/`SKIPPED` result for the project, not a pass.
- **REQ-0022-08**: The DNS-logging check MUST associate each VPC network with a
  DNS policy using the complete project-scoped network resource identity, not
  the network name alone. It MUST pass a network only when a matching policy
  has logging enabled. If a network's canonical identity is unavailable, the
  result MUST be `SKIPPED` rather than pass or fail on a guessed match.
- **REQ-0022-09**: All checks MUST use the existing read-only `GcpApi`,
  follow provider error isolation, and be tested only with fake API responses;
  tests MUST NOT call live Google Cloud APIs.
- **REQ-0022-10**: The controls matrix, required-role documentation, relevant
  baseline specs, and test coverage MUST be updated for the new IDs and their
  exact references.

### Controls covered

| Check ID | Control reference(s) | Severity | Automated / Manual |
|----------|----------------------|----------|--------------------|
| `gcp.network.no_numeric_tcp_ssh_rdp_from_internet` | CIS GCP v5.0.0 3.6, 3.7 | HIGH | Automated |
| `gcp.sql.no_ipv6_wide_authorized_networks` | CIS GCP v5.0.0 6.5 | HIGH | Automated |
| `gcp.logging.required_audit_logs` | CIS GCP v5.0.0 2.1 | MEDIUM | Automated |
| `gcp.network.dns_logging_project_scoped` | CIS GCP v5.0.0 2.13 | LOW | Automated |
| `gke.network.private_nodes_configured` | CIS GKE v1.6.0 5.6.5 | HIGH | Automated |
| `gke.cluster.shielded_nodes_enabled` | CIS GKE v1.6.0 5.5.5 | MEDIUM | Automated |
| `gke.identity.node_pool_service_account_not_default` | CIS GKE v1.6.0 5.2.1 | HIGH | Automated |
| `gke.nodes.integrity_monitoring_configured` | CIS GKE v1.6.0 5.5.6 | MEDIUM | Automated |

## Design

- Add focused checks in the GCP network and SQL modules, a new GCP logging
  module, and the GKE network, identity, and node modules.
- Keep the retired IDs from spec 0019 absent. The new IDs deliberately identify
  narrower checks and therefore do not inherit old policy or filter behavior.
- Use `GcpEnvironment.Project.ancestors` to read audit policies from the
  project and known parent resources. Inherited configurations are cumulative;
  exemptions for either required log type in any applicable service config
  also fail. Existing `GcpCheck` and `GkeCheck` guards provide
  project/cluster-scoped API error outcomes.
- Match DNS policy network URLs against canonical network URLs containing the
  project ID and network name.
- Add each requirement ID to focused tests for PASS, FAIL, missing-data, and
  API-error behavior where applicable.

## Acceptance criteria

- [x] Every `MUST` requirement has focused tests referencing its ID.
- [x] Controls and permission documentation match the registered checks.
- [x] Ruff lint/format, mypy, and pytest pass.

## Test plan

- Fake API unit tests for numeric protocol 6, IPv4/IPv6 ranges, disabled and
  egress firewall rules, absent/ranged ports, and invalid port evidence.
- Fake Cloud SQL instances with and without `::/0`, missing IP configuration,
  and malformed authorized-network entries.
- GKE cluster and node-pool fixtures covering secure, insecure, missing-field,
  Autopilot, all-pool evaluation, and omitted, empty, literal-default, and
  Compute Engine default service-account cases.
- Audit-policy fixtures covering project-level and inherited configuration,
  missing log types, exemptions, malformed data, and policy-read errors.
- DNS fixtures with same-named networks in different projects and policy
  logging both enabled and disabled.
- Registry, control-document, and permissions-document consistency tests.

## Open questions

- None.
