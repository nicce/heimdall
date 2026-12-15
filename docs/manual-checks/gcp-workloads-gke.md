# Manual review: GCP workloads & GKE

Covers applications running on Google Kubernetes Engine and the GCP services they depend on: cluster architecture, access, workload identity, RBAC, pod security, network policy, secrets, software supply chain, exposure, runtime detection and data protection.

**Benchmark versions**: CIS Google Kubernetes Engine (GKE) Benchmark v1.6.0; GKE hardening guide and GKE security best practices (current version at review time). Confirm control IDs against the benchmark version you are assessing.

Placeholders: `PROJECT_ID`, `CLUSTER`, `LOCATION`, `NAMESPACE`. Run `kubectl` commands with a read-only identity (for example `roles/container.clusterViewer` plus the Kubernetes `view` ClusterRole).

## Automated coverage and limitations

`heimdall scan gke --engine native` reads Google Cloud cluster and node-pool
configuration only. It does not connect to the Kubernetes API, inspect node
files or processes, or scan image contents. The default engines add Prowler
in-cluster checks and Trivy image and workload-manifest scans, subject to their
scope, access and configuration. See the [coverage matrix](../controls.md)
and [permissions](../permissions.md). Some retired GKE checks are assessed
only by Prowler's GCP scan; see [spec 0019](../../specs/0019-native-check-retirement.md)
and the narrow supplementary coverage in
[spec 0022](../../specs/0022-prioritized-gcp-gke-coverage.md). Native checks
detect default node service accounts but do not evaluate the permissions of
custom node service accounts.
A passing report does **not** establish complete coverage of:

- Kubernetes RBAC, service-account authorization or impersonation permissions;
- Pod Security Standards, pod/container security contexts or seccomp;
- namespace isolation or whether each namespace defines NetworkPolicy resources;
- secret use inside workloads or external secret-store integration;
- deployed image provenance, contents, packages or vulnerabilities;
- Services, Ingresses or workload exposure;
- node-local files, processes, kubelet flags or operating-system state.

Complete the checks below for those surfaces, including judgement and coverage
not provided by the selected scanners.

## Cluster architecture

### `manual.gcp.gke.cluster_tenancy` – Cluster and namespace tenancy matches trust boundaries

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §5; Google Cloud – GKE enterprise multi-tenancy best practices; GKE hardening guide
- **Why it matters**: Kubernetes namespaces are a weak isolation boundary. Running workloads with different trust levels or data classifications in the same cluster or node pool increases the impact of a container escape.
- **How to verify**:
  - `gcloud container clusters list --project=PROJECT_ID` per environment project.
  - `kubectl get namespaces --show-labels` and `kubectl get nodes -L cloud.google.com/gke-nodepool`.
  - Ask: which teams and applications share a cluster? Are untrusted or internet-facing workloads separated from sensitive ones (separate node pools with taints, GKE Sandbox, or separate clusters)? Why Autopilot or Standard?
- **Expected state**: Clusters are separated by environment. Workloads with different trust levels use separate clusters or dedicated node pools, enforced with taints, tolerations and node affinity. The tenancy model is documented, and namespaces map to owning teams.
- **Evidence to collect**: Cluster inventory, namespace-to-team mapping, node pool and taint configuration, tenancy design document.

### `manual.gcp.gke.control_plane_access` – Access to the control plane is restricted

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §5.6 (cluster networking); GKE hardening guide – restrict network access to the control plane
- **Why it matters**: A publicly reachable Kubernetes API widens the attack surface for credential stuffing and API vulnerabilities.
- **How to verify**:
  - `gcloud container clusters describe CLUSTER --location=LOCATION --format="yaml(privateClusterConfig,masterAuthorizedNetworksConfig,controlPlaneEndpointsConfig)"`.
  - Ask: from where do engineers and pipelines reach the API (bastion, Connect Gateway, IAP, VPN)? Why does each authorized network exist?
- **Expected state**: The control plane public endpoint is disabled, or restricted to a small set of authorized networks or DNS-based access with IAM. Nodes are private. Pipeline and human access paths are documented.
- **Evidence to collect**: Cluster endpoint configuration, authorized network list with justification.

### `manual.gcp.gke.upgrade_process` – Clusters and nodes are kept current

- **Severity**: MEDIUM
- **References**: CIS GKE v1.6.0 §5.5 (node configuration); GKE hardening guide – upgrade your GKE infrastructure in a timely fashion
- **Why it matters**: Kubernetes and node OS vulnerabilities are fixed through upgrades. Clusters pinned to old versions or with auto-upgrade disabled collect known-exploitable issues.
- **How to verify**:
  - `gcloud container clusters describe CLUSTER --location=LOCATION --format="yaml(releaseChannel,currentMasterVersion,maintenancePolicy)"`.
  - `gcloud container node-pools list --cluster=CLUSTER --location=LOCATION --format="table(name,version,management.autoUpgrade,config.imageType)"`.
  - Ask: how are GKE security bulletins tracked? How are maintenance exclusions approved and limited?
- **Expected state**: Clusters are enrolled in a release channel with node auto-upgrade enabled, running Container-Optimized OS with Shielded Nodes. Maintenance windows and exclusions are short and justified. Security bulletins are monitored.
- **Evidence to collect**: Release channel and version per cluster, node pool settings, bulletin tracking process.

## Identity & access

### `manual.gcp.gke.workload_identity_design` – Each workload has its own least-privilege GCP identity

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §5.2 (IAM); Google Cloud – Workload Identity Federation for GKE
- **Why it matters**: Workloads sharing the node service account, or one powerful Google service account, mean that compromising any pod gives access to every workload's cloud resources.
- **How to verify**:
  - `gcloud container clusters describe CLUSTER --location=LOCATION --format="value(workloadIdentityConfig.workloadPool)"`.
  - `kubectl get serviceaccounts -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}={.metadata.annotations.iam\.gke\.io/gcp-service-account}{"\n"}{end}'`.
  - Find IAM bindings granted directly to Kubernetes principals: `gcloud asset search-all-iam-policies --scope=projects/PROJECT_ID --query="policy:principal://"`.
  - Ask: are node service accounts custom and minimal (logging, monitoring, Artifact Registry reader only)? Are any service account keys mounted as Kubernetes Secrets?
- **Expected state**: Workload Identity is enabled. Each workload has a dedicated Kubernetes service account mapped to a least-privilege identity. Nodes use a minimal custom service account, not the Compute Engine default. No service account keys are stored in the cluster. Heimdall checks that node pools do not use the default account, but does not assess the privileges of custom accounts.
- **Evidence to collect**: Workload Identity config, KSA-to-GSA mapping, node service account roles, any exceptions.

### `manual.gcp.gke.rbac_design` – Kubernetes RBAC follows least privilege

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §4.1 (RBAC and service accounts), §5.8 (authentication – Google Groups for RBAC)
- **Why it matters**: `cluster-admin` bindings, wildcard rules, and broad `secrets` or `pods/exec` access allow full cluster takeover and secret theft.
- **How to verify**:
  - `kubectl get clusterrolebindings -o wide` and `kubectl get rolebindings -A -o wide`. Look for `cluster-admin`, `system:authenticated` and `system:unauthenticated` subjects.
  - `kubectl get clusterroles -o yaml`, searching for `'*'` in verbs or resources.
  - `kubectl auth can-i --list --as=system:serviceaccount:NAMESPACE:SA` for important workload service accounts.
  - Ask: is access granted to Google Groups (Google Groups for RBAC)? How is break-glass cluster-admin handled?
- **Expected state**: `cluster-admin` is limited to a break-glass group. No bindings to `system:authenticated` beyond defaults. No wildcard roles. Reading secrets, `pods/exec` and creating pods are limited to the identities that need them. Human access goes through groups.
- **Evidence to collect**: Binding export, list of high-privilege subjects with justification, results of `auth can-i` for key service accounts.

## Workload security

### `manual.gcp.gke.pod_security` – Pod Security Standards are enforced with controlled exceptions

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §4.2 (Pod Security Standards); GKE hardening guide; Kubernetes Pod Security Standards
- **Why it matters**: Privileged containers, host namespaces, hostPath mounts and running as root make container escape and node compromise much easier.
- **How to verify**:
  - `kubectl get namespaces -L pod-security.kubernetes.io/enforce,pod-security.kubernetes.io/warn`.
  - If Policy Controller or Gatekeeper is used: `kubectl get constraints` and review enforcement actions (`deny` vs `dryrun`/`warn`).
  - `kubectl get pods -A -o json | jq -r '.items[] | select(any(.spec.containers[]; .securityContext.privileged==true)) | "\(.metadata.namespace)/\(.metadata.name)"'`.
  - Ask: how are exceptions (for example system agents needing privileges) requested and approved?
- **Expected state**: Application namespaces enforce `restricted` (at least `baseline`). Policy Controller constraints run in `deny` mode. Privileged workloads are limited to system namespaces with documented exceptions.
- **Evidence to collect**: Namespace labels, constraint list and modes, privileged workload inventory, exception register.

### `manual.gcp.gke.network_policies` – Network policies enforce least-privilege traffic

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §4.3 (CNI and network policies), §5.6 (cluster networking); GKE – GKE Dataplane V2
- **Why it matters**: By default every pod can reach every other pod and the internet, which allows lateral movement and data exfiltration after a single compromise.
- **How to verify**:
  - `gcloud container clusters describe CLUSTER --location=LOCATION --format="yaml(networkConfig.datapathProvider,networkPolicy)"`.
  - `kubectl get networkpolicies -A` and check every application namespace has a default-deny policy for ingress and egress.
  - Ask: how is egress to the internet and to on-prem restricted? Are FQDN network policies or an egress gateway used?
- **Expected state**: Network policy enforcement is active (Dataplane V2). Every application namespace has default-deny ingress and egress, with explicit allow rules for required flows. Egress to external destinations is restricted and logged.
- **Evidence to collect**: Cluster network config, network policy inventory per namespace, egress design.

### `manual.gcp.gke.secrets_management` – Secrets are stored externally and encrypted

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §4.4 (secrets management), §5.3 (Cloud KMS – application-layer secrets encryption); Google Cloud – Secret Manager best practices
- **Why it matters**: Secrets in environment variables, ConfigMaps, images or Git end up in logs, crash dumps and the hands of anyone with read access. Unrotated secrets keep a compromise going.
- **How to verify**:
  - `gcloud container clusters describe CLUSTER --location=LOCATION --format="value(databaseEncryption.state)"`.
  - Ask: where do applications get secrets from (Secret Manager via CSI driver or External Secrets, or Kubernetes Secrets created by hand)? How are secrets rotated?
  - Sample deployment manifests for `env[].value` entries that look like credentials, and for `envFrom` secret references.
- **Expected state**: Application-layer secrets encryption with Cloud KMS is enabled. Secrets are mastered in Secret Manager and delivered as mounted files, not environment variables. Rotation is automated or scheduled, and no secrets are committed to repositories or baked into images.
- **Evidence to collect**: Encryption config, secret delivery design, manifest samples, rotation procedure.

## Supply chain

### `manual.gcp.gke.image_supply_chain` – Only trusted, scanned images can be deployed

- **Severity**: HIGH
- **References**: CIS GKE v1.6.0 §5.1 (image registry and scanning); Google Cloud – Binary Authorization; Google Cloud – Artifact Analysis; SLSA
- **Why it matters**: Images pulled from public registries, or deployed without vulnerability gating and provenance checks, let malicious or vulnerable code into production.
- **How to verify**:
  - `kubectl get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' | sort -u`, then check every registry is approved.
  - `gcloud container binauthz policy export --project=PROJECT_ID`.
  - Artifact Registry → repository settings → vulnerability scanning enabled.
  - Ask: what are the vulnerability remediation SLAs? Who approves base images? Are images signed or attested in CI?
- **Expected state**: Images come only from organisation-controlled Artifact Registry repositories, referenced by digest. Vulnerability scanning is enabled with agreed SLAs. Binary Authorization enforces attestations from the trusted build pipeline in production, and break-glass use is alerted. Base images are minimal and maintained.
- **Evidence to collect**: Image registry inventory, Binary Authorization policy, scanning configuration, vulnerability SLA document.

## Exposure & runtime

### `manual.gcp.gke.ingress_exposure` – Internet exposure is inventoried and protected

- **Severity**: HIGH
- **References**: GKE hardening guide; Google Cloud – Cloud Armor best practices; Google Cloud – Identity-Aware Proxy
- **Why it matters**: Forgotten or unintentionally public services (dashboards, admin UIs, debug endpoints) are often the first thing attackers find.
- **How to verify**:
  - `kubectl get services -A --field-selector spec.type=LoadBalancer` and `kubectl get ingress,gateways.gateway.networking.k8s.io -A`.
  - `gcloud compute forwarding-rules list --project=PROJECT_ID --filter="loadBalancingScheme=EXTERNAL OR loadBalancingScheme=EXTERNAL_MANAGED"`.
  - `gcloud compute backend-services list --project=PROJECT_ID --format="table(name,securityPolicy,iap.enabled)"`.
  - Ask: which endpoints are meant to be public? Which are internal tools that should be behind IAP?
- **Expected state**: Every external endpoint is inventoried with an owner and a purpose. Public endpoints use managed TLS with a modern SSL policy and Cloud Armor (WAF and rate limiting). Internal tools sit behind IAP or are internal-only. No unintended `LoadBalancer` services exist.
- **Evidence to collect**: External endpoint inventory, Cloud Armor and SSL policy configuration, IAP settings.

### `manual.gcp.gke.runtime_detection` – Runtime threats are detected and logs are retained

- **Severity**: MEDIUM
- **References**: CIS GKE v1.6.0 §5.7 (logging); Google Cloud – Security Command Center Container Threat Detection; GKE – security posture dashboard
- **Why it matters**: Without runtime detection and workload logs, a compromised container (reverse shell, crypto-miner, kubectl exec abuse) goes unnoticed and can't be investigated.
- **How to verify**:
  - `gcloud container clusters describe CLUSTER --location=LOCATION --format="yaml(loggingConfig,monitoringConfig,securityPostureConfig)"`.
  - SCC settings: Container Threat Detection enabled.
  - Ask: are GKE audit logs (including `pods/exec`) and container logs forwarded to the SIEM? Who responds to container threat findings?
- **Expected state**: System and workload logging is enabled. Container Threat Detection and the GKE security posture dashboard are active. Kubernetes audit logs reach the central logging project and SIEM, and alerts exist for `exec` into production pods and for new privileged workloads.
- **Evidence to collect**: Logging and monitoring config, SCC service status, alert rules.

## Data & application

### `manual.gcp.gke.data_protection` – Application data is classified, encrypted and backed up

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 §5 (Cloud Storage), §6 (Cloud SQL); Google Cloud – Backup for GKE; Google Cloud Architecture Framework – data security
- **Why it matters**: Applications on GKE usually store data in Cloud SQL, Cloud Storage, persistent disks or BigQuery. Misclassified or publicly reachable data stores, or missing backups, lead to breaches or data loss.
- **How to verify**:
  - Ask each application owner for the data classification and data flow diagram (stores, external integrations).
  - `gcloud sql instances list --project=PROJECT_ID --format="table(name,settings.ipConfiguration.ipv4Enabled,settings.ipConfiguration.requireSsl,settings.backupConfiguration.enabled)"`.
  - `gcloud storage buckets list --project=PROJECT_ID --format="table(name,iamConfiguration.publicAccessPrevention,default_kms_key)"`.
  - Ask: are backups (Backup for GKE, Cloud SQL backups) tested by restore? Is CMEK required for this classification?
- **Expected state**: Data stores are inventoried with a classification. Sensitive stores use private connectivity, IAM-based authentication and CMEK where required. Public access prevention is enforced. Backups exist, are protected from deletion and are restore-tested.
- **Evidence to collect**: Data flow diagram, data store inventory with settings, last restore test record.

### `manual.gcp.gke.application_threat_model` – Applications have a current threat model

- **Severity**: MEDIUM
- **References**: Google Cloud Architecture Framework – security pillar; OpenSSF – concise guide for developing more secure software
- **Why it matters**: Infrastructure controls can't catch application logic flaws, weak service-to-service authentication or unsafe trust in upstream services.
- **How to verify**:
  - Ask for the threat model of each in-scope application and when it was last updated.
  - Ask: how do services authenticate to each other (mTLS via Cloud Service Mesh, signed tokens, network only)? How is user input validated? How are dependencies kept up to date?
  - Review the last penetration test or DAST results and the status of remediation.
- **Expected state**: Each production application has a threat model reviewed on major changes. Service-to-service calls are authenticated and authorised, not trusted because of network location. Security testing results are tracked to closure.
- **Evidence to collect**: Threat model documents, service-to-service authentication design, latest pentest summary and remediation status.

### `manual.gcp.gke.resource_governance` – Resource limits and availability controls are in place

- **Severity**: LOW
- **References**: CIS GKE v1.6.0 §4.6 (general policies); GKE – best practices for running cost-optimised and reliable workloads
- **Why it matters**: Pods without requests and limits, or namespaces without quotas, let one compromised or misbehaving workload starve others (denial of service) or run up costs, for example through crypto-mining.
- **How to verify**:
  - `kubectl get resourcequotas,limitranges -A`.
  - `kubectl get pods -A -o json | jq -r '.items[] | select(any(.spec.containers[]; .resources.limits == null)) | "\(.metadata.namespace)/\(.metadata.name)"'`.
  - `kubectl get poddisruptionbudgets -A`.
- **Expected state**: Application namespaces have ResourceQuotas and LimitRanges. Workloads set requests and limits. Critical services have PodDisruptionBudgets and multiple replicas.
- **Evidence to collect**: Quota and LimitRange export, list of pods without limits, PDB inventory.
