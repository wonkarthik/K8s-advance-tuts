# Production-Grade Kyverno Policies for Kubernetes

This repository contains a curated collection of **Top  Production-Ready Kyverno Policies**. These policies are designed to secure, govern, and automate Kubernetes clusters across on-premise and cloud environments (EKS, AKS, GKE).



## 📋 Categories

The policies are organized into 5 logical groups:

1.  **🔒 Security (High Severity):** Strict enforcement of Pod Security Standards (no root, no privileged, etc.).
2.  **🛡️ Best Practices (Audit Mode):** Guardrails for resource limits, probes, and labels.
3.  **🤖 Automation (Mutation):** Auto-injecting sidecars, labels, and setting image pull policies.
4.  **🏭 Generation (Multi-Tenancy):** Auto-provisioning NetworkPolicies and Quotas for new Namespaces.
5.  **🌐 Ingress & Networking:** Ensuring unique paths, hostnames, and TLS enforcement.

---

## 🚀 Prerequisites

Before applying these policies, ensure Kyverno is installed on your cluster.

```bash
# Add Kyverno Helm Repo
helm repo add kyverno [https://kyverno.github.io/kyverno/](https://kyverno.github.io/kyverno/)

# Install Kyverno (High Availability mode recommended for Prod)
helm install kyverno kyverno/kyverno -n kyverno --create-namespace --set replicaCount=3 

# Kyverno Policy Library

These policies are categorized into **Security**, **Operations/Best Practices**, and **Multi-Tenancy**.
```
## Prerequisites

**Install Kyverno:**

```bash
helm repo add kyverno [https://kyverno.github.io/kyverno/](https://kyverno.github.io/kyverno/)
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
```

---
# Kyverno Policy Library

This repository contains a comprehensive collection of **40 Kyverno policies** categorized into Security, Operations, Multi-Tenancy, Advanced Governance, and Day-2 Automation.

## Prerequisites

**Install Kyverno via Helm:**

```bash
helm repo add kyverno [https://kyverno.github.io/kyverno/](https://kyverno.github.io/kyverno/)
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
```

---

## Section 1: Security Enforcement (Top Priority)

### 1. Disallow Root User
**Use Case:** Prevents containers from running as root (UID 0) to minimize the impact of container breakouts.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-root-user
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: check-run-as-non-root
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "Running as root is not allowed. Set runAsNonRoot to true."
        pattern:
          spec:
            securityContext:
              runAsNonRoot: true
            containers:
              - securityContext:
                  runAsNonRoot: true
```

### 2. Disallow Privileged Containers
**Use Case:** Prevents "privileged" mode which gives the container nearly full host access.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged
spec:
  validationFailureAction: Enforce
  rules:
    - name: privileged-containers
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "Privileged mode is disabled."
        pattern:
          spec:
            containers:
              - securityContext:
                  privileged: false
```

### 3. Require Read-Only Root Filesystem
**Use Case:** Forces an immutable infrastructure pattern. Attackers cannot write malicious binaries to disk.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-readonly-rootfs
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-readOnlyRootFilesystem
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "Root filesystem must be read-only."
        pattern:
          spec:
            containers:
              - securityContext:
                  readOnlyRootFilesystem: true
```

### 4. Restrict Image Registries
**Use Case:** Only allow images from your trusted private registry to prevent pulling public, unverified images.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-registries
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "Images may only be pulled from my-trusted-registry.io."
        pattern:
          spec:
            containers:
              - image: "my-trusted-registry.io/*"
```

### 5. Disallow Host Namespaces
**Use Case:** Prevents Pods from sharing the host's PID, IPC, or Network namespaces.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-host-namespaces
spec:
  validationFailureAction: Enforce
  rules:
    - name: host-namespaces
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "Sharing host namespaces is disallowed."
        pattern:
          spec:
            hostPID: false
            hostIPC: false
            hostNetwork: false
```

### 6. Verify Image Signatures (Cosign)
**Use Case:** Supply Chain Security. Ensures only images signed by your private key can be deployed.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image
spec:
  validationFailureAction: Enforce
  rules:
    - name: verify-signature
      match:
        any:
        - resources:
            kinds:
            - Pod
      verifyImages:
      - imageReferences:
        - "ghcr.io/my-org/*"
        attestors:
        - entries:
          - keys:
              publicKeys: |
                -----BEGIN PUBLIC KEY-----
                (Your Public Key Here)
                -----END PUBLIC KEY-----
```

### 7. Disallow Default Namespace
**Use Case:** Enforces organization by preventing deployments in the default namespace.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-default-namespace
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-namespace
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "Using 'default' namespace is not allowed."
        pattern:
          metadata:
            namespace: "!default"
```

---

## Section 2: Best Practices & Stability

### 8. Disallow :latest Tag
**Use Case:** Ensures reproducibility. The `:latest` tag is mutable and dangerous in production.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-latest-tag
spec:
  validationFailureAction: Enforce
  rules:
    - name: require-specific-tag
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "The ':latest' tag is mutable and forbidden."
        pattern:
          spec:
            containers:
              - image: "!*:latest"
```

### 9. Require Liveness & Readiness Probes
**Use Case:** Ensures applications are restarted if they freeze.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-probes
spec:
  validationFailureAction: Audit
  rules:
    - name: validate-probes
      match:
        any:
        - resources:
            kinds:
            - Deployment
            - StatefulSet
      validate:
        message: "Liveness and Readiness probes are required."
        pattern:
          spec:
            template:
              spec:
                containers:
                  - livenessProbe:
                      periodSeconds: "?*"
                    readinessProbe:
                      periodSeconds: "?*"
```

### 10. Require Resource Limits and Requests
**Use Case:** Prevents "noisy neighbor" problems.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-requests-limits
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-resources
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "CPU and Memory requests/limits are required."
        pattern:
          spec:
            containers:
              - resources:
                  requests:
                    memory: "?*"
                    cpu: "?*"
                  limits:
                    memory: "?*"
```

### 11. Disallow NodePort Services
**Use Case:** Security risk. Use LoadBalancer or Ingress instead.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-nodeport
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-service-type
      match:
        any:
        - resources:
            kinds:
            - Service
      validate:
        message: "NodePort services are not allowed."
        pattern:
          spec:
            type: "!NodePort"
```

### 12. Require Unique Ingress Hostnames
**Use Case:** Prevents conflicts where two teams claim the same URL.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: unique-ingress-host
spec:
  validationFailureAction: Enforce
  rules:
    - name: check-hosts
      match:
        any:
        - resources:
            kinds:
            - Ingress
      validate:
        message: "Ingress host must be unique."
        deny:
          conditions:
            all:
            - key: "{{ request.object.spec.rules[].host }}"
              operator: AnyIn
              value: "{{ request.oldObject.spec.rules[].host || [] }}"
```

### 13. Require Minimum Replicas
**Use Case:** Ensures High Availability (HA).

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-min-replicas
spec:
  validationFailureAction: Audit
  rules:
    - name: check-replicas
      match:
        any:
        - resources:
            kinds:
            - Deployment
      validate:
        message: "Production deployments must have at least 2 replicas."
        pattern:
          spec:
            replicas: ">1"
```

---

## Section 3: Automation & Mutation

### 14. Mutate ImagePullPolicy to 'Always'
**Use Case:** Ensures Pods always check the registry for the latest version of a tag.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: always-pull-images
spec:
  rules:
    - name: set-image-pull-policy
      match:
        any:
        - resources:
            kinds:
            - Pod
      mutate:
        patchStrategicMerge:
          spec:
            containers:
              - (image): "*"
                imagePullPolicy: "Always"
```

### 15. Add Safe-to-Evict Annotation
**Use Case:** Allows Karpenter/Autoscaler to move pods using local storage.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: add-safe-to-evict
spec:
  rules:
    - name: annotate-empty-dir
      match:
        any:
        - resources:
            kinds:
            - Pod
      mutate:
        patchStrategicMerge:
          metadata:
            annotations:
              +(cluster-autoscaler.kubernetes.io/safe-to-evict): "true"
```

### 16. Require Cost Labels
**Use Case:** Enforces billing accountability.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-labels
spec:
  validationFailureAction: Enforce
  rules:
    - name: check-team-label
      match:
        any:
        - resources:
            kinds:
            - Deployment
      validate:
        message: "Label 'cost-center' is required."
        pattern:
          metadata:
            labels:
              cost-center: "?*"
```

---

## Section 4: Multi-Tenancy Basics

### 17. Generate Network Policies
**Use Case:** "Secure by Default" for new namespaces.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: generate-default-network-policy
spec:
  rules:
    - name: generate-policy
      match:
        any:
        - resources:
            kinds:
            - Namespace
      generate:
        kind: NetworkPolicy
        apiVersion: networking.k8s.io/v1
        name: default-deny-all
        namespace: "{{request.object.metadata.name}}"
        synchronize: true
        data:
          spec:
            podSelector: {}
            policyTypes:
            - Ingress
            - Egress
```

### 18. Generate Resource Quotas
**Use Case:** Limits resource consumption per namespace.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: generate-quota
spec:
  rules:
    - name: generate-resource-quota
      match:
        any:
        - resources:
            kinds:
            - Namespace
      generate:
        kind: ResourceQuota
        apiVersion: v1
        name: default-quota
        namespace: "{{request.object.metadata.name}}"
        data:
          spec:
            hard:
              requests.cpu: "4"
              requests.memory: "16Gi"
              limits.cpu: "8"
              limits.memory: "32Gi"
```

### 19. Inject Linkerd/Istio Sidecars
**Use Case:** Automatically adds the label required to inject a Service Mesh sidecar.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: inject-sidecar
spec:
  rules:
    - name: add-sidecar-label
      match:
        any:
        - resources:
            kinds:
            - Namespace
            selector:
              matchLabels:
                mesh-enabled: "true"
      mutate:
        patchStrategicMerge:
          metadata:
            labels:
              istio-injection: enabled
```

### 20. Disallow HostPath Volumes
**Use Case:** Prevents security risks and ensures portability by blocking node-level mounts.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-host-path
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-host-path
      match:
        any:
        - resources:
            kinds:
            - Pod
      validate:
        message: "HostPath volumes are forbidden."
        pattern:
          spec:
            volumes:
              - hostPath: null
```

---

## Section 5: Advanced Governance & Protection

### 21. Prevent Deletion of Critical Resources
**Use Case:** Prevent accidental deletion of critical production namespaces or databases (e.g., "production-db") by anyone other than cluster admins.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: block-critical-deletion
spec:
  validationFailureAction: Enforce
  rules:
  - name: block-deletes-protected
    match:
      any:
      - resources:
          selector:
            matchLabels:
              policy.kyverno.io/protected: "true"
    exclude:
      any:
      - clusterRoles:
        - cluster-admin
    validate:
      message: "Deleting this protected resource is forbidden."
      deny:
        conditions:
          all:
          - key: "{{request.operation}}"
            operator: Equals
            value: DELETE
```

### 22. Enforce Ingress HTTPS (TLS)
**Use Case:** Ensure no application is exposed over HTTP. Forces TLS configuration in the Ingress resource.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-ingress-tls
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-tls
    match:
      any:
      - resources:
          kinds:
          - Ingress
    validate:
      message: "Ingress must have TLS configured."
      pattern:
        spec:
          tls:
          - hosts:
            - "?*"
            secretName: "?*"
```

### 23. Unique Ingress Paths
**Use Case:** Prevents "path hijacking" where two different teams try to claim `/api/v1` on the same host, causing routing conflicts.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: unique-ingress-path
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-path
    match:
      any:
      - resources:
          kinds:
          - Ingress
    validate:
      message: "Ingress path must be unique across the cluster."
      deny:
        conditions:
          all:
          - key: "{{ request.object.spec.rules[].http.paths[].path }}"
            operator: AnyIn
            value: "{{ request.oldObject.spec.rules[].http.paths[].path || [] }}"
```

### 24. Block Deprecated APIs
**Use Case:** Prevents deployment of manifests using old API versions to prepare for Kubernetes upgrades.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: block-deprecated-apis
spec:
  validationFailureAction: Audit
  rules:
  - name: validate-api-versions
    match:
      any:
      - resources:
          kinds:
          - Ingress
          - CronJob
    validate:
      message: "Use networking.k8s.io/v1 for Ingress and batch/v1 for CronJob."
      deny:
        conditions:
          any:
          - key: "{{ request.object.apiVersion }}"
            operator: AnyIn
            value: 
            - extensions/v1beta1
            - batch/v1beta1
```

### 25. Enforce Approved Storage Classes
**Use Case:** Prevent users from using expensive or unapproved storage (e.g., preventing "azurefile-premium" if not authorized).

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-storageclass
spec:
  validationFailureAction: Enforce
  rules:
  - name: validate-storageclass
    match:
      any:
      - resources:
          kinds:
          - PersistentVolumeClaim
    validate:
      message: "Only 'managed-standard' or 'managed-premium' storage classes are allowed."
      pattern:
        spec:
          storageClassName: "managed-standard | managed-premium"
```

---

## Section 6: Automation & Efficiency 

### 26. Sync Image Pull Secrets (Registry Credentials)
**Use Case:** Automatically copies your `acr-credential` or `regcred` secret from the default namespace to every new namespace.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: sync-secrets
spec:
  rules:
  - name: sync-image-pull-secret
    match:
      any:
      - resources:
          kinds:
          - Namespace
    generate:
      apiVersion: v1
      kind: Secret
      name: regcred
      namespace: "{{request.object.metadata.name}}"
      synchronize: true
      clone:
        namespace: default
        name: regcred
```

### 27. Clean Up Stale Resources (TTL)
**Use Case:** Automatically delete temporary pods (like debug pods) after a set time (e.g., 2 hours).

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: add-ttl-label
spec:
  rules:
  - name: add-ttl-to-debug-pods
    match:
      any:
      - resources:
          kinds:
          - Pod
          selector:
            matchLabels:
              type: debug
    mutate:
      patchStrategicMerge:
        metadata:
          labels:
            cleanup.kyverno.io/ttl: "2h"
```

### 28. Add Karpenter "Do Not Disrupt" Annotation
**Use Case:** Protects critical stateful workloads (like databases) from being moved/deleted by Karpenter node scaling.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: karpenter-do-not-disrupt
spec:
  rules:
  - name: protect-db-workloads
    match:
      any:
      - resources:
          kinds:
          - Pod
          selector:
            matchLabels:
              app: database
    mutate:
      patchStrategicMerge:
        metadata:
          annotations:
            karpenter.sh/do-not-disrupt: "true"
```

### 29. Force Pod Topology Spread Constraints
**Use Case:** High Availability. Ensures replicas are spread across different Availability Zones (AZs) automatically.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: force-topology-spread
spec:
  rules:
  - name: add-topology-spread
    match:
      any:
      - resources:
          kinds:
          - Deployment
    mutate:
      patchStrategicMerge:
        spec:
          template:
            spec:
              topologySpreadConstraints:
              - maxSkew: 1
                topologyKey: topology.kubernetes.io/zone
                whenUnsatisfiable: ScheduleAnyway
                labelSelector:
                  matchLabels:
                    app: "{{ request.object.spec.template.metadata.labels.app }}"
```

### 30. Inject Environment Variables from ConfigMap
**Use Case:** Standardize logging or tracing config. Injects a global ConfigMap into all pods as env vars.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: inject-env-vars
spec:
  rules:
  - name: inject-logging-env
    match:
      any:
      - resources:
          kinds:
          - Pod
    mutate:
      patchStrategicMerge:
        spec:
          containers:
          - (name): "*"
            envFrom:
            - configMapRef:
                name: global-logging-config
                optional: true
```

---

## Section 7: Observability & Standards

### 31. Enforce Prometheus ServiceMonitor Labels
**Use Case:** Ensures ServiceMonitors have the correct `release: prometheus` label so the Prometheus Operator scrapes them.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: enforce-servicemonitor-label
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-prometheus-label
    match:
      any:
      - resources:
          kinds:
          - ServiceMonitor
          apiVersion: [monitoring.coreos.com/v1](https://monitoring.coreos.com/v1)
    validate:
      message: "ServiceMonitor must have label 'release: prometheus'."
      pattern:
        metadata:
          labels:
            release: prometheus
```

### 32. Require Owner Annotation
**Use Case:** Every Deployment must have an email annotation for the owner. Helpful for contacting teams about bad deployments.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-owner-annotation
spec:
  validationFailureAction: Audit
  rules:
  - name: check-owner
    match:
      any:
      - resources:
          kinds:
          - Deployment
    validate:
      message: "Annotation 'contacts/owner-email' is required."
      pattern:
        metadata:
          annotations:
            contacts/owner-email: "?*@company.com"
```

### 33. Disallow 'LoadBalancer' Service (Force Ingress)
**Use Case:** Cost saving. Prevents developers from creating expensive Cloud Load Balancers for every service. Forces use of Ingress Controller.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: deny-loadbalancer-services
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-service-type
    match:
      any:
      - resources:
          kinds:
          - Service
    validate:
      message: "Type LoadBalancer is prohibited. Use Ingress instead."
      pattern:
        spec:
          type: "!LoadBalancer"
```

### 34. Validate Image Signature (Advanced: Keyless/Cosign)
**Use Case:** Supply chain security. Ensures images are signed using Sigstore/Cosign keyless signing (checking OIDC issuer).

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-keyless
spec:
  validationFailureAction: Enforce
  rules:
  - name: verify-gh-action-sig
    match:
      any:
      - resources:
          kinds:
          - Pod
    verifyImages:
    - imageReferences:
      - "ghcr.io/my-org/*"
      attestors:
      - entries:
        - keyless:
            issuer: "[https://token.actions.githubusercontent.com](https://token.actions.githubusercontent.com)"
            subject: "[https://github.com/my-org/](https://github.com/my-org/)*"
```

### 35. Block Mounting Docker Socket
**Use Case:** Critical Security. Prevents access to `/var/run/docker.sock`, which grants root access to the node.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: block-docker-socket
spec:
  validationFailureAction: Enforce
  rules:
  - name: validate-volumes
    match:
      any:
      - resources:
          kinds:
          - Pod
    validate:
      message: "Mounting docker socket is forbidden."
      pattern:
        spec:
          =(volumes):
          - =(hostPath):
              path: "!/var/run/docker.sock"
```

---

## Section 8: Multi-Tenancy & Resource Isolation

### 36. Restrict External IPs in Services
**Use Case:** Prevents vulnerabilities (CVE-2020-8554) where users can intercept traffic by setting arbitrary ExternalIPs on Services.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-external-ips
spec:
  validationFailureAction: Enforce
  rules:
  - name: no-external-ips
    match:
      any:
      - resources:
          kinds:
          - Service
    validate:
      message: "Setting externalIPs is not allowed."
      pattern:
        spec:
          externalIPs: null
```

### 37. Generate Default LimitRange
**Use Case:** Instead of quotas (total cap), LimitRange sets default CPU/Mem for containers that forget to specify them.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: generate-limitrange
spec:
  rules:
  - name: generate-limits
    match:
      any:
      - resources:
          kinds:
          - Namespace
    generate:
      kind: LimitRange
      name: default-limits
      namespace: "{{request.object.metadata.name}}"
      data:
        spec:
          limits:
          - default:
              memory: 512Mi
              cpu: 500m
            defaultRequest:
              memory: 256Mi
              cpu: 100m
            type: Container
```

### 38. Require 'app' and 'version' Labels
**Use Case:** Essential for selector matching in Services and Deployments, and for tools like Kiali/Istio to visualize traffic.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-standard-labels
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-labels
    match:
      any:
      - resources:
          kinds:
          - Pod
    validate:
      message: "Labels 'app' and 'version' are required."
      pattern:
        metadata:
          labels:
            app: "?*"
            version: "?*"
```

### 39. Mutate 'ImagePullPolicy' to IfNotPresent (Dev)
**Use Case:** In Dev environments, reduce bandwidth/costs by not pulling images if they exist locally. (Opposite of Prod 'Always').

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: set-pull-ifnotpresent
spec:
  rules:
  - name: set-policy
    match:
      any:
      - resources:
          kinds:
          - Pod
          namespaces:
          - "dev-*"
    mutate:
      patchStrategicMerge:
        spec:
          containers:
          - (image): "*"
            imagePullPolicy: "IfNotPresent"
```

### 40. Block 'NodePort' Range
**Use Case:** Even if NodePorts are allowed, restrict them to a safe range to avoid conflicts with system ports.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-nodeport-range
spec:
  validationFailureAction: Enforce
  rules:
  - name: validate-nodeport
    match:
      any:
      - resources:
          kinds:
          - Service
    validate:
      message: "NodePort must be between 30000-32767."
      pattern:
        spec:
          ports:
          - nodePort: ">29999 & <32768"
```

---

## 🛠️ Installation & Usage

### 1. Apply the Policies
Apply the policy bundle to your cluster.

```bash
kubectl apply -f prod-policies.yaml
```

### 2. Verify Policy Installation
Ensure the ClusterPolicies are active and in the `Ready` state.

```bash
kubectl get clusterpolicy
```

**Expected Output:**

```plaintext
NAME                   BACKGROUND   ACTION    READY   AGE
prod-automation        false        mutate    True    1m
prod-best-practices    true         audit     True    1m
prod-generation        true         generate  True    1m
prod-ingress-checks    true         enforce   True    1m
prod-security-baseline true         enforce   True    1m
```

### 3. Check Policy Reports (Audit Results)
For policies set to `Audit` (like Best Practices), Kyverno creates a `PolicyReport`. Use this to see violations without breaking running applications.

```bash
kubectl get policyreports -A
```

---
## 🛑 Policy Details (Summary by Section)

| Section | Category Name | Severity | Primary Actions | Description |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Security Enforcement** | Critical | Enforce | **Top Priority.** Blocks root users, privileged containers, host namespaces, and mandates trusted image registries/signatures. |
| **2** | **Best Practices** | Medium | Enforce / Audit | Ensures stability via probes, resource requests/limits, unique ingress hosts, and immutable tags. |
| **3** | **Automation & Mutation** | Low | Mutate | **Auto-Fixes.** Automatically sets `ImagePullPolicy`, adds eviction annotations for autoscaling, and enforces cost labels. |
| **4** | **Multi-Tenancy Basics** | High | Generate / Mutate | **Tenant Setup.** Generates default NetworkPolicies and ResourceQuotas; injects Service Mesh sidecars. |
| **5** | **Advanced Governance** | High | Enforce | **Protection.** Prevents deletion of critical resources, mandates Ingress TLS, and blocks deprecated APIs. |
| **6** | **(Efficiency)** | Low | Generate / Mutate | **Maintenance.** Syncs image pull secrets, adds TTL for stale pod cleanup, and forces topology spread constraints. |
| **7** | **Observability** | Medium | Enforce / Audit | **Standards.** Enforces Prometheus labels, owner email annotations, and blocks Docker socket mounts. |
| **8** | **Resource Isolation** | Medium | Enforce / Generate | **Hardening.** Restricts External IPs, generates default LimitRanges, and restricts NodePort ranges. |