# Production-Grade Kyverno Policies for Kubernetes

This repository contains a curated collection of **Top 20 Production-Ready Kyverno Policies**. These policies are designed to secure, govern, and automate Kubernetes clusters across on-premise and cloud environments (EKS, AKS, GKE).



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

## Prerequisites

**Install Kyverno:**

```bash
helm repo add kyverno [https://kyverno.github.io/kyverno/](https://kyverno.github.io/kyverno/)
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
```

---

## Category 1: Security Enforcement (Top Priority)

### 1. Disallow Root User
**Use Case:** Prevents containers from running as root (UID 0) to minimize the impact of container breakouts.
**Behavior:** Blocks Pods unless `runAsNonRoot: true` is set.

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
**Output:** `Error from server: admission webhook "validate.kyverno.svc-fail" denied the request: Running as root is not allowed.`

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
**Use Case:** Only allow images from your trusted private registry (e.g., ACR, ECR, Harbor) to prevent pulling public, unverified images.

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

### 5. Disallow Host Namespaces (PID, IPC, Network)
**Use Case:** Prevents Pods from sharing the host's process or network namespace, which is a common escalation path.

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

## Category 2: Best Practices & Stability

### 8. Disallow :latest Tag
**Use Case:** Ensures reproducibility. The `:latest` tag is mutable and can break production if the underlying image changes unexpectedly.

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
**Use Case:** Ensures applications are restarted if they freeze and are removed from load balancers if overloaded.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-probes
spec:
  validationFailureAction: Audit # Start with Audit to avoid breaking existing apps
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
**Use Case:** Prevents "noisy neighbor" problems where one pod consumes all Node CPU/RAM. Essential for autoscaling.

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
**Use Case:** In Cloud/Prod, NodePort opens ports on every node, which is a security risk. Use LoadBalancer or Ingress instead.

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
**Use Case:** Prevents conflicts where two teams accidentally claim the same URL (e.g., app.example.com).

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

### 13. Require Minimum Replicas (High Availability)
**Use Case:** Ensures critical apps typically have at least 2 replicas for redundancy.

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

## Category 3: Automation & Mutation (Auto-Fixing)

### 14. Mutate ImagePullPolicy to 'Always'
**Use Case:** Ensures Pods always check the registry for the latest version of a tag (unless immutable tags are strictly enforced).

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
**Output:** The pod spec is automatically updated during creation; the user doesn't see an error.

### 15. Add Safe-to-Evict Annotation (Karpenter/Autoscaler)
**Use Case:** Important for Karpenter or Cluster Autoscaler. Pods using local storage (like emptyDir) are often blocked from eviction. This forces them to be evictable.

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

### 16. Require Labels (Cost Allocation/Ownership)
**Use Case:** Enforces that every Deployment has an owner or cost-center label for billing.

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

## Category 4: Multi-Tenancy (Generation)

### 17. Generate Network Policies for New Namespaces
**Use Case:** "Secure by Default." Automatically creates a "Deny All" NetworkPolicy whenever a new Namespace is created.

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
**Output:** When you run `kubectl create ns team-a`, Kyverno automatically creates the NetworkPolicy inside it.

### 18. Generate Resource Quotas
**Use Case:** Prevents a single team/namespace from consuming the entire cluster's resources.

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
**Use Case:** Automatically adds the label required to inject a Service Mesh sidecar for specific namespaces.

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
**Use Case:** Prevents Pods from mounting directories from the underlying Node. In cloud environments (Azure/AWS), this breaks pod portability and is a security risk.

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