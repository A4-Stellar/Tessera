# Tessera Kubernetes Operator (`TesseraOperator`)

Custom Kubernetes Operator automating the deployment, scaling, database migration, and health monitoring of Tessera indexers and docs clusters.

## Features

1. **Custom Resource Definitions (CRDs)**:
   - `TesseraIndexer` (`operator.tessera.io/v1alpha1`): Manages indexer replicas, autoscaling, and database migrations.
   - `TesseraDocs` (`operator.tessera.io/v1alpha1`): Manages documentation deployment and TLS ingress routing.

2. **Automated Schema Migration Preflight**:
   - Executes pre-rollout database migration jobs (`batch/v1 Job`) prior to updating indexer container images.
   - Holds rolling container updates while migrations are running to prevent schema mismatch downtime.
   - Aborts deployments if database migrations fail.

3. **Dynamic Pod Autoscaling**:
   - Calculates target replicas based on dual metrics:
     - **CPU Utilization**: dynamically scales up when average pod CPU exceeds `targetCpuUtilizationPercentage`.
     - **WebSocket Connections**: automatically distributes incoming client streaming sessions when connections per pod exceed `targetWebSocketConnectionsPerPod`.
   - Protects against flapping with scale-up and scale-down cooldown timers.

4. **Soroban Registry Watching & Canary Rollouts** (`controllers/rollout_controller.go`):
   - `spec.registryContractId` is read every reconcile. A change of the contract's WASM hash (an on-chain upgrade) sets `ContractUpgradeDetected`, regenerates the `<name>-config` ConfigMap and starts a rollout.
   - `spec.autoDiscoverAssets` writes every asset the registry lists to the ConfigMap as `DISCOVERED_ASSETS`.
   - `spec.canaryRollout` replaces the direct Deployment image update with an Argo Rollout canary. Steps default to `[25, 100]`, and an `AnalysisRun` of the chart's `<name>-p99-duration` template (`analysis-templates.yaml`) gates each step. If a step fails because `rwa_http_request_duration_seconds` p99 breaches `p99LatencyThresholdSeconds`, the Rollout is aborted back to the stable revision (`RolloutRolledBack`), and that revision is not retried until the spec or the registry changes.
   - Drift repair: manual edits to the ConfigMap or the Rollout's image or config are reverted on the next reconcile (`ConfigDriftRepaired`, `RolloutDriftRepaired`).
   - A failed registry read keeps the last known state. Before the first successful read, nothing is rolled out.

5. **Finalizer**:
   - `operator.tessera.io/cleanup` is added to every indexer. On deletion the operator deletes the indexer's PersistentVolumeClaims and leader-election Leases (selected by `app.kubernetes.io/instance=<name>` and `app.kubernetes.io/managed-by=tessera-operator`), then releases the finalizer. A failed delete keeps it, so deletion retries.

```yaml
apiVersion: operator.tessera.io/v1alpha1
kind: TesseraIndexer
metadata:
  name: tessera-indexer
spec:
  replicas: 3
  image: ghcr.io/a4-stellar/tessera-indexer:v2.1.0
  environment: testnet
  registryContractId: CBX5SMLTXX6JP4HA5GQIO2V6QM7WCUGL2GZ6D4U773HMRI6RXISKPUR3
  autoDiscoverAssets: true
  canaryRollout:
    enabled: true
    steps: [10, 50, 100]
    p99LatencyThresholdSeconds: 1.5
```

6. **Health Probing & Observability**:
   - Exposes `/healthz`, `/readyz`, and Prometheus `/metrics` endpoints.

## Running Tests

```bash
cd infrastructure/k8s/operator
go test -v ./controllers/...
```

The controller tests drive the reconciler against an in-memory cluster
(`fakeCluster` in `controller_test.go`). It keeps ConfigMaps, Rollouts,
AnalysisRuns, PVCs, Leases and registry state between reconciles, and
evaluates AnalysisRuns with the same `result[0] < p99-threshold-seconds`
condition as the template. The tests cover reconciliation, contract-upgrade
canaries and promotion, drift repair, p99 rollback and finalizer teardown.
