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

4. **Health Probing & Observability**:
   - Exposes `/healthz`, `/readyz`, and Prometheus `/metrics` endpoints.

5. **Soroban Registry Watching** (`spec.registryContractId`, `spec.autoDiscoverAssets`):
   - Reads the registry contract every reconcile. A change of its WASM hash is
     treated as a contract upgrade (`RegistryUpgradeDetected` condition).
   - Writes `REGISTRY_CONTRACT_ID`, `REGISTRY_WASM_HASH`, `STELLAR_NETWORK` and,
     with `autoDiscoverAssets`, the sorted `ASSET_CONTRACT_IDS` to the
     `<name>-registry` ConfigMap.
   - Repairs drift: a ConfigMap edited or deleted outside the operator is
     restored (`ConfigDriftRepaired`) without starting a rollout.

6. **Canary Rollouts with Automatic Rollback** (`spec.canaryRollout`):
   - Image changes and registry upgrades (new config hash) are rolled out
     through the canary `steps` (default `[10, 50, 100]`) on the Argo Rollout.
   - Every step starts an AnalysisRun from `analysisTemplate` — the chart's
     `tessera-api-p99-latency` template checks the p99 of
     `rwa_http_request_duration_seconds` against `p99LatencyThresholdSeconds`.
   - A successful run advances the weight; after 100% the revision is promoted
     and becomes `status.stableImage`.
   - A failed, errored or inconclusive run aborts the rollout so traffic
     returns to the stable revision (`RolloutRolledBack`). The same revision is
     not retried until the spec changes.

7. **Finalizer** (`operator.tessera.io/indexer-cleanup`):
   - Added on first reconcile. On deletion the operator removes the PVCs and
     leases labelled `app.kubernetes.io/instance=<name>,
     app.kubernetes.io/managed-by=tessera-operator` and the registry ConfigMap,
     then removes the finalizer. If cleanup fails the finalizer stays and the
     operator retries.

```yaml
apiVersion: operator.tessera.io/v1alpha1
kind: TesseraIndexer
metadata:
  name: tessera-indexer
spec:
  replicas: 2
  image: ghcr.io/a4-stellar/tessera-indexer:v1.1.0
  environment: testnet
  registryContractId: CBX5SMLTXX6JP4HA5GQIO2V6QM7WCUGL2GZ6D4U773HMRI6RXISKPUR3
  autoDiscoverAssets: true
  canaryRollout:
    enabled: true
    steps: [10, 25, 50, 100]
    analysisTemplate: tessera-api-p99-latency
    p99LatencyThresholdSeconds: "0.5"
```

The registry, cluster-resource and rollout collaborators are interfaces
(`RegistryWatcher`, `ClusterResources`, `RolloutManager`) passed with
`WithRegistryWatcher`, `WithClusterResources` and `WithRolloutManager`; each
feature is skipped when its collaborator is not configured.

## Running Tests

```bash
cd infrastructure/k8s/operator
go test -v ./controllers/...
```
