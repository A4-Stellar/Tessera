package v1alpha1

import (
	"time"
)

// Condition defines an observation of a cluster component state.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"` // "True", "False", "Unknown"
	LastTransitionTime time.Time `json:"lastTransitionTime"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
}

// DatabaseMigrationSpec configures automated pre-deployment schema migrations.
type DatabaseMigrationSpec struct {
	// Enabled toggles automatic preflight schema migration jobs.
	Enabled bool `json:"enabled"`
	// MigrationImage is the container image executing schema migrations.
	MigrationImage string `json:"migrationImage"`
	// SchemaHash uniquely identifies the database schema version.
	SchemaHash string `json:"schemaHash"`
	// DatabaseSecretRef references the Kubernetes Secret containing POSTGRES_URL.
	DatabaseSecretRef string `json:"databaseSecretRef"`
	// TimeoutSeconds specifies migration job execution deadline.
	TimeoutSeconds int64 `json:"timeoutSeconds,omitempty"`
}

// AutoScalingSpec configures horizontal pod autoscaling based on WebSocket clients and CPU.
type AutoScalingSpec struct {
	// Enabled toggles dynamic replica autoscaling.
	Enabled bool `json:"enabled"`
	// TargetCPUUtilizationPercentage sets threshold CPU usage before scaling (e.g., 75).
	TargetCPUUtilizationPercentage int32 `json:"targetCpuUtilizationPercentage"`
	// TargetWebSocketConnectionsPerPod sets client connection limit per replica (e.g., 500).
	TargetWebSocketConnectionsPerPod int32 `json:"targetWebSocketConnectionsPerPod"`
	// TargetRPCLatencyMillis sets RPC latency threshold before scaling (e.g., 250).
	TargetRPCLatencyMillis int32 `json:"targetRpcLatencyMillis,omitempty"`
	// ScaleUpCooldownSeconds avoids rapid flap scaling when traffic surges.
	ScaleUpCooldownSeconds int32 `json:"scaleUpCooldownSeconds"`
	// ScaleDownCooldownSeconds ensures stabilization before pods terminate.
	ScaleDownCooldownSeconds int32 `json:"scaleDownCooldownSeconds"`
}

// CanaryRolloutSpec configures progressive delivery of indexer upgrades.
//
// When enabled, image changes and detected Soroban registry upgrades are rolled
// out through Argo Rollouts canary steps. Each step is gated by an
// AnalysisTemplate run; a failed run (for example a p99 breach of
// rwa_http_request_duration_seconds) aborts the rollout and returns traffic to
// the stable revision.
type CanaryRolloutSpec struct {
	// Enabled toggles canary delivery. When false, upgrades are applied directly.
	Enabled bool `json:"enabled"`
	// Steps are the canary traffic weights in percent, in order (e.g. [10, 25, 50, 100]).
	// Defaults to [10, 50, 100].
	Steps []int32 `json:"steps,omitempty"`
	// AnalysisTemplate is the Argo AnalysisTemplate run at every step
	// (e.g. "tessera-api-p99-latency").
	AnalysisTemplate string `json:"analysisTemplate"`
	// P99LatencyThresholdSeconds is passed to the analysis as the p99 limit
	// for rwa_http_request_duration_seconds. Defaults to 0.5.
	P99LatencyThresholdSeconds string `json:"p99LatencyThresholdSeconds,omitempty"`
}

// TesseraIndexerSpec defines the desired state of TesseraIndexer.
type TesseraIndexerSpec struct {
	// Replicas is the desired number of indexer instances.
	Replicas int32 `json:"replicas"`
	// MinReplicas defines the lower bound for autoscaling.
	MinReplicas int32 `json:"minReplicas"`
	// MaxReplicas defines the upper bound for autoscaling.
	MaxReplicas int32 `json:"maxReplicas"`
	// Image is the container image for Tessera Indexer.
	Image string `json:"image"`
	// Environment specifies target deployment mode ("mainnet", "testnet", "futurenet").
	Environment string `json:"environment"`
	// DatabaseSecretRef references Postgres connection credentials.
	DatabaseSecretRef string `json:"databaseSecretRef"`
	// DatabaseMigration orchestrates pre-rollout migrations.
	DatabaseMigration DatabaseMigrationSpec `json:"databaseMigration"`
	// AutoScaling manages dynamic replica adjustment.
	AutoScaling AutoScalingSpec `json:"autoScaling"`
	// RegistryContractID is the Soroban registry contract the operator watches.
	// A change of its WASM hash is treated as a contract upgrade.
	RegistryContractID string `json:"registryContractId,omitempty"`
	// AutoDiscoverAssets publishes the asset contracts registered in the
	// registry to the indexer ConfigMap, so new assets are indexed without a
	// manual config change.
	AutoDiscoverAssets bool `json:"autoDiscoverAssets,omitempty"`
	// CanaryRollout configures progressive delivery of upgrades.
	CanaryRollout CanaryRolloutSpec `json:"canaryRollout,omitempty"`
}

// IndexerPhase denotes the current lifecycle state of the indexer cluster.
type IndexerPhase string

const (
	PhasePending   IndexerPhase = "Pending"
	PhaseMigrating IndexerPhase = "Migrating"
	PhaseDeploying IndexerPhase = "Deploying"
	PhaseRunning   IndexerPhase = "Running"
	PhaseScaling   IndexerPhase = "Scaling"
	PhaseFailed    IndexerPhase = "Failed"
)

// RolloutPhase denotes the state of a canary rollout.
type RolloutPhase string

const (
	RolloutProgressing RolloutPhase = "Progressing"
	RolloutSucceeded   RolloutPhase = "Succeeded"
	RolloutRolledBack  RolloutPhase = "RolledBack"
)

// RolloutStatus records the canary rollout the operator is driving.
type RolloutStatus struct {
	// Revision identifies what is being rolled out: image and config hash.
	Revision string `json:"revision"`
	// Image is the image being rolled out.
	Image string `json:"image"`
	// ConfigHash is the hash of the indexer ConfigMap data being rolled out.
	ConfigHash string `json:"configHash"`
	// Step is the index into spec.canaryRollout.steps currently applied.
	Step int32 `json:"step"`
	// Weight is the canary traffic weight currently applied.
	Weight int32 `json:"weight"`
	// AnalysisRun is the name of the analysis gating the current step.
	AnalysisRun string `json:"analysisRun,omitempty"`
	// Phase is the rollout state.
	Phase RolloutPhase `json:"phase"`
	// Message explains the phase, e.g. the reason for a rollback.
	Message string `json:"message,omitempty"`
}

// TesseraIndexerStatus defines the observed state of TesseraIndexer.
type TesseraIndexerStatus struct {
	Phase                      IndexerPhase `json:"phase"`
	CurrentReplicas            int32        `json:"currentReplicas"`
	ReadyReplicas              int32        `json:"readyReplicas"`
	ActiveWebSocketConnections int32        `json:"activeWebSocketConnections"`
	AverageCPUUtilization      int32        `json:"averageCpuUtilization"`
	LastMigrationHash          string       `json:"lastMigrationHash,omitempty"`
	LastMigrationTime          *time.Time   `json:"lastMigrationTime,omitempty"`
	LastScaleTime              *time.Time   `json:"lastScaleTime,omitempty"`
	Conditions                 []Condition  `json:"conditions,omitempty"`
	// ObservedRegistryWasmHash is the registry contract WASM hash last applied.
	ObservedRegistryWasmHash string `json:"observedRegistryWasmHash,omitempty"`
	// DiscoveredAssets lists the asset contracts published to the ConfigMap.
	DiscoveredAssets []string `json:"discoveredAssets,omitempty"`
	// ConfigHash is the hash of the ConfigMap data last applied.
	ConfigHash string `json:"configHash,omitempty"`
	// StableImage and StableConfigHash describe the last fully promoted revision.
	StableImage      string `json:"stableImage,omitempty"`
	StableConfigHash string `json:"stableConfigHash,omitempty"`
	// Rollout is the canary rollout in progress or last finished.
	Rollout *RolloutStatus `json:"rollout,omitempty"`
}

// TesseraIndexer is the Schema for the tesseraindexers API.
type TesseraIndexer struct {
	TypeMeta   TypeMeta             `json:"typeMeta"`
	ObjectMeta ObjectMeta           `json:"metadata"`
	Spec       TesseraIndexerSpec   `json:"spec"`
	Status     TesseraIndexerStatus `json:"status,omitempty"`
}

type TypeMeta struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
}

type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// Finalizers must be empty before the object is removed from the cluster.
	Finalizers []string `json:"finalizers,omitempty"`
	// DeletionTimestamp is set when deletion of the object was requested.
	DeletionTimestamp *time.Time `json:"deletionTimestamp,omitempty"`
}
