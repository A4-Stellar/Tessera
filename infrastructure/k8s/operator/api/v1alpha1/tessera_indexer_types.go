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

// CanaryRolloutSpec configures progressive (Argo Rollouts) delivery of indexer
// image and contract-config changes, gated by AnalysisTemplate checks.
type CanaryRolloutSpec struct {
	// Enabled switches the indexer from a plain Deployment image update to a
	// canary Rollout with analysis between steps.
	Enabled bool `json:"enabled"`
	// Steps are the canary traffic weights in percent, e.g. [10, 50, 100].
	// Defaults to [25, 100].
	Steps []int32 `json:"steps,omitempty"`
	// AnalysisTemplates are run at every step. Defaults to the chart's
	// "<name>-p99-duration" template (analysis-templates.yaml).
	AnalysisTemplates []string `json:"analysisTemplates,omitempty"`
	// P99LatencyThresholdSeconds is the rwa_http_request_duration_seconds p99
	// above which a step fails and the rollout is rolled back. Defaults to 1.5.
	P99LatencyThresholdSeconds float64 `json:"p99LatencyThresholdSeconds,omitempty"`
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
	// RegistryContractID is the Soroban asset registry contract the operator
	// watches. A change of its WASM hash (a contract upgrade) regenerates the
	// indexer ConfigMap and starts a rollout.
	RegistryContractID string `json:"registryContractId,omitempty"`
	// AutoDiscoverAssets indexes every asset the registry lists, written to
	// the indexer ConfigMap as DISCOVERED_ASSETS.
	AutoDiscoverAssets bool `json:"autoDiscoverAssets,omitempty"`
	// CanaryRollout configures progressive delivery with automatic rollback.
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
	// PhaseRollingOut means a canary rollout is progressing through its steps.
	PhaseRollingOut IndexerPhase = "RollingOut"
	// PhaseRolledBack means the last canary failed analysis and was aborted.
	PhaseRolledBack IndexerPhase = "RolledBack"
	// PhaseTerminating means the CR is being deleted and owned storage torn down.
	PhaseTerminating IndexerPhase = "Terminating"
)

// RolloutPhase is the state of the current canary rollout.
type RolloutPhase string

const (
	RolloutProgressing RolloutPhase = "Progressing"
	RolloutHealthy     RolloutPhase = "Healthy"
	RolloutRolledBack  RolloutPhase = "RolledBack"
)

// RolloutStatus tracks canary progress. A revision is "<image>@<config hash>".
type RolloutStatus struct {
	Phase RolloutPhase `json:"phase,omitempty"`
	// StableRevision is the last revision that passed every step.
	StableRevision string `json:"stableRevision,omitempty"`
	// CanaryRevision is the revision being rolled out (or last rolled back).
	CanaryRevision string `json:"canaryRevision,omitempty"`
	// Step is the index into spec.canaryRollout.steps.
	Step int32 `json:"step"`
	// CanaryWeight is the traffic percentage at the current step.
	CanaryWeight int32 `json:"canaryWeight"`
	// AnalysisRun is the AnalysisRun gating the current step.
	AnalysisRun string `json:"analysisRun,omitempty"`
	// RollbackReason explains the last rollback.
	RollbackReason string `json:"rollbackReason,omitempty"`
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
	// ObservedRegistryWasmHash is the registry contract WASM hash the current
	// ConfigMap was generated from.
	ObservedRegistryWasmHash string `json:"observedRegistryWasmHash,omitempty"`
	// ObservedRegistryLedger is the ledger the registry state was read at.
	ObservedRegistryLedger uint32 `json:"observedRegistryLedger,omitempty"`
	// DiscoveredAssets are the registry's assets when autoDiscoverAssets is set.
	DiscoveredAssets []string `json:"discoveredAssets,omitempty"`
	// ConfigHash is the hash of the desired indexer ConfigMap data.
	ConfigHash string `json:"configHash,omitempty"`
	// Rollout is the canary rollout state.
	Rollout RolloutStatus `json:"rollout,omitempty"`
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
	// Finalizers block deletion until the operator has cleaned up.
	Finalizers []string `json:"finalizers,omitempty"`
	// DeletionTimestamp is set by the API server when deletion is requested.
	DeletionTimestamp *time.Time `json:"deletionTimestamp,omitempty"`
}
