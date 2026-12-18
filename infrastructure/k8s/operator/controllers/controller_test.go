package controllers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/A4-Stellar/Tessera/infrastructure/k8s/operator/api/v1alpha1"
)

type mockK8sClient struct {
	jobStatusMap        map[string]JobState
	createdJobs         []string
	deploymentReplicas  map[string]int32
	deploymentReady     map[string]int32
	deploymentImage     map[string]string
	metrics             ClusterMetrics
	failMigrationLaunch bool
}

func newMockK8sClient() *mockK8sClient {
	return &mockK8sClient{
		jobStatusMap:       make(map[string]JobState),
		deploymentReplicas: make(map[string]int32),
		deploymentReady:    make(map[string]int32),
		deploymentImage:    make(map[string]string),
	}
}

func (m *mockK8sClient) GetMigrationJobStatus(ctx context.Context, namespace, jobName string) (JobState, error) {
	st, ok := m.jobStatusMap[jobName]
	if !ok {
		return "", errors.New("job not found")
	}
	return st, nil
}

func (m *mockK8sClient) CreateMigrationJob(ctx context.Context, namespace string, spec v1alpha1.DatabaseMigrationSpec) error {
	if m.failMigrationLaunch {
		return errors.New("failed to schedule pod")
	}
	jobName := "tessera-indexer-migrate-" + spec.SchemaHash
	m.createdJobs = append(m.createdJobs, jobName)
	m.jobStatusMap[jobName] = JobRunning
	return nil
}

func (m *mockK8sClient) GetDeploymentReplicas(ctx context.Context, namespace, name string) (int32, int32, error) {
	return m.deploymentReplicas[name], m.deploymentReady[name], nil
}

func (m *mockK8sClient) UpdateDeploymentReplicas(ctx context.Context, namespace, name string, replicas int32) error {
	m.deploymentReplicas[name] = replicas
	return nil
}

func (m *mockK8sClient) UpdateDeploymentImage(ctx context.Context, namespace, name string, image string) error {
	m.deploymentImage[name] = image
	return nil
}

func (m *mockK8sClient) GetClusterMetrics(ctx context.Context, namespace, name string) (ClusterMetrics, error) {
	return m.metrics, nil
}

func TestDatabaseMigrationPreflight_BlocksRollingUpdate(t *testing.T) {
	mockClient := newMockK8sClient()
	reconciler := NewIndexerReconciler(mockClient)

	indexer := &v1alpha1.TesseraIndexer{
		ObjectMeta: v1alpha1.ObjectMeta{
			Name:      "tessera-indexer",
			Namespace: "default",
		},
		Spec: v1alpha1.TesseraIndexerSpec{
			Replicas: 3,
			Image:    "ghcr.io/a4-stellar/tessera-indexer:v2.0.0",
			DatabaseMigration: v1alpha1.DatabaseMigrationSpec{
				Enabled:        true,
				MigrationImage: "ghcr.io/a4-stellar/tessera-migrate:v2.0.0",
				SchemaHash:     "sha256-abc12345",
			},
		},
	}

	// 1. First reconcile: migration job should be created and rolling update blocked
	res, err := reconciler.Reconcile(context.Background(), indexer)
	if err != nil {
		t.Fatalf("unexpected error on first reconcile: %v", err)
	}
	if !res.BlockRollingUpdate {
		t.Fatalf("expected BlockRollingUpdate=true while migration runs")
	}
	if indexer.Status.Phase != v1alpha1.PhaseMigrating {
		t.Fatalf("expected phase Migrating, got %s", indexer.Status.Phase)
	}
	if len(mockClient.createdJobs) != 1 {
		t.Fatalf("expected 1 migration job created, got %d", len(mockClient.createdJobs))
	}

	// 2. Second reconcile: Job still running
	res, err = reconciler.Reconcile(context.Background(), indexer)
	if err != nil {
		t.Fatalf("unexpected error on second reconcile: %v", err)
	}
	if !res.BlockRollingUpdate {
		t.Fatalf("expected BlockRollingUpdate=true while job still running")
	}

	// 3. Third reconcile: Job completes with Succeeded
	mockClient.jobStatusMap["tessera-indexer-migrate-sha256-abc12345"] = JobSucceeded
	mockClient.deploymentReplicas["tessera-indexer"] = 3
	mockClient.deploymentReady["tessera-indexer"] = 3

	res, err = reconciler.Reconcile(context.Background(), indexer)
	if err != nil {
		t.Fatalf("unexpected error when migration succeeds: %v", err)
	}
	if res.BlockRollingUpdate {
		t.Fatalf("expected BlockRollingUpdate=false after migration success")
	}
	if indexer.Status.LastMigrationHash != "sha256-abc12345" {
		t.Fatalf("expected LastMigrationHash to be updated, got %s", indexer.Status.LastMigrationHash)
	}
	if indexer.Status.Phase != v1alpha1.PhaseRunning {
		t.Fatalf("expected phase Running, got %s", indexer.Status.Phase)
	}
}

func TestDatabaseMigrationFailure_HaltsDeployment(t *testing.T) {
	mockClient := newMockK8sClient()
	mockClient.jobStatusMap["tessera-indexer-migrate-fail-hash"] = JobFailed
	reconciler := NewIndexerReconciler(mockClient)

	indexer := &v1alpha1.TesseraIndexer{
		ObjectMeta: v1alpha1.ObjectMeta{
			Name:      "tessera-indexer",
			Namespace: "default",
		},
		Spec: v1alpha1.TesseraIndexerSpec{
			Replicas: 3,
			Image:    "ghcr.io/a4-stellar/tessera-indexer:v2.0.0",
			DatabaseMigration: v1alpha1.DatabaseMigrationSpec{
				Enabled:    true,
				SchemaHash: "fail-hash",
			},
		},
	}

	res, err := reconciler.Reconcile(context.Background(), indexer)
	if err == nil {
		t.Fatalf("expected error when migration fails")
	}
	if !res.BlockRollingUpdate {
		t.Fatalf("expected BlockRollingUpdate=true on migration failure")
	}
	if indexer.Status.Phase != v1alpha1.PhaseFailed {
		t.Fatalf("expected PhaseFailed, got %s", indexer.Status.Phase)
	}
}

func TestAutoscaling_WebSocketConnectionsAndCPU(t *testing.T) {
	reconciler := NewIndexerReconciler(newMockK8sClient())

	indexer := &v1alpha1.TesseraIndexer{
		Spec: v1alpha1.TesseraIndexerSpec{
			Replicas:    2,
			MinReplicas: 2,
			MaxReplicas: 10,
			AutoScaling: v1alpha1.AutoScalingSpec{
				Enabled:                          true,
				TargetCPUUtilizationPercentage:   70,
				TargetWebSocketConnectionsPerPod: 500,
			},
		},
	}

	// Case 1: WebSocket traffic surge (2200 active connections / 500 = ceil(4.4) = 5 pods)
	metrics := ClusterMetrics{
		AverageCPUUtilization:      50,
		ActiveWebSocketConnections: 2200,
	}
	desired := reconciler.ComputeDesiredReplicas(indexer, 2, metrics)
	if desired != 5 {
		t.Fatalf("expected 5 replicas for 2200 WS connections, got %d", desired)
	}

	// Case 2: CPU load spike (90% / 70% * 3 pods = ceil(3.85) = 4 pods)
	metricsCPU := ClusterMetrics{
		AverageCPUUtilization:      90,
		ActiveWebSocketConnections: 100,
	}
	desiredCPU := reconciler.ComputeDesiredReplicas(indexer, 3, metricsCPU)
	if desiredCPU != 4 {
		t.Fatalf("expected 4 replicas for 90%% CPU spike, got %d", desiredCPU)
	}

	// Case 3: Combined demand picks the maximum
	metricsCombined := ClusterMetrics{
		AverageCPUUtilization:      90,   // demand: ceil(3 * 90 / 70) = 4
		ActiveWebSocketConnections: 3100, // demand: ceil(3100 / 500) = 7
	}
	desiredCombined := reconciler.ComputeDesiredReplicas(indexer, 3, metricsCombined)
	if desiredCombined != 7 {
		t.Fatalf("expected max demand 7 replicas, got %d", desiredCombined)
	}

	// Case 4: Clamped by MaxReplicas (demand 12 -> clamped to 10)
	metricsOverload := ClusterMetrics{
		AverageCPUUtilization:      99,
		ActiveWebSocketConnections: 6000,
	}
	desiredOverload := reconciler.ComputeDesiredReplicas(indexer, 3, metricsOverload)
	if desiredOverload != 10 {
		t.Fatalf("expected maxReplicas clamp to 10, got %d", desiredOverload)
	}
}

func TestAutoscaling_RPCLatency(t *testing.T) {
	reconciler := NewIndexerReconciler(newMockK8sClient())

	indexer := &v1alpha1.TesseraIndexer{
		Spec: v1alpha1.TesseraIndexerSpec{
			Replicas:    2,
			MinReplicas: 2,
			MaxReplicas: 8,
			AutoScaling: v1alpha1.AutoScalingSpec{
				Enabled:                          true,
				TargetCPUUtilizationPercentage:   80,
				TargetWebSocketConnectionsPerPod: 1000,
				TargetRPCLatencyMillis:           100, // target p99 latency < 100ms
			},
		},
	}

	// RPC Latency Spike: 250ms latency with 2 pods -> ceil(2 * 250 / 100) = 5 pods
	metrics := ClusterMetrics{
		AverageCPUUtilization:      40,
		ActiveWebSocketConnections: 200,
		RPCLatencyMillis:           250,
	}
	desired := reconciler.ComputeDesiredReplicas(indexer, 2, metrics)
	if desired != 5 {
		t.Fatalf("expected 5 replicas for 250ms RPC latency, got %d", desired)
	}
}

type mockDocsClient struct {
	available int32
}

func (m *mockDocsClient) ReconcileDocsDeployment(ctx context.Context, namespace, name, image string, replicas int32) (int32, error) {
	return m.available, nil
}

func (m *mockDocsClient) ReconcileDocsServiceAndIngress(ctx context.Context, namespace, name, host string, tls bool) (string, error) {
	return "https://" + host, nil
}

func TestDocsController_Reconciliation(t *testing.T) {
	client := &mockDocsClient{available: 2}
	reconciler := NewDocsReconciler(client)

	docs := &v1alpha1.TesseraDocs{
		ObjectMeta: v1alpha1.ObjectMeta{
			Name:      "tessera-docs",
			Namespace: "default",
		},
		Spec: v1alpha1.TesseraDocsSpec{
			Replicas:    2,
			Image:       "ghcr.io/a4-stellar/tessera-docs:latest",
			IngressHost: "docs.tessera.network",
			EnableTLS:   true,
		},
	}

	res, err := reconciler.Reconcile(context.Background(), docs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Requeue {
		t.Fatalf("expected no immediate requeue")
	}
	if docs.Status.Phase != v1alpha1.DocsPhaseRunning {
		t.Fatalf("expected DocsPhaseRunning, got %s", docs.Status.Phase)
	}
	if docs.Status.Endpoint != "https://docs.tessera.network" {
		t.Fatalf("unexpected endpoint: %s", docs.Status.Endpoint)
	}
}

// ---------------------------------------------------------------------------
// Progressive delivery (#95): an in-memory cluster standing in for the API
// server, Argo Rollouts and the Soroban registry. It keeps state across
// reconciles, so tests drive the reconciler the way the manager would: call
// Reconcile, mutate the "cluster", call it again.
// ---------------------------------------------------------------------------

type fakeRollout struct {
	target  RolloutTarget
	weight  int32
	aborted string
}

type fakeAnalysis struct {
	templates []string
	args      map[string]string
}

type fakeCluster struct {
	*mockK8sClient

	registry    RegistryState
	registryErr error

	configMaps map[string]map[string]string
	rollouts   map[string]*fakeRollout
	analyses   map[string]fakeAnalysis
	// analysisOrder is every AnalysisRun created, in order.
	analysisOrder []string
	// p99 is the rwa_http_request_duration_seconds p99 each run "measures".
	p99 float64
	// runningRuns are runs that have not finished yet.
	runningRuns map[string]bool

	pvcs, leases map[string]map[string]string
	deleteErr    error
	applies      int
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{
		mockK8sClient: newMockK8sClient(),
		configMaps:    map[string]map[string]string{},
		rollouts:      map[string]*fakeRollout{},
		analyses:      map[string]fakeAnalysis{},
		runningRuns:   map[string]bool{},
		pvcs:          map[string]map[string]string{},
		leases:        map[string]map[string]string{},
		p99:           0.2,
	}
}

func (c *fakeCluster) GetRegistryState(ctx context.Context, contractID string) (RegistryState, error) {
	if c.registryErr != nil {
		return RegistryState{}, c.registryErr
	}
	return c.registry, nil
}

func (c *fakeCluster) GetConfigMap(ctx context.Context, ns, name string) (map[string]string, bool, error) {
	data, ok := c.configMaps[ns+"/"+name]
	if !ok {
		return nil, false, nil
	}
	copied := map[string]string{}
	for k, v := range data {
		copied[k] = v
	}
	return copied, true, nil
}

func (c *fakeCluster) ApplyConfigMap(ctx context.Context, ns, name string, data map[string]string) error {
	c.configMaps[ns+"/"+name] = data
	return nil
}

func (c *fakeCluster) GetRollout(ctx context.Context, ns, name string) (RolloutObservation, bool, error) {
	ro, ok := c.rollouts[ns+"/"+name]
	if !ok {
		return RolloutObservation{}, false, nil
	}
	return RolloutObservation{Image: ro.target.Image, ConfigHash: ro.target.ConfigHash}, true, nil
}

func (c *fakeCluster) ApplyRollout(ctx context.Context, ns, name string, target RolloutTarget) error {
	c.applies++
	ro, ok := c.rollouts[ns+"/"+name]
	if !ok {
		ro = &fakeRollout{weight: 100}
		c.rollouts[ns+"/"+name] = ro
	}
	ro.target = target
	ro.aborted = ""
	return nil
}

func (c *fakeCluster) SetCanaryWeight(ctx context.Context, ns, name string, weight int32) error {
	c.rollouts[ns+"/"+name].weight = weight
	return nil
}

func (c *fakeCluster) PromoteRollout(ctx context.Context, ns, name string) error {
	c.rollouts[ns+"/"+name].weight = 100
	return nil
}

func (c *fakeCluster) AbortRollout(ctx context.Context, ns, name, reason string) error {
	ro := c.rollouts[ns+"/"+name]
	ro.weight = 0
	ro.aborted = reason
	return nil
}

func (c *fakeCluster) CreateAnalysisRun(ctx context.Context, ns, name string, templates []string, args map[string]string) error {
	c.analyses[name] = fakeAnalysis{templates: templates, args: args}
	c.analysisOrder = append(c.analysisOrder, name)
	return nil
}

// GetAnalysisRun evaluates the run like the p99-duration AnalysisTemplate:
// successCondition result[0] < args.p99-threshold-seconds.
func (c *fakeCluster) GetAnalysisRun(ctx context.Context, ns, name string) (AnalysisResult, error) {
	run, ok := c.analyses[name]
	if !ok {
		return AnalysisResult{}, errors.New("analysisrun not found")
	}
	if c.runningRuns[name] {
		return AnalysisResult{Phase: AnalysisRunning}, nil
	}
	var threshold float64
	if _, err := fmt.Sscanf(run.args["p99-threshold-seconds"], "%g", &threshold); err != nil {
		return AnalysisResult{}, err
	}
	if c.p99 >= threshold {
		return AnalysisResult{Phase: AnalysisFailed, MeasuredP99Seconds: c.p99, Message: "failureCondition met"}, nil
	}
	return AnalysisResult{Phase: AnalysisSuccessful, MeasuredP99Seconds: c.p99}, nil
}

func deleteMatching(store map[string]map[string]string, selector map[string]string) int {
	deleted := 0
	for name, labels := range store {
		match := true
		for k, v := range selector {
			if labels[k] != v {
				match = false
			}
		}
		if match {
			delete(store, name)
			deleted++
		}
	}
	return deleted
}

func (c *fakeCluster) DeletePersistentVolumeClaims(ctx context.Context, ns string, selector map[string]string) (int, error) {
	if c.deleteErr != nil {
		return 0, c.deleteErr
	}
	return deleteMatching(c.pvcs, selector), nil
}

func (c *fakeCluster) DeleteLeases(ctx context.Context, ns string, selector map[string]string) (int, error) {
	return deleteMatching(c.leases, selector), nil
}

const registryID = "CBX5SMLTXX6JP4HA5GQIO2V6QM7WCUGL2GZ6D4U773HMRI6RXISKPUR3"

func progressiveIndexer() *v1alpha1.TesseraIndexer {
	return &v1alpha1.TesseraIndexer{
		ObjectMeta: v1alpha1.ObjectMeta{Name: "tessera-indexer", Namespace: "tessera"},
		Spec: v1alpha1.TesseraIndexerSpec{
			Replicas:           2,
			Image:              "ghcr.io/a4-stellar/tessera-indexer:v2.0.0",
			Environment:        "testnet",
			RegistryContractID: registryID,
			AutoDiscoverAssets: true,
			CanaryRollout: v1alpha1.CanaryRolloutSpec{
				Enabled:                    true,
				Steps:                      []int32{20, 100},
				P99LatencyThresholdSeconds: 1.0,
			},
		},
	}
}

// reconcileN reconciles n times, failing on errors.
func reconcileN(t *testing.T, r *IndexerReconciler, idx *v1alpha1.TesseraIndexer, n int) ReconcileResult {
	t.Helper()
	var res ReconcileResult
	for i := 0; i < n; i++ {
		var err error
		res, err = r.Reconcile(context.Background(), idx)
		if err != nil {
			t.Fatalf("reconcile %d: %v", i+1, err)
		}
	}
	return res
}

func conditionStatus(idx *v1alpha1.TesseraIndexer, condType string) string {
	for _, c := range idx.Status.Conditions {
		if c.Type == condType {
			return c.Status
		}
	}
	return ""
}

// deployed sets up a cluster with the indexer rolled out at WASM hash "wasm-v1".
func deployed(t *testing.T) (*fakeCluster, *IndexerReconciler, *v1alpha1.TesseraIndexer) {
	t.Helper()
	cluster := newFakeCluster()
	cluster.registry = RegistryState{WasmHash: "wasm-v1", Ledger: 100, Assets: []string{"CASSETB", "CASSETA"}}
	cluster.deploymentReplicas["tessera-indexer"] = 2
	cluster.deploymentReady["tessera-indexer"] = 2
	r := NewProgressiveIndexerReconciler(cluster, cluster, cluster)
	idx := progressiveIndexer()
	reconcileN(t, r, idx, 1)
	if idx.Status.Rollout.Phase != v1alpha1.RolloutHealthy {
		t.Fatalf("initial deploy: rollout phase %q", idx.Status.Rollout.Phase)
	}
	return cluster, r, idx
}

func TestProgressive_InitialReconcileWritesConfigAndFinalizer(t *testing.T) {
	cluster, _, idx := deployed(t)

	cm := cluster.configMaps["tessera/tessera-indexer-config"]
	if cm["REGISTRY_CONTRACT_ID"] != registryID || cm["REGISTRY_WASM_HASH"] != "wasm-v1" {
		t.Fatalf("unexpected config map: %v", cm)
	}
	if cm["DISCOVERED_ASSETS"] != "CASSETA,CASSETB" {
		t.Fatalf("assets should be discovered and sorted, got %q", cm["DISCOVERED_ASSETS"])
	}
	if !hasFinalizer(idx) {
		t.Fatal("expected the cleanup finalizer to be added")
	}
	ro := cluster.rollouts["tessera/tessera-indexer"]
	if ro.target.Image != idx.Spec.Image || ro.target.ConfigHash != idx.Status.ConfigHash {
		t.Fatalf("rollout not at desired revision: %+v", ro.target)
	}
	if len(cluster.analysisOrder) != 0 {
		t.Fatal("the first deployment has no stable revision to canary against")
	}
	if idx.Status.Phase != v1alpha1.PhaseRunning {
		t.Fatalf("expected Running, got %s", idx.Status.Phase)
	}
	if got := cluster.deploymentImage["tessera-indexer"]; got != "" {
		t.Fatalf("canary mode must not patch the Deployment image directly, got %q", got)
	}
}

func TestProgressive_ContractUpgradeTriggersCanaryAndPromotion(t *testing.T) {
	cluster, r, idx := deployed(t)
	stable := idx.Status.Rollout.StableRevision

	// The registry contract is upgraded on-chain.
	cluster.registry = RegistryState{WasmHash: "wasm-v2", Ledger: 200, Assets: []string{"CASSETA", "CASSETB", "CASSETC"}}
	res := reconcileN(t, r, idx, 1)

	if conditionStatus(idx, "ContractUpgradeDetected") != "True" {
		t.Fatal("expected ContractUpgradeDetected")
	}
	cm := cluster.configMaps["tessera/tessera-indexer-config"]
	if cm["REGISTRY_WASM_HASH"] != "wasm-v2" || cm["DISCOVERED_ASSETS"] != "CASSETA,CASSETB,CASSETC" {
		t.Fatalf("config map not regenerated: %v", cm)
	}
	st := idx.Status.Rollout
	if st.Phase != v1alpha1.RolloutProgressing || st.CanaryWeight != 20 || st.StableRevision != stable {
		t.Fatalf("expected a 20%% canary against %s, got %+v", stable, st)
	}
	if idx.Status.Phase != v1alpha1.PhaseRollingOut || res.RequeueAfter == 0 {
		t.Fatalf("expected RollingOut with a requeue, got %s %+v", idx.Status.Phase, res)
	}
	run := cluster.analyses[st.AnalysisRun]
	if len(run.templates) != 1 || run.templates[0] != "tessera-indexer-p99-duration" || run.args["p99-threshold-seconds"] != "1" {
		t.Fatalf("unexpected analysis run: %+v", run)
	}

	// Analysis still running: hold at 20%.
	cluster.runningRuns[st.AnalysisRun] = true
	reconcileN(t, r, idx, 2)
	if idx.Status.Rollout.Step != 0 || cluster.rollouts["tessera/tessera-indexer"].weight != 20 {
		t.Fatalf("canary advanced while analysis was running: %+v", idx.Status.Rollout)
	}

	// Healthy p99: step 1 passes, step 2 (100%) passes, then promotion.
	delete(cluster.runningRuns, st.AnalysisRun)
	reconcileN(t, r, idx, 1)
	if idx.Status.Rollout.Step != 1 || idx.Status.Rollout.CanaryWeight != 100 {
		t.Fatalf("expected step 2 at 100%%, got %+v", idx.Status.Rollout)
	}
	reconcileN(t, r, idx, 1)
	if idx.Status.Rollout.Phase != v1alpha1.RolloutHealthy || idx.Status.Rollout.StableRevision != idx.Status.Rollout.CanaryRevision {
		t.Fatalf("expected promotion, got %+v", idx.Status.Rollout)
	}
	if conditionStatus(idx, "RolloutPromoted") != "True" || len(cluster.analysisOrder) != 2 {
		t.Fatalf("expected one analysis per step and a promotion, runs=%v", cluster.analysisOrder)
	}
	if idx.Status.Phase != v1alpha1.PhaseRunning {
		t.Fatalf("expected Running after promotion, got %s", idx.Status.Phase)
	}
}

func TestProgressive_P99BreachRollsBack(t *testing.T) {
	cluster, r, idx := deployed(t)
	stable := idx.Status.Rollout.StableRevision

	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v2.1.0"
	reconcileN(t, r, idx, 1) // canary starts

	cluster.p99 = 2.4 // p99 over the 1.0s threshold
	res := reconcileN(t, r, idx, 1)

	st := idx.Status.Rollout
	if st.Phase != v1alpha1.RolloutRolledBack || idx.Status.Phase != v1alpha1.PhaseRolledBack {
		t.Fatalf("expected rollback, got rollout %+v phase %s", st, idx.Status.Phase)
	}
	ro := cluster.rollouts["tessera/tessera-indexer"]
	if ro.aborted == "" || ro.weight != 0 {
		t.Fatalf("expected the Rollout to be aborted, got %+v", ro)
	}
	if st.StableRevision != stable {
		t.Fatalf("stable revision changed on rollback: %s", st.StableRevision)
	}
	for _, want := range []string{"rwa_http_request_duration_seconds", "2.400s", "1.000s"} {
		if !strings.Contains(st.RollbackReason, want) {
			t.Fatalf("rollback reason %q does not mention %q", st.RollbackReason, want)
		}
	}
	if conditionStatus(idx, "RolloutRolledBack") != "True" || res.RequeueAfter == 0 {
		t.Fatal("expected RolloutRolledBack condition and a requeue")
	}

	// The failed revision is not retried, and the Rollout is held on stable.
	runs := len(cluster.analysisOrder)
	reconcileN(t, r, idx, 3)
	if len(cluster.analysisOrder) != runs {
		t.Fatal("a rolled-back revision must not start new analysis runs")
	}
	image, _ := splitRevision(stable)
	if ro.target.Image != image {
		t.Fatalf("expected the Rollout restored to stable image %s, got %s", image, ro.target.Image)
	}

	// A new image starts a fresh canary.
	cluster.p99 = 0.3
	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v2.1.1"
	reconcileN(t, r, idx, 1)
	if idx.Status.Rollout.Phase != v1alpha1.RolloutProgressing {
		t.Fatalf("expected a new canary for a new image, got %+v", idx.Status.Rollout)
	}
}

func TestProgressive_DriftRepair(t *testing.T) {
	cluster, r, idx := deployed(t)

	// Someone edits the ConfigMap and patches the Rollout image by hand.
	cluster.configMaps["tessera/tessera-indexer-config"]["REGISTRY_WASM_HASH"] = "tampered"
	cluster.configMaps["tessera/tessera-indexer-config"]["EXTRA"] = "1"
	cluster.rollouts["tessera/tessera-indexer"].target.Image = "ghcr.io/evil/indexer:latest"

	reconcileN(t, r, idx, 1)

	cm := cluster.configMaps["tessera/tessera-indexer-config"]
	if cm["REGISTRY_WASM_HASH"] != "wasm-v1" || cm["EXTRA"] != "" {
		t.Fatalf("config map drift not repaired: %v", cm)
	}
	if got := cluster.rollouts["tessera/tessera-indexer"].target.Image; got != idx.Spec.Image {
		t.Fatalf("rollout drift not repaired: %s", got)
	}
	if conditionStatus(idx, "ConfigDriftRepaired") != "True" || conditionStatus(idx, "RolloutDriftRepaired") != "True" {
		t.Fatal("expected drift-repair conditions")
	}
	if len(cluster.analysisOrder) != 0 {
		t.Fatal("repairing drift back to stable must not start a canary")
	}

	// With nothing drifted, reconciling again changes nothing.
	applies := cluster.applies
	reconcileN(t, r, idx, 2)
	if cluster.applies != applies {
		t.Fatal("reconcile is not idempotent: it re-applied an unchanged Rollout")
	}
}

func TestProgressive_RegistryUnreachable(t *testing.T) {
	cluster := newFakeCluster()
	cluster.registryErr = errors.New("rpc timeout")
	r := NewProgressiveIndexerReconciler(cluster, cluster, cluster)
	idx := progressiveIndexer()

	res := reconcileN(t, r, idx, 1)
	if res.RequeueAfter == 0 || len(cluster.rollouts) != 0 || len(cluster.configMaps) != 0 {
		t.Fatal("must not roll out a config built without the registry state")
	}
	if conditionStatus(idx, "RegistryUnreachable") != "True" {
		t.Fatal("expected RegistryUnreachable")
	}

	// Once observed, a later outage keeps the last known state.
	cluster.registryErr = nil
	cluster.registry = RegistryState{WasmHash: "wasm-v1", Ledger: 5}
	reconcileN(t, r, idx, 1)
	cluster.registryErr = errors.New("rpc timeout")
	reconcileN(t, r, idx, 1)
	if idx.Status.ObservedRegistryWasmHash != "wasm-v1" || idx.Status.Rollout.Phase != v1alpha1.RolloutHealthy {
		t.Fatalf("expected the last known registry state to be kept, got %+v", idx.Status)
	}
}

func TestProgressive_FinalizerTearsDownPVCsAndLeases(t *testing.T) {
	cluster, r, idx := deployed(t)
	owned := OwnedSelector(idx)
	cluster.pvcs["data-tessera-indexer-0"] = owned
	cluster.pvcs["data-tessera-indexer-1"] = owned
	cluster.pvcs["other-app-data"] = map[string]string{"app.kubernetes.io/instance": "other"}
	cluster.leases["tessera-indexer-leader"] = owned

	now := time.Now()
	idx.ObjectMeta.DeletionTimestamp = &now

	// A failing delete keeps the finalizer so deletion retries.
	cluster.deleteErr = errors.New("apiserver unavailable")
	if _, err := r.Reconcile(context.Background(), idx); err == nil {
		t.Fatal("expected an error while cleanup fails")
	}
	if !hasFinalizer(idx) || conditionStatus(idx, "FinalizerCleanupFailed") != "True" {
		t.Fatal("finalizer must stay until cleanup succeeds")
	}

	cluster.deleteErr = nil
	reconcileN(t, r, idx, 1)
	if hasFinalizer(idx) {
		t.Fatal("expected the finalizer to be removed after cleanup")
	}
	if len(cluster.pvcs) != 1 || cluster.pvcs["other-app-data"] == nil || len(cluster.leases) != 0 {
		t.Fatalf("expected only owned PVCs and leases deleted: pvcs=%v leases=%v", cluster.pvcs, cluster.leases)
	}
	if idx.Status.Phase != v1alpha1.PhaseTerminating {
		t.Fatalf("expected Terminating, got %s", idx.Status.Phase)
	}

	// Reconciling a CR without our finalizer does nothing.
	applies := cluster.applies
	reconcileN(t, r, idx, 1)
	if cluster.applies != applies {
		t.Fatal("a terminating CR must not be reconciled further")
	}
}

func TestProgressive_CanaryDisabledKeepsDeploymentPath(t *testing.T) {
	cluster := newFakeCluster()
	cluster.registry = RegistryState{WasmHash: "wasm-v1"}
	cluster.deploymentReplicas["tessera-indexer"] = 2
	cluster.deploymentReady["tessera-indexer"] = 2
	r := NewProgressiveIndexerReconciler(cluster, cluster, cluster)
	idx := progressiveIndexer()
	idx.Spec.CanaryRollout.Enabled = false

	reconcileN(t, r, idx, 1)
	if cluster.deploymentImage["tessera-indexer"] != idx.Spec.Image {
		t.Fatal("expected the Deployment image to be updated directly")
	}
	if len(cluster.rollouts) != 0 {
		t.Fatal("no Rollout should be created when canary is disabled")
	}
	if cluster.configMaps["tessera/tessera-indexer-config"]["REGISTRY_WASM_HASH"] != "wasm-v1" {
		t.Fatal("the ConfigMap is still reconciled")
	}
}
