package controllers

import (
	"context"
	"errors"
	"fmt"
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
// Registry watch, canary rollout and finalizer (#95)
// ---------------------------------------------------------------------------

// fakeCluster is a stateful in-memory stand-in for the API server objects the
// indexer reconciler manages: the registry contract, ConfigMaps, PVCs, leases
// and the Argo Rollout with its AnalysisRuns.
type fakeCluster struct {
	registry    RegistryState
	registryErr error

	configMaps map[string]map[string]string
	pvcs       map[string]map[string]string // name -> labels
	leases     map[string]map[string]string
	pvcErr     error

	canarySteps  []CanaryStep
	analyses     map[string]AnalysisPhase
	analysisReqs []AnalysisRequest
	promoted     int
	aborted      int
	nextAnalysis int
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{
		configMaps: map[string]map[string]string{},
		pvcs:       map[string]map[string]string{},
		leases:     map[string]map[string]string{},
		analyses:   map[string]AnalysisPhase{},
	}
}

func (f *fakeCluster) GetRegistryState(ctx context.Context, network, contractID string) (RegistryState, error) {
	if f.registryErr != nil {
		return RegistryState{}, f.registryErr
	}
	return RegistryState{WasmHash: f.registry.WasmHash, Assets: append([]string(nil), f.registry.Assets...)}, nil
}

func (f *fakeCluster) GetConfigMap(ctx context.Context, namespace, name string) (map[string]string, error) {
	cm, ok := f.configMaps[namespace+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	out := map[string]string{}
	for k, v := range cm {
		out[k] = v
	}
	return out, nil
}

func (f *fakeCluster) ApplyConfigMap(ctx context.Context, namespace, name string, data map[string]string) error {
	cp := map[string]string{}
	for k, v := range data {
		cp[k] = v
	}
	f.configMaps[namespace+"/"+name] = cp
	return nil
}

func (f *fakeCluster) DeleteConfigMap(ctx context.Context, namespace, name string) error {
	if _, ok := f.configMaps[namespace+"/"+name]; !ok {
		return ErrNotFound
	}
	delete(f.configMaps, namespace+"/"+name)
	return nil
}

func deleteMatching(objs map[string]map[string]string, selector map[string]string) int {
	n := 0
	for name, labels := range objs {
		match := true
		for k, v := range selector {
			if labels[k] != v {
				match = false
				break
			}
		}
		if match {
			delete(objs, name)
			n++
		}
	}
	return n
}

func (f *fakeCluster) DeletePersistentVolumeClaims(ctx context.Context, namespace string, selector map[string]string) (int, error) {
	if f.pvcErr != nil {
		return 0, f.pvcErr
	}
	return deleteMatching(f.pvcs, selector), nil
}

func (f *fakeCluster) DeleteLeases(ctx context.Context, namespace string, selector map[string]string) (int, error) {
	return deleteMatching(f.leases, selector), nil
}

func (f *fakeCluster) SetCanaryStep(ctx context.Context, namespace, name string, step CanaryStep) error {
	f.canarySteps = append(f.canarySteps, step)
	return nil
}

func (f *fakeCluster) StartAnalysis(ctx context.Context, namespace, name string, req AnalysisRequest) (string, error) {
	f.nextAnalysis++
	run := fmt.Sprintf("%s-analysis-%d", name, f.nextAnalysis)
	f.analyses[run] = AnalysisRunning
	f.analysisReqs = append(f.analysisReqs, req)
	return run, nil
}

func (f *fakeCluster) GetAnalysisPhase(ctx context.Context, namespace, runName string) (AnalysisPhase, error) {
	phase, ok := f.analyses[runName]
	if !ok {
		return "", ErrNotFound
	}
	return phase, nil
}

func (f *fakeCluster) Promote(ctx context.Context, namespace, name string) error {
	f.promoted++
	return nil
}

func (f *fakeCluster) Abort(ctx context.Context, namespace, name string) error {
	f.aborted++
	return nil
}

func (f *fakeCluster) weights() []int32 {
	out := make([]int32, 0, len(f.canarySteps))
	for _, s := range f.canarySteps {
		out = append(out, s.Weight)
	}
	return out
}

func newRolloutIndexer() *v1alpha1.TesseraIndexer {
	return &v1alpha1.TesseraIndexer{
		ObjectMeta: v1alpha1.ObjectMeta{Name: "tessera-indexer", Namespace: "tessera"},
		Spec: v1alpha1.TesseraIndexerSpec{
			Replicas:           2,
			Image:              "ghcr.io/a4-stellar/tessera-indexer:v1.0.0",
			Environment:        "testnet",
			RegistryContractID: "CREGISTRY",
			AutoDiscoverAssets: true,
			CanaryRollout: v1alpha1.CanaryRolloutSpec{
				Enabled:          true,
				Steps:            []int32{10, 50, 100},
				AnalysisTemplate: "tessera-api-p99-latency",
			},
		},
	}
}

func newRolloutHarness() (*IndexerReconciler, *mockK8sClient, *fakeCluster) {
	client := newMockK8sClient()
	client.deploymentReplicas["tessera-indexer"] = 2
	client.deploymentReady["tessera-indexer"] = 2
	cluster := newFakeCluster()
	cluster.registry = RegistryState{WasmHash: "wasm-a", Assets: []string{"CASSET2", "CASSET1"}}
	r := NewIndexerReconciler(client,
		WithRegistryWatcher(cluster),
		WithClusterResources(cluster),
		WithRolloutManager(cluster),
	)
	return r, client, cluster
}

func reconcileOK(t *testing.T, r *IndexerReconciler, idx *v1alpha1.TesseraIndexer) ReconcileResult {
	t.Helper()
	res, err := r.Reconcile(context.Background(), idx)
	if err != nil {
		t.Fatalf("unexpected reconcile error: %v", err)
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

func TestRegistryWatch_PublishesConfigAndAddsFinalizer(t *testing.T) {
	r, client, cluster := newRolloutHarness()
	idx := newRolloutIndexer()

	reconcileOK(t, r, idx)

	cm := cluster.configMaps["tessera/tessera-indexer-registry"]
	if cm["REGISTRY_CONTRACT_ID"] != "CREGISTRY" || cm["REGISTRY_WASM_HASH"] != "wasm-a" || cm["STELLAR_NETWORK"] != "testnet" {
		t.Fatalf("unexpected registry ConfigMap: %v", cm)
	}
	if cm["ASSET_CONTRACT_IDS"] != "CASSET1,CASSET2" {
		t.Fatalf("expected sorted discovered assets, got %q", cm["ASSET_CONTRACT_IDS"])
	}
	if !hasFinalizer(&idx.ObjectMeta, IndexerFinalizer) {
		t.Fatalf("expected finalizer %s to be added", IndexerFinalizer)
	}
	// First deployment is adopted directly as the stable revision.
	if client.deploymentImage["tessera-indexer"] != idx.Spec.Image || len(cluster.canarySteps) != 0 {
		t.Fatalf("expected direct deployment on first reconcile, canary steps %v", cluster.weights())
	}
	if idx.Status.ObservedRegistryWasmHash != "wasm-a" || idx.Status.StableImage != idx.Spec.Image {
		t.Fatalf("unexpected status: %+v", idx.Status)
	}
	if idx.Status.Phase != v1alpha1.PhaseRunning {
		t.Fatalf("expected Running, got %s", idx.Status.Phase)
	}
}

func TestRegistryUpgrade_TriggersCanaryRolloutAndPromotes(t *testing.T) {
	r, _, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	reconcileOK(t, r, idx)
	stableHash := idx.Status.ConfigHash

	// Contract upgrade on chain: new WASM and a newly registered asset.
	cluster.registry = RegistryState{WasmHash: "wasm-b", Assets: []string{"CASSET1", "CASSET2", "CASSET3"}}
	res := reconcileOK(t, r, idx)

	if conditionStatus(idx, "RegistryUpgradeDetected") != "True" {
		t.Fatalf("expected RegistryUpgradeDetected condition, got %+v", idx.Status.Conditions)
	}
	if got := cluster.configMaps["tessera/tessera-indexer-registry"]["REGISTRY_WASM_HASH"]; got != "wasm-b" {
		t.Fatalf("expected ConfigMap to carry the new WASM hash, got %q", got)
	}
	if idx.Status.ConfigHash == stableHash {
		t.Fatalf("expected config hash to change after upgrade")
	}
	if !res.BlockRollingUpdate || idx.Status.Rollout == nil || idx.Status.Rollout.Phase != v1alpha1.RolloutProgressing {
		t.Fatalf("expected a progressing canary rollout, got %+v (res %+v)", idx.Status.Rollout, res)
	}
	if w := cluster.weights(); len(w) != 1 || w[0] != 10 {
		t.Fatalf("expected first canary step at 10%%, got %v", w)
	}
	req := cluster.analysisReqs[0]
	if req.Template != "tessera-api-p99-latency" || req.Args["p99-threshold-seconds"] != DefaultP99LatencyThresholdSeconds {
		t.Fatalf("unexpected analysis request: %+v", req)
	}

	// Analysis still running: hold.
	reconcileOK(t, r, idx)
	if len(cluster.canarySteps) != 1 {
		t.Fatalf("expected no step change while analysis runs, got %v", cluster.weights())
	}

	// Each step passes analysis: 10 -> 50 -> 100 -> promote.
	for i := 0; i < 3; i++ {
		cluster.analyses[idx.Status.Rollout.AnalysisRun] = AnalysisSuccessful
		reconcileOK(t, r, idx)
	}
	if w := cluster.weights(); len(w) != 3 || w[1] != 50 || w[2] != 100 {
		t.Fatalf("expected weights [10 50 100], got %v", w)
	}
	if cluster.promoted != 1 || idx.Status.Rollout.Phase != v1alpha1.RolloutSucceeded {
		t.Fatalf("expected promotion, promoted=%d rollout=%+v", cluster.promoted, idx.Status.Rollout)
	}
	if idx.Status.StableConfigHash != idx.Status.ConfigHash {
		t.Fatalf("expected the upgraded config to become stable")
	}
	if cluster.aborted != 0 {
		t.Fatalf("expected no aborts, got %d", cluster.aborted)
	}
}

func TestCanaryRollout_RollsBackOnP99LatencyBreach(t *testing.T) {
	r, _, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	idx.Spec.CanaryRollout.P99LatencyThresholdSeconds = "0.25"
	reconcileOK(t, r, idx)

	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v1.1.0"
	reconcileOK(t, r, idx) // canary 10%
	cluster.analyses[idx.Status.Rollout.AnalysisRun] = AnalysisSuccessful
	reconcileOK(t, r, idx) // canary 50%
	if cluster.analysisReqs[1].Args["p99-threshold-seconds"] != "0.25" {
		t.Fatalf("expected configured p99 threshold to reach the analysis, got %+v", cluster.analysisReqs[1].Args)
	}

	// The p99 latency analysis fails at 50%.
	cluster.analyses[idx.Status.Rollout.AnalysisRun] = AnalysisFailed
	res, err := r.Reconcile(context.Background(), idx)
	if err != nil {
		t.Fatalf("rollback should not surface as a reconcile error: %v", err)
	}
	if cluster.aborted != 1 || cluster.promoted != 0 {
		t.Fatalf("expected abort without promotion, aborted=%d promoted=%d", cluster.aborted, cluster.promoted)
	}
	if idx.Status.Rollout.Phase != v1alpha1.RolloutRolledBack || conditionStatus(idx, "RolloutRolledBack") != "True" {
		t.Fatalf("expected RolledBack rollout and condition, got %+v", idx.Status.Rollout)
	}
	if idx.Status.Phase != v1alpha1.PhaseFailed || res.RequeueAfter == 0 {
		t.Fatalf("expected Failed phase with requeue, got %s %+v", idx.Status.Phase, res)
	}
	if idx.Status.StableImage != "ghcr.io/a4-stellar/tessera-indexer:v1.0.0" {
		t.Fatalf("stable image must stay on the previous revision, got %s", idx.Status.StableImage)
	}

	// The failed revision is not retried while the spec is unchanged.
	stepsBefore := len(cluster.canarySteps)
	reconcileOK(t, r, idx)
	if len(cluster.canarySteps) != stepsBefore || cluster.aborted != 1 {
		t.Fatalf("expected no retry of a rolled-back revision")
	}

	// A new image starts a fresh rollout.
	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v1.1.1"
	reconcileOK(t, r, idx)
	if idx.Status.Rollout.Phase != v1alpha1.RolloutProgressing || idx.Status.Rollout.Weight != 10 {
		t.Fatalf("expected a new rollout at 10%%, got %+v", idx.Status.Rollout)
	}
}

func TestCanaryRollout_InconclusiveAnalysisRollsBack(t *testing.T) {
	r, _, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	reconcileOK(t, r, idx)
	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v1.2.0"
	reconcileOK(t, r, idx)
	cluster.analyses[idx.Status.Rollout.AnalysisRun] = AnalysisInconclusive
	reconcileOK(t, r, idx)
	if idx.Status.Rollout.Phase != v1alpha1.RolloutRolledBack || cluster.aborted != 1 {
		t.Fatalf("expected inconclusive analysis to roll back, got %+v", idx.Status.Rollout)
	}
}

func TestCanaryRollout_NewRevisionSupersedesInFlightRollout(t *testing.T) {
	r, _, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	reconcileOK(t, r, idx)
	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v2.0.0"
	reconcileOK(t, r, idx)
	first := idx.Status.Rollout.Revision

	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v2.0.1"
	reconcileOK(t, r, idx)
	if cluster.aborted != 1 || idx.Status.Rollout.Revision == first || idx.Status.Rollout.Weight != 10 {
		t.Fatalf("expected the in-flight rollout to be replaced, got %+v (aborted %d)", idx.Status.Rollout, cluster.aborted)
	}

	// Reverting to the stable image mid-rollout aborts it.
	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v1.0.0"
	reconcileOK(t, r, idx)
	if cluster.aborted != 2 || idx.Status.Rollout.Phase != v1alpha1.RolloutRolledBack {
		t.Fatalf("expected revert to stable to abort the rollout, got %+v", idx.Status.Rollout)
	}
}

func TestConfigDrift_RepairsEditedAndDeletedConfigMap(t *testing.T) {
	r, _, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	reconcileOK(t, r, idx)
	want := cluster.configMaps["tessera/tessera-indexer-registry"]["ASSET_CONTRACT_IDS"]

	// Someone edits the ConfigMap by hand.
	cluster.configMaps["tessera/tessera-indexer-registry"]["ASSET_CONTRACT_IDS"] = "CROGUE"
	reconcileOK(t, r, idx)
	if got := cluster.configMaps["tessera/tessera-indexer-registry"]["ASSET_CONTRACT_IDS"]; got != want {
		t.Fatalf("expected drift to be repaired to %q, got %q", want, got)
	}
	if conditionStatus(idx, "ConfigDriftRepaired") != "True" {
		t.Fatalf("expected ConfigDriftRepaired condition")
	}

	// Someone deletes it.
	delete(cluster.configMaps, "tessera/tessera-indexer-registry")
	reconcileOK(t, r, idx)
	if _, ok := cluster.configMaps["tessera/tessera-indexer-registry"]; !ok {
		t.Fatalf("expected deleted ConfigMap to be recreated")
	}
	// Repairing drift does not start a rollout: the desired config is unchanged.
	if len(cluster.canarySteps) != 0 {
		t.Fatalf("drift repair must not trigger a canary, got %v", cluster.weights())
	}
}

func TestRegistryUnavailable_HoldsWorkloadUnchanged(t *testing.T) {
	r, client, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	cluster.registryErr = errors.New("rpc timeout")

	res, err := r.Reconcile(context.Background(), idx)
	if err == nil || res.RequeueAfter == 0 {
		t.Fatalf("expected error with requeue, got %v %+v", err, res)
	}
	if conditionStatus(idx, "RegistryUnavailable") != "True" {
		t.Fatalf("expected RegistryUnavailable condition")
	}
	if _, touched := client.deploymentImage["tessera-indexer"]; touched {
		t.Fatalf("workload must not change while the registry is unreadable")
	}
}

func TestCanaryDisabled_AppliesImageDirectly(t *testing.T) {
	r, client, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	idx.Spec.CanaryRollout.Enabled = false
	reconcileOK(t, r, idx)
	idx.Spec.Image = "ghcr.io/a4-stellar/tessera-indexer:v3.0.0"
	reconcileOK(t, r, idx)
	if client.deploymentImage["tessera-indexer"] != idx.Spec.Image || len(cluster.canarySteps) != 0 {
		t.Fatalf("expected direct image update without canary")
	}
}

func TestFinalizer_TearsDownPVCsAndLeases(t *testing.T) {
	r, client, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	reconcileOK(t, r, idx)

	owned := map[string]string{"app.kubernetes.io/instance": "tessera-indexer", "app.kubernetes.io/managed-by": "tessera-operator"}
	other := map[string]string{"app.kubernetes.io/instance": "other", "app.kubernetes.io/managed-by": "tessera-operator"}
	cluster.pvcs["data-tessera-indexer-0"] = owned
	cluster.pvcs["data-tessera-indexer-1"] = owned
	cluster.pvcs["data-other-0"] = other
	cluster.leases["tessera-indexer-leader"] = owned

	now := time.Now()
	idx.ObjectMeta.DeletionTimestamp = &now
	client.deploymentImage = map[string]string{}
	res := reconcileOK(t, r, idx)

	if len(cluster.pvcs) != 1 || cluster.pvcs["data-other-0"] == nil {
		t.Fatalf("expected only the indexer's PVCs deleted, left %v", cluster.pvcs)
	}
	if len(cluster.leases) != 0 {
		t.Fatalf("expected leases deleted, left %v", cluster.leases)
	}
	if _, ok := cluster.configMaps["tessera/tessera-indexer-registry"]; ok {
		t.Fatalf("expected registry ConfigMap deleted")
	}
	if hasFinalizer(&idx.ObjectMeta, IndexerFinalizer) {
		t.Fatalf("expected finalizer removed after cleanup")
	}
	if res.Requeue || res.RequeueAfter != 0 || len(client.deploymentImage) != 0 {
		t.Fatalf("deletion must not touch the workload or requeue, got %+v", res)
	}
}

func TestFinalizer_KeptWhenCleanupFails(t *testing.T) {
	r, _, cluster := newRolloutHarness()
	idx := newRolloutIndexer()
	reconcileOK(t, r, idx)
	cluster.pvcErr = errors.New("forbidden")
	now := time.Now()
	idx.ObjectMeta.DeletionTimestamp = &now

	res, err := r.Reconcile(context.Background(), idx)
	if err == nil || res.RequeueAfter == 0 {
		t.Fatalf("expected retry on cleanup failure, got %v %+v", err, res)
	}
	if !hasFinalizer(&idx.ObjectMeta, IndexerFinalizer) {
		t.Fatalf("finalizer must stay until cleanup succeeds")
	}
	if conditionStatus(idx, "CleanupFailed") != "True" {
		t.Fatalf("expected CleanupFailed condition")
	}
}

func TestCanarySteps_DefaultsAndAlwaysEndsAtFullWeight(t *testing.T) {
	if got := canarySteps(v1alpha1.CanaryRolloutSpec{}); len(got) != 3 || got[2] != 100 {
		t.Fatalf("expected default steps, got %v", got)
	}
	if got := canarySteps(v1alpha1.CanaryRolloutSpec{Steps: []int32{0, 20, 150, 60}}); len(got) != 3 || got[0] != 20 || got[1] != 60 || got[2] != 100 {
		t.Fatalf("expected invalid weights dropped and 100 appended, got %v", got)
	}
}
