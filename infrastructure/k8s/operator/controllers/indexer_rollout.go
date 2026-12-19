package controllers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/A4-Stellar/Tessera/infrastructure/k8s/operator/api/v1alpha1"
)

// IndexerFinalizer guards PVC and lease cleanup when a TesseraIndexer is deleted.
const IndexerFinalizer = "operator.tessera.io/indexer-cleanup"

// ErrNotFound is returned by ClusterResources when an object does not exist.
var ErrNotFound = errors.New("not found")

// DefaultCanarySteps is used when spec.canaryRollout.steps is empty.
var DefaultCanarySteps = []int32{10, 50, 100}

// DefaultP99LatencyThresholdSeconds is the p99 limit passed to the analysis
// when spec.canaryRollout.p99LatencyThresholdSeconds is empty.
const DefaultP99LatencyThresholdSeconds = "0.5"

// RegistryState is what the operator reads from the Soroban registry contract.
type RegistryState struct {
	// WasmHash is the hash of the contract's installed WASM; it changes on upgrade.
	WasmHash string
	// Assets are the asset contract IDs registered in the registry.
	Assets []string
}

// RegistryWatcher reads Soroban registry contract state.
type RegistryWatcher interface {
	GetRegistryState(ctx context.Context, network, contractID string) (RegistryState, error)
}

// ClusterResources manages the namespaced objects owned by an indexer.
type ClusterResources interface {
	// GetConfigMap returns ErrNotFound when the ConfigMap does not exist.
	GetConfigMap(ctx context.Context, namespace, name string) (map[string]string, error)
	ApplyConfigMap(ctx context.Context, namespace, name string, data map[string]string) error
	DeleteConfigMap(ctx context.Context, namespace, name string) error
	DeletePersistentVolumeClaims(ctx context.Context, namespace string, selector map[string]string) (int, error)
	DeleteLeases(ctx context.Context, namespace string, selector map[string]string) (int, error)
}

// AnalysisPhase is the phase of an Argo AnalysisRun.
type AnalysisPhase string

const (
	AnalysisPending      AnalysisPhase = "Pending"
	AnalysisRunning      AnalysisPhase = "Running"
	AnalysisSuccessful   AnalysisPhase = "Successful"
	AnalysisFailed       AnalysisPhase = "Failed"
	AnalysisError        AnalysisPhase = "Error"
	AnalysisInconclusive AnalysisPhase = "Inconclusive"
)

// CanaryStep is one canary weight applied to the Argo Rollout.
type CanaryStep struct {
	Image      string
	ConfigHash string
	Weight     int32
}

// AnalysisRequest starts an AnalysisRun from an AnalysisTemplate.
type AnalysisRequest struct {
	Template string
	Revision string
	Step     int32
	Args     map[string]string
}

// RolloutManager drives an Argo Rollout for the indexer workload.
type RolloutManager interface {
	SetCanaryStep(ctx context.Context, namespace, name string, step CanaryStep) error
	StartAnalysis(ctx context.Context, namespace, name string, req AnalysisRequest) (string, error)
	GetAnalysisPhase(ctx context.Context, namespace, runName string) (AnalysisPhase, error)
	Promote(ctx context.Context, namespace, name string) error
	Abort(ctx context.Context, namespace, name string) error
}

// ReconcilerOption configures optional collaborators of IndexerReconciler.
type ReconcilerOption func(*IndexerReconciler)

// WithRegistryWatcher enables Soroban registry watching.
func WithRegistryWatcher(w RegistryWatcher) ReconcilerOption {
	return func(r *IndexerReconciler) { r.Registry = w }
}

// WithClusterResources enables ConfigMap reconciliation and finalizer cleanup.
func WithClusterResources(c ClusterResources) ReconcilerOption {
	return func(r *IndexerReconciler) { r.Resources = c }
}

// WithRolloutManager enables canary rollouts.
func WithRolloutManager(m RolloutManager) ReconcilerOption {
	return func(r *IndexerReconciler) { r.Rollouts = m }
}

// registryConfigMapName is the ConfigMap the indexer reads registry settings from.
func registryConfigMapName(indexer *v1alpha1.TesseraIndexer) string {
	return indexer.ObjectMeta.Name + "-registry"
}

// ownedSelector selects the PVCs and leases created for an indexer.
func ownedSelector(indexer *v1alpha1.TesseraIndexer) map[string]string {
	return map[string]string{
		"app.kubernetes.io/instance":   indexer.ObjectMeta.Name,
		"app.kubernetes.io/managed-by": "tessera-operator",
	}
}

func hasFinalizer(meta *v1alpha1.ObjectMeta, name string) bool {
	for _, f := range meta.Finalizers {
		if f == name {
			return true
		}
	}
	return false
}

func removeFinalizer(meta *v1alpha1.ObjectMeta, name string) {
	kept := meta.Finalizers[:0]
	for _, f := range meta.Finalizers {
		if f != name {
			kept = append(kept, f)
		}
	}
	meta.Finalizers = kept
}

// handleDeletion tears down PVCs, leases and the registry ConfigMap, then
// removes the finalizer. It reports whether the object is being deleted.
func (r *IndexerReconciler) handleDeletion(ctx context.Context, indexer *v1alpha1.TesseraIndexer) (bool, ReconcileResult, error) {
	if indexer.ObjectMeta.DeletionTimestamp == nil {
		if r.Resources != nil && !hasFinalizer(&indexer.ObjectMeta, IndexerFinalizer) {
			indexer.ObjectMeta.Finalizers = append(indexer.ObjectMeta.Finalizers, IndexerFinalizer)
		}
		return false, ReconcileResult{}, nil
	}
	if !hasFinalizer(&indexer.ObjectMeta, IndexerFinalizer) || r.Resources == nil {
		return true, ReconcileResult{}, nil
	}

	ns := indexer.ObjectMeta.Namespace
	selector := ownedSelector(indexer)
	pvcs, err := r.Resources.DeletePersistentVolumeClaims(ctx, ns, selector)
	if err != nil {
		r.setCondition(indexer, "CleanupFailed", "True", "Failed to delete PersistentVolumeClaims: "+err.Error())
		return true, ReconcileResult{RequeueAfter: 10 * time.Second}, err
	}
	leases, err := r.Resources.DeleteLeases(ctx, ns, selector)
	if err != nil {
		r.setCondition(indexer, "CleanupFailed", "True", "Failed to delete leases: "+err.Error())
		return true, ReconcileResult{RequeueAfter: 10 * time.Second}, err
	}
	if err := r.Resources.DeleteConfigMap(ctx, ns, registryConfigMapName(indexer)); err != nil && !errors.Is(err, ErrNotFound) {
		r.setCondition(indexer, "CleanupFailed", "True", "Failed to delete registry ConfigMap: "+err.Error())
		return true, ReconcileResult{RequeueAfter: 10 * time.Second}, err
	}

	removeFinalizer(&indexer.ObjectMeta, IndexerFinalizer)
	r.setCondition(indexer, "CleanupComplete", "True",
		fmt.Sprintf("Deleted %d PersistentVolumeClaims and %d leases", pvcs, leases))
	return true, ReconcileResult{}, nil
}

// desiredRegistryConfig builds the indexer ConfigMap data from registry state.
func desiredRegistryConfig(indexer *v1alpha1.TesseraIndexer, state RegistryState) (map[string]string, []string) {
	data := map[string]string{
		"REGISTRY_CONTRACT_ID": indexer.Spec.RegistryContractID,
		"REGISTRY_WASM_HASH":   state.WasmHash,
		"STELLAR_NETWORK":      indexer.Spec.Environment,
	}
	var assets []string
	if indexer.Spec.AutoDiscoverAssets {
		seen := map[string]bool{}
		for _, a := range state.Assets {
			a = strings.TrimSpace(a)
			if a != "" && !seen[a] {
				seen[a] = true
				assets = append(assets, a)
			}
		}
		sort.Strings(assets)
		data["ASSET_CONTRACT_IDS"] = strings.Join(assets, ",")
	}
	return data, assets
}

// configHash is a stable hash of ConfigMap data.
func configHash(data map[string]string) string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, data[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func equalData(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// reconcileRegistry watches the registry contract and keeps the indexer
// ConfigMap in line with it, repairing manual edits or deletion.
func (r *IndexerReconciler) reconcileRegistry(ctx context.Context, indexer *v1alpha1.TesseraIndexer) error {
	if indexer.Spec.RegistryContractID == "" || r.Registry == nil || r.Resources == nil {
		return nil
	}
	state, err := r.Registry.GetRegistryState(ctx, indexer.Spec.Environment, indexer.Spec.RegistryContractID)
	if err != nil {
		r.setCondition(indexer, "RegistryUnavailable", "True", "Failed to read registry contract: "+err.Error())
		return err
	}
	r.setCondition(indexer, "RegistryUnavailable", "False", "Registry contract state read")

	desired, assets := desiredRegistryConfig(indexer, state)
	ns, name := indexer.ObjectMeta.Namespace, registryConfigMapName(indexer)

	current, err := r.Resources.GetConfigMap(ctx, ns, name)
	switch {
	case errors.Is(err, ErrNotFound):
		current = nil
	case err != nil:
		return err
	}

	upgraded := indexer.Status.ObservedRegistryWasmHash != "" && indexer.Status.ObservedRegistryWasmHash != state.WasmHash
	if !equalData(current, desired) {
		if err := r.Resources.ApplyConfigMap(ctx, ns, name, desired); err != nil {
			return err
		}
		switch {
		case upgraded:
			r.setCondition(indexer, "RegistryUpgradeDetected", "True",
				fmt.Sprintf("Registry WASM changed from %s to %s; ConfigMap updated", indexer.Status.ObservedRegistryWasmHash, state.WasmHash))
		case current != nil && configHash(current) != indexer.Status.ConfigHash:
			// The live ConfigMap no longer matches what the operator last applied.
			r.setCondition(indexer, "ConfigDriftRepaired", "True", "ConfigMap "+name+" was modified outside the operator and has been restored")
		case current == nil && indexer.Status.ConfigHash != "":
			r.setCondition(indexer, "ConfigDriftRepaired", "True", "ConfigMap "+name+" was deleted and has been recreated")
		}
	}

	indexer.Status.ObservedRegistryWasmHash = state.WasmHash
	indexer.Status.DiscoveredAssets = assets
	indexer.Status.ConfigHash = configHash(desired)
	return nil
}

func canarySteps(spec v1alpha1.CanaryRolloutSpec) []int32 {
	var steps []int32
	for _, s := range spec.Steps {
		if s > 0 && s <= 100 {
			steps = append(steps, s)
		}
	}
	if len(steps) == 0 {
		steps = append(steps, DefaultCanarySteps...)
	}
	if steps[len(steps)-1] != 100 {
		steps = append(steps, 100)
	}
	return steps
}

func rolloutRevision(image, cfgHash string) string {
	sum := sha256.Sum256([]byte(image + "\n" + cfgHash))
	return hex.EncodeToString(sum[:])[:12]
}

// reconcileWorkload applies the image and config to the workload: directly,
// or through a canary rollout gated by analysis when enabled. It returns a
// non-nil result when the reconcile loop should stop and requeue.
func (r *IndexerReconciler) reconcileWorkload(ctx context.Context, indexer *v1alpha1.TesseraIndexer) (*ReconcileResult, error) {
	ns, name := indexer.ObjectMeta.Namespace, indexer.ObjectMeta.Name
	canary := indexer.Spec.CanaryRollout
	if !canary.Enabled || r.Rollouts == nil {
		if err := r.Client.UpdateDeploymentImage(ctx, ns, name, indexer.Spec.Image); err != nil {
			return &ReconcileResult{Requeue: true}, err
		}
		indexer.Status.StableImage = indexer.Spec.Image
		indexer.Status.StableConfigHash = indexer.Status.ConfigHash
		return nil, nil
	}

	image, cfg := indexer.Spec.Image, indexer.Status.ConfigHash
	if indexer.Status.StableImage == "" {
		// First deployment: nothing to compare against, so adopt it as stable.
		if err := r.Client.UpdateDeploymentImage(ctx, ns, name, image); err != nil {
			return &ReconcileResult{Requeue: true}, err
		}
		indexer.Status.StableImage, indexer.Status.StableConfigHash = image, cfg
		return nil, nil
	}

	revision := rolloutRevision(image, cfg)
	ro := indexer.Status.Rollout
	if image == indexer.Status.StableImage && cfg == indexer.Status.StableConfigHash {
		if ro != nil && ro.Phase == v1alpha1.RolloutProgressing {
			// Spec went back to the stable revision mid-rollout: stop it.
			if err := r.Rollouts.Abort(ctx, ns, name); err != nil {
				return &ReconcileResult{Requeue: true}, err
			}
			ro.Phase, ro.Message = v1alpha1.RolloutRolledBack, "Desired revision reverted to stable; canary aborted"
		}
		return nil, nil
	}

	steps := canarySteps(canary)
	if ro == nil || ro.Revision != revision {
		if ro != nil && ro.Phase == v1alpha1.RolloutProgressing {
			// A newer revision supersedes the one in flight.
			if err := r.Rollouts.Abort(ctx, ns, name); err != nil {
				return &ReconcileResult{Requeue: true}, err
			}
		}
		ro = &v1alpha1.RolloutStatus{Revision: revision, Image: image, ConfigHash: cfg, Phase: v1alpha1.RolloutProgressing}
		indexer.Status.Rollout = ro
		return r.startCanaryStep(ctx, indexer, ro, 0, steps)
	}

	if ro.Phase != v1alpha1.RolloutProgressing {
		// Rolled back (or finished) revisions are not retried until the spec changes.
		return nil, nil
	}

	phase, err := r.Rollouts.GetAnalysisPhase(ctx, ns, ro.AnalysisRun)
	if err != nil {
		return &ReconcileResult{RequeueAfter: 15 * time.Second}, err
	}
	switch phase {
	case AnalysisPending, AnalysisRunning:
		indexer.Status.Phase = v1alpha1.PhaseDeploying
		return &ReconcileResult{RequeueAfter: 30 * time.Second, BlockRollingUpdate: true}, nil
	case AnalysisSuccessful:
		next := ro.Step + 1
		if int(next) < len(steps) {
			return r.startCanaryStep(ctx, indexer, ro, next, steps)
		}
		if err := r.Rollouts.Promote(ctx, ns, name); err != nil {
			return &ReconcileResult{Requeue: true}, err
		}
		ro.Phase, ro.Message = v1alpha1.RolloutSucceeded, "Canary analysis passed at every step; revision promoted"
		indexer.Status.StableImage, indexer.Status.StableConfigHash = ro.Image, ro.ConfigHash
		r.setCondition(indexer, "RolloutSucceeded", "True", "Revision "+ro.Revision+" promoted to stable")
		r.setCondition(indexer, "RolloutRolledBack", "False", "Latest rollout was promoted")
		return nil, nil
	default:
		// Failed, Error or Inconclusive: the analysis did not prove the canary
		// healthy, so return all traffic to the stable revision.
		if err := r.Rollouts.Abort(ctx, ns, name); err != nil {
			return &ReconcileResult{Requeue: true}, err
		}
		ro.Phase = v1alpha1.RolloutRolledBack
		ro.Message = fmt.Sprintf("Analysis %s %s at %d%% canary weight (p99 rwa_http_request_duration_seconds limit %ss); rolled back to %s",
			ro.AnalysisRun, strings.ToLower(string(phase)), ro.Weight, p99Threshold(canary), indexer.Status.StableImage)
		indexer.Status.Phase = v1alpha1.PhaseFailed
		r.setCondition(indexer, "RolloutRolledBack", "True", ro.Message)
		return &ReconcileResult{RequeueAfter: 30 * time.Second}, nil
	}
}

func p99Threshold(spec v1alpha1.CanaryRolloutSpec) string {
	if spec.P99LatencyThresholdSeconds != "" {
		return spec.P99LatencyThresholdSeconds
	}
	return DefaultP99LatencyThresholdSeconds
}

func (r *IndexerReconciler) startCanaryStep(
	ctx context.Context,
	indexer *v1alpha1.TesseraIndexer,
	ro *v1alpha1.RolloutStatus,
	step int32,
	steps []int32,
) (*ReconcileResult, error) {
	ns, name := indexer.ObjectMeta.Namespace, indexer.ObjectMeta.Name
	weight := steps[step]
	if err := r.Rollouts.SetCanaryStep(ctx, ns, name, CanaryStep{Image: ro.Image, ConfigHash: ro.ConfigHash, Weight: weight}); err != nil {
		return &ReconcileResult{Requeue: true}, err
	}
	run, err := r.Rollouts.StartAnalysis(ctx, ns, name, AnalysisRequest{
		Template: indexer.Spec.CanaryRollout.AnalysisTemplate,
		Revision: ro.Revision,
		Step:     step,
		Args: map[string]string{
			"service-name":          name + "-canary",
			"p99-threshold-seconds": p99Threshold(indexer.Spec.CanaryRollout),
			"canary-weight":         fmt.Sprint(weight),
		},
	})
	if err != nil {
		return &ReconcileResult{Requeue: true}, err
	}
	ro.Step, ro.Weight, ro.AnalysisRun = step, weight, run
	ro.Message = fmt.Sprintf("Canary at %d%%; waiting for analysis %s", weight, run)
	indexer.Status.Phase = v1alpha1.PhaseDeploying
	r.setCondition(indexer, "RolloutProgressing", "True", ro.Message)
	return &ReconcileResult{RequeueAfter: 30 * time.Second, BlockRollingUpdate: true}, nil
}
