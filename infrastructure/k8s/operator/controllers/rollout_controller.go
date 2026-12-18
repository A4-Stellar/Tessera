package controllers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A4-Stellar/Tessera/infrastructure/k8s/operator/api/v1alpha1"
)

// IndexerFinalizer blocks TesseraIndexer deletion until the operator has
// removed the indexer's PersistentVolumeClaims and leader-election Leases.
const IndexerFinalizer = "operator.tessera.io/cleanup"

// Defaults for spec.canaryRollout.
var (
	DefaultCanarySteps                = []int32{25, 100}
	DefaultP99LatencyThresholdSeconds = 1.5
)

// RegistryState is what the operator reads from the Soroban asset registry.
type RegistryState struct {
	// WasmHash identifies the deployed contract code; it changes on upgrade.
	WasmHash string
	// Ledger is the ledger the state was read at.
	Ledger uint32
	// Assets are the asset contract ids the registry lists.
	Assets []string
}

// RegistryWatcher reads the registry contract (e.g. through Soroban RPC
// getLedgerEntries on the contract instance).
type RegistryWatcher interface {
	GetRegistryState(ctx context.Context, contractID string) (RegistryState, error)
}

// RolloutTarget is the desired Argo Rollout pod template.
type RolloutTarget struct {
	Image      string
	ConfigHash string
	Steps      []int32
}

// RolloutObservation is the live Argo Rollout pod template.
type RolloutObservation struct {
	Image      string
	ConfigHash string
}

// AnalysisPhase mirrors Argo AnalysisRun phases.
type AnalysisPhase string

const (
	AnalysisPending    AnalysisPhase = "Pending"
	AnalysisRunning    AnalysisPhase = "Running"
	AnalysisSuccessful AnalysisPhase = "Successful"
	AnalysisFailed     AnalysisPhase = "Failed"
	AnalysisError      AnalysisPhase = "Error"
)

// AnalysisResult is the outcome of one AnalysisRun.
type AnalysisResult struct {
	Phase   AnalysisPhase
	Message string
	// MeasuredP99Seconds is the last rwa_http_request_duration_seconds p99 sample.
	MeasuredP99Seconds float64
}

// RolloutClient abstracts the ConfigMap, Argo Rollouts and storage operations
// the progressive-delivery reconciler needs.
type RolloutClient interface {
	GetConfigMap(ctx context.Context, namespace, name string) (map[string]string, bool, error)
	ApplyConfigMap(ctx context.Context, namespace, name string, data map[string]string) error
	GetRollout(ctx context.Context, namespace, name string) (RolloutObservation, bool, error)
	ApplyRollout(ctx context.Context, namespace, name string, target RolloutTarget) error
	SetCanaryWeight(ctx context.Context, namespace, name string, weight int32) error
	PromoteRollout(ctx context.Context, namespace, name string) error
	AbortRollout(ctx context.Context, namespace, name, reason string) error
	CreateAnalysisRun(ctx context.Context, namespace, name string, templates []string, args map[string]string) error
	GetAnalysisRun(ctx context.Context, namespace, name string) (AnalysisResult, error)
	DeletePersistentVolumeClaims(ctx context.Context, namespace string, selector map[string]string) (int, error)
	DeleteLeases(ctx context.Context, namespace string, selector map[string]string) (int, error)
}

// NewProgressiveIndexerReconciler constructs a reconciler that also watches
// the Soroban registry, keeps the indexer ConfigMap in sync, runs canary
// rollouts with analysis and rollback, and cleans up on deletion.
func NewProgressiveIndexerReconciler(client K8sClient, registry RegistryWatcher, rollouts RolloutClient) *IndexerReconciler {
	return &IndexerReconciler{Client: client, Registry: registry, Rollouts: rollouts}
}

// ConfigMapName is the indexer ConfigMap the operator owns.
func ConfigMapName(indexer *v1alpha1.TesseraIndexer) string {
	return indexer.ObjectMeta.Name + "-config"
}

// OwnedSelector selects the resources created for one indexer.
func OwnedSelector(indexer *v1alpha1.TesseraIndexer) map[string]string {
	return map[string]string{
		"app.kubernetes.io/instance":   indexer.ObjectMeta.Name,
		"app.kubernetes.io/managed-by": "tessera-operator",
	}
}

func hasFinalizer(indexer *v1alpha1.TesseraIndexer) bool {
	for _, f := range indexer.ObjectMeta.Finalizers {
		if f == IndexerFinalizer {
			return true
		}
	}
	return false
}

func removeFinalizer(indexer *v1alpha1.TesseraIndexer) {
	kept := indexer.ObjectMeta.Finalizers[:0]
	for _, f := range indexer.ObjectMeta.Finalizers {
		if f != IndexerFinalizer {
			kept = append(kept, f)
		}
	}
	indexer.ObjectMeta.Finalizers = kept
}

// reconcileFinalizer adds the cleanup finalizer to live indexers and, once
// deletion is requested, tears down PVCs and Leases before releasing it.
// done reports that reconciliation must stop here.
func (r *IndexerReconciler) reconcileFinalizer(ctx context.Context, indexer *v1alpha1.TesseraIndexer) (ReconcileResult, bool, error) {
	if r.Rollouts == nil {
		return ReconcileResult{}, false, nil
	}
	if indexer.ObjectMeta.DeletionTimestamp == nil {
		if !hasFinalizer(indexer) {
			indexer.ObjectMeta.Finalizers = append(indexer.ObjectMeta.Finalizers, IndexerFinalizer)
		}
		return ReconcileResult{}, false, nil
	}
	if !hasFinalizer(indexer) {
		return ReconcileResult{}, true, nil
	}

	indexer.Status.Phase = v1alpha1.PhaseTerminating
	ns, selector := indexer.ObjectMeta.Namespace, OwnedSelector(indexer)
	pvcs, err := r.Rollouts.DeletePersistentVolumeClaims(ctx, ns, selector)
	if err != nil {
		r.setCondition(indexer, "FinalizerCleanupFailed", "True", "Deleting PersistentVolumeClaims failed: "+err.Error())
		return ReconcileResult{RequeueAfter: 10 * time.Second}, true, err
	}
	leases, err := r.Rollouts.DeleteLeases(ctx, ns, selector)
	if err != nil {
		r.setCondition(indexer, "FinalizerCleanupFailed", "True", "Deleting Leases failed: "+err.Error())
		return ReconcileResult{RequeueAfter: 10 * time.Second}, true, err
	}
	removeFinalizer(indexer)
	r.setCondition(indexer, "FinalizerCleanupComplete", "True",
		fmt.Sprintf("Deleted %d PersistentVolumeClaims and %d Leases", pvcs, leases))
	return ReconcileResult{}, true, nil
}

// desiredConfig builds the indexer ConfigMap from the spec and the observed
// registry state. The registry ledger is deliberately left out: it changes
// every read and must not trigger rollouts.
func desiredConfig(indexer *v1alpha1.TesseraIndexer) map[string]string {
	data := map[string]string{
		"ENVIRONMENT":          indexer.Spec.Environment,
		"REGISTRY_CONTRACT_ID": indexer.Spec.RegistryContractID,
		"REGISTRY_WASM_HASH":   indexer.Status.ObservedRegistryWasmHash,
		"AUTO_DISCOVER_ASSETS": strconv.FormatBool(indexer.Spec.AutoDiscoverAssets),
	}
	if indexer.Spec.AutoDiscoverAssets {
		data["DISCOVERED_ASSETS"] = strings.Join(indexer.Status.DiscoveredAssets, ",")
	}
	return data
}

func hashConfig(data map[string]string) string {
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

func sameData(a, b map[string]string) bool {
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

// reconcileRegistry reads the registry contract and records upgrades and
// discovered assets in status. stop reports that the reconcile must wait.
func (r *IndexerReconciler) reconcileRegistry(ctx context.Context, indexer *v1alpha1.TesseraIndexer) (ReconcileResult, bool) {
	if r.Registry == nil || indexer.Spec.RegistryContractID == "" {
		return ReconcileResult{}, false
	}
	state, err := r.Registry.GetRegistryState(ctx, indexer.Spec.RegistryContractID)
	if err != nil {
		r.setCondition(indexer, "RegistryUnreachable", "True", "Reading registry contract failed: "+err.Error())
		if indexer.Status.ObservedRegistryWasmHash == "" {
			// Never roll out a config built without the registry.
			return ReconcileResult{RequeueAfter: 30 * time.Second}, true
		}
		return ReconcileResult{}, false
	}
	r.setCondition(indexer, "RegistryUnreachable", "False", fmt.Sprintf("Registry read at ledger %d", state.Ledger))

	previous := indexer.Status.ObservedRegistryWasmHash
	if previous != "" && state.WasmHash != previous {
		r.setCondition(indexer, "ContractUpgradeDetected", "True",
			fmt.Sprintf("Registry %s upgraded from WASM %s to %s at ledger %d",
				indexer.Spec.RegistryContractID, previous, state.WasmHash, state.Ledger))
	}
	indexer.Status.ObservedRegistryWasmHash = state.WasmHash
	indexer.Status.ObservedRegistryLedger = state.Ledger

	if indexer.Spec.AutoDiscoverAssets {
		assets := append([]string(nil), state.Assets...)
		sort.Strings(assets)
		indexer.Status.DiscoveredAssets = assets
	} else {
		indexer.Status.DiscoveredAssets = nil
	}
	return ReconcileResult{}, false
}

// reconcileConfigMap creates the indexer ConfigMap or repairs drift from
// manual edits, and returns the hash of its desired data.
func (r *IndexerReconciler) reconcileConfigMap(ctx context.Context, indexer *v1alpha1.TesseraIndexer) (string, error) {
	desired := desiredConfig(indexer)
	hash := hashConfig(desired)
	ns, name := indexer.ObjectMeta.Namespace, ConfigMapName(indexer)

	live, exists, err := r.Rollouts.GetConfigMap(ctx, ns, name)
	if err != nil {
		return "", err
	}
	if !exists || !sameData(live, desired) {
		if err := r.Rollouts.ApplyConfigMap(ctx, ns, name, desired); err != nil {
			return "", err
		}
		if exists {
			r.setCondition(indexer, "ConfigDriftRepaired", "True", "ConfigMap "+name+" differed from the desired state and was restored")
		} else {
			r.setCondition(indexer, "ConfigMapCreated", "True", "ConfigMap "+name+" created")
		}
	}
	indexer.Status.ConfigHash = hash
	return hash, nil
}

func revision(image, configHash string) string {
	return image + "@" + configHash
}

func splitRevision(rev string) (image, configHash string) {
	i := strings.LastIndex(rev, "@")
	if i < 0 {
		return rev, ""
	}
	return rev[:i], rev[i+1:]
}

func canarySteps(spec v1alpha1.CanaryRolloutSpec) []int32 {
	if len(spec.Steps) == 0 {
		return DefaultCanarySteps
	}
	return spec.Steps
}

func analysisTemplates(indexer *v1alpha1.TesseraIndexer) []string {
	if len(indexer.Spec.CanaryRollout.AnalysisTemplates) > 0 {
		return indexer.Spec.CanaryRollout.AnalysisTemplates
	}
	return []string{indexer.ObjectMeta.Name + "-p99-duration"}
}

func p99Threshold(spec v1alpha1.CanaryRolloutSpec) float64 {
	if spec.P99LatencyThresholdSeconds > 0 {
		return spec.P99LatencyThresholdSeconds
	}
	return DefaultP99LatencyThresholdSeconds
}

// AnalysisRunName names the AnalysisRun for one step of one revision.
func AnalysisRunName(indexer *v1alpha1.TesseraIndexer, rev string, step int32) string {
	sum := sha256.Sum256([]byte(rev))
	return fmt.Sprintf("%s-%s-step%d", indexer.ObjectMeta.Name, hex.EncodeToString(sum[:])[:8], step)
}

func (r *IndexerReconciler) startAnalysis(ctx context.Context, indexer *v1alpha1.TesseraIndexer, rev string, step int32) error {
	run := AnalysisRunName(indexer, rev, step)
	args := map[string]string{
		"service-name":          indexer.ObjectMeta.Name,
		"p99-threshold-seconds": strconv.FormatFloat(p99Threshold(indexer.Spec.CanaryRollout), 'f', -1, 64),
	}
	if err := r.Rollouts.CreateAnalysisRun(ctx, indexer.ObjectMeta.Namespace, run, analysisTemplates(indexer), args); err != nil {
		return err
	}
	indexer.Status.Rollout.AnalysisRun = run
	return nil
}

// reconcileRollout drives the canary state machine for the desired
// revision. stop reports that the rest of Reconcile must wait.
func (r *IndexerReconciler) reconcileRollout(ctx context.Context, indexer *v1alpha1.TesseraIndexer, configHash string) (ReconcileResult, bool, error) {
	ns, name := indexer.ObjectMeta.Namespace, indexer.ObjectMeta.Name
	spec := indexer.Spec.CanaryRollout
	steps := canarySteps(spec)
	st := &indexer.Status.Rollout
	desired := revision(indexer.Spec.Image, configHash)
	target := RolloutTarget{Image: indexer.Spec.Image, ConfigHash: configHash, Steps: steps}

	live, exists, err := r.Rollouts.GetRollout(ctx, ns, name)
	if err != nil {
		return ReconcileResult{Requeue: true}, true, err
	}
	matches := func(rev string) bool {
		image, hash := splitRevision(rev)
		return exists && live.Image == image && live.ConfigHash == hash
	}

	switch {
	case st.Phase == v1alpha1.RolloutRolledBack && st.CanaryRevision == desired:
		// The desired revision failed analysis: hold on stable until the spec
		// or the registry changes. Repair drift back to stable.
		if st.StableRevision != "" && !matches(st.StableRevision) {
			image, hash := splitRevision(st.StableRevision)
			if err := r.Rollouts.ApplyRollout(ctx, ns, name, RolloutTarget{Image: image, ConfigHash: hash, Steps: steps}); err != nil {
				return ReconcileResult{Requeue: true}, true, err
			}
			r.setCondition(indexer, "RolloutDriftRepaired", "True", "Rollout restored to stable revision "+st.StableRevision)
		}
		indexer.Status.Phase = v1alpha1.PhaseRolledBack
		return ReconcileResult{RequeueAfter: 60 * time.Second}, true, nil

	case st.Phase == v1alpha1.RolloutProgressing && st.CanaryRevision == desired:
		if !matches(desired) {
			if err := r.Rollouts.ApplyRollout(ctx, ns, name, target); err != nil {
				return ReconcileResult{Requeue: true}, true, err
			}
			if err := r.Rollouts.SetCanaryWeight(ctx, ns, name, st.CanaryWeight); err != nil {
				return ReconcileResult{Requeue: true}, true, err
			}
			r.setCondition(indexer, "RolloutDriftRepaired", "True", "Rollout restored to canary revision "+desired)
		}
		result, err := r.Rollouts.GetAnalysisRun(ctx, ns, st.AnalysisRun)
		if err != nil {
			return ReconcileResult{Requeue: true}, true, err
		}
		switch result.Phase {
		case AnalysisSuccessful:
			if int(st.Step)+1 < len(steps) {
				st.Step++
				st.CanaryWeight = steps[st.Step]
				if err := r.Rollouts.SetCanaryWeight(ctx, ns, name, st.CanaryWeight); err != nil {
					return ReconcileResult{Requeue: true}, true, err
				}
				if err := r.startAnalysis(ctx, indexer, desired, st.Step); err != nil {
					return ReconcileResult{Requeue: true}, true, err
				}
				indexer.Status.Phase = v1alpha1.PhaseRollingOut
				r.setCondition(indexer, "RolloutProgressing", "True",
					fmt.Sprintf("Canary %s at %d%% (step %d of %d)", desired, st.CanaryWeight, st.Step+1, len(steps)))
				return ReconcileResult{RequeueAfter: 15 * time.Second}, true, nil
			}
			if err := r.Rollouts.PromoteRollout(ctx, ns, name); err != nil {
				return ReconcileResult{Requeue: true}, true, err
			}
			st.Phase = v1alpha1.RolloutHealthy
			st.StableRevision = desired
			st.CanaryWeight = 100
			st.AnalysisRun = ""
			r.setCondition(indexer, "RolloutPromoted", "True", "Canary "+desired+" passed analysis and was promoted")
			return ReconcileResult{}, false, nil

		case AnalysisFailed, AnalysisError:
			reason := fmt.Sprintf("AnalysisRun %s %s: rwa_http_request_duration_seconds p99 %.3fs (threshold %.3fs)",
				st.AnalysisRun, strings.ToLower(string(result.Phase)), result.MeasuredP99Seconds, p99Threshold(spec))
			if result.Message != "" {
				reason += ": " + result.Message
			}
			if err := r.Rollouts.AbortRollout(ctx, ns, name, reason); err != nil {
				return ReconcileResult{Requeue: true}, true, err
			}
			st.Phase = v1alpha1.RolloutRolledBack
			st.RollbackReason = reason
			st.CanaryWeight = 0
			indexer.Status.Phase = v1alpha1.PhaseRolledBack
			r.setCondition(indexer, "RolloutRolledBack", "True", "Rolled back to "+st.StableRevision+": "+reason)
			return ReconcileResult{RequeueAfter: 60 * time.Second}, true, nil

		default:
			indexer.Status.Phase = v1alpha1.PhaseRollingOut
			return ReconcileResult{RequeueAfter: 15 * time.Second}, true, nil
		}

	case st.StableRevision == desired:
		// Steady state: keep the live Rollout on the stable revision.
		if !matches(desired) {
			if err := r.Rollouts.ApplyRollout(ctx, ns, name, target); err != nil {
				return ReconcileResult{Requeue: true}, true, err
			}
			r.setCondition(indexer, "RolloutDriftRepaired", "True", "Rollout restored to stable revision "+desired)
		}
		st.Phase = v1alpha1.RolloutHealthy
		return ReconcileResult{}, false, nil

	case st.StableRevision == "":
		// First deployment: nothing to compare a canary against.
		if err := r.Rollouts.ApplyRollout(ctx, ns, name, target); err != nil {
			return ReconcileResult{Requeue: true}, true, err
		}
		*st = v1alpha1.RolloutStatus{Phase: v1alpha1.RolloutHealthy, StableRevision: desired, CanaryWeight: 100}
		r.setCondition(indexer, "RolloutPromoted", "True", "Initial revision "+desired+" deployed")
		return ReconcileResult{}, false, nil

	default:
		// A new revision (image change or contract upgrade): start a canary.
		if err := r.Rollouts.ApplyRollout(ctx, ns, name, target); err != nil {
			return ReconcileResult{Requeue: true}, true, err
		}
		stable := st.StableRevision
		*st = v1alpha1.RolloutStatus{
			Phase:          v1alpha1.RolloutProgressing,
			StableRevision: stable,
			CanaryRevision: desired,
			Step:           0,
			CanaryWeight:   steps[0],
		}
		if err := r.Rollouts.SetCanaryWeight(ctx, ns, name, st.CanaryWeight); err != nil {
			return ReconcileResult{Requeue: true}, true, err
		}
		if err := r.startAnalysis(ctx, indexer, desired, 0); err != nil {
			return ReconcileResult{Requeue: true}, true, err
		}
		indexer.Status.Phase = v1alpha1.PhaseRollingOut
		r.setCondition(indexer, "RolloutProgressing", "True",
			fmt.Sprintf("Canary %s at %d%% (step 1 of %d), stable %s", desired, st.CanaryWeight, len(steps), stable))
		return ReconcileResult{RequeueAfter: 15 * time.Second}, true, nil
	}
}
