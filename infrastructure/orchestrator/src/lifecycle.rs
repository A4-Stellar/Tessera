//! Deterministic reconciliation for MPC and channel-node workloads.
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadState { pub name: String, pub generation: u64, pub healthy: bool, pub fenced: bool }
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReconcileAction { Start(String), Restart(String), Fence(String), Unfence(String), Noop }

pub fn reconcile(desired: &[&str], observed: &BTreeMap<String, WorkloadState>, generation: u64) -> Vec<ReconcileAction> {
    let mut actions = Vec::new();
    for name in desired {
        match observed.get(*name) {
            None => actions.push(ReconcileAction::Start((*name).into())),
            Some(state) if state.generation != generation || !state.healthy => {
                if !state.fenced { actions.push(ReconcileAction::Fence((*name).into())); }
                actions.push(ReconcileAction::Restart((*name).into()));
            }
            Some(state) if state.fenced => actions.push(ReconcileAction::Unfence((*name).into())),
            Some(_) => actions.push(ReconcileAction::Noop),
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fences_stale_unhealthy_workloads_before_restart() {
        let mut seen = BTreeMap::new();
        seen.insert("mpc-signer".into(), WorkloadState { name: "mpc-signer".into(), generation: 1, healthy: false, fenced: false });
        assert_eq!(reconcile(&["mpc-signer"], &seen, 2), vec![ReconcileAction::Fence("mpc-signer".into()), ReconcileAction::Restart("mpc-signer".into())]);
    }
}
