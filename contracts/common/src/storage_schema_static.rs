//! Declarative storage schema shared by the contracts and the pre-deployment
//! compatibility checker.
//!
//! This module is intentionally free of `soroban_sdk` types: the CLI compiles
//! it directly (`#[path = ...]`) so `tessera upgrade-check` can compare the
//! live contract-instance storage keys against the source-of-truth schema
//! without pulling a contract runtime into the tooling crate.

/// Storage duration of a schema field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    Instance,
    Persistent,
    Temporary,
}

impl StorageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Persistent => "persistent",
            Self::Temporary => "temporary",
        }
    }
}

/// One logical storage key a contract is expected to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageField {
    pub name: &'static str,
    pub key: &'static str,
    pub kind: StorageKind,
}

/// The expected storage layout of one named contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageSchema {
    pub contract: &'static str,
    pub fields: &'static [StorageField],
}

impl StorageSchema {
    /// All fields whose absence on-chain is a compatibility break.
    pub fn required_keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.fields.iter().map(|field| field.key)
    }
}

const COMMON_FIELDS: &[StorageField] = &[StorageField {
    name: "paused",
    key: "paused",
    kind: StorageKind::Instance,
}];

const ASSET_FIELDS: &[StorageField] = &[
    StorageField {
        name: "paused",
        key: "paused",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "admin",
        key: "admin",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "metadata",
        key: "metadata",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "balances",
        key: "balance",
        kind: StorageKind::Persistent,
    },
    StorageField {
        name: "allowlist",
        key: "compliance",
        kind: StorageKind::Instance,
    },
];

const COMPLIANCE_FIELDS: &[StorageField] = &[
    StorageField {
        name: "paused",
        key: "paused",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "admin",
        key: "admin",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "records",
        key: "kyc",
        kind: StorageKind::Persistent,
    },
    StorageField {
        name: "jurisdiction_blocklist",
        key: "blocked_jurisdiction",
        kind: StorageKind::Persistent,
    },
    StorageField {
        name: "velocity_config",
        key: "velocity",
        kind: StorageKind::Instance,
    },
];

const REGISTRY_FIELDS: &[StorageField] = &[
    StorageField {
        name: "paused",
        key: "paused",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "admin",
        key: "admin",
        kind: StorageKind::Instance,
    },
    StorageField {
        name: "assets",
        key: "asset",
        kind: StorageKind::Persistent,
    },
];

/// Schemas known to the tooling. Add a row here when a contract's storage
/// layout changes; `upgrade-check` then detects the mismatch on-chain.
pub const SCHEMAS: &[StorageSchema] = &[
    StorageSchema {
        contract: "common",
        fields: COMMON_FIELDS,
    },
    StorageSchema {
        contract: "asset-token",
        fields: ASSET_FIELDS,
    },
    StorageSchema {
        contract: "compliance",
        fields: COMPLIANCE_FIELDS,
    },
    StorageSchema {
        contract: "registry",
        fields: REGISTRY_FIELDS,
    },
];

/// Look up a schema by contract name (also accepts the `tessera-` prefix).
pub fn for_contract(name: &str) -> Option<&'static StorageSchema> {
    let name = name.strip_prefix("tessera-").unwrap_or(name);
    SCHEMAS.iter().find(|schema| schema.contract == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemas_are_lookupable_with_and_without_prefix() {
        assert_eq!(
            for_contract("asset-token").unwrap().fields.len(),
            ASSET_FIELDS.len()
        );
        assert_eq!(
            for_contract("tessera-compliance").unwrap().contract,
            "compliance"
        );
        assert!(for_contract("unknown").is_none());
    }
}
