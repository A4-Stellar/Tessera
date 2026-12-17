//! NFT Property Deed & Legal Title Binding Contract.
//!
//! Binds fractional ERC-20 style asset tokens to a single master NFT
//! representing the legal deed title stored in municipal land registries.
//!
//! # Architecture
//!
//! - The master NFT (token_id `0`) represents the legal deed title.
//! - While fractional tokens are actively trading, the master NFT is
//!   locked in a vault contract.
//! - To unlock and transfer the master NFT, 100% of the fractional tokens
//!   must be redeemed (burned) back to the asset-token contract.
//! - Once all tokens are redeemed, the NFT can be transferred to the
//!   redeemer, completing the legal title transfer.
//!
//! # State machine
//!
//! ```text
//! Locked ──100% redemption──► Unlocked ──transfer_nft──► Transferred
//! ```
#![no_std]

pub mod position_nft;

use soroban_sdk::{
    auth::{ContractContext, InvokerContractAuthEntry, SubContractInvocation},
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, token,
    vec, Address, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};

// ---- Error codes --------------------------------------------------------- //

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    Unauthorized = 2,
    NotLocked = 3,
    StillLocked = 4,
    NoTokensToRedeem = 5,
    RedemptionIncomplete = 6,
    InvalidTokenId = 7,
    NftNotOwned = 8,
    TransferFailed = 9,
    VaultNotConfigured = 10,
    FractionalTokenNotSet = 11,
    MetadataNotFound = 12,
    Overflow = 13,
    LienExists = 14,
    LienNotFound = 15,
    LienPriorityViolation = 16,
    FractionalizationUnavailable = 17,
    BuyoutActive = 18,
    BuyoutNotFound = 19,
    InvalidBuyout = 20,
}

// ---- Storage keys -------------------------------------------------------- //

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    /// The fractional asset-token contract address bound to this deed.
    FractionalToken,
    /// The vault contract address where the master NFT is locked.
    Vault,
    /// The current owner of the master NFT (while locked, this is the vault).
    NftOwner,
    /// The legal deed metadata URI (e.g. IPFS hash of the deed document).
    DeedUri,
    /// The municipal land registry identifier.
    RegistryId,
    /// Total supply of fractional tokens at the time of binding.
    FractionalTotalSupply,
    /// Whether the NFT has been unlocked (all tokens redeemed).
    Unlocked,
    /// The beneficiary who can claim the NFT upon full redemption.
    Beneficiary,
    Liens(u64),
    Fractionalized,
    ComplianceId,
    Buyout,
    Foreclosed,
}

/// A filed encumbrance. Lower `priority` values are more senior; liens are
/// stored in ascending priority order and released entries are retained.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lien {
    pub lien_id: u64,
    pub lienholder: Address,
    pub principal: i128,
    pub priority: u32,
    pub filing_reference: String,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Buyout {
    pub buyer: Address,
    pub payment_token: Address,
    pub total_proceeds: i128,
    pub total_shares: i128,
    pub redeemed_shares: i128,
    pub proceeds_paid: i128,
}

// ---- Contract ------------------------------------------------------------ //

#[contract]
pub struct NftDeedContract;

/// The token ID of the master NFT representing the legal deed.
pub const MASTER_TOKEN_ID: u64 = 0;

#[contractimpl]
impl NftDeedContract {
    // ------------------------------------------------------------------
    // Initialization
    // ------------------------------------------------------------------

    /// Initialize the NFT deed contract.
    ///
    /// - `admin`              — contract administrator.
    /// - `fractional_token`   — the fractional asset-token contract address.
    /// - `vault`              — the vault contract where the NFT is locked.
    /// - `deed_uri`           — URI of the legal deed document (e.g. IPFS).
    /// - `registry_id`        — municipal land registry identifier.
    /// - `beneficiary`        — the address that can claim the NFT upon full
    ///                          redemption of all fractional tokens.
    pub fn initialize(
        env: Env,
        admin: Address,
        fractional_token: Address,
        vault: Address,
        deed_uri: String,
        registry_id: String,
        beneficiary: Address,
    ) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::FractionalToken, &fractional_token);
        env.storage().instance().set(&DataKey::Vault, &vault);
        env.storage().instance().set(&DataKey::NftOwner, &vault);
        env.storage().instance().set(&DataKey::DeedUri, &deed_uri);
        env.storage()
            .instance()
            .set(&DataKey::RegistryId, &registry_id);
        env.storage().instance().set(&DataKey::Unlocked, &false);
        env.storage()
            .instance()
            .set(&DataKey::Beneficiary, &beneficiary);

        // Record the total supply of fractional tokens at binding time.
        let total_supply: i128 = Self::query_fractional_supply(&env, &fractional_token);
        env.storage()
            .instance()
            .set(&DataKey::FractionalTotalSupply, &total_supply);

        env.events().publish(
            (symbol_short!("bind"), admin),
            (fractional_token, vault, registry_id),
        );
    }

    // ------------------------------------------------------------------
    // NFT Standard Methods
    // ------------------------------------------------------------------

    /// Returns the owner of the given token ID.
    ///
    /// While the NFT is locked, the owner is the vault contract.
    /// After unlocking, the owner is the beneficiary who redeemed all tokens.
    pub fn owner_of(env: Env, token_id: u64) -> Address {
        if token_id != MASTER_TOKEN_ID {
            panic_with_error!(env, Error::InvalidTokenId);
        }
        env.storage()
            .instance()
            .get(&DataKey::NftOwner)
            .unwrap_or_else(|| panic_with_error!(env, Error::NftNotOwned))
    }

    /// Transfer the master NFT to a new owner.
    ///
    /// Can only be called when the NFT is unlocked (all fractional tokens
    /// have been redeemed). The caller must be the current owner.
    pub fn transfer_nft(env: Env, from: Address, to: Address, token_id: u64) {
        if token_id != MASTER_TOKEN_ID {
            panic_with_error!(env, Error::InvalidTokenId);
        }
        from.require_auth();
        Self::require_no_active_liens(&env, token_id);

        let unlocked: bool = env
            .storage()
            .instance()
            .get(&DataKey::Unlocked)
            .unwrap_or(false);
        if !unlocked {
            panic_with_error!(env, Error::StillLocked);
        }

        let current_owner: Address = env
            .storage()
            .instance()
            .get(&DataKey::NftOwner)
            .unwrap_or_else(|| panic_with_error!(env, Error::NftNotOwned));
        if from != current_owner {
            panic_with_error!(env, Error::Unauthorized);
        }

        env.storage().instance().set(&DataKey::NftOwner, &to);

        env.events()
            .publish((symbol_short!("ntransfer"), from, to), token_id);
    }

    /// Returns the metadata URI for the given token ID.
    ///
    /// This URI points to the legal deed document stored in the municipal
    /// land registry (or an IPFS mirror of it).
    pub fn token_uri(env: Env, token_id: u64) -> String {
        if token_id != MASTER_TOKEN_ID {
            panic_with_error!(env, Error::InvalidTokenId);
        }
        env.storage()
            .instance()
            .get(&DataKey::DeedUri)
            .unwrap_or_else(|| panic_with_error!(env, Error::MetadataNotFound))
    }

    /// Register a lien against the deed. Lower priority numbers are senior.
    /// A lienholder must authorize its filing; the registry is persistent and
    /// ordered so the senior active lien can be resolved deterministically.
    pub fn register_lien(
        env: Env,
        token_id: u64,
        lien_id: u64,
        lienholder: Address,
        principal: i128,
        priority: u32,
        filing_reference: String,
    ) {
        Self::require_master_token(&env, token_id);
        lienholder.require_auth();
        if principal <= 0 {
            panic_with_error!(env, Error::InvalidBuyout);
        }
        let key = DataKey::Liens(token_id);
        let mut liens: Vec<Lien> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or(Vec::new(&env));
        if liens.iter().any(|lien| lien.lien_id == lien_id) {
            panic_with_error!(env, Error::LienExists);
        }
        let lien = Lien {
            lien_id,
            lienholder,
            principal,
            priority,
            filing_reference,
            active: true,
        };
        let mut position = liens.len();
        for (index, existing) in liens.iter().enumerate() {
            if priority < existing.priority {
                position = index as u32;
                break;
            }
        }
        liens.insert(position, lien.clone());
        env.storage().persistent().set(&key, &liens);
        env.events()
            .publish((symbol_short!("lien_add"), token_id), (lien_id, priority));
    }

    /// Release a lien. A junior lienholder cannot release or bypass a senior
    /// encumbrance; it may release its own lien at any time.
    pub fn release_lien(env: Env, token_id: u64, lien_id: u64, lienholder: Address) {
        Self::require_master_token(&env, token_id);
        lienholder.require_auth();
        let key = DataKey::Liens(token_id);
        let mut liens: Vec<Lien> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or(Vec::new(&env));
        let Some(index) = liens
            .iter()
            .position(|lien| lien.lien_id == lien_id && lien.active)
        else {
            panic_with_error!(env, Error::LienNotFound);
        };
        let mut lien = liens.get(index as u32).unwrap();
        if lien.lienholder != lienholder {
            panic_with_error!(env, Error::Unauthorized);
        }
        lien.active = false;
        liens.set(index as u32, lien);
        env.storage().persistent().set(&key, &liens);
        env.events()
            .publish((symbol_short!("lien_rel"), token_id), lien_id);
    }

    /// Ordered lien records, including released entries for auditability.
    pub fn liens(env: Env, token_id: u64) -> Vec<Lien> {
        Self::require_master_token(&env, token_id);
        env.storage()
            .persistent()
            .get(&DataKey::Liens(token_id))
            .unwrap_or(Vec::new(&env))
    }

    /// Foreclose through the most senior active lien. Junior lienholders and
    /// unrelated callers cannot transfer the deed through this path.
    pub fn foreclosure_transfer(
        env: Env,
        token_id: u64,
        lien_id: u64,
        lienholder: Address,
        to: Address,
    ) {
        Self::require_master_token(&env, token_id);
        lienholder.require_auth();
        let key = DataKey::Liens(token_id);
        let mut liens: Vec<Lien> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or(Vec::new(&env));
        let senior = liens
            .iter()
            .find(|lien| lien.active)
            .unwrap_or_else(|| panic_with_error!(env, Error::LienNotFound));
        if senior.lien_id != lien_id || senior.lienholder != lienholder {
            panic_with_error!(env, Error::LienPriorityViolation);
        }
        for index in 0..liens.len() {
            let mut lien = liens.get(index).unwrap();
            lien.active = false;
            liens.set(index, lien);
        }
        env.storage().persistent().set(&key, &liens);
        env.storage().instance().set(&DataKey::NftOwner, &to);
        env.storage().instance().set(&DataKey::Unlocked, &true);
        env.storage().instance().set(&DataKey::Foreclosed, &true);
        env.events()
            .publish((symbol_short!("foreclose"), token_id, lienholder), to);
    }

    /// Bind the pre-deployed asset-token contract (provided at initialization)
    /// to this deed's fractional share supply and compliance registry.
    pub fn fractionalize(
        env: Env,
        token_id: u64,
        total_shares: i128,
        compliance_id: Address,
    ) -> Address {
        Self::require_master_token(&env, token_id);
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if total_shares <= 0
            || env
                .storage()
                .instance()
                .get(&DataKey::Fractionalized)
                .unwrap_or(false)
            || env
                .storage()
                .instance()
                .get(&DataKey::Foreclosed)
                .unwrap_or(false)
        {
            panic_with_error!(env, Error::FractionalizationUnavailable);
        }
        Self::require_no_active_liens(&env, token_id);
        let fractional_token: Address = env
            .storage()
            .instance()
            .get(&DataKey::FractionalToken)
            .unwrap_or_else(|| panic_with_error!(env, Error::FractionalTokenNotSet));
        if Self::query_fractional_supply(&env, &fractional_token) != total_shares {
            panic_with_error!(env, Error::FractionalizationUnavailable);
        }
        env.storage()
            .instance()
            .set(&DataKey::ComplianceId, &compliance_id);
        env.storage()
            .instance()
            .set(&DataKey::Fractionalized, &true);
        env.storage()
            .instance()
            .set(&DataKey::FractionalTotalSupply, &total_shares);
        env.events().publish(
            (symbol_short!("fraction"), token_id),
            (fractional_token.clone(), total_shares),
        );
        fractional_token
    }

    /// Escrow an all-share buyout offer. Fractional holders then redeem their
    /// burned shares for a pro-rata portion of the proceeds.
    pub fn initiate_buyout(
        env: Env,
        token_id: u64,
        buyer: Address,
        payment_token: Address,
        total_proceeds: i128,
    ) {
        Self::require_master_token(&env, token_id);
        buyer.require_auth();
        if total_proceeds <= 0
            || !env
                .storage()
                .instance()
                .get(&DataKey::Fractionalized)
                .unwrap_or(false)
            || env.storage().persistent().has(&DataKey::Buyout)
            || env
                .storage()
                .instance()
                .get(&DataKey::Foreclosed)
                .unwrap_or(false)
        {
            panic_with_error!(env, Error::InvalidBuyout);
        }
        Self::require_no_active_liens(&env, token_id);
        let total_shares = Self::query_fractional_supply(
            &env,
            &env.storage()
                .instance()
                .get(&DataKey::FractionalToken)
                .unwrap(),
        );
        if total_shares <= 0 {
            panic_with_error!(env, Error::InvalidBuyout);
        }
        token::Client::new(&env, &payment_token).transfer(
            &buyer,
            &env.current_contract_address(),
            &total_proceeds,
        );
        env.storage().persistent().set(
            &DataKey::Buyout,
            &Buyout {
                buyer: buyer.clone(),
                payment_token,
                total_proceeds,
                total_shares,
                redeemed_shares: 0,
                proceeds_paid: 0,
            },
        );
        env.events()
            .publish((symbol_short!("buyout"), token_id, buyer), total_proceeds);
    }

    /// Burn a holder's shares and release the corresponding escrowed buyout
    /// proceeds. The final redeemer receives any integer-division remainder
    /// and reunifies the deed under the buyer's ownership.
    pub fn redeem_fractional_proceeds(
        env: Env,
        token_id: u64,
        holder: Address,
        shares: i128,
    ) -> i128 {
        Self::require_master_token(&env, token_id);
        Self::require_no_active_liens(&env, token_id);
        holder.require_auth();
        if shares <= 0 {
            panic_with_error!(env, Error::InvalidBuyout);
        }
        let mut buyout: Buyout = env
            .storage()
            .persistent()
            .get(&DataKey::Buyout)
            .unwrap_or_else(|| panic_with_error!(env, Error::BuyoutNotFound));
        let redeemed = buyout
            .redeemed_shares
            .checked_add(shares)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        if redeemed > buyout.total_shares {
            panic_with_error!(env, Error::InvalidBuyout);
        }
        let fractional_token: Address = env
            .storage()
            .instance()
            .get(&DataKey::FractionalToken)
            .unwrap();
        let burn_args: Vec<Val> = (holder.clone(), shares).into_val(&env);
        let _: () = env.invoke_contract(&fractional_token, &Symbol::new(&env, "burn"), burn_args);
        let proceeds = if redeemed == buyout.total_shares {
            buyout.total_proceeds - buyout.proceeds_paid
        } else {
            buyout
                .total_proceeds
                .checked_mul(shares)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                / buyout.total_shares
        };
        Self::pay_buyout_proceeds(&env, &buyout, &holder, proceeds);
        buyout.redeemed_shares = redeemed;
        buyout.proceeds_paid = buyout
            .proceeds_paid
            .checked_add(proceeds)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        if redeemed == buyout.total_shares {
            env.storage()
                .instance()
                .set(&DataKey::NftOwner, &buyout.buyer);
            env.storage().instance().set(&DataKey::Unlocked, &true);
            env.events().publish(
                (symbol_short!("reunite"), token_id),
                (buyout.buyer.clone(), buyout.total_shares),
            );
        }
        env.storage().persistent().set(&DataKey::Buyout, &buyout);
        env.events().publish(
            (symbol_short!("redeem"), token_id, holder),
            (shares, proceeds),
        );
        proceeds
    }

    // ------------------------------------------------------------------
    // Redemption & Unlock
    // ------------------------------------------------------------------

    /// Redeem fractional tokens to unlock the master NFT.
    ///
    /// The caller specifies how many fractional tokens they are redeeming.
    /// Once the cumulative redeemed amount reaches 100% of the original
    /// total supply, the NFT is unlocked and can be transferred to the
    /// beneficiary.
    ///
    /// This function:
    /// 1. Burns the specified amount of fractional tokens from the caller.
    /// 2. Tracks cumulative redemptions.
    /// 3. If 100% redeemed, unlocks the NFT and assigns ownership to the
    ///    beneficiary.
    pub fn redeem_and_unlock(env: Env, holder: Address, amount: i128) {
        holder.require_auth();

        Self::require_no_active_liens(&env, MASTER_TOKEN_ID);
        if env.storage().persistent().has(&DataKey::Buyout) {
            panic_with_error!(env, Error::BuyoutActive);
        }
        if env
            .storage()
            .instance()
            .get(&DataKey::Foreclosed)
            .unwrap_or(false)
        {
            panic_with_error!(env, Error::StillLocked);
        }

        if amount <= 0 {
            panic_with_error!(env, Error::NoTokensToRedeem);
        }

        let fractional_token: Address = env
            .storage()
            .instance()
            .get(&DataKey::FractionalToken)
            .unwrap_or_else(|| panic_with_error!(env, Error::FractionalTokenNotSet));

        let total_supply: i128 = env
            .storage()
            .instance()
            .get(&DataKey::FractionalTotalSupply)
            .unwrap_or(0);

        // Burn the fractional tokens from the holder.
        let burn_args: Vec<Val> = (holder.clone(), amount).into_val(&env);
        let _: () = env.invoke_contract(&fractional_token, &Symbol::new(&env, "burn"), burn_args);

        // Calculate cumulative redeemed amount.
        let current_supply: i128 = Self::query_fractional_supply(&env, &fractional_token);
        let redeemed = total_supply.saturating_sub(current_supply);

        if redeemed >= total_supply {
            // 100% redeemed — unlock the NFT.
            let beneficiary: Address = env.storage().instance().get(&DataKey::Beneficiary).unwrap();
            env.storage()
                .instance()
                .set(&DataKey::NftOwner, &beneficiary);
            env.storage().instance().set(&DataKey::Unlocked, &true);

            env.events()
                .publish((symbol_short!("unlock"), holder), (redeemed, total_supply));
        } else {
            env.events()
                .publish((symbol_short!("redeem"), holder), (redeemed, total_supply));
        }
    }

    /// Check if the master NFT is unlocked (all fractional tokens redeemed).
    pub fn is_unlocked(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Unlocked)
            .unwrap_or(false)
    }

    // ------------------------------------------------------------------
    // View functions
    // ------------------------------------------------------------------

    /// Returns the bound fractional asset-token contract address.
    pub fn fractional_token(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::FractionalToken)
            .unwrap_or_else(|| panic_with_error!(env, Error::FractionalTokenNotSet))
    }

    /// Returns the vault contract address.
    pub fn vault(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Vault)
            .unwrap_or_else(|| panic_with_error!(env, Error::VaultNotConfigured))
    }

    /// Returns the beneficiary address.
    pub fn beneficiary(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Beneficiary).unwrap()
    }

    /// Returns the municipal land registry identifier.
    pub fn registry_id(env: Env) -> String {
        env.storage().instance().get(&DataKey::RegistryId).unwrap()
    }

    /// Returns the original total supply of fractional tokens at binding time.
    pub fn fractional_total_supply(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::FractionalTotalSupply)
            .unwrap_or(0)
    }

    /// Returns the current total supply of fractional tokens.
    pub fn current_fractional_supply(env: Env) -> i128 {
        let fractional_token: Address = env
            .storage()
            .instance()
            .get(&DataKey::FractionalToken)
            .unwrap_or_else(|| panic_with_error!(env, Error::FractionalTokenNotSet));
        Self::query_fractional_supply(&env, &fractional_token)
    }

    /// Returns the contract admin.
    pub fn admin(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Admin).unwrap()
    }

    /// Current contract ABI version, polled by the off-chain indexer.
    pub fn version(_env: Env) -> u64 {
        1
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn query_fractional_supply(env: &Env, fractional_token: &Address) -> i128 {
        let args: Vec<Val> = ().into_val(env);
        env.invoke_contract(fractional_token, &Symbol::new(env, "total_supply"), args)
    }

    fn require_master_token(env: &Env, token_id: u64) {
        if token_id != MASTER_TOKEN_ID {
            panic_with_error!(env, Error::InvalidTokenId);
        }
    }

    fn require_no_active_liens(env: &Env, token_id: u64) {
        let liens: Vec<Lien> = env
            .storage()
            .persistent()
            .get(&DataKey::Liens(token_id))
            .unwrap_or(Vec::new(env));
        if liens.iter().any(|lien| lien.active) {
            panic_with_error!(env, Error::StillLocked);
        }
    }

    fn pay_buyout_proceeds(env: &Env, buyout: &Buyout, to: &Address, amount: i128) {
        if amount <= 0 {
            return;
        }
        let contract = env.current_contract_address();
        env.authorize_as_current_contract(vec![
            env,
            InvokerContractAuthEntry::Contract(SubContractInvocation {
                context: ContractContext {
                    contract: buyout.payment_token.clone(),
                    fn_name: symbol_short!("transfer"),
                    args: (contract.clone(), to.clone(), amount).into_val(env),
                },
                sub_invocations: vec![env],
            }),
        ]);
        token::Client::new(env, &buyout.payment_token).transfer(&contract, to, &amount);
    }
}

// ---- Unit tests ---------------------------------------------------------- //

#[cfg(test)]
mod tests {
    use soroban_sdk::{testutils::Address as _, Address, Env, String};

    use super::*;

    #[contract]
    struct MockFractionalToken;
    #[contractimpl]
    impl MockFractionalToken {
        pub fn initialize(env: Env, total_supply: i128) {
            env.storage()
                .instance()
                .set(&DataKey::TotalSupply, &total_supply);
        }
        pub fn total_supply(env: Env) -> i128 {
            env.storage()
                .instance()
                .get(&DataKey::TotalSupply)
                .unwrap_or(0)
        }
        pub fn burn(env: Env, from: Address, amount: i128) {
            let supply: i128 = env
                .storage()
                .instance()
                .get(&DataKey::TotalSupply)
                .unwrap_or(0);
            env.storage()
                .instance()
                .set(&DataKey::TotalSupply, &(supply - amount));
            env.events().publish((symbol_short!("burn"), from), amount);
        }
    }

    #[contract]
    struct MockPaymentToken;
    #[contractimpl]
    impl MockPaymentToken {
        pub fn initialize(env: Env, holder: Address, amount: i128) {
            env.storage()
                .instance()
                .set(&PaymentKey::Balance(holder), &amount);
        }
        pub fn balance(env: Env, holder: Address) -> i128 {
            env.storage()
                .instance()
                .get(&PaymentKey::Balance(holder))
                .unwrap_or(0)
        }
        pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
            let from_balance = Self::balance(env.clone(), from.clone());
            if amount < 0 || from_balance < amount {
                panic_with_error!(env, Error::InvalidBuyout);
            }
            env.storage()
                .instance()
                .set(&PaymentKey::Balance(from), &(from_balance - amount));
            let to_balance = Self::balance(env.clone(), to.clone());
            env.storage()
                .instance()
                .set(&PaymentKey::Balance(to), &(to_balance + amount));
        }
    }

    #[derive(Clone)]
    #[contracttype]
    enum PaymentKey {
        Balance(Address),
    }

    // We need a local DataKey for the mock since it's a separate contract.
    #[derive(Clone)]
    #[contracttype]
    enum DataKey {
        TotalSupply,
    }

    use soroban_sdk::{contract, contractimpl};

    fn setup(
        env: &Env,
    ) -> (
        NftDeedContractClient<'_>,
        Address,
        Address,
        Address,
        Address,
    ) {
        env.mock_all_auths();
        let admin = Address::generate(env);
        let fractional_token = Address::generate(env);
        let vault = Address::generate(env);
        let beneficiary = Address::generate(env);

        // Deploy and initialize the mock fractional token.
        let ft_id = env.register(MockFractionalToken, ());
        let ft = MockFractionalTokenClient::new(env, &ft_id);
        ft.initialize(&1_000_000);

        let id = env.register(NftDeedContract, ());
        let c = NftDeedContractClient::new(env, &id);
        let deed_uri = String::from_str(env, "ipfs://QmDeed123");
        let registry_id = String::from_str(env, "LAND-REG-2024-001");
        c.initialize(
            &admin,
            &ft_id,
            &vault,
            &deed_uri,
            &registry_id,
            &beneficiary,
        );

        (c, admin, ft_id, vault, beneficiary)
    }

    #[test]
    fn initialize_binds_correctly() {
        let env = Env::default();
        let (c, _admin, ft_id, vault, beneficiary) = setup(&env);

        assert_eq!(c.fractional_token(), ft_id);
        assert_eq!(c.vault(), vault);
        assert_eq!(c.beneficiary(), beneficiary);
        assert_eq!(c.fractional_total_supply(), 1_000_000);
        assert!(!c.is_unlocked());
    }

    #[test]
    fn owner_of_returns_vault_when_locked() {
        let env = Env::default();
        let (c, _admin, _ft_id, vault, _beneficiary) = setup(&env);

        assert_eq!(c.owner_of(&MASTER_TOKEN_ID), vault);
    }

    #[test]
    fn token_uri_returns_deed_uri() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, _beneficiary) = setup(&env);

        let uri = c.token_uri(&MASTER_TOKEN_ID);
        assert_eq!(uri, String::from_str(&env, "ipfs://QmDeed123"));
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #7)")]
    fn invalid_token_id_rejected() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, _beneficiary) = setup(&env);

        c.owner_of(&999);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #4)")]
    fn transfer_rejected_while_locked() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, beneficiary) = setup(&env);

        c.transfer_nft(&beneficiary, &beneficiary, &MASTER_TOKEN_ID);
    }

    #[test]
    fn redeem_partial_does_not_unlock() {
        let env = Env::default();
        let (c, _admin, _ft_id, vault, _beneficiary) = setup(&env);

        let holder = Address::generate(&env);
        c.redeem_and_unlock(&holder, &500_000);

        assert!(!c.is_unlocked());
        assert_eq!(c.owner_of(&MASTER_TOKEN_ID), vault);
    }

    #[test]
    fn redeem_full_unlocks_and_transfers() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, beneficiary) = setup(&env);

        let holder = Address::generate(&env);
        c.redeem_and_unlock(&holder, &1_000_000);

        assert!(c.is_unlocked());
        assert_eq!(c.owner_of(&MASTER_TOKEN_ID), beneficiary);

        // Now the beneficiary can transfer the NFT.
        let new_owner = Address::generate(&env);
        c.transfer_nft(&beneficiary, &new_owner, &MASTER_TOKEN_ID);
        assert_eq!(c.owner_of(&MASTER_TOKEN_ID), new_owner);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #5)")]
    fn redeem_zero_rejected() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, _beneficiary) = setup(&env);

        let holder = Address::generate(&env);
        c.redeem_and_unlock(&holder, &0);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #2)")]
    fn transfer_by_non_owner_rejected() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, beneficiary) = setup(&env);

        let holder = Address::generate(&env);
        c.redeem_and_unlock(&holder, &1_000_000);

        let attacker = Address::generate(&env);
        c.transfer_nft(&attacker, &attacker, &MASTER_TOKEN_ID);
    }

    #[test]
    fn registry_id_returns_correct_value() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, _beneficiary) = setup(&env);

        let reg_id = c.registry_id();
        assert_eq!(reg_id, String::from_str(&env, "LAND-REG-2024-001"));
    }

    #[test]
    fn liens_are_stably_ordered_by_seniority_and_block_transfer() {
        let env = Env::default();
        let (c, _admin, _ft_id, _vault, beneficiary) = setup(&env);
        let holder = Address::generate(&env);
        c.redeem_and_unlock(&holder, &1_000_000);

        for (lien_id, priority) in [(30, 30), (10, 10), (20, 20)] {
            let lienholder = Address::generate(&env);
            c.register_lien(
                &MASTER_TOKEN_ID,
                &lien_id,
                &lienholder,
                &100,
                &priority,
                &String::from_str(&env, "filing"),
            );
        }
        let liens = c.liens(&MASTER_TOKEN_ID);
        assert_eq!(liens.len(), 3);
        assert_eq!(liens.get(0).unwrap().lien_id, 10);
        assert_eq!(liens.get(1).unwrap().lien_id, 20);
        assert_eq!(liens.get(2).unwrap().lien_id, 30);

        let new_owner = Address::generate(&env);
        assert!(c
            .try_transfer_nft(&beneficiary, &new_owner, &MASTER_TOKEN_ID)
            .is_err());
    }

    #[test]
    fn full_buyout_pays_holders_and_reunifies_deed() {
        let env = Env::default();
        let (c, admin, ft_id, _vault, _beneficiary) = setup(&env);
        let fractionalized = c.fractionalize(&MASTER_TOKEN_ID, &1_000_000, &admin);
        assert_eq!(fractionalized, ft_id);

        let buyer = Address::generate(&env);
        let first_holder = Address::generate(&env);
        let final_holder = Address::generate(&env);
        let payment_id = env.register(MockPaymentToken, ());
        let payment = MockPaymentTokenClient::new(&env, &payment_id);
        payment.initialize(&buyer, &1_000_000);

        c.initiate_buyout(&MASTER_TOKEN_ID, &buyer, &payment_id, &1_000_000);
        assert_eq!(
            c.redeem_fractional_proceeds(&MASTER_TOKEN_ID, &first_holder, &400_000),
            400_000
        );
        assert!(!c.is_unlocked());
        assert_eq!(
            c.redeem_fractional_proceeds(&MASTER_TOKEN_ID, &final_holder, &600_000),
            600_000
        );

        assert!(c.is_unlocked());
        assert_eq!(c.owner_of(&MASTER_TOKEN_ID), buyer);
        assert_eq!(payment.balance(&first_holder), 400_000);
        assert_eq!(payment.balance(&final_holder), 600_000);
        assert_eq!(payment.balance(&buyer), 0);
    }
}
