//! Epoch-based asynchronous redemptions for vaults with illiquid RWA assets.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    Env,
};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedemptionRequest {
    pub id: u64,
    pub owner: Address,
    pub epoch: u64,
    pub shares: i128,
    pub claimable_assets: i128,
    pub claimed: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedemptionEpoch {
    pub id: u64,
    pub total_shares: i128,
    pub available_assets: i128,
    pub assets_per_share: i128,
    pub finalized: bool,
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RedemptionError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    InvalidAmount = 4,
    RequestNotFound = 5,
    EpochNotFinalized = 6,
    AlreadyClaimed = 7,
    EpochAlreadyFinalized = 8,
    NotRequestOwner = 9,
}

#[contracttype]
#[derive(Clone)]
enum Key {
    Admin,
    CurrentEpoch,
    NextRequest,
    Epoch(u64),
    Request(u64),
}

#[contract]
pub struct AsyncRedemptionQueue;

#[contractimpl]
impl AsyncRedemptionQueue {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&Key::Admin) {
            panic_with_error!(env, RedemptionError::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&Key::Admin, &admin);
        env.storage().instance().set(&Key::CurrentEpoch, &1u64);
        env.storage().instance().set(&Key::NextRequest, &1u64);
        env.storage().persistent().set(
            &Key::Epoch(1),
            &RedemptionEpoch {
                id: 1,
                total_shares: 0,
                available_assets: 0,
                assets_per_share: 0,
                finalized: false,
            },
        );
    }

    /// Queue shares at the current epoch NAV. Shares remain locked until the
    /// epoch is finalized, preventing early redeemers from diluting later users.
    pub fn request_redeem(env: Env, owner: Address, shares: i128) -> u64 {
        owner.require_auth();
        if shares <= 0 {
            panic_with_error!(env, RedemptionError::InvalidAmount);
        }
        let epoch_id: u64 = env
            .storage()
            .instance()
            .get(&Key::CurrentEpoch)
            .unwrap_or_else(|| panic_with_error!(env, RedemptionError::NotInitialized));
        let mut epoch: RedemptionEpoch = env.storage().persistent().get(&Key::Epoch(epoch_id)).unwrap();
        epoch.total_shares += shares;
        env.storage().persistent().set(&Key::Epoch(epoch_id), &epoch);

        let id: u64 = env.storage().instance().get(&Key::NextRequest).unwrap_or(1);
        env.storage().persistent().set(
            &Key::Request(id),
            &RedemptionRequest {
                id,
                owner: owner.clone(),
                epoch: epoch_id,
                shares,
                claimable_assets: 0,
                claimed: false,
            },
        );
        env.storage().instance().set(&Key::NextRequest, &(id + 1));
        env.events()
            .publish((symbol_short!("redeem_q"), owner), (id, epoch_id, shares));
        id
    }

    /// Close an epoch with the liquidity made available by matured T-bills,
    /// leases, or emergency liquidation. Allocation is pro-rata for the epoch.
    pub fn finalize_epoch(env: Env, admin: Address, available_assets: i128) -> u64 {
        Self::require_admin(&env, &admin);
        if available_assets < 0 {
            panic_with_error!(env, RedemptionError::InvalidAmount);
        }
        let epoch_id: u64 = env.storage().instance().get(&Key::CurrentEpoch).unwrap();
        let mut epoch: RedemptionEpoch = env.storage().persistent().get(&Key::Epoch(epoch_id)).unwrap();
        if epoch.finalized {
            panic_with_error!(env, RedemptionError::EpochAlreadyFinalized);
        }
        epoch.available_assets = available_assets;
        epoch.assets_per_share = if epoch.total_shares == 0 {
            0
        } else {
            available_assets.saturating_mul(10_000_000) / epoch.total_shares
        };
        epoch.finalized = true;
        env.storage().persistent().set(&Key::Epoch(epoch_id), &epoch);

        let next = epoch_id + 1;
        env.storage().instance().set(&Key::CurrentEpoch, &next);
        env.storage().persistent().set(
            &Key::Epoch(next),
            &RedemptionEpoch {
                id: next,
                total_shares: 0,
                available_assets: 0,
                assets_per_share: 0,
                finalized: false,
            },
        );
        env.events()
            .publish((symbol_short!("epochfin"), epoch_id), available_assets);
        epoch_id
    }

    pub fn claim_redeem(env: Env, owner: Address, request_id: u64) -> i128 {
        owner.require_auth();
        let mut request: RedemptionRequest = env
            .storage()
            .persistent()
            .get(&Key::Request(request_id))
            .unwrap_or_else(|| panic_with_error!(env, RedemptionError::RequestNotFound));
        if request.owner != owner {
            panic_with_error!(env, RedemptionError::NotRequestOwner);
        }
        if request.claimed {
            panic_with_error!(env, RedemptionError::AlreadyClaimed);
        }
        let epoch: RedemptionEpoch = env.storage().persistent().get(&Key::Epoch(request.epoch)).unwrap();
        if !epoch.finalized {
            panic_with_error!(env, RedemptionError::EpochNotFinalized);
        }
        let assets = request.shares.saturating_mul(epoch.assets_per_share) / 10_000_000;
        request.claimable_assets = assets;
        request.claimed = true;
        env.storage().persistent().set(&Key::Request(request_id), &request);
        env.events()
            .publish((symbol_short!("redeem"), owner), (request_id, assets));
        assets
    }

    pub fn get_epoch(env: Env, epoch: u64) -> Option<RedemptionEpoch> {
        env.storage().persistent().get(&Key::Epoch(epoch))
    }

    pub fn get_request(env: Env, request: u64) -> Option<RedemptionRequest> {
        env.storage().persistent().get(&Key::Request(request))
    }

    fn require_admin(env: &Env, admin: &Address) {
        admin.require_auth();
        let stored: Address = env
            .storage()
            .instance()
            .get(&Key::Admin)
            .unwrap_or_else(|| panic_with_error!(env, RedemptionError::NotInitialized));
        if &stored != admin {
            panic_with_error!(env, RedemptionError::Unauthorized);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Env};

    #[test]
    fn multi_epoch_requests_receive_pro_rata_liquidity() {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let id = env.register(AsyncRedemptionQueue, ());
        let client = AsyncRedemptionQueueClient::new(&env, &id);
        client.initialize(&admin);
        let a = client.request_redeem(&alice, &75);
        let b = client.request_redeem(&bob, &25);
        client.finalize_epoch(&admin, &80);
        assert_eq!(client.claim_redeem(&alice, &a), 60);
        assert_eq!(client.claim_redeem(&bob, &b), 20);

        let c = client.request_redeem(&alice, &50);
        client.finalize_epoch(&admin, &50);
        assert_eq!(client.claim_redeem(&alice, &c), 50);
    }
}
