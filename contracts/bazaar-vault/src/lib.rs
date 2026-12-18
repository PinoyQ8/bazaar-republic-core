#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error,
    symbol_short, token, xdr::ToXdr, Address, Bytes, BytesN, Env, MuxedAddress, Symbol,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    NotFound = 1,
    Unauthorized = 2,
    InvalidState = 3,
    TimelockActive = 4,
    InvalidAmount = 5,
    Expired = 6,
    AlreadyExists = 7,
    TokenNotAllowed = 8,
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[contracttype]
pub enum EscrowStatus {
    Locked,
    Released,
    Disputed,
    Refunded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[contracttype]
pub struct VaultEscrowRecord {
    pub token_contract: Address,
    pub consumer: Address,
    pub provider: Address,
    pub muxed_id: Option<u64>,
    pub amount: i128,
    pub status: EscrowStatus,
    pub protocol_version: u32,
    pub expires_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxedEscrowLocked {
    #[topic]
    pub escrow_id: Symbol,
    #[topic]
    pub provider_address: Address,
    pub muxed_id: Option<u64>,
    pub amount: i128,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub enum AllowlistKey {
    Token(Address),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenAllowlistUpdated {
    #[topic]
    pub admin: Address,
    #[topic]
    pub token_contract: Address,
    pub allowed: bool,
}

const ADMIN_KEY: Symbol = symbol_short!("ADMIN");

// --- CAP-84 & CAP-87 Helpers (Module Scope) ---

fn route_muxed(muxed: &MuxedAddress) -> (Address, Option<u64>) {
    // Route funds and auth via underlying Address; use muxed.id() for attribution/events.
    (muxed.address(), muxed.id())
}

pub fn build_escrow_auth_payload(
    env: &Env,
    action: Symbol,
    escrow_id: &Symbol,
    amount: i128,
    nonce: u64,
) -> Bytes {
    let mut payload = Bytes::new(env);
    let contract_bytes: Bytes = env.current_contract_address().to_xdr(env);
    payload.append(&contract_bytes);

    let action_bytes: Bytes = action.to_xdr(env);
    payload.append(&action_bytes);

    let escrow_bytes: Bytes = escrow_id.clone().to_xdr(env);
    payload.append(&escrow_bytes);

    payload.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    payload.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    payload
}

pub fn verify_ml_dsa_65_guard(
    env: &Env,
    public_key: &BytesN<1952>,
    message: &Bytes,
    signature: &BytesN<3309>,
) {
    let empty_context = Bytes::new(env);
    env.crypto()
        .ml_dsa_65_verify(public_key, message, signature, &empty_context);
}

#[contract]
pub struct BazaarEscrowVaultContract;

#[contractimpl]
impl BazaarEscrowVaultContract {
    pub fn init_admin(env: Env, admin: Address) {
        if env.storage().instance().has(&ADMIN_KEY) {
            panic_with_error!(&env, VaultError::AlreadyExists);
        }
        admin.require_auth();
        env.storage().instance().set(&ADMIN_KEY, &admin);
        env.storage().instance().extend_ttl(100000, 100000);
    }

    /// Admin-managed token allowlist: pins approved token contract Addresses rather than Wasm hashes.
    pub fn set_token_allowed(
        env: Env,
        admin: Address,
        token_contract: Address,
        allowed: bool,
    ) {
        admin.require_auth();

        let registered_admin: Address = env
            .storage()
            .instance()
            .get(&ADMIN_KEY)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::Unauthorized));

        if admin != registered_admin {
            panic_with_error!(&env, VaultError::Unauthorized);
        }

        let key = AllowlistKey::Token(token_contract.clone());
        if allowed {
            env.storage().instance().set(&key, &true);
        } else {
            env.storage().instance().remove(&key);
        }
        env.storage().instance().extend_ttl(100000, 100000);

        TokenAllowlistUpdated {
            admin,
            token_contract,
            allowed,
        }
        .publish(&env);
    }

    pub fn is_token_allowed(env: Env, token_contract: Address) -> bool {
        env.storage()
            .instance()
            .get(&AllowlistKey::Token(token_contract))
            .unwrap_or(false)
    }

    pub fn lock_funds(
        env: Env,
        escrow_id: Symbol,
        token_contract: Address,
        consumer: Address,
        provider: Address,
        amount: i128,
        duration_secs: u64,
    ) -> VaultEscrowRecord {
        Self::lock_funds_internal(
            env,
            escrow_id,
            token_contract,
            consumer,
            provider,
            None,
            amount,
            duration_secs,
        )
    }

    /// CAP-84: Locks funds using a MuxedAddress (W...) for provider routing & muxed ID attribution.
    pub fn lock_funds_muxed(
        env: Env,
        escrow_id: Symbol,
        token_contract: Address,
        consumer: Address,
        provider_muxed: MuxedAddress,
        amount: i128,
        duration_secs: u64,
    ) -> VaultEscrowRecord {
        let (provider_addr, muxed_id) = route_muxed(&provider_muxed);
        let record = Self::lock_funds_internal(
            env.clone(),
            escrow_id.clone(),
            token_contract,
            consumer,
            provider_addr.clone(),
            muxed_id,
            amount,
            duration_secs,
        );

        MuxedEscrowLocked {
            escrow_id,
            provider_address: provider_addr,
            muxed_id,
            amount,
        }
        .publish(&env);

        record
    }

    fn lock_funds_internal(
        env: Env,
        escrow_id: Symbol,
        token_contract: Address,
        consumer: Address,
        provider: Address,
        muxed_id: Option<u64>,
        amount: i128,
        duration_secs: u64,
    ) -> VaultEscrowRecord {
        if amount <= 0 {
            panic_with_error!(&env, VaultError::InvalidAmount);
        }
        if !Self::is_token_allowed(env.clone(), token_contract.clone()) {
            panic_with_error!(&env, VaultError::TokenNotAllowed);
        }
        consumer.require_auth();

        if env.storage().persistent().has(&escrow_id) {
            panic_with_error!(&env, VaultError::AlreadyExists);
        }

        let token_client = token::Client::new(&env, &token_contract);
        token_client.transfer(&consumer, &env.current_contract_address(), &amount);

        let current_time = env.ledger().timestamp();
        let expires_at = current_time + duration_secs;

        let record = VaultEscrowRecord {
            token_contract,
            consumer,
            provider,
            muxed_id,
            amount,
            status: EscrowStatus::Locked,
            protocol_version: 30,
            expires_at,
        };

        env.storage().persistent().set(&escrow_id, &record);
        env.storage().persistent().extend_ttl(&escrow_id, 100000, 100000);

        record
    }

    pub fn release_funds(env: Env, escrow_id: Symbol, consumer: Address) -> VaultEscrowRecord {
        consumer.require_auth();

        let mut record: VaultEscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_id)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::NotFound));

        if record.consumer != consumer {
            panic_with_error!(&env, VaultError::Unauthorized);
        }
        if record.status != EscrowStatus::Locked {
            panic_with_error!(&env, VaultError::InvalidState);
        }

        let token_client = token::Client::new(&env, &record.token_contract);
        token_client.transfer(&env.current_contract_address(), &record.provider, &record.amount);

        record.status = EscrowStatus::Released;
        env.storage().persistent().set(&escrow_id, &record);
        env.storage().persistent().extend_ttl(&escrow_id, 100000, 100000);

        record
    }

    pub fn refund_funds(env: Env, escrow_id: Symbol, initiator: Address) -> VaultEscrowRecord {
        initiator.require_auth();

        let mut record: VaultEscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_id)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::NotFound));

        if record.consumer != initiator {
            panic_with_error!(&env, VaultError::Unauthorized);
        }
        if record.status != EscrowStatus::Locked {
            panic_with_error!(&env, VaultError::InvalidState);
        }

        let current_time = env.ledger().timestamp();
        if current_time < record.expires_at {
            panic_with_error!(&env, VaultError::TimelockActive);
        }

        let token_client = token::Client::new(&env, &record.token_contract);
        token_client.transfer(&env.current_contract_address(), &record.consumer, &record.amount);

        record.status = EscrowStatus::Refunded;
        env.storage().persistent().set(&escrow_id, &record);
        env.storage().persistent().extend_ttl(&escrow_id, 100000, 100000);

        record
    }

    pub fn dispute_escrow(env: Env, escrow_id: Symbol, caller: Address) -> VaultEscrowRecord {
        caller.require_auth();

        let mut record: VaultEscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_id)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::NotFound));

        if caller != record.consumer && caller != record.provider {
            panic_with_error!(&env, VaultError::Unauthorized);
        }
        if record.status != EscrowStatus::Locked {
            panic_with_error!(&env, VaultError::InvalidState);
        }

        record.status = EscrowStatus::Disputed;
        env.storage().persistent().set(&escrow_id, &record);
        env.storage().persistent().extend_ttl(&escrow_id, 100000, 100000);

        record
    }

    pub fn resolve_dispute(
        env: Env,
        escrow_id: Symbol,
        admin: Address,
        payout_to: Address,
    ) -> VaultEscrowRecord {
        Self::resolve_dispute_internal(env, escrow_id, admin, payout_to)
    }

    /// CAP-87: Resolves a dispute with an additional ML-DSA-65 post-quantum signature guard.
    pub fn resolve_dispute_with_pq(
        env: Env,
        escrow_id: Symbol,
        admin: Address,
        payout_to: Address,
        pq_public_key: BytesN<1952>,
        pq_signature: BytesN<3309>,
        nonce: u64,
    ) -> VaultEscrowRecord {
        let record_preview: VaultEscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_id)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::NotFound));

        let payload = build_escrow_auth_payload(
            &env,
            symbol_short!("RESOLVE"),
            &escrow_id,
            record_preview.amount,
            nonce,
        );
        verify_ml_dsa_65_guard(&env, &pq_public_key, &payload, &pq_signature);

        Self::resolve_dispute_internal(env, escrow_id, admin, payout_to)
    }

    fn resolve_dispute_internal(
        env: Env,
        escrow_id: Symbol,
        admin: Address,
        payout_to: Address,
    ) -> VaultEscrowRecord {
        admin.require_auth();

        let registered_admin: Address = env
            .storage()
            .instance()
            .get(&ADMIN_KEY)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::Unauthorized));

        if admin != registered_admin {
            panic_with_error!(&env, VaultError::Unauthorized);
        }

        let mut record: VaultEscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_id)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::NotFound));

        if record.status != EscrowStatus::Disputed {
            panic_with_error!(&env, VaultError::InvalidState);
        }
        if payout_to != record.consumer && payout_to != record.provider {
            panic_with_error!(&env, VaultError::Unauthorized);
        }

        let token_client = token::Client::new(&env, &record.token_contract);
        token_client.transfer(&env.current_contract_address(), &payout_to, &record.amount);

        record.status = if payout_to == record.provider {
            EscrowStatus::Released
        } else {
            EscrowStatus::Refunded
        };

        env.storage().persistent().set(&escrow_id, &record);
        env.storage().persistent().extend_ttl(&escrow_id, 100000, 100000);

        record
    }

    pub fn get_vault(env: Env, escrow_id: Symbol) -> VaultEscrowRecord {
        env.storage()
            .persistent()
            .get(&escrow_id)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::NotFound))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::{contract, contractimpl, Address, Env, Error as SdkError, Symbol};

    #[contract]
    pub struct MockTokenContract;

    #[contractimpl]
    impl MockTokenContract {
        pub fn mint(env: Env, to: Address, amount: i128) {
            let balance = Self::balance(env.clone(), to.clone());
            env.storage().persistent().set(&to, &(balance + amount));
        }

        pub fn balance(env: Env, id: Address) -> i128 {
            env.storage().persistent().get(&id).unwrap_or(0)
        }

        pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
            from.require_auth();
            let from_bal = Self::balance(env.clone(), from.clone());
            assert!(from_bal >= amount, "insufficient funds");
            env.storage().persistent().set(&from, &(from_bal - amount));
            let to_bal = Self::balance(env.clone(), to.clone());
            env.storage().persistent().set(&to, &(to_bal + amount));
        }
    }

    fn setup_vault_with_token(env: &Env) -> (Address, BazaarEscrowVaultContractClient<'_>, Address, Address, MockTokenContractClient<'_>) {
        let contract_id = env.register(BazaarEscrowVaultContract, ());
        let client = BazaarEscrowVaultContractClient::new(env, &contract_id);
        let admin = Address::generate(env);
        client.init_admin(&admin);

        let token_id = env.register(MockTokenContract, ());
        let token_client = MockTokenContractClient::new(env, &token_id);
        client.set_token_allowed(&admin, &token_id, &true);

        (contract_id, client, admin, token_id, token_client)
    }

    #[test]
    fn test_full_lifecycle_release() {
        let env = Env::default();
        env.mock_all_auths();

        let (contract_id, client, _admin, token_id, token_client) = setup_vault_with_token(&env);
        assert!(client.is_token_allowed(&token_id));

        let consumer = Address::generate(&env);
        let provider = Address::generate(&env);
        let escrow_id = Symbol::new(&env, "ESC_TEST_1");

        token_client.mint(&consumer, &100_000_000);

        let record = client.lock_funds(
            &escrow_id,
            &token_id,
            &consumer,
            &provider,
            &50_000_000,
            &3600,
        );
        assert_eq!(record.status, EscrowStatus::Locked);
        assert_eq!(record.muxed_id, None);
        assert_eq!(token_client.balance(&contract_id), 50_000_000);

        let released = client.release_funds(&escrow_id, &consumer);
        assert_eq!(released.status, EscrowStatus::Released);
        assert_eq!(token_client.balance(&provider), 50_000_000);
        assert_eq!(token_client.balance(&contract_id), 0);
    }

    #[test]
    fn test_dispute_and_admin_resolution() {
        let env = Env::default();
        env.mock_all_auths();

        let (_contract_id, client, admin, token_id, token_client) = setup_vault_with_token(&env);

        let consumer = Address::generate(&env);
        let provider = Address::generate(&env);
        let escrow_id = Symbol::new(&env, "ESC_DISP_1");

        token_client.mint(&consumer, &100_000_000);

        client.lock_funds(&escrow_id, &token_id, &consumer, &provider, &40_000_000, &7200);

        let disputed = client.dispute_escrow(&escrow_id, &consumer);
        assert_eq!(disputed.status, EscrowStatus::Disputed);

        let resolved = client.resolve_dispute(&escrow_id, &admin, &consumer);
        assert_eq!(resolved.status, EscrowStatus::Refunded);
        assert_eq!(token_client.balance(&consumer), 100_000_000);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #4)")]
    fn test_refund_fails_before_timelock_expires() {
        let env = Env::default();
        env.mock_all_auths();

        let (_contract_id, client, _admin, token_id, token_client) = setup_vault_with_token(&env);

        let consumer = Address::generate(&env);
        let provider = Address::generate(&env);
        let escrow_id = Symbol::new(&env, "ESC_REF_1");

        token_client.mint(&consumer, &50_000_000);
        client.lock_funds(&escrow_id, &token_id, &consumer, &provider, &20_000_000, &1000);

        client.refund_funds(&escrow_id, &consumer);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #8)")]
    fn test_lock_funds_rejects_unallowed_token() {
        let env = Env::default();
        env.mock_all_auths();

        let (_contract_id, client, _admin, _allowed_token, _allowed_client) =
            setup_vault_with_token(&env);

        let rogue_token = env.register(MockTokenContract, ());
        let rogue_client = MockTokenContractClient::new(&env, &rogue_token);
        let consumer = Address::generate(&env);
        let provider = Address::generate(&env);
        rogue_client.mint(&consumer, &50_000_000);

        assert!(!client.is_token_allowed(&rogue_token));
        client.lock_funds(
            &Symbol::new(&env, "ESC_ROGUE_1"),
            &rogue_token,
            &consumer,
            &provider,
            &10_000_000,
            &3600,
        );
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #2)")]
    fn test_set_token_allowed_rejects_non_admin() {
        let env = Env::default();
        env.mock_all_auths();

        let (_contract_id, client, _admin, _token_id, _token_client) = setup_vault_with_token(&env);
        let attacker = Address::generate(&env);
        let rogue_token = env.register(MockTokenContract, ());

        client.set_token_allowed(&attacker, &rogue_token, &true);
    }

    #[test]
    fn test_delisted_token_blocks_new_locks_but_allows_settlement() {
        let env = Env::default();
        env.mock_all_auths();

        let (_contract_id, client, admin, token_id, token_client) = setup_vault_with_token(&env);
        let consumer = Address::generate(&env);
        let provider = Address::generate(&env);
        token_client.mint(&consumer, &100_000_000);

        let existing_id = Symbol::new(&env, "ESC_LIVE_1");
        client.lock_funds(&existing_id, &token_id, &consumer, &provider, &30_000_000, &3600);

        // Delist token: blocks new escrows but never traps existing locked funds
        client.set_token_allowed(&admin, &token_id, &false);
        assert!(!client.is_token_allowed(&token_id));

        let blocked = client.try_lock_funds(
            &Symbol::new(&env, "ESC_BLOCKED_2"),
            &token_id,
            &consumer,
            &provider,
            &10_000_000,
            &3600,
        );
        assert_eq!(
            blocked,
            Err(Ok(SdkError::from_contract_error(VaultError::TokenNotAllowed as u32)))
        );

        let released = client.release_funds(&existing_id, &consumer);
        assert_eq!(released.status, EscrowStatus::Released);
        assert_eq!(token_client.balance(&provider), 30_000_000);
    }
}
