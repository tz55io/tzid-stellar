#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
#[derive(Clone)]
struct Claim {
    expiry: u64,
    revoked: bool,
}

#[contracttype]
enum Key {
    Claim(Address, Address, Symbol),
}

#[contract]
pub struct TzidEligibility;

#[contractimpl]
impl TzidEligibility {
    pub fn issue(env: Env, issuer: Address, wallet: Address, scope: Symbol, expiry: u64) {
        issuer.require_auth();
        assert!(expiry > env.ledger().timestamp(), "expiry must be in the future");
        let key = Key::Claim(issuer, wallet, scope);
        env.storage().persistent().set(&key, &Claim { expiry, revoked: false });
    }

    pub fn revoke(env: Env, issuer: Address, wallet: Address, scope: Symbol) {
        issuer.require_auth();
        let key = Key::Claim(issuer, wallet, scope);
        let mut claim: Claim = env.storage().persistent().get(&key).expect("unknown claim");
        claim.revoked = true;
        env.storage().persistent().set(&key, &claim);
    }

    // The calling verifier chooses the trusted issuer and required scope.
    pub fn is_eligible(env: Env, issuer: Address, wallet: Address, scope: Symbol) -> bool {
        let key = Key::Claim(issuer, wallet, scope);
        let claim: Option<Claim> = env.storage().persistent().get(&key);
        claim.is_some_and(|claim| !claim.revoked && env.ledger().timestamp() < claim.expiry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger};

    #[test]
    fn eligibility_is_bound_to_issuer_wallet_scope_expiry_and_revocation() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(100);
        let id = env.register(TzidEligibility, ());
        let client = TzidEligibilityClient::new(&env, &id);
        let issuer = Address::generate(&env);
        let other_issuer = Address::generate(&env);
        let rafael = Address::generate(&env);
        let other_wallet = Address::generate(&env);
        let eligible = Symbol::new(&env, "lot42");
        let course = Symbol::new(&env, "course");

        client.issue(&issuer, &rafael, &course, &200);
        client.issue(&other_issuer, &rafael, &eligible, &200);
        assert!(!client.is_eligible(&issuer, &rafael, &eligible));
        client.issue(&issuer, &rafael, &eligible, &200);
        assert!(client.is_eligible(&issuer, &rafael, &eligible));
        assert!(!client.is_eligible(&issuer, &other_wallet, &eligible));

        env.ledger().set_timestamp(199);
        assert!(client.is_eligible(&issuer, &rafael, &eligible));
        env.ledger().set_timestamp(200);
        assert!(!client.is_eligible(&issuer, &rafael, &eligible));
        client.issue(&issuer, &rafael, &eligible, &300);
        assert!(client.is_eligible(&issuer, &rafael, &eligible));
        client.revoke(&issuer, &rafael, &eligible);
        assert!(!client.is_eligible(&issuer, &rafael, &eligible));
    }
}
