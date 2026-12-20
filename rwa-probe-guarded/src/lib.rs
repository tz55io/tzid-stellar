//! Guarded evidence probe for fresh deployments (TASK-001, review finding H-04).
//!
//! Hardened counterpart of the historical lab probe in `rwa-probe/`, which stays
//! unchanged as part of the historical record (its WASM is `evidence/rwa-probe.wasm`).
//!
//! Like the historical probe, it records an RWA token's mint decision on the
//! ledger: it calls the token's `mint` with `try_invoke_contract` and returns
//! and publishes the outcome as an `attempt` event (0 = accepted; otherwise the
//! token's error code, e.g. 302 AddressFrozen, 304 IdentityVerificationFailed).
//! A refused mint is rolled back by the host, so no balance changes.
//!
//! Differences from the historical probe:
//! - The token and the controller are fixed at construction. There is no token
//!   argument, so the probe cannot be pointed at another token.
//! - `attempt_mint` requires the controller's authorization. Nobody else can
//!   initiate a mint through the probe's manager role.
//!
//! Trust model (documented in scripts/fresh/README.md):
//! - The token admin grants the probe the token `manager` role only for the
//!   evidence window and revokes it afterwards. Both steps are recorded.
//! - The controller is the evidence operator identity. A compromised
//!   controller can mint to eligible wallets while the role is held, which is
//!   the same power the manager role already gives that operator directly.
//! - The probe calls only `mint`. It has no other entrypoint that uses the role.
#![no_std]

use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, vec, Address, Env, IntoVal, InvokeError,
    Symbol, Val,
};

#[contracttype]
enum Key {
    Controller,
    Token,
}

#[contractevent(topics = ["attempt"])]
pub struct Attempt {
    #[topic]
    pub token: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub result: u32,
}

#[contract]
pub struct RwaProbeGuarded;

#[contractimpl]
impl RwaProbeGuarded {
    pub fn __constructor(e: Env, controller: Address, token: Address) {
        e.storage().instance().set(&Key::Controller, &controller);
        e.storage().instance().set(&Key::Token, &token);
    }

    pub fn controller(e: Env) -> Address {
        e.storage().instance().get(&Key::Controller).unwrap()
    }

    pub fn token(e: Env) -> Address {
        e.storage().instance().get(&Key::Token).unwrap()
    }

    /// Mints `amount` to `to` with the probe as operator, recording the token's decision.
    /// Requires the controller's authorization.
    pub fn attempt_mint(e: Env, to: Address, amount: i128) -> u32 {
        let controller: Address = e.storage().instance().get(&Key::Controller).unwrap();
        controller.require_auth();
        let token: Address = e.storage().instance().get(&Key::Token).unwrap();
        let operator = e.current_contract_address();
        let args = vec![&e, to.into_val(&e), amount.into_val(&e), operator.into_val(&e)];
        let res = e.try_invoke_contract::<Val, InvokeError>(&token, &Symbol::new(&e, "mint"), args);
        let result = match res {
            Ok(_) => 0,
            Err(Ok(InvokeError::Contract(code))) => code,
            Err(Ok(InvokeError::Abort)) => u32::MAX,
            Err(Err(_)) => u32::MAX - 1,
        };
        Attempt { token, to, amount, result }.publish(&e);
        result
    }
}

#[cfg(test)]
mod test {
    extern crate std;
    use super::*;
    use soroban_sdk::{
        contracterror, panic_with_error,
        testutils::{Address as _, Events as _, MockAuth, MockAuthInvoke},
        Env, IntoVal,
    };

    #[contracterror]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    #[repr(u32)]
    pub enum MockError {
        IdentityVerificationFailed = 304,
    }

    /// Stand-in token: requires the operator's auth, like the OZ token's `mint`;
    /// refuses with 304 when amount == 304; counts accepted mints.
    #[contract]
    pub struct MockToken;

    #[contractimpl]
    impl MockToken {
        pub fn mint(e: Env, to: Address, amount: i128, operator: Address) {
            operator.require_auth();
            if amount == 304 {
                panic_with_error!(&e, MockError::IdentityVerificationFailed);
            }
            let n: i128 = e.storage().instance().get(&to).unwrap_or(0);
            e.storage().instance().set(&to, &(n + amount));
        }
        pub fn balance(e: Env, account: Address) -> i128 {
            e.storage().instance().get(&account).unwrap_or(0)
        }
    }

    struct Setup {
        e: Env,
        controller: Address,
        token: Address,
        probe: Address,
    }

    fn setup() -> Setup {
        let e = Env::default();
        let controller = Address::generate(&e);
        let token = e.register(MockToken, ());
        let probe = e.register(RwaProbeGuarded, (controller.clone(), token.clone()));
        Setup { e, controller, token, probe }
    }

    #[test]
    fn controller_can_attempt_and_accepted_mint_returns_zero() {
        let s = setup();
        let c = RwaProbeGuardedClient::new(&s.e, &s.probe);
        let to = Address::generate(&s.e);
        let invoke = MockAuthInvoke {
            contract: &s.probe,
            fn_name: "attempt_mint",
            args: (to.clone(), 5i128).into_val(&s.e),
            sub_invokes: &[],
        };
        s.e.mock_auths(&[MockAuth { address: &s.controller, invoke: &invoke }]);
        assert_eq!(c.attempt_mint(&to, &5), 0);
        assert_eq!(MockTokenClient::new(&s.e, &s.token).balance(&to), 5);
    }

    #[test]
    fn refused_mint_returns_token_error_code_and_changes_nothing() {
        let s = setup();
        let c = RwaProbeGuardedClient::new(&s.e, &s.probe);
        let to = Address::generate(&s.e);
        let invoke = MockAuthInvoke {
            contract: &s.probe,
            fn_name: "attempt_mint",
            args: (to.clone(), 304i128).into_val(&s.e),
            sub_invokes: &[],
        };
        s.e.mock_auths(&[MockAuth { address: &s.controller, invoke: &invoke }]);
        assert_eq!(c.attempt_mint(&to, &304), 304);
        // Events of the last invocation: the probe's `attempt` event is published.
        assert_eq!(s.e.events().all().events().len(), 1, "one attempt event published");
        assert_eq!(MockTokenClient::new(&s.e, &s.token).balance(&to), 0);
    }

    #[test]
    fn caller_without_controller_auth_is_rejected() {
        let s = setup();
        let c = RwaProbeGuardedClient::new(&s.e, &s.probe);
        let to = Address::generate(&s.e);
        // No authorization at all.
        assert!(c.try_attempt_mint(&to, &5).is_err());
        assert_eq!(MockTokenClient::new(&s.e, &s.token).balance(&to), 0);
    }

    #[test]
    fn another_address_cannot_authorize_on_behalf_of_the_controller() {
        let s = setup();
        let c = RwaProbeGuardedClient::new(&s.e, &s.probe);
        let to = Address::generate(&s.e);
        let stranger = Address::generate(&s.e);
        let invoke = MockAuthInvoke {
            contract: &s.probe,
            fn_name: "attempt_mint",
            args: (to.clone(), 5i128).into_val(&s.e),
            sub_invokes: &[],
        };
        s.e.mock_auths(&[MockAuth { address: &stranger, invoke: &invoke }]);
        assert!(c.try_attempt_mint(&to, &5).is_err());
        assert_eq!(MockTokenClient::new(&s.e, &s.token).balance(&to), 0);
    }

    #[test]
    fn token_and_controller_are_fixed_at_construction() {
        let s = setup();
        let c = RwaProbeGuardedClient::new(&s.e, &s.probe);
        assert_eq!(c.token(), s.token);
        assert_eq!(c.controller(), s.controller);
    }
}
