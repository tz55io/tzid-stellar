//! Lab probe: records an RWA token's mint decision on the ledger.
//!
//! A refused mint panics inside the token, so a plain transaction cannot land
//! on the ledger. The probe holds the token's `manager` role, calls `mint`
//! with `try_invoke_contract`, and publishes the outcome as an `attempt`
//! event: 0 means the token accepted; any other value is the token's error
//! code (e.g. 302 AddressFrozen, 304 IdentityVerificationFailed). A refused
//! mint is rolled back by the host, so no balance changes.
#![no_std]

use soroban_sdk::{
    contract, contractevent, contractimpl, vec, Address, Env, IntoVal, InvokeError, Symbol, Val,
};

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
pub struct RwaProbe;

#[contractimpl]
impl RwaProbe {
    pub fn attempt_mint(e: Env, token: Address, to: Address, amount: i128) -> u32 {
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
