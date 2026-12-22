use soroban_sdk::{contractevent, Address, BytesN, Symbol};

// Lifecycle and administrative events only. No per-check success events (PD-P2).

#[contractevent(topics = ["wallet_linked"])]
pub struct WalletLinked {
    #[topic]
    pub participant: BytesN<32>,
    pub wallet: Address,
}

#[contractevent(topics = ["participant_enrolled"])]
pub struct ParticipantEnrolled {
    #[topic]
    pub participant: BytesN<32>,
}

#[contractevent(topics = ["credential_ref_updated"])]
pub struct CredentialRefUpdated {
    #[topic]
    pub participant: BytesN<32>,
    pub wallet: Address,
    pub old_uid: Option<BytesN<32>>,
    pub new_uid: BytesN<32>,
}

#[contractevent(topics = ["operator_added"])]
pub struct OperatorAdded {
    #[topic]
    pub operator: Address,
}

#[contractevent(topics = ["operator_removed"])]
pub struct OperatorRemoved {
    #[topic]
    pub operator: Address,
}

#[contractevent(topics = ["attest_source_set"])]
pub struct AttestSourceSet {
    pub contract: Address,
    pub schema_uid: BytesN<32>,
}

/// TASK-005 / TASK-017 slice. Monitoring reads the full `tzid_source()` after each event
/// (interface §8), as for `attest_source_set`.
#[contractevent(topics = ["tzid_source_set"])]
pub struct TzidSourceSet {
    pub contract: Address,
    pub scope: Symbol,
}

/// TASK-007: `suspend` (C7). `operator` is the acting operator, for audit (T-02d).
#[contractevent(topics = ["participant_suspended"])]
pub struct ParticipantSuspended {
    #[topic]
    pub participant: BytesN<32>,
    pub operator: Address,
}

/// TASK-007: `reactivate` (C7). `wallet` is the linked wallet whose credential was valid at
/// reactivation (PD-S3).
#[contractevent(topics = ["participant_reactivated"])]
pub struct ParticipantReactivated {
    #[topic]
    pub participant: BytesN<32>,
    pub operator: Address,
    pub wallet: Address,
}
