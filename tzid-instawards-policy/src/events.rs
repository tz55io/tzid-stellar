use soroban_sdk::{contractevent, Address, BytesN};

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
