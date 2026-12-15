use soroban_sdk::contracterror;

/// Error codes of the TZID Instawards policy contract (7xx range; the OpenZeppelin
/// reference uses 3xx for the token and 2xxx for access control).
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PolicyError {
    NotOperator = 701,
    WalletNotLinked = 702,
    /// Unexpected missing or inconsistent state (e.g. a link without its participant record).
    StateMissing = 703,
    AlreadyLinked = 704,
    TooManyWallets = 705,
    InvalidParticipantRef = 706,
    InvalidConfig = 707,
    AttestNotConfigured = 708,
    /// The Attest source returned an error for this UID (missing, expired at the source, ...).
    CredentialUnavailable = 709,
    CredentialUidMismatch = 710,
    CredentialSubjectMismatch = 711,
    CredentialAttesterNotApproved = 712,
    CredentialSchemaMismatch = 713,
    CredentialValueNotPositive = 714,
    CredentialRevoked = 715,
    CredentialNoExpiration = 716,
    CredentialExpired = 717,
    CredentialNotNewer = 718,
    /// First enrollment requested for a participant that is already enrolled.
    AlreadyEnrolled = 719,
    /// Additional wallet requested for a participant with no enrollment marker: never
    /// enrolled. (A marker without its record is `StateMissing`, never a re-creation.)
    ParticipantNotEnrolled = 720,
}
