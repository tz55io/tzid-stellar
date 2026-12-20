//! Claim signer for the OpenZeppelin RWA claim issuer (commit 7aa47cd).
//!
//! Produces the same `--data` / `--signature` output as OpenZeppelin's
//! `examples/rwa/sign-claim`, but reads the Ed25519 secret from **stdin** as a
//! Stellar secret seed (`S...`), so the secret never appears in process
//! arguments, the environment or logs:
//!
//! ```sh
//! stellar keys secret <alias> | claim-signer --claim-issuer C... --identity C... --claim-topic 1
//! ```
//!
//! Message layout (mirrors `build_claim_message` in
//! `packages/tokens/src/rwa/claim_issuer/storage.rs` at 7aa47cd):
//! `0x01 || sha256(passphrase) || xdr(issuer) || xdr(identity) || topic (u32 BE)
//! || nonce (u32 BE) || claim_data`, where
//! `claim_data = created_at (u64 BE) || valid_until (u64 BE)`.
//! Only Testnet is supported; Mainnet is refused.
//!
//! Operational constraints (review findings H-01, L-01, L-02):
//! - Use only with a dedicated, disposable Testnet claim-signing identity.
//! - The fresh-deployment scripts build this binary from the reviewed, tracked
//!   source with the pinned toolchain and `--locked`, hash it, and re-verify the
//!   hash immediately before each use. They run it with a minimal environment.
//! - `--expect-public-key` makes the signer refuse a key other than the expected one.
//! - Nonce: the default 0 is correct only for a fresh claim issuer whose on-chain
//!   nonce for this identity and topic is still 0. Other issuers must pass the
//!   current on-chain nonce explicitly.
//! - Error messages never echo argument values or stdin content.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::io::Read;
use zeroize::{Zeroize, Zeroizing};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
/// Maximum accepted stdin size; larger input is rejected, not truncated.
const MAX_STDIN: usize = 4096;
/// Maximum validity window and clock tolerance for an explicit --created-at.
const MAX_VALID_DAYS: u32 = 3650;
const MAX_CLOCK_SKEW_SECS: u64 = 300;

#[derive(Debug, PartialEq)]
struct Args {
    claim_issuer: String,
    identity: String,
    claim_topic: u32,
    nonce: u32,
    valid_for_days: u32,
    created_at: Option<u64>,
    expect_public_key: Option<[u8; 32]>,
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut claim_issuer = None;
    let mut identity = None;
    let mut claim_topic = 1u32;
    let mut nonce = 0u32;
    let mut valid_for_days = 365u32;
    let mut created_at = None;
    let mut expect_public_key = None;
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        if flag.to_ascii_lowercase().contains("secret") || flag.to_ascii_lowercase().contains("seed") {
            return Err("secrets are read from stdin only; refusing secret-like argument".into());
        }
        // Messages never include argument values (they could be secrets pasted by mistake).
        let mut value = || it.next().cloned().ok_or_else(|| String::from("missing value for an argument"));
        match flag.as_str() {
            "--claim-issuer" => claim_issuer = Some(value()?),
            "--identity" => identity = Some(value()?),
            "--claim-topic" => claim_topic = value()?.parse().map_err(|_| "invalid --claim-topic")?,
            "--nonce" => nonce = value()?.parse().map_err(|_| "invalid --nonce")?,
            "--valid-for-days" => valid_for_days = value()?.parse().map_err(|_| "invalid --valid-for-days")?,
            "--created-at" => created_at = Some(value()?.parse().map_err(|_| "invalid --created-at")?),
            "--expect-public-key" => {
                expect_public_key = Some(parse_hex32(&value()?).ok_or("invalid --expect-public-key (64 hex chars)")?)
            }
            "--network" => {
                if value()? != "testnet" {
                    return Err("only testnet is supported; refusing the requested network".into());
                }
            }
            _ => return Err("unknown argument".into()),
        }
    }
    if valid_for_days == 0 || valid_for_days > MAX_VALID_DAYS {
        return Err(format!("--valid-for-days must be between 1 and {MAX_VALID_DAYS}"));
    }
    Ok(Args {
        claim_issuer: claim_issuer.ok_or("--claim-issuer is required")?,
        identity: identity.ok_or("--identity is required")?,
        claim_topic,
        nonce,
        valid_for_days,
        created_at,
        expect_public_key,
    })
}

/// XDR encoding of an address as `ScVal::Address`, as `Address::to_xdr` does in Soroban.
fn address_to_xdr(address: &str) -> Result<Vec<u8>, String> {
    const SCV_ADDRESS: [u8; 4] = [0, 0, 0, 0x12];
    let mut xdr = SCV_ADDRESS.to_vec();
    if address.starts_with('C') {
        let c = stellar_strkey::Contract::from_string(address).map_err(|_| "invalid contract address")?;
        xdr.extend_from_slice(&[0, 0, 0, 1]);
        xdr.extend_from_slice(&c.0);
    } else if address.starts_with('G') {
        let k = stellar_strkey::ed25519::PublicKey::from_string(address).map_err(|_| "invalid account address")?;
        xdr.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        xdr.extend_from_slice(&k.0);
    } else {
        return Err("unsupported address type".into());
    }
    Ok(xdr)
}

fn claim_data(created_at: u64, valid_for_days: u32) -> Result<Vec<u8>, String> {
    let valid_until = u64::from(valid_for_days)
        .checked_mul(86_400)
        .and_then(|secs| created_at.checked_add(secs))
        .ok_or("claim validity overflows u64")?;
    let mut d = created_at.to_be_bytes().to_vec();
    d.extend_from_slice(&valid_until.to_be_bytes());
    Ok(d)
}

/// An explicit --created-at must not be in the future beyond a small clock tolerance.
fn check_created_at(created_at: u64, now: u64) -> Result<(), String> {
    if created_at == 0 || created_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err("--created-at is zero or in the future".into());
    }
    Ok(())
}

fn claim_message(issuer: &str, identity: &str, topic: u32, nonce: u32, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut m = vec![0x01u8];
    m.extend_from_slice(&Sha256::digest(TESTNET_PASSPHRASE.as_bytes()));
    m.extend_from_slice(&address_to_xdr(issuer)?);
    m.extend_from_slice(&address_to_xdr(identity)?);
    m.extend_from_slice(&topic.to_be_bytes());
    m.extend_from_slice(&nonce.to_be_bytes());
    m.extend_from_slice(data);
    Ok(m)
}

fn signing_key_from_seed(input: &str) -> Result<SigningKey, String> {
    const BAD: &str = "stdin must contain exactly one Stellar secret seed (S...)";
    let seed = input.trim();
    if seed.is_empty() || seed.chars().any(char::is_whitespace) {
        return Err(BAD.into());
    }
    let mut pk = stellar_strkey::ed25519::PrivateKey::from_string(seed).map_err(|_| BAD)?;
    let key = SigningKey::from_bytes(&pk.0); // SigningKey zeroizes itself on drop
    pk.0.zeroize();
    Ok(key)
}

/// Reads at most MAX_STDIN bytes; more input is an error, never silently truncated.
fn read_stdin_limited(r: impl Read) -> Result<Zeroizing<String>, String> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_STDIN + 1));
    r.take(MAX_STDIN as u64 + 1).read_to_end(&mut buf).map_err(|_| "cannot read stdin")?;
    if buf.len() > MAX_STDIN {
        return Err("stdin exceeds the maximum accepted size".into());
    }
    let s = std::str::from_utf8(&buf).map_err(|_| "stdin is not valid UTF-8")?;
    Ok(Zeroizing::new(s.to_owned()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_args(&argv)?;
    let input = read_stdin_limited(std::io::stdin().lock())?; // zeroized on drop
    let key = signing_key_from_seed(&input)?;
    drop(input);
    if let Some(expected) = args.expect_public_key {
        if key.verifying_key().to_bytes() != expected {
            return Err("the key on stdin does not match --expect-public-key; refusing to sign".into());
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "clock error")?.as_secs();
    let created_at = match args.created_at {
        Some(t) => {
            check_created_at(t, now)?;
            t
        }
        None => now,
    };
    let data = claim_data(created_at, args.valid_for_days)?;
    let msg = claim_message(&args.claim_issuer, &args.identity, args.claim_topic, args.nonce, &data)?;
    let mut sig_data = key.verifying_key().to_bytes().to_vec();
    sig_data.extend_from_slice(&key.sign(&msg).to_bytes());
    println!("--data      {}", hex(&data));
    println!("--signature {}", hex(&sig_data));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("claim-signer: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    // Public values from the historical P1-P3 run (evidence/15-oz-participant.log,
    // evidence/oz-stack/ids.env): signed by OpenZeppelin's own rwa-sign-claim.
    const HIST_ISSUER: &str = "CCRZYMYU3MA5T5TSQCUPOOKJLFB2KIHIVZQZ2FC5C6CSJBW4YKVS66KN";
    const HIST_IDENTITY: &str = "CDAJZWXBHHRFKMZBYKYQTH6VVEUMVMQ4X6VR4UIDD5WVUEU5V6Y4V26W";
    const HIST_DATA: &str = "000000006b0e04ab000000006b3591ab";
    const HIST_SIG_DATA: &str = "b59ddbe71249b3813e0524be8d7bf2ac5135a96f236308b21b8b1f693c8a352899a5bd1aa23f2b88a99bb5ff0abc219969a9b672b255cc556090002f116266712bf458a760800eff9d770d90a3d3698daa614c588fa45e22fea300ec1c596f00";

    #[test]
    fn message_is_compatible_with_historical_openzeppelin_signature() {
        let sig_data = unhex(HIST_SIG_DATA);
        let vk = VerifyingKey::from_bytes(sig_data[..32].try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(sig_data[32..].try_into().unwrap());
        let msg = claim_message(HIST_ISSUER, HIST_IDENTITY, 1, 0, &unhex(HIST_DATA)).unwrap();
        vk.verify(&msg, &sig).expect("historical OZ signature must verify against our message");
    }

    #[test]
    fn historical_signature_fails_for_other_topic_or_identity() {
        let sig_data = unhex(HIST_SIG_DATA);
        let vk = VerifyingKey::from_bytes(sig_data[..32].try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(sig_data[32..].try_into().unwrap());
        let wrong_topic = claim_message(HIST_ISSUER, HIST_IDENTITY, 2, 0, &unhex(HIST_DATA)).unwrap();
        let wrong_id = claim_message(HIST_IDENTITY, HIST_ISSUER, 1, 0, &unhex(HIST_DATA)).unwrap();
        assert!(vk.verify(&wrong_topic, &sig).is_err());
        assert!(vk.verify(&wrong_id, &sig).is_err());
    }

    #[test]
    fn historical_claim_data_layout() {
        let d = unhex(HIST_DATA);
        let created = u64::from_be_bytes(d[..8].try_into().unwrap());
        assert_eq!(claim_data(created, 30).unwrap(), d);
    }

    #[test]
    fn address_xdr_layouts() {
        let c = address_to_xdr(HIST_ISSUER).unwrap();
        assert_eq!(c.len(), 40);
        assert_eq!(&c[..8], &[0, 0, 0, 0x12, 0, 0, 0, 1]);
        let g = address_to_xdr("GA5WUJ54Z23KILLCUOUNAKTPBVZWKMQVO4O6EQ5GHLAERIMLLHNCSKYH").unwrap();
        assert_eq!(g.len(), 44);
        assert_eq!(&g[..12], &[0, 0, 0, 0x12, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(address_to_xdr("XABC").is_err());
    }

    #[test]
    fn signs_and_verifies_with_a_throwaway_seed() {
        // Throwaway seed derived from fixed test bytes; never a real key.
        let seed = stellar_strkey::ed25519::PrivateKey([7u8; 32]).to_string();
        let key = signing_key_from_seed(&format!("{seed}\n")).unwrap();
        let data = claim_data(1_700_000_000, 30).unwrap();
        let msg = claim_message(HIST_ISSUER, HIST_IDENTITY, 1, 0, &data).unwrap();
        let sig = key.sign(&msg);
        key.verifying_key().verify(&msg, &sig).unwrap();
    }

    #[test]
    fn rejects_non_seed_stdin() {
        assert!(signing_key_from_seed("").is_err());
        assert!(signing_key_from_seed("GA5WUJ54Z23KILLCUOUNAKTPBVZWKMQVO4O6EQ5GHLAERIMLLHNCSKYH").is_err());
        assert!(signing_key_from_seed(&"ab".repeat(32)).is_err());
    }

    #[test]
    fn refuses_secret_arguments_and_mainnet() {
        let base = ["--claim-issuer", HIST_ISSUER, "--identity", HIST_IDENTITY];
        assert!(parse_args(&argv(&base)).is_ok());
        let mut a = argv(&base);
        a.extend(argv(&["--secret-key", "00"]));
        assert!(parse_args(&a).is_err());
        let mut b = argv(&base);
        b.extend(argv(&["--network", "mainnet"]));
        assert!(parse_args(&b).is_err());
        let mut c = argv(&base);
        c.extend(argv(&["--unknown", "1"]));
        assert!(parse_args(&c).is_err());
        assert!(parse_args(&argv(&["--identity", HIST_IDENTITY])).is_err());
        let mut d = argv(&base);
        d.extend(argv(&["--valid-for-days", "0"]));
        assert!(parse_args(&d).is_err());
    }

    #[test]
    fn errors_never_echo_argument_values() {
        let marker = "SPASTEDVALUEMARKER";
        for extra in [vec!["--unknown", marker], vec![marker], vec!["--network", marker], vec!["--claim-topic", marker]] {
            let mut a = argv(&["--claim-issuer", HIST_ISSUER, "--identity", HIST_IDENTITY]);
            a.extend(argv(&extra));
            let e = parse_args(&a).unwrap_err();
            assert!(!e.contains(marker), "error echoed a value: {e}");
        }
    }

    #[test]
    fn nonce_is_encoded_big_endian_after_topic() {
        let data = unhex(HIST_DATA);
        let m0 = claim_message(HIST_ISSUER, HIST_IDENTITY, 1, 0, &data).unwrap();
        let m7 = claim_message(HIST_ISSUER, HIST_IDENTITY, 1, 0x0102_0304, &data).unwrap();
        let off = m0.len() - data.len() - 4;
        assert_eq!(&m7[off..off + 4], &[1, 2, 3, 4]);
        assert_eq!(&m0[off - 4..off], &1u32.to_be_bytes());
        assert_eq!(m0.len(), m7.len());
        // The historical signature does not verify for a nonzero nonce.
        let sig_data = unhex(HIST_SIG_DATA);
        let vk = VerifyingKey::from_bytes(sig_data[..32].try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(sig_data[32..].try_into().unwrap());
        assert!(vk.verify(&m7, &sig).is_err());
    }

    #[test]
    fn historical_signature_fails_for_altered_payload_or_issuer() {
        let sig_data = unhex(HIST_SIG_DATA);
        let vk = VerifyingKey::from_bytes(sig_data[..32].try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(sig_data[32..].try_into().unwrap());
        let mut data = unhex(HIST_DATA);
        data[15] ^= 1;
        let altered = claim_message(HIST_ISSUER, HIST_IDENTITY, 1, 0, &data).unwrap();
        assert!(vk.verify(&altered, &sig).is_err());
        let other_issuer = "CDYKJRDETHSV3BINVUTK3N2ONK3BK6RMRISP6RWGDI4YC3RPPHTBBAXY";
        let m = claim_message(other_issuer, HIST_IDENTITY, 1, 0, &unhex(HIST_DATA)).unwrap();
        assert!(vk.verify(&m, &sig).is_err());
    }

    #[test]
    fn timestamp_overflow_and_future_created_at_are_rejected() {
        assert!(claim_data(u64::MAX - 10, 1).is_err());
        assert!(claim_data(u64::MAX - 86_400, 1).is_ok());
        let now = 1_800_000_000;
        assert!(check_created_at(now, now).is_ok());
        assert!(check_created_at(now + MAX_CLOCK_SKEW_SECS, now).is_ok());
        assert!(check_created_at(now + MAX_CLOCK_SKEW_SECS + 1, now).is_err());
        assert!(check_created_at(0, now).is_err());
    }

    #[test]
    fn stdin_size_limit_and_trailing_input() {
        assert!(read_stdin_limited(&vec![b'A'; MAX_STDIN][..]).is_ok());
        assert!(read_stdin_limited(&vec![b'A'; MAX_STDIN + 1][..]).is_err());
        let seed = stellar_strkey::ed25519::PrivateKey([7u8; 32]).to_string();
        assert!(signing_key_from_seed(&format!("{seed}\n")).is_ok());
        assert!(signing_key_from_seed(&format!("{seed} extra")).is_err());
        assert!(signing_key_from_seed(&format!("{seed}\n{seed}\n")).is_err());
    }
}
