//! End-to-end tests of the built `claim-signer` binary with synthetic stdin.
//! Only throwaway seeds derived from fixed test bytes are used; never a real key.
use std::io::Write;
use std::process::{Command, Stdio};

const ISSUER: &str = "CCRZYMYU3MA5T5TSQCUPOOKJLFB2KIHIVZQZ2FC5C6CSJBW4YKVS66KN";
const IDENTITY: &str = "CDAJZWXBHHRFKMZBYKYQTH6VVEUMVMQ4X6VR4UIDD5WVUEU5V6Y4V26W";

fn seed() -> String {
    stellar_strkey::ed25519::PrivateKey([7u8; 32]).to_string().as_str().to_owned()
}

fn pubkey_hex() -> String {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    sk.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn run(args: &[&str], stdin: &[u8]) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_claim-signer"))
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The child may exit before reading everything (e.g. argument errors).
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn base() -> Vec<&'static str> {
    vec!["--claim-issuer", ISSUER, "--identity", IDENTITY, "--claim-topic", "1", "--network", "testnet"]
}

#[test]
fn signs_from_stdin_and_prints_only_public_output() {
    let s = seed();
    let pk = pubkey_hex();
    let mut a = base();
    a.extend(["--expect-public-key", pk.as_str(), "--created-at", "1700000000", "--valid-for-days", "30"]);
    let (ok, out, err) = run(&a, format!("{s}\n").as_bytes());
    assert!(ok, "stderr: {err}");
    assert!(out.contains("--data      000000006553f100"));
    let sig = out.lines().find(|l| l.starts_with("--signature")).unwrap();
    assert!(sig.ends_with(&sig[sig.len() - 128..]));
    assert!(sig.contains(&pk), "signature data starts with the expected public key");
    assert!(!out.contains(&s) && !err.contains(&s), "seed never printed");
}

#[test]
fn refuses_unexpected_public_key_without_leaking() {
    let s = seed();
    let mut a = base();
    let other = "ab".repeat(32);
    a.extend(["--expect-public-key", other.as_str()]);
    let (ok, out, err) = run(&a, s.as_bytes());
    assert!(!ok);
    assert!(out.is_empty());
    assert!(err.contains("does not match --expect-public-key"));
    assert!(!err.contains(&s));
}

#[test]
fn invalid_inputs_fail_with_secret_free_stderr() {
    let s = seed();
    let cases: Vec<(Vec<String>, Vec<u8>)> = vec![
        // oversized stdin
        (vec![], vec![b'S'; 5000]),
        // trailing input after the seed
        (vec![], format!("{s} trailing").into_bytes()),
        // two seeds
        (vec![], format!("{s}\n{s}\n").into_bytes()),
        // not a seed
        (vec![], b"not-a-seed\n".to_vec()),
        // seed pasted as an argument value
        (vec!["--claim-topic".into(), s.clone()], s.clone().into_bytes()),
        // secret-like flag
        (vec!["--secret-key".into(), s.clone()], s.clone().into_bytes()),
        // mainnet
        (vec!["--network".into(), "mainnet".into()], s.clone().into_bytes()),
        // future created-at
        (vec!["--created-at".into(), "99999999999".into()], s.clone().into_bytes()),
    ];
    for (extra, stdin) in cases {
        let mut a: Vec<String> = base().into_iter().map(String::from).collect();
        // drop the default --network when overriding it
        if extra.first().map(|x| x == "--network").unwrap_or(false) {
            a.truncate(6);
        }
        a.extend(extra.clone());
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        let (ok, out, err) = run(&refs, &stdin);
        assert!(!ok, "expected failure for {extra:?}");
        assert!(out.is_empty(), "no stdout on failure");
        assert!(!err.contains(&s), "stderr leaked the seed for {extra:?}");
        assert!(!err.contains("trailing"), "stderr echoed input");
    }
}
