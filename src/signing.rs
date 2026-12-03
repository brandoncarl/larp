//! Registry signatures whose trust anchor is a public key kept in 1Password.
//!
//! The admin password derives an Ed25519 key (Argon2id with a dedicated salt).
//! Writers sign `DOMAIN || counter || registry bytes`; `larp start` verifies
//! with the public key it read from 1Password and pinned at startup.
use crate::registry::Registry;
use crate::storage::{self, ANCHOR_FILE, HIGH_WATER_FILE, REGISTRY_FILE, SIGNATURE_FILE};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"LARP registry signature v1\0";
const KEY_PREFIX: &str = "larp-ed25519:";
const FORMAT: u32 = 1;
const SALT_BYTES: usize = 16;
pub const FIELD: &str = "public_key";

pub const UNSIGNED: &str =
    "LARP registry is not signed; run 'larp admin' to review and sign it, then restart larp start";
pub const INVALID: &str = "LARP registry signature is invalid; it may have been changed outside LARP. Run 'larp admin' to review it";
pub const ROLLBACK: &str = "LARP registry signature is older than one this server already accepted; possible rollback. Run 'larp admin' to review it";
pub const ANCHOR_UNAVAILABLE: &str = "LARP could not read its registry signing key from 1Password; restart larp start and approve 1Password";
pub const HIGH_WATER_MISSING: &str = "LARP's registry counter file (registry.counter) is missing or unreadable although the registry is signed; it may have been removed to hide a restored older registry. Run 'larp admin' to review the registry";
pub const WRONG_PASSWORD: &str = "incorrect admin password. If you are sure it is right, signing.json may have been altered; see 'Registry signing' in the LARP README";
pub const ANCHOR_UNREADABLE: &str = "signing.json, the local record of the registry signing key, is unreadable and may have been altered; see 'Registry signing' in the LARP README";
pub const SETUP_REQUIRED: &str = "registry signing is not set up or does not match the admin password; run 'larp admin' to review and sign the registry";

/// Stable audit/MCP error code for a registry verification failure.
pub fn rejection_code(message: &str) -> Option<&'static str> {
    match message {
        UNSIGNED => Some("REGISTRY_UNSIGNED"),
        INVALID => Some("REGISTRY_SIGNATURE_INVALID"),
        ROLLBACK => Some("REGISTRY_ROLLBACK"),
        ANCHOR_UNAVAILABLE => Some("REGISTRY_ANCHOR_UNAVAILABLE"),
        _ => None,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureFile {
    version: u32,
    counter: u64,
    signature: String,
}

/// Local pointer to the 1Password item holding the public key. The cached
/// public key and salt are how an admin password is checked: the password
/// must derive this public key. The server never trusts the cached key and
/// reads 1Password instead.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    version: u32,
    pub vault: String,
    pub item: String,
    salt: String,
    public_key: String,
}

impl Anchor {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let anchor: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid LARP signing anchor")?;
        if anchor.version != FORMAT || !op_id(&anchor.vault) || !op_id(&anchor.item) {
            return Err("invalid LARP signing anchor".into());
        }
        Ok(anchor)
    }

    pub fn reference(&self) -> String {
        format!("op://{}/{}/{FIELD}", self.vault, self.item)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec_pretty(self).map_err(|_| "could not encode LARP signing anchor".into())
    }
}

/// 1Password item and vault IDs are short lowercase alphanumeric strings.
pub fn op_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn derive(password: &str, salt: &[u8]) -> Result<SigningKey, String> {
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|_| "invalid signing key derivation parameters")?;
    // Caller-provided memory keeps argon2 free of its password-hash feature.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut seed = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut *seed, &mut *memory)
        .map_err(|_| "could not derive registry signing key")?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn public_key_text(key: &VerifyingKey) -> String {
    format!("{KEY_PREFIX}{}", STANDARD.encode(key.as_bytes()))
}

pub fn parse_public_key(text: &str) -> Result<VerifyingKey, String> {
    let encoded = text
        .trim()
        .strip_prefix(KEY_PREFIX)
        .ok_or("1Password signing key field has an unexpected format")?;
    let bytes: [u8; 32] = STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("1Password signing key field has an unexpected format")?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "1Password signing key is invalid".into())
}

/// A newly derived key whose public half is not yet stored in 1Password.
pub struct PendingKey {
    key: SigningKey,
    salt: String,
}

impl PendingKey {
    pub fn generate(password: &str) -> Result<Self, String> {
        let mut salt = [0u8; SALT_BYTES];
        OsRng.fill_bytes(&mut salt);
        Ok(Self {
            key: derive(password, &salt)?,
            salt: STANDARD.encode(salt),
        })
    }

    pub fn public_key_text(&self) -> String {
        public_key_text(&self.key.verifying_key())
    }

    pub fn into_signer(self, vault: String, item: String) -> Result<RegistrySigner, String> {
        if !op_id(&vault) || !op_id(&item) {
            return Err("1Password returned an invalid item or vault ID".into());
        }
        let anchor = Anchor {
            version: FORMAT,
            vault,
            item,
            salt: self.salt,
            public_key: public_key_text(&self.key.verifying_key()),
        };
        Ok(RegistrySigner {
            key: self.key,
            anchor,
        })
    }
}

/// The derived signing key held by an authenticated admin session. The
/// password itself is not retained; `SigningKey` zeroizes on drop.
pub struct RegistrySigner {
    key: SigningKey,
    anchor: Anchor,
}

impl RegistrySigner {
    /// Derive the key for an existing anchor and reject a password or salt
    /// that does not reproduce the anchored public key.
    pub fn unlock(password: &str, anchor: Anchor) -> Result<Self, String> {
        let salt = STANDARD
            .decode(&anchor.salt)
            .map_err(|_| "invalid LARP signing anchor")?;
        let key = derive(password, &salt)?;
        if public_key_text(&key.verifying_key()) != anchor.public_key {
            return Err(WRONG_PASSWORD.into());
        }
        Ok(Self { key, anchor })
    }

    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn sign(&self, counter: u64, registry: &[u8]) -> Result<Vec<u8>, String> {
        let signature = self.key.sign(&message(counter, registry));
        serde_json::to_vec(&SignatureFile {
            version: FORMAT,
            counter,
            signature: STANDARD.encode(signature.to_bytes()),
        })
        .map_err(|_| "could not encode LARP registry signature".into())
    }
}

fn message(counter: u64, registry: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(DOMAIN.len() + 8 + registry.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&counter.to_be_bytes());
    message.extend_from_slice(registry);
    message
}

/// Verify a detached signature and return its counter.
pub fn verify(key: &VerifyingKey, registry: &[u8], signature: &[u8]) -> Result<u64, String> {
    let file: SignatureFile = serde_json::from_slice(signature).map_err(|_| INVALID)?;
    if file.version != FORMAT {
        return Err(INVALID.into());
    }
    let bytes = STANDARD.decode(&file.signature).map_err(|_| INVALID)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| INVALID)?;
    key.verify_strict(&message(file.counter, registry), &signature)
        .map_err(|_| INVALID)?;
    Ok(file.counter)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Counter for the next save: strictly greater than the last signed counter
/// and the local high-water mark, and never behind wall-clock milliseconds,
/// so a re-adopted registry cannot fall below a counter a running server has
/// already accepted.
pub fn next_counter(previous: u64, high_water: Option<u64>) -> Result<u64, String> {
    previous
        .max(high_water.unwrap_or(0))
        .checked_add(1)
        .map(|next| next.max(now_millis()))
        .ok_or_else(|| "LARP registry signature counter is exhausted; remove registry.counter and run 'larp admin' to review and re-sign the registry".into())
}

/// The highest counter this machine has signed, from `registry.counter`.
/// The agent can edit or delete this file, so it only raises the bar for a
/// rollback: a missing file next to a signed registry is itself suspicious.
pub fn high_water(dir: &Path) -> Result<Option<u64>, String> {
    let Some(bytes) = storage::read_at(dir, HIGH_WATER_FILE)? else {
        return Ok(None);
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .map(Some)
        .ok_or_else(|| HIGH_WATER_MISSING.into())
}

pub fn record_high_water(dir: &Path, counter: u64) -> Result<(), String> {
    storage::write_at(dir, HIGH_WATER_FILE, counter.to_string().as_bytes())
}

pub fn rollback_error(counter: u64, high_water: u64) -> String {
    format!(
        "LARP registry signature (counter {counter}, signed {}) is older than the newest one this machine signed (counter {high_water}, {}); an older registry may have been restored. Run 'larp admin' to review it",
        signed_age(counter),
        signed_age(high_water)
    )
}

/// How long ago a counter was signed. Counters are at least the signing
/// time in Unix milliseconds.
pub fn signed_age(counter: u64) -> String {
    let now = now_millis();
    if counter > now.saturating_add(60_000) {
        return "in the future (the clock or the counter was changed)".into();
    }
    let seconds = now.saturating_sub(counter) / 1000;
    let (value, unit) = match seconds {
        0..=59 => return "less than a minute ago".into(),
        60..=3_599 => (seconds / 60, "minute"),
        3_600..=86_399 => (seconds / 3_600, "hour"),
        _ => (seconds / 86_400, "day"),
    };
    format!("{value} {unit}{} ago", if value == 1 { "" } else { "s" })
}

/// Load the registry an admin is about to edit, verified with the admin's
/// own derived key and checked against the local high-water mark. A
/// registry changed outside LARP is never re-signed here.
pub fn load_for_admin(dir: &Path, signer: &RegistrySigner) -> Result<Registry, String> {
    // Read the mark first: it is written after the registry, so a concurrent
    // save can only make the registry newer than the mark read here.
    let high_water = high_water(dir);
    let Some(bytes) = storage::read_at(dir, REGISTRY_FILE)? else {
        return Ok(Registry::default());
    };
    let Some(signature) = storage::read_at(dir, SIGNATURE_FILE)? else {
        let registry = Registry::from_bytes(&bytes)?;
        return if registry.is_empty() {
            Ok(registry)
        } else {
            Err(UNSIGNED.into())
        };
    };
    let counter = verify(&signer.verifying_key(), &bytes, &signature)?;
    match high_water? {
        None => return Err(HIGH_WATER_MISSING.into()),
        Some(floor) if counter < floor => return Err(rollback_error(counter, floor)),
        Some(_) => {}
    }
    let mut registry = Registry::from_bytes(&bytes)?;
    registry.counter = counter;
    Ok(registry)
}

/// Registry and signature bytes as read together from disk.
type Snapshot = (Option<Vec<u8>>, Option<Vec<u8>>);
type KeyReader = dyn Fn(&str) -> Result<Zeroizing<String>, String> + Send + Sync;

struct VerifierState {
    key: Option<VerifyingKey>,
    highest: u64,
    pin_attempted: bool,
}

/// `larp start`'s registry gate. The public key is read from 1Password at
/// most once per process and then pinned; every load is verified against it.
pub struct Verifier {
    dir: PathBuf,
    read_key: Box<KeyReader>,
    state: Mutex<VerifierState>,
}

impl Verifier {
    pub fn new(dir: PathBuf, read_key: Box<KeyReader>) -> Self {
        Self {
            dir,
            read_key,
            state: Mutex::new(VerifierState {
                key: None,
                highest: 0,
                pin_attempted: false,
            }),
        }
    }

    /// Pin the anchored key if an anchor exists. Returns whether a key is pinned.
    pub fn pin_from_anchor(&self) -> Result<bool, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "registry verifier unavailable")?;
        self.pin(&mut state)?;
        Ok(state.key.is_some())
    }

    fn pin(&self, state: &mut VerifierState) -> Result<(), String> {
        if state.key.is_some() || state.pin_attempted {
            return Ok(());
        }
        let Some(bytes) = storage::read_at(&self.dir, ANCHOR_FILE)? else {
            return Ok(());
        };
        state.pin_attempted = true;
        let anchor = Anchor::parse(&bytes).map_err(|_| ANCHOR_UNAVAILABLE)?;
        let text = (self.read_key)(&anchor.reference()).map_err(|_| ANCHOR_UNAVAILABLE)?;
        state.key = Some(parse_public_key(&text).map_err(|_| ANCHOR_UNAVAILABLE)?);
        Ok(())
    }

    /// Confirm that an admin's derived key is the one this server pinned,
    /// pinning it from 1Password first if an anchor appeared after startup.
    pub fn check_signer(&self, signer: &RegistrySigner) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "registry verifier unavailable")?;
        self.pin(&mut state)?;
        match state.key {
            Some(key) if key == signer.verifying_key() => Ok(()),
            Some(_) => Err("the admin signing key does not match the key larp start pinned; restart larp start after a password change".into()),
            None if state.pin_attempted => Err(ANCHOR_UNAVAILABLE.into()),
            None => Err(SETUP_REQUIRED.into()),
        }
    }

    pub fn load(&self) -> Result<Registry, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "registry verifier unavailable")?;
        if self.pin(&mut state).is_err() {
            return Err(ANCHOR_UNAVAILABLE.into());
        }
        let mut previous: Option<Snapshot> = None;
        for _ in 0..8 {
            // The local high-water mark also guards restarts; read it before
            // the registry, which is always saved first.
            let floor = high_water(&self.dir).ok().flatten().unwrap_or(0);
            let registry = storage::read_at(&self.dir, REGISTRY_FILE)?;
            let signature = storage::read_at(&self.dir, SIGNATURE_FILE)?;
            match check(&mut state, floor, registry.as_deref(), signature.as_deref()) {
                Err(error)
                    if error == INVALID
                        && previous.as_ref() != Some(&(registry.clone(), signature.clone())) =>
                {
                    // A writer replaces the registry and then its signature;
                    // retry until two reads agree before declaring tampering.
                    previous = Some((registry, signature));
                    std::thread::sleep(Duration::from_millis(25));
                }
                result => return result,
            }
        }
        Err(INVALID.into())
    }
}

fn check(
    state: &mut VerifierState,
    floor: u64,
    registry: Option<&[u8]>,
    signature: Option<&[u8]>,
) -> Result<Registry, String> {
    let Some(bytes) = registry else {
        return Ok(Registry::default());
    };
    let (Some(key), Some(signature)) = (state.key, signature) else {
        let registry = Registry::from_bytes(bytes)?;
        if registry.is_empty() {
            return Ok(registry);
        }
        return Err(if state.pin_attempted && state.key.is_none() {
            ANCHOR_UNAVAILABLE
        } else {
            UNSIGNED
        }
        .into());
    };
    let counter = verify(&key, bytes, signature)?;
    if counter < state.highest.max(floor) {
        return Err(ROLLBACK.into());
    }
    let mut registry = Registry::from_bytes(bytes)?;
    state.highest = counter;
    registry.counter = counter;
    Ok(registry)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::registry::{Client, ClientIdentity};
    use std::collections::BTreeSet;
    use std::fs;

    pub(crate) const PASSWORD: &str = "correct horse battery staple";

    pub(crate) fn signer(password: &str) -> RegistrySigner {
        PendingKey::generate(password)
            .unwrap()
            .into_signer("vault1".into(), "item1".into())
            .unwrap()
    }

    fn populated() -> Registry {
        let mut registry = Registry::default();
        registry.clients.insert(
            "agent".into(),
            Client {
                process: "/bin/agent".into(),
                identity: ClientIdentity::PathOnly,
                commands: BTreeSet::new(),
                secrets: BTreeSet::new(),
                exec: BTreeSet::from(["demo".into()]),
            },
        );
        registry
    }

    fn verifier(dir: &Path, signer: &RegistrySigner) -> Verifier {
        storage::write_at(dir, ANCHOR_FILE, &signer.anchor().to_bytes().unwrap()).unwrap();
        let expected = signer.anchor().reference();
        let text = public_key_text(&signer.verifying_key());
        Verifier::new(
            dir.to_path_buf(),
            Box::new(move |reference| {
                assert_eq!(reference, expected);
                Ok(Zeroizing::new(text.clone()))
            }),
        )
    }

    #[test]
    fn signed_save_and_load_round_trip() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        let mut registry = populated();
        registry.save_at(&dir, &signer).unwrap();
        let loaded = load_for_admin(&dir, &signer).unwrap();
        assert!(loaded.clients["agent"].exec.contains("demo"));
        assert_eq!(loaded.counter, registry.counter);
        let verifier = verifier(&dir, &signer);
        assert!(verifier.pin_from_anchor().unwrap());
        let served = verifier.load().unwrap();
        assert!(served.clients.contains_key("agent"));
        // A second save advances the counter and still verifies.
        let first = registry.counter;
        registry.save_at(&dir, &signer).unwrap();
        assert!(registry.counter > first);
        assert!(verifier.load().is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tampered_registry_is_rejected() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        populated().save_at(&dir, &signer).unwrap();
        let bytes = storage::read_at(&dir, REGISTRY_FILE).unwrap().unwrap();
        let tampered = String::from_utf8(bytes)
            .unwrap()
            .replace("\"exec\":[\"demo\"]", "\"exec\":[\"demo\",\"prod\"]");
        storage::write_at(&dir, REGISTRY_FILE, tampered.as_bytes()).unwrap();
        let verifier = verifier(&dir, &signer);
        assert_eq!(verifier.load().err().unwrap(), INVALID);
        assert_eq!(rejection_code(INVALID), Some("REGISTRY_SIGNATURE_INVALID"));
        assert_eq!(load_for_admin(&dir, &signer).err().unwrap(), INVALID);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_signature_is_rejected_for_a_non_empty_registry() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        populated().save_at(&dir, &signer).unwrap();
        fs::remove_file(dir.join(SIGNATURE_FILE)).unwrap();
        let verifier = verifier(&dir, &signer);
        assert_eq!(verifier.load().err().unwrap(), UNSIGNED);
        assert_eq!(load_for_admin(&dir, &signer).err().unwrap(), UNSIGNED);
        // Without any anchor, a non-empty registry is not served either.
        fs::remove_file(dir.join(ANCHOR_FILE)).unwrap();
        let unanchored = Verifier::new(dir.clone(), Box::new(|_| panic!("no anchor to read")));
        assert!(!unanchored.pin_from_anchor().unwrap());
        assert_eq!(unanchored.load().err().unwrap(), UNSIGNED);
        // An empty unsigned registry (fresh install) is served.
        storage::write_at(
            &dir,
            REGISTRY_FILE,
            b"{\"version\":1,\"clients\":{},\"projects\":{}}",
        )
        .unwrap();
        assert!(unanchored.load().unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rollback_to_an_older_signature_is_rejected() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        let mut registry = populated();
        registry.save_at(&dir, &signer).unwrap();
        let old_registry = storage::read_at(&dir, REGISTRY_FILE).unwrap().unwrap();
        let old_signature = storage::read_at(&dir, SIGNATURE_FILE).unwrap().unwrap();
        registry.clients.get_mut("agent").unwrap().exec.clear();
        registry.save_at(&dir, &signer).unwrap();
        let verifier = verifier(&dir, &signer);
        assert!(verifier.load().unwrap().clients["agent"].exec.is_empty());
        storage::save_registry_signed_at(&dir, &old_registry, &old_signature).unwrap();
        assert_eq!(verifier.load().err().unwrap(), ROLLBACK);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn admin_load_below_the_high_water_mark_is_refused() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        let mut registry = populated();
        registry.save_at(&dir, &signer).unwrap();
        let old_registry = storage::read_at(&dir, REGISTRY_FILE).unwrap().unwrap();
        let old_signature = storage::read_at(&dir, SIGNATURE_FILE).unwrap().unwrap();
        registry.clients.get_mut("agent").unwrap().exec.clear();
        registry.save_at(&dir, &signer).unwrap();
        assert_eq!(high_water(&dir).unwrap(), Some(registry.counter));
        storage::save_registry_signed_at(&dir, &old_registry, &old_signature).unwrap();
        let error = load_for_admin(&dir, &signer).err().unwrap();
        assert!(
            error.contains("older registry may have been restored"),
            "{error}"
        );
        // A fresh server also refuses it, using the mark as its floor.
        assert_eq!(verifier(&dir, &signer).load().err().unwrap(), ROLLBACK);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_or_garbled_high_water_mark_with_a_signed_registry_is_flagged() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        populated().save_at(&dir, &signer).unwrap();
        assert!(load_for_admin(&dir, &signer).is_ok());
        fs::remove_file(dir.join(HIGH_WATER_FILE)).unwrap();
        assert_eq!(
            load_for_admin(&dir, &signer).err().unwrap(),
            HIGH_WATER_MISSING
        );
        storage::write_at(&dir, HIGH_WATER_FILE, b"not a number").unwrap();
        assert_eq!(
            load_for_admin(&dir, &signer).err().unwrap(),
            HIGH_WATER_MISSING
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signed_age_is_readable() {
        let now = now_millis();
        assert_eq!(signed_age(now), "less than a minute ago");
        assert_eq!(signed_age(now - 3 * 60_000), "3 minutes ago");
        assert_eq!(signed_age(now - 3_600_000), "1 hour ago");
        assert_eq!(signed_age(now - 2 * 86_400_000), "2 days ago");
        assert!(signed_age(now + 3_600_000).contains("future"));
    }

    #[test]
    fn wrong_password_key_is_rejected_against_the_anchor() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        let anchor = signer.anchor().clone();
        assert!(RegistrySigner::unlock(PASSWORD, anchor.clone()).is_ok());
        assert_eq!(
            RegistrySigner::unlock("wrong horse battery staple", anchor)
                .err()
                .unwrap(),
            WRONG_PASSWORD
        );
        // A key from another password cannot satisfy the pinned server key.
        let attacker = super::tests::signer("attacker chosen password");
        let mut registry = populated();
        registry.save_at(&dir, &attacker).unwrap();
        let verifier = verifier(&dir, &signer);
        assert_eq!(verifier.load().err().unwrap(), INVALID);
        assert!(verifier.check_signer(&attacker).is_err());
        assert!(verifier.check_signer(&signer).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn anchor_appearing_after_start_is_pinned_once() {
        let dir = storage::test_dir("signing");
        let signer = signer(PASSWORD);
        let text = public_key_text(&signer.verifying_key());
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&reads);
        let verifier = Verifier::new(
            dir.clone(),
            Box::new(move |_| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Zeroizing::new(text.clone()))
            }),
        );
        assert!(!verifier.pin_from_anchor().unwrap());
        assert!(verifier.load().unwrap().is_empty());
        storage::write_at(&dir, ANCHOR_FILE, &signer.anchor().to_bytes().unwrap()).unwrap();
        verifier.check_signer(&signer).unwrap();
        populated().save_at(&dir, &signer).unwrap();
        assert!(verifier.load().unwrap().clients.contains_key("agent"));
        // Replacing the anchor later does not re-read 1Password.
        let other = super::tests::signer("another long password");
        storage::write_at(&dir, ANCHOR_FILE, &other.anchor().to_bytes().unwrap()).unwrap();
        assert!(verifier.load().is_ok());
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn public_key_field_requires_the_larp_prefix() {
        let signer = signer(PASSWORD);
        let text = public_key_text(&signer.verifying_key());
        assert_eq!(parse_public_key(&text).unwrap(), signer.verifying_key());
        assert!(parse_public_key(text.trim_start_matches(KEY_PREFIX)).is_err());
        assert!(next_counter(5, None).unwrap() > 5);
        let future = now_millis() + 10_000_000;
        assert_eq!(next_counter(5, Some(future)).unwrap(), future + 1);
        assert!(next_counter(u64::MAX, None).is_err());
        assert!(next_counter(5, Some(u64::MAX)).is_err());
    }
}
