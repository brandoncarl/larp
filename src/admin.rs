use crate::{
    cli,
    registry::Registry,
    secrets,
    signing::{self, Anchor, PendingKey, RegistrySigner},
    storage,
};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use zeroize::{Zeroize, Zeroizing};

const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 4096;
const IDLE_SECONDS: i32 = 15 * 60;

/// An authenticated admin. It holds the registry signing key derived from
/// the password, never the password itself.
pub struct AdminSession {
    signer: Option<RegistrySigner>,
}

impl AdminSession {
    pub fn signer(&self) -> Result<&RegistrySigner, String> {
        self.signer
            .as_ref()
            .ok_or_else(|| signing::SETUP_REQUIRED.into())
    }
}

fn hasher() -> Result<Argon2<'static>, String> {
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|_| "invalid admin password hashing parameters")?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    hasher()?
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| "could not hash admin password".into())
}

fn verify(password: &str, encoded: &[u8]) -> Result<bool, String> {
    let encoded = std::str::from_utf8(encoded).map_err(|_| "invalid admin verifier")?;
    let parsed = PasswordHash::new(encoded).map_err(|_| "invalid admin verifier")?;
    Ok(hasher()?
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

fn authenticate() -> Result<Zeroizing<String>, String> {
    let Some(mut encoded) = storage::load_admin()? else {
        return Err("admin password is not set; run 'larp admin' first".into());
    };
    let password = read_password("Password: ")?;
    let valid = verify(&password, &encoded)?;
    encoded.zeroize();
    if !valid {
        return Err("incorrect admin password".into());
    }
    Ok(password)
}

/// Authenticate and derive the session's signing key from the local anchor.
/// Without a matching anchor the session can only report `SETUP_REQUIRED`;
/// `larp admin` is the one place that establishes or repairs the anchor.
pub fn authenticate_existing() -> Result<AdminSession, String> {
    let password = authenticate()?;
    let signer = match storage::load_anchor()? {
        Some(bytes) => Anchor::parse(&bytes)
            .and_then(|anchor| RegistrySigner::unlock(&password, anchor))
            .ok(),
        None => None,
    };
    Ok(AdminSession { signer })
}

fn unlock_or_setup() -> Result<AdminSession, String> {
    let fresh = storage::load_admin()?.is_none();
    let password = if fresh {
        println!("Set a LARP admin password. It will protect registry management.");
        let first = read_password("New password: ")?;
        validate_new_password(&first)?;
        let second = read_password("Confirm new password: ")?;
        if first != second {
            return Err("passwords did not match".into());
        }
        first
    } else {
        authenticate()?
    };
    let signer = ensure_signed(&password, fresh)?;
    // Save a new verifier only after any existing registry was reviewed, so
    // declining leaves the "no password over existing data" warning in place.
    if fresh {
        let mut encoded = hash_password(&password)?;
        let result = storage::save_admin(encoded.as_bytes());
        encoded.zeroize();
        result?;
    }
    print_registry_age(&signer);
    Ok(AdminSession {
        signer: Some(signer),
    })
}

/// Print when the registry was last signed, so a restored older copy is
/// visible at the start of every admin session and standalone command.
pub fn print_registry_age(signer: &RegistrySigner) {
    let Ok(dir) = storage::config_dir() else {
        return;
    };
    if let Ok(registry) = signing::load_for_admin(&dir, signer) {
        if registry.counter > 0 {
            crate::ui::note(&format!(
                "Registry last signed {}. If you changed it more recently, an older copy was restored.",
                signing::signed_age(registry.counter)
            ));
        }
    }
}

/// Phrase that confirms signing a registry that may have been tampered with.
const TAMPER_PHRASE: &str = "sign possibly tampered registry";

/// The local signing anchor (`signing.json`) as checked against the password.
enum AnchorStatus {
    Missing,
    Unusable,
    Usable(Box<RegistrySigner>),
}

#[derive(Debug, PartialEq, Eq)]
enum RegistryState {
    Absent,
    Verified,
    /// Saved by a LARP version without signing: there is no signature,
    /// signing anchor, or counter file. The only ordinary upgrade case.
    Unsigned,
    /// The registry or its signing records were changed or removed outside
    /// LARP, or a password is being set over existing data.
    Suspicious(Vec<String>),
}

/// Establish the 1Password anchor if needed and adopt an unsigned or
/// unverifiable registry only after the administrator reviews it.
fn ensure_signed(password: &str, fresh_password: bool) -> Result<RegistrySigner, String> {
    let _writer = storage::lock_registry()?;
    let dir = storage::config_dir()?;
    let anchor = match storage::read_at(&dir, storage::ANCHOR_FILE)? {
        None => AnchorStatus::Missing,
        Some(bytes) => match Anchor::parse(&bytes)
            .and_then(|anchor| RegistrySigner::unlock(password, anchor))
        {
            Ok(signer) => AnchorStatus::Usable(Box::new(signer)),
            Err(_) => AnchorStatus::Unusable,
        },
    };
    let mut state = registry_state(&dir, &anchor, fresh_password)?;
    // Without a usable local anchor LARP will create a new one. Look for an
    // existing one in 1Password first: deleting the local signing records
    // must not make a tampered registry look like a first-time setup.
    let vault = match anchor {
        AnchorStatus::Usable(_) => None,
        AnchorStatus::Unusable | AnchorStatus::Missing => {
            if matches!(anchor, AnchorStatus::Unusable) {
                crate::ui::note(
                    "The local signing anchor (signing.json) does not match this admin password.",
                );
            }
            let vault = choose_vault()?;
            crate::ui::note(&format!(
                "Checking 1Password vault '{vault}' for an existing signing key item; approve 1Password if prompted..."
            ));
            let existing = secrets::find_signing_items(&vault)?;
            state = with_existing_anchor(state, &vault, &existing);
            Some(vault)
        }
    };
    let mut adopted = None;
    if matches!(
        state,
        RegistryState::Unsigned | RegistryState::Suspicious(_)
    ) {
        // An absent registry can be Suspicious too (an existing anchor item);
        // only one that exists on disk is signed.
        let stored = Registry::load_unverified(&dir)?;
        let exists = stored.is_some();
        let registry = stored.unwrap_or_default();
        if let RegistryState::Suspicious(reasons) = &state {
            let mut lines =
                vec!["WARNING: LARP's registry may have been edited outside LARP.".to_owned()];
            lines.extend(reasons.iter().cloned());
            lines.push(
                "This is not the ordinary upgrade from an unsigned registry. Review every entry below; anything you did not add yourself may come from an agent.".into(),
            );
            crate::ui::warning(&lines);
        }
        if registry.is_empty() {
            println!("The registry is empty.");
        } else {
            println!("{}", adoption_summary(&registry, &state));
        }
        if let Some(phrase) = required_confirmation(&state, registry.is_empty()) {
            let label = if phrase == TAMPER_PHRASE {
                format!("To sign it anyway, type '{TAMPER_PHRASE}': ")
            } else {
                "Adopt and sign this registry? Type yes to continue: ".to_owned()
            };
            if !cli::confirm_typed(&label, phrase)? {
                return Err("registry was not adopted; nothing was signed".into());
            }
        }
        if exists {
            adopted = Some(registry);
        }
    }
    let signer = match (anchor, vault) {
        (AnchorStatus::Usable(signer), _) => *signer,
        (_, Some(vault)) => establish_anchor(password, &vault)?,
        (_, None) => return Err("no 1Password vault was chosen for the signing key".into()),
    };
    if let Some(mut registry) = adopted {
        registry.save_at(&dir, &signer)?;
        crate::ui::success("Registry signed. Restart larp start to serve it.");
    }
    Ok(signer)
}

/// What the administrator must type before LARP signs a registry in `state`.
fn required_confirmation(state: &RegistryState, empty: bool) -> Option<&'static str> {
    match state {
        RegistryState::Suspicious(_) => Some(TAMPER_PHRASE),
        RegistryState::Unsigned if !empty => Some("yes"),
        _ => None,
    }
}

/// An existing signing key item in 1Password means this is not a first-time
/// setup: the local records that point at it were lost or removed.
fn with_existing_anchor(state: RegistryState, vault: &str, existing: &[String]) -> RegistryState {
    if existing.is_empty() {
        return state;
    }
    let reason = format!(
        "1Password vault '{vault}' already has {} 'LARP registry signing key' item(s) ({}), but the local signing records that point at it are missing or do not match. This is NOT a first-time setup: they were lost or removed, possibly by an agent that wants a tampered registry signed.",
        existing.len(),
        existing.join(", ")
    );
    match state {
        RegistryState::Suspicious(mut reasons) => {
            reasons.push(reason);
            RegistryState::Suspicious(reasons)
        }
        _ => RegistryState::Suspicious(vec![reason]),
    }
}

fn registry_state(
    dir: &std::path::Path,
    anchor: &AnchorStatus,
    fresh_password: bool,
) -> Result<RegistryState, String> {
    let Some(bytes) = storage::read_at(dir, storage::REGISTRY_FILE)? else {
        return Ok(RegistryState::Absent);
    };
    let signature = storage::read_at(dir, storage::SIGNATURE_FILE)?;
    let high_water = signing::high_water(dir);
    let mut reasons = Vec::new();
    if fresh_password {
        reasons.push("No admin password is set (admin.phc is missing), but a registry exists. You are setting a new password over existing data.".to_owned());
    }
    match (anchor, &signature) {
        (AnchorStatus::Usable(signer), Some(signature)) => {
            match signing::verify(&signer.verifying_key(), &bytes, signature) {
                Err(_) => reasons.push(
                    "registry.json does not match registry.sig: it was changed after LARP signed it."
                        .into(),
                ),
                Ok(counter) => match high_water {
                    Ok(Some(floor)) if counter < floor => {
                        reasons.push(signing::rollback_error(counter, floor))
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => reasons.push(format!(
                        "registry.counter, LARP's record of the newest signature, is missing or unreadable. The registry is validly signed, but it may be an older copy restored to undo a change. It was signed {}.",
                        signing::signed_age(counter)
                    )),
                },
            }
        }
        (AnchorStatus::Usable(_), None) => reasons.push(
            "registry.sig is missing although signing.json exists: the signature was removed."
                .into(),
        ),
        (AnchorStatus::Unusable, _) => reasons.push(
            "signing.json, the local record of the registry signing key, is unreadable or does not match your admin password.".into(),
        ),
        (AnchorStatus::Missing, Some(_)) => reasons.push(
            "registry.sig exists but signing.json, the local record of the registry signing key, is missing.".into(),
        ),
        (AnchorStatus::Missing, None) => {
            if !matches!(high_water, Ok(None)) {
                reasons.push(
                    "registry.counter exists but registry.sig and signing.json are missing: this registry was signed before.".into(),
                );
            }
        }
    }
    Ok(if !reasons.is_empty() {
        RegistryState::Suspicious(reasons)
    } else if signature.is_some() {
        RegistryState::Verified
    } else {
        RegistryState::Unsigned
    })
}

/// Everything signing would vouch for, by name: an agent's edit hides in
/// counts but not in a full listing.
fn adoption_summary(registry: &Registry, state: &RegistryState) -> String {
    let mut lines = vec![match state {
        RegistryState::Unsigned => {
            "The registry is not signed yet. Review it before LARP signs and serves it.".to_owned()
        }
        _ => "Registry contents LARP would sign:".to_owned(),
    }];
    let join = |items: Vec<String>| {
        if items.is_empty() {
            "none".to_owned()
        } else {
            items.join(", ")
        }
    };
    lines.push(format!("Projects: {}", registry.projects.len()));
    for (project_name, project) in &registry.projects {
        lines.push(format!(
            "  project {project_name} (exec cwd {})",
            project.cwd
        ));
        // Granted commands run with their bound secrets, so a changed argv,
        // executable, or cwd matters as much as a changed grant.
        for (name, command) in &project.commands {
            lines.push(format!(
                "    command {name}: {} [{}] in {}",
                shlex::try_join(command.argv.iter().map(String::as_str)).unwrap_or_default(),
                command.executable.as_deref().unwrap_or("UNPINNED"),
                command.cwd
            ));
            lines.push(format!(
                "      env: {}",
                join(
                    command
                        .env
                        .iter()
                        .map(|(variable, secret)| format!("{variable}={secret}"))
                        .collect()
                )
            ));
            if let Some(sources) = project.command_sources.get(name) {
                lines.push(format!(
                    "      refreshed from: {}",
                    join(sources.iter().cloned().collect())
                ));
            }
        }
        for (name, reference) in &project.secrets {
            lines.push(format!("    secret {name} = {reference}"));
        }
        if !project.secret_sources.is_empty() {
            lines.push(format!(
                "    secrets refreshed from: {}",
                join(project.secret_sources.iter().cloned().collect())
            ));
        }
    }
    lines.push(format!("Clients: {}", registry.clients.len()));
    for (name, client) in &registry.clients {
        lines.push(format!(
            "  {name} ({}) {}",
            client.identity.label(),
            client.process
        ));
        if let crate::registry::ClientIdentity::Signed { requirement } = &client.identity {
            lines.push(format!("    signing requirement: {requirement}"));
        }
        let grants = |set: &std::collections::BTreeSet<(String, String)>| {
            join(
                set.iter()
                    .map(|(project, name)| format!("{project}/{name}"))
                    .collect(),
            )
        };
        lines.push(format!("    command grants: {}", grants(&client.commands)));
        lines.push(format!("    secret grants: {}", grants(&client.secrets)));
        lines.push(format!(
            "    exec grants (arbitrary commands): {}",
            join(client.exec.iter().cloned().collect())
        ));
    }
    lines.join("\n")
}

/// Ask which vault holds (or will hold) the signing key item.
fn choose_vault() -> Result<String, String> {
    crate::ui::note("LARP signs its registry with a key derived from your admin password.");
    crate::ui::note("Its public key is stored in 1Password so larp start can verify changes.");
    let vault = cli::prompt("1Password vault for the LARP signing key: ")?;
    if vault.is_empty() || vault.len() > 256 || vault.chars().any(char::is_control) {
        return Err("enter the name of an existing 1Password vault".into());
    }
    Ok(vault)
}

/// Create the 1Password item holding the public key, then record the
/// reference locally. The item is the trust anchor `larp start` reads.
fn establish_anchor(password: &str, vault: &str) -> Result<RegistrySigner, String> {
    crate::ui::warning(&[
        "LARP is creating a NEW registry trust anchor: a new 'LARP registry signing key' item in 1Password.".into(),
        "If such an item already exists in another vault, this is NOT a first-time setup:".into(),
        "the local signing records were lost or removed, possibly by an agent. Stop (Ctrl+C) unless you expected this.".into(),
        "After setup, delete any older 'LARP registry signing key' item.".into(),
    ]);
    let pending = PendingKey::generate(password)?;
    crate::ui::note("Creating the signing key item; approve 1Password if prompted...");
    let (vault_id, item_id) = secrets::create_signing_item(vault, &pending.public_key_text())?;
    let signer = pending.into_signer(vault_id, item_id)?;
    storage::save_anchor(&signer.anchor().to_bytes()?)?;
    crate::ui::success("Saved the registry signing key in 1Password.");
    Ok(signer)
}

fn validate_new_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "admin password must be at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err("admin password is too long".into());
    }
    Ok(())
}

fn change_password(session: &mut AdminSession) -> Result<(), String> {
    let current_signer = session.signer()?;
    let Some(mut encoded) = storage::load_admin()? else {
        return Err("admin password is not set".into());
    };
    let current = read_password("Current password: ")?;
    let valid = verify(&current, &encoded)?;
    encoded.zeroize();
    if !valid {
        return Err("incorrect admin password".into());
    }
    let first = read_password("New password: ")?;
    validate_new_password(&first)?;
    let second = read_password("Confirm new password: ")?;
    if first != second {
        return Err("passwords did not match".into());
    }
    let _writer = storage::lock_registry()?;
    let dir = storage::config_dir()?;
    let mut registry = signing::load_for_admin(&dir, current_signer)?;
    let registry_exists = storage::read_at(&dir, storage::REGISTRY_FILE)?.is_some();
    let anchor = current_signer.anchor().clone();
    let pending = PendingKey::generate(&first)?;
    crate::ui::note("Updating the signing key in 1Password; approve 1Password if prompted...");
    secrets::update_signing_item(&anchor.vault, &anchor.item, &pending.public_key_text())?;
    let signer = pending.into_signer(anchor.vault, anchor.item)?;
    let mut replacement = hash_password(&first)?;
    let result = storage::save_admin(replacement.as_bytes());
    replacement.zeroize();
    result?;
    storage::save_anchor(&signer.anchor().to_bytes()?)?;
    if registry_exists {
        registry.save_at(&dir, &signer)?;
    }
    session.signer = Some(signer);
    println!("Admin password changed. Restart larp start so it pins the new signing key.");
    Ok(())
}

fn read_password(label: &str) -> Result<Zeroizing<String>, String> {
    let password = Zeroizing::new(
        rpassword::prompt_password(label)
            .map_err(|_| "admin password requires an interactive terminal")?,
    );
    if password.len() > MAX_PASSWORD_BYTES {
        return Err("admin password is too long".into());
    }
    Ok(password)
}

pub fn repl() -> Result<(), String> {
    if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
        return Err("admin REPL requires an interactive terminal".into());
    }
    let mut session = unlock_or_setup()?;
    crate::ui::success("Admin unlocked");
    crate::ui::note("Type help for commands. Type exit when done.");
    let mut editor = crate::line_editor::Editor::new(libc::STDIN_FILENO, libc::STDOUT_FILENO)?;
    loop {
        let line = match editor.read_line(IDLE_SECONDS * 1000)? {
            crate::line_editor::ReadLine::Line(line) => line,
            crate::line_editor::ReadLine::End => return Ok(()),
            crate::line_editor::ReadLine::Interrupted => continue,
            crate::line_editor::ReadLine::TimedOut => {
                crate::ui::note("Session locked after inactivity.");
                return Ok(());
            }
        };
        let words = match parse_repl_line(&line) {
            Ok(words) => words,
            Err(message) => {
                crate::ui::error(&message);
                continue;
            }
        };
        if words.is_empty() {
            continue;
        }
        let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
        match crate::help::maybe_print(&word_refs, crate::help::Context::Admin) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(message) => {
                crate::ui::error(&message);
                continue;
            }
        }
        match word_refs.as_slice() {
            ["exit"] => return Ok(()),
            ["password", "change"] => {
                if let Err(message) = change_password(&mut session) {
                    crate::ui::error(&message);
                }
            }
            ["?"] => crate::help::print(None, crate::help::Context::Admin)?,
            ["?", topic] => crate::help::print(Some(topic), crate::help::Context::Admin)?,
            ["admin"] => crate::ui::note("Already in admin. Type help or list."),
            ["start" | "mcp" | "auth" | "dash", ..] => {
                crate::ui::error("Run this outside admin. Type help for available commands.")
            }
            _ => {
                if let Err(message) = cli::run(&words, &session) {
                    crate::ui::error(&message);
                }
            }
        }
    }
}

fn parse_repl_line(line: &str) -> Result<Vec<String>, String> {
    let mut words = shlex::split(line).ok_or("invalid command quoting")?;
    if words.first().is_some_and(|word| word == "larp") {
        words.remove(0);
        if words.is_empty() {
            words.push("help".into());
        }
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::{
        adoption_summary, hash_password, parse_repl_line, registry_state, required_confirmation,
        validate_new_password, verify, with_existing_anchor, AnchorStatus, RegistryState,
        TAMPER_PHRASE,
    };
    use crate::registry::{Client, ClientIdentity, Project, RegisteredCommand, Registry};
    use crate::storage;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn adoption_summary_lists_every_reference_binding_and_grant_by_name() {
        let mut registry = Registry::default();
        let mut project = Project {
            cwd: "/work/demo".into(),
            ..Project::default()
        };
        project
            .secrets
            .insert("DEPLOY_TOKEN".into(), "op://Vault/Deploy/token".into());
        project
            .secrets
            .insert("READ_KEY".into(), "op://Vault/Read/key".into());
        project.commands.insert(
            "deploy".into(),
            RegisteredCommand {
                argv: vec!["make".into(), "deploy".into()],
                cwd: "/work/demo/app".into(),
                env: BTreeMap::from([("DEPLOY_TOKEN".into(), "DEPLOY_TOKEN".into())]),
                executable: Some("/usr/bin/make".into()),
            },
        );
        registry.projects.insert("demo".into(), project);
        registry.clients.insert(
            "agent".into(),
            Client {
                process: "/bin/agent".into(),
                identity: ClientIdentity::Signed {
                    requirement: "identifier \"com.example.agent\"".into(),
                },
                commands: BTreeSet::from([("demo".into(), "deploy".into())]),
                secrets: BTreeSet::from([("demo".into(), "READ_KEY".into())]),
                exec: BTreeSet::from(["demo".into(), "prod".into()]),
            },
        );
        let summary = adoption_summary(&registry, &RegistryState::Suspicious(vec![]));
        for expected in [
            "project demo (exec cwd /work/demo)",
            "command deploy: make deploy [/usr/bin/make] in /work/demo/app",
            "env: DEPLOY_TOKEN=DEPLOY_TOKEN",
            "secret DEPLOY_TOKEN = op://Vault/Deploy/token",
            "secret READ_KEY = op://Vault/Read/key",
            "agent (signed) /bin/agent",
            "signing requirement: identifier \"com.example.agent\"",
            "command grants: demo/deploy",
            "secret grants: demo/READ_KEY",
            "exec grants (arbitrary commands): demo, prod",
        ] {
            assert!(summary.contains(expected), "{expected}\n{summary}");
        }
    }

    fn state_in(
        files: &[&str],
        anchor: &AnchorStatus,
        fresh: bool,
        signer: &crate::signing::RegistrySigner,
    ) -> RegistryState {
        let dir = storage::test_dir("admin-state");
        let mut registry = Registry::default();
        registry.projects.insert("demo".into(), Project::default());
        registry.save_at(&dir, signer).unwrap();
        for name in [
            storage::SIGNATURE_FILE,
            storage::ANCHOR_FILE,
            storage::HIGH_WATER_FILE,
        ] {
            if !files.contains(&name) {
                let _ = std::fs::remove_file(dir.join(name));
            }
        }
        let state = registry_state(&dir, anchor, fresh).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        state
    }

    #[test]
    fn signature_without_anchor_is_tampering_not_an_upgrade() {
        use storage::{HIGH_WATER_FILE, SIGNATURE_FILE};
        let signer = crate::signing::tests::signer(crate::signing::tests::PASSWORD);
        let usable = AnchorStatus::Usable(Box::new(crate::signing::tests::signer(
            crate::signing::tests::PASSWORD,
        )));
        // Only a registry with no trace of signing is the ordinary upgrade.
        assert_eq!(
            state_in(&[], &AnchorStatus::Missing, false, &signer),
            RegistryState::Unsigned
        );
        for (files, anchor, fresh, expected) in [
            (
                &[SIGNATURE_FILE][..],
                &AnchorStatus::Missing,
                false,
                "signing.json",
            ),
            (
                &[SIGNATURE_FILE, HIGH_WATER_FILE],
                &AnchorStatus::Unusable,
                false,
                "signing.json",
            ),
            (
                &[HIGH_WATER_FILE],
                &AnchorStatus::Missing,
                false,
                "signed before",
            ),
            (
                &[HIGH_WATER_FILE],
                &usable,
                false,
                "registry.sig is missing",
            ),
            (&[], &AnchorStatus::Missing, true, "admin.phc is missing"),
        ] {
            match state_in(files, anchor, fresh, &signer) {
                RegistryState::Suspicious(reasons) => assert!(
                    reasons.iter().any(|reason| reason.contains(expected)),
                    "{expected}: {reasons:?}"
                ),
                other => panic!("{files:?} gave {other:?}"),
            }
        }
    }

    #[test]
    fn existing_anchor_item_turns_setup_into_the_tampering_path() {
        let dir = storage::test_dir("admin-anchor");
        let found = |stdout: &str| {
            let op = crate::secrets::tests::fake_op(&dir, stdout, 0);
            crate::secrets::find_signing_items_with(&crate::secrets::OpCli::stub(&op), "Private")
                .unwrap()
        };
        let existing = found(
            r#"[{"id":"old1","title":"LARP registry signing key"},{"id":"x","title":"Other"}]"#,
        );
        // A tampered registry with its signing records deleted looks like an
        // ordinary upgrade, or a first run, until 1Password says otherwise.
        for state in [RegistryState::Unsigned, RegistryState::Absent] {
            let state = with_existing_anchor(state, "Private", &existing);
            match &state {
                RegistryState::Suspicious(reasons) => {
                    assert!(reasons[0].contains("NOT a first-time setup"), "{reasons:?}");
                    assert!(reasons[0].contains("old1"), "{reasons:?}");
                    assert!(reasons[0].contains("'Private'"), "{reasons:?}");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(required_confirmation(&state, true), Some(TAMPER_PHRASE));
            assert_eq!(required_confirmation(&state, false), Some(TAMPER_PHRASE));
        }
        let state = with_existing_anchor(
            RegistryState::Suspicious(vec!["earlier".into()]),
            "Private",
            &existing,
        );
        assert!(matches!(&state, RegistryState::Suspicious(reasons) if reasons.len() == 2));

        // No existing item: a genuine first run or upgrade stays as it was.
        let none = found(r#"[{"id":"x","title":"Other"}]"#);
        assert_eq!(
            with_existing_anchor(RegistryState::Unsigned, "Private", &none),
            RegistryState::Unsigned
        );
        assert_eq!(
            required_confirmation(&RegistryState::Unsigned, false),
            Some("yes")
        );
        assert_eq!(required_confirmation(&RegistryState::Unsigned, true), None);
        assert_eq!(required_confirmation(&RegistryState::Absent, true), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signed_registry_without_high_water_mark_is_flagged() {
        let anchor = AnchorStatus::Usable(Box::new(crate::signing::tests::signer(
            crate::signing::tests::PASSWORD,
        )));
        let AnchorStatus::Usable(signer) = &anchor else {
            unreachable!()
        };
        let dir = storage::test_dir("admin-state");
        let mut registry = Registry::default();
        registry.projects.insert("demo".into(), Project::default());
        registry.save_at(&dir, signer).unwrap();
        assert_eq!(
            registry_state(&dir, &anchor, false).unwrap(),
            RegistryState::Verified
        );
        std::fs::remove_file(dir.join(storage::HIGH_WATER_FILE)).unwrap();
        match registry_state(&dir, &anchor, false).unwrap() {
            RegistryState::Suspicious(reasons) => {
                assert!(reasons[0].contains("registry.counter"), "{reasons:?}")
            }
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn accepts_pasted_cli_commands_and_plain_repl_commands() {
        assert_eq!(
            parse_repl_line("larp client list").unwrap(),
            ["client", "list"]
        );
        assert_eq!(parse_repl_line("client list").unwrap(), ["client", "list"]);
        assert_eq!(
            parse_repl_line("larp command add demo check \"cargo test\"").unwrap(),
            ["command", "add", "demo", "check", "cargo test"]
        );
        assert!(parse_repl_line("larp command add '").is_err());
    }

    #[test]
    fn verifier_accepts_only_the_original_password() {
        let encoded = hash_password("correct horse battery staple").unwrap();
        assert!(verify("correct horse battery staple", encoded.as_bytes()).unwrap());
        assert!(!verify("wrong horse battery staple", encoded.as_bytes()).unwrap());
        assert!(validate_new_password("correct horse battery staple").is_ok());
        assert!(validate_new_password("short").is_err());
    }

    #[test]
    fn changed_password_replaces_the_old_verifier() {
        let old = hash_password("original long password").unwrap();
        let new = hash_password("replacement long password").unwrap();
        assert!(verify("original long password", old.as_bytes()).unwrap());
        assert!(!verify("original long password", new.as_bytes()).unwrap());
        assert!(verify("replacement long password", new.as_bytes()).unwrap());
    }
}
