use crate::{
    cli,
    registry::Registry,
    secrets,
    signing::{self, Anchor, PendingKey, RegistrySigner},
    storage,
};
use zeroize::Zeroizing;

const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 4096;
const IDLE_SECONDS: i32 = 15 * 60;

/// An authenticated admin. It holds the registry signing key derived from
/// the password, never the password itself.
pub struct AdminSession {
    signer: RegistrySigner,
}

impl AdminSession {
    pub fn signer(&self) -> &RegistrySigner {
        &self.signer
    }
}

/// The local record of the signing key, `signing.json`, if there is one.
///
/// A password is checked by deriving the signing key from it and this
/// record's salt and comparing the public key with the recorded one
/// (`RegistrySigner::unlock`); there is no separate password verifier.
/// `signing.json` is as writable by an agent as any user file, so this
/// proves only that the password matches it. `larp start` is what checks
/// the key against 1Password.
fn local_anchor() -> Result<Option<Anchor>, String> {
    storage::load_anchor()?
        .map(|bytes| Anchor::parse(&bytes).map_err(|_| signing::ANCHOR_UNREADABLE.to_owned()))
        .transpose()
}

/// Authenticate against the local anchor for a dashboard, standalone
/// command, or registration approval. `larp admin` is the one place that
/// establishes or repairs the anchor.
pub fn authenticate_existing() -> Result<AdminSession, String> {
    let anchor = local_anchor()?
        .ok_or("admin password is not set (signing.json is missing); run 'larp admin' first")?;
    let password = read_password("Password: ")?;
    Ok(AdminSession {
        signer: RegistrySigner::unlock(&password, anchor)?,
    })
}

fn unlock_or_setup() -> Result<AdminSession, String> {
    let signer = match local_anchor()? {
        Some(anchor) => {
            let password = read_password("Password: ")?;
            let signer = RegistrySigner::unlock(&password, anchor)?;
            ensure_signed(&password, Some(signer))?
        }
        None => {
            println!("Set a LARP admin password. It will protect registry management.");
            let first = read_password("New password: ")?;
            validate_new_password(&first)?;
            let second = read_password("Confirm new password: ")?;
            if first != second {
                return Err("passwords did not match".into());
            }
            ensure_signed(&first, None)?
        }
    };
    print_registry_age(&signer);
    Ok(AdminSession { signer })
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

#[derive(Debug, PartialEq, Eq)]
enum RegistryState {
    /// No registry, or an empty one with no signing records: a fresh install.
    Empty,
    Verified,
    /// The registry or its signing records were changed or removed outside
    /// LARP. Every LARP save
    /// signs, so a non-empty registry without a valid signature is always
    /// this.
    Suspicious(Vec<String>),
}

/// Establish the 1Password anchor if there is no local one (`signer` is
/// `None`, and `password` is the new password), and sign an unverifiable
/// registry only after the administrator reviews it as possible tampering.
fn ensure_signed(password: &str, signer: Option<RegistrySigner>) -> Result<RegistrySigner, String> {
    let _writer = storage::lock_registry()?;
    let dir = storage::config_dir()?;
    let mut state = registry_state(&dir, signer.as_ref())?;
    // Without a local anchor LARP will create a new one. Look for an
    // existing one in 1Password first: deleting the local signing records
    // must not make a tampered registry look like a first-time setup.
    let vault = match signer {
        Some(_) => None,
        None => {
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
    if let RegistryState::Suspicious(reasons) = &state {
        // An absent registry can be Suspicious too (an existing anchor item);
        // only one that exists on disk is signed.
        let stored = Registry::load_unverified(&dir)?;
        let exists = stored.is_some();
        let registry = stored.unwrap_or_default();
        let mut lines =
            vec!["WARNING: LARP's registry may have been edited outside LARP.".to_owned()];
        lines.extend(reasons.iter().cloned());
        lines.push(
            "Review every entry below; anything you did not add yourself may come from an agent."
                .into(),
        );
        crate::ui::warning(&lines);
        if registry.is_empty() {
            println!("The registry is empty.");
        } else {
            println!("{}", adoption_summary(&registry));
        }
        let label = format!("To sign it anyway, type '{TAMPER_PHRASE}': ");
        if !cli::confirm_typed(&label, TAMPER_PHRASE)? {
            return Err("registry was not signed; nothing was changed".into());
        }
        if exists {
            adopted = Some(registry);
        }
    }
    let signer = match (signer, vault) {
        (Some(signer), _) => signer,
        (None, Some(vault)) => establish_anchor(password, &vault)?,
        (None, None) => return Err("no 1Password vault was chosen for the signing key".into()),
    };
    if let Some(mut registry) = adopted {
        registry.save_at(&dir, &signer)?;
        crate::ui::success("Registry signed. Restart larp start to serve it.");
    }
    Ok(signer)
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
    signer: Option<&RegistrySigner>,
) -> Result<RegistryState, String> {
    let Some(bytes) = storage::read_at(dir, storage::REGISTRY_FILE)? else {
        return Ok(RegistryState::Empty);
    };
    let signature = storage::read_at(dir, storage::SIGNATURE_FILE)?;
    let high_water = signing::high_water(dir);
    let mut reasons = Vec::new();
    match (signer, &signature) {
        (Some(signer), Some(signature)) => {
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
        (Some(_), None) => reasons.push(
            "registry.sig is missing although signing.json exists: the signature was removed."
                .into(),
        ),
        (None, Some(_)) => reasons.push(
            "registry.sig exists but signing.json, the local record of the registry signing key, is missing.".into(),
        ),
        (None, None) => {
            if !matches!(high_water, Ok(None)) {
                reasons.push(
                    "registry.counter exists but registry.sig and signing.json are missing: this registry was signed before.".into(),
                );
            } else if !Registry::from_bytes(&bytes)?.is_empty() {
                reasons.push(
                    "registry.json is not signed, but LARP signs every save: it was written outside LARP.".into(),
                );
            }
        }
    }
    Ok(if !reasons.is_empty() {
        RegistryState::Suspicious(reasons)
    } else if signature.is_some() {
        RegistryState::Verified
    } else {
        RegistryState::Empty
    })
}

/// Everything signing would vouch for, by name: an agent's edit hides in
/// counts but not in a full listing.
fn adoption_summary(registry: &Registry) -> String {
    let mut lines = vec!["Registry contents LARP would sign:".to_owned()];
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
    let current_signer = &session.signer;
    // Check against the anchor this session unlocked, not signing.json as
    // it is now on disk.
    let current = read_password("Current password: ")?;
    RegistrySigner::unlock(&current, current_signer.anchor().clone())?;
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
    storage::save_anchor(&signer.anchor().to_bytes()?)?;
    if registry_exists {
        registry.save_at(&dir, &signer)?;
    }
    session.signer = signer;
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
        adoption_summary, parse_repl_line, registry_state, validate_new_password,
        with_existing_anchor, RegistryState,
    };
    use crate::registry::{Client, ClientIdentity, Project, RegisteredCommand, Registry};
    use crate::signing::RegistrySigner;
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
        let summary = adoption_summary(&registry);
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
        anchor: Option<&crate::signing::RegistrySigner>,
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
        let state = registry_state(&dir, anchor).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        state
    }

    #[test]
    fn any_unverifiable_registry_is_tampering() {
        use storage::{HIGH_WATER_FILE, SIGNATURE_FILE};
        let signer = crate::signing::tests::signer(crate::signing::tests::PASSWORD);
        let other = crate::signing::tests::signer(crate::signing::tests::PASSWORD);
        for (files, anchor, expected) in [
            (&[][..], None, "not signed"),
            (&[SIGNATURE_FILE], None, "signing.json"),
            (
                &[SIGNATURE_FILE, HIGH_WATER_FILE],
                Some(&other),
                "does not match",
            ),
            (&[HIGH_WATER_FILE], None, "signed before"),
            (&[HIGH_WATER_FILE], Some(&signer), "registry.sig is missing"),
        ] {
            match state_in(files, anchor, &signer) {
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
        // An empty registry with its signing records deleted looks like a
        // first run until 1Password says otherwise.
        match with_existing_anchor(RegistryState::Empty, "Private", &existing) {
            RegistryState::Suspicious(reasons) => {
                assert!(reasons[0].contains("NOT a first-time setup"), "{reasons:?}");
                assert!(reasons[0].contains("old1"), "{reasons:?}");
                assert!(reasons[0].contains("'Private'"), "{reasons:?}");
            }
            other => panic!("{other:?}"),
        }
        let state = with_existing_anchor(
            RegistryState::Suspicious(vec!["earlier".into()]),
            "Private",
            &existing,
        );
        assert!(matches!(&state, RegistryState::Suspicious(reasons) if reasons.len() == 2));

        // No existing item: a genuine first run stays as it was.
        let none = found(r#"[{"id":"x","title":"Other"}]"#);
        assert_eq!(
            with_existing_anchor(RegistryState::Empty, "Private", &none),
            RegistryState::Empty
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn empty_unsigned_registry_is_a_fresh_install() {
        let dir = storage::test_dir("admin-fresh");
        assert_eq!(registry_state(&dir, None).unwrap(), RegistryState::Empty);
        storage::write_at(
            &dir,
            storage::REGISTRY_FILE,
            br#"{"version":1,"clients":{},"projects":{}}"#,
        )
        .unwrap();
        assert_eq!(registry_state(&dir, None).unwrap(), RegistryState::Empty);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signed_registry_without_high_water_mark_is_flagged() {
        let signer = crate::signing::tests::signer(crate::signing::tests::PASSWORD);
        let dir = storage::test_dir("admin-state");
        let mut registry = Registry::default();
        registry.projects.insert("demo".into(), Project::default());
        registry.save_at(&dir, &signer).unwrap();
        assert_eq!(
            registry_state(&dir, Some(&signer)).unwrap(),
            RegistryState::Verified
        );
        std::fs::remove_file(dir.join(storage::HIGH_WATER_FILE)).unwrap();
        match registry_state(&dir, Some(&signer)).unwrap() {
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
    fn the_signing_anchor_accepts_only_the_original_password() {
        let signer = crate::signing::tests::signer("correct horse battery staple");
        let anchor = signer.anchor().clone();
        let unlocked =
            RegistrySigner::unlock("correct horse battery staple", anchor.clone()).unwrap();
        assert_eq!(unlocked.verifying_key(), signer.verifying_key());
        assert_eq!(
            RegistrySigner::unlock("wrong horse battery staple", anchor)
                .err()
                .unwrap(),
            crate::signing::WRONG_PASSWORD
        );
        assert!(validate_new_password("correct horse battery staple").is_ok());
        assert!(validate_new_password("short").is_err());
    }

    /// Files exactly as `stack/12-root-owned-install` (the installed build)
    /// wrote them, generated by that code with the password below. The
    /// registry has the live installation's shape: pinned commands with
    /// `env` maps and projects with every source-tracking field.
    mod previous_release {
        pub const PASSWORD: &str = "correct horse battery staple";
        pub const REGISTRY: &str = r#"{"version":1,"clients":{"codex":{"process":"/Applications/Codex.app/Contents/Resources/codex","identity":{"kind":"signed","requirement":"identifier \"com.openai.codex\" and anchor apple generic"},"commands":[["demo","check"],["demo","deploy"]],"secrets":[],"exec":["demo"]},"tool":{"process":"/usr/local/bin/tool","identity":{"kind":"path_only"},"commands":[],"secrets":[["demo","API_TOKEN"]],"exec":[]}},"projects":{"demo":{"cwd":"/work/demo","commands":{"check":{"argv":["cargo","test"],"cwd":"/work/demo","env":{"API_TOKEN":"API_TOKEN"},"executable":"/Users/me/.cargo/bin/cargo"},"deploy":{"argv":["make","deploy","--yes"],"cwd":"/work/demo/app","env":{"API_TOKEN":"API_TOKEN","DEPLOY_KEY":"DEPLOY_KEY"},"executable":"/usr/bin/make"}},"secrets":{"API_TOKEN":"op://Project Dev/Credentials/API_TOKEN","DEPLOY_KEY":"op://Project Dev/Deploy/key"},"secret_sources":["/work/demo/.env.op","/work/demo/deploy.env.op"],"imported_secrets":["API_TOKEN","DEPLOY_KEY"],"command_sources":{"check":["/work/demo/.env.op"],"deploy":["/work/demo/.env.op","/work/demo/deploy.env.op"]}}}}"#;
        pub const SIGNATURE: &str = r#"{"version":1,"counter":1796254798351,"signature":"gmc+ty2WHDHYd0TRBJq5fRcK53s1ktupS3cjZa3MdvZTLZR3ZT8ycVtdjM3lzNJTbxOA0eeuXiSRFdFwGzsdAA=="}"#;
        pub const ANCHOR: &str = r#"{
  "version": 1,
  "vault": "abcvault1",
  "item": "xyzitem2",
  "salt": "enXMY0gMFF9X9SiQl31pBQ==",
  "public_key": "larp-ed25519:Lc5Aa7BxezOCmIkNCQn4RL6jgF/2VwqmQX8N1yWfm5w="
}"#;
        pub const PUBLIC_KEY: &str = "larp-ed25519:Lc5Aa7BxezOCmIkNCQn4RL6jgF/2VwqmQX8N1yWfm5w=";
        pub const COUNTER: &str = "1796254798351";
        pub const ADMIN_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$fs1gj4x0S++UcBcauNvUiQ$/7GUBVvi9FL6Y6ddzmAEgK6oIukMKQMGKfQyUofIBv0";
    }

    #[test]
    fn files_from_the_previous_release_load_with_the_same_password() {
        use crate::signing::{self, Anchor, Verifier};
        use previous_release as old;
        let dir = storage::test_dir("admin-compat");
        for (name, bytes) in [
            (storage::REGISTRY_FILE, old::REGISTRY),
            (storage::SIGNATURE_FILE, old::SIGNATURE),
            (storage::ANCHOR_FILE, old::ANCHOR),
            (storage::HIGH_WATER_FILE, old::COUNTER),
            ("admin.phc", old::ADMIN_PHC),
        ] {
            storage::write_at(&dir, name, bytes.as_bytes()).unwrap();
        }

        // The admin password unlocks the recorded key; admin.phc is not read.
        let anchor = Anchor::parse(old::ANCHOR.as_bytes()).unwrap();
        assert!(RegistrySigner::unlock("wrong horse battery staple", anchor.clone()).is_err());
        let signer = RegistrySigner::unlock(old::PASSWORD, anchor).unwrap();
        assert_eq!(
            registry_state(&dir, Some(&signer)).unwrap(),
            RegistryState::Verified
        );

        // The admin load verifies and round-trips byte for byte.
        let mut registry = signing::load_for_admin(&dir, &signer).unwrap();
        assert_eq!(registry.counter, old::COUNTER.parse::<u64>().unwrap());
        assert_eq!(serde_json::to_string(&registry).unwrap(), old::REGISTRY);

        // larp start, pinning the key from 1Password, serves it.
        let verifier = Verifier::new(
            dir.clone(),
            Box::new(|reference| {
                assert_eq!(reference, "op://abcvault1/xyzitem2/public_key");
                Ok(zeroize::Zeroizing::new(old::PUBLIC_KEY.to_owned()))
            }),
        );
        assert!(verifier.load().unwrap().clients.contains_key("codex"));

        // The next save rewrites identical registry bytes under a newer
        // counter, still accepted by the running server, and drops admin.phc.
        registry.save_at(&dir, &signer).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(storage::REGISTRY_FILE)).unwrap(),
            old::REGISTRY
        );
        assert!(registry.counter > old::COUNTER.parse::<u64>().unwrap());
        assert_eq!(verifier.load().unwrap().counter, registry.counter);
        assert!(!dir.join("admin.phc").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
