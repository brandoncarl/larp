use crate::signing::{self, RegistrySigner};
use crate::storage;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use zeroize::Zeroize;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default = "version_one")]
    version: u32,
    pub clients: BTreeMap<String, Client>,
    pub projects: BTreeMap<String, Project>,
    /// Signature counter of the file this was loaded from; not serialized.
    #[serde(skip)]
    pub(crate) counter: u64,
}

fn version_one() -> u32 {
    1
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            version: 1,
            clients: BTreeMap::new(),
            projects: BTreeMap::new(),
            counter: 0,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub process: String,
    pub identity: ClientIdentity,
    pub commands: BTreeSet<(String, String)>,
    pub secrets: BTreeSet<(String, String)>,
    #[serde(default)]
    pub exec: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientIdentity {
    Signed { requirement: String },
    PathOnly,
}

impl ClientIdentity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Signed { .. } => "signed",
            Self::PathOnly => "path-only",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    #[serde(default)]
    pub cwd: String,
    pub commands: BTreeMap<String, RegisteredCommand>,
    pub secrets: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub secret_sources: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub imported_secrets: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub command_sources: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredCommand {
    pub argv: Vec<String>,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Absolute executable path resolved at `command add`/`update`, as found
    /// on PATH (not canonicalized). Runs use it without searching.
    pub executable: String,
}

impl Registry {
    /// Remove a secret and every dependency on it within its project.
    pub fn remove_secret(&mut self, project: &str, name: &str) -> Result<Vec<String>, String> {
        let item = self
            .projects
            .get_mut(project)
            .ok_or("project does not exist")?;
        if item.secrets.remove(name).is_none() {
            return Err("secret does not exist".into());
        }
        item.imported_secrets.remove(name);
        let mut affected = Vec::new();
        for (command_name, command) in &mut item.commands {
            let before = command.env.len();
            command.env.retain(|_, secret| secret != name);
            if command.env.len() != before {
                affected.push(command_name.clone());
            }
        }
        for client in self.clients.values_mut() {
            client
                .secrets
                .remove(&(project.to_owned(), name.to_owned()));
        }
        Ok(affected)
    }

    pub fn rename_project(&mut self, old: &str, new: &str) -> Result<(), String> {
        name(new)?;
        if !self.projects.contains_key(old) {
            return Err("project does not exist".into());
        }
        if self.projects.contains_key(new) {
            return Err("project name is already in use".into());
        }
        let project = self.projects.remove(old).expect("project checked above");
        self.projects.insert(new.to_owned(), project);
        for client in self.clients.values_mut() {
            rename_grants(&mut client.commands, old, new);
            rename_grants(&mut client.secrets, old, new);
            if client.exec.remove(old) {
                client.exec.insert(new.to_owned());
            }
        }
        Ok(())
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let registry: Self = serde_json::from_slice(bytes).map_err(|error| {
            if let Some(message) = older_shape(bytes) {
                return message;
            }
            // Name an unknown field, such as one written by an unreleased
            // build, instead of ignoring it or reporting a bare parse error.
            match unknown_field(&error.to_string()) {
                Some(field) => format!("invalid LARP registry: unsupported field `{field}`"),
                None => "invalid LARP registry".to_string(),
            }
        })?;
        if registry.version != 1 {
            return Err("unsupported LARP registry version".into());
        }
        registry.check_bindings()?;
        Ok(registry)
    }

    /// `command env` always records the files it bound from; bindings
    /// without them were saved by an older LARP and refresh cannot manage
    /// them. Checked on load and before every save.
    fn check_bindings(&self) -> Result<(), String> {
        for (project_name, project) in &self.projects {
            for (name, command) in &project.commands {
                if !command.env.is_empty() && !project.command_sources.contains_key(name) {
                    return Err(format!(
                        "invalid LARP registry: command {project_name}/{name} has secret bindings saved by an older LARP without their reference files. Remove its \"env\" from registry.json, then run 'command env {project_name} {name} <file> ...' in larp admin, which will ask you to review and re-sign the registry"
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty() && self.projects.is_empty()
    }

    /// Load for editing, verified with the admin session's derived key.
    pub fn load(signer: &RegistrySigner) -> Result<Self, String> {
        signing::load_for_admin(&storage::config_dir()?, signer)
    }

    /// Load without verification, only to show an administrator what an
    /// unverifiable registry contains before signing it.
    pub fn load_unverified(dir: &Path) -> Result<Option<Self>, String> {
        let Some(mut bytes) = storage::read_at(dir, storage::REGISTRY_FILE)? else {
            return Ok(None);
        };
        let result = Self::from_bytes(&bytes);
        bytes.zeroize();
        result.map(Some)
    }

    pub fn save(&mut self, signer: &RegistrySigner) -> Result<(), String> {
        self.save_at(&storage::config_dir()?, signer)
    }

    /// Sign and write the registry with its detached signature. Callers hold
    /// the registry lock.
    pub fn save_at(&mut self, dir: &Path, signer: &RegistrySigner) -> Result<(), String> {
        self.check_bindings()?;
        let counter = signing::next_counter(self.counter, signing::high_water(dir)?)?;
        let mut bytes = serde_json::to_vec(self).map_err(|_| "could not encode LARP registry")?;
        let result = signer
            .sign(counter, &bytes)
            .and_then(|signature| storage::save_registry_signed_at(dir, &bytes, &signature));
        bytes.zeroize();
        result?;
        signing::record_high_water(dir, counter)?;
        self.counter = counter;
        Ok(())
    }

    pub fn client_for_process(&self, path: &str) -> Option<(&str, &Client)> {
        let mut matches = self
            .clients
            .iter()
            .filter(|(_, client)| process_matches(&client.process, path));
        let (name, client) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some((name.as_str(), client))
    }
}

/// Only `*` is special; it never consumes a path separator.
pub(crate) fn process_matches(pattern: &str, path: &str) -> bool {
    let pattern: Vec<_> = pattern.split('/').collect();
    let path: Vec<_> = path.split('/').collect();
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(path)
            .all(|(pattern, value)| component_matches(pattern, value))
}

pub(crate) fn component_matches(pattern: &str, value: &str) -> bool {
    let (pattern, value) = (pattern.as_bytes(), value.as_bytes());
    let (mut p, mut v, mut star, mut retry) = (0, 0, None, 0);
    while v < value.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = v;
        } else if p < pattern.len() && pattern[p] == value[v] {
            p += 1;
            v += 1;
        } else if let Some(index) = star {
            retry += 1;
            v = retry;
            p = index + 1;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn rename_grants(grants: &mut BTreeSet<(String, String)>, old: &str, new: &str) {
    *grants = std::mem::take(grants)
        .into_iter()
        .map(|(project, name)| {
            (
                if project == old {
                    new.to_owned()
                } else {
                    project
                },
                name,
            )
        })
        .collect();
}

pub fn name(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        Err("name must be 1–64 ASCII letters, digits, underscores, or hyphens".into())
    } else {
        Ok(())
    }
}

pub fn absolute_path(value: &str) -> Result<(), String> {
    if !Path::new(value).is_absolute() || value.contains('\0') {
        Err("path must be absolute".into())
    } else {
        Ok(())
    }
}

/// Name the first entry saved in a shape only older LARP versions wrote,
/// so a registry this version cannot load says what to fix.
fn older_shape(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let clients = value.get("clients").and_then(|clients| clients.as_object());
    for (client_name, client) in clients.into_iter().flatten() {
        if client.get("identity").is_none() {
            return Some(format!(
                "invalid LARP registry: client {client_name} was saved by an older LARP without an identity. Remove it from registry.json and register it again with 'client add {client_name} <path>' in larp admin, which will ask you to review and re-sign the registry"
            ));
        }
    }
    for (project_name, project) in value.get("projects")?.as_object()? {
        if project.get("env").is_some() {
            return Some(format!(
                "invalid LARP registry: project {project_name} has project-level environment bindings saved by an older LARP. Remove its \"env\" from registry.json and bind secrets per command with 'command env' in larp admin, which will ask you to review and re-sign the registry"
            ));
        }
        for (name, command) in project.get("commands")?.as_object()? {
            if command.get("executable").is_none() {
                return Some(format!(
                    "invalid LARP registry: command {project_name}/{name} was saved by an older LARP without a pinned executable, which this version no longer runs. Remove it from registry.json and register it again with 'command add {project_name} {name} ...' in larp admin, which will ask you to review and re-sign the registry"
                ));
            }
        }
    }
    None
}

fn unknown_field(message: &str) -> Option<&str> {
    let field = message.strip_prefix("unknown field `")?.split('`').next()?;
    (!field.is_empty()
        && field.len() <= 64
        && field.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    .then_some(field)
}

pub fn env_name(value: &str) -> Result<(), String> {
    let mut chars = value.chars();
    if !matches!(chars.next(), Some('A'..='Z' | '_'))
        || !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        Err("environment variable name must use A-Z, 0-9, and underscores".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Client, ClientIdentity, Project, RegisteredCommand, Registry};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn client_wildcards_are_confined_to_components() {
        let pattern = "/releases/*/bin/codex";
        assert!(super::process_matches(
            pattern,
            "/releases/0.159.2-arm64/bin/codex"
        ));
        assert!(super::process_matches(
            pattern,
            "/releases/backup/bin/codex"
        ));
        assert!(!super::process_matches(
            pattern,
            "/releases/other/version/bin/codex"
        ));
        assert!(!super::process_matches(
            pattern,
            "/releases/version/bin/other"
        ));
        assert!(super::process_matches(
            "/releases/*-arm64/bin/codex",
            "/releases/1.0-arm64/bin/codex"
        ));
        assert!(!super::process_matches(
            "/releases/*-arm64/bin/codex",
            "/releases/1.0-intel/bin/codex"
        ));
        assert!(super::component_matches("a*b*c", "axybzc"));
        assert!(!super::component_matches("a*b*c", "axybz"));
    }

    #[test]
    fn ambiguous_client_paths_are_not_authorized() {
        let mut registry = Registry::default();
        for (name, process) in [
            ("wide", "/releases/*/bin/codex"),
            ("narrow", "/releases/1.0/bin/codex"),
        ] {
            registry.clients.insert(
                name.into(),
                Client {
                    process: process.into(),
                    identity: ClientIdentity::PathOnly,
                    commands: BTreeSet::new(),
                    secrets: BTreeSet::new(),
                    exec: BTreeSet::new(),
                },
            );
        }
        assert!(registry
            .client_for_process("/releases/1.0/bin/codex")
            .is_none());
        assert_eq!(
            registry
                .client_for_process("/releases/2.0/bin/codex")
                .unwrap()
                .0,
            "wide"
        );
    }

    #[test]
    fn registry_with_secret_mode_or_minter_fields_fails_to_load() {
        let base = r#"{"cwd":"/tmp","commands":{},"secrets":{"TOKEN":"op://Vault/Item/Field"}"#;
        let plain = format!(r#"{{"version":1,"clients":{{}},"projects":{{"demo":{base}}}}}}}"#);
        assert!(Registry::from_bytes(plain.as_bytes()).is_ok());
        for (field, value) in [
            ("secret_modes", r#"{"TOKEN":{"kind":"plaintext"}}"#),
            ("minters", "{}"),
            ("command_minters", "{}"),
        ] {
            let saved = format!(
                r#"{{"version":1,"clients":{{}},"projects":{{"demo":{base},"{field}":{value}}}}}}}"#
            );
            assert_eq!(
                Registry::from_bytes(saved.as_bytes()).err().unwrap(),
                format!("invalid LARP registry: unsupported field `{field}`")
            );
        }
        assert_eq!(
            Registry::from_bytes(br#"{"version":1,"projects":"#)
                .err()
                .unwrap(),
            "invalid LARP registry"
        );
    }

    #[test]
    fn client_without_identity_fails_to_load_by_name() {
        let old = r#"{"version":1,"clients":{"tool":{"process":"/usr/local/bin/tool","commands":[],"secrets":[]}},"projects":{}}"#;
        let error = Registry::from_bytes(old.as_bytes()).err().unwrap();
        assert!(error.contains("client tool"), "{error}");
        assert!(error.contains("without an identity"), "{error}");
        let current = old.replace(
            r#""commands""#,
            r#""identity":{"kind":"path_only"},"commands""#,
        );
        let registry = Registry::from_bytes(current.as_bytes()).unwrap();
        assert!(registry.clients["tool"].identity == ClientIdentity::PathOnly);
    }

    #[test]
    fn command_without_pinned_executable_fails_to_load_by_name() {
        let old = r#"{"version":1,"clients":{},"projects":{"demo":{"cwd":"/tmp","commands":{"check":{"argv":["pwd"],"cwd":"/tmp","executable":"/bin/pwd"},"build":{"argv":["make"],"cwd":"/tmp"}},"secrets":{}}}}"#;
        let error = Registry::from_bytes(old.as_bytes()).err().unwrap();
        assert!(error.contains("command demo/build"), "{error}");
        assert!(error.contains("command add demo build"), "{error}");
    }

    #[test]
    fn older_environment_bindings_fail_to_load_by_name() {
        let project_env = r#"{"version":1,"clients":{},"projects":{"demo":{"cwd":"/tmp","commands":{},"secrets":{"token":"op://Vault/Item/Field"},"env":{"TOKEN":{"secret":"token","optional":false}}}}}"#;
        let error = Registry::from_bytes(project_env.as_bytes()).err().unwrap();
        assert!(error.contains("project demo has project-level"), "{error}");

        let command =
            r#"{"argv":["pwd"],"cwd":"/tmp","env":{"TOKEN":"token"},"executable":"/bin/pwd"}"#;
        let sourceless = format!(
            r#"{{"version":1,"clients":{{}},"projects":{{"demo":{{"cwd":"/tmp","commands":{{"check":{command}}},"secrets":{{"token":"op://Vault/Item/Field"}}}}}}}}"#
        );
        let error = Registry::from_bytes(sourceless.as_bytes()).err().unwrap();
        assert!(error.contains("command demo/check"), "{error}");
        assert!(error.contains("command env demo check"), "{error}");

        let sourced = format!(
            r#"{{"version":1,"clients":{{}},"projects":{{"demo":{{"cwd":"/tmp","commands":{{"check":{command}}},"secrets":{{"token":"op://Vault/Item/Field"}},"secret_sources":["/tmp/.env.op"],"imported_secrets":["token"],"command_sources":{{"check":["/tmp/.env.op"]}}}}}}}}"#
        );
        let registry = Registry::from_bytes(sourced.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&registry).unwrap(), sourced);
    }

    #[test]
    fn removing_secret_cleans_bindings_and_grants_only_in_its_project() {
        let mut registry = Registry::default();
        let make_project = || {
            let mut project = Project::default();
            project
                .secrets
                .insert("token".into(), "op://vault/item/field".into());
            project
                .secrets
                .insert("keep".into(), "op://vault/item/other".into());
            for name in ["deploy", "plan"] {
                project.commands.insert(
                    name.into(),
                    RegisteredCommand {
                        argv: vec!["/bin/true".into()],
                        cwd: "/tmp".into(),
                        env: BTreeMap::from([
                            ("ALIAS".into(), "token".into()),
                            ("TOKEN".into(), "token".into()),
                            ("KEEP".into(), "keep".into()),
                        ]),
                        executable: "/bin/true".into(),
                    },
                );
            }
            project
        };
        registry.projects.insert("demo".into(), make_project());
        registry.projects.insert("other".into(), make_project());
        registry.clients.insert(
            "agent".into(),
            Client {
                process: "/bin/true".into(),
                identity: ClientIdentity::PathOnly,
                commands: BTreeSet::from([("demo".into(), "deploy".into())]),
                secrets: BTreeSet::from([
                    ("demo".into(), "token".into()),
                    ("demo".into(), "keep".into()),
                    ("other".into(), "token".into()),
                ]),
                exec: BTreeSet::from(["demo".into()]),
            },
        );
        let other = serde_json::to_value(&registry.projects["other"]).unwrap();
        assert_eq!(
            registry.remove_secret("demo", "token").unwrap(),
            vec!["deploy", "plan"]
        );
        let project = &registry.projects["demo"];
        assert!(!project.secrets.contains_key("token"));
        assert!(project.secrets.contains_key("keep"));
        for command in project.commands.values() {
            assert_eq!(
                command.env,
                BTreeMap::from([("KEEP".into(), "keep".into())])
            );
            assert_eq!(command.argv, vec!["/bin/true"]);
            assert_eq!(command.cwd, "/tmp");
        }
        assert_eq!(
            serde_json::to_value(&registry.projects["other"]).unwrap(),
            other
        );
        let client = &registry.clients["agent"];
        assert_eq!(
            client.secrets,
            BTreeSet::from([
                ("demo".into(), "keep".into()),
                ("other".into(), "token".into())
            ])
        );
        assert!(client.commands.contains(&("demo".into(), "deploy".into())));
        assert!(client.exec.contains("demo"));
        let before = serde_json::to_value(&registry).unwrap();
        assert!(registry.remove_secret("demo", "missing").is_err());
        assert!(registry.remove_secret("missing", "keep").is_err());
        assert_eq!(serde_json::to_value(&registry).unwrap(), before);
    }

    #[test]
    fn rename_project_moves_commands_secrets_and_client_grants() {
        let mut registry = Registry::default();
        let mut project = Project {
            cwd: "/tmp/example".into(),
            ..Project::default()
        };
        project.commands.insert(
            "check".into(),
            RegisteredCommand {
                argv: vec!["/bin/echo".into(), "ok".into()],
                cwd: "/tmp/example".into(),
                env: Default::default(),
                executable: "/bin/echo".into(),
            },
        );
        project
            .secrets
            .insert("token".into(), "op://vault/item/field".into());
        registry.projects.insert("old".into(), project);
        registry.projects.insert("other".into(), Project::default());
        registry.clients.insert(
            "agent".into(),
            Client {
                process: "/bin/true".into(),
                identity: ClientIdentity::PathOnly,
                commands: BTreeSet::from([
                    ("old".into(), "check".into()),
                    ("other".into(), "keep".into()),
                ]),
                secrets: BTreeSet::from([("old".into(), "token".into())]),
                exec: BTreeSet::from(["old".into(), "other".into()]),
            },
        );
        registry.rename_project("old", "new").unwrap();
        assert!(!registry.projects.contains_key("old"));
        assert_eq!(registry.projects["new"].cwd, "/tmp/example");
        assert!(registry.projects["new"].commands.contains_key("check"));
        assert_eq!(
            registry.projects["new"].secrets["token"],
            "op://vault/item/field"
        );
        let client = &registry.clients["agent"];
        assert!(client.commands.contains(&("new".into(), "check".into())));
        assert!(client.commands.contains(&("other".into(), "keep".into())));
        assert!(client.secrets.contains(&("new".into(), "token".into())));
        assert_eq!(client.exec, BTreeSet::from(["new".into(), "other".into()]));
    }

    #[test]
    fn rename_project_rejects_invalid_changes_without_mutation() {
        let mut registry = Registry::default();
        registry.projects.insert("old".into(), Project::default());
        registry.projects.insert("taken".into(), Project::default());
        assert!(registry.rename_project("missing", "new").is_err());
        assert!(registry.rename_project("old", "bad name").is_err());
        assert!(registry.rename_project("old", "taken").is_err());
        assert_eq!(registry.projects.len(), 2);
        assert!(registry.projects.contains_key("old"));
        assert!(registry.projects.contains_key("taken"));
    }
}
