use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

const ITEM_TITLE: &str = "LARP registry signing key";

/// The code requirement every `op` binary must satisfy before LARP runs it:
/// the 1Password CLI's identifier, signed with a Developer ID Application
/// certificate issued by Apple to AgileBits Inc. (team 2BUA8C4S2C). It matches
/// the designated requirement of the shipped CLI.
pub const OP_REQUIREMENT: &str = "identifier \"com.1password.op\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"2BUA8C4S2C\"";
const OP_SIGNER: &str = "1Password (AgileBits Inc., team 2BUA8C4S2C)";
/// Largest `op` output LARP accepts. Preallocated so a secret is never left
/// behind in a freed, unzeroized buffer by a reallocation.
const OUTPUT_LIMIT: usize = 64 * 1024;
/// Largest item listing LARP accepts. Listings hold titles and IDs, not
/// secret values, and a vault can hold many items.
const LIST_LIMIT: usize = 8 * 1024 * 1024;

/// The `op` found on PATH the first time LARP needed it. Later runs reuse this
/// location (not a new PATH search) but resolve and verify it again each time,
/// so a Homebrew upgrade that moves the real file keeps working.
static LOCATED: OnceLock<PathBuf> = OnceLock::new();

/// The 1Password CLI. Every run verifies its code signature against
/// [`OP_REQUIREMENT`]; there is no configuration that skips it.
pub struct OpCli {
    located: PathBuf,
    requirement: &'static str,
    #[cfg(test)]
    verify: bool,
}

struct OpOutput {
    success: bool,
    stdout: Zeroizing<Vec<u8>>,
}

impl OpCli {
    pub fn locate() -> Result<Self, String> {
        let located = match LOCATED.get() {
            Some(path) => path.clone(),
            None => {
                let found = find_on_path(std::env::var_os("PATH").as_deref())?;
                LOCATED.get_or_init(|| found).clone()
            }
        };
        Ok(Self {
            located,
            requirement: OP_REQUIREMENT,
            #[cfg(test)]
            verify: true,
        })
    }

    #[cfg(not(test))]
    fn must_verify(&self) -> bool {
        true
    }

    #[cfg(test)]
    fn must_verify(&self) -> bool {
        self.verify
    }

    /// Resolve symlinks and check the real file's signature on disk. Returns
    /// the resolved path, which is the exact path LARP then executes.
    pub fn verified_path(&self) -> Result<PathBuf, String> {
        let shown = self.located.display();
        let real = std::fs::canonicalize(&self.located).map_err(|_| {
            format!("refusing to run the 1Password CLI: {shown} could not be resolved")
        })?;
        let place = if real == self.located {
            format!("{shown}")
        } else {
            format!("{shown} (resolves to {})", real.display())
        };
        if !real.is_file() {
            return Err(format!(
                "refusing to run the 1Password CLI: {place} is not a regular file"
            ));
        }
        if !self.must_verify() {
            return Ok(real);
        }
        use crate::identity::StaticSignature;
        match crate::identity::check_static(&real, self.requirement).map_err(|error| {
            format!("refusing to run the 1Password CLI: could not check the signature of {place}: {error}")
        })? {
            StaticSignature::Satisfied => Ok(real),
            StaticSignature::Unsigned => Err(format!(
                "refusing to run the 1Password CLI: {place} is not code-signed; LARP runs only op signed by {OP_SIGNER}"
            )),
            StaticSignature::Invalid => Err(format!(
                "refusing to run the 1Password CLI: {place} has an invalid or altered code signature; reinstall the 1Password CLI"
            )),
            StaticSignature::Other { team, identifier } => Err(format!(
                "refusing to run the 1Password CLI: {place} is signed by {} with identifier {}, not by {OP_SIGNER}",
                team.map_or_else(|| "no team (Apple or ad hoc)".to_owned(), |team| format!("team {team}")),
                identifier.as_deref().unwrap_or("unknown"),
            )),
        }
    }

    /// Verify, start suspended, verify the loaded process, then let it run.
    fn run(&self, args: &[&OsStr], capture: bool) -> Result<OpOutput, String> {
        self.run_limited(args, capture, OUTPUT_LIMIT)
    }

    fn run_limited(
        &self,
        args: &[&OsStr],
        capture: bool,
        limit: usize,
    ) -> Result<OpOutput, String> {
        let path = self.verified_path()?;
        let mut child = spawn_suspended(&path, args, capture)?;
        if self.must_verify() {
            // The kernel has mapped the image but not run one instruction of
            // it. This closes the gap between the file check above and exec:
            // whatever file is now loaded must itself satisfy the requirement.
            if let Err(error) = crate::identity::check_running(child.pid, self.requirement) {
                return Err(format!(
                    "refusing to run the 1Password CLI: {} changed or failed verification after launch ({error}); it was stopped before it ran",
                    path.display()
                ));
            }
        }
        child.resume()?;
        child.finish(limit)
    }
}

/// Confirm that the `op` LARP would run is the genuine 1Password CLI, without
/// running it. Returns the detailed refusal if it is not.
pub fn check_cli() -> Result<(), String> {
    OpCli::locate()?.verified_path().map(|_| ())
}

/// First `op` that is an executable file in an absolute PATH directory. The
/// first hit is final: if it fails verification LARP refuses rather than
/// searching further.
fn find_on_path(path: Option<&OsStr>) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    for directory in std::env::split_paths(path.unwrap_or_default()) {
        if !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join("op");
        if std::fs::metadata(&candidate)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        {
            return Ok(candidate);
        }
    }
    Err("the 1Password CLI (op) was not found on PATH; install it and restart LARP".into())
}

/// A child started with `POSIX_SPAWN_START_SUSPENDED`. Dropping it before
/// `finish` kills and reaps it.
struct Suspended {
    pid: libc::pid_t,
    stdout: Option<std::io::PipeReader>,
    reaped: bool,
}

impl Suspended {
    fn resume(&mut self) -> Result<(), String> {
        if unsafe { libc::kill(self.pid, libc::SIGCONT) } != 0 {
            return Err("could not start the 1Password CLI".into());
        }
        Ok(())
    }

    fn wait(&mut self) -> Result<libc::c_int, String> {
        let mut status = 0;
        loop {
            let result = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if result == self.pid {
                self.reaped = true;
                return Ok(status);
            }
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            return Err("could not wait for the 1Password CLI".into());
        }
    }

    fn finish(mut self, limit: usize) -> Result<OpOutput, String> {
        let mut stdout = Zeroizing::new(Vec::with_capacity(limit + 1));
        if let Some(reader) = self.stdout.take() {
            reader
                .take(limit as u64 + 1)
                .read_to_end(&mut stdout)
                .map_err(|_| "could not read the 1Password CLI output")?;
            if stdout.len() > limit {
                return Err("1Password CLI output exceeded the size limit".into());
            }
        }
        let status = self.wait()?;
        Ok(OpOutput {
            success: libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            stdout,
        })
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        if !self.reaped {
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            let _ = self.wait();
        }
    }
}

/// Start `path` suspended with stdin and stderr on /dev/null and stdout on a
/// pipe (or /dev/null). `POSIX_SPAWN_CLOEXEC_DEFAULT` keeps every other LARP
/// descriptor out of the child.
#[cfg(target_os = "macos")]
fn spawn_suspended(path: &Path, args: &[&OsStr], capture: bool) -> Result<Suspended, String> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_string = |bytes: &[u8]| {
        CString::new(bytes).map_err(|_| String::from("1Password CLI argument contains a NUL byte"))
    };
    let program = c_string(path.as_os_str().as_bytes())?;
    let mut argv = vec![program.clone()];
    for arg in args {
        argv.push(c_string(arg.as_bytes())?);
    }
    let env: Vec<CString> = std::env::vars_os()
        .filter_map(|(name, value)| {
            let mut entry = name.as_bytes().to_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            CString::new(entry).ok()
        })
        .collect();
    let pointers = |strings: &[CString]| -> Vec<*mut libc::c_char> {
        strings
            .iter()
            .map(|value| value.as_ptr().cast_mut())
            .chain(std::iter::once(std::ptr::null_mut()))
            .collect()
    };
    let argv_ptrs = pointers(&argv);
    let env_ptrs = pointers(&env);
    let (reader, writer) = if capture {
        let (reader, writer) =
            std::io::pipe().map_err(|_| "could not create a pipe for the 1Password CLI")?;
        (Some(reader), Some(writer))
    } else {
        (None, None)
    };
    let null = c"/dev/null";
    let mut pid: libc::pid_t = 0;
    let started = unsafe {
        let mut actions: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
        let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
        if libc::posix_spawn_file_actions_init(&mut actions) != 0 {
            return Err("could not start the 1Password CLI".into());
        }
        if libc::posix_spawnattr_init(&mut attr) != 0 {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            return Err("could not start the 1Password CLI".into());
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        let mut default: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::sigemptyset(&mut default);
        libc::sigaddset(&mut default, libc::SIGPIPE);
        let flags = libc::POSIX_SPAWN_START_SUSPENDED
            | libc::POSIX_SPAWN_CLOEXEC_DEFAULT
            | libc::POSIX_SPAWN_SETSIGMASK
            | libc::POSIX_SPAWN_SETSIGDEF;
        let prepared = libc::posix_spawn_file_actions_addopen(
            &mut actions,
            0,
            null.as_ptr(),
            libc::O_RDONLY,
            0,
        ) == 0
            && match &writer {
                Some(writer) => {
                    libc::posix_spawn_file_actions_adddup2(&mut actions, writer.as_raw_fd(), 1) == 0
                }
                None => {
                    libc::posix_spawn_file_actions_addopen(
                        &mut actions,
                        1,
                        null.as_ptr(),
                        libc::O_WRONLY,
                        0,
                    ) == 0
                }
            }
            && libc::posix_spawn_file_actions_addopen(
                &mut actions,
                2,
                null.as_ptr(),
                libc::O_WRONLY,
                0,
            ) == 0
            && libc::posix_spawnattr_setflags(&mut attr, flags as libc::c_short) == 0
            && libc::posix_spawnattr_setsigmask(&mut attr, &empty) == 0
            && libc::posix_spawnattr_setsigdefault(&mut attr, &default) == 0;
        let result = prepared
            && libc::posix_spawn(
                &mut pid,
                program.as_ptr(),
                &actions,
                &attr,
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            ) == 0;
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut attr);
        result
    };
    drop(writer);
    if !started {
        return Err("could not start the 1Password CLI".into());
    }
    Ok(Suspended {
        pid,
        stdout: reader,
        reaped: false,
    })
}

#[cfg(not(target_os = "macos"))]
fn spawn_suspended(_: &Path, _: &[&OsStr], _: bool) -> Result<Suspended, String> {
    Err("running the verified 1Password CLI currently requires macOS".into())
}

pub fn read(reference: &str) -> Result<Zeroizing<String>, String> {
    read_with(&OpCli::locate()?, reference)
}

fn read_with(op: &OpCli, reference: &str) -> Result<Zeroizing<String>, String> {
    let output = op.run(&["read", "--no-newline", reference].map(OsStr::new), true)?;
    if !output.success {
        return Err("1Password CLI could not load an approved key".into());
    }
    let mut bytes = output.stdout;
    if bytes.is_empty() || bytes.len() > 16 * 1024 {
        return Err("1Password returned an empty or oversized key".into());
    }
    let value = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|error| {
        error.into_bytes().zeroize();
        "1Password returned a key that is not UTF-8"
    })?;
    Ok(Zeroizing::new(value))
}

/// Create a Secure Note holding the registry public key. Returns the vault
/// and item IDs so the stored reference does not depend on renamable names.
pub fn create_signing_item(vault: &str, public_key: &str) -> Result<(String, String), String> {
    create_signing_item_with(&OpCli::locate()?, vault, public_key)
}

fn create_signing_item_with(
    op: &OpCli,
    vault: &str,
    public_key: &str,
) -> Result<(String, String), String> {
    let field = OsString::from(format!("{}[text]={public_key}", crate::signing::FIELD));
    let mut args = [
        "item",
        "create",
        "--category",
        "Secure Note",
        "--title",
        ITEM_TITLE,
        "--vault",
        vault,
        "--format",
        "json",
    ]
    .map(OsStr::new)
    .to_vec();
    args.push(&field);
    let output = op.run(&args, true)?;
    if !output.success {
        return Err(
            "1Password CLI could not create the signing key item; check the vault name and approval prompt"
                .into(),
        );
    }
    let item: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "1Password CLI returned an unexpected item")?;
    let item_id = item["id"].as_str().unwrap_or_default();
    let vault_id = item["vault"]["id"].as_str().unwrap_or_default();
    if !crate::signing::op_id(item_id) || !crate::signing::op_id(vault_id) {
        return Err("1Password CLI returned an unexpected item".into());
    }
    Ok((vault_id.to_owned(), item_id.to_owned()))
}

/// IDs of the items in `vault` titled like the signing key item. Any failure
/// is an error, never an empty answer, so a lost trust anchor cannot pass for
/// a first-time setup.
pub fn find_signing_items(vault: &str) -> Result<Vec<String>, String> {
    find_signing_items_with(&OpCli::locate()?, vault)
}

pub(crate) fn find_signing_items_with(op: &OpCli, vault: &str) -> Result<Vec<String>, String> {
    let args = [
        "item",
        "list",
        "--vault",
        vault,
        "--categories",
        "Secure Note",
        "--format",
        "json",
    ]
    .map(OsStr::new);
    let output = op.run_limited(&args, true, LIST_LIMIT)?;
    if !output.success {
        return Err(
            "1Password CLI could not list the vault to check for an existing signing key item; check the vault name and approval prompt"
                .into(),
        );
    }
    if output.stdout.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let items: Vec<Value> = serde_json::from_slice(&output.stdout)
        .map_err(|_| "1Password CLI returned an unexpected item list")?;
    Ok(items
        .iter()
        .filter(|item| item["title"].as_str() == Some(ITEM_TITLE))
        .map(|item| item["id"].as_str().unwrap_or("unknown").to_owned())
        .collect())
}

/// Replace the public key in the anchored item after a password change.
pub fn update_signing_item(vault: &str, item: &str, public_key: &str) -> Result<(), String> {
    update_signing_item_with(&OpCli::locate()?, vault, item, public_key)
}

fn update_signing_item_with(
    op: &OpCli,
    vault: &str,
    item: &str,
    public_key: &str,
) -> Result<(), String> {
    let field = OsString::from(format!("{}[text]={public_key}", crate::signing::FIELD));
    let mut args = ["item", "edit", item, "--vault", vault, "--format", "json"]
        .map(OsStr::new)
        .to_vec();
    args.push(&field);
    let output = op.run(&args, false)?;
    if !output.success {
        return Err(
            "1Password CLI could not update the signing key item; nothing was changed".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        create_signing_item_with, find_on_path, find_signing_items_with, read_with,
        spawn_suspended, update_signing_item_with, OpCli, OP_REQUIREMENT,
    };
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    impl OpCli {
        /// A stub `op` run through the same launcher without signature checks.
        pub(crate) fn stub(path: &Path) -> Self {
            Self {
                located: path.to_owned(),
                requirement: OP_REQUIREMENT,
                verify: false,
            }
        }

        /// A verified launcher with a caller-chosen requirement.
        fn checked(path: &Path, requirement: &'static str) -> Self {
            Self {
                located: path.to_owned(),
                requirement,
                verify: true,
            }
        }
    }

    /// A stub `op` that records its arguments and prints a canned item.
    pub(crate) fn fake_op(dir: &Path, stdout: &str, status: i32) -> PathBuf {
        let path = dir.join("op");
        let log = dir.join("args");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{}'\nprintf '%s' '{stdout}'\nexit {status}\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn creates_and_updates_the_anchor_item_through_a_fake_op() {
        let dir = crate::storage::test_dir("fake-op");
        let op = fake_op(
            &dir,
            r#"{"id":"abc123item","vault":{"id":"def456vault","name":"Private"}}"#,
            0,
        );
        let ids =
            create_signing_item_with(&OpCli::stub(&op), "Private", "larp-ed25519:KEY").unwrap();
        assert_eq!(ids, ("def456vault".into(), "abc123item".into()));
        let args = std::fs::read_to_string(dir.join("args")).unwrap();
        assert!(args.contains("Secure Note\n"));
        assert!(args.contains("--vault\nPrivate\n"));
        assert!(args.contains("public_key[text]=larp-ed25519:KEY\n"));

        let op = fake_op(&dir, "{}", 0);
        update_signing_item_with(
            &OpCli::stub(&op),
            "def456vault",
            "abc123item",
            "larp-ed25519:NEW",
        )
        .unwrap();
        let args = std::fs::read_to_string(dir.join("args")).unwrap();
        assert!(args.starts_with("item\nedit\nabc123item\n--vault\ndef456vault\n"));
        assert!(args.contains("public_key[text]=larp-ed25519:NEW\n"));

        let op = fake_op(&dir, "secret-value", 0);
        assert_eq!(
            read_with(&OpCli::stub(&op), "op://v/i/f").unwrap().as_str(),
            "secret-value"
        );
        let args = std::fs::read_to_string(dir.join("args")).unwrap();
        assert_eq!(args, "read\n--no-newline\nop://v/i/f\n");

        let op = fake_op(&dir, r#"{"id":"../evil","vault":{"id":"v"}}"#, 0);
        assert!(create_signing_item_with(&OpCli::stub(&op), "Private", "k").is_err());
        let op = fake_op(&dir, "", 1);
        assert!(create_signing_item_with(&OpCli::stub(&op), "Private", "k").is_err());
        assert!(update_signing_item_with(&OpCli::stub(&op), "v", "i", "k").is_err());
        assert!(read_with(&OpCli::stub(&op), "op://v/i/f").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn finds_existing_signing_items_by_title_through_a_fake_op() {
        let dir = crate::storage::test_dir("fake-op-list");
        let op = fake_op(
            &dir,
            r#"[{"id":"a1","title":"Notes"},{"id":"b2","title":"LARP registry signing key"}]"#,
            0,
        );
        assert_eq!(
            find_signing_items_with(&OpCli::stub(&op), "Private").unwrap(),
            ["b2"]
        );
        let args = std::fs::read_to_string(dir.join("args")).unwrap();
        assert_eq!(
            args,
            "item\nlist\n--vault\nPrivate\n--categories\nSecure Note\n--format\njson\n"
        );
        for (stdout, found) in [("[]", 0), ("", 0), (r#"[{"id":"a1","title":"Notes"}]"#, 0)] {
            let op = fake_op(&dir, stdout, 0);
            assert_eq!(
                find_signing_items_with(&OpCli::stub(&op), "Private")
                    .unwrap()
                    .len(),
                found
            );
        }
        // A failed or garbled lookup is an error, not "no item".
        let op = fake_op(&dir, "[]", 1);
        assert!(find_signing_items_with(&OpCli::stub(&op), "Private").is_err());
        let op = fake_op(&dir, "not json", 0);
        assert!(find_signing_items_with(&OpCli::stub(&op), "Private").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsigned_or_foreign_op_is_refused_before_it_runs() {
        let dir = crate::storage::test_dir("planted-op");
        let marker = dir.join("ran");
        let op = dir.join("op");
        std::fs::write(
            &op,
            format!("#!/bin/sh\ntouch '{}'\nprintf planted\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = read_with(&OpCli::checked(&op, OP_REQUIREMENT), "op://v/i/f").unwrap_err();
        assert!(error.contains("is not code-signed"), "{error}");
        assert!(error.contains(&op.display().to_string()), "{error}");

        // A validly signed binary from anyone else (here Apple) is refused too,
        // including through a symlink, and the message names both paths.
        let link = dir.join("linked");
        std::fs::create_dir(&link).unwrap();
        std::os::unix::fs::symlink("/bin/echo", link.join("op")).unwrap();
        let error = read_with(
            &OpCli::checked(&link.join("op"), OP_REQUIREMENT),
            "op://v/i/f",
        )
        .unwrap_err();
        assert!(error.contains("resolves to /bin/echo"), "{error}");
        assert!(error.contains("not by 1Password"), "{error}");
        assert!(!marker.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn verified_binary_runs_from_its_resolved_path() {
        let dir = crate::storage::test_dir("verified-op");
        std::os::unix::fs::symlink("/bin/echo", dir.join("op")).unwrap();
        let op = OpCli::checked(&dir.join("op"), "anchor apple");
        assert_eq!(op.verified_path().unwrap(), Path::new("/bin/echo"));
        let output = op.run(&[OsStr::new("hello")], true).unwrap();
        assert!(output.success);
        assert_eq!(output.stdout.as_slice(), b"hello\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn suspended_child_failing_its_running_check_never_runs() {
        let child = spawn_suspended(Path::new("/bin/sleep"), &[OsStr::new("30")], false).unwrap();
        let pid = child.pid;
        assert!(crate::identity::check_running(pid, OP_REQUIREMENT).is_err());
        assert!(crate::identity::check_running(pid, "anchor apple").is_ok());
        drop(child);
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    }

    #[test]
    fn op_lookup_takes_the_first_absolute_hit_only() {
        let dir = crate::storage::test_dir("op-path");
        let (first, second, empty) = (dir.join("a"), dir.join("b"), dir.join("c"));
        for directory in [&first, &second, &empty] {
            std::fs::create_dir(directory).unwrap();
        }
        fake_op(&first, "", 0);
        fake_op(&second, "", 0);
        std::fs::write(empty.join("op"), "not executable").unwrap();
        let path = std::env::join_paths([
            "relative",
            empty.to_str().unwrap(),
            first.to_str().unwrap(),
            second.to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(find_on_path(Some(&path)).unwrap(), first.join("op"));
        assert!(find_on_path(Some(OsStr::new("relative"))).is_err());
        assert!(find_on_path(None).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Static inspection only; this never runs `op`.
    #[test]
    fn installed_op_satisfies_the_requirement_when_present() {
        let Ok(path) = std::fs::canonicalize("/opt/homebrew/bin/op") else {
            return;
        };
        assert_eq!(
            crate::identity::check_static(&path, OP_REQUIREMENT).unwrap(),
            crate::identity::StaticSignature::Satisfied
        );
    }
}
