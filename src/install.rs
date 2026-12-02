//! LARP must run from a binary that only root can replace. An agent running
//! as the user can rewrite any user-owned file, so a user-writable `larp`
//! could be swapped for one that captures the admin password or the secrets.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const INSTALL_PATH: &str = "/usr/local/bin/larp";

/// Refuse to continue unless the running binary is installed root-owned.
/// Release builds only, so `cargo run` and `cargo test` keep working.
#[cfg(not(debug_assertions))]
pub fn require_root_owned() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|_| "could not locate the running LARP binary; refusing to run".to_string())?;
    check_chain(&exe, 0)
}

/// Check that `path`, resolved to its real file, and every directory above it
/// up to `/` are owned by root or `owner` and not writable by group or others.
/// Root can replace anything, so it is always trusted; release builds pass
/// root as `owner` too, tests pass their own uid.
#[cfg_attr(debug_assertions, allow(dead_code))]
pub fn check_chain(path: &Path, owner: u32) -> Result<(), String> {
    let real = std::fs::canonicalize(path).map_err(|error| {
        format!(
            "could not resolve the LARP binary {}: {error}; refusing to run",
            path.display()
        )
    })?;
    let mut problems = Vec::new();
    if !real.is_file() {
        problems.push(format!("  {} is not a regular file", real.display()));
    }
    for entry in real.ancestors() {
        let meta = std::fs::symlink_metadata(entry).map_err(|error| {
            format!(
                "could not inspect {}: {error}; refusing to run",
                entry.display()
            )
        })?;
        let (uid, mode) = (meta.uid(), meta.mode() & 0o7777);
        if (uid != 0 && uid != owner) || mode & 0o022 != 0 {
            problems.push(format!(
                "  {} is owned by {} with mode {mode:04o}",
                entry.display(),
                user_name(uid)
            ));
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    let running = if real == path {
        path.display().to_string()
    } else {
        format!("{} (resolves to {})", path.display(), real.display())
    };
    Err(format!(
        "refusing to run from {running}.\n\
         The binary and every directory above it must be owned by root and not writable by group or others,\n\
         because an agent running as your user could otherwise replace LARP and capture your admin password or secrets.\n\
         {}\n\
         Install LARP to {INSTALL_PATH} and run it from there:\n  \
         sh install.sh            (in the unpacked release folder)\n  \
         sh scripts/install.sh    (in a source checkout, after sh scripts/build-release.sh)",
        problems.join("\n")
    ))
}

fn user_name(uid: u32) -> String {
    let mut buffer = vec![0 as libc::c_char; 4096];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    if status == 0 && !found.is_null() && !entry.pw_name.is_null() {
        let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
        format!("{} (uid {uid})", name.to_string_lossy())
    } else {
        format!("uid {uid}")
    }
}

#[cfg(test)]
mod tests {
    use super::check_chain;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `root/bin/larp`, with every created entry owned by the test user and
    /// not writable by group or others.
    fn layout() -> std::path::PathBuf {
        let root = crate::storage::test_dir("install-chain");
        std::fs::create_dir(root.join("bin")).unwrap();
        chmod(&root.join("bin"), 0o755);
        std::fs::write(root.join("bin/larp"), "binary").unwrap();
        chmod(&root.join("bin/larp"), 0o755);
        root
    }

    #[test]
    fn accepts_a_chain_owned_by_the_expected_owner() {
        let root = layout();
        check_chain(&root.join("bin/larp"), me()).unwrap();
        // The system's own binaries pass the release rule unchanged.
        check_chain(Path::new("/bin/ls"), 0).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_a_group_writable_ancestor() {
        let root = layout();
        chmod(&root.join("bin"), 0o775);
        let error = check_chain(&root.join("bin/larp"), me()).unwrap_err();
        let bin = std::fs::canonicalize(root.join("bin")).unwrap();
        assert!(
            error.contains(&format!("{} is owned by", bin.display())),
            "{error}"
        );
        assert!(error.contains("mode 0775"), "{error}");
        assert!(error.contains("sh install.sh"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_a_file_with_the_wrong_owner() {
        let root = layout();
        let file = std::fs::canonicalize(root.join("bin/larp")).unwrap();
        let error = check_chain(&file, me().wrapping_add(1)).unwrap_err();
        assert!(
            error.contains(&format!("{} is owned by", file.display())),
            "{error}"
        );
        assert!(error.contains(&format!("(uid {})", me())), "{error}");
        // The release rule (root only) refuses a user-owned build the same way.
        assert!(check_chain(&file, 0).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn follows_a_symlink_to_its_real_writable_location() {
        let root = layout();
        let open = root.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::write(open.join("larp"), "binary").unwrap();
        chmod(&open.join("larp"), 0o755);
        chmod(&open, 0o777);
        std::fs::remove_file(root.join("bin/larp")).unwrap();
        std::os::unix::fs::symlink(open.join("larp"), root.join("bin/larp")).unwrap();
        let error = check_chain(&root.join("bin/larp"), me()).unwrap_err();
        let real = std::fs::canonicalize(&open).unwrap();
        assert!(error.contains("resolves to"), "{error}");
        assert!(
            error.contains(&format!("{} is owned by", real.display())),
            "{error}"
        );
        assert!(error.contains("mode 0777"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }
}
