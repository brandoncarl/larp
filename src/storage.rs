//! Private local files for registry metadata, its signature, and the admin password verifier.
use rand_core::{OsRng, RngCore};
use std::ffi::CStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) const REGISTRY_FILE: &str = "registry.json";
pub(crate) const SIGNATURE_FILE: &str = "registry.sig";
pub(crate) const ANCHOR_FILE: &str = "signing.json";
pub(crate) const HIGH_WATER_FILE: &str = "registry.counter";
const ADMIN_FILE: &str = "admin.phc";
const LOCK_FILE: &str = "registry.lock";
const AUDIT_FILES: [&str; 5] = [
    "audit.jsonl",
    "audit.1.jsonl",
    "audit.2.jsonl",
    "audit.3.jsonl",
    "audit.4.jsonl",
];
const MAX_BYTES: usize = 1024 * 1024;

pub(crate) fn home_dir() -> Result<PathBuf, String> {
    let uid = unsafe { libc::geteuid() };
    let mut entry = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut buffer = vec![0u8; 4096];
    let mut result = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() || entry.pw_dir.is_null() {
        return Err("could not find the current user's home directory".into());
    }
    let path = unsafe { CStr::from_ptr(entry.pw_dir) };
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(path.to_bytes())))
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("could not create LARP configuration directory".into()),
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "could not inspect LARP configuration directory")?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err("LARP configuration directory is not private to this user".into());
    }
    Ok(())
}

/// `~/.madscience` is shared with other tools: create it private, but never
/// tighten an existing directory beyond refusing unsafe ownership or modes.
fn new_dir_in(home: &Path) -> Result<PathBuf, String> {
    let base = home.join(".madscience");
    match DirBuilder::new().mode(0o700).create(&base) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("could not create ~/.madscience".into()),
    }
    let metadata = fs::symlink_metadata(&base).map_err(|_| "could not inspect ~/.madscience")?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err("~/.madscience is not a safe user-owned directory".into());
    }
    let path = base.join("larp");
    ensure_private_dir(&path)?;
    Ok(path)
}

/// Former configuration directories, newest first.
fn legacy_dirs_in(home: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    for path in [
        home.join(".config/larp"),
        home.join("Library/Application Support/LARP"),
    ] {
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.permissions().mode() & 0o777 != 0o700
                {
                    return Err("legacy LARP directory is not private to this user".into());
                }
                found.push(path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("could not inspect legacy LARP directory".into()),
        }
    }
    Ok(found)
}

fn check_file(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "could not inspect LARP data file")?;
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > MAX_BYTES as u64
    {
        return Err("LARP data file is not a private regular file".into());
    }
    Ok(())
}

pub(crate) fn read_at(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, String> {
    let path = dir.join(name);
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("could not open LARP data file".into()),
    };
    let metadata = file
        .metadata()
        .map_err(|_| "could not inspect LARP data file")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > MAX_BYTES as u64
    {
        return Err("LARP data file is not a private regular file".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read LARP data file")?;
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err("invalid LARP data file size".into());
    }
    Ok(Some(bytes))
}

pub(crate) fn write_at(dir: &Path, name: &str, bytes: &[u8], replace: bool) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err("invalid LARP data size".into());
    }
    let destination = dir.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            if !replace {
                return Err("LARP destination already exists".into());
            }
            check_file(&destination)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("could not inspect LARP destination file".into()),
    }
    let nonce = OsRng.next_u64();
    let temporary = dir.join(format!(".{name}.{}.{}", std::process::id(), nonce));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|_| "could not create temporary LARP data file")?;
        file.write_all(bytes)
            .map_err(|_| "could not write LARP data file")?;
        file.sync_all()
            .map_err(|_| "could not sync LARP data file")?;
        if replace {
            fs::rename(&temporary, &destination).map_err(|_| "could not replace LARP data file")?;
        } else {
            fs::hard_link(&temporary, &destination)
                .map_err(|_| "could not migrate LARP data file")?;
            fs::remove_file(&temporary).map_err(|_| "could not clear LARP migration temp file")?;
        }
        File::open(dir)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "could not sync LARP configuration directory")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn migrate_at(new: &Path, old: &Path) -> Result<(), String> {
    // The registry and its signature are migrated together, before the verifier
    // and anchor, so a conflict stops before a mismatched pair is created.
    for name in [REGISTRY_FILE, SIGNATURE_FILE, ANCHOR_FILE, ADMIN_FILE] {
        let Some(mut old_bytes) = read_at(old, name)? else {
            continue;
        };
        match read_at(new, name)? {
            None => write_at(new, name, &old_bytes, false)?,
            Some(new_bytes) if new_bytes == old_bytes => {}
            Some(_) => {
                return Err(format!(
                    "conflicting {name} in legacy and new LARP directories; resolve manually"
                ))
            }
        }
        old_bytes.fill(0);
        fs::remove_file(old.join(name)).map_err(|_| "could not remove migrated LARP data file")?;
        File::open(old)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "could not sync legacy LARP directory")?;
    }
    for name in AUDIT_FILES {
        migrate_audit_file(new, old, name)?;
    }
    if fs::symlink_metadata(old.join(LOCK_FILE)).is_ok_and(|metadata| metadata.is_file()) {
        fs::remove_file(old.join(LOCK_FILE)).map_err(|_| "could not remove legacy LARP lock")?;
    }
    match fs::remove_dir(old) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
            ) => {}
        Err(_) => return Err("could not remove empty legacy LARP directory".into()),
    }
    Ok(())
}

/// Move one audit log without copying or overwriting. Logs may exceed the
/// data-file size limit, so they are linked into place rather than rewritten.
/// A destination that already exists keeps the legacy file where it is.
fn migrate_audit_file(new: &Path, old: &Path, name: &str) -> Result<(), String> {
    let source = old.join(name);
    let metadata = match fs::symlink_metadata(&source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("could not inspect legacy LARP audit file".into()),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err("legacy LARP audit file is not a private regular file".into());
    }
    match fs::hard_link(&source, new.join(name)) {
        Ok(()) => {
            fs::remove_file(&source).map_err(|_| "could not remove migrated LARP audit file")?;
            File::open(new)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| "could not sync LARP configuration directory")?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err("could not migrate LARP audit file".into()),
    }
}

fn private_dir_in(home: &Path) -> Result<PathBuf, String> {
    let new = new_dir_in(home)?;
    for old in legacy_dirs_in(home)? {
        migrate_at(&new, &old)?;
    }
    Ok(new)
}

fn private_dir() -> Result<PathBuf, String> {
    private_dir_in(&home_dir()?)
}

pub(crate) fn lock_registry() -> Result<File, String> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(private_dir()?.join(LOCK_FILE))
        .map_err(|_| "could not open LARP registry lock")?;
    let metadata = file
        .metadata()
        .map_err(|_| "could not inspect LARP registry lock")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err("LARP registry lock is not a private regular file".into());
    }
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err("could not lock LARP registry".into());
        }
    }
}

fn read(name: &str) -> Result<Option<Vec<u8>>, String> {
    read_at(&private_dir()?, name)
}

fn write(name: &str, bytes: &[u8]) -> Result<(), String> {
    write_at(&private_dir()?, name, bytes, true)
}

/// Replace the registry and then its detached signature. Callers hold the
/// registry lock; readers retry when they observe a half-written pair.
pub(crate) fn save_registry_signed_at(
    dir: &Path,
    registry: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    write_at(dir, REGISTRY_FILE, registry, true)?;
    write_at(dir, SIGNATURE_FILE, signature, true)
}
pub fn load_anchor() -> Result<Option<Vec<u8>>, String> {
    read(ANCHOR_FILE)
}
pub fn save_anchor(bytes: &[u8]) -> Result<(), String> {
    write(ANCHOR_FILE, bytes)
}
pub fn load_admin() -> Result<Option<Vec<u8>>, String> {
    read(ADMIN_FILE)
}
pub fn save_admin(bytes: &[u8]) -> Result<(), String> {
    write(ADMIN_FILE, bytes)
}

pub fn config_dir() -> Result<PathBuf, String> {
    private_dir()
}

#[cfg(test)]
pub(crate) fn test_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "larp-{label}-{}-{}",
        std::process::id(),
        OsRng.next_u64()
    ));
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::{
        migrate_at, private_dir_in, read_at, write_at, ADMIN_FILE, ANCHOR_FILE, REGISTRY_FILE,
        SIGNATURE_FILE,
    };
    use rand_core::{OsRng, RngCore};
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::symlink;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    fn dirs() -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "larp-storage-test-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        let old = root.join("old");
        let new = root.join("new");
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        DirBuilder::new().mode(0o700).create(&old).unwrap();
        DirBuilder::new().mode(0o700).create(&new).unwrap();
        (root, old, new)
    }

    #[test]
    fn migrates_both_files_without_overwriting() {
        let (root, old, new) = dirs();
        write_at(&old, REGISTRY_FILE, b"registry", false).unwrap();
        write_at(&old, ADMIN_FILE, b"verifier", false).unwrap();
        migrate_at(&new, &old).unwrap();
        assert_eq!(read_at(&new, REGISTRY_FILE).unwrap().unwrap(), b"registry");
        assert_eq!(read_at(&new, ADMIN_FILE).unwrap().unwrap(), b"verifier");
        assert!(read_at(&old, REGISTRY_FILE).unwrap().is_none());
        assert!(read_at(&old, ADMIN_FILE).unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_conflicting_destination() {
        let (root, old, new) = dirs();
        write_at(&old, REGISTRY_FILE, b"old", false).unwrap();
        write_at(&new, REGISTRY_FILE, b"new", false).unwrap();
        assert!(migrate_at(&new, &old).is_err());
        assert_eq!(read_at(&old, REGISTRY_FILE).unwrap().unwrap(), b"old");
        assert_eq!(read_at(&new, REGISTRY_FILE).unwrap().unwrap(), b"new");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_symlink_destination() {
        let (root, _old, new) = dirs();
        let target = root.join("target");
        fs::write(&target, b"untouched").unwrap();
        symlink(&target, new.join(REGISTRY_FILE)).unwrap();
        assert!(write_at(&new, REGISTRY_FILE, b"replacement", true).is_err());
        assert_eq!(fs::read(target).unwrap(), b"untouched");
        fs::remove_dir_all(root).unwrap();
    }

    fn private_file(path: &std::path::Path, contents: &[u8]) {
        use std::io::Write;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(contents)
            .unwrap();
    }

    #[test]
    fn migrates_dot_config_to_madscience_and_keeps_older_location_working() {
        let home = crate::storage::test_dir("storage-home");
        let config = home.join(".config");
        let dot_config = config.join("larp");
        let older = home.join("Library/Application Support/LARP");
        DirBuilder::new().mode(0o755).create(&config).unwrap();
        DirBuilder::new().mode(0o700).create(&dot_config).unwrap();
        fs::create_dir_all(older.parent().unwrap()).unwrap();
        DirBuilder::new().mode(0o700).create(&older).unwrap();
        write_at(&dot_config, REGISTRY_FILE, b"registry", false).unwrap();
        write_at(&dot_config, SIGNATURE_FILE, b"signature", false).unwrap();
        write_at(&dot_config, ANCHOR_FILE, b"anchor", false).unwrap();
        private_file(&dot_config.join("audit.jsonl"), b"{}\n");
        private_file(&dot_config.join("registry.lock"), b"");
        write_at(&older, ADMIN_FILE, b"verifier", false).unwrap();

        let new = private_dir_in(&home).unwrap();
        assert_eq!(new, home.join(".madscience/larp"));
        for (path, mode) in [(home.join(".madscience"), 0o700), (new.clone(), 0o700)] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
        assert_eq!(read_at(&new, REGISTRY_FILE).unwrap().unwrap(), b"registry");
        assert_eq!(
            read_at(&new, SIGNATURE_FILE).unwrap().unwrap(),
            b"signature"
        );
        assert_eq!(read_at(&new, ANCHOR_FILE).unwrap().unwrap(), b"anchor");
        assert_eq!(read_at(&new, ADMIN_FILE).unwrap().unwrap(), b"verifier");
        assert_eq!(fs::read(new.join("audit.jsonl")).unwrap(), b"{}\n");
        assert!(!dot_config.exists());
        assert!(!older.exists());
        // A second run is a no-op.
        assert_eq!(private_dir_in(&home).unwrap(), new);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn existing_madscience_directory_mode_is_left_alone() {
        let home = crate::storage::test_dir("storage-home");
        DirBuilder::new()
            .mode(0o755)
            .create(home.join(".madscience"))
            .unwrap();
        fs::set_permissions(home.join(".madscience"), fs::Permissions::from_mode(0o755)).unwrap();
        private_dir_in(&home).unwrap();
        assert_eq!(
            fs::metadata(home.join(".madscience"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        fs::set_permissions(home.join(".madscience"), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(private_dir_in(&home).is_err());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn dot_config_conflict_is_not_overwritten() {
        let home = crate::storage::test_dir("storage-home");
        let new = private_dir_in(&home).unwrap();
        write_at(&new, REGISTRY_FILE, b"new", false).unwrap();
        fs::create_dir_all(home.join(".config")).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(home.join(".config/larp"))
            .unwrap();
        write_at(&home.join(".config/larp"), REGISTRY_FILE, b"old", false).unwrap();
        assert!(private_dir_in(&home).is_err());
        assert_eq!(read_at(&new, REGISTRY_FILE).unwrap().unwrap(), b"new");
        assert_eq!(
            read_at(&home.join(".config/larp"), REGISTRY_FILE)
                .unwrap()
                .unwrap(),
            b"old"
        );
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn symlinked_legacy_directory_is_refused() {
        let home = crate::storage::test_dir("storage-home");
        let elsewhere = home.join("elsewhere");
        DirBuilder::new().mode(0o700).create(&elsewhere).unwrap();
        fs::create_dir_all(home.join(".config")).unwrap();
        symlink(&elsewhere, home.join(".config/larp")).unwrap();
        assert!(private_dir_in(&home).is_err());
        fs::remove_dir_all(home).unwrap();
    }
}
