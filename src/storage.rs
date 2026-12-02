//! Private local files for the registry, its signature, and its signing anchor.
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
/// The password verifier of earlier versions; deleted on the next save.
const RETIRED_ADMIN_FILE: &str = "admin.phc";
const LOCK_FILE: &str = "registry.lock";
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

pub(crate) fn write_at(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err("invalid LARP data size".into());
    }
    let destination = dir.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(_) => check_file(&destination)?,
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
        fs::rename(&temporary, &destination).map_err(|_| "could not replace LARP data file")?;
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

/// Older versions kept their configuration elsewhere. Refuse to start fresh
/// beside one rather than silently ignore it.
fn private_dir_in(home: &Path) -> Result<PathBuf, String> {
    let new = home.join(".madscience/larp");
    if fs::symlink_metadata(&new).is_err() {
        for old in [
            home.join(".config/larp"),
            home.join("Library/Application Support/LARP"),
        ] {
            if fs::symlink_metadata(&old).is_ok() {
                return Err(format!(
                    "found configuration from an older LARP in {}; LARP no longer moves it. Move that directory by hand to ~/.madscience/larp (mode 0700), then run LARP again",
                    old.display()
                ));
            }
        }
    }
    new_dir_in(home)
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
    write_at(&private_dir()?, name, bytes)
}

/// Replace the registry and then its detached signature. Callers hold the
/// registry lock; readers retry when they observe a half-written pair.
pub(crate) fn save_registry_signed_at(
    dir: &Path,
    registry: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    write_at(dir, REGISTRY_FILE, registry)?;
    write_at(dir, SIGNATURE_FILE, signature)?;
    // Nothing reads it; removing a stale verifier is best effort.
    let _ = fs::remove_file(dir.join(RETIRED_ADMIN_FILE));
    Ok(())
}
pub fn load_anchor() -> Result<Option<Vec<u8>>, String> {
    read(ANCHOR_FILE)
}
pub fn save_anchor(bytes: &[u8]) -> Result<(), String> {
    write(ANCHOR_FILE, bytes)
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
    use super::{private_dir_in, read_at, write_at, REGISTRY_FILE};
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::symlink;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn refuses_symlink_destination() {
        let root = crate::storage::test_dir("storage-symlink");
        let target = root.join("target");
        fs::write(&target, b"untouched").unwrap();
        symlink(&target, root.join(REGISTRY_FILE)).unwrap();
        assert!(write_at(&root, REGISTRY_FILE, b"replacement").is_err());
        assert_eq!(fs::read(target).unwrap(), b"untouched");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn creates_private_madscience_directory() {
        let home = crate::storage::test_dir("storage-home");
        let new = private_dir_in(&home).unwrap();
        assert_eq!(new, home.join(".madscience/larp"));
        for path in [home.join(".madscience"), new.clone()] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        write_at(&new, REGISTRY_FILE, b"registry").unwrap();
        assert_eq!(read_at(&new, REGISTRY_FILE).unwrap().unwrap(), b"registry");
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn older_configuration_must_be_moved_by_hand() {
        for old in [".config/larp", "Library/Application Support/LARP"] {
            let home = crate::storage::test_dir("storage-home");
            fs::create_dir_all(home.join(old)).unwrap();
            let error = private_dir_in(&home).err().unwrap();
            assert!(error.contains(old) && error.contains("by hand"), "{error}");
            assert!(!home.join(".madscience").exists());
            // Once the new directory exists, a leftover old one is ignored.
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(home.join(".madscience/larp"))
                .unwrap();
            assert!(private_dir_in(&home).is_ok());
            fs::remove_dir_all(home).unwrap();
        }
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
}
