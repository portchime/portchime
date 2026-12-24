use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use nix::unistd::geteuid;

use super::Result;

const UNSAFE: &str =
    "unsafe profile path, owner, or permissions. Use a private directory (0700) and files (0600)";
pub(super) const MISSING: &str = "host profile missing. Use host setup to create a profile";
const DATABASE: &str = "host.sqlite";
pub(super) const EXISTS: &str = "profile already exists. Use host run to verify it or choose a new --profile directory for a new identity";
pub(super) const SOCKET: &str = "admin.sock";

fn check_access(owner: u32, mode: u32, required: u32) -> Result<()> {
    if owner != geteuid().as_raw() || mode & 0o7777 != required {
        return Err(UNSAFE);
    }
    Ok(())
}

// Check from the root down so another user cannot swap a parent between the
// ownership check and SQLite reopening the file by name.
pub(super) fn directory(path: &Path, create: bool) -> Result<PathBuf> {
    let path = std::path::absolute(path).map_err(|_| UNSAFE)?;
    // A trailing slash forces lstat to follow the final directory symlink.
    let path: PathBuf = path.components().collect();
    let parent = path.parent().ok_or(UNSAFE)?;
    for ancestor in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| UNSAFE)?;
        #[cfg(target_os = "macos")]
        if (ancestor == Path::new("/var") || ancestor == Path::new("/tmp"))
            && meta.is_symlink()
            && meta.uid() == 0
        {
            continue;
        }
        if !meta.is_dir()
            || (meta.uid() != 0 && meta.uid() != geteuid().as_raw())
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(UNSAFE);
        }
    }
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            Err(_) => return Err(UNSAFE),
        }
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| MISSING)?;
    check_access(meta.uid(), meta.mode(), 0o700)?;
    if !meta.is_dir() {
        return Err(UNSAFE);
    }
    path.canonicalize().map_err(|_| UNSAFE)
}

pub(super) fn lock(directory: &Path) -> Result<File> {
    // Only the migration child excludes attempts. Concurrent hosts still
    // contend for the same non-blocking file lock, including in tests.
    #[cfg(test)]
    let _shared = crate::state::MIGRATION_CHILD.read().unwrap();

    // Lock the directory itself. Replacing the database or cleaning up a stale
    // socket must never create a second independent lock.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW).bits())
        .open(directory)
        .map_err(|_| UNSAFE)?;
    file.try_lock()
        .map_err(|_| "profile already in use or cannot be locked. Check the --profile directory")?;
    Ok(file)
}

fn private_file(path: &Path, socket: bool) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(UNSAFE),
    };
    let expected_type = if socket {
        meta.file_type().is_socket()
    } else {
        meta.is_file()
    };
    check_access(meta.uid(), meta.mode(), 0o600)?;
    if !expected_type || meta.nlink() != 1 {
        return Err(UNSAFE);
    }
    Ok(true)
}

pub(super) fn has_socket(directory: &Path) -> Result<bool> {
    private_file(&directory.join(SOCKET), true)
}

pub(super) fn database(directory: &Path, setup: bool) -> Result<PathBuf> {
    let path = directory.join(DATABASE);
    let exists = private_file(&path, false)?;
    if setup && exists {
        return Err(EXISTS);
    }
    if !setup && !exists {
        return Err(MISSING);
    }
    for suffix in ["-journal", "-wal", "-shm"] {
        if private_file(&directory.join(format!("{DATABASE}{suffix}")), false)? && setup {
            return Err(
                "incomplete profile storage. Keep the directory intact and choose a new --profile directory for a new identity",
            );
        }
    }
    Ok(path)
}

pub(super) fn create_database(path: &Path) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "could not create private profile storage")?;
    private_file(path, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correct_permissions_do_not_authorize_another_owner() {
        let owner = geteuid().as_raw();
        for mode in [0o700, 0o600] {
            assert!(check_access(owner, mode, mode).is_ok());
            assert_eq!(check_access(owner.wrapping_add(1), mode, mode), Err(UNSAFE));
        }
    }
}
