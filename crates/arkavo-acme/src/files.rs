//! File handling for secrets and outputs: atomic replacement, modes, no symbolic links.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

use crate::error::Error;

/// Mode of files that hold a private key.
pub(crate) const PRIVATE_MODE: u32 = 0o600;
/// Mode of files anyone may read (certificate chain, http-01 response).
pub(crate) const PUBLIC_MODE: u32 = 0o644;

/// Refuses `path` when it exists and is a symbolic link or not a regular file.
/// Returns whether it exists.
pub(crate) fn check_target(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(Error::unsafe_file(path, "is a symbolic link"))
        }
        Ok(meta) if !meta.is_file() => Err(Error::unsafe_file(path, "is not a regular file")),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(Error::io(path, err)),
    }
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Creates the directory that will hold `path`, readable by its owner only when new.
pub(crate) fn create_parent(path: &Path) -> Result<(), Error> {
    let parent = parent_of(path);
    if parent.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(parent).map_err(|err| Error::io(parent, err))
}

fn temp_path(path: &Path) -> Result<PathBuf, Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::unsafe_file(path, "has no file name"))?;
    let mut random = [0u8; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| Error::io(path, std::io::Error::other("random number generator")))?;
    let mut temp = std::ffi::OsString::from(".");
    temp.push(name);
    temp.push(".");
    for byte in random {
        temp.push(format!("{byte:02x}"));
    }
    temp.push(".tmp");
    Ok(parent_of(path).join(temp))
}

fn open_new(path: &Path, mode: u32) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

fn write_and_sync(file: &mut File, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    // The mode given at creation is narrowed by the umask; set it exactly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Writes `bytes` to `path` with `mode`, replacing any earlier file in one step.
///
/// The bytes go to a new file in the same directory, which is synced and then
/// renamed over `path`, so a reader sees the old content or the new, never part
/// of either. A symbolic link or non-regular file at `path` is refused.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    check_target(path)?;
    let temp = temp_path(path)?;
    let mut file = open_new(&temp, mode).map_err(|err| Error::io(&temp, err))?;
    let written = write_and_sync(&mut file, bytes, mode)
        .map_err(|err| Error::io(&temp, err))
        .and_then(|()| fs::rename(&temp, path).map_err(|err| Error::io(path, err)));
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    // Make the rename durable. Not every platform can sync a directory.
    if let Ok(dir) = File::open(parent_of(path)) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Reads a private file of at most `max` bytes. A symbolic link, a non-regular
/// file, or (on Unix) a mode other than 0600 is refused.
pub(crate) fn read_private(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    check_target(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Checked again at open, so a link swapped in after the check is refused too.
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|err| Error::io(path, err))?;
    let meta = file.metadata().map_err(|err| Error::io(path, err))?;
    if !meta.is_file() {
        return Err(Error::unsafe_file(path, "is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o7777 != PRIVATE_MODE {
            return Err(Error::unsafe_file(path, "mode must be 0600"));
        }
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| Error::io(path, err))?;
    if bytes.len() as u64 > max {
        return Err(Error::unsafe_file(path, "is too large"));
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{PRIVATE_MODE, PUBLIC_MODE, read_private, write_atomic};
    use crate::error::Error;

    fn mode(path: &std::path::Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn writes_exact_modes_and_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let private = dir.path().join("privkey.pem");
        let public = dir.path().join("fullchain.pem");
        write_atomic(&private, b"secret", PRIVATE_MODE).expect("private");
        write_atomic(&public, b"chain", PUBLIC_MODE).expect("public");
        assert_eq!(mode(&private), 0o600);
        assert_eq!(mode(&public), 0o644);
        assert_eq!(fs::read(&private).expect("read"), b"secret");
        assert_eq!(names(dir.path()), ["fullchain.pem", "privkey.pem"]);
    }

    #[test]
    fn replaces_an_earlier_file_and_resets_its_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("privkey.pem");
        fs::write(&path, b"old").expect("seed");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        write_atomic(&path, b"new", PRIVATE_MODE).expect("replace");
        assert_eq!(fs::read(&path).expect("read"), b"new");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(names(dir.path()), ["privkey.pem"]);
    }

    #[test]
    fn a_failed_write_keeps_the_earlier_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("out");
        fs::create_dir(&sub).expect("mkdir");
        let path = sub.join("privkey.pem");
        write_atomic(&path, b"old", PRIVATE_MODE).expect("seed");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).expect("chmod");
        let result = write_atomic(&path, b"new", PRIVATE_MODE);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("chmod back");
        // Root ignores directory modes, so the write only fails for other users.
        if result.is_err() {
            assert_eq!(fs::read(&path).expect("read"), b"old");
        }
        assert_eq!(names(&sub), ["privkey.pem"]);
    }

    #[test]
    fn write_refuses_a_symbolic_link_and_leaves_its_target_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        let link = dir.path().join("account.json");
        fs::write(&target, b"untouched").expect("seed");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let err = write_atomic(&link, b"secret", PRIVATE_MODE).expect_err("refused");
        assert!(matches!(err, Error::UnsafeFile { reason, .. } if reason == "is a symbolic link"));
        assert_eq!(fs::read(&target).expect("read"), b"untouched");
        assert_eq!(names(dir.path()), ["account.json", "target"]);
    }

    #[test]
    fn write_refuses_a_dangling_symbolic_link_and_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("account.json");
        std::os::unix::fs::symlink(dir.path().join("missing"), &link).expect("symlink");
        let err = write_atomic(&link, b"secret", PRIVATE_MODE).expect_err("refused");
        assert!(matches!(err, Error::UnsafeFile { reason, .. } if reason == "is a symbolic link"));
        assert!(!dir.path().join("missing").exists());
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).expect("mkdir");
        let err = write_atomic(&sub, b"secret", PRIVATE_MODE).expect_err("refused");
        assert!(
            matches!(err, Error::UnsafeFile { reason, .. } if reason == "is not a regular file")
        );
    }

    #[test]
    fn create_parent_makes_private_directories_and_keeps_existing_ones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a/b/account.json");
        super::create_parent(&path).expect("create");
        assert_eq!(mode(&dir.path().join("a/b")) & 0o077, 0);
        fs::set_permissions(dir.path().join("a/b"), fs::Permissions::from_mode(0o755))
            .expect("chmod");
        super::create_parent(&path).expect("again");
        assert_eq!(mode(&dir.path().join("a/b")), 0o755);
        // A file where the directory should be is an error, not a silent success.
        fs::write(dir.path().join("file"), b"x").expect("write");
        assert!(super::create_parent(&dir.path().join("file/account.json")).is_err());
    }

    #[test]
    fn read_requires_mode_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("account.json");
        write_atomic(&path, b"secret", PRIVATE_MODE).expect("write");
        assert_eq!(read_private(&path, 64).expect("read"), b"secret");
        for wide in [0o640, 0o604, 0o700, 0o400] {
            fs::set_permissions(&path, fs::Permissions::from_mode(wide)).expect("chmod");
            let err = read_private(&path, 64).expect_err("refused");
            assert!(
                matches!(err, Error::UnsafeFile { reason, .. } if reason == "mode must be 0600"),
                "{wide:o}"
            );
        }
    }

    #[test]
    fn read_refuses_a_symbolic_link_and_an_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        let link = dir.path().join("account.json");
        write_atomic(&target, b"secret", PRIVATE_MODE).expect("write");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let err = read_private(&link, 64).expect_err("refused");
        assert!(matches!(err, Error::UnsafeFile { reason, .. } if reason == "is a symbolic link"));
        let err = read_private(&target, 5).expect_err("refused");
        assert!(matches!(err, Error::UnsafeFile { reason, .. } if reason == "is too large"));
        assert!(matches!(
            read_private(&dir.path().join("missing"), 64),
            Err(Error::Io { .. })
        ));
    }
}
