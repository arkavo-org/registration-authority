//! File operations relative to an open directory, so that no later path
//! lookup can be redirected through a symlink. Every open of a file or
//! subdirectory uses `O_NOFOLLOW`, and checks run on the open descriptor.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Opens a directory by path. The path's last component may be a symlink
/// only when `follow` is set.
pub(crate) fn open_dir(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    let flags = if follow {
        DIR_FLAGS
    } else {
        DIR_FLAGS.union(OFlags::NOFOLLOW)
    };
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

/// The most symlinks a path may pass through.
const MAX_LINKS: usize = 40;

/// Flags for a directory that is only walked through. Where the system
/// has `O_PATH` it is used, so that a directory this user may search but
/// not list (`/home` with mode 0711) can be passed. Elsewhere the
/// directory must be readable.
#[cfg(any(target_os = "linux", target_os = "android"))]
const WALK_FLAGS: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const WALK_FLAGS: OFlags = DIR_FLAGS.union(OFlags::NOFOLLOW);

/// Why a name may not be looked up in a directory.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The directory belongs to neither root nor the running user.
    ForeignDirectory,
    /// The directory is writable by group or others and is not sticky.
    Shared,
}

/// The rule for looking a name up in a directory with this owner and
/// mode. `Ok(true)` means the directory is sticky and shared: a name in it
/// may be used only if it is missing or belongs to root or to `euid`.
fn directory_rule(owner: u32, mode: Mode, euid: u32) -> std::result::Result<bool, Refusal> {
    if !is_trusted(owner, euid) {
        return Err(Refusal::ForeignDirectory);
    }
    if !mode.intersects(Mode::WGRP | Mode::WOTH) {
        return Ok(false);
    }
    if mode.contains(Mode::SVTX) {
        return Ok(true);
    }
    Err(Refusal::Shared)
}

fn is_trusted(owner: u32, euid: u32) -> bool {
    owner == 0 || owner == euid
}

/// Opens the directory at `path`, creating what is missing with `mode`,
/// and takes no step that another user could have chosen.
///
/// The path is walked from `/` one name at a time, each looked up in the
/// directory opened before it. A name is looked up only in a directory
/// that is owned by root or by the running user and is not writable by
/// group or others. The one exception is a sticky directory such as
/// `/tmp`: there a name is used if it is missing (and is then created by
/// this user) or belongs to root or to the running user, because nobody
/// else can replace such an entry. A symlink found on the way is followed
/// under the same rule, so `/etc` on macOS works; the last name must not
/// be a symlink. `..` is a name like any other.
///
/// `what` names the directory in messages.
///
/// # Errors
/// Fails if a directory on the way belongs to another user or is writable
/// by group or others, or if the path cannot be opened or created.
pub(crate) fn create_trusted_dir(path: &Path, mode: u32, what: &str) -> Result<OwnedFd> {
    walk_trusted(path, Some(mode), false, what)?
        .ok_or_else(|| Error::Store(format!("{what} could not be created")))
}

/// Like [`create_trusted_dir`], but creates nothing: `None` if the
/// directory, or one on the way to it, is not there.
///
/// # Errors
/// As [`create_trusted_dir`].
pub(crate) fn find_trusted_dir(path: &Path, what: &str) -> Result<Option<OwnedFd>> {
    walk_trusted(path, None, false, what)
}

/// Like [`find_trusted_dir`], but the last name may be a symlink too. It
/// is followed under the same rule as every link before it: the link is
/// read only in a directory that passes the rule, in a sticky one only if
/// the link belongs to root or to the running user, and every name of its
/// target is looked up under the rule as well.
///
/// # Errors
/// As [`create_trusted_dir`].
pub(crate) fn find_trusted_dir_through_links(path: &Path, what: &str) -> Result<Option<OwnedFd>> {
    walk_trusted(path, None, true, what)
}

/// Requires that a name may be looked up or created in `dir` under the
/// rule of [`create_trusted_dir`]: the directory belongs to root or to the
/// running user and is not writable by group or others, or it is sticky.
/// `Ok(true)` means it is sticky and shared, so only entries of root or of
/// the running user may be used in it.
///
/// # Errors
/// Fails if the directory belongs to another user or is writable by group
/// or others without being sticky.
pub(crate) fn check_trusted_dir(dir: &OwnedFd, what: &str) -> Result<bool> {
    let stat =
        rustix::fs::fstat(dir).map_err(|err| Error::io(format!("cannot inspect {what}"), err))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(Error::Store(format!("{what} is not a directory")));
    }
    let euid = rustix::process::geteuid().as_raw();
    match directory_rule(stat.st_uid, Mode::from_raw_mode(stat.st_mode), euid) {
        Ok(sticky) => Ok(sticky),
        Err(Refusal::ForeignDirectory) => {
            Err(Error::Store(format!("{what} belongs to another user")))
        }
        Err(Refusal::Shared) => Err(Error::Store(format!(
            "{what} is writable by group or others"
        ))),
    }
}

/// Opens the directory `name` in `dir`, creating it with `mode` if it is
/// missing, under the rule of [`create_trusted_dir`]. `name` is never
/// followed as a symlink. `parent` and `what` name `dir` and the directory
/// opened in messages.
///
/// # Errors
/// Fails if `dir` may not be used under the rule, if `name` is a symlink,
/// or if `dir` is sticky and `name` belongs to another user.
pub(crate) fn ensure_trusted_dir_at(
    dir: &OwnedFd,
    name: &str,
    mode: u32,
    parent: &str,
    what: &str,
) -> Result<OwnedFd> {
    let entries_must_be_trusted = check_trusted_dir(dir, parent)?;
    let opened = ensure_dir_at(dir, name, mode)
        .map_err(|err| Error::io(format!("cannot open {what}"), err))?;
    if entries_must_be_trusted {
        // Checked on the descriptor: nobody else can replace an entry of
        // root or of this user in a sticky directory.
        let stat = rustix::fs::fstat(&opened)
            .map_err(|err| Error::io(format!("cannot inspect {what}"), err))?;
        if !is_trusted(stat.st_uid, rustix::process::geteuid().as_raw()) {
            return Err(Error::Store(format!(
                "{what} belongs to another user in a directory others can write to"
            )));
        }
    }
    Ok(opened)
}

fn walk_trusted(
    path: &Path,
    create: Option<u32>,
    follow_last: bool,
    what: &str,
) -> Result<Option<OwnedFd>> {
    let failed = |action: &str, at: &Path, err: io::Error| {
        Error::io(format!("cannot {action} {} for {what}", at.display()), err)
    };
    let not_utf8 = || Error::Usage(format!("the path of {what} is not UTF-8"));
    let absolute = std::path::absolute(path)
        .map_err(|err| Error::io(format!("cannot resolve the path of {what}"), err))?;
    let mut pending = path_names(&absolute);
    // Before anything is created.
    if pending.iter().any(|name| name.to_str().is_none()) {
        return Err(not_utf8());
    }
    let euid = rustix::process::geteuid().as_raw();

    let mut walked = PathBuf::from("/");
    let mut current = open_dir(&walked, true).map_err(|err| failed("open", &walked, err))?;
    let mut links = 0;
    while let Some(name) = pending.pop_front() {
        let last = pending.is_empty();
        let name = name.to_str().ok_or_else(not_utf8)?;

        // First the directory: may a name be looked up here at all?
        let here =
            rustix::fs::fstat(&current).map_err(|err| failed("inspect", &walked, err.into()))?;
        let entries_must_be_trusted =
            match directory_rule(here.st_uid, Mode::from_raw_mode(here.st_mode), euid) {
                Ok(sticky) => sticky,
                Err(Refusal::ForeignDirectory) => {
                    return Err(Error::Store(format!(
                        "{}, on the way to {what}, belongs to another user",
                        walked.display()
                    )));
                }
                Err(Refusal::Shared) => {
                    return Err(Error::Store(format!(
                        "{}, on the way to {what}, is writable by group or others",
                        walked.display()
                    )));
                }
            };

        // Then the name.
        let at = walked.join(name);
        let entry = match rustix::fs::statat(&current, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => {
                // Nothing is created on the way to a `..`: that path names
                // a directory that should be there already.
                let Some(mode) = create.filter(|_| pending.iter().all(|later| later != ".."))
                else {
                    return if create.is_some() {
                        Err(failed("open", &at, io::ErrorKind::NotFound.into()))
                    } else {
                        Ok(None)
                    };
                };
                current = ensure_dir_at(&current, name, mode)
                    .map_err(|err| failed("create", &at, err))?;
                walked = at;
                continue;
            }
            Err(err) => return Err(failed("inspect", &at, err.into())),
        };
        if entries_must_be_trusted && !is_trusted(entry.st_uid, euid) {
            return Err(Error::Store(format!(
                "{}, on the way to {what}, belongs to another user in a directory others can write to",
                at.display()
            )));
        }
        match FileType::from_raw_mode(entry.st_mode) {
            FileType::Directory => {
                let next = rustix::fs::openat(&current, name, WALK_FLAGS, Mode::empty())
                    .map_err(|err| failed("open", &at, err.into()))?;
                // The directory opened is the one that was inspected.
                let opened =
                    rustix::fs::fstat(&next).map_err(|err| failed("inspect", &at, err.into()))?;
                if (opened.st_dev, opened.st_ino) != (entry.st_dev, entry.st_ino) {
                    return Err(Error::Store(format!(
                        "{} changed while it was being opened",
                        at.display()
                    )));
                }
                current = next;
                if name == ".." {
                    walked.pop();
                } else {
                    walked = at;
                }
            }
            FileType::Symlink if last && !follow_last => {
                return Err(Error::Store(format!("{what} is a symlink")));
            }
            FileType::Symlink => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(Error::Store(format!(
                        "the path of {what} passes through too many symlinks"
                    )));
                }
                let target = rustix::fs::readlinkat(&current, name, Vec::new())
                    .map_err(|err| failed("read the link", &at, err.into()))?;
                let target = Path::new(OsStr::from_bytes(target.as_bytes()));
                if target.is_absolute() {
                    walked = PathBuf::from("/");
                    current =
                        open_dir(&walked, true).map_err(|err| failed("open", &walked, err))?;
                }
                for name in path_names(target).into_iter().rev() {
                    pending.push_front(name);
                }
            }
            _ => {
                return Err(Error::Store(format!("{} is not a directory", at.display())));
            }
        }
    }
    // The walk may hold the directory without the right to read it.
    let opened = rustix::fs::openat(
        &current,
        ".",
        DIR_FLAGS.union(OFlags::NOFOLLOW),
        Mode::empty(),
    )
    .map_err(|err| failed("open", &walked, err.into()))?;
    Ok(Some(opened))
}

/// The names of a path, in order, without the root and without `.`.
fn path_names(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::Prefix(_) | Component::RootDir | Component::CurDir => None,
        })
        .collect()
}

/// Opens `name` in `dir` as a directory, refusing a symlink.
pub(crate) fn open_dir_at(dir: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        dir,
        name,
        DIR_FLAGS.union(OFlags::NOFOLLOW),
        Mode::empty(),
    )?)
}

/// Creates `name` in `dir` if it is missing and opens it. A directory this
/// call creates gets exactly `mode`, whatever the umask. One that is
/// already there when this is called is opened as it is and not changed.
pub(crate) fn ensure_dir_at(dir: &OwnedFd, name: &str, mode: u32) -> io::Result<OwnedFd> {
    let created = match rustix::fs::mkdirat(dir, name, Mode::from_bits_truncate(mode_bits(mode))) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(err) => return Err(err.into()),
    };
    let fd = open_dir_at(dir, name)?;
    if created {
        // The mode is set through the descriptor. Somebody with write
        // access to `dir` could have moved another directory into the place
        // of the one made above, and nothing can prove this descriptor is
        // that one. What is checked is that it looks like it: owned by this
        // user and empty. So the most that can be done to certark here is
        // to have it set this mode on an empty directory of its own user.
        let stat = rustix::fs::fstat(&fd)?;
        if stat.st_uid != rustix::process::geteuid().as_raw() || !list_dir(&fd)?.is_empty() {
            return Err(io::Error::other(
                "the directory just created was replaced by another",
            ));
        }
        rustix::fs::fchmod(&fd, Mode::from_bits_truncate(mode_bits(mode)))?;
    }
    Ok(fd)
}

/// Requires `fd` to be a directory owned by the effective user and not
/// writable by group or others.
pub(crate) fn check_private_dir(fd: &OwnedFd, what: &str) -> Result<()> {
    let stat =
        rustix::fs::fstat(fd).map_err(|err| Error::io(format!("cannot inspect {what}"), err))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(Error::Store(format!("{what} is not a directory")));
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(Error::Store(format!(
            "{what} is not owned by the user running certark"
        )));
    }
    if Mode::from_raw_mode(stat.st_mode).intersects(Mode::WGRP | Mode::WOTH) {
        return Err(Error::Store(format!(
            "{what} is writable by group or others"
        )));
    }
    Ok(())
}

/// Creates a new file with exactly `mode`. Fails if anything is already at
/// that name, including a symlink. The mode is applied at creation, so a
/// private file is never readable by others, and then set again on the
/// descriptor so a wider mode is not narrowed by the umask.
pub(crate) fn create_file_at(dir: &OwnedFd, name: &str, mode: u32) -> io::Result<File> {
    let mode = Mode::from_bits_truncate(mode_bits(mode));
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )?;
    if let Err(err) = rustix::fs::fchmod(&fd, mode) {
        // Not left behind half made.
        let _ = rustix::fs::unlinkat(dir, name, AtFlags::empty());
        return Err(err.into());
    }
    Ok(File::from(fd))
}

/// Removes `name` if it is a regular file with one link that belongs to the
/// effective user and holds `expected` or the start of it, which is what a
/// run that was stopped while or after writing `expected` leaves. Returns
/// whether it did. Anything else is left alone.
///
/// The caller has checked that nobody else can replace entries of `dir`.
pub(crate) fn remove_own_partial_file_at(
    dir: &OwnedFd,
    name: &str,
    expected: &[u8],
) -> io::Result<bool> {
    let fd = match rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    let stat = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_nlink != 1
    {
        return Ok(false);
    }
    let mut held = Vec::new();
    File::from(fd)
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut held)?;
    if !expected.starts_with(&held) {
        return Ok(false);
    }
    rustix::fs::unlinkat(dir, name, AtFlags::empty())?;
    Ok(true)
}

/// Creates a new file, writes `bytes` and syncs it.
pub(crate) fn write_new_file_at(
    dir: &OwnedFd,
    name: &str,
    mode: u32,
    bytes: &[u8],
) -> io::Result<()> {
    let mut file = create_file_at(dir, name, mode)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Creates `name` complete or not at all, and never replaces an existing
/// file: the bytes go to a synced temporary file, which is then linked to
/// `name`. A link fails if `name` exists, and a run that stops half way
/// leaves no partial file under `name`.
pub(crate) fn create_complete_file_at(
    dir: &OwnedFd,
    name: &str,
    mode: u32,
    bytes: &[u8],
) -> io::Result<()> {
    let prefix = temporary_prefix(name);
    remove_leftovers(dir, &prefix, FileType::RegularFile)?;
    let temporary = format!("{prefix}{}", random_suffix()?);
    // The name is this call's own only once it has created it: a name that
    // was already taken is left alone.
    let mut file = create_file_at(dir, &temporary, mode)?;
    // Whatever happens after the temporary name exists, it is removed.
    let linked = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            Ok(rustix::fs::linkat(
                dir,
                temporary.as_str(),
                dir,
                name,
                AtFlags::empty(),
            )?)
        });
    let removed = match rustix::fs::unlinkat(dir, temporary.as_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(err) => Err(io::Error::from(err)),
    };
    linked?;
    removed?;
    sync_dir(dir)
}

/// The prefix of the temporary names [`create_complete_file_at`] uses for
/// `name`.
pub(crate) fn temporary_prefix(name: &str) -> String {
    format!(".{name}.tmp-")
}

/// Whether `name` is `prefix` followed by what [`random_suffix`] makes.
/// Nothing else is ever treated as a leftover of an earlier run.
pub(crate) fn is_temporary_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 16
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Removes what an interrupted run left in `dir`: entries of type `kind`
/// whose name is `prefix` and a random suffix.
pub(crate) fn remove_leftovers(dir: &OwnedFd, prefix: &str, kind: FileType) -> io::Result<()> {
    for entry in list_dir(dir)? {
        if is_temporary_name(&entry, prefix) && entry_kind_at(dir, &entry)? == Some(kind) {
            rustix::fs::unlinkat(dir, entry.as_str(), AtFlags::empty())?;
        }
    }
    Ok(())
}

/// Replaces `name` with a synced temporary file through one rename.
pub(crate) fn replace_file_at(
    dir: &OwnedFd,
    name: &str,
    mode: u32,
    bytes: &[u8],
) -> io::Result<()> {
    let temporary = format!(".{name}.tmp-{}", random_suffix()?);
    write_new_file_at(dir, &temporary, mode, bytes)?;
    if let Err(err) = rustix::fs::renameat(dir, temporary.as_str(), dir, name) {
        let _ = rustix::fs::unlinkat(dir, temporary.as_str(), AtFlags::empty());
        return Err(err.into());
    }
    sync_dir(dir)
}

/// Reads a private file: a regular file, owned by the effective user, with
/// no access for group or others, opened without following a symlink.
/// `Ok(None)` if there is no such file.
pub(crate) fn read_private_file_at(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    what: &str,
) -> Result<Option<Zeroizing<String>>> {
    let fd = match rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK) => {
            return Err(Error::Store(format!("{what} is a symlink")));
        }
        Err(err) => return Err(Error::io(format!("cannot open {what}"), err)),
    };
    let stat =
        rustix::fs::fstat(&fd).map_err(|err| Error::io(format!("cannot inspect {what}"), err))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Error::Store(format!("{what} is not a regular file")));
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(Error::Store(format!(
            "{what} is not owned by the user running certark"
        )));
    }
    if Mode::from_raw_mode(stat.st_mode).intersects(Mode::RWXG | Mode::RWXO) {
        return Err(Error::Store(format!(
            "{what} is accessible by group or others; expected mode 0600"
        )));
    }
    let mut raw = Zeroizing::new(Vec::new());
    File::from(fd)
        .take(max + 1)
        .read_to_end(&mut raw)
        .map_err(|err| Error::io(format!("cannot read {what}"), err))?;
    if raw.len() as u64 > max {
        return Err(Error::Store(format!("{what} is too large")));
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| Error::Store(format!("{what} is not text")))?;
    Ok(Some(Zeroizing::new(text)))
}

/// Flushes a directory's entries to disk.
pub(crate) fn sync_dir(dir: &OwnedFd) -> io::Result<()> {
    Ok(rustix::fs::fsync(dir)?)
}

/// Names in a directory, without `.` and `..`.
pub(crate) fn list_dir(dir: &OwnedFd) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    Ok(names)
}

/// Removes a directory of plain files, one level deep, without following
/// symlinks. This is the shape of a version or staging directory.
pub(crate) fn remove_flat_dir_at(dir: &OwnedFd, name: &str) -> io::Result<()> {
    match open_dir_at(dir, name) {
        Ok(fd) => {
            for entry in list_dir(&fd)? {
                rustix::fs::unlinkat(&fd, entry.as_str(), AtFlags::empty())?;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    }
    Ok(rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?)
}

/// Eight random bytes as hex, for temporary names.
pub(crate) fn random_suffix() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| io::Error::other("the random number generator failed"))?;
    Ok(arkavo_ca_api::keys::hex_lower(&bytes))
}

/// Whether `name` in `dir` exists, and if so whether it is a symlink.
pub(crate) fn entry_kind_at(dir: &impl AsFd, name: &str) -> io::Result<Option<FileType>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
fn mode_bits(mode: u32) -> rustix::fs::RawMode {
    // `mode_t` is 16 bits on these systems; permission bits always fit.
    rustix::fs::RawMode::try_from(mode & 0o7777).unwrap_or(0)
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
fn mode_bits(mode: u32) -> rustix::fs::RawMode {
    mode & 0o7777
}

#[cfg(test)]
mod tests {
    use rustix::fs::Mode;

    use super::{Refusal, directory_rule, is_trusted};

    /// The rule itself, for every kind of directory, including the cases a
    /// test without a second user cannot build on disk.
    #[test]
    fn a_name_is_looked_up_only_where_nobody_else_can_change_it() {
        const ME: u32 = 501;
        const OTHER: u32 = 502;
        let rule = |owner, mode| directory_rule(owner, Mode::from_bits_truncate(mode), ME);

        // Private to root or to this user: any name may be used.
        for owner in [0, ME] {
            for mode in [0o700, 0o711, 0o750, 0o755, 0o1755] {
                assert_eq!(rule(owner, mode), Ok(false), "{owner} {mode:o}");
            }
        }
        // Writable by group or others and not sticky: no name may be used.
        for owner in [0, ME] {
            for mode in [0o770, 0o775, 0o777, 0o757, 0o722] {
                assert_eq!(rule(owner, mode), Err(Refusal::Shared), "{owner} {mode:o}");
            }
        }
        // Sticky and shared, like /tmp: only trusted entries.
        for owner in [0, ME] {
            for mode in [0o1777, 0o1775, 0o1770] {
                assert_eq!(rule(owner, mode), Ok(true), "{owner} {mode:o}");
            }
        }
        // Another user's directory: never, whatever its mode.
        for mode in [0o700, 0o755, 0o777, 0o1777] {
            assert_eq!(
                rule(OTHER, mode),
                Err(Refusal::ForeignDirectory),
                "{mode:o}"
            );
        }

        // In a sticky directory, an entry of root or of this user is used
        // and one of anybody else is not.
        assert!(is_trusted(0, ME) && is_trusted(ME, ME));
        assert!(!is_trusted(OTHER, ME));
        // Root trusts only root.
        assert!(is_trusted(0, 0) && !is_trusted(ME, 0));
    }
}
