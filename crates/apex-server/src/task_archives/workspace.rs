//! File payloads are relative to the task owner's data directory. Never follow
//! a symlink or unpack a tar path directly into a live workspace.
use apex_db::task_archives::TaskArchiveSnapshot;
use rustix::fs::{AtFlags, CWD, Dir, Mode, OFlags, linkat, mkdirat, openat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use tar::{Builder, Entries, EntryType, Header};
use tempfile::NamedTempFile;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn directory(root: &File, path: &Path, create: bool) -> io::Result<File> {
    let mut current = root.try_clone()?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(invalid("invalid directory"));
        };
        if create {
            match mkdirat(&current, name, Mode::RWXU) {
                Ok(()) => current.sync_all()?,
                Err(Errno::EXIST) => (),
                Err(e) => return Err(e.into()),
            }
        }
        current = openat(
            &current,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
    }
    Ok(current)
}

fn child(dir: &File, name: &OsStr) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file: File = openat(dir, name, flags, Mode::empty())?.into();
    let meta = file.metadata()?;
    if !meta.is_dir() && (!meta.is_file() || meta.nlink() != 1) {
        return Err(invalid("workspace contains a special file or hard link"));
    }
    Ok(file)
}

fn visit(dir: &File, mut action: impl FnMut(&OsStr) -> io::Result<()>) -> io::Result<()> {
    for item in Dir::read_from(dir)? {
        let item = item?;
        let bytes = item.file_name().to_bytes();
        if bytes != b"." && bytes != b".." {
            action(OsStr::from_bytes(bytes))?;
        }
    }
    Ok(())
}

fn append<W: Write>(
    tar: &mut Builder<W>,
    mut file: File,
    path: &Path,
    total: &mut u64,
) -> io::Result<()> {
    if path.components().count() > 128 {
        return Err(invalid("workspace nesting exceeds 128 levels"));
    }
    let meta = file.metadata()?;
    let mut header = Header::new_gnu();
    if meta.is_dir() {
        header.set_entry_type(EntryType::Directory);
        header.set_mode(0o700);
        header.set_size(0);
        tar.append_data(&mut header, path, io::empty())?;
        visit(&file, |name| {
            append(tar, child(&file, name)?, &path.join(name), total)
        })?;
    } else {
        header.set_mode(0o600);
        header.set_size(meta.len());
        tar.append_data(&mut header, path, (&mut file).take(meta.len()))?;
        *total = total
            .checked_add(meta.len())
            .ok_or_else(|| invalid("archive size overflow"))?;
    }
    let after = file.metadata()?;
    if meta.len() != after.len() || meta.modified()? != after.modified()? {
        return Err(invalid("workspace changed during backup"));
    }
    Ok(())
}

fn roots(task: i64) -> [PathBuf; 2] {
    [
        format!("tasks/{task}").into(),
        format!("spill/tasks/{task}").into(),
    ]
}

pub(super) fn pack<W: Write>(
    tar: &mut Builder<W>,
    data: &Path,
    snapshot: &TaskArchiveSnapshot,
) -> io::Result<u64> {
    let root = File::open(data)?;
    let mut total = 0;
    for path in roots(snapshot.task_id) {
        match directory(&root, &path, false) {
            Ok(dir) => append(tar, dir, &path, &mut total)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    let transcripts = Path::new("transcripts");
    let prefix = format!("exp{}-", snapshot.exploration_id);
    match directory(&root, transcripts, false) {
        Ok(dir) => visit(&dir, |name| {
            if name.as_bytes().starts_with(prefix.as_bytes()) {
                let file = child(&dir, name)?;
                if file.metadata()?.is_dir() || name.as_bytes().ends_with(b".jsonl") {
                    append(tar, file, &transcripts.join(name), &mut total)?;
                }
            }
            Ok(())
        })?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    Ok(total)
}

fn allowed(path: &Path, snapshot: &TaskArchiveSnapshot) -> bool {
    if path.components().count() > 128
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return false;
    }
    if roots(snapshot.task_id)
        .iter()
        .any(|root| path.starts_with(root))
    {
        return true;
    }
    let Ok(relative) = path.strip_prefix("transcripts") else {
        return false;
    };
    let prefix = format!("exp{}-", snapshot.exploration_id);
    relative
        .iter()
        .next()
        .is_some_and(|name| name.as_bytes().starts_with(prefix.as_bytes()))
}

fn digest(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut hash = Sha256::new();
    io::copy(&mut reader, &mut hash)?;
    Ok(hash.finalize().to_vec())
}

pub(super) fn unpack<R: Read>(
    entries: Entries<'_, R>,
    snapshot: &TaskArchiveSnapshot,
    mut remaining: u64,
    destination: Option<&Path>,
) -> io::Result<()> {
    // Stage privately on the destination filesystem. Close each descriptor
    // after writing so the file count is independent of the process FD limit.
    let staging = destination.map(tempfile::tempdir_in).transpose()?;
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for entry in entries {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if !allowed(&path, snapshot) || !seen.insert(path.clone()) {
            return Err(invalid("invalid or duplicate workspace path"));
        }
        if entry.header().entry_type().is_dir() && entry.size() == 0 {
            dirs.push(path);
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(invalid("unsupported archive entry"));
        }
        let size = entry.size();
        remaining = remaining
            .checked_sub(size)
            .ok_or_else(|| invalid("archive size exceeded"))?;
        let copied = if let Some(dir) = &staging {
            let mut staged = NamedTempFile::new_in(dir.path())?;
            let n = io::copy(&mut entry, &mut staged)?;
            staged.as_file().sync_all()?;
            files.push((path, staged.into_temp_path()));
            n
        } else {
            io::copy(&mut entry, &mut io::sink())?
        };
        if copied != size {
            return Err(invalid("short workspace file"));
        }
    }
    if remaining != 0 {
        return Err(invalid("missing workspace data"));
    }
    let Some(data) = destination else {
        return Ok(());
    };
    let root = File::open(data)?;
    // Check all conflicts before publishing any files. Interrupted restores
    // can retry because matching copies are accepted and never overwritten.
    let mut missing = Vec::new();
    for (path, staged) in files {
        let parent = directory(&root, path.parent().unwrap(), true)?;
        match child(&parent, path.file_name().unwrap()) {
            Ok(existing) => {
                if digest(existing)? != digest(File::open(&staged)?)? {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("workspace conflict at {}", path.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing.push((path, staged)),
            Err(e) => return Err(e),
        }
    }
    for path in dirs {
        directory(&root, &path, true)?;
    }
    for (path, staged) in missing {
        let parent = directory(&root, path.parent().unwrap(), false)?;
        linkat(
            CWD,
            &*staged,
            &parent,
            path.file_name().unwrap(),
            AtFlags::empty(),
        )?;
        parent.sync_all()?;
    }
    Ok(())
}
