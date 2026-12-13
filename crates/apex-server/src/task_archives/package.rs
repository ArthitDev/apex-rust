use apex_db::task_archives::TaskArchiveSnapshot;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use tar::{Archive, Builder, Header};
use tempfile::NamedTempFile;

const ENTRY_NAME: &str = "snapshot.json";
const MAX_SNAPSHOT_SIZE: u64 = 1024 * 1024 * 1024;

pub(super) fn write(
    path: &Path,
    snapshot: &TaskArchiveSnapshot,
    data: &Path,
) -> Result<(String, i64, i64), String> {
    let json = serde_json::to_vec(snapshot)
        .map_err(|e| format!("serialize task archive snapshot: {e}"))?;
    if json.len() as u64 > MAX_SNAPSHOT_SIZE {
        return Err("task archive snapshot exceeds size limit".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "archive path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("create archive directory: {e}"))?;
    let mut temp =
        NamedTempFile::new_in(parent).map_err(|e| format!("create temporary archive: {e}"))?;
    let payload_size;
    {
        let encoder = GzEncoder::new(temp.as_file_mut(), Compression::default());
        let mut builder = Builder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_size(json.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        builder
            .append_data(&mut header, ENTRY_NAME, json.as_slice())
            .map_err(|e| format!("write snapshot tar entry: {e}"))?;
        payload_size = super::workspace::pack(&mut builder, data, snapshot)
            .map_err(|e| format!("pack workspace: {e}"))?;
        let encoder = builder
            .into_inner()
            .map_err(|e| format!("finish snapshot tar: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("finish snapshot gzip: {e}"))?;
    }
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("sync temporary archive: {e}"))?;
    let compressed_size = temp
        .as_file()
        .metadata()
        .map_err(|e| format!("stat temporary archive: {e}"))?
        .len();
    let mut hasher = Sha256::new();
    let mut file = File::open(temp.path()).map_err(|e| format!("read temporary archive: {e}"))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("hash temporary archive: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    // A hard link publishes atomically and fails if the destination already exists.
    fs::hard_link(temp.path(), path)
        .map_err(|e| format!("publish archive without overwrite: {e}"))?;
    temp.close()
        .map_err(|e| format!("remove temporary archive: {e}"))?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync archive directory: {e}"))?;
    Ok((
        hex::encode(hasher.finalize()),
        i64::try_from(payload_size + json.len() as u64).map_err(|_| "archive too large")?,
        compressed_size as i64,
    ))
}

pub(super) fn read(
    path: &Path,
    sha256: &str,
    original_size: i64,
    compressed_size: i64,
    restore: Option<(&Path, i64)>,
) -> Result<TaskArchiveSnapshot, String> {
    if original_size < 0 || compressed_size < 0 {
        return Err("invalid task archive size metadata".into());
    }
    let metadata = fs::metadata(path).map_err(|e| format!("stat task archive: {e}"))?;
    if metadata.len() != compressed_size as u64 {
        return Err("task archive compressed size mismatch".into());
    }
    let mut file = File::open(path).map_err(|e| format!("open task archive: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read task archive: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hex::encode(hasher.finalize()) != sha256 {
        return Err("task archive SHA-256 mismatch".into());
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind task archive: {e}"))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let mut entries = archive
        .entries()
        .map_err(|e| format!("read task archive tar: {e}"))?;
    let mut entry = entries
        .next()
        .ok_or_else(|| "task archive is missing snapshot.json".to_string())?
        .map_err(|e| format!("read task archive entry: {e}"))?;
    if entry
        .path()
        .map_err(|e| format!("read task archive entry path: {e}"))?
        != Path::new(ENTRY_NAME)
    {
        return Err("task archive entry must be snapshot.json".into());
    }
    if !entry.header().entry_type().is_file()
        || entry.size() > original_size as u64
        || entry.size() > MAX_SNAPSHOT_SIZE
    {
        return Err("invalid task archive snapshot entry".into());
    }
    let snapshot_size = entry.size();
    let mut json = Vec::with_capacity(snapshot_size as usize);
    entry
        .by_ref()
        .take(MAX_SNAPSHOT_SIZE + 1)
        .read_to_end(&mut json)
        .map_err(|e| format!("decode task archive entry: {e}"))?;
    if json.len() as u64 != snapshot_size {
        return Err("task archive original size mismatch".into());
    }
    drop(entry);
    let snapshot: TaskArchiveSnapshot =
        serde_json::from_slice(&json).map_err(|e| format!("parse task archive snapshot: {e}"))?;
    if let Some((_, task_id)) = restore {
        if task_id != snapshot.task_id {
            return Err("archive task mismatch".into());
        }
    }
    super::workspace::unpack(
        entries,
        &snapshot,
        original_size as u64 - snapshot_size,
        restore.map(|(data, _)| data),
    )
    .map_err(|e| format!("read workspace: {e}"))?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::io::Write;

    fn sample() -> TaskArchiveSnapshot {
        TaskArchiveSnapshot {
            format_version: 3,
            created_at: Utc::now(),
            task_id: 4,
            exploration_id: 5,
            source_task_ids: vec![4],
            hosts: vec![],
            exclusive_hosts: vec![],
            exclusive_asset_ids: vec![],
            tables: HashMap::new(),
            streamed_tables: HashMap::new(),
            data_counts: HashMap::new(),
            aggregate_stats: HashMap::new(),
        }
    }

    #[test]
    fn round_trip_and_refuse_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.tar.gz");
        let (sum, raw, zipped) = write(&path, &sample(), dir.path()).unwrap();
        let decoded = read(&path, &sum, raw, zipped, None).unwrap();
        assert_eq!(decoded.task_id, 4);
        assert!(write(&path, &sample(), dir.path()).is_err());
    }

    #[test]
    fn detects_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.tar.gz");
        let (sum, raw, zipped) = write(&path, &sample(), dir.path()).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .write_all(b"bad")
            .unwrap();
        assert!(read(&path, &sum, raw, zipped, None).is_err());
    }

    #[test]
    fn task_files_are_scoped_and_restorable_twice() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let path = data.join("archive.tar.gz");
        let transcripts = data.join("transcripts");
        fs::create_dir_all(&transcripts).unwrap();
        fs::write(transcripts.join("exp5-main.jsonl"), b"record").unwrap();
        fs::write(transcripts.join("exp51-main.jsonl"), b"other").unwrap();
        let (sum, raw, zipped) = write(&path, &sample(), data).unwrap();
        fs::remove_dir_all(&transcripts).unwrap();
        assert!(read(&path, &sum, raw, zipped, Some((data, 9))).is_err());
        assert!(!transcripts.exists());
        for _ in 0..2 {
            read(&path, &sum, raw, zipped, Some((data, 4))).unwrap();
            assert_eq!(
                fs::read(transcripts.join("exp5-main.jsonl")).unwrap(),
                b"record"
            );
            assert!(!transcripts.join("exp51-main.jsonl").exists());
        }
    }

    #[test]
    fn refuse_links_on_capture_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let path = data.join("archive.tar.gz");
        let task = data.join("tasks/4");
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(&task).unwrap();
        let file = task.join("data");
        std::os::unix::fs::symlink(outside.path(), &file).unwrap();
        assert!(write(&path, &sample(), data).is_err());
        fs::remove_file(&file).unwrap();
        fs::write(&file, b"content").unwrap();
        let (sum, raw, zipped) = write(&path, &sample(), data).unwrap();
        fs::remove_dir_all(&task).unwrap();
        std::os::unix::fs::symlink(outside.path(), &task).unwrap();
        assert!(read(&path, &sum, raw, zipped, Some((data, 4))).is_err());
        assert!(!outside.path().join("data").exists());
    }
}
