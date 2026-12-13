mod package;
mod workspace;

use apex_archivestore::Store as ArchiveStore;
use apex_db::task_archives::{ARCHIVING, DELETING, RESTORING, TaskArchive};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::Server;

pub const TASK_ARCHIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArchiveBatchRequest {
    #[serde(default)]
    pub task_ids: Vec<i64>,
    #[serde(default)]
    pub archive_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveBatchItem {
    pub id: String,
    pub ok: bool,
    pub queued: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_id: Option<i64>,
}

/// Orchestrates background task archive, restore, and delete jobs, wiring
/// `apex_archivestore` (optional S3 backend) and `apex_db::task_archives`.
pub struct TaskArchiveManager {
    store: Option<Arc<ArchiveStore>>,
    store_err: Option<String>,
    wake: Notify,
    cancel: CancellationToken,
}

impl TaskArchiveManager {
    pub fn from_env() -> Arc<Self> {
        let (store, store_err) = match ArchiveStore::from_env() {
            Ok(Some(s)) => {
                info!(
                    "[task-archive] S3 object storage enabled with SHA-256 readback verification"
                );
                (Some(Arc::new(s)), None)
            }
            Ok(None) => (None, None),
            Err(err) => {
                warn!(err = %err, "[task-archive] storage configuration error");
                (None, Some(err.to_string()))
            }
        };
        Arc::new(Self {
            store,
            store_err,
            wake: Notify::new(),
            cancel: CancellationToken::new(),
        })
    }

    pub fn store(&self) -> Option<&Arc<ArchiveStore>> {
        self.store.as_ref()
    }

    pub fn store_error(&self) -> Option<&str> {
        self.store_err.as_deref()
    }

    pub fn notify_worker(&self) {
        self.wake.notify_one();
    }

    pub fn stop(&self) {
        self.cancel.cancel();
        self.wake.notify_one();
    }

    pub fn start(self: &Arc<Self>, srv: Arc<Server>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.run(srv).await;
        })
    }

    pub async fn run(&self, srv: Arc<Server>) {
        if let Err(err) = srv.db().recover_task_archive_jobs().await {
            warn!(err = %err, "[task-archive] failed to recover in-flight archive jobs");
        }
        let mut ticker = tokio::time::interval(TASK_ARCHIVE_POLL_INTERVAL);
        loop {
            match self.run_one_job(&srv).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(err) => warn!(err = %err, "[task-archive] worker error"),
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = self.wake.notified() => {}
                _ = ticker.tick() => {}
            }
        }
    }

    /// Claims and executes at most one queued archive/restore/delete job.
    /// Returns `Ok(true)` if a job was processed, `Ok(false)` if none was queued.
    pub async fn run_one_job(&self, srv: &Server) -> Result<bool, String> {
        if self.cancel.is_cancelled() {
            return Ok(false);
        }
        let job = srv
            .db()
            .claim_task_archive_job()
            .await
            .map_err(|e| e.to_string())?;
        let Some(job) = job else {
            return Ok(false);
        };
        if let Err(run_err) = self.execute_job(srv, &job).await {
            srv.db()
                .fail_task_archive_job(job.id, &job.state, Some(&run_err))
                .await
                .map_err(|e| {
                    format!("archive job {}: {run_err}; recording failure: {e}", job.id)
                })?;
            return Err(format!("archive job {} ({}): {run_err}", job.id, job.state));
        }
        self.notify_worker();
        Ok(true)
    }

    async fn execute_job(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        match job.state.as_str() {
            ARCHIVING => self.archive_task(srv, job).await,
            RESTORING => self.restore_archive(srv, job).await,
            DELETING => self.delete_archive(srv, job).await,
            other => Err(format!("unknown claimed archive state {other:?}")),
        }
    }

    async fn archive_task(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        if let Some(err) = &self.store_err {
            return Err(err.clone());
        }
        srv.engine.cancel_task(job.task_id);
        let db = srv.db();
        db.update_task_archive_progress(job.id, "snapshot_database", 20)
            .await
            .map_err(|e| e.to_string())?;
        let snapshot = db
            .snapshot_task_archive(job.task_id)
            .await
            .map_err(|e| e.to_string())?;
        let root = task_archive_dir(&srv.data_dir);
        tokio::fs::create_dir_all(&root)
            .await
            .map_err(|e| e.to_string())?;
        let staging = tempfile::tempdir_in(&root).map_err(|e| e.to_string())?;
        let file = staging.path().join("snapshot.tar.gz");
        let data = srv.mgr.data_dir().to_owned();
        let (verified, checksum, raw, compressed) = tokio::task::spawn_blocking(move || {
            let (checksum, raw, compressed) = package::write(&file, &snapshot, &data)?;
            drop(snapshot);
            let verified = package::read(&file, &checksum, raw, compressed, None)?;
            Ok::<_, String>((verified, checksum, raw, compressed))
        })
        .await
        .map_err(|e| e.to_string())??;

        let file = staging.path().join("snapshot.tar.gz");
        let location = if let Some(store) = &self.store {
            let uri = store
                .uri(job.task_id, job.id, &checksum)
                .replace(".tar.zst", ".tar.gz");
            store
                .upload(&self.cancel, &uri, &file, &checksum)
                .await
                .map_err(|e| e.to_string())?;
            uri
        } else {
            // A retry must never replace a package from an uncertain previous commit.
            let path = root.join(format!(
                "task-{}-archive-{}-{checksum}.tar.gz",
                job.task_id, job.id
            ));
            tokio::fs::hard_link(&file, &path)
                .await
                .map_err(|e| e.to_string())?;
            tokio::fs::File::open(&root)
                .await
                .map_err(|e| e.to_string())?
                .sync_all()
                .await
                .map_err(|e| e.to_string())?;
            path.into_os_string()
                .into_string()
                .map_err(|_| "invalid archive path")?
        };
        // Keep the durable copy on an ambiguous commit failure.
        db.complete_task_archive(job.id, &verified, &location, &checksum, raw, compressed)
            .await
            .map_err(|e| e.to_string())
    }

    async fn restore_archive(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        let db = srv.db();
        // On recovery after a committed restore, retry only cleanup.
        if !db
            .is_task_archive_restored(job.id)
            .await
            .map_err(|e| e.to_string())?
        {
            let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
            let path = if job.archive_path.starts_with("s3://") {
                let file = temp.path().join("snapshot.tar.gz");
                let store = self.remote_store(job)?;
                let size =
                    usize::try_from(job.compressed_size).map_err(|_| "invalid archive size")?;
                store
                    .download(&self.cancel, &job.archive_path, &file, &job.sha256, size)
                    .await
                    .map_err(|e| e.to_string())?;
                file
            } else {
                local_package_path(&srv.data_dir, job)?
            };
            let checksum = job.sha256.clone();
            let (raw, compressed) = (job.original_size, job.compressed_size);
            let data = srv.mgr.data_dir().to_owned();
            let task_id = job.task_id;
            let snapshot = tokio::task::spawn_blocking(move || {
                package::read(&path, &checksum, raw, compressed, Some((&data, task_id)))
            })
            .await
            .map_err(|e| e.to_string())??;
            db.restore_task_archive(job.id, &snapshot, job.remaining_timeout_seconds)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.remove_package(srv, job).await?;
        db.complete_task_archive_restore(job.id)
            .await
            .map_err(|e| e.to_string())
    }

    fn remote_store(&self, job: &TaskArchive) -> Result<&ArchiveStore, String> {
        let store = self.store.as_deref().ok_or("archive store unavailable")?;
        let expected = store.uri(job.task_id, job.id, &job.sha256);
        if job.archive_path != expected
            && job.archive_path != expected.replace(".tar.zst", ".tar.gz")
        {
            return Err("archive location does not match this task".into());
        }
        Ok(store)
    }

    async fn remove_package(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        if job.archive_path.starts_with("s3://") {
            return self
                .remote_store(job)?
                .delete(&job.archive_path)
                .await
                .map_err(|e| e.to_string());
        }
        let path = local_package_path(&srv.data_dir, job)?;
        match tokio::fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn delete_archive(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        srv.db()
            .delete_task_archive_with_cleanup(job.id, self.remove_package(srv, job))
            .await
            .map_err(|e| e.to_string())
    }
}

fn local_package_path(data_dir: &Path, job: &TaskArchive) -> Result<PathBuf, String> {
    let path = PathBuf::from(&job.archive_path);
    let expected = task_archive_dir(data_dir).join(format!(
        "task-{}-archive-{}-{}.tar.gz",
        job.task_id, job.id, job.sha256
    ));
    if job.sha256.len() != 64
        || !job.sha256.bytes().all(|c| c.is_ascii_hexdigit())
        || (path != expected && path != task_archive_path(data_dir, job.id, job.task_id))
    {
        return Err("invalid local archive location".into());
    }
    Ok(path)
}

pub fn task_archive_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("archives")
}

pub fn task_archive_path(data_dir: &Path, archive_id: i64, task_id: i64) -> PathBuf {
    task_archive_dir(data_dir).join(format!("task-{task_id}-archive-{archive_id}.tar.gz"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_paths_are_deterministic() {
        let base = Path::new("/tmp/apex-data");
        assert_eq!(
            task_archive_dir(base),
            PathBuf::from("/tmp/apex-data/archives")
        );
        assert_eq!(
            task_archive_path(base, 12, 99),
            PathBuf::from("/tmp/apex-data/archives/task-99-archive-12.tar.gz")
        );
    }
}
