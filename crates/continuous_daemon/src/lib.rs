// SPDX-License-Identifier: Apache-2.0

//! Continuous-fuzzing on-prem daemon.
//!
//! In-process scheduler that accepts fuzz-job submissions, queues
//! them, and dispatches them to a worker pool that spawns the
//! configured `bhf fuzz` command per job. Jobs are persisted
//! to `<data_dir>/jobs.jsonl` so a daemon restart can recover the
//! known job set (state is reset to Queued for jobs that were
//! Running at shutdown — in-flight work is assumed lost).
//!
//! Tracks issue #303. The HTTP/JSON-RPC front end + web UI from
//! the original issue body are deliberately out of scope for v0.1
//! — the focus here is the scheduler + job model the
//! `crates/daemon` JSON-RPC server (or any other front end) plugs
//! into via the `Scheduler::submit` / `Scheduler::list_jobs`
//! surface.

mod health;
mod results_refresh;
mod storage_lock;

pub use health::{PersistencePhase, SchedulerHealth, StorageFault};

use results_refresh::ResultsRefresh;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a cancelled job has to end by itself: `bhf fuzz` saves what it has
/// found within 10 s of being told to stop.
const JOB_STOP_GRACE: Duration = Duration::from_secs(12);
/// The `--time` of a job that has no budget: without one, `bhf fuzz` ends after
/// a few hundred executions.
const UNTIL_CANCELLED: &str = "87600h";
/// How long past the child shutdown timeout dropping a [`Scheduler`] waits
/// for its threads (#272): a worker stops its job within the shutdown
/// timeout, and one still busy past this (posting a webhook, say) finishes
/// in the background.
const SHUTDOWN_SLACK: Duration = Duration::from_secs(1);
const DEFAULT_JOB_WALL_GRACE: Duration = Duration::from_secs(30);
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_WORKERS: u32 = 64;

/// Bounds on in-memory history, waiting work, and the persisted JSONL snapshot.
/// Completed jobs are retained; reaching the history cap requires an explicit
/// export/rotation operation rather than silently deleting audit history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerLimits {
    pub max_jobs: usize,
    pub max_queued_jobs: usize,
    pub max_snapshot_bytes: usize,
    pub max_job_bytes: usize,
    pub max_list_page: usize,
}

impl Default for SchedulerLimits {
    fn default() -> Self {
        Self {
            max_jobs: 10_000,
            max_queued_jobs: 1_024,
            max_snapshot_bytes: 64 * 1024 * 1024,
            max_job_bytes: 64 * 1024,
            max_list_page: 1_000,
        }
    }
}

impl SchedulerLimits {
    fn valid(self) -> bool {
        self.max_jobs > 0
            && self.max_queued_jobs > 0
            && self.max_snapshot_bytes > 0
            && self.max_job_bytes > 0
            && self.max_list_page > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzJob {
    pub job_id: String,
    pub project_dir: PathBuf,
    pub harness_id: String,
    pub time_budget_secs: u64,
    pub state: JobState,
    /// The tenant that submitted the job (#385). Only it and the other
    /// tenants of its workspace see and cancel the job. `None` for a local
    /// caller, and for a job recorded before tenants were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// The workspace root of the tenant that submitted the job (#385).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<PathBuf>,
    /// Why the job failed, when the scheduler knows: a job a stopped
    /// scheduler left running (#385).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Who submits or looks at jobs (#385): a tenant, and the workspace root it
/// works in. A job is its submitter's and its workspace's: a tenant sees and
/// cancels a job it submitted or one submitted in the same workspace root
/// (an operator's job, by the workspace's viewer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOwner {
    pub tenant: String,
    pub workspace: PathBuf,
}

/// The longest [`FuzzJob::reason`] the scheduler records.
const MAX_REASON_BYTES: usize = 256;

/// The directory of the running jobs' process ids, in the data dir (#385).
const RUNNING_DIR: &str = "running";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Complete,
    Failed,
    /// Cancelled with [`Scheduler::cancel`] before it finished (#271).
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    pub data_dir: PathBuf,
    pub max_concurrent_jobs: u32,
    pub bhf_bin: PathBuf,
    pub webhook_url: Option<String>,
    pub poll_interval: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("data dir does not exist: {0}")]
    DataDirMissing(PathBuf),
    #[error("scheduler data directory is already owned by another instance: {0}")]
    DataDirInUse(PathBuf),
    #[error("bhf binary not found: {0}")]
    BinMissing(PathBuf),
    #[error("scheduler already shut down")]
    Shutdown,
    #[error("job ID space exhausted")]
    IdExhausted,
    #[error("no job {0}")]
    UnknownJob(String),
    #[error("invalid job time budget: {0}")]
    InvalidBudget(String),
    #[error("invalid scheduler limits")]
    InvalidLimits,
    #[error("scheduler capacity exceeded: {0}")]
    Capacity(&'static str),
    #[error("invalid jobs snapshot {} at line {line}: {reason}", path.display())]
    CorruptJobs {
        path: PathBuf,
        line: usize,
        reason: String,
    },
    #[error("durability of job {job_id} is uncertain after replacing jobs snapshot: {source}; restart the scheduler before submitting again")]
    DurabilityUncertain {
        job_id: String,
        #[source]
        source: std::io::Error,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Scheduler handle. Construction spawns a background worker
/// thread that drains the queue. Drop the scheduler to stop the
/// thread (Drop sends a shutdown signal and joins).
pub struct Scheduler {
    state: Arc<SharedState>,
    workers: Vec<JoinHandle<()>>,
    refresh: Arc<ResultsRefresh>,
    refresher: Option<JoinHandle<()>>,
    data_dir: PathBuf,
    job_wall_grace: Duration,
    limits: SchedulerLimits,
    shutdown_timeout: Duration,
    // Retained until every worker has stopped (by Drop, or by the thread a
    // Drop past its deadline leaves them to). The pathname is never removed.
    storage_lease: Option<storage_lock::StorageLease>,
}

struct SharedState {
    inner: Mutex<InnerState>,
    cv: Condvar,
}

struct InnerState {
    queue: VecDeque<FuzzJob>,
    seen: Vec<FuzzJob>,
    /// Running jobs a [`Scheduler::cancel`] asked their worker to stop.
    cancel_requested: HashSet<String>,
    shutdown: bool,
    next_id: u64,
    snapshot_bytes_reserved: usize,
    storage_fault: Option<StorageFault>,
}

impl Scheduler {
    pub fn start(config: &DaemonConfig) -> Result<Self, DaemonError> {
        Self::start_with_shutdown_timeout(config, DEFAULT_SHUTDOWN_TIMEOUT)
    }

    /// Start a scheduler with a bound on waiting for an interrupted fuzz child
    /// to exit after its process tree is killed. The normal `start` path uses
    /// a two-second bound.
    pub fn start_with_shutdown_timeout(
        config: &DaemonConfig,
        shutdown_timeout: Duration,
    ) -> Result<Self, DaemonError> {
        Self::start_with_limits(config, shutdown_timeout, DEFAULT_JOB_WALL_GRACE)
    }

    /// As `start_with_shutdown_timeout`, with an explicit allowance beyond a
    /// positive job's requested fuzz time for build/setup and child cleanup.
    /// A zero job budget remains unlimited until shutdown.
    pub fn start_with_limits(
        config: &DaemonConfig,
        shutdown_timeout: Duration,
        job_wall_grace: Duration,
    ) -> Result<Self, DaemonError> {
        Self::start_with_resource_limits(
            config,
            shutdown_timeout,
            job_wall_grace,
            SchedulerLimits::default(),
        )
    }

    pub fn start_with_resource_limits(
        config: &DaemonConfig,
        shutdown_timeout: Duration,
        job_wall_grace: Duration,
        limits: SchedulerLimits,
    ) -> Result<Self, DaemonError> {
        if !limits.valid() {
            return Err(DaemonError::InvalidLimits);
        }
        if config.max_concurrent_jobs > MAX_CONCURRENT_WORKERS {
            return Err(DaemonError::Capacity("worker threads"));
        }
        if config.poll_interval.is_zero() {
            return Err(DaemonError::InvalidLimits);
        }
        if !config.data_dir.is_dir() {
            return Err(DaemonError::DataDirMissing(config.data_dir.clone()));
        }
        if !config.bhf_bin.is_file() {
            return Err(DaemonError::BinMissing(config.bhf_bin.clone()));
        }
        // Lock before inspecting/recovering history, not merely before writing it.
        let storage_lease = storage_lock::acquire(&config.data_dir)?;
        let state = Arc::new(SharedState {
            inner: Mutex::new(InnerState {
                queue: VecDeque::new(),
                seen: Vec::new(),
                shutdown: false,
                next_id: 0,
                snapshot_bytes_reserved: 0,
                storage_fault: None,
                cancel_requested: HashSet::new(),
            }),
            cv: Condvar::new(),
        });

        // Restore from disk if the previous run persisted any jobs.
        let jobs_path = config.data_dir.join("jobs.jsonl");
        if let Some(snapshot) = storage_lock::open_snapshot(&jobs_path)? {
            let mut bytes = Vec::new();
            snapshot
                .take(limits.max_snapshot_bytes.saturating_add(1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > limits.max_snapshot_bytes {
                return Err(DaemonError::Capacity("jobs snapshot bytes"));
            }
            let mut guard = state.inner.lock().unwrap_or_else(|p| p.into_inner());
            let mut seen_ids = HashSet::new();
            let mut orphaned = false;
            let line_count = bytes.split(|b| *b == b'\n').count();
            for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
                if line.is_empty() && index + 1 == line_count {
                    continue;
                }
                let line_number = index + 1;
                let corrupt = |reason: String| DaemonError::CorruptJobs {
                    path: jobs_path.clone(),
                    line: line_number,
                    reason,
                };
                if line.len() > limits.max_job_bytes {
                    return Err(DaemonError::Capacity("job record bytes"));
                }
                if guard.seen.len() >= limits.max_jobs {
                    return Err(DaemonError::Capacity("retained jobs"));
                }
                let mut job = serde_json::from_slice::<FuzzJob>(line)
                    .map_err(|error| corrupt(error.to_string()))?;
                let number = job
                    .job_id
                    .strip_prefix("J-")
                    .filter(|value| {
                        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| corrupt(format!("invalid job ID {:?}", job.job_id)))?;
                if !seen_ids.insert(number) {
                    return Err(corrupt(format!(
                        "duplicate numeric job ID {:?}",
                        job.job_id
                    )));
                }
                guard.next_id = guard.next_id.max(number.checked_add(1).ok_or_else(|| {
                    corrupt(format!("job ID {:?} exhausts ID space", job.job_id))
                })?);
                validate_wall_budget(job.time_budget_secs, job_wall_grace)
                    .map_err(|error| corrupt(error.to_string()))?;
                // #385: a job is left running only by a scheduler that
                // stopped without stopping it (a clean stop queues it again).
                if matches!(job.state, JobState::Running) {
                    job.state = JobState::Failed;
                    job.reason = Some(reconcile_orphan(&config.data_dir, &job));
                    orphaned = true;
                }
                let needs_requeue = matches!(job.state, JobState::Queued);
                let reserved = reserved_job_bytes(&job)?;
                if reserved > limits.max_job_bytes
                    || guard.snapshot_bytes_reserved.saturating_add(reserved)
                        > limits.max_snapshot_bytes
                {
                    return Err(DaemonError::Capacity("jobs snapshot bytes"));
                }
                if needs_requeue && guard.queue.len() >= limits.max_queued_jobs {
                    return Err(DaemonError::Capacity("queued jobs"));
                }
                guard.snapshot_bytes_reserved += reserved;
                guard.seen.push(job.clone());
                if needs_requeue {
                    guard.queue.push_back(job);
                }
            }
            if orphaned {
                persist_jobs(&config.data_dir, &guard.seen).map_err(|failure| failure.error)?;
            }
        }

        let refresh = Arc::new(ResultsRefresh::default());
        let refresher = {
            let state_ref = Arc::clone(&state);
            let refresh_ref = Arc::clone(&refresh);
            std::thread::Builder::new()
                .name("bhf-results-refresh".to_owned())
                .spawn(move || refresh_loop(&state_ref, &refresh_ref))?
        };
        let mut workers = Vec::new();
        for _ in 0..config.max_concurrent_jobs.max(1) {
            let state_ref = Arc::clone(&state);
            let refresh_ref = Arc::clone(&refresh);
            let data_dir = config.data_dir.clone();
            let bin = config.bhf_bin.clone();
            let poll = config.poll_interval;
            let webhook = config.webhook_url.clone();
            let worker = std::thread::Builder::new().spawn(move || {
                worker_loop(
                    state_ref,
                    refresh_ref,
                    data_dir,
                    bin,
                    poll,
                    webhook,
                    shutdown_timeout,
                    job_wall_grace,
                );
            });
            match worker {
                Ok(handle) => workers.push(handle),
                Err(error) => {
                    {
                        let mut guard = state.inner.lock().unwrap_or_else(|p| p.into_inner());
                        guard.shutdown = true;
                        state.cv.notify_all();
                    }
                    for handle in workers {
                        let _ = handle.join();
                    }
                    stop_refresher(&refresh, refresher);
                    return Err(DaemonError::Io(error));
                }
            }
        }
        Ok(Self {
            state,
            workers,
            refresh,
            refresher: Some(refresher),
            data_dir: config.data_dir.clone(),
            job_wall_grace,
            limits,
            shutdown_timeout,
            storage_lease: Some(storage_lease),
        })
    }

    /// Queue a fuzz job. Returns the assigned job_id. The job will
    /// be picked up by a worker thread on the next poll cycle.
    pub fn submit(
        &self,
        project_dir: PathBuf,
        harness_id: String,
        time_budget: Duration,
    ) -> Result<String, DaemonError> {
        self.submit_with_persistence(None, project_dir, harness_id, time_budget, persist_jobs)
    }

    /// [`Scheduler::submit`] for `owner` (#385), which the job records: only
    /// it and its workspace's tenants see it ([`Scheduler::list_jobs_as`])
    /// and cancel it ([`Scheduler::cancel_as`]).
    pub fn submit_as(
        &self,
        owner: Option<JobOwner>,
        project_dir: PathBuf,
        harness_id: String,
        time_budget: Duration,
    ) -> Result<String, DaemonError> {
        self.submit_with_persistence(owner, project_dir, harness_id, time_budget, persist_jobs)
    }

    fn submit_with_persistence<F>(
        &self,
        owner: Option<JobOwner>,
        project_dir: PathBuf,
        harness_id: String,
        time_budget: Duration,
        persist: F,
    ) -> Result<String, DaemonError>
    where
        F: FnOnce(&Path, &[FuzzJob]) -> Result<(), PersistFailure>,
    {
        let mut guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.shutdown {
            return Err(DaemonError::Shutdown);
        }
        if guard.seen.len() >= self.limits.max_jobs {
            return Err(DaemonError::Capacity("retained jobs"));
        }
        if guard.queue.len() >= self.limits.max_queued_jobs {
            return Err(DaemonError::Capacity("queued jobs"));
        }
        if project_dir
            .as_os_str()
            .len()
            .saturating_add(harness_id.len())
            .saturating_add(owner.as_ref().map_or(0, |owner| {
                owner
                    .tenant
                    .len()
                    .saturating_add(owner.workspace.as_os_str().len())
            }))
            > self.limits.max_job_bytes
        {
            return Err(DaemonError::Capacity("job record bytes"));
        }
        let budget_secs = rounded_budget_secs(time_budget)?;
        validate_wall_budget(budget_secs, self.job_wall_grace)?;
        let next_id = guard
            .next_id
            .checked_add(1)
            .ok_or(DaemonError::IdExhausted)?;
        let job_id = format!("J-{:06}", guard.next_id);
        let job = FuzzJob {
            job_id: job_id.clone(),
            project_dir,
            harness_id,
            time_budget_secs: budget_secs,
            state: JobState::Queued,
            tenant: owner.as_ref().map(|owner| owner.tenant.clone()),
            workspace: owner.map(|owner| owner.workspace),
            reason: None,
        };
        let reserved = reserved_job_bytes(&job)?;
        if reserved > self.limits.max_job_bytes {
            return Err(DaemonError::Capacity("job record bytes"));
        }
        if guard.snapshot_bytes_reserved.saturating_add(reserved) > self.limits.max_snapshot_bytes {
            return Err(DaemonError::Capacity("jobs snapshot bytes"));
        }
        guard.seen.push(job.clone());
        if let Err(failure) = persist(&self.data_dir, &guard.seen) {
            health::latch_storage_fault(
                &self.state,
                &mut guard,
                PersistencePhase::Admission,
                &job_id,
                &failure,
            );
            if failure.installed {
                guard.next_id = next_id;
                guard.snapshot_bytes_reserved += reserved;
                return Err(DaemonError::DurabilityUncertain {
                    job_id,
                    source: failure.error,
                });
            }
            guard.seen.pop();
            return Err(DaemonError::Io(failure.error));
        }
        guard.next_id = next_id;
        guard.snapshot_bytes_reserved += reserved;
        guard.queue.push_back(job);
        self.state.cv.notify_one();
        Ok(job_id)
    }

    /// Cancel job `job_id` (#271). A queued job leaves the queue and is
    /// `Cancelled` at once; a running one is stopped by its worker, which
    /// kills the fuzz process tree and records `Cancelled`. Returns the job's
    /// state after the request: `Cancelled`, `Running` while its worker stops
    /// it, or the terminal state it already had.
    pub fn cancel(&self, job_id: &str) -> Result<JobState, DaemonError> {
        self.cancel_as(None, job_id)
    }

    /// [`Scheduler::cancel`] for `owner` (#385): a job of another tenant and
    /// workspace is no job of this one's, and is left alone. `None` is a
    /// local caller, who may cancel any job; a job recorded without a tenant
    /// may be cancelled by any caller the front end lets see it.
    pub fn cancel_as(
        &self,
        owner: Option<&JobOwner>,
        job_id: &str,
    ) -> Result<JobState, DaemonError> {
        let mut guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.shutdown {
            return Err(DaemonError::Shutdown);
        }
        let Some(index) = guard
            .seen
            .iter()
            .position(|job| job.job_id == job_id && owned_by(job, owner))
        else {
            return Err(DaemonError::UnknownJob(job_id.to_owned()));
        };
        match guard.seen[index].state {
            JobState::Queued => {
                guard.queue.retain(|job| job.job_id != job_id);
                guard.seen[index].state = JobState::Cancelled;
                if guard.storage_fault.is_none() {
                    if let Err(failure) = persist_jobs(&self.data_dir, &guard.seen) {
                        health::latch_storage_fault(
                            &self.state,
                            &mut guard,
                            PersistencePhase::Cancellation,
                            job_id,
                            &failure,
                        );
                        return Err(DaemonError::Io(failure.error));
                    }
                }
                Ok(JobState::Cancelled)
            }
            JobState::Running => {
                guard.cancel_requested.insert(job_id.to_owned());
                Ok(JobState::Running)
            }
            finished => Ok(finished),
        }
    }

    pub fn list_jobs(&self) -> Result<Vec<FuzzJob>, DaemonError> {
        let guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        Ok(guard.seen.clone())
    }

    /// The jobs `owner` may see (#385): its own, its workspace's, and those
    /// recorded without a tenant; every job for a local caller (`None`).
    pub fn list_jobs_as(&self, owner: Option<&JobOwner>) -> Result<Vec<FuzzJob>, DaemonError> {
        let guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        Ok(guard
            .seen
            .iter()
            .filter(|job| owned_by(job, owner))
            .cloned()
            .collect())
    }

    /// Return at most one configured page of retained jobs in submission order.
    pub fn list_jobs_page(&self, offset: usize, limit: usize) -> Result<Vec<FuzzJob>, DaemonError> {
        let guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        Ok(guard
            .seen
            .iter()
            .skip(offset)
            .take(limit.min(self.limits.max_list_page))
            .cloned()
            .collect())
    }
}

/// Whether `caller` may see and cancel `job`: a local caller (`None`) any,
/// a tenant one it submitted, one submitted in its workspace root, and one
/// recorded without a tenant.
fn owned_by(job: &FuzzJob, caller: Option<&JobOwner>) -> bool {
    let Some(caller) = caller else {
        return true;
    };
    match job.tenant.as_deref() {
        None => true,
        Some(tenant) => {
            tenant == caller.tenant || job.workspace.as_deref() == Some(caller.workspace.as_path())
        }
    }
}

/// Why job `job`, left running by a scheduler that stopped without
/// stopping it, failed (#385), and its process stopped if it still runs:
/// the process id its worker recorded under [`RUNNING_DIR`] names it, when
/// it is still that job's `bhf fuzz`.
fn reconcile_orphan(data_dir: &Path, job: &FuzzJob) -> String {
    let pid_file = data_dir
        .join(RUNNING_DIR)
        .join(format!("{}.pid", job.job_id));
    let pid = std::fs::read_to_string(&pid_file)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    let _ = std::fs::remove_file(&pid_file);
    let reason = match pid {
        Some(pid) if orphan_still_runs(pid, job) => {
            stop_orphan(pid);
            format!(
                "the scheduler stopped while this job ran; its process {pid} was still running \
                 and was stopped"
            )
        }
        _ => "the scheduler stopped while this job ran, and its process is gone".to_owned(),
    };
    reason.chars().take(MAX_REASON_BYTES).collect()
}

/// Whether process `pid` is `job`'s `bhf fuzz`, not a process that took its
/// id since: on Linux by its command line.
#[cfg(target_os = "linux")]
fn orphan_still_runs(pid: u32, job: &FuzzJob) -> bool {
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<&[u8]> = cmdline.split(|byte| *byte == 0).collect();
    let project = job.project_dir.as_os_str().as_encoded_bytes();
    args.contains(&b"fuzz".as_slice())
        && args.contains(&project)
        && args.contains(&job.harness_id.as_bytes())
}

/// Elsewhere a process cannot be told from one that took its id since.
#[cfg(not(target_os = "linux"))]
fn orphan_still_runs(_pid: u32, _job: &FuzzJob) -> bool {
    false
}

/// Stop an orphaned job's process tree: its worker started it as a process
/// group leader.
#[cfg(unix)]
fn stop_orphan(pid: u32) {
    if let Ok(pid) = i32::try_from(pid) {
        // SAFETY: kill(2) on the process group `orphan_still_runs` matched.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
}

#[cfg(not(unix))]
fn stop_orphan(_pid: u32) {}

/// The process id of a running job, recorded under [`RUNNING_DIR`] while
/// it runs and removed when it ends (#385).
struct RunningPid(Option<PathBuf>);

impl RunningPid {
    fn record(data_dir: &Path, job_id: &str, pid: u32) -> Self {
        let dir = data_dir.join(RUNNING_DIR);
        let path = dir.join(format!("{job_id}.pid"));
        let written =
            std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, pid.to_string()));
        Self(written.is_ok().then_some(path))
    }
}

impl Drop for RunningPid {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn reserved_job_bytes(job: &FuzzJob) -> Result<usize, DaemonError> {
    let mut worst = job.clone();
    // The longest state name the record can be persisted with, and the
    // longest reason.
    worst.state = JobState::Cancelled;
    worst.reason = Some("x".repeat(MAX_REASON_BYTES));
    Ok(serde_json::to_vec(&worst)?.len().saturating_add(1))
}

impl Drop for Scheduler {
    /// Stop the workers, then the results refresh (which records what they
    /// ran), waiting for each until a deadline (#272): the workers the
    /// shutdown timeout they kill and reap their jobs within plus
    /// [`SHUTDOWN_SLACK`], the refresh [`SHUTDOWN_SLACK`] more. A thread still
    /// running then (a webhook post, a long results rebuild) is left to a
    /// background thread that joins it, and that thread holds the data dir's
    /// lock until it has, so no other scheduler takes the data dir while it
    /// may still write.
    fn drop(&mut self) {
        self.request_shutdown();
        let deadline = Instant::now() + self.shutdown_timeout + SHUTDOWN_SLACK;
        let mut running: Vec<(&'static str, JoinHandle<()>)> = Vec::new();
        for handle in self.workers.drain(..) {
            if join_by(&handle, deadline) {
                let _ = handle.join();
            } else {
                running.push(("worker", handle));
            }
        }
        if let Some(refresher) = self.refresher.take() {
            self.refresh.request_shutdown();
            if join_by(&refresher, Instant::now().max(deadline) + SHUTDOWN_SLACK) {
                stop_refresher(&self.refresh, refresher);
            } else {
                running.push(("results refresh", refresher));
            }
        }
        if running.is_empty() {
            return;
        }
        eprintln!(
            "scheduler shutdown: {} thread(s) still running after {:?} ({}); they finish in \
             the background, holding {}",
            running.len(),
            self.shutdown_timeout + SHUTDOWN_SLACK * 2,
            running
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", "),
            self.data_dir.display()
        );
        let lease = self.storage_lease.take();
        let reaper = std::thread::Builder::new()
            .name("bhf-scheduler-reaper".to_owned())
            .spawn(move || {
                for (_, handle) in running {
                    let _ = handle.join();
                }
                drop(lease);
            });
        if let Err(error) = reaper {
            eprintln!("scheduler shutdown: could not leave the threads to finish: {error}");
        }
    }
}

/// Wait until `handle`'s thread has finished or `deadline` passes; whether it
/// finished.
fn join_by(handle: &JoinHandle<()>, deadline: Instant) -> bool {
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// Stop the refresh thread once every worker has stopped; it records what
/// ran since each project's last results/ rebuild before it exits.
fn stop_refresher(refresh: &ResultsRefresh, refresher: JoinHandle<()>) {
    refresh.request_shutdown();
    if refresher.join().is_err() {
        eprintln!(
            "results refresh thread panicked: results/ may not cover the last jobs; \
             run 'bhf report --work-dir <project>' to rebuild"
        );
    }
}

/// The results refresh thread: rebuild due projects whenever a job finishes
/// and whenever the next one falls due, checking at least every
/// [`results_refresh::REBUILD_INTERVAL`]; at shutdown, record whatever is
/// outstanding.
fn refresh_loop(state: &SharedState, refresh: &ResultsRefresh) {
    let mut wait = results_refresh::REBUILD_INTERVAL;
    while refresh.wait_for_work(wait) {
        let next = rebuild_due_projects(state, refresh);
        wait = results_refresh::refresh_wait(next, Instant::now());
    }
    results_refresh::rebuild_all(refresh.take_all());
}

/// Rebuild results/ for every project that is due; see
/// [`ResultsRefresh::take_due`]. Runs on the refresh thread, without the
/// scheduler lock held. Returns when the next project falls due.
fn rebuild_due_projects(state: &SharedState, refresh: &ResultsRefresh) -> Option<Instant> {
    if !refresh.has_pending() {
        return None;
    }
    let queued: HashSet<PathBuf> = {
        let guard = state.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .queue
            .iter()
            .map(|job| job.project_dir.clone())
            .collect()
    };
    let due = refresh.take_due(Instant::now(), &queued);
    results_refresh::rebuild_all(due.brackets);
    due.next
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    state: Arc<SharedState>,
    refresh: Arc<ResultsRefresh>,
    data_dir: PathBuf,
    bin: PathBuf,
    poll: Duration,
    webhook: Option<String>,
    shutdown_timeout: Duration,
    job_wall_grace: Duration,
) {
    loop {
        let job = {
            let mut guard = state.inner.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if guard.shutdown {
                    return;
                }
                if !guard.queue.is_empty() {
                    // Persist Running while holding the state mutex. No worker may
                    // dispatch an uncommitted transition or race its publication.
                    match health::claim_job(&data_dir, &state, &mut guard, persist_jobs) {
                        Some(job) => {
                            refresh.job_started(&job.project_dir, Instant::now());
                            break job;
                        }
                        None => return,
                    }
                }
                guard = match state.cv.wait_timeout(guard, poll) {
                    Ok((g, _)) => g,
                    Err(poisoned) => poisoned.into_inner().0,
                };
            }
        };
        let outcome = run_one_job(
            &bin,
            &job,
            &state,
            &data_dir,
            shutdown_timeout,
            job_wall_grace,
        );
        state
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cancel_requested
            .remove(&job.job_id);
        refresh.job_finished(&job.project_dir, outcome);
        let final_state = match outcome {
            JobOutcome::Finished(state) => state,
            JobOutcome::Interrupted => JobState::Queued,
        };
        if !health::finish_job(&data_dir, &state, &job.job_id, final_state, persist_jobs) {
            // Do not notify completion, dispatch again, or overwrite the first
            // uncertain snapshot after a storage fault. Recovery is explicit.
            return;
        }
        if matches!(outcome, JobOutcome::Interrupted) {
            return;
        }
        if state
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .shutdown
        {
            return;
        }
        // The webhook can fire before results/ covers this job: the refresh
        // thread records it up to REBUILD_INTERVAL (60 s) after the project
        // goes idle, or BUSY_REBUILD_INTERVAL (300 s) while it stays busy.
        if let Some(url) = &webhook {
            let payload = serde_json::json!({
                "job_id": job.job_id,
                "harness_id": job.harness_id,
                "state": final_state,
            });
            let _ = post_webhook(url, &payload.to_string());
        }
    }
}

#[derive(Clone, Copy)]
enum JobOutcome {
    Finished(JobState),
    Interrupted,
}

fn rounded_budget_secs(budget: Duration) -> Result<u64, DaemonError> {
    budget
        .as_secs()
        .checked_add(u64::from(budget.subsec_nanos() > 0))
        .ok_or_else(|| DaemonError::InvalidBudget("seconds exceed u64 range".to_owned()))
}

fn validate_wall_budget(budget_secs: u64, grace: Duration) -> Result<(), DaemonError> {
    if budget_secs == 0 {
        return Ok(());
    }
    let wall = Duration::from_secs(budget_secs)
        .checked_add(grace)
        .ok_or_else(|| DaemonError::InvalidBudget("budget plus grace overflows".to_owned()))?;
    Instant::now()
        .checked_add(wall)
        .ok_or_else(|| DaemonError::InvalidBudget("monotonic deadline overflows".to_owned()))?;
    Ok(())
}

/// Whether a [`Scheduler::cancel`] asked to stop job `job_id`.
fn is_cancel_requested(state: &SharedState, job_id: &str) -> bool {
    state
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .cancel_requested
        .contains(job_id)
}

fn is_shutting_down(state: &SharedState) -> bool {
    state
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .shutdown
}

fn run_one_job(
    bin: &Path,
    job: &FuzzJob,
    state: &SharedState,
    data_dir: &Path,
    shutdown_timeout: Duration,
    job_wall_grace: Duration,
) -> JobOutcome {
    if is_shutting_down(state) {
        return JobOutcome::Interrupted;
    }
    let mut cmd = Command::new(bin);
    cmd.arg("fuzz")
        .arg(&job.project_dir)
        .arg("--harness")
        .arg(&job.harness_id)
        // The daemon records and rebuilds results/ itself; see results_refresh.
        .env(corpus::layout::RESULTS_DEFER_ENV, "1")
        // `bhf-daemon` answers its clients on stdout.
        .stdout(std::io::stderr());
    cmd.arg("--time");
    match job.time_budget_secs {
        0 => cmd.arg(UNTIL_CANCELLED),
        secs => cmd.arg(format!("{secs}s")),
    };
    prepare_owned_child(&mut cmd);
    let Ok(mut child) = cmd.spawn() else {
        return JobOutcome::Finished(JobState::Failed);
    };
    // For the next scheduler, should this one stop without stopping it.
    let _pid = RunningPid::record(data_dir, &job.job_id, child.id());
    let deadline = if job.time_budget_secs == 0 {
        None
    } else {
        Duration::from_secs(job.time_budget_secs)
            .checked_add(job_wall_grace)
            .and_then(|wall| Instant::now().checked_add(wall))
    };
    if job.time_budget_secs > 0 && deadline.is_none() {
        kill_owned_tree(&mut child, shutdown_timeout);
        reap_after_kill(&mut child, shutdown_timeout);
        return JobOutcome::Finished(JobState::Failed);
    }
    loop {
        if is_shutting_down(state) {
            stop_job(&mut child, state, shutdown_timeout);
            return JobOutcome::Interrupted;
        }
        if is_cancel_requested(state, &job.job_id) {
            stop_job(&mut child, state, shutdown_timeout);
            return JobOutcome::Finished(JobState::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // The direct child can exit while helpers it spawned remain.
                kill_owned_tree(&mut child, shutdown_timeout);
                return JobOutcome::Finished(if status.success() {
                    JobState::Complete
                } else {
                    JobState::Failed
                });
            }
            Ok(None) => {
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    eprintln!(
                        "fuzz job {} exceeded {}s plus {:?} wall grace",
                        job.job_id, job.time_budget_secs, job_wall_grace
                    );
                    kill_owned_tree(&mut child, shutdown_timeout);
                    reap_after_kill(&mut child, shutdown_timeout);
                    return if is_shutting_down(state) {
                        JobOutcome::Interrupted
                    } else {
                        JobOutcome::Finished(JobState::Failed)
                    };
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                eprintln!("wait for fuzz job {}: {error}", job.job_id);
                kill_owned_tree(&mut child, shutdown_timeout);
                reap_after_kill(&mut child, shutdown_timeout);
                return JobOutcome::Finished(JobState::Failed);
            }
        }
    }
}

/// Tell a job to stop, as Ctrl-C does, which has `bhf fuzz` save what it has
/// found, and kill what is left of its process tree after [`JOB_STOP_GRACE`], or
/// within `shutdown_timeout` once the scheduler shuts down.
fn stop_job(child: &mut Child, state: &SharedState, shutdown_timeout: Duration) {
    if ask_to_stop(child) {
        let mut until = Instant::now() + JOB_STOP_GRACE;
        let mut shutting_down = false;
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < until {
            if !shutting_down && is_shutting_down(state) {
                shutting_down = true;
                until = until.min(Instant::now() + shutdown_timeout / 2);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    kill_owned_tree(child, shutdown_timeout);
    reap_after_kill(child, shutdown_timeout);
}

/// Whether the job has been told to stop by itself.
#[cfg(unix)]
fn ask_to_stop(child: &Child) -> bool {
    // SAFETY: kill(2) on a child that has not been waited for.
    i32::try_from(child.id()).is_ok_and(|pid| unsafe { libc::kill(pid, libc::SIGTERM) } == 0)
}

#[cfg(not(unix))]
fn ask_to_stop(_child: &Child) -> bool {
    false
}

#[cfg(unix)]
fn prepare_owned_child(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(not(unix))]
fn prepare_owned_child(_command: &mut Command) {}

#[cfg(unix)]
fn kill_owned_tree(child: &mut Child, _timeout: Duration) {
    if let Ok(pid) = i32::try_from(child.id()) {
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.kill();
}

#[cfg(windows)]
fn kill_owned_tree(child: &mut Child, timeout: Duration) {
    use std::process::Stdio;
    if let Ok(mut killer) = Command::new("taskkill")
        .args(["/PID", &child.id().to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let deadline = Instant::now() + timeout.min(Duration::from_secs(1));
        loop {
            match killer.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = killer.kill();
                    let _ = killer.wait();
                    break;
                }
            }
        }
    }
    let _ = child.kill();
}

#[cfg(not(any(unix, windows)))]
fn kill_owned_tree(child: &mut Child, _timeout: Duration) {
    let _ = child.kill();
}

fn reap_after_kill(child: &mut Child, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                eprintln!(
                    "fuzz child {} did not exit within shutdown timeout",
                    child.id()
                );
                return;
            }
            Err(error) => {
                eprintln!("reap fuzz child {}: {error}", child.id());
                return;
            }
        }
    }
}

/// Best-effort webhook POST. Used by the scheduler to notify a
/// configured webhook URL of job state transitions. Returns
/// Ok(()) on 2xx, Err otherwise. The implementation is a hand-rolled
/// minimal HTTP/1.1 client to avoid pulling in a TLS+reqwest stack
/// — the v0.1 audience is on-prem (likely plain HTTP webhook to a
/// chatops bot or local notification proxy).
///
/// The webhook post, name resolution included, has a 10-second overall
/// deadline (#272) and a 64 KiB response cap.
pub fn post_webhook(url: &str, payload: &str) -> Result<(), DaemonError> {
    post_webhook_with_timeout(url, payload, Duration::from_secs(10))
}

/// Resolve `host:port` within `timeout` (#272). The platform resolver
/// blocks for as long as it takes, so it runs on a thread of its own: past
/// the deadline the caller gets a `TimedOut` error, and the thread ends when
/// the resolver returns.
pub fn resolve_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    resolve_with(host, port, timeout, |host, port| {
        use std::net::ToSocketAddrs;
        (host.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect)
    })
}

/// [`resolve_with_timeout`] with the resolver given.
fn resolve_with(
    host: &str,
    port: u16,
    timeout: Duration,
    resolve: impl FnOnce(String, u16) -> std::io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    // A literal address needs no resolver.
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let owned = host.to_owned();
    std::thread::Builder::new()
        .name("bhf-webhook-resolve".to_owned())
        .spawn(move || {
            let _ = sender.send(resolve(owned, port));
        })?;
    match receiver.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("resolving {host} took longer than {timeout:?}"),
        )),
    }
}

/// As [`post_webhook`] but with a caller-supplied overall deadline, which
/// covers resolving the host too.
pub fn post_webhook_with_timeout(
    url: &str,
    payload: &str,
    timeout: Duration,
) -> Result<(), DaemonError> {
    let parsed = parse_http_url(url).ok_or_else(|| {
        DaemonError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid webhook url: {url}"),
        ))
    })?;
    if parsed.scheme != "http" {
        return Err(DaemonError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "only http:// webhooks are supported in v0.1; use a TLS-terminating proxy for https",
        )));
    }
    use std::io::{Read, Write};
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        DaemonError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "webhook deadline overflows",
        ))
    })?;
    let addrs = resolve_with_timeout(&parsed.host, parsed.port, timeout)?;
    let addr = addrs.first().ok_or_else(|| {
        DaemonError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("could not resolve {}:{}", parsed.host, parsed.port),
        ))
    })?;
    let mut stream = std::net::TcpStream::connect_timeout(addr, remaining_webhook_time(deadline)?)?;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        parsed.path,
        parsed.host,
        payload.len(),
        payload
    );
    let mut request_bytes = request.as_bytes();
    while !request_bytes.is_empty() {
        stream.set_write_timeout(Some(remaining_webhook_time(deadline)?))?;
        let count = stream.write(request_bytes)?;
        if count == 0 {
            return Err(DaemonError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "webhook request write returned zero",
            )));
        }
        request_bytes = &request_bytes[count..];
    }
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        stream.set_read_timeout(Some(remaining_webhook_time(deadline)?))?;
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        if buf.len().saturating_add(count) > MAX_WEBHOOK_RESPONSE_BYTES {
            return Err(DaemonError::Capacity("webhook response bytes"));
        }
        buf.extend_from_slice(&chunk[..count]);
    }
    let status = parse_http_status(&buf)
        .ok_or_else(|| DaemonError::Io(std::io::Error::other("malformed webhook response")))?;
    if !(200..300).contains(&status) {
        return Err(DaemonError::Io(std::io::Error::other(format!(
            "webhook returned {status}"
        ))));
    }
    Ok(())
}

fn remaining_webhook_time(deadline: Instant) -> Result<Duration, DaemonError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(DaemonError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "webhook overall deadline exceeded",
        )));
    }
    Ok(remaining)
}

#[derive(Debug)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse().ok()?),
        None => (
            host_port.to_owned(),
            if scheme == "https" { 443u16 } else { 80u16 },
        ),
    };
    Some(ParsedUrl {
        scheme: scheme.to_owned(),
        host,
        port,
        path: path.to_owned(),
    })
}

fn parse_http_status(response: &[u8]) -> Option<u16> {
    let line = response.split(|b| *b == b'\n').next()?;
    let mut tokens = line.splitn(3, |b| *b == b' ');
    let _http = tokens.next()?;
    let status = std::str::from_utf8(tokens.next()?).ok()?;
    status.trim().parse().ok()
}

struct PersistFailure {
    error: std::io::Error,
    /// The new snapshot replaced the old one, but directory sync failed.
    installed: bool,
}

impl PersistFailure {
    fn before(error: std::io::Error) -> Self {
        Self {
            error,
            installed: false,
        }
    }

    fn after(error: std::io::Error) -> Self {
        Self {
            error,
            installed: true,
        }
    }
}

fn persist_jobs(data_dir: &Path, jobs: &[FuzzJob]) -> Result<(), PersistFailure> {
    persist_jobs_with_sync(data_dir, jobs, sync_parent_directory)
}

fn persist_jobs_with_sync<F>(
    data_dir: &Path,
    jobs: &[FuzzJob],
    sync_directory: F,
) -> Result<(), PersistFailure>
where
    F: FnOnce(&Path) -> std::io::Result<()>,
{
    let mut out = String::new();
    for job in jobs {
        let line = serde_json::to_string(job)
            .map_err(std::io::Error::other)
            .map_err(PersistFailure::before)?;
        out.push_str(&line);
        out.push('\n');
    }
    let mut temp = tempfile::NamedTempFile::new_in(data_dir).map_err(PersistFailure::before)?;
    temp.write_all(out.as_bytes())
        .map_err(PersistFailure::before)?;
    temp.as_file().sync_all().map_err(PersistFailure::before)?;
    temp.persist(data_dir.join("jobs.jsonl"))
        .map_err(|error| PersistFailure::before(error.error))?;
    sync_directory(data_dir).map_err(PersistFailure::after)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(data_dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(data_dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_directory(_data_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tempdir(name: &str) -> (tempfile::TempDir, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp.path().join(format!("bhf-cd-{name}-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        (dir_tmp, dir)
    }

    /// A file that exists on every host, for a scheduler that refuses to
    /// start before it would run a job.
    fn existing_bin() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    fn ok_config(dir: PathBuf, bin: PathBuf) -> DaemonConfig {
        DaemonConfig {
            data_dir: dir,
            max_concurrent_jobs: 2,
            bhf_bin: bin,
            webhook_url: None,
            poll_interval: Duration::from_millis(50),
        }
    }

    #[test]
    fn start_rejects_missing_data_dir() {
        let config = DaemonConfig {
            data_dir: PathBuf::from("/nonexistent"),
            max_concurrent_jobs: 1,
            bhf_bin: PathBuf::from("/bin/true"),
            webhook_url: None,
            poll_interval: Duration::from_millis(50),
        };
        assert!(matches!(
            Scheduler::start(&config),
            Err(DaemonError::DataDirMissing(_))
        ));
    }

    #[test]
    fn start_rejects_missing_bin() {
        let (_dir_guard, dir) = tempdir("missing-bin");
        let config = DaemonConfig {
            data_dir: dir,
            max_concurrent_jobs: 1,
            bhf_bin: PathBuf::from("/nonexistent/bhf"),
            webhook_url: None,
            poll_interval: Duration::from_millis(50),
        };
        assert!(matches!(
            Scheduler::start(&config),
            Err(DaemonError::BinMissing(_))
        ));
    }

    #[test]
    fn start_rejects_excessive_worker_count_and_zero_poll_interval() {
        let (_dir_guard, dir) = tempdir("worker-capacity");
        let mut config = ok_config(dir, PathBuf::from("/bin/true"));
        config.max_concurrent_jobs = MAX_CONCURRENT_WORKERS + 1;
        assert!(matches!(
            Scheduler::start(&config),
            Err(DaemonError::Capacity("worker threads"))
        ));
        config.max_concurrent_jobs = 1;
        config.poll_interval = Duration::ZERO;
        assert!(matches!(
            Scheduler::start(&config),
            Err(DaemonError::InvalidLimits)
        ));
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn submit_and_list_returns_queued_job() {
        let (_dir_guard, dir) = tempdir("submit");
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        let id = scheduler
            .submit(dir.clone(), "H".to_owned(), Duration::from_secs(0))
            .unwrap();
        assert!(id.starts_with("J-"));
        let jobs = scheduler.list_jobs().unwrap();
        assert!(jobs.iter().any(|j| j.job_id == id));
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn worker_runs_submitted_job_to_completion_against_bin_true() {
        let (_dir_guard, dir) = tempdir("run-complete");
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        let id = scheduler
            .submit(dir.clone(), "H".to_owned(), Duration::from_secs(0))
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            std::thread::sleep(Duration::from_millis(50));
            let jobs = scheduler.list_jobs().unwrap();
            let job = jobs.iter().find(|j| j.job_id == id).expect("job present");
            if matches!(job.state, JobState::Complete | JobState::Failed) {
                assert_eq!(job.state, JobState::Complete);
                break;
            }
            if std::time::Instant::now() > deadline {
                panic!("job did not finish within 3s: {job:?}");
            }
        }
    }

    /// A fake `bhf`: argv is `fuzz <project> --harness <id>`. It records the
    /// deferral switch it saw and fails for harness `bad`.
    #[cfg(unix)]
    fn recording_bin(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("fake-bhf.sh");
        std::fs::write(
            &bin,
            "#!/bin/sh\nprintf '%s' \"${BHF_RESULTS_DEFER-unset}\" > \"$2/defer\"\n[ \"$4\" != bad ]\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[cfg(unix)]
    fn wait_for_state(scheduler: &Scheduler, id: &str, want: JobState) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let jobs = scheduler.list_jobs().unwrap();
            let job = jobs.iter().find(|j| j.job_id == id).expect("job present");
            if job.state == want {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "job never reached {want:?}: {job:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(unix)]
    fn producers(project: &Path) -> Vec<serde_json::Value> {
        std::fs::read(project.join("results/manifest.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|manifest| manifest["producers"].as_array().cloned())
            .unwrap_or_default()
    }

    #[test]
    #[cfg(unix)]
    fn fuzz_children_defer_and_the_daemon_rebuilds_results_once_idle() {
        let (_dir_guard, dir) = tempdir("results-refresh");
        let (_project_guard, project) = tempdir("results-refresh-project");
        let scheduler = Scheduler::start(&ok_config(dir.clone(), recording_bin(&dir))).unwrap();
        let id = scheduler
            .submit(project.clone(), "H".to_owned(), Duration::ZERO)
            .unwrap();
        wait_for_state(&scheduler, &id, JobState::Complete);
        assert_eq!(std::fs::read_to_string(project.join("defer")).unwrap(), "1");

        // manifest.json is written first and INDEX.md after it.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !project.join("results/INDEX.md").is_file() {
            assert!(Instant::now() < deadline, "idle project never rebuilt");
            std::thread::sleep(Duration::from_millis(20));
        }
        let first = producers(&project);
        assert_eq!(first.len(), 1, "one record per rebuild: {first:?}");
        assert_eq!(first[0]["command"], "daemon fuzz");
        assert_eq!(first[0]["exit_code"], 0);

        // A second job inside the interval is debounced until shutdown.
        let id = scheduler
            .submit(project.clone(), "bad".to_owned(), Duration::ZERO)
            .unwrap();
        wait_for_state(&scheduler, &id, JobState::Failed);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(producers(&project).len(), 1, "rebuilt inside the interval");
        drop(scheduler);
        let all = producers(&project);
        assert_eq!(all.len(), 2, "shutdown records the debounced job: {all:?}");
        assert_eq!(all[1]["command"], "daemon fuzz");
        assert_eq!(all[1]["exit_code"], 1, "a failed job marks the record");
    }

    #[test]
    #[cfg(unix)]
    fn a_blocked_rebuild_never_stalls_job_claiming() {
        let (_dir_guard, dir) = tempdir("refresh-stall");
        let (_project_guard, project) = tempdir("refresh-stall-project");
        let results_dir = project.join("results");
        std::fs::create_dir_all(&results_dir).unwrap();
        // Hold the project's results lock, so any rebuild of it blocks.
        let held =
            results::lock::ResultsLock::acquire(&results_dir, Duration::from_secs(1)).unwrap();
        let mut config = ok_config(dir.clone(), recording_bin(&dir));
        config.max_concurrent_jobs = 1;
        let scheduler = Scheduler::start(&config).unwrap();
        let first = scheduler
            .submit(project.clone(), "H".to_owned(), Duration::ZERO)
            .unwrap();
        wait_for_state(&scheduler, &first, JobState::Complete);
        // The refresh thread has taken the first job's bracket: its rebuild
        // is now blocked on the held lock.
        let deadline = Instant::now() + Duration::from_secs(10);
        while scheduler.refresh.has_pending() {
            assert!(Instant::now() < deadline, "the bracket was never taken");
            std::thread::sleep(Duration::from_millis(10));
        }
        // The only worker must still be free to claim the next job.
        let second = scheduler
            .submit(project.clone(), "H".to_owned(), Duration::ZERO)
            .unwrap();
        wait_for_state(&scheduler, &second, JobState::Complete);
        drop(held);
        drop(scheduler);
        let records = producers(&project);
        assert_eq!(
            records.len(),
            2,
            "the blocked rebuild, then the second job at shutdown: {records:?}"
        );
        assert!(
            records.iter().all(|r| r["command"] == "daemon fuzz"),
            "{records:?}"
        );
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn worker_marks_failure_when_bin_exits_nonzero() {
        let (_dir_guard, dir) = tempdir("run-fail");
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/false"))).unwrap();
        let id = scheduler
            .submit(dir.clone(), "H".to_owned(), Duration::from_secs(0))
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            std::thread::sleep(Duration::from_millis(50));
            let jobs = scheduler.list_jobs().unwrap();
            let job = jobs.iter().find(|j| j.job_id == id).expect("job present");
            if matches!(job.state, JobState::Complete | JobState::Failed) {
                assert_eq!(job.state, JobState::Failed);
                break;
            }
            if std::time::Instant::now() > deadline {
                panic!("job did not finish within 3s: {job:?}");
            }
        }
    }

    #[test]
    fn parse_http_url_handles_explicit_port() {
        let parsed = super::parse_http_url("http://localhost:9090/notify").unwrap();
        assert_eq!(parsed.scheme, "http");
        assert_eq!(parsed.host, "localhost");
        assert_eq!(parsed.port, 9090);
        assert_eq!(parsed.path, "/notify");
    }

    #[test]
    fn parse_http_url_defaults_port_80() {
        let parsed = super::parse_http_url("http://example.com/").unwrap();
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.path, "/");
    }

    #[test]
    fn parse_http_url_defaults_port_443_for_https() {
        let parsed = super::parse_http_url("https://example.com/x").unwrap();
        assert_eq!(parsed.port, 443);
    }

    #[test]
    fn parse_http_status_picks_status_code() {
        let response = b"HTTP/1.1 204 No Content\r\nFoo: bar\r\n\r\n";
        assert_eq!(super::parse_http_status(response), Some(204));
    }

    #[test]
    fn post_webhook_rejects_invalid_url() {
        let result = post_webhook("not-a-url", "{}");
        assert!(result.is_err());
    }

    #[test]
    fn post_webhook_rejects_https_v0_1() {
        let result = post_webhook("https://example.com/notify", "{}");
        assert!(result.is_err());
    }

    #[test]
    fn post_webhook_with_timeout_fires_on_silent_server() {
        // Bind a listener that accepts then never responds. The
        // webhook client should give up within ~timeout instead of
        // hanging the worker thread.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _acceptor = std::thread::spawn(move || {
            // Accept one connection and immediately drop it from
            // this scope — but keep the stream alive in the closure's
            // local so it doesn't close, simulating a server that
            // never writes a response.
            let held: Vec<std::net::TcpStream> =
                listener.incoming().take(1).filter_map(Result::ok).collect();
            std::thread::sleep(std::time::Duration::from_secs(2));
            drop(held);
        });
        let url = format!("http://127.0.0.1:{port}/hook");
        let start = std::time::Instant::now();
        let result = post_webhook_with_timeout(&url, "{}", std::time::Duration::from_millis(250));
        let elapsed = start.elapsed();
        assert!(result.is_err(), "should error on silent server");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "client should give up within ~timeout, took {elapsed:?}"
        );
    }

    #[test]
    fn webhook_deadline_stops_trickle_and_response_cap_stops_large_body() {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let trickler = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for byte in b"HTTP/1.1 200 OK\r\n\r\n".iter().cycle().take(100) {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let result = post_webhook_with_timeout(
            &format!("http://127.0.0.1:{port}/hook"),
            "{}",
            Duration::from_millis(150),
        );
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        trickler.join().unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sender = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Read the request first: closing a socket with unread input
            // resets the connection, and Windows then discards the response
            // bytes the client has not read yet.
            let mut request = [0_u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut request);
            let body = vec![b'x'; MAX_WEBHOOK_RESPONSE_BYTES + 1];
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let _ = stream.write_all(&body);
        });
        assert!(matches!(
            post_webhook_with_timeout(
                &format!("http://127.0.0.1:{port}/hook"),
                "{}",
                Duration::from_secs(1),
            ),
            Err(DaemonError::Capacity("webhook response bytes"))
        ));
        sender.join().unwrap();
    }

    #[test]
    fn webhook_small_success_response_is_accepted() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sender = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });
        post_webhook_with_timeout(
            &format!("http://127.0.0.1:{port}/hook"),
            "{}",
            Duration::from_secs(1),
        )
        .unwrap();
        sender.join().unwrap();
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn restart_recovers_queued_jobs_from_disk() {
        let (_dir_guard, dir) = tempdir("restart");
        {
            let scheduler =
                Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/sleep"))).unwrap();
            scheduler
                .submit(dir.clone(), "H".to_owned(), Duration::from_secs(0))
                .unwrap();
            // Drop scheduler — workers may have started but with
            // /bin/sleep + no args sleep exits 1; we don't care
            // about completion here, only that disk persistence ran.
        }
        // Inspect the persisted file directly to confirm something
        // landed; a fresh scheduler should also see at least one job.
        let jobs_file = std::fs::read(dir.join("jobs.jsonl")).unwrap();
        assert!(!jobs_file.is_empty());
        let scheduler = Scheduler::start(&ok_config(dir, PathBuf::from("/bin/true"))).unwrap();
        let jobs = scheduler.list_jobs().unwrap();
        assert!(!jobs.is_empty());
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn restart_assigns_distinct_id_after_restored_job() {
        let (_dir_guard, dir) = tempdir("restart-id");
        let old = FuzzJob {
            job_id: "J-000007".to_owned(),
            project_dir: dir.clone(),
            harness_id: "old".to_owned(),
            time_budget_secs: 0,
            state: JobState::Complete,
            tenant: None,
            workspace: None,
            reason: None,
        };
        std::fs::write(
            dir.join("jobs.jsonl"),
            format!("{}\n", serde_json::to_string(&old).unwrap()),
        )
        .unwrap();
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        let id = scheduler
            .submit(dir, "new".to_owned(), Duration::ZERO)
            .unwrap();
        assert_eq!(id, "J-000008");
        assert_eq!(scheduler.list_jobs().unwrap().len(), 2);
    }

    #[test]
    fn startup_rejects_corrupt_or_duplicate_snapshot_without_changing_it() {
        let old = FuzzJob {
            job_id: "J-000007".to_owned(),
            project_dir: PathBuf::from("/tmp/fixture"),
            harness_id: "H".to_owned(),
            time_budget_secs: 0,
            state: JobState::Complete,
            tenant: None,
            workspace: None,
            reason: None,
        };
        let valid = serde_json::to_string(&old).unwrap();
        let alias = serde_json::to_string(&FuzzJob {
            job_id: "J-7".to_owned(),
            ..old.clone()
        })
        .unwrap();
        let invalid_id = serde_json::to_string(&FuzzJob {
            job_id: "J-not-a-number".to_owned(),
            ..old.clone()
        })
        .unwrap();
        let exhausted_id = serde_json::to_string(&FuzzJob {
            job_id: format!("J-{}", u64::MAX),
            ..old.clone()
        })
        .unwrap();
        let invalid_budget = serde_json::to_string(&FuzzJob {
            time_budget_secs: u64::MAX,
            ..old.clone()
        })
        .unwrap();
        let cases = [
            ("truncated", format!("{valid}\n{{\"job_id\":"), 2, "EOF"),
            ("middle-empty", format!("{valid}\n\n{valid}\n"), 2, "EOF"),
            ("duplicate", format!("{valid}\n{valid}\n"), 2, "duplicate"),
            (
                "numeric-alias",
                format!("{valid}\n{alias}\n"),
                2,
                "duplicate",
            ),
            ("invalid-id", format!("{invalid_id}\n"), 1, "invalid job ID"),
            (
                "id-overflow",
                format!("{exhausted_id}\n"),
                1,
                "exhausts ID space",
            ),
            (
                "budget-overflow",
                format!("{invalid_budget}\n"),
                1,
                "invalid job time budget",
            ),
        ];
        for (name, snapshot, line, reason) in cases {
            let (_dir_guard, dir) = tempdir(name);
            let path = dir.join("jobs.jsonl");
            std::fs::write(&path, snapshot.as_bytes()).unwrap();
            // The binary only has to exist: startup refuses before running it.
            let error = match Scheduler::start(&ok_config(dir, existing_bin())) {
                Ok(_) => panic!("{name} snapshot unexpectedly accepted"),
                Err(error) => error,
            };
            assert!(matches!(error, DaemonError::CorruptJobs { .. }));
            let message = error.to_string();
            assert!(message.contains(&format!("line {line}")), "{message}");
            assert!(message.contains(reason), "{message}");
            assert_eq!(std::fs::read(path).unwrap(), snapshot.as_bytes());
        }
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn startup_accepts_legacy_unpadded_numeric_id() {
        let (_dir_guard, dir) = tempdir("legacy-id");
        let old = FuzzJob {
            job_id: "J-7".to_owned(),
            project_dir: dir.clone(),
            harness_id: "H".to_owned(),
            time_budget_secs: 0,
            state: JobState::Complete,
            tenant: None,
            workspace: None,
            reason: None,
        };
        std::fs::write(
            dir.join("jobs.jsonl"),
            format!("{}\n", serde_json::to_string(&old).unwrap()),
        )
        .unwrap();
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        assert_eq!(
            scheduler
                .submit(dir, "next".to_owned(), Duration::ZERO)
                .unwrap(),
            "J-000008"
        );
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn submit_does_not_acknowledge_job_if_persistence_fails() {
        let (_dir_guard, dir) = tempdir("persist-error");
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        // Corrupt the destination after startup; startup now rejects non-files.
        std::fs::create_dir(dir.join("jobs.jsonl")).unwrap();
        assert!(matches!(
            scheduler.submit(dir, "new".to_owned(), Duration::ZERO),
            Err(DaemonError::Io(_))
        ));
        assert!(scheduler.list_jobs().unwrap().is_empty());
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn post_replace_sync_failure_preserves_id_and_stops_submissions() {
        let (_dir_guard, dir) = tempdir("dir-sync-failure");
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        let error = scheduler
            .submit_with_persistence(
                None,
                dir.clone(),
                "H".to_owned(),
                Duration::ZERO,
                |dir, jobs| {
                    persist_jobs_with_sync(dir, jobs, |_| {
                        Err(std::io::Error::other(
                            "injected parent directory sync error",
                        ))
                    })
                },
            )
            .unwrap_err();
        assert!(matches!(error, DaemonError::DurabilityUncertain { .. }));
        assert!(error.to_string().contains("J-000000"));
        assert!(matches!(
            scheduler.submit(dir.clone(), "next".to_owned(), Duration::ZERO),
            Err(DaemonError::Shutdown)
        ));
        let jobs = scheduler.list_jobs().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].job_id, "J-000000");
        assert_eq!(jobs[0].state, JobState::Queued);
        let saved: FuzzJob =
            serde_json::from_slice(std::fs::read(dir.join("jobs.jsonl")).unwrap().trim_ascii())
                .unwrap();
        assert_eq!(saved.job_id, "J-000000");
        drop(scheduler);
        let restarted =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        assert_eq!(
            restarted
                .submit(dir, "new".to_owned(), Duration::ZERO)
                .unwrap(),
            "J-000001"
        );
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn persistence_keeps_unrelated_temp_name_sentinel() {
        let (_dir_guard, dir) = tempdir("persist-sentinel");
        let sentinel = dir.join(format!(".jobs.jsonl.{}.0.tmp", std::process::id()));
        std::fs::write(&sentinel, b"keep").unwrap();
        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        scheduler
            .submit(dir, "new".to_owned(), Duration::ZERO)
            .unwrap();
        assert_eq!(std::fs::read(sentinel).unwrap(), b"keep");
    }

    #[test]
    fn positive_subsecond_budget_rounds_up_and_overflow_is_rejected() {
        assert_eq!(rounded_budget_secs(Duration::from_millis(1)).unwrap(), 1);
        assert_eq!(rounded_budget_secs(Duration::ZERO).unwrap(), 0);
        assert!(matches!(
            rounded_budget_secs(Duration::new(u64::MAX, 1)),
            Err(DaemonError::InvalidBudget(_))
        ));
        assert!(matches!(
            validate_wall_budget(u64::MAX, Duration::from_secs(30)),
            Err(DaemonError::InvalidBudget(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ignored_child_time_budget_is_killed_and_persisted_failed() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir_guard, dir) = tempdir("wall-budget-tree");
        let pid_file = dir.join("grandchild.pid");
        let script = dir.join("ignore-time.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ntrap '' TERM\nsleep 30 &\nprintf '%s' \"$!\" > '{0}.tmp'\nmv '{0}.tmp' '{0}'\nwait\n",
                pid_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let scheduler = Scheduler::start_with_limits(
            &ok_config(dir.clone(), script),
            Duration::from_secs(1),
            Duration::ZERO,
        )
        .unwrap();
        let id = scheduler
            .submit(dir.clone(), "H".to_owned(), Duration::from_millis(1))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while !pid_file.is_file() {
            assert!(Instant::now() < deadline, "fuzz child did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        let grandchild_pid: u32 = std::fs::read_to_string(&pid_file).unwrap().parse().unwrap();
        loop {
            let job = scheduler
                .list_jobs()
                .unwrap()
                .into_iter()
                .find(|job| job.job_id == id)
                .unwrap();
            if job.state == JobState::Failed {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "job did not reach Failed: {job:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(scheduler);
        let saved: FuzzJob =
            serde_json::from_slice(std::fs::read(dir.join("jobs.jsonl")).unwrap().trim_ascii())
                .unwrap();
        assert_eq!(saved.state, JobState::Failed);
        assert_eq!(saved.time_budget_secs, 1);
        let grandchild_status = PathBuf::from(format!("/proc/{grandchild_pid}/stat"));
        let gone_deadline = Instant::now() + Duration::from_secs(1);
        while grandchild_status.is_file() {
            let status = std::fs::read_to_string(&grandchild_status).unwrap();
            if status.split_whitespace().nth(2) == Some("Z") {
                break;
            }
            assert!(
                Instant::now() < gone_deadline,
                "grandchild remained running"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    fn owner(tenant: &str, workspace: &Path) -> JobOwner {
        JobOwner {
            tenant: tenant.to_owned(),
            workspace: workspace.to_path_buf(),
        }
    }

    /// #385: a job records the tenant that submitted it and its workspace,
    /// on disk too; that tenant, the other tenants of its workspace and a
    /// local caller see it, and no one else.
    #[cfg(unix)]
    #[test]
    fn submit_records_caller_tenant() {
        let (_dir_guard, dir) = tempdir("tenant-submit");
        let config = ok_config(dir.clone(), PathBuf::from("/bin/sleep"));
        let acme = owner("acme", &dir.join("acme"));
        let id = {
            let scheduler = Scheduler::start(&config).unwrap();
            let id = scheduler
                .submit_as(
                    Some(acme.clone()),
                    dir.clone(),
                    "H".to_owned(),
                    Duration::from_secs(30),
                )
                .unwrap();
            let theirs = scheduler.list_jobs_as(Some(&acme)).unwrap();
            assert_eq!(theirs.len(), 1);
            assert_eq!(theirs[0].tenant.as_deref(), Some("acme"));
            assert_eq!(
                theirs[0].workspace.as_deref(),
                Some(acme.workspace.as_path())
            );
            // Another tenant of the same workspace (its viewer) sees it; one
            // of another workspace, nested in it included, does not.
            let viewer = owner("audit", &acme.workspace);
            assert_eq!(scheduler.list_jobs_as(Some(&viewer)).unwrap().len(), 1);
            for other in [
                owner("globex", &dir.join("globex")),
                owner("nested", &acme.workspace.join("sub")),
            ] {
                assert!(scheduler.list_jobs_as(Some(&other)).unwrap().is_empty());
            }
            assert_eq!(scheduler.list_jobs_as(None).unwrap().len(), 1);
            id
        };
        let restarted = Scheduler::start(&config).unwrap();
        let job = restarted
            .list_jobs()
            .unwrap()
            .into_iter()
            .find(|job| job.job_id == id)
            .unwrap();
        assert_eq!(job.tenant.as_deref(), Some("acme"));
    }

    /// #385: another tenant cannot cancel a job: it is no job of theirs, and
    /// it runs on; its own tenant can.
    #[cfg(unix)]
    #[test]
    fn cross_tenant_cancel_is_denied() {
        let (_dir_guard, dir) = tempdir("tenant-cancel");
        let script = dir.join("sleepy.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let scheduler = Scheduler::start(&ok_config(dir.clone(), script)).unwrap();
        let acme = owner("acme", &dir.join("acme"));
        let id = scheduler
            .submit_as(
                Some(acme.clone()),
                dir.clone(),
                "H".to_owned(),
                Duration::from_secs(60),
            )
            .unwrap();
        wait_for_state(&scheduler, &id, JobState::Running);
        assert!(matches!(
            scheduler.cancel_as(Some(&owner("globex", &dir.join("globex"))), &id),
            Err(DaemonError::UnknownJob(_))
        ));
        std::thread::sleep(Duration::from_millis(200));
        let state = |scheduler: &Scheduler| {
            scheduler
                .list_jobs()
                .unwrap()
                .into_iter()
                .find(|job| job.job_id == id)
                .unwrap()
                .state
        };
        assert_eq!(state(&scheduler), JobState::Running);
        assert_eq!(
            scheduler.cancel_as(Some(&acme), &id).unwrap(),
            JobState::Running
        );
        wait_for_state(&scheduler, &id, JobState::Cancelled);
    }

    /// #385: a job a scheduler left running when it stopped without stopping
    /// it (it crashed) is failed on the next start, with why, and its process
    /// is stopped if it still runs. It was queued to run again.
    #[cfg(target_os = "linux")]
    #[test]
    fn orphaned_running_jobs_are_marked_failed_on_start() {
        use std::os::unix::process::CommandExt;
        let (_dir_guard, dir) = tempdir("orphans");
        let running = |id: &str, harness: &str| FuzzJob {
            job_id: id.to_owned(),
            project_dir: dir.clone(),
            harness_id: harness.to_owned(),
            time_budget_secs: 60,
            state: JobState::Running,
            tenant: Some("acme".to_owned()),
            workspace: Some(dir.clone()),
            reason: None,
        };
        // J-000001's process is gone; J-000002's still runs, as its worker
        // started it: a process group of its own running `... fuzz <project>
        // --harness <id>`. The `:` after the sleep keeps that command line: a
        // shell given one command alone may replace itself with it (bash
        // does), and the process is then `sleep 30` with none of these
        // arguments.
        let mut orphan = Command::new("sh")
            .arg("-c")
            .arg("sleep 30; :")
            .arg("fuzz")
            .arg(&dir)
            .arg("--harness")
            .arg("H-live")
            .process_group(0)
            .spawn()
            .unwrap();
        // `spawn` returns before the new program's command line is in place:
        // a scheduler started in that moment reads an empty one. A job's
        // process started long before the scheduler that finds it.
        let cmdline = format!("/proc/{}/cmdline", orphan.id());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !std::fs::read(&cmdline)
            .is_ok_and(|bytes| bytes.split(|byte| *byte == 0).any(|arg| arg == b"H-live"))
        {
            assert!(
                Instant::now() < deadline,
                "the stand-in process never showed its command line"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::create_dir_all(dir.join(RUNNING_DIR)).unwrap();
        std::fs::write(dir.join(RUNNING_DIR).join("J-000001.pid"), "999999999").unwrap();
        std::fs::write(
            dir.join(RUNNING_DIR).join("J-000002.pid"),
            orphan.id().to_string(),
        )
        .unwrap();
        let snapshot = [running("J-000001", "H-gone"), running("J-000002", "H-live")]
            .iter()
            .map(|job| serde_json::to_string(job).unwrap() + "\n")
            .collect::<String>();
        std::fs::write(dir.join("jobs.jsonl"), snapshot).unwrap();

        let scheduler =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        let jobs = scheduler.list_jobs().unwrap();
        for job in &jobs {
            assert_eq!(job.state, JobState::Failed, "{job:?}");
        }
        assert!(
            jobs[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("its process is gone")),
            "{jobs:?}"
        );
        assert!(
            jobs[1].reason.as_deref().is_some_and(|reason| reason
                .contains(&format!("process {}", orphan.id()))
                && reason.contains("was stopped")),
            "{jobs:?}"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while orphan.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the orphan still runs");
            std::thread::sleep(Duration::from_millis(10));
        }
        // On disk, and nothing was queued to run again.
        let saved = std::fs::read_to_string(dir.join("jobs.jsonl")).unwrap();
        assert_eq!(saved.matches("\"failed\"").count(), 2, "{saved}");
        assert!(!dir.join(RUNNING_DIR).join("J-000001.pid").exists());
    }

    /// #272: a host the resolver takes too long on is an error at the
    /// deadline, not a wait as long as the resolver's; a literal address
    /// needs no resolver.
    #[test]
    fn unresolvable_target_host_times_out_within_bound() {
        let started = Instant::now();
        let error = resolve_with("never.invalid", 80, Duration::from_millis(200), |_, _| {
            std::thread::sleep(Duration::from_secs(5));
            Ok(Vec::new())
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        let literal = resolve_with("127.0.0.1", 9, Duration::ZERO, |_, _| {
            unreachable!("a literal address is not resolved")
        })
        .unwrap();
        assert_eq!(literal, ["127.0.0.1:9".parse().unwrap()]);
        // The webhook's own deadline covers resolving its host.
        let started = Instant::now();
        let _ = post_webhook_with_timeout(
            "http://bhf-unresolvable.invalid:9/hook",
            "{}",
            Duration::from_millis(300),
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// #272: dropping the scheduler returns within its shutdown deadline
    /// while one worker runs a job and another is posting a webhook to a
    /// server that never answers (10 s of socket deadline). The running job
    /// is stopped and requeued, and the data dir stays locked until the
    /// webhook worker is done.
    #[cfg(unix)]
    #[test]
    fn scheduler_shutdown_returns_within_deadline_with_running_jobs() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir_guard, dir) = tempdir("shutdown-deadline");
        // Accepts and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
            }
        });
        let script = dir.join("fake-bhf.sh");
        std::fs::write(
            &script,
            "#!/bin/sh
[ \"$4\" = fast ] && exit 0
sleep 30
",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = ok_config(dir.clone(), script);
        config.webhook_url = Some(format!("http://127.0.0.1:{port}/hook"));
        let shutdown_timeout = Duration::from_millis(500);
        let scheduler = Scheduler::start_with_shutdown_timeout(&config, shutdown_timeout).unwrap();
        let fast = scheduler
            .submit(dir.clone(), "fast".to_owned(), Duration::ZERO)
            .unwrap();
        wait_for_state(&scheduler, &fast, JobState::Complete);
        let slow = scheduler
            .submit(dir.clone(), "slow".to_owned(), Duration::from_secs(60))
            .unwrap();
        wait_for_state(&scheduler, &slow, JobState::Running);
        // The fast job's worker is in its webhook post by now.
        std::thread::sleep(Duration::from_millis(200));

        let started = Instant::now();
        drop(scheduler);
        let took = started.elapsed();
        assert!(
            took < shutdown_timeout + SHUTDOWN_SLACK * 2 + Duration::from_millis(700),
            "shutdown took {took:?}"
        );
        let jobs: Vec<FuzzJob> = std::fs::read_to_string(dir.join("jobs.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let slow_job = jobs.iter().find(|job| job.job_id == slow).unwrap();
        assert_eq!(slow_job.state, JobState::Queued, "{jobs:?}");
        assert!(
            matches!(
                Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))),
                Err(DaemonError::DataDirInUse(_))
            ),
            "the webhook worker still holds the data dir"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shutdown_kills_owned_process_tree_and_requeues_job_for_restart() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir_guard, dir) = tempdir("shutdown-tree");
        let pid_file = dir.join("grandchild.pid");
        let script = dir.join("ignore-time.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ntrap '' TERM\nsleep 30 &\nprintf '%s' \"$!\" > '{0}.tmp'\nmv '{0}.tmp' '{0}'\nwait\n",
                pid_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let scheduler = Scheduler::start_with_shutdown_timeout(
            &ok_config(dir.clone(), script),
            Duration::from_secs(1),
        )
        .unwrap();
        let id = scheduler
            .submit(dir.clone(), "H".to_owned(), Duration::from_secs(1))
            .unwrap();
        // The bounds leave room for a loaded host: a hang is one that never
        // ends, not one a busy machine stretched past the shutdown timeout.
        let deadline = Instant::now() + Duration::from_secs(15);
        while !pid_file.is_file() {
            assert!(Instant::now() < deadline, "fuzz child did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        let grandchild_pid: u32 = std::fs::read_to_string(&pid_file).unwrap().parse().unwrap();

        let started = Instant::now();
        drop(scheduler);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "scheduler shutdown hung"
        );
        let saved: FuzzJob =
            serde_json::from_slice(std::fs::read(dir.join("jobs.jsonl")).unwrap().trim_ascii())
                .unwrap();
        assert_eq!(saved.job_id, id);
        assert_eq!(saved.state, JobState::Queued);

        let grandchild_status = PathBuf::from(format!("/proc/{grandchild_pid}/stat"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while grandchild_status.is_file() {
            let status = std::fs::read_to_string(&grandchild_status).unwrap();
            if status.split_whitespace().nth(2) == Some("Z") {
                break;
            }
            assert!(Instant::now() < deadline, "grandchild remained running");
            std::thread::sleep(Duration::from_millis(10));
        }

        let restarted =
            Scheduler::start(&ok_config(dir.clone(), PathBuf::from("/bin/true"))).unwrap();
        let next = restarted
            .submit(dir, "H-new".to_owned(), Duration::ZERO)
            .unwrap();
        assert_eq!(next, "J-000001");
    }

    // Runs `/bin/true`-style POSIX programs as the job binary.
    #[cfg(unix)]
    #[test]
    fn retained_capacity_rejects_without_changing_acknowledged_snapshot() {
        let (_dir_guard, dir) = tempdir("capacity-retained");
        let limits = SchedulerLimits {
            max_jobs: 1,
            max_list_page: 1,
            ..SchedulerLimits::default()
        };
        let scheduler = Scheduler::start_with_resource_limits(
            &ok_config(dir.clone(), PathBuf::from("/bin/true")),
            Duration::from_secs(1),
            DEFAULT_JOB_WALL_GRACE,
            limits,
        )
        .unwrap();
        assert_eq!(
            scheduler
                .submit(dir.clone(), "H".into(), Duration::ZERO)
                .unwrap(),
            "J-000000"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !std::fs::read_to_string(dir.join("jobs.jsonl"))
            .unwrap()
            .contains("\"complete\"")
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let before = std::fs::read(dir.join("jobs.jsonl")).unwrap();
        assert!(matches!(
            scheduler.submit(dir.clone(), "H2".into(), Duration::ZERO),
            Err(DaemonError::Capacity("retained jobs"))
        ));
        assert_eq!(std::fs::read(dir.join("jobs.jsonl")).unwrap(), before);
        assert_eq!(scheduler.list_jobs_page(0, usize::MAX).unwrap().len(), 1);
        assert!(scheduler.list_jobs_page(1, usize::MAX).unwrap().is_empty());
    }

    #[test]
    fn startup_enforces_byte_record_and_job_caps_without_rewriting_input() {
        let (_dir_guard, dir) = tempdir("capacity-recovery");
        let config = ok_config(dir.clone(), existing_bin());
        let path = dir.join("jobs.jsonl");
        let job = FuzzJob {
            job_id: "J-000000".into(),
            project_dir: dir.clone(),
            harness_id: "H".into(),
            time_budget_secs: 0,
            state: JobState::Complete,
            tenant: None,
            workspace: None,
            reason: None,
        };
        let line = format!("{}\n", serde_json::to_string(&job).unwrap());
        std::fs::write(&path, line.as_bytes()).unwrap();
        for limits in [
            SchedulerLimits {
                max_snapshot_bytes: line.len() - 1,
                ..SchedulerLimits::default()
            },
            SchedulerLimits {
                max_job_bytes: line.len() - 2,
                ..SchedulerLimits::default()
            },
        ] {
            assert!(matches!(
                Scheduler::start_with_resource_limits(
                    &config,
                    Duration::from_secs(1),
                    DEFAULT_JOB_WALL_GRACE,
                    limits,
                ),
                Err(DaemonError::Capacity(_))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), line.as_bytes());
        }
        std::fs::write(&path, format!("{line}{line}")).unwrap();
        let limits = SchedulerLimits {
            max_jobs: 1,
            ..SchedulerLimits::default()
        };
        assert!(matches!(
            Scheduler::start_with_resource_limits(
                &config,
                Duration::from_secs(1),
                DEFAULT_JOB_WALL_GRACE,
                limits,
            ),
            Err(DaemonError::CorruptJobs { .. }) | Err(DaemonError::Capacity(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn queued_capacity_rejects_before_id_or_snapshot_change() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir_guard, dir) = tempdir("capacity-queue");
        let entered = dir.join("entered");
        let release = dir.join("release");
        let script = dir.join("wait.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ntouch '{}'\nwhile [ ! -e '{}' ]; do sleep 0.01; done\n",
                entered.display(),
                release.display()
            ),
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&script).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&script, permissions).unwrap();
        let limits = SchedulerLimits {
            max_queued_jobs: 1,
            ..SchedulerLimits::default()
        };
        let mut config = ok_config(dir.clone(), script);
        config.max_concurrent_jobs = 1;
        let scheduler = Scheduler::start_with_resource_limits(
            &config,
            Duration::from_secs(1),
            DEFAULT_JOB_WALL_GRACE,
            limits,
        )
        .unwrap();
        scheduler
            .submit(dir.clone(), "first".into(), Duration::ZERO)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !entered.exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            scheduler
                .submit(dir.clone(), "waiting".into(), Duration::ZERO)
                .unwrap(),
            "J-000001"
        );
        let before = std::fs::read(dir.join("jobs.jsonl")).unwrap();
        assert!(matches!(
            scheduler.submit(dir.clone(), "rejected".into(), Duration::ZERO),
            Err(DaemonError::Capacity("queued jobs"))
        ));
        assert_eq!(std::fs::read(dir.join("jobs.jsonl")).unwrap(), before);
        std::fs::write(&release, b"").unwrap();
        drop(scheduler);
    }
}
