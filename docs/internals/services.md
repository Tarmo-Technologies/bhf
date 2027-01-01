<!-- SPDX-License-Identifier: Apache-2.0 -->

# Daemon and scheduler

`bhf-daemon` answers JSON-RPC requests on stdin and stdout. With `--jobs-dir` it also runs a queue of fuzz jobs. [Daemon](../daemon.md) explains how to use it.

- `crates/daemon` has the protocol, the tenants and the limits on messages.
- `crates/continuous_daemon` has the scheduler for the jobs.

## The job directory

| File | Content |
|---|---|
| `jobs.jsonl` | One line for each job, finished ones included |
| `.bhf-scheduler.lock` | The lock of the running scheduler |
| `running/<job>.pid` | The process ID of a running job |

Each change writes the whole of `jobs.jsonl` to a temporary file, syncs it, and renames it into place. On Unix the directory is synced too. A client gets a job ID only after that.

### One scheduler for each directory

The scheduler locks `.bhf-scheduler.lock` before it reads the jobs. A second one on the same directory fails to start. The operating system releases the lock when the process ends, so the file stays behind and means nothing by itself. Do not delete it: a new file is a new lock, and two schedulers could then run.

The lock works on a local disk, on one host. Do not use NFS or SMB for the directory, and let only the daemon's user write to it.

## Limits

| Limit | Value |
|---|---|
| Jobs on record, finished ones included | 10,000 |
| Jobs that wait | 1,024 |
| `jobs.jsonl` | 64 MiB |
| One job's record | 64 KiB |
| Jobs in one `listJobs` answer | 1,000 |
| Jobs that run at once | 64 |

These are in `SchedulerLimits` and have no options. At a limit, the scheduler refuses the job and changes nothing.

A message to or from the daemon can have 1/512 of the available memory, but at least 1 MiB and at most 64 MiB. Outside Linux the limit is 8 MiB. `BHF_DAEMON_MAX_MESSAGE_BYTES` sets it. A larger answer is replaced by an error, and the daemon goes on with the next request.

The `findings` method reads only `finding.json` files. It follows no symbolic links, and it stops at a number of findings and bytes that depend on the message limit.

## How a job ends

Each job is a `bhf fuzz` process. On Unix it has its own process group.

| Event | State of the job |
|---|---|
| The process ends well | `complete` |
| The process fails | `failed` |
| It is still running 30 seconds after its time budget | Killed, `failed` |
| The client cancels it | `cancelled` |
| The daemon stops | `queued`. It starts from the beginning next time. |
| The daemon crashed | `failed` after the next start, with a reason |

A cancelled job gets SIGTERM, and is killed with its children if it has not ended after 12 seconds. On Windows it is killed at once.

When the daemon stops, it gives the jobs 1 second to end, kills them, and waits 1 more.

After a crash, a job's process may still be running. On Linux the scheduler finds it by its process ID and command line, and kills it. On other systems it does not, so look for a leftover `bhf fuzz` yourself.

On Unix, a child that starts its own session leaves the process group and is not killed.

## When a write fails

The scheduler stops at the first failed write of `jobs.jsonl`, and prints a line that starts with `scheduler storage fault`. It takes no new jobs, stops the running ones, and writes nothing more until it is restarted. This way the file does not claim something that was not saved.

To recover:

1. Keep a copy of `jobs.jsonl` and of the message.
2. Stop the daemon, and any `bhf fuzz` that is left.
3. Fix the cause. It is usually a full disk or wrong permissions.
4. Start the daemon again. Leave the lock file where it is.
5. Look at the jobs that are now `failed`. Some may have finished before the fault.

If `jobs.jsonl` is damaged, the daemon does not start, and names the line. It does not change the file. Repair that line or restore a backup.

If a supervisor restarts the daemon, make it give up after a few tries, or it will loop on a full disk.

## Tenants

With `--security-config`, each job records the tenant and its workspace. A tenant sees and cancels only the jobs of its workspace. On Linux, paths are opened with `openat2`, so a symbolic link cannot lead out of the workspace.

The tokens separate requests, not processes. Every job runs as the user of the daemon, so a harness of one tenant can read the files of another. Run a daemon in a container of its own for each tenant that you do not trust.

## Open items

- Finished jobs are never removed. At 10,000 the scheduler takes no more until you move `jobs.jsonl` away.
- Every start and end of a job writes the whole file, so the scheduler gets slower as the file grows.
- `Scheduler::health()` reports the counts and the first fault, and no daemon method returns it.
- A last line that was cut off stops the daemon from starting, like any other damage.
- On Windows the directory is not synced after the rename, so a power loss can undo the last change.
- The scheduler can post to a webhook when a job changes state, but `bhf-daemon` has no option for it. A failed call is not repeated.
- Submitting the same job twice gives two jobs.
- No long-running load test has been done. One should measure memory, the size of `jobs.jsonl`, the time of `submitJob` and `listJobs` near the limits, and whether every accepted job survives repeated crashes.

## Test a change

```sh
cargo nextest run --locked -p continuous_daemon -p bhf-daemon
```

Tests use temporary directories, small scripts in place of `bhf`, and a server on the loopback address for webhooks.
