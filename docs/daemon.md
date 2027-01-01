<!-- SPDX-License-Identifier: Apache-2.0 -->

# Daemon

`bhf-daemon` gives other programs access to bhf over standard input and output. It does three jobs:

- Serves editors and scripts over JSON-RPC. This is the default.
- Serves AI agents over MCP, with `--mcp`.
- Runs a queue of fuzz jobs, with `--jobs-dir`.

The [editor plugins](editors.md) start the daemon themselves, so you need this page only to write your own client or to run a queue.

| Option | Effect |
|---|---|
| `--mcp` | Speaks MCP in place of JSON-RPC. Cannot be combined with the next two options |
| `--jobs-dir DIR` | Accepts fuzz jobs and keeps the queue in `DIR/jobs.jsonl` |
| `--security-config FILE` | Requires a token, and limits each client to one directory |
| `--job-workers N` | Jobs to run at once. Default 1 |
| `--bhf PATH` | The `bhf` that runs the jobs. Default: the one beside `bhf-daemon`, then the one on `PATH` |

## Send a request

Put a `Content-Length` header before each JSON-RPC 2.0 message:

```sh
body='{"jsonrpc":"2.0","id":1,"method":"listTargets","params":{"path":"src","top":10}}'
printf 'Content-Length: %d\r\n\r\n%s' "${#body}" "$body" | bhf-daemon
```

| Method | Parameters | Result |
|---|---|---|
| `scan` | `path` | A summary of the Ada files |
| `listTargets` | `path`, `top` | Ranked Ada, C and C++ targets |
| `findings` | `findings`, a directory. Default `bhf_work/results/findings` | The findings in it |
| `rankAt` | `path`, `line`, `column` | The Ada target at that position |
| `instrumentPreview` | `path` | An Ada file with trace points added. Nothing is written |
| `staticScan` | `path`, `out`, `sarif`, `fail_on`, `suppressions`, `baseline`, `policy`, `enabled_rules`, `disabled_rules` | The report and exit code of [`bhf static-scan`](static-analysis.md). Files go to `out`, by default `bhf_work/static` |
| `submitJob` | `project_dir`, `harness_id`, `time_budget_secs` | The id of a new fuzz job |
| `listJobs` | `offset`, `limit` (default 100, at most 1000) | The number of jobs, and one page of them |
| `cancelJob` | `job_id` | The job's new state |

The last three need `--jobs-dir`. To generate, build, replay or minimize, run the [`bhf` command](cli.md).

| Error code | Meaning |
|---|---|
| `-32600` | The request is not valid JSON-RPC |
| `-32601` | Unknown method |
| `-32602` | Wrong parameters |
| `-32000` | The call failed, or the daemon has no job queue |
| `-32001` | The token is missing or wrong |
| `-32002` | The client's role does not allow this call |
| `-32003` | The path is outside the client's directory |

## Connect an AI agent

Register the daemon with your MCP client by its absolute path:

```sh
claude mcp add --scope user bhf -- /absolute/path/to/bhf-daemon --mcp
codex mcp add bhf -- /absolute/path/to/bhf-daemon --mcp
```

The MCP mode of a default build has three read-only tools: `bhf_scan` summarizes an Ada tree, `bhf_list_targets` ranks Ada, C and C++ targets, and `bhf_load_findings` reads a directory of findings. A build with `--features llm` adds `bhf_prepare_assistance`, which writes a prompt for a task, and `bhf_preflight_harness`, which checks the structure of a draft harness without compiling it.

No tool builds, fuzzes, edits files or runs commands. MCP mode has no login and serves one local user. [LLM assistance](llm.md) explains what an agent can do with these tools.

## Run a queue of fuzz jobs

Start the daemon with a directory for the queue:

```sh
bhf-daemon --jobs-dir /var/lib/bhf-jobs --job-workers 4
```

Each job runs `bhf fuzz` on a harness you have already built. Submit one with:

```json
{"jsonrpc":"2.0","id":1,"method":"submitJob","params":{"project_dir":"/srv/parser/bhf_work","harness_id":"H-PARSER","time_budget_secs":3600}}
```

A `time_budget_secs` of `0` fuzzes until you cancel the job. A job is `queued`, `running`, `complete`, `failed` or `cancelled`.

What a job prints goes to the daemon's standard error.

A cancelled job saves its findings first. bhf kills it if it has not stopped after 12 seconds.

If you stop the daemon, it puts running jobs back in the queue for the next start. If it crashes, those jobs are `failed`.

A finished job does not update `results/` at once. bhf rebuilds it within 60 seconds of the project's last job, or every 5 minutes while more jobs run.

## Share the daemon

By default the daemon has no login. To serve several users, give each one a token, a directory and a role:

```json
{
  "mode": "multi_tenant",
  "tenants": [
    { "tenant": "alpha", "token_file": "alpha.token", "workspace_root": "/srv/alpha", "role": "operator" },
    { "tenant": "audit", "token_file": "audit.token", "workspace_root": "/srv/alpha", "role": "viewer" }
  ]
}
```

```sh
chmod 600 alpha.token audit.token
bhf-daemon --security-config security.json --jobs-dir /var/lib/bhf-jobs
```

Paths in the file are relative to it. Each token needs at least 16 characters, and only the daemon's user may read its file. On Windows bhf does not check this, so restrict the file yourself. For one tenant, use the mode `workspace_shared`. The daemon exits with `2` when it cannot use the file.

Each request then carries the token:

```json
{"jsonrpc":"2.0","id":1,"method":"listTargets","auth":{"tenant":"alpha","token":"<token>"},"params":{"path":"/srv/alpha/src"}}
```

| Role | May call |
|---|---|
| `viewer` | `scan`, `listTargets`, `findings`, `rankAt`, `listJobs` |
| `operator` | Also `instrumentPreview`, `staticScan`, `submitJob`, `cancelJob` |
| `workspace_admin` | Also `staticScan` with its own policy, baseline, suppressions or rule selection |

Every path in a request must be inside the tenant's `workspace_root`. Tenants with the same `workspace_root` see each other's jobs, and no others.
