<!-- SPDX-License-Identifier: Apache-2.0 -->

# LLM assistance

bhf finds targets, builds, fuzzes and replays without a model. You can add one to plan a run, draft a harness, or explain a finding or a build error. There are two ways:

| You want | Use | API key |
|---|---|---|
| Your AI agent to read bhf's targets and findings | [MCP](#use-bhf-from-your-ai-agent) | None |
| A model's answer on the command line or in a script | [`bhf llm`](#ask-a-model-from-the-command-line) | Depends on the provider |

bhf never acts on a model's answer. It writes no harness, runs no command and records no finding from it. `bhf auto` never calls a model.

## Use bhf from your AI agent

Every `bhf-daemon` can serve MCP. Register it by its absolute path, then restart your client:

```sh
claude mcp add --scope user bhf -- /absolute/path/to/bhf-daemon --mcp
codex mcp add bhf -- /absolute/path/to/bhf-daemon --mcp
```

| Tool | What it gives the agent |
|---|---|
| `bhf_scan` | The structure of an Ada tree |
| `bhf_list_targets` | Ranked Ada, C and C++ targets |
| `bhf_load_findings` | The findings in a directory |
| `bhf_prepare_assistance` | A prompt for one of the tasks below. Needs the `llm` feature |
| `bhf_preflight_harness` | A check of a draft harness's structure, without compiling it. Needs the `llm` feature |

The tools only read. To build or fuzz, the agent must run `bhf` in a shell, under the rules you set for it. Review any command with `--build-command`, `--probe-build`, `--run-untrusted` or `--unsafe-search-and-run-build-commands`, because these run code from the project.

## Ask a model from the command line

### Build bhf with the feature

Release binaries and Docker images do not have `bhf llm`. Build it from source:

```sh
cargo build --release --locked -p bhf -p bhf-daemon --features bhf/llm,bhf-daemon/llm
```

### Choose a provider

| `--provider` | What it uses | You need |
|---|---|---|
| `codex` (default) | The Codex CLI on your machine | A login in that CLI |
| `claude` | The Claude Code CLI on your machine | A login in that CLI |
| `openai` | OpenAI's API | `OPENAI_API_KEY` and `--model` |
| `anthropic` | Anthropic's API | `ANTHROPIC_API_KEY` and `--model` |
| `local` | A server on your machine with an OpenAI-compatible API, such as Ollama | `--model` |

Check what is set up, then send a small request:

```sh
bhf llm status
bhf llm test --provider claude
bhf llm test --provider local --model <model-name>
```

`status` calls no model and prints no keys. `local` uses `http://127.0.0.1:11434/v1`, which is Ollama's address. For another server or a gateway, pass `--base-url`.

bhf reads keys only from the environment. If yours is in another variable, name it with `--api-key-env`.

### Ask

Name a task, ask a question, and give the files the model needs:

```sh
bhf llm assist --provider claude --task analyze-findings --question 'Which of these share a cause?' --input bhf_work/results/findings.json
```

| `--task` | Use it to | Useful `--input` files |
|---|---|---|
| `plan-run` | Choose targets, time and limits | Output of `bhf sloc` and `bhf auto --dry-run` |
| `generate-harness` | Draft a harness. Needs `--target-symbol` | The header, the source and a caller |
| `analyze-findings` | Group and rank findings | `finding.json`, `results/findings.json` |
| `explain-code` | Understand a function | The source around it |
| `diagnose-error` | Find why a build or run failed | The full error output |

For harness tasks, `--language` takes `ada`, `c` or `cpp`. Repeat `--input` for more files, and add `--json` for output a script can read.

To see the prompt without sending it, or to paste it somewhere else, use `prompt` with the same options:

```sh
bhf llm prompt --task diagnose-error --question 'Why does this not link?' --input build.log
```

`bhf llm` exits with `1` when the provider fails, and with `2` when an option, a file or a key is wrong.

### Check the answer

A model can invent functions, flags and line numbers. Use bhf to test what it says:

- For a harness, run [`bhf build`](cli.md#build) and a short `bhf fuzz`, and check that coverage grows.
- For a finding, run `bhf replay`. `bhf explain` gives bhf's own account of the crash, without a model.
- For a build error, try one fix at a time.

## What leaves your machine

| Way | What is sent, and where |
|---|---|
| `bhf llm prompt`, `bhf llm status` | Nothing |
| `--provider local` | The prompt goes to the server at `--base-url` |
| `--provider openai`, `anthropic` | The prompt goes to that company's API, or to your `--base-url` |
| `--provider claude` | The prompt goes through the Claude Code CLI, which gets no tools |
| `--provider codex` | The prompt goes through the Codex CLI, which can also read files |
| MCP | bhf sends data only to your client. The client sends what it reads to its own model |

The prompt holds your question and the whole content of each `--input` file. bhf does not remove secrets, so check logs and findings first. Run `bhf llm prompt` with the same options to see exactly what goes out.

bhf runs the Codex CLI in your current directory with a read-only sandbox. It cannot change files, but it may read and send more than the prompt. Use another provider if that matters.

On a host without a network, use `local` or no model. Source code and findings can contain text that tries to instruct a model, so review any command it suggests.

## Limits

| Limit | Default | Change it with |
|---|---|---|
| Time for an answer | 180 seconds | `--timeout-secs` |
| Length of an answer, `openai`, `anthropic` and `local` only | 4096 tokens | `--max-output-tokens` |
| Size of the `--input` files | 1/512 of available memory, 1 to 64 MiB | `BHF_LLM_MAX_EVIDENCE_BYTES` |
| Size of a provider's response | 1/512 of available memory, 1 to 64 MiB | `BHF_LLM_MAX_RESPONSE_BYTES` |
| Size of an MCP message | 1/512 of available memory, 1 to 64 MiB | `BHF_MCP_MAX_MESSAGE_BYTES` |
