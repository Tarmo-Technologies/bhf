<!-- SPDX-License-Identifier: Apache-2.0 -->

# Extensions

You can add to bhf in four ways. Pick the one that fits:

| You want to | Use |
|---|---|
| Judge results, mutate inputs or drive a protocol with your own code | [An extension](#write-an-extension) |
| Run harnesses you already have, with their seeds and settings, or an OSS-Fuzz build | [A project manifest](#describe-existing-harnesses-in-a-manifest) |
| Fuzz Ada code that uses CORBA, without an ORB | [Fake CORBA](#generate-fake-corba-packages) |
| Fake a C library call that bhf does not fake yet | [A fake resource](#add-a-fake-resource), which means changing bhf's source |

To add a harness you wrote in C or C++, you need none of these. See [Custom harnesses](custom-harness.md).

## Write an extension

An extension is a program that bhf starts and talks to over standard input and output. Use one to catch wrong behavior that does not crash, such as a path that leaves its directory. You can write it in any language.

This complete example reports any input that contains a `..` path component. Save it as `path_oracle.py` and make it executable:

```python
#!/usr/bin/env python3
import base64, json, struct, sys

def read():
    header = sys.stdin.buffer.read(4)
    if not header:
        sys.exit(0)
    return json.loads(sys.stdin.buffer.read(struct.unpack("<I", header)[0]))

def write(message):
    body = json.dumps({"protocol": "bhf.extension.v1", **message}).encode()
    sys.stdout.buffer.write(struct.pack("<I", len(body)) + body)
    sys.stdout.buffer.flush()

read()  # bhf's hello
write({"provided_capabilities": ["oracle.evaluate"], "formats": ["json"],
       "name": "path-oracle", "version": "1.0.0"})

while True:
    request = read()
    path = base64.b64decode(request["payload"]["input_b64"]).decode("utf-8", "replace")
    answer = {"case": request["case"], "result": "ok"}
    if ".." in path.split("/"):
        answer["result"] = "finding"
        answer["finding"] = {
            "rule": "oracle.path-escape",
            "classification": "extension_oracle",
            "signature_inputs": ["oracle.path-escape"],
            "evidence": [{"key": "path", "value": path}],
        }
    write(answer)
```

Describe it in `extension.toml`, in the same directory:

```toml
schema = "bhf.extension-manifest.v1"
id = "path-oracle"
executable = "path_oracle.py"
required-capabilities = ["oracle.evaluate"]

[limits]
call-timeout-ms = 5000
```

Check that it starts, then try it on one input:

```sh
bhf extension validate --manifest extension.toml
printf '../etc/passwd' > input.bin
bhf extension evaluate --manifest extension.toml --input input.bin --work bhf_work
```

The last command writes a finding to `bhf_work/results/findings/` and exits with `1`. To shrink that finding's input:

```sh
bhf extension minimize --manifest extension.toml --finding bhf_work/results/findings/<finding-id>
```

To run the oracle on everything a fuzz run kept, add it to `bhf fuzz`. This needs the built-in engine.

```sh
bhf fuzz bhf_work --harness H-PARSER --time 5m --extension extension.toml
```

`bhf replay` cannot replay an extension's finding. Run `bhf extension evaluate` on its `testcase.bin` again.

| Exit code | Meaning for `evaluate` and `session` |
|---|---|
| `0` | Nothing wrong |
| `1` | A finding |
| `2` | Bad manifest or option |
| `3` | The target ended the session (`session` only) |
| `4` | The extension crashed, timed out or sent a bad reply |

An extension that fails never produces a finding.

### Manifest

bhf runs an extension only when you name its manifest, and refuses a manifest with an unknown setting.

| Setting | Meaning |
|---|---|
| `schema` | Always `bhf.extension-manifest.v1` |
| `executable`, `args` | The program, relative to the manifest, and its arguments |
| `required-capabilities` | What the extension must provide |
| `optional-capabilities` | What bhf uses if the extension provides it |
| `env`, `env-passthrough` | Variables to set, and names of variables to pass on. The extension gets no others |
| `allow-external-paths` | Allows a program outside the manifest's directory |
| `requires-bhf` | The oldest bhf that works, such as `>=0.7.0` |
| `[limits]` | `call-timeout-ms` (10000), `max-frame-bytes` (8 MiB), `max-restarts` (2), `cpu-seconds`, `address-space-bytes` |

### Messages

Each message is JSON with its length before it, as a 32-bit little-endian integer. bhf sends a greeting first, and the extension answers with its name and capabilities. Then bhf sends requests, and each answer repeats the request's `case`.

An answer has one of these results:

| `result` | Meaning |
|---|---|
| `ok` | The input is fine, or here is the value you asked for |
| `finding` | The input broke your rule. Add a `finding` object |
| `reject` | The extension cannot use this input |
| `unsupported`, `infrastructure_error` | The extension cannot answer |

`signature_inputs` decides which findings are the same. Leave out values that change with the input, or every input gives a new finding.

An extension can provide more than an oracle:

| Capability | Request | Value in an `ok` answer |
|---|---|---|
| `oracle.evaluate` | `input_b64` | None |
| `mutator.mutate` | `input_b64`, `seed` | `output_b64` |
| `codec.decode` | `input_b64` | `decoded` |
| `codec.encode` | `decoded` | `output_b64` |
| `codec.repair` | `input_b64` | `output_b64`, with lengths and checksums fixed |
| `scenario.next` | `step`, `seed_b64` | `message_b64`, or `done: true` |
| `scenario.observe-response` | `step`, `response_b64` | None |
| `lifecycle.setup`, `lifecycle.reset` | `root` | None |
| `lifecycle.teardown` | Nothing | None |

With the `scenario` capabilities, `bhf extension session` can drive a real service:

```sh
bhf extension session --manifest extension.toml --input seed.bin --work bhf_work --session-transport tcp:127.0.0.1:9000
```

If a description of the messages is enough for your service, use a [protocol profile](cli.md#protocol-sessions) with `bhf fuzz` and write no code.

`crates/extension_host/tests/fixtures/reference_extension.py` in the source tree implements every capability. The JSON schemas are `schemas/bhf.extension.v1.request.schema.json` and `schemas/bhf.extension.v1.response.schema.json`.

## Describe existing harnesses in a manifest

A project manifest keeps each harness with its seeds, dictionary and limits, so that everybody runs it the same way.

```toml
schema = "bhf.project.v1"

[project]
id = "my-project"
version = "1.0.0"

[[target]]
id = "parser"
engine = "builtin"
binary = "build/parser-harness"
build-command = ["make", "parser-harness"]
seeds = ["corpus"]
dictionaries = ["dict/parser.dict"]
time = "5m"

[target.env]
TOKEN = "${secret:API_TOKEN}"

[[target]]
id = "file-tool"
engine = "binary"
binary = "build/file-tool"
input-mode = "file"
target-args = ["@@"]
```

```sh
bhf project validate --manifest bhf-project.toml
bhf project run --manifest bhf-project.toml --target parser
```

`engine` is `builtin`, `afl++` or `binary`. The first two need a harness that bhf built or that links bhf's driver. Use `binary` for any other program, and write `@@` in `target-args` where the input file goes.

`project run` executes `build-command`. Pass `--skip-build` to use the binary as it is, and do not run a manifest you do not trust. Paths are relative to the manifest, and must stay inside its directory unless you pass `--allow-external-paths`.

`${secret:API_TOKEN}` comes from the variable `BHF_SECRET_API_TOKEN`, and `${env:NAME}` from `NAME`. Each must be the whole value.

Results go to `bhf_work_project/<project-id>/<target-id>/`, or to `--work-dir`.

A manifest can also load an extension. Add an `[[extension]]` table with its `executable`, `required-capabilities` and the other settings above.

### Import an OSS-Fuzz project

Point bhf at a directory with an OSS-Fuzz `build.sh`:

```sh
bhf project import-ossfuzz path/to/libfoo --work-dir bhf_work
bhf fuzz bhf_work --harness parse_fuzzer --time 5m
```

The first command prints the names of the harnesses it built. Use one in place of `parse_fuzzer`.

If `build.sh` is in an OSS-Fuzz checkout and the source is elsewhere, give the source with `--src`. bhf also imports dictionaries, options and seed corpora. Seed corpora need `unzip`.

The build runs in a sandbox without a network, so download what it needs first. It needs bubblewrap or firejail, and `--sandbox none` turns the sandbox off. If the build fails, read `bhf_work/ossfuzz/build.log`.

## Generate fake CORBA packages

Ada code that uses CORBA does not compile without the packages an ORB generates. bhf writes stand-ins for them so that a harness can call your servants directly.

`bhf auto` does this by itself when it finds `.idl` files or Ada code that uses CORBA. Run the command yourself for an IDL file outside the tree:

```sh
bhf fake-corba bhf_work --idl path/to/service.idl --idl-include-dir path/to/idl
```

The packages go to `bhf_work/fake_corba/`. Use `--idl-define NAME=VALUE` for IDL with conditionals, and `--ros-interface` for a ROS `.msg`, `.srv` or `.action` file.

These packages do not talk to other programs. To fuzz a running CORBA server, use a [GIOP profile](cli.md#giop-profiles).

## Add a fake resource

On Linux, bhf loads a library into the target that fakes files, sockets, environment variables and other resources. See what it covers:

```sh
bhf auto --list-fakes .
```

To fake another C library function, change bhf's source:

1. Copy `crates/bhf_runtrace_shim/src/hooks/identity.rs`, which fakes `getpid` and similar calls, and adapt it.
2. Add the module to `hooks/mod.rs`.
3. Add it to `REGISTRY` in `crates/bhf_runtrace_shim/src/registry.rs`, and to `MANIFEST` in `crates/runtrace_manifest/src/lib.rs`.
4. Run `cargo test -p bhf_runtrace_shim`. It fails when the two lists differ.

Your function runs inside the target at any moment, so it must follow these rules:

- Do not allocate memory. That excludes `String`, `Vec`, `Box` and `format!`.
- Take no lock except `OwnLock`.
- Hold a `HookGuard` while you log, so that the function does not call itself.
- Call the real function through `ResolvedFn`.
- Read settings from environment variables, and read each one once.

Put a fake that changes results behind a variable, as `BHF_FAKE_IDENTITY=1` does for the example.
