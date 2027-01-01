<!-- SPDX-License-Identifier: Apache-2.0 -->

# Cross-compilation

bhf can build C, C++ and Ada harnesses for another processor or for Windows, and run them under an emulator. Rust harnesses are built for the host only, and Java runs on the host's JVM.

To run on a board or a full system emulator, see [Embedded targets](embedded.md).

## Fuzz a whole tree for another processor

```sh
sudo apt-get install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu qemu-user
bhf auto path/to/src --work-dir bhf_work \
  --target-triple aarch64-linux-gnu --runner qemu-aarch64
```

bhf builds every C and C++ target with `aarch64-linux-gnu-gcc` and runs it under the runner. Use `--cc` and `--cxx` for a compiler with another name. If the host cannot run what the compiler builds, a runner is required.

Or put it in a file and pass it with `--config`:

```toml
[toolchain]
target = "aarch64-linux-gnu"
runner = "qemu-aarch64"
runner-args = ["-L", "/usr/aarch64-linux-gnu"]
```

Without `runner-args`, bhf gives a qemu-user runner `-L` with your `--sysroot`, or with `/usr/<triple>` if that directory exists.

### What is different from a native run

- There is no ASan, because it does not work reliably under qemu-user. Findings are crashes. To add compiler checks that trap, set `BHF_CROSS_GUARDS=1`.
- Coverage and comparison tracking work if the cross compiler supports them.
- The [runtime checks](runtime-checks.md) need a native run on Linux, so there are no findings such as command injection or path escape.
- AFL++ is not used. bhf's own engine is.

A bug that depends on byte order shows up only on a target with that byte order. `powerpc64-linux-gnu` with `qemu-ppc64` is a good big-endian choice.

`--probe-build` and `--build-command` still run your project's build for the host. bhf takes the compile flags from it and builds the static libraries again for the target. A generated `config.h` describes the host, which can be wrong for a target with another word size.

## Build one harness

```sh
bhf build bhf_work --harness H-C0001 --target aarch64-linux-gnu --runner qemu-aarch64
bhf fuzz bhf_work --harness H-C0001 --time 10m
```

| Option | Effect |
|---|---|
| `--target <triple>` | Uses `<triple>-gcc` and `<triple>-g++`. A clang named with `--cc` gets `--target=<triple>`. |
| `--toolchain <prefix>` | Uses `<prefix>-gcc` and `<prefix>-g++`. |
| `--cc`, `--cxx` | Name the compilers. |
| `--sysroot`, `--cflags`, `--ldflags`, `--define` | Complete the toolchain. |
| `--runner`, `--runner-arg` | The emulator, and the arguments before the harness. |

bhf saves the runner next to the harness. After that, `bhf fuzz`, `bhf replay` and `bhf minimize` use it without further options. `bhf build` also takes the `[toolchain]` table from `--config`. [`bhf auto`](auto.md) lists its keys.

## Fuzz code for other platforms in a native run

A native `bhf auto` run also finds code that is not meant for the host. It looks at the `#ifdef` around a C or C++ function and at directory names such as `arm64` or `neon`, and picks one of these lanes:

| Lane | Code | Compiler | Runner |
|---|---|---|---|
| `mingw` | `_WIN32`, `_MSC_VER` | `x86_64-w64-mingw32-gcc` | `wine` |
| `aarch64` | `arm64`, `aarch64`, `neon` directories | `aarch64-linux-gnu-gcc` | `qemu-aarch64` |
| `armhf` | `arm`, `armv7` directories | `arm-linux-gnueabihf-gcc` | `qemu-arm` |
| `ppc64le` | Directories with this name | `powerpc64le-linux-gnu-gcc` | `qemu-ppc64le` |
| `ppc64` | `ppc64`, `powerpc64` directories | `powerpc64-linux-gnu-gcc` | `qemu-ppc64` |
| `ppc` | `ppc`, `powerpc` directories | `powerpc-linux-gnu-gcc` | `qemu-ppc` |
| `mipsel` | Directories with this name | `mipsel-linux-gnu-gcc` | `qemu-mipsel` |
| `mips` | `mips` directories | `mips-linux-gnu-gcc` | `qemu-mips` |
| `sparc64` | `sparc`, `sparc64` directories | `sparc64-linux-gnu-gcc` | `qemu-sparc64` |

If a tool is missing, the target is skipped and the reason names what to install. Windows code is the exception: see below. Code for VxWorks, INTEGRITY and QNX is built for the host with [stubs](embedded.md).

To use your own toolchain for a lane, add a table to the file that you pass with `--config`:

```toml
[cross.aarch64]
cc = "/opt/arm/bin/aarch64-none-linux-gnu-gcc"
sysroot = "/opt/arm/aarch64-none-linux-gnu/libc"
runner = "qemu-aarch64"
runner-args = ["-L", "/opt/arm/aarch64-none-linux-gnu/libc"]
```

The keys are `target`, `cc`, `cxx`, `sysroot`, `runner` and `runner-args`. A key that you leave out keeps its default. Leave `sysroot` out for the cross compilers of Debian and Ubuntu: `/usr/aarch64-linux-gnu` is not a sysroot, and linking fails with it. These tables have no effect with `--target-triple`.

### Windows code under Wine

```sh
sudo apt-get install gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 wine
bhf auto path/to/src --work-dir bhf_work
```

bhf builds a Windows program and runs it under Wine, with coverage but without ASan. On first use it creates the Wine prefix, which takes about 15 seconds.

If bhf uses firejail as its sandbox, set `WINEPREFIX` to a directory other than `~/.wine`. Firejail hides that one, and every input is then rejected.

Without mingw or Wine, bhf builds the code for the host with a fake `windows.h`. That run has ASan, but handles do nothing and the findings are marked as reduced fidelity. Code that uses MFC or ATL is always built this way.

For bhf on Windows itself, see [Windows](windows.md).

## Build an Ada harness for another target

For a target that runs under qemu-user:

```sh
bhf build bhf_work --harness H-TEST --target aarch64-linux-gnu --runner qemu-aarch64
```

For a bare board:

```sh
bhf build bhf_work --harness H-TEST --target arm-eabi --runtime light-cortex-m3 --probe-backend memory_buffer
```

| Option | Effect |
|---|---|
| `--target` | The Ada target. Also the prefix of the tools. |
| `--runtime` | The Ada runtime, such as `light-cortex-m3` or `ravenscar-full`. |
| `--toolchain` | The prefix, if it is not the target. bhf runs `<prefix>-gprbuild`, or plain `gprbuild` if there is none. |
| `--ada-gprbuild`, `--ada-gnat` | Name the programs. |
| `--ada-switch` | Adds a compiler switch. |
| `--probe-backend` | Where the harness writes its coverage. See below. |

The harness project extends your own project, so your switches still apply. Where they conflict with bhf's, bhf's win.

For a whole tree, use `bhf auto` with `--ada-target`, `--ada-runtime` and `--runner`. Without them, Ada code for another platform is skipped.

### Probe backends

| Backend | Coverage goes to | Use it for |
|---|---|---|
| `host_file` (default) | A file on the host | Native runs and qemu-user |
| `memory_buffer` | A 64 KiB ring in the target's memory | A debug probe |
| `semihosting` | The debugger, through semihosting calls | QEMU, or a target without memory for the ring |
| `stub` | Nowhere. The exit status is all you get. | A first test that the program runs |

Every backend except `host_file` needs a `--target` other than the host.

For `semihosting`, your runtime or board package must define this function, or linking fails:

```c
void adafuzz_semihosting_write(uint32_t fd, const void *buf, uint32_t len);
```

[Embedded targets](embedded.md) shows how to read the ring and the semihosting stream.

## Replay under qemu-user

```sh
bhf replay bhf_work/results/findings/F-0000-c59b5402
```

If bhf built the harness with a runner, this is enough. For a harness that was built without one, name the emulator:

```sh
bhf replay bhf_work/results/findings/F-0000-c59b5402 \
  --qemu-user qemu-aarch64 --qemu-arg=-L --qemu-arg=/usr/aarch64-linux-gnu
```

`bhf fuzz`, `bhf minimize` and `bhf decode-args` take the same two options. The finding's `replay.py` uses the saved runner. Set `BHF_REPLAY_RUNNER` to change it.

## Run harnesses in a sandbox

`bhf fuzz`, `bhf replay`, `bhf minimize` and `bhf decode-args` run the harness in bubblewrap or firejail if one of them works on the host. In the sandbox it has no network and sees no other processes. If neither works, bhf says so and runs without one. Add `--sandbox-strict` to stop instead.

`bhf auto` fuzzes in the sandbox too, but some of its other runs are outside it, with your user's access: the first try of a new harness, the minimizing and checking of findings, and the replays under other sanitizers. Use a container or a virtual machine for code that you do not trust.

On Ubuntu 24.04, bubblewrap does not work for normal users while `kernel.apparmor_restrict_unprivileged_userns` is 1. Install firejail there.
