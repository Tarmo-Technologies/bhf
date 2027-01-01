<!-- SPDX-License-Identifier: Apache-2.0 -->

# Binaries and firmware without source

```sh
bhf binary fuzz ./parser --input-mode file --seed-file samples/record.bin \
  --sandbox auto --iterations 100000 --time 10m --work-dir bhf_work
```

| You have | Use |
|---|---|
| A program you can run | [`bhf binary fuzz`](#fuzz-a-program) |
| A Cortex-M firmware image | [`bhf binary rehost`](#fuzz-a-firmware-image) |
| A set of files, packages or firmware blobs to look over first | [`bhf binary scan`](#take-an-inventory) |

If you can rebuild the program, do that instead. A source build gets sanitizers and finds more.

## Fuzz a program

bhf writes each input to stdin, or to a file with `--input-mode file`. The file's path becomes the last argument. Put it elsewhere with `@@`:

```sh
bhf binary fuzz ./convert --input-mode file --target-arg=--in --target-arg=@@ \
  --target-arg=--check --seed-file samples/a.img
```

Always give a real sample with `--seed-file`. Crashes and timeouts become findings in `bhf_work/results/`.

### Get coverage

The engine decides how far the run gets:

| `--engine` | What it does | Needs |
|---|---|---|
| `afl-qemu` | Coverage-guided, also for other processors | `afl-fuzz` and `afl-qemu-trace` |
| `afl-frida` | Coverage-guided, for programs of this host that QEMU runs badly | `afl-fuzz` and `afl-frida-trace.so` |
| `builtin` | Random changes to the seeds, without coverage | Nothing |
| `auto` | `afl-qemu` if it is installed, else `builtin` | |

Check the output for `"degraded": true`. It means that `auto` fell back to random changes, which rarely get past the first format check. The [container image](docker.md) has both AFL++ modes. Pass `--engine afl-qemu` to get an error instead of the fallback.

The built-in engine stops at the first crash, after `--iterations` runs or at `--time`. The default is 256 runs, so raise `--iterations` whenever you set a time.

Two options make the AFL++ modes faster:

- `--entrypoint 0x401080` starts each run at this address and skips the start-up before it.
- `--persistent-addr 0x4011b6` runs one function in a loop. Pick a function that reads one input and returns.

The addresses of a position-independent program are those where the emulator loads it, not those that `nm` prints.

### Run it safely

By default the program runs as you, without a sandbox. With `--sandbox auto`, every run has no network, cannot reach other processes, and writes only to its own directory. It can still read your files. If no sandbox works on the host, the campaign does not start.

Use a separate virtual machine for a program that may be malicious.

### Run it under Wine or QEMU

```sh
bhf binary fuzz ./harness.exe --runner wine --input-mode file \
  --target-arg=--mode --target-arg=fuzz --seed-file samples/a.bin
```

`--runner` works with the built-in engine only. Wine does not work with `--sandbox`.

### Find more than crashes

On Linux, `--runtime-oracles auto` also reports input that controls a command, a file path, a loaded library, a connection or an SQL query. It needs a dynamically linked program and the built-in engine.

For a rule of your own, pass a command that checks the state after each run:

```sh
bhf binary fuzz ./unpack --input-mode file --seed-file samples/a.zip \
  --oracle-command 'test ! -e /tmp/escaped || { echo path-escape; exit 1; }' \
  --reset-command 'rm -f /tmp/escaped'
```

Exit code 0 means clean and 1 means a finding, named by the first line of output. `$BHF_TESTCASE` is the input, and `$BHF_TARGET_EXIT` the program's exit code. The commands start in `$BHF_CASE_DIR`, a fresh directory for each run that the program sees too. They run outside the sandbox.

### Replay a finding

```sh
bhf replay --finding bhf_work/results/findings/BF-0001 --harness ./parser
bhf minimize --finding bhf_work/results/findings/BF-0001 --harness ./parser
```

Here `--harness` is required, and names the program.

## Fuzz a firmware image

`bhf binary rehost` runs an unchanged Cortex-M image in bhf's own emulator, with coverage. It needs no board and no toolchain.

```sh
bhf binary rehost firmware.elf --work-dir bhf_work \
  --input-buffer rx_buf --input-length rx_len --inject-at main \
  --seed-file seed.bin --iterations 20000
```

The input goes into the buffer `rx_buf` when the firmware reaches `main`. Names come from the ELF's symbols. For a raw image, give addresses and the load address:

```sh
bhf binary rehost firmware.bin --base 0x08000000 --ram 0x20000000:0x20000 \
  --input-buffer 0x20000008 --input-size 64 --inject-at 0x080000f0 \
  --seed-file seed.bin --work-dir bhf_work
```

If `input_not_delivered` in the output is not 0, runs ended before they reached `--inject-at`. The firmware usually waits for a peripheral then.

### Model the peripherals

Without `--input-buffer`, every read of a peripheral register takes bytes from the input. Describe the registers that need something else:

```sh
bhf binary rehost firmware.elf --svd STM32F407.svd \
  --mmio 0x40013000=constant:0x4c31a5c3 --seed-file seed.bin --work-dir bhf_work
```

| `--mmio ADDR=` | The register reads as |
|---|---|
| `passthrough` | Bytes of the input |
| `constant:VALUE` | The same value each time, for an ID or a ready flag |
| `bitextract:MASK` | Input in the bits of the mask, zero elsewhere |

bhf finds simple polling loops and models them itself. Pass the vendor's SVD file when you have it. Without one, bhf takes all of `0x40000000` to `0x5fffffff` for registers, and misses accesses to addresses where the part has nothing.

Interrupts that the firmware enables are raised at moments that the input picks. Turn that off with `--no-interrupts`.

### Judge the findings

A finding is an access to unmapped memory, a jump to a bad address or a HardFault. `bhf replay --finding bhf_work/results/findings/BF-0000` runs it again and needs no `--harness`.

Each one is labelled `rehosted, peripheral-modelled`. The peripherals were a model, so confirm it on the board or in the code before you report it. [Embedded targets](embedded.md) covers running on hardware.

The emulator does not model the FPU, the Cortex-M4 SIMD instructions, the MPU or privilege levels. A run that needs an instruction it does not know ends as `unsupported`, not as a finding.

## Take an inventory

```sh
bhf binary scan path/to/files --out bhf_work/binary
```

This reads ELF, PE and Mach-O files, static libraries, Debian packages and raw blobs. `binary-inventory.json` lists for each one its format, imports, libraries, hardening such as PIE, RELRO and CFG, embedded secrets, signs of packing and Go modules.

Match the components with a CVE database through `--cve-db cve-db.json`. [SBOM](sbom.md) says how to build one.

### Rank the functions to fuzz

Rizin, Ghidra or angr can list a program's functions and strings for bhf:

```sh
bhf binary adapter ./parser --adapter rizin --out bhf_work/rizin --profile external-tools
bhf binary fuzz ./parser --adapter-report bhf_work/rizin/binary-adapter-report.json \
  --input-mode file --seed-file samples/record.bin --work-dir bhf_work
```

The strings go into the fuzzer's dictionary. `adapter_report` in the output ranks the functions that handle input and suggests an address for `--persistent-addr`.

The default license profile does not run these tools, so `--profile external-tools` is required. See [Licensing](licensing.md).
