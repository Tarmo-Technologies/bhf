<!-- SPDX-License-Identifier: Apache-2.0 -->

# Linux kernel drivers

`bhf kernel` finds bugs in Linux drivers. There are two ways to use it:

- bhf runs the kernel in QEMU and fuzzes it with system calls. You need a test kernel and `qemu-system-x86_64`.
- syzkaller does the fuzzing. bhf writes the description of your driver for it, and turns the crashes it finds into bhf findings.

## Fuzz a driver in QEMU

```sh
bhf kernel fuzz --kernel bzImage --module widget.ko \
  --source drivers/misc/widget --source include/uapi/linux/widget.h \
  --work-dir bhf_work --time 1h
```

bhf boots the kernel, loads the module and starts from the ioctl commands that it reads in `--source`. Give the driver's `.c` files and the header that defines its commands. To fuzz a driver without its source, name its device node with `--device /dev/widget`.

### Prepare the kernel

Build it with these options:

| Option | For |
|---|---|
| `CONFIG_KCOV`, `CONFIG_DEBUG_FS` | Coverage. Without them the fuzzing is blind. |
| `CONFIG_KCOV_ENABLE_COMPARISONS` | Getting past value checks. Optional, and worth it. |
| `CONFIG_KASAN` | Reports of memory errors |
| `CONFIG_DEVTMPFS`, `CONFIG_VIRTIO_CONSOLE` | The connection to bhf |

Build the module against the same kernel tree. If the guest cannot load it, the campaign stops before it runs anything and prints the reason.

To try bhf with a kernel that is known to work, run this in a source checkout. It downloads and builds Linux 6.12 and an example driver with a planted bug:

```sh
sudo apt-get install build-essential flex bison bc libelf-dev libssl-dev qemu-system-x86
scripts/ci/build-kcov-guest-kernel.sh ~/kcov-guest
bhf kernel fuzz --kernel ~/kcov-guest/bzImage --module ~/kcov-guest/widget.ko \
  --source tests/fixtures/kernel_widget/linux --work-dir bhf_work --time 10m
```

You do not need a disk image. bhf builds a small one in memory, with a helper program that it compiles with `cc` and links statically. Use `--executor` to supply that program yourself.

### Options

| Option | Default | Effect |
|---|---|---|
| `--time`, `--iterations` | 1000 runs | The budget. With `--time` alone there is no limit on runs. |
| `--seeds DIR` | none | More programs to start from |
| `--stop-after-findings N` | none | Stop after N findings |
| `--accel` | `auto` | KVM if `/dev/kvm` is usable. Otherwise emulation, which is much slower. |
| `--memory`, `--smp` | 1024 MiB, 1 CPU | Size of the guest |
| `--append`, `--qemu-arg` | none | More kernel arguments, and more QEMU arguments |
| `--timeout` | 10 s | Limit for one program |
| `--boot-timeout` | 300 s | Limit for the boot |

The guest boots with `panic_on_warn=1`, so a `WARNING` is a finding too. The guest starts again after each report.

bhf is tested with x86-64 guests. For another architecture, pass `--qemu`, its machine with `--qemu-arg`, and an `--executor` built for it.

### Read the results

KASAN, KMSAN, KCSAN, KFENCE and UBSAN reports become findings, and so do oopses, warnings, hangs and panics. Each is in `bhf_work/results/findings/F-KERNEL-*`:

| File | Content |
|---|---|
| `finding.json` | Title, class, rule, CWE, stack, and the memory access |
| `sanitizer.log`, `console.log` | The kernel's report and the console |
| `program.txt`, `repro.c` | The system calls, as text and as a C program |
| `testcase.bin` | The program for `bhf kernel replay` |

bhf runs the program of each new finding again in a fresh guest. If the same report appears, `kernel.reproduced` is true and the confidence is high. A bug that is found again is counted on the first finding.

If the guest dies without a report, the program is saved in `bhf_work/kernel/crashes/`, and there is no finding. `bhf_work/kernel/fuzz.json` has the coverage and the run counts. The next campaign in the same work directory continues from the saved corpus.

The exit status is 0 when the campaign used its budget, even if it found bugs. It is 1 when the guest could not boot or could not load the module.

### Replay a finding

```sh
bhf kernel replay bhf_work/results/findings/F-KERNEL-0000-0e49f8eb
```

It boots the kernel that the finding names and runs the program. If you moved or rebuilt the kernel, pass `--kernel` and `--module`.

| Output | Exit status |
|---|---|
| `MATCH`: the same report | 0 |
| `MISMATCH`: another report, or `NOT REPRODUCED` | 1 |
| The finding cannot be read, or the guest does not boot | 2 |

`bhf replay` and `bhf minimize` do not take kernel findings. They tell you which command to use.

To run programs without fuzzing, use `bhf kernel run --kernel bzImage --module widget.ko testcase.bin`. It prints each call's result, and exits with 1 if the kernel reported a bug.

## Describe a driver for syzkaller

```sh
bhf kernel syzlang drivers/misc/widget include/uapi/linux/widget.h --out ~/syzkaller/sys/linux
cd ~/syzkaller && make descriptions
```

This writes `dev_widget.txt` and `dev_widget.txt.const`. The second file holds the command numbers for every architecture that syzkaller supports, so you need neither a kernel build nor `syz-extract`. Then build and run syz-manager as usual.

Read the description before you use it. bhf lists the commands that it could not describe, with the reason, on the terminal and in `# Not described:` comments. Most often a type is missing: add the header that defines it. If the source does not name the device node, use `--device`.

bhf does not read these:

- commands and types that come from a macro with parameters
- command numbers that are computed when the driver runs
- `sizeof` in a command or an array length
- `#pragma pack`, and `aligned` attributes on struct members

The exit status is 1 if no command could be described.

## Import syzkaller crashes

```sh
bhf kernel import ~/syzkaller/workdir --work-dir bhf_work --source-root ~/linux
```

This takes a syz-manager work directory, its `crashes/` directory or a single crash. Each crash becomes a finding with its class, rule, CWE, stack and syzkaller's reproducers. With `--source-root`, the stack keeps only frames in that tree and shows their paths relative to it.

A crash with a reproducer has high confidence, one without has medium. Run the reproducer in your test machine, never on your workstation. Import the same directory again later to pick up new crashes and reproducers.

The exit status is 1 if there was nothing to import.
