<!-- SPDX-License-Identifier: Apache-2.0 -->

# Embedded targets

bhf can fuzz firmware and RTOS code on your workstation, under an emulator, or on the device. Start on the workstation: it is the fastest, and it finds most parser bugs. Move closer to the hardware when the code needs it.

## Pick a mode

| You have | Use | What runs |
|---|---|---|
| Source only | [A host build with stubs](#fuzz-on-the-host-with-stubs) | The portable code, natively, with ASan and UBSan |
| A cross compiler and `qemu-user` | [A cross build](#fuzz-a-cross-build-under-qemu-user) | The target's instruction set and byte order |
| A debug probe, or any gdb server | [`gdb:`](#fuzz-through-a-debug-probe) | Your firmware on the board or emulator |
| A machine that `qemu-system` models | [`qemu-system:`](#fuzz-in-qemu-system) | Your firmware, restored from a snapshot before each input |
| A board that Renode models | [`renode:`](#fuzz-a-renode-board) | Your firmware, restored from a saved state |
| A device with a serial port or a network | [`agent:`](#fuzz-through-an-agent-on-the-device) | Your firmware, with a small agent linked in |
| A firmware image without source | [`bhf binary rehost`](binaries.md) | The image, in bhf's own Cortex-M emulator |
| A Linux driver or kernel | [`bhf kernel`](kernel.md) | The kernel, in a QEMU guest |

The emulator modes are tested with bare-metal Cortex-M3 images, FreeRTOS and Zephyr. No physical board and no proprietary RTOS image has been tested yet. bhf ships no vendor toolchain and no RTOS image: you supply those.

Each finding has a `fidelity` record that says what its run exercised, so a crash in a host build is not reported as one on the device.

## Fuzz on the host with stubs

```sh
bhf auto path/to/firmware --target parse_track_msg
```

For code behind a VxWorks, INTEGRITY or QNX `#ifdef`, bhf defines the platform macro and supplies fake vendor headers. For other missing headers it writes placeholders from how the code uses them. Handles do nothing, tasks are never scheduled, and no hardware answers, so use this mode for parsers, decoders and state machines.

If your project builds with a vendor toolchain, let bhf take the real flags from that build:

```sh
bhf auto path/to/firmware --build-command "make CROSS=arm-none-eabi-" \
  --extra-include /opt/vendor-sdk/include
```

If a target fails to build because of an undefined RTOS function, define that function in a C file and add `--extra-source rtos_stubs.c`. If the code gives false ASan reports, for example because it has its own allocator, add `--sanitizers none`. Then only crashes are findings.

### Memory-mapped registers

Firmware often reads registers at fixed addresses, which do not exist on the host. For a C target that is called directly, bhf maps the pages of the registers that the target uses and fills them with bytes from the input. This needs Linux.

A register that the code polls in a loop stays unmapped, because the loop would never end. C++ targets and generated call sequences get no mapping. A crash on an unmapped register gets the verdict `lab_only` and low severity. To fuzz such a target, use one of the modes below.

Set `BHF_NO_MMIO_EMULATION=1` to leave every register unmapped.

## Fuzz a cross build under qemu-user

```sh
bhf auto path/to/src --target-triple powerpc64-linux-gnu --runner qemu-ppc64
```

Use this to find bugs that depend on byte order, word size or alignment. There is no RTOS and no hardware, and ASan is off. See [Cross-compilation](cross-compilation.md).

## Prepare the firmware

The `gdb:`, `qemu-system:` and `renode:` modes read and write the target's memory. Your firmware needs these parts:

- an input buffer that the startup code does not clear
- a function where each run ends
- a ring buffer that records the coverage
- a word that the fault handler sets

This is all of it for a Cortex-M:

```c
#include <stdint.h>

#define RING_CAP 2048
volatile uint8_t  adafuzz_probe_memory_buffer[RING_CAP];
volatile uint32_t adafuzz_probe_memory_buffer_write;
volatile uint8_t  adafuzz_probe_memory_buffer_wrapped;
volatile uint32_t bhf_fault_flag;
__attribute__((section(".noinit"))) uint32_t bhf_input_len;
__attribute__((section(".noinit"))) uint8_t  bhf_input[64];

static void put(uint8_t byte) {
  adafuzz_probe_memory_buffer[adafuzz_probe_memory_buffer_write] = byte;
  if (adafuzz_probe_memory_buffer_write == RING_CAP - 1) {
    adafuzz_probe_memory_buffer_write = 0;
    adafuzz_probe_memory_buffer_wrapped = 1;
  } else {
    adafuzz_probe_memory_buffer_write++;
  }
}

/* The compiler calls this on every edge. A record is the byte 3, then the edge id. */
void __sanitizer_cov_trace_pc(void) {
  uint32_t id = (uint32_t)__builtin_return_address(0);
  put(3);
  for (int i = 0; i < 4; i++) put((uint8_t)(id >> (8 * i)));
}

__attribute__((noinline)) void harness_done(void) { for (;;) {} }

void HardFault_Handler(void) { bhf_fault_flag = 1; harness_done(); }

int parse_message(const uint8_t *data, uint32_t size);

int main(void) {
  parse_message(bhf_input, bhf_input_len);
  harness_done();
}
```

Compile the code under test with `-fsanitize-coverage=trace-pc`. Compile this file without it. Put `.noinit` in a RAM section that the startup code leaves alone.

An Ada harness gets its ring from the runtime that bhf compiles in. Build it with `--probe-backend memory_buffer`, as in [Cross-compilation](cross-compilation.md).

### Tell bhf the addresses

```sh
arm-none-eabi-nm -n firmware.elf | grep -E 'bhf_|harness_done|adafuzz_probe'
```

The addresses go into two options. `--target-transport` takes the end of the run and the fault word, and `--transport-coverage-map` takes the buffers. Write numbers in decimal or with `0x`. bhf reads and writes every word in target memory as little-endian.

| Coverage map key | Value |
|---|---|
| `input`, `input_cap` | Address and size in bytes of the input buffer. bhf never writes past it. |
| `input_len` | Optional. Address of a 32-bit word that bhf sets to the input's length. |
| `ring`, `cap` | Address and size in bytes of the coverage ring. |
| `write` | Address of the 32-bit index of the next byte to write. |
| `wrapped` | Address of the byte that is 1 once the ring has wrapped. |
| `coverage=semihosting` | Replaces the four ring keys. See [Coverage without a ring](#coverage-without-a-ring). |
| `cmplog`, `cmplog_cap` | Optional. Address and number of entries of the [comparison record](#get-past-magic-values). |

bhf reads the whole ring with one request, and QEMU's gdb server answers at most 2048 bytes. With a larger `cap` under QEMU the run goes on without coverage, and the summary counts every run in `incomplete_observations`. The ring of the Ada runtime is 65,536 bytes, so use semihosting for Ada under QEMU.

These keys go after the address in `--target-transport`, separated by commas:

| Key | Value |
|---|---|
| `done` | Address of the function that ends a run. bhf sets a breakpoint there. |
| `done_kind` | Breakpoint kind. The default, 2, is for Arm Thumb. |
| `fault` | Address of the fault word. bhf clears it before each input. Any other value afterwards is a crash. |
| `fault_width`, `fault_clear` | Size of that word in bytes, and its value when there is no fault. Defaults: 4 and 0. |
| `firmware` | Path of the ELF file. Findings then record its hash, build ID, compiler and RTOS version. |
| `task_id` | Address of a word that holds the current task. Findings record it. |
| `cycles`, `cpu_hz` | Time runs with a counter on the target. See [Catch missed deadlines](#catch-missed-deadlines). |

## Fuzz through a debug probe

Start OpenOCD, a J-Link GDB server or another gdb server, flash the firmware, then run:

```sh
bhf fuzz bhf_work --harness H-BOARD --timeout 5s --time 10m \
  --target-transport "gdb:127.0.0.1:3333,done=0x08000200,fault=0x20000208,reset=monitor:reset halt" \
  --transport-coverage-map input=0x2000020c,input_cap=64,ring=0x20000000,write=0x20000200,wrapped=0x20000204,cap=512
```

In every on-target mode, `--harness` only names the campaign. The code under test is the one in the firmware.

`reset=` says how the target restarts before each input:

| Value | For |
|---|---|
| `restart` (default) | Servers that support gdb's restart packet |
| `monitor:reset halt` | OpenOCD and J-Link |
| `monitor:system_reset` | The gdb server of `qemu-system` |

To keep these settings in a file, use a board profile. [Bring up a board](hil-bringup.md) has the steps for a physical board.

## Fuzz in qemu-system

Start the machine stopped, with a gdb port, a QMP port and a small disk. QEMU needs the disk to store the snapshot, even if the firmware has no use for one.

```sh
qemu-img create -f qcow2 scratch.qcow2 64M
qemu-system-arm -M mps2-an385 -nographic -S -kernel firmware.elf \
  -gdb tcp::3333 -qmp tcp:127.0.0.1:4444,server,nowait \
  -drive if=none,file=scratch.qcow2,format=qcow2,id=sc0 &

bhf fuzz bhf_work --harness H-QEMU --timeout 5s --time 10m \
  --target-transport qemu-system:qmp=127.0.0.1:4444,gdb=127.0.0.1:3333,done=0xa8,fault=0x20000208 \
  --transport-coverage-map input=0x2000020c,input_cap=64,ring=0x20000000,write=0x20000200,wrapped=0x20000204,cap=512
```

Both ports must be TCP. Restart QEMU before each campaign, because bhf takes the snapshot from the state it finds.

### Reset faster

`reset=` sets what happens between inputs:

| Value | What it does | Use it when |
|---|---|---|
| `loadvm` (default) | Restores the snapshot before every input | You need every input to start from the same state |
| `persistent` | Restores it only after a crash, a hang or an unclear run | The firmware can loop over inputs |
| `fast` | Resets the machine and restores only the memory that the last run wrote | Most other firmware, when `loadvm` is too slow |

For `persistent`, `harness_done` must return into a loop that reads the input again. Anything that one input leaves behind is there for the next.

```c
__attribute__((noinline)) void harness_done(void) { __asm volatile("" ::: "memory"); }

int main(void) {
  for (;;) {
    parse_message(bhf_input, bhf_input_len);
    harness_done();
  }
}
```

For `fast`, QEMU must load a bhf plugin that logs the written memory. Add `reset=fast,dirty_log=/tmp/bhf-dirty.log` to the spec and run `bhf fuzz` once. It builds the plugin, prints the `-plugin` option for QEMU and stops. Restart QEMU with that option and run again.

- bhf builds the plugin on Linux and macOS hosts only.
- The plugin is made for QEMU 8. For a version that wants another plugin API, set `BHF_QEMU_PLUGIN_VERSION`.
- QEMU is GPL-2.0, so `--profile strict-permissive` refuses `reset=fast`.
- `fast` does not restore memory that a device wrote by DMA. Use `loadvm` if your firmware depends on it.

`bhf replay` and `bhf minimize` always restore the snapshot first. A finding of a persistent run that depends on earlier inputs may not replay.

## Fuzz a Renode board

Start Renode with its monitor on a TCP port and the board loaded but not started:

```sh
renode --disable-gui -P 1234 board.resc &

bhf fuzz bhf_work --harness H-RENODE --timeout 5s --time 10m \
  --target-transport renode:monitor=127.0.0.1:1234,gdb=127.0.0.1:3333,snapshot=/tmp/base.save,done=0x188,fault=0x20000100 \
  --transport-coverage-map input=0x2000020c,input_cap=64,ring=0x20000004,write=0x20000204,wrapped=0x20000208,cap=512
```

`snapshot=` is a file on the Renode host. Its directory must exist. bhf starts Renode's gdb server itself on the port in `gdb=`, so do not put a port mapping in between.

Renode reloads the whole emulation for each input, so expect a few inputs per second. This mode is tested with a minimal board, not with the board files of a vendor.

## Fuzz through an agent on the device

The agent is a small C file that you link into the firmware. It reads an input from a UART or a socket, runs it, and sends back the coverage and any fault. This mode needs no debug probe and no coverage map.

```sh
bhf fuzz bhf_work --harness H-DEV --target-transport agent:serial:/dev/ttyUSB0,baud=115200 --max-len 4096 --timeout 5s
bhf fuzz bhf_work --harness H-DEV --target-transport agent:tcp:192.0.2.10:9000 --max-len 4096 --timeout 5s
```

Set `--max-len` to the size of the agent's input buffer. On Windows the serial device is a port such as `COM3`.

To try it without a board, run the agent on your workstation. `target.c` defines `LLVMFuzzerTestOneInput`:

```sh
cc -c c_runtime/bhf_agent.c
cc -I c_runtime -c c_runtime/examples/agent_posix.c
clang -fsanitize-coverage=trace-pc-guard -c target.c
cc -o agent agent_posix.o bhf_agent.o target.o
./agent 9000 &
bhf fuzz bhf_work --harness H-AGENT --target-transport agent:tcp:127.0.0.1:9000 --max-len 4096
```

On your board, do this:

1. Add `c_runtime/bhf_agent.c` and its header to the firmware. They need no heap, and only `setjmp` from the C library.
2. Fill in a `bhf_agent_config` with your read and write functions, an input buffer, an edge buffer and the function under test. Pass it to `bhf_agent_init()`, then call `bhf_agent_serve()`.
3. Call `bhf_agent_fault()` from your fault handlers.
4. Build the code under test with `-fsanitize-coverage=trace-pc` (GCC) or `trace-pc-guard` (clang). Build the agent without either.

After a fault the agent jumps out of the handler and waits for the next input. If that is not safe on your system, build it with `BHF_AGENT_NO_SETJMP` and call `bhf_agent_report_fault()` from another task.

For Zephyr there is a [ready module](../c_runtime/zephyr/README.md). For FreeRTOS, start from `agent_task.c` in the [reference project](../crates/target_transport/tests/freertos/README.md). To write your own agent, see the wire format at the top of `c_runtime/bhf_agent.h`.

## Get past magic values

Random changes rarely hit a 4-byte constant. If you know the constants, list them in a file in AFL's dictionary format and pass `--dict tokens.dict`. For a text format, pass a grammar with `--grammar`.

With the memory modes, the firmware can also record its comparisons, and bhf then tries the values that the input was compared with. Build the code under test with `-fsanitize-coverage=trace-pc,trace-cmp` and add this to the firmware:

```c
#include <stdint.h>

#define BHF_CMPLOG_CAP 32
volatile struct {
  uint32_t count;      /* bhf sets it to 0 before each run */
  uint32_t reserved;
  struct { uint64_t lhs, rhs; uint32_t width, site; } entries[BHF_CMPLOG_CAP];
} bhf_cmplog;

static void record(uint64_t a, uint64_t b, uint32_t width, uint32_t site) {
  uint32_t n = bhf_cmplog.count;
  if (n < BHF_CMPLOG_CAP) {
    bhf_cmplog.entries[n].lhs = a;
    bhf_cmplog.entries[n].rhs = b;
    bhf_cmplog.entries[n].width = width;
    bhf_cmplog.entries[n].site = site;
  }
  bhf_cmplog.count = n + 1;
}

#define CMP(name, type) \
  void __sanitizer_cov_trace_##name(type a, type b) { \
    record(a, b, sizeof(type), (uint32_t)__builtin_return_address(0)); \
  }
CMP(cmp1, uint8_t)  CMP(const_cmp1, uint8_t)
CMP(cmp2, uint16_t) CMP(const_cmp2, uint16_t)
CMP(cmp4, uint32_t) CMP(const_cmp4, uint32_t)
CMP(cmp8, uint64_t) CMP(const_cmp8, uint64_t)
```

Then add `cmplog=<address of bhf_cmplog>,cmplog_cap=32` to the coverage map. `comparisons` in the run summary must be above zero. Under QEMU, keep the record at 85 entries or fewer.

## Coverage without a ring

If the target has no RAM to spare, it can send its coverage through semihosting. An Ada harness does this with `--probe-backend semihosting`. C firmware writes the same records to the semihosting stderr.

Let the debugger handle the semihosting calls:

- QEMU: start it with `-semihosting-config enable=on,target=gdb`. With QEMU's default, the coverage goes to the console and bhf never sees it.
- OpenOCD: run `arm semihosting enable` and `arm semihosting_fileio enable`.

Then use `coverage=semihosting` in the coverage map in place of `ring`, `write`, `wrapped` and `cap`. Anything else that the firmware prints to that stream breaks the coverage of the run. Each write is a round trip to the host, so a ring is faster.

## Faults and hangs

A fault on the target becomes a finding, as a crash on the host does:

| Fault | Rule |
|---|---|
| CPU exception, MPU or MMU fault | `BHF-210` |
| Stack overflow | `BHF-207` |
| Assertion or panic | `BHF-557` |
| Watchdog reset, timeout | `BHF-555` |

A fault word has no address in it, so bhf cannot tell two such faults apart. It then keeps one finding for each different input, up to 16.

Always set `--timeout`. Without it, a target that stops answering ends the campaign after 60 seconds, without a finding, and a silent serial device is waited for forever.

With it, a hang is a finding in the `gdb:`, `qemu-system:` and `renode:` modes. `qemu-system:` then restores the snapshot and goes on. In the other modes the campaign goes on only if the target answers again. An agent that hangs looks like a lost link, so let a watchdog on the device report it.

A campaign that ends early exits with 1 and gives the reason in `halted`.

### Catch missed deadlines

`--deadline` reports every input that takes longer than the time you give, even if it finishes:

```sh
bhf fuzz bhf_work --harness H-DEV --deadline 250ms --timeout 5s --target-transport agent:tcp:192.0.2.10:9000
```

The time includes the link to the target. For a precise limit, time the run with a counter on the target. Add `cycles=dwt,cpu_hz=100000000` to a `gdb:` spec, with the clock rate of your Cortex-M.

QEMU does not model that counter. Use one that the machine does model and give its address. On `mps2-an385`, that is `cycles=0x40028018,cpu_hz=25000000`, with QEMU started with `-icount shift=0,sleep=off`.

## Replay a finding

```sh
bhf replay bhf_work/results/findings/F-0000-68135262 --stability-runs 10
```

The target must be running and reachable at the address that the finding records. For `agent:tcp` and `gdb`, `--transport-endpoint HOST:PORT` names another one. With `--stability-runs`, the result says how many runs showed the fault. If only some did, the fault depends on state that the reset does not restore.

`bhf minimize` shrinks the input on the target in the same way. It tries an empty input too, which QEMU's gdb server refuses, so under QEMU it stops with `memory write: E22`.

## Fuzz a protocol on the device

If the device expects a conversation, describe the messages in a protocol profile. Each test case is then a whole session:

```sh
bhf fuzz bhf_work --harness H-PLC --protocol-profile profiles/protocols/modbus-tcp.toml \
  --session-transport tcp:192.0.2.10:502 --iterations 5000
```

`--session-transport` also takes `udp:HOST:PORT` and `serial:PATH,baud=N`. These report how the device answers, but no coverage. `transport:` in front of a target spec from this page adds coverage and faults: each message is then one run on the target. `reset=persistent`, `reset=fast` and `cmplog` do not work there.

The profiles in `profiles/protocols/` are examples to copy.

## Use several targets at once

```sh
bhf fuzz bhf_work --harness H-AGENT --workers 4 --target-transport "agent:tcp:127.0.0.1:{9000+worker}"
```

`{worker}` becomes 0, 1, 2 and so on, and `{9000+worker}` becomes a port. The targets share one corpus and one set of findings. If one of them stops answering, the campaign ends. With `reset=fast`, give each QEMU its own log: `dirty_log=/tmp/bhf-dirty-{worker}.log`.
