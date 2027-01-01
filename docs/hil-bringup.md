<!-- SPDX-License-Identifier: Apache-2.0 -->

# Bring up a board

These steps connect bhf to an Arm board through its debug probe, and then through its serial port. They use an ST Nucleo-F411RE, which costs about 15 dollars and has a probe on the board. Another Cortex-M board works the same way with another OpenOCD file.

No physical board has been validated with bhf yet. The same steps are tested against QEMU in place of a board, which you can [try first](#try-it-without-a-board).

## Install the tools

```sh
sudo apt-get install -y gcc-arm-none-eabi gdb-multiarch openocd
```

You also need your firmware, with the parts listed under "Prepare the firmware" in [Embedded targets](embedded.md). The step that checks the board needs a bhf source checkout and Rust.

## Connect and flash

1. Plug in the board and look for its probe. The output has a line with `ST-LINK/V2.1`.

   ```sh
   lsusb | grep -i st-link
   ```

2. Start OpenOCD. Wait for `Listening on port 3333 for gdb connections`.

   ```sh
   openocd -f board/st_nucleo_f4.cfg
   ```

   If it may not open the probe, install the udev rules that come with the `openocd` package. With a J-Link, use `-f interface/jlink.cfg -f target/stm32f4x.cfg`.

3. Flash the firmware. The output has `Loading section .text` and `Transfer rate`.

   ```sh
   gdb-multiarch firmware.elf -batch -ex 'target extended-remote :3333' \
     -ex 'monitor reset halt' -ex load -ex 'monitor reset halt'
   ```

## Write the board profile

A board profile is a small TOML file with the addresses of your firmware. Start from the template:

```sh
cp docs/hil-boards/nucleo-f411re.toml board.toml
arm-none-eabi-nm -n firmware.elf | grep -E 'bhf_|harness_done|adafuzz_probe'
```

Put the addresses in the file:

```toml
name = "nucleo-f411re"
gdb = "gdb:127.0.0.1:3333,done=0x08000200,fault=0x20000208,reset=monitor:reset halt"
coverage_map = "input=0x2000020c,input_cap=64,ring=0x20000000,write=0x20000200,wrapped=0x20000204,cap=512"
serial = "agent:serial:/dev/ttyACM0,baud=115200"
```

| Key | Symbol |
|---|---|
| `done` | `harness_done` |
| `fault` | `bhf_fault_flag` |
| `input`, `input_cap` | `bhf_input`, and its size |
| `ring`, `cap` | `adafuzz_probe_memory_buffer`, and its size |
| `write` | `adafuzz_probe_memory_buffer_write` |
| `wrapped` | `adafuzz_probe_memory_buffer_wrapped` |

If the firmware reads the input's length from `bhf_input_len`, add `input_len=` to the coverage map. The `serial` line is for the agent. Leave out the lines for a connection that you do not use.

The input buffer must be in a section that the startup code does not clear, because bhf writes it after the reset. Check that the section is `.noinit`:

```sh
arm-none-eabi-objdump -t firmware.elf | grep bhf_input
```

## Run one input

From the bhf checkout, with the full path of the profile:

```sh
BHF_HIL_PROFILE=$PWD/board.toml BHF_HIL_INPUT=41 \
  cargo test -p target_transport --test hil_board hil_board_gdb -- --nocapture
```

`BHF_HIL_INPUT` is the input in hex. The output ends like this:

```text
hil_board: attached, initial stop = Signal(5)
hil_board: read 68 register bytes
hil_board: run_input([41]) -> exit=Ok, fault=None, edges [100, 300]
hil_board: PASSED against gdbstub 127.0.0.1:3333
```

Then give it an input that you know makes the firmware fault. It must say `exit=Crash` with the value of your fault word.

## Fuzz the board

```sh
bhf fuzz bhf_work --harness H-BOARD --board-profile board.toml --seed-input A --time 10m --timeout 5s
```

The summary is JSON. Check these values before you start a long run:

| In the summary | Means |
|---|---|
| `coverage_edges` above 0 | The coverage works |
| `incomplete_observations` above 0 | bhf could not read the coverage after some runs. See below. |
| `halted` | The campaign stopped early. The text says why. |

Findings are in `bhf_work/results/`. To run one again, leave OpenOCD running and use `bhf replay`.

## Fuzz over the serial port

With the agent in the firmware you need no probe. [Embedded targets](embedded.md) says how to add it. Name the port in the `serial` line of the profile, then run:

```sh
bhf fuzz bhf_work --harness H-BOARD --board-profile board.toml --board-lane serial \
  --seed-input A --max-len 64 --time 10m --timeout 5s
```

Set `--max-len` to the size of the agent's input buffer.

## When it does not work

| Problem | Likely cause |
|---|---|
| Every run ends in a timeout | `done` is not where the run ends, or the firmware is stuck before it. |
| No edges | A wrong ring address, or the code under test was built without `-fsanitize-coverage=trace-pc`. |
| `incomplete_observations` grows | The ring is larger than the gdb server returns in one reply. Make the ring smaller, and `cap` with it. |
| The input has no effect | The startup code clears the input buffer, or the firmware reads another address. |
| A known fault is not reported | The fault handler does not set the fault word, or never reaches `harness_done`. |
| `the serial device sent nothing` | Wrong port or baud rate, or the agent is not running. |

The address that `nm` prints for a function can be odd. bhf corrects it for `done`.

## Try it without a board

This builds a small Cortex-M firmware, starts it in QEMU with only a gdb server, and runs four inputs through a board profile. One of them is a fault.

```sh
BHF_HIL_REQUIRE=1 cargo test -p target_transport --test hil_board -- --nocapture
```

It needs `arm-none-eabi-gcc` and `qemu-system-arm`. This runs the agent on a pseudo-terminal in place of a serial port:

```sh
cargo test -p bhf --test transport_agent_serial_cli -- --nocapture
```
