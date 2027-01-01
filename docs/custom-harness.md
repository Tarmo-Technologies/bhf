<!-- SPDX-License-Identifier: Apache-2.0 -->

# Custom C and C++ harnesses

Write a harness yourself when the code needs setup that a generated one cannot guess, or when you already have one for libFuzzer.

```sh
bhf generate-harness harness/drive_codec.cpp \
  --target LLVMFuzzerTestOneInput --id codec \
  --output bhf_work/harnesses \
  --extra-source lib/src/codec.cpp --extra-source lib/src/table.cpp \
  --extra-include lib/include
bhf build bhf_work --harness codec
bhf fuzz bhf_work --harness codec --time 60s --seed-file samples/record.bin
```

If you start from an OSS-Fuzz or ClusterFuzzLite project, [import it](#import-an-oss-fuzz-project) instead.

## Write an entry point

Write the function as you would for libFuzzer:

```cpp
// harness/drive_codec.cpp
#include <cstddef>
#include <cstdint>
#include "widgets/codec.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    widgets::Codec codec;
    codec.decode(data, size);
    return 0;
}
```

- In C++, declare it `extern "C"`.
- Do not define `main` and do not link with `-fsanitize=fuzzer`. bhf supplies the driver.
- Return instead of calling `exit()`, and reset global state between calls. One process runs many inputs.

`generate-harness` wraps the function. Name the library sources it calls with `--extra-source` and their header directories with `--extra-include`.

### Run it with `bhf auto`

`bhf auto` can build and fuzz the same file, and repairs its build as it does for its own harnesses. Point it at a directory that holds only your driver:

```sh
bhf auto harness/ --extra-source lib/src/codec.cpp --extra-source lib/src/table.cpp \
  --extra-include lib/include --work-dir bhf_work
```

In a tree that has other targets, bhf skips your driver unless you select it with `--target LLVMFuzzerTestOneInput` or `--target-file harness/drive_codec.cpp`. Directories whose names contain `fuzz` or `test` are skipped too. Bring one back with `--include-dir fuzzers`.

## Start from a generated harness

To change how one function is called, let bhf write the harness and edit it:

```sh
bhf list targets lib/src --top 20
bhf generate-harness lib/src/codec.cpp --target Codec::decode --id decode \
  --output bhf_work/harnesses \
  --extra-source lib/src/table.cpp --extra-include lib/include
```

`--target` takes the bare name, a qualified name or a name with its parameter list, such as `Codec::decode(const unsigned char *, size_t)`. When several definitions match, bhf takes the first and lists them all. Pick another with `--target-line`.

Then edit `bhf_run_one` in `bhf_work/harnesses/decode/main.cpp`:

```cpp
extern "C" int bhf_run_one(const uint8_t *Data, size_t Size) {
    BHF_PUBLISH_INPUT(Data, Size);
    bhf_cursor Cur = bhf_open(Data, Size);
    widgets::Codec _bhf_receiver;   // set the receiver up here
    BHF_TARGET_ENTER();
    int R = _bhf_receiver.decode(Data, Size);
    BHF_KEEP_RESULT(R);
    return 0;
}
```

Keep `BHF_TARGET_ENTER()` right before the call. Without it bhf cannot tell that the input reached the target. The helpers that take typed values from the input are in `c_runtime/bhf_decode.h`. Leave the rest of the file alone.

Running `generate-harness` again overwrites `main.cpp` and `dictionary.txt`, so keep a copy of your edits.

## Build

```sh
bhf build bhf_work --harness codec
```

`bhf build` does not repair a build, as `bhf auto` does. When one fails, it prints what was missing and a command that adds it. You can set the same variables yourself:

| Variable | Adds |
|---|---|
| `AUTO_EXTRA_SOURCES` | Source files to compile and link, separated by spaces |
| `AUTO_EXTRA_INCLUDES` | Compiler flags, such as `-I<dir>`, `-D<name>` or `-include <header>` |
| `AUTO_EXTRA_LDFLAGS` | Linker flags, such as `-L<dir> -l<name>` |
| `CXX_STD`, `C_STD` | The language standard, such as `gnu++14` or `gnu99` |
| `CC`, `CXX` | The compiler. See [C and C++](c-cpp.md) for the supported ones |

```sh
CXX_STD=gnu++14 AUTO_EXTRA_INCLUDES="-DWIDGETS_LEGACY=1" \
  AUTO_EXTRA_SOURCES="$PWD/lib/src/legacy.cpp" bhf build bhf_work --harness decode
```

Use absolute paths. The compiler runs in the harness directory.

### Headers that leave out `std::`

Older headers write `string` or `map<...>` and rely on a `using namespace std;` in front of the include. The harness has none, so its build fails with `unknown type name 'string'`.

`bhf build` then writes `std_prelude.h` into the harness directory, with the missing `using` declarations, and prints the command that includes it:

```sh
AUTO_EXTRA_INCLUDES="-include $PWD/bhf_work/harnesses/decode/std_prelude.h" \
  bhf build bhf_work --harness decode
```

If the next build reports more names, run the same command again. Delete a `using` line whose name your project declares itself. `bhf auto` does all of this on its own.

## Fuzz and triage

`--seed-file` takes the bytes of a file as they are. Repeat it for more seeds. Add the magic values of your format to `dictionary.txt` in the harness directory, one quoted token per line.

```sh
bhf fuzz bhf_work --harness codec --time 10m --seed-file samples/record.bin
bhf replay --finding bhf_work/results/findings/<finding-id>
bhf minimize --finding bhf_work/results/findings/<finding-id>
bhf capsule --work-dir bhf_work --finding-id <finding-id>
```

`--harness` is optional for `bhf replay` and `bhf minimize`. Without it they use the harness that made the finding. Give it the path of another build, such as `bhf_work/harnesses/codec/main`, to check a fix.

`bhf capsule` packs the harness, its sources and the input so that someone else can rebuild and reproduce the crash.

A crash that needs more than one input is not reported as a finding. See [Sanitizers](sanitizers.md) for where bhf saves those inputs. They usually mean that the harness leaves state behind.

## Use your harness with other fuzzers

Every generated harness directory also builds for libFuzzer and AFL++. `PORTABILITY.md` in it has the commands. Do not give the libFuzzer binary to `bhf fuzz`, which would run it without coverage.

Coming from libFuzzer, see [which bhf option does what](libfuzzer.md).

## Import an OSS-Fuzz project

```sh
bhf project import-ossfuzz path/to/libfoo --work-dir bhf_work
bhf fuzz bhf_work --harness parse_record_fuzzer --time 60s
```

The directory holds a `build.sh` or a `.clusterfuzzlite/build.sh`. For a `projects/<name>/` directory of the OSS-Fuzz repository, name the source checkout with `--src`.

The import runs `build.sh` with bhf's driver in place of libFuzzer. Each fuzz target keeps its name, seed corpus, dictionary and options. `bhf auto path/to/libfoo --work-dir bhf_work` then fuzzes them along with the targets it finds itself.

`build.sh` runs in bubblewrap or firejail, without network. If the host has neither, the import stops. `--sandbox none` runs the script directly.

## Fuzz a program you cannot rebuild

```sh
bhf binary fuzz path/to/tool --work-dir bhf_work --input-mode file \
  --seed-file samples/record.bin
```

This needs no harness. See [Binaries and firmware](binaries.md).
