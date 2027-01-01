<!-- SPDX-License-Identifier: Apache-2.0 -->

# C and C++ fuzzing

```sh
bhf auto path/to/src --work-dir bhf_work --per-target-time 60
```

bhf writes a harness for each function that takes input, builds it with AddressSanitizer and UndefinedBehaviorSanitizer, and fuzzes it for 60 seconds. You need `make` and `clang`. [Toolchains](toolchains.md) has the install commands.

Read the findings in `bhf_work/results/INDEX.md`, then run one again:

```sh
bhf replay --finding bhf_work/results/findings/<finding-id>
```

To fuzz one function, name it:

```sh
bhf list targets path/to/src --top 20
bhf auto path/to/src --target Parser::parse --work-dir bhf_work --per-target-time 300
```

The name can be `parse`, `Parser::parse` or `wire::Parser::parse`. Add a parameter list to pick an overload, such as `--target "parse(const char *, size_t)"`.

A function that reads a file format needs samples of that format. Pass them with `--seed-dir path/to/samples`.

To build and fuzz a harness step by step, use [`bhf generate-harness`](cli.md). To write one yourself or to use an existing `LLVMFuzzerTestOneInput`, see [Custom harnesses](custom-harness.md).

## Get the project to build

bhf compiles your sources itself, so it needs their include directories and macros. It looks for them in this order:

1. A compile database.
2. A Visual Studio solution.
3. The `CMakeLists.txt` or `Makefile` nearest to the source.
4. The settings and tasks of VS Code.

It reads these files and runs nothing. When that is not enough, [let bhf run your build](#record-the-real-build).

### Use a compile database

A `compile_commands.json` gives the best result, because it holds the exact flags of each file. bhf finds it in the source tree, and in `build/`, `builddir/`, `cmake-build-debug/`, `cmake-build-release/` or `out/`.

For CMake, write one with:

```sh
cmake -S path/to/src -B path/to/src/build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
bhf auto path/to/src --work-dir bhf_work
```

Build the project once too if it generates headers.

bhf takes the include paths, macros, forced includes and language standard from the database. It does not take the compiler. A database from an MSVC build works as well: bhf translates the flags for clang.

### Record the real build

With `--probe-build`, bhf runs the project's build and records how each file is compiled. This works for CMake, Meson, Make, autotools, Ninja, MSBuild, Bazel and SCons:

```sh
bhf auto path/to/src --probe-build --work-dir bhf_work
```

For any other build, give the command:

```sh
bhf auto path/to/src --build-command "./build.sh --target lib" --work-dir bhf_work
```

bhf records calls to gcc, clang and cl, and to the cross compilers and vendor compilers for embedded systems, such as Diab, Green Hills, QNX, Keil, IAR and TI. On Linux it also sees a compiler that is started by its full path, unless that compiler is statically linked.

Both options run code from the tree. On Linux, bhf uses `bwrap` or `firejail` for it if one is installed.

### CMake projects

Without a compile database, bhf reads the macros from `CMakeLists.txt`. It cannot work out generator expressions or values that only the configure step knows.

Many projects need certain cache variables. bhf takes them from the first configure preset for this system in `CMakeUserPresets.json` or `CMakePresets.json`. Choose another with `--vscode-config <preset>`. If no preset applies, it uses `cmake.configureSettings`, `cmake.configureArgs` and the environment settings of the CMake Tools extension in `.vscode/settings.json`.

`--probe-build` configures the project with the same variables. bhf keeps its own compiler, sanitizers and build directory, and leaves out the variables that would change them. A `Release` preset does not turn off `assert`.

### Visual Studio solutions

bhf reads a `.sln`, `.slnx` or `.vcxproj` if the tree has no compile database and no CMake or Meson build. This works on Linux too, but there any other build file goes first, such as a Makefile. Name the solution to use it anyway:

```sh
bhf auto path/to/src --msbuild-solution vs/Project.sln \
  --msbuild-config "Release|x64" --work-dir bhf_work
```

The default is the first configuration listed for x64. [Windows](windows.md) has the other options.

### VS Code projects

bhf reads `c_cpp_properties.json`, `tasks.json` and `settings.json` in `.vscode`, and `*.code-workspace` files. It never runs a task.

- If a build file covers a source, the settings only add what bhf could not read there.
- A task that calls a compiler sets the flags of the files it names. A task for `${file}` sets them for every file below the folder.
- bhf uses the configuration named `Linux`, `Win32` or `Mac` for this system, else the last one. `--vscode-config <name>` picks another.
- A path that ends in `/**` adds only the directories that the source's includes need.
- A harness that does not build with the settings is tried once without them.

`--no-vscode-import` turns this off, and the CMake presets with it. [Windows](windows.md) has a worked example, and [Editors](editors.md) shows how to start a run from VS Code.

### Add what is missing

```sh
bhf auto path/to/src --work-dir bhf_work \
  --extra-include /opt/libfoo/include --extra-source /opt/libfoo/src/foo.c \
  --define HAVE_FOO=1 --ldflags=-lz
```

If a header, type or macro is still missing, bhf writes a stand-in to get the target built. The code may then do things that your real build never does. Findings from such a target have low confidence and say what was made up. `bhf_work/auto/missing-deps.txt` lists the files to supply.

[When targets do not build](auto.md) explains each outcome and the next step to try.

### Choose the compiler and the standard

bhf uses clang, version 6 or later. If clang rejects the code, bhf tries gcc. To choose the compilers yourself:

```sh
bhf auto path/to/src --cc gcc-13 --cxx g++-13 --work-dir bhf_work
```

bhf then uses no other. Builds with gcc also have sanitizers and coverage.

C++ starts at `gnu++20` and goes back to `gnu++17`, `gnu++14` and `gnu++11` if the code does not compile. Set another standard with `--cxx-std c++23`.

To build for another processor, see [Cross-compilation](cross-compilation.md).

### Code that is different in a fuzz build

bhf defines `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`, as OSS-Fuzz does. Many projects skip checksums and signatures under this macro, so a finding behind such a check may not work in production. Its `fuzzing_build_mode_note` then names the check.

Use `--no-fuzzing-build-mode` to fuzz the code as you ship it.

## Which functions bhf picks

bhf reads `.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.C`, `.hpp`, `.hh` and `.hxx` files. It starts with functions that take a buffer, a string or a pointer and a length, and those with names such as `parse` or `decode`. All the others follow. [Target ranking](internals/target-ranking.md) has the scores.

| Code | Picked |
|---|---|
| `static` function | Yes |
| Function in a file that has a `main` | Yes, but not `main` itself |
| Public method | Yes, if bhf can create an object of the class |
| `private` or `protected` method | No |
| Inline function in a header | Yes |
| Function template | Only if the code calls it with types that bhf can read |
| `consteval` function | No, it exists only in the compiler |

bhf skips directories such as `tests/`, `tools/` and `vendor/`. `--include-dir` adds one back, and [Automatic fuzzing](auto.md) lists them all.

It also leaves out functions that your configuration compiles out. If a function behind an `#ifdef` is missing, pass the macro with `--define`, or use `--preprocess never` to see every branch.

For a template that nothing in the tree calls, give the types:

```sh
bhf generate-harness src/codec.hpp --target wire::count_fields --id H-COUNT \
  --template-instantiate int --output bhf_work/harnesses
```

## How the input becomes arguments

See what each parameter gets from an input:

```sh
bhf decode-args sample.bin --harness bhf_work/harnesses/<harness-id>
```

For `int filter(const char *buf, size_t len, int flags, unsigned depth)` this prints:

```text
  name   type          bytes  value       preview (hex)
  flags  int           -      0
  depth  unsigned      0..4   1684234849
  buf    const char *  4..12  len 8       65666768696a6b6c
  len    size_t        4..12  8
```

For a finding, use `bhf decode-args --finding <finding-dir>`. `bhf replay --finding <finding-dir> --show-args` adds the sanitizer's report, and `--debugger gdb` stops in the function and at the crash.

These rules explain most results:

- Values of a fixed size come first, in the order of the parameters. The buffer takes the rest. Missing bytes are zero.
- A pointer and the integer after it are one buffer if the integer is named like a length, such as `len`, `size`, `count`, `nbytes` or `srclen`.
- An integer named like `flags`, `mode` or `options` is always 0.
- A `size_t` that is named like a length, but has no buffer, stays at or below 65536. Most other integers take any value.
- A buffer with a length is a heap block of exactly that size, so a read past its end is reported.

### Avoid false overflows

bhf goes by names, so check two things before you report an overflow:

- The length has another name. In `sum(const uint8_t *data, int x)`, bhf fuzzes `x` on its own, and it can be larger than the buffer.
- The function takes no length. In `read_header(const uint8_t *data)`, bhf cannot know that callers always pass 16 bytes.

If no real caller can do this, write a [custom harness](custom-harness.md) that passes what the function expects.

### Objects and handles

For a C++ method, bhf creates the object with a public constructor or a factory function, and may call other public methods before the target.

For a C API with a handle, bhf uses the library's own functions. Take `foo_new`, `foo_feed` and `foo_free`: the harness creates a handle, makes a series of calls that the input picks, and frees it.

When you generate a harness by hand, ask for this with `--kind sequence`. Free what the function returns with `--cleanup "if (R) foo_result_free(R)"`, where `R` is the return value. Without it, a result that the caller must free is reported as a leak.

## Supported parameter types

A function with any other type is reported as `could not auto-harness`, with the parameter that stopped it.

### C and C++

| Type | What the function gets |
|---|---|
| Integers, floats, `bool`, enums | A value from the input. Enums get one of their members |
| `const char *`, `char *`, `const wchar_t *` | A string that ends in NUL |
| Byte pointer or `void *`, with or without a length | A buffer with the input |
| Output buffer with its capacity | A heap buffer of that size |
| Pointer to a number or enum | The address of a value from the input |
| `T *` with a count | Up to 64 elements |
| `char **` with a count | Up to 16 strings |
| Struct, union or array, by value or pointer | Each field from the input, nested up to 4 levels |
| `void **` | An empty slot to write to |
| `FILE *` | An open file with the input |
| Path of a function that loads a file | The path of a file with the input |
| Function pointer | A callback that does nothing |

bhf must see how a struct or enum is defined. In C, a type that a function takes by value has to be in a header. One that only the `.c` file defines is not supported.

### C++ only

| Type | What the function gets |
|---|---|
| `T &`, `const T &` | As `T` |
| `std::string`, `std::string_view`, `std::filesystem::path` | Text from the input |
| `std::vector` or `std::span` of bytes | The input |
| `vector`, `deque`, `list`, `forward_list`, `set`, `map`, `unordered_set`, `unordered_map`, `span` | Up to 16 elements |
| `std::array`, `std::bitset` | Each element, up to 4096 |
| `optional`, `pair`, `tuple`, `variant` | A value of the element types |
| `unique_ptr`, `shared_ptr` | An object of the type it points to |
| `std::chrono` durations from nanoseconds to hours | A bounded number |
| `std::function` | A callback that does nothing |

The elements can be any type that is supported on its own, also your own structs with public fields.

`--container-size-max`, `--array-max-size`, `--max-array-elems` and `--max-decode-depth` change the limits.

## Find more bugs

### Hardened standard library

AddressSanitizer misses an index that is past the size of a `std::vector` but inside its memory. The checks of the standard library find it:

```sh
bhf auto path/to/src --define _GLIBCXX_ASSERTIONS --work-dir bhf_work
```

If you build with libc++, define `_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` instead. A failed check is a finding. If your project sets one of these macros itself, bhf keeps it.

### Exceptions

A C++ exception that leaves the function is a finding of low severity, BHF-231. If your API throws to report bad input, say so:

```sh
bhf auto path/to/src --cxx-expected-exception json::parse_error --work-dir bhf_work
```

Repeat the option for more types, or pass `'*'` for all. An exception that leaves a `noexcept` function is always reported, since it ends the program.

### Assertions and contracts

A failed `assert` is a finding, BHF-415. So is a failed C++26 `pre`, `post` or `contract_assert`. Contracts need GCC 16 or later:

```sh
bhf auto path/to/src --cc gcc-16 --cxx g++-16 --cxx-std c++26 \
  --cxxflags=-fcontracts --work-dir bhf_work
```

bhf calls the function with any value, also with one that its own `pre` forbids. That finding is marked `lab_only`, because the harness broke the contract. Look first at those where your own code did.

If your build uses the `observe` or `quick_enforce` semantic, bhf switches it to `enforce`. With `ignore`, contracts are not checked.

### Other checks

- Uninitialized memory, data races and other sanitizers: [Sanitizers](sanitizers.md).
- Injected commands, paths and queries, without a crash: [Runtime checks](runtime-checks.md).
- Two builds or versions that should agree: [Differential fuzzing](differential.md).
- Bugs that need no run: [Static analysis](static-analysis.md).

AFL++ gets through some code that the built-in engine does not. Add `--engine afl++` if `afl-fuzz` and `afl-clang-fast` are installed.

## Limits

- bhf cannot make a `std::istream`, a reference to an abstract class, or an object without a public constructor or factory function. Write a small wrapper that takes bytes.
- Callbacks do nothing. Code that needs a callback to return data or change state is not reached.
- Classes and functions that a macro declares may not be found.
- A path with `$`, `#`, a quote, a backslash, `;`, `|`, `<` or `>` in it is refused. Spaces and parentheses work.
- After an upgrade, a new harness may read an old input in another way. `bhf replay` says so. Fuzz again instead of comparing old findings with new ones.
