<!-- SPDX-License-Identifier: Apache-2.0 -->

# Windows

bhf runs natively on 64-bit Windows. It is tested on Windows Server 2022 and Windows Server 2025, and on Windows 11 Enterprise 25H2, Windows 11 Enterprise LTSC 2024 and Windows Server 2019. Windows 10 and Windows Server 2016 are not supported.

To build Windows harnesses on a Linux host and run them under Wine, see [Cross-compilation](cross-compilation.md).

## Install the build tools

C and C++ fuzzing needs three things: Visual Studio Build Tools with the Windows SDK, clang, and GNU make. In an elevated PowerShell:

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools -e `
  --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Llvm.Clang --includeRecommended"
```

This installs the first two. An existing Visual Studio with the C++ workload also works, and so does a [standalone LLVM](https://github.com/llvm/llvm-project/releases).

For make, unpack a [w64devkit release](https://github.com/skeeto/w64devkit/releases) to `C:\w64devkit`, or run `choco install make`.

Other languages need their own toolchain and not these. See [Other languages](#other-languages).

You do not need a Developer shell. bhf finds Visual Studio, clang and make itself, and every command prints what it found:

```text
bhf: build environment: Visual Studio Build Tools 2022 17.14.37906.3 (x64, cached); clang C:\Program Files\LLVM\bin\clang.exe; cl C:\...\cl.exe; make C:\w64devkit\bin\make.exe; msbuild C:\...\MSBuild.exe
```

A tool on `PATH` is used first. In a Developer shell, bhf uses the environment of that shell.

| Option | Effect |
|---|---|
| `--vs-arch x86` | Build for another architecture: `x86`, `x64` or `arm64` |
| `--no-vs-env` | Do not look for Visual Studio, clang or make. `BHF_NO_VS_ENV=1` does the same |

For `--vs-arch x86`, install Visual Studio's own clang, as above. The standalone LLVM has no x86 AddressSanitizer runtime. Give `bhf capsule` and `bhf verify-poc` the same `--vs-arch` as the run that found the crash.

## Install bhf

```powershell
$Version = "0.7.1"
irm "https://github.com/Tarmo-Technologies/bhf/releases/download/$Version/bhf-installer.ps1" | iex
bhf.exe --version
```

The installer puts `bhf.exe` in `%USERPROFILE%\.cargo\bin` and adds that directory to your `PATH`. Open a new shell if the command is not found. For a host without a network, [INSTALL.md](../INSTALL.md) has the archive and its checksum.

You need the daemon only for GNAT Studio, JSON-RPC or MCP. The VS Code extension works without it.

To build bhf from source, install [Rust](https://rustup.rs) and run `cargo build --release -p bhf` in a checkout. The result is `target\release\bhf.exe`.

## Run it on a project

```powershell
cd C:\src\packet
bhf.exe auto . --per-target-time 30
```

Everything bhf writes goes to `bhf_work` in the current directory, or to the directory you give with `--work-dir`.

Check these lines of the output first:

1. `bhf: build environment: ...` names the tools. The first run takes a few seconds longer, because bhf asks Visual Studio for its environment.
2. `bhf auto: read 12 ClCompile entries from ...` says which project file the include directories and macros came from. If this line is missing or names the wrong file, fix that before anything else. See [Visual Studio solutions](#visual-studio-solutions) and [VS Code projects](#vs-code-projects).
3. Each target is `attempting`, then `built+fuzzed`, `failed` or `skipped`. `bhf_work\auto\summary.txt` has the reasons.

Findings are in `bhf_work\results\INDEX.md`, the worst first.

### Work with a finding

```powershell
bhf.exe replay --finding bhf_work\results\findings\<id>
bhf.exe minimize bhf_work\results\findings\<id>
bhf.exe explain --finding-id <id>
```

To give a crash to someone who does not have bhf, pack it:

```powershell
bhf.exe capsule --finding-id <id>
bhf.exe verify-poc bhf_work\capsules\capsule_<id>
```

The capsule of a C or C++ finding has a `build.ps1` that rebuilds it with Visual Studio from a plain PowerShell. It uses the same compiler as the harness did: clang, clang-cl or cl. Set `$env:CC` and `$env:CXX` to use another one. The result is `poc.exe`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
.\poc.exe input/testcase.bin
```

### Choose the compiler

| Option | Use it when | Sanitizers |
|---|---|---|
| none (clang) | The code compiles with clang. This finds the most. | AddressSanitizer and UndefinedBehaviorSanitizer |
| `--cc cl` | Only MSVC compiles the code, or you want to fuzz with the compiler you ship with | AddressSanitizer |
| `--cc clang-cl` | You build with clang-cl | AddressSanitizer |

clang on Windows accepts `__declspec`, `__try`/`__except` and the MSVC intrinsics, and links the same C runtime and Windows SDK as cl. Try it before you switch to `--cc cl`.

MemorySanitizer, ThreadSanitizer, LeakSanitizer, RealtimeSanitizer and the CFI replay do not exist on Windows. bhf refuses them. See [Sanitizers](sanitizers.md).

## Visual Studio solutions

`bhf auto` reads a `.sln`, `.slnx` or `.vcxproj` on its own, unless the tree has a `compile_commands.json` or a CMake or Meson build:

```text
bhf auto: read 12 ClCompile entries from build\vs2022\proj.sln (config Debug|x64, static evaluation)
```

From each project it takes the include directories, macros, forced includes, language standard and compiler options of one configuration. It follows property sheets and `Directory.Build.props` files inside the tree. It also links the Windows import libraries the project names, such as `ws2_32.lib`.

| Option | Effect |
|---|---|
| `--msbuild-solution vs\Other.sln` | Use this solution. By default bhf takes the one closest to the root. |
| `--msbuild-config "Release\|x64"` | Use this configuration. The default is the first one listed for x64. |
| `--msbuild-evaluate` | Let MSBuild 17.8 or later evaluate the projects. |
| `--no-msbuild-import` | Ignore Visual Studio files. |

bhf only parses the project files. Use `--msbuild-evaluate` when a project depends on property functions or NuGet targets, which bhf cannot work out by reading. MSBuild then runs code from the tree, so use it only on source you trust.

The import builds nothing, so headers made by a build step (`midl`, a `.tt` template, a custom tool) do not exist yet. Build the solution once first, or use `--build-command`.

### Record the real build

When the project files are too complicated to read, let bhf watch the build:

```powershell
bhf.exe auto C:\src\proj --per-target-time 30 `
  --build-command "msbuild proj.sln /p:Configuration=Release /p:Platform=x64"
```

bhf runs the command with `cmd.exe` and records how each source is compiled. It sees the compilers that MSBuild starts and those found on `PATH`. A build tool that starts a compiler by its full path is not recorded. This runs the project's own build, so use it only on source you trust.

### Link more libraries and sources

Name a library that the project builds itself in `AUTO_EXTRA_LDFLAGS`, with forward slashes:

```powershell
$env:AUTO_EXTRA_LDFLAGS = "C:/src/proj/x64/Release/proj.lib"
bhf.exe auto C:\src\proj --per-target-time 30
```

`--extra-include C:\sdk\include` adds a header directory from outside the tree. `--extra-source C:\src\proj\helpers.c` links one more source file into each harness. You can repeat both. The Visual Studio and Windows SDK headers need neither.

## VS Code projects

bhf reads the build tasks and the C/C++ extension's settings in `.vscode`. It runs none of the tasks. Say a library compiles only with `FRAME_PROFILE` defined and keeps its headers in `wire\defs` and `wire\profiles\v3`. This is its `.vscode\c_cpp_properties.json`:

```json
{
    "configurations": [
        {
            "name": "Win32",
            "includePath": ["${workspaceFolder}/src", "${workspaceFolder}/wire/**"],
            "defines": ["_DEBUG", "UNICODE", "_UNICODE", "FRAME_PROFILE=3"],
            "compilerPath": "cl.exe",
            "cStandard": "c11",
            "intelliSenseMode": "windows-msvc-x64"
        }
    ],
    "version": 4
}
```

And this is its `.vscode\tasks.json`:

```json
{
    "version": "2.0.0",
    "tasks": [
        {
            "type": "cppbuild",
            "label": "build frames.dll",
            "command": "cl.exe",
            "args": [
                "/nologo", "/Zi", "/LD", "/DFRAME_PROFILE=3",
                "/I", "${workspaceFolder}\\wire\\defs",
                "/I", "${workspaceFolder}\\wire\\profiles\\v3",
                "/Fe:frames.dll", "src\\*.c",
                "/link", "ws2_32.lib"
            ],
            "options": { "cwd": "${workspaceFolder}" },
            "problemMatcher": ["$msCompile"],
            "group": { "kind": "build", "isDefault": true }
        }
    ]
}
```

`bhf.exe auto C:\src\frames` then prints:

```text
bhf auto: read 2 entries from .vscode/tasks.json (task build frames.dll) and .vscode/c_cpp_properties.json (configuration Win32)
bhf auto: read 1 entry from .vscode/c_cpp_properties.json (configuration Win32)
```

The harnesses are built with the macros and include directories of the task and the C standard of the settings, and they link `ws2_32.lib`.

- A source that no task compiles gets its settings from `c_cpp_properties.json` alone.
- The task VS Code writes for the open file (`cl.exe ... ${file}`) applies to every source below the folder.
- bhf uses the configuration named `Win32`, or else the last one in the file. `--vscode-config NAME` picks another.
- `--no-vscode-import` ignores these files.

A compile database or a Visual Studio solution takes precedence over `.vscode`. [C and C++](c-cpp.md) has the other rules, and the CMake presets.

### Fuzz from VS Code

Install the bhf extension as [Editors](editors.md) describes, then open the folder and confirm that you trust it. The commands are off in Restricted Mode, because a run builds and executes the project's code.

Press Ctrl+Shift+P and choose `BHF: Fuzz Workspace`. For less, right-click a file and choose `BHF: Fuzz This File`, or put the cursor in a function and choose `BHF: Fuzz Function at Cursor`. `BHF: Stop Fuzzing` ends the run and keeps what it found. Findings appear in the Problems panel at their source line.

The extension looks for `bhf.exe` on `PATH` and where the installer puts it. Set `bhf.cliPath` for any other place.

## Fuzz with WinAFL

WinAFL can fuzz C and C++ targets in place of bhf's own engine, or beside it:

```powershell
bhf.exe auto C:\path\to\source --engine builtin,winafl --per-target-time 240 `
  --winafl-path C:\tools\bhf-winafl\winafl `
  --dynamorio-path C:\tools\bhf-winafl\DynamoRIO-Windows-11.91.20763
```

`--engine builtin,winafl` splits each target's time between the two. Use both when you can. WinAFL cannot solve comparisons with magic values, and the builtin engine can.

WinAFL fuzzes a build without AddressSanitizer, since an AddressSanitizer binary does not run under DynamoRIO. bhf then replays each crash and hang WinAFL saved through the sanitized harness. Only inputs that produce a report there become findings.

### Install WinAFL and DynamoRIO

WinAFL has no prebuilt binaries. These versions work together:

| Tool | Version |
|---|---|
| [DynamoRIO](https://github.com/DynamoRIO/dynamorio/releases/tag/cronbuild-11.91.20763) | 11.91.20763, `DynamoRIO-Windows-11.91.20763.zip` |
| [WinAFL](https://github.com/googleprojectzero/winafl) | commit `fd85f38548` |

A script in the bhf repository downloads and builds both, for x64 and x86. It needs git, CMake and Visual Studio 2022:

```powershell
scripts\ci\build-winafl.ps1 -Root C:\tools\bhf-winafl
```

To build WinAFL yourself, unpack DynamoRIO and run this in an x64 developer prompt:

```powershell
git clone https://github.com/googleprojectzero/winafl C:\tools\winafl
cd C:\tools\winafl
git checkout fd85f38548
git submodule update --init --recursive
mkdir build64; cd build64
cmake -G "Visual Studio 17 2022" -A x64 .. `
  -DDynamoRIO_DIR=C:\tools\DynamoRIO-Windows-11.91.20763\cmake -DINTELPT=1 -DUSE_COLOR=1
cmake --build . --config Release
```

This WinAFL commit does not link against DynamoRIO 11.3.0, the last stable release. Use 11.90 or later.

Instead of the two path options you can set `BHF_WINAFL_PATH` and `BHF_DYNAMORIO_PATH`. For a 32-bit harness (`--vs-arch x86`) bhf needs the 32-bit WinAFL build in `build32`, which the script makes. ARM64 targets are not supported.

### WinAFL options

| Option | Effect |
|---|---|
| `--winafl-page-heap` | Heap overflows and uses after free fault at once, so WinAFL sees more of them. Needs an elevated shell and more memory. |
| `--winafl-iterations N` | Inputs per process before WinAFL restarts it. Default 5000. |
| `--winafl-coverage-module my.dll` | Also measure coverage in this DLL. Repeatable. |
| `--winafl-instrumentation intel-pt` | Use Intel Processor Trace instead of DynamoRIO. Needs an Intel CPU with PT and a WinAFL built with `-DINTELPT=1`. Most virtual machines do not offer PT. |

If you stop a run with Ctrl-C, the inputs WinAFL saved stay in `bhf_work\winafl_out`. The next WinAFL run of that harness in the same work directory replays them.

`--winafl-page-heap` sets a registry key for the one program it fuzzes and removes it when the run ends. If bhf was killed, the next WinAFL run from an elevated shell cleans up.

## Other languages

These use the same options as on Linux. Each needs its toolchain on `PATH`.

| Language | Needs on Windows | Differs from Linux |
|---|---|---|
| Ada | GNAT and GPRbuild for Windows | Not covered by bhf's Windows tests. Try one target first. |
| COBOL | GnuCOBOL for Windows (`choco install gnucobol`) | No AddressSanitizer. Only GnuCOBOL's own runtime checks report crashes. |
| C# | .NET 8 SDK and SharpFuzz | |
| Fortran | gfortran and gcc from MinGW-w64, such as Strawberry Perl's or MSYS2's | No AddressSanitizer. Only gfortran's bounds and pointer checks report crashes. |
| Go | Go | |
| Java | JDK 11 or later | |
| JavaScript, TypeScript | Node.js, and esbuild for TypeScript | |
| Lua | Lua 5.3 or later | The packaged Windows builds are 5.1. `scripts\ci\install-lua-windows.ps1 -Dest C:\tools\lua54` builds 5.4. |
| Perl, Ruby | Strawberry Perl, RubyInstaller | |
| PHP | PHP with the `pcov` extension | |
| Python | Python 3, best 3.12 or later | |
| Rust | Nightly Rust for `x86_64-pc-windows-msvc`, clang and the Build Tools | |

`bhf capsule` refuses COBOL and Fortran findings from Windows. To rebuild a capsule of any language other than C and C++ you need a POSIX `sh` on `PATH`. Git for Windows has one in `C:\Program Files\Git\usr\bin`.

## What works only on Linux

The checks that watch what a target does without a crash need a Linux library that bhf loads into the harness. On Windows, bhf does not report path traversal, command injection, insecure temporary files or environment leaks found this way. See [Runtime checks](runtime-checks.md).

`--collector auto` covers part of it. It replays saved inputs while Windows event tracing records the processes, files and DLLs the target touches. It needs an elevated shell and `bhf-collector-win.exe`, which the release does not contain. Build it with `cargo build --release -p bhf_collector_win` and put it beside `bhf.exe`, or set `BHF_COLLECTOR_WIN` to its path.

## Troubleshooting

### WinAFL or DynamoRIO is not found

`WinAFL not found` lists where bhf looked. Point `--winafl-path` at the directory with `afl-fuzz.exe` and `winafl.dll`, or at the WinAFL checkout that holds `build64\bin\Release`. Point `--dynamorio-path` at the directory you unpacked, the one that contains `bin64`.

If WinAFL starts but the target never connects, DynamoRIO is probably not the version WinAFL was built against. Run the target once under `drrun -c winafl.dll -debug` to see the cause. If the first runs time out, raise `--timeout`.

### gcc is refused

GCC on Windows has no AddressSanitizer or UndefinedBehaviorSanitizer runtime. Unset `CC` and `CXX`, or use `--cc cl`. `--sanitizers none` keeps gcc, but then bhf sees only crashes that Windows itself reports.

### The code needs POSIX

Code that includes `<unistd.h>` or `<sys/socket.h>`, or that is built by a shell script, does not build natively. Install the Linux release of bhf in WSL and fuzz it there.

### A capsule does not rebuild

Capsules of C and C++ findings are built with cl, clang-cl or clang. gcc cannot build them on Windows. Install the Build Tools on the machine that rebuilds the capsule, and clang too if the harness was built with it.

### A target runs only a few dozen inputs a second

It probably crashes on most of them. Starting a process with AddressSanitizer takes about a tenth of a second on Windows, and bhf restarts the harness after every crash. Fix the first findings and run again. Also check that a build is not using the same cores.

### A path is refused

Spaces, parentheses, apostrophes, `&` and `^` in paths are fine. bhf refuses a path that contains `$`, `#`, `%`, `"`, `;`, `|`, `<`, `>` or a backtick, and names the character.

### Arrows and dots look wrong in a log file

bhf writes UTF-8, and Windows PowerShell 5.1 reads program output in an older code page. Run `[Console]::OutputEncoding = [Text.Encoding]::UTF8` first, or use PowerShell 7.

### You want crash dumps

bhf keeps Windows Error Reporting away from harnesses that crash, because it slows a run down. Set `BHF_CORE_DUMPS=1` to get its reports and dumps.
