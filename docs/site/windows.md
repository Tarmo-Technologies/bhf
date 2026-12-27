<!-- SPDX-License-Identifier: Apache-2.0 -->

# Running bhf on Windows

bhf runs natively on 64-bit Windows. This page covers installing and running it, the WinAFL engine, Visual Studio solutions, VS Code projects, Windows-only (MSVC/Win32) code, and how each language lane behaves on Windows. To fuzz Windows targets from Linux without a Windows host, see the wine cross-fuzzing path in [cross-compilation.md](cross-compilation.md).

## Supported Windows versions

| Windows release (64-bit) | Tested by |
|---|---|
| Windows Server 2022, Windows Server 2025 | native CI jobs |
| Windows 11 Enterprise 25H2, Windows 11 Enterprise LTSC 2024 (24H2 codebase), Windows Server 2019 | validation on VMs |

Windows Server 2019 is the oldest supported release. Windows 10 and Windows Server 2016 are outside the supported set. Windows 11 26H1 ships only on select new devices, is not a feature update for 24H2 or 25H2 devices, and has no general x64 Enterprise evaluation image, so 25H2 is the newest Windows 11 release tested (see [Microsoft's Windows 11 release information](https://learn.microsoft.com/windows/release-health/windows11-release-information)).

The Windows release has native MSVC builds of the CLI (`bhf.exe`) and of the daemon, in separate packages. The PowerShell installer installs the executable and no language toolchains. To scan, build and fuzz C/C++ on Windows, install the first three tools in the table below: VS Build Tools with the Windows SDK, clang, and GNU make.

## Prerequisites

Install these with [Chocolatey](https://chocolatey.org), `winget`, or the direct installers linked below:

| Tool | Why | Install |
|------|-----|---------|
| **VS Build Tools (MSVC + Windows SDK)** | The CRT, linker and SDK every harness links against; `cl.exe` for the MSVC lane; MSBuild for solutions. | [vs_buildtools.exe](https://aka.ms/vs/17/release/vs_buildtools.exe) `--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended` |
| **clang** | The default harness compiler (edge coverage + CmpLog + ASan + UBSan). Either Visual Studio's "C++ Clang tools for Windows" component (`Microsoft.VisualStudio.Component.VC.Llvm.Clang`) or a standalone LLVM. | `--add Microsoft.VisualStudio.Component.VC.Llvm.Clang` on the Build Tools installer, or `choco install llvm` / the [LLVM release](https://github.com/llvm/llvm-project/releases) (`LLVM-*-win64.exe`). |
| **GNU make** | bhf builds each C/C++ harness through a generated Makefile (same as Linux). | [w64devkit](https://github.com/skeeto/w64devkit/releases) unpacked to `C:\w64devkit`, or `choco install make`. |
| **git** | Cloning target projects (optional). | `choco install git` or [Git for Windows](https://gitforwindows.org). |
| **Rust** (optional) | Only to build bhf from source; you can also use a prebuilt `bhf.exe`. | [rustup](https://rustup.rs). |

### The Visual Studio environment

You do not need a Developer shell. When `INCLUDE` and `LIB` are not already set, bhf finds the newest Visual Studio or Build Tools instance with the C++ toolset (`vswhere -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64`), runs its `VsDevCmd.bat -arch=x64` once, and applies the environment it sets (`PATH`, `INCLUDE`, `LIB`, `LIBPATH`, `VCToolsInstallDir`, `WindowsSdkDir`, ...) to its own process before any build starts. Every `make`, harness and reproducer bhf starts inherits it.

bhf caches only what VsDevCmd changed (the variables it set and the `PATH` directories it added), per instance, version and architecture, in `%LOCALAPPDATA%\bhf\vs-env\`. Later runs apply that change onto their own environment, so a variable or `PATH` entry you changed since is kept, and nothing else from the first run's environment is written to disk. A Visual Studio update causes a new capture.

bhf then finds the tools it needs when they are not on `PATH`: clang (a clang on `PATH` wins, then `%ProgramFiles%\LLVM\bin`, then Visual Studio's bundled `VC\Tools\Llvm\x64\bin`) and make (`C:\w64devkit\bin`, `%USERPROFILE%\w64devkit\bin`, Chocolatey's `bin`, GnuWin32, MSYS2). Every command prints one line saying what it used:

```text
bhf: build environment: Visual Studio Build Tools 2022 17.14.37906.3 (x64, cached); clang C:\Program Files\LLVM\bin\clang.exe; cl C:\...\cl.exe; make C:\w64devkit\bin\make.exe; msbuild C:\...\MSBuild.exe
```

`bhf auto` records the same in `run.json` (`build_environment`) and in its `--dry-run` plan. Inside a Developer shell (`INCLUDE`/`LIB` set) the shell's environment is used as it is. Two global options, shown in `bhf --help` on Windows only, control discovery: `--no-vs-env` (or `BHF_NO_VS_ENV=1`) turns it off, and `--vs-arch x86|x64|arm64` picks another target architecture. For one that is not this machine's, clang is given `--target=` for it (`i686-pc-windows-msvc` for x86) and must carry that architecture's AddressSanitizer runtime: the standalone LLVM and Visual Studio's x64 clang have only x64's, so for `--vs-arch x86` bhf puts Visual Studio's x86 clang (`VC\Tools\Llvm\bin`, from the "C++ Clang tools" component) ahead of a `PATH` clang without it, and the build-environment line says so. With `--cc cl`, the `cl` for that architecture builds the harnesses. x86 harnesses run on x64 Windows as they are. Give `capsule` and `verify-poc` of such a finding the same `--vs-arch`: a capsule rebuilds the harness, which needs that architecture's toolset. The discovered directories reach builds only through `PATH`/`INCLUDE`/`LIB`, never as recipe text, so `Program Files (x86)` needs no quoting.

### One-shot setup on a stock Windows 11 VM

Windows 11 ships [winget](https://learn.microsoft.com/windows/package-manager/), so from a fresh VM (an elevated PowerShell):

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools -e `
  --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Llvm.Clang --includeRecommended"
winget install --id Git.Git -e                          # optional: clone targets
winget install --id Rustlang.Rustup -e                  # build bhf from source
# GNU make: w64devkit is not in winget. Download the release zip and unpack it
# to C:\w64devkit (bhf finds C:\w64devkit\bin\make.exe itself):
#   https://github.com/skeeto/w64devkit/releases
```

Install another language's toolchain only for a lane you run. [Notes and limitations](#notes-and-limitations) lists what each lane needs on Windows; the Fortran and COBOL lanes, for example, run without sanitizers there.

## Getting `bhf.exe`

Download the `bhf-x86_64-pc-windows-msvc.zip` archive from the GitHub release and verify its `.sha256` sidecar, or use the release's PowerShell installer:

- For normal terminal use, install only `bhf`. The installer downloads the CLI ZIP automatically, so you do not need both files.
- Add `bhf-daemon-installer.ps1` (or the daemon ZIP and sidecar) only for GNAT Studio, JSON-RPC, or read-only MCP use. The CLI and the VS Code extension do not require the daemon.
- Ignore `bhf_runtrace_shim-*` and `bhf_cc_intercept-*`: they are Linux-only `LD_PRELOAD` components with no Windows archives.
- `source.tar.gz`, `dist-manifest.json` and the checksum files are for source audit, automation or manual verification; they are not programs to install.

Set `$Version` to the release tag you want:

```powershell
$Version = "0.6.1"
irm "https://github.com/Tarmo-Technologies/bhf/releases/download/$Version/bhf-installer.ps1" | iex
bhf.exe --version
```

The PowerShell installer also runs over Windows OpenSSH: it turns off `Expand-Archive`'s console progress display, which fails in a non-interactive Server 2019 session. The installer puts `bhf.exe` in `%USERPROFILE%\.cargo\bin` and adds that directory to the user `PATH`; start a new shell if the command is not found at once.

The release binary does not need Rust. To build it natively instead:

```powershell
rustup target add x86_64-pc-windows-msvc   # or -gnu
cargo build --release -p bhf
# -> target\release\bhf.exe
```

Or cross-build it on Linux and copy it over (see [cross-compilation.md](cross-compilation.md)):

```sh
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu -p bhf
```

## Running

From any PowerShell (no Developer shell, no PATH edits for the standard install locations), point `auto` at a source tree:

```powershell
bhf.exe auto C:\path\to\source --work-dir C:\Temp\bhf-work `
  --jobs 1 --max-targets 1 --per-target-time 10
```

`auto` runs the same pipeline as on Linux: it discovers fuzzable functions, generates typed harnesses, builds them with clang (edge coverage, CmpLog, ASan and UBSan), fuzzes them with the builtin engine, and writes JSON and Markdown findings. Windows has no POSIX signals, so a harness fault is detected through ASan, UBSan or the driver's unhandled-exception filter.

### What a first run looks like

In the directory of a project, any PowerShell does; `bhf_work`, where everything goes, is made in the directory you are in unless `--work-dir` names another:

```powershell
cd C:\src\packet
bhf.exe auto . --per-target-time 30
```

1. **The tools.** `bhf: build environment: Visual Studio Build Tools 2022 ...; clang ...; cl ...; make ...` names what bhf found. The very first command asks Visual Studio for its environment, which takes some seconds more; later ones have it cached.
2. **The project's build.** One line says which description of it bhf read, for example `read 2 ClCompile entries from tlv.sln (config Debug|x64, static evaluation)`, `read 1 entry from .vscode/tasks.json (task C/C++: cl.exe build packet.dll) and .vscode/c_cpp_properties.json (configuration Win32)` or `read 4 CMake variables from CMakePresets.json (preset x64-debug)`. Without such a line bhf looks for the headers and the other sources itself, as in a plain directory of C files. A missing or wrong line here is the first thing to look at when a target does not build: see [Visual Studio solutions](#visual-studio-solutions-sln--vcxproj), [VS Code projects](#vs-code-projects-vscode) and, for CMake, [presets and settings](c-cpp.md#cmake-presets-and-settings).
3. **Two notes that need nothing from you:** the runtime audit and the runtrace shim are for Linux only, and the run goes on without them.
4. **The targets.** Each function that takes input is `attempting` and then `built+fuzzed`, or `failed`, `skipped` with the reason. `auto\summary.txt` in the work directory has them all.
5. **The findings,** the worst first, each with the command that reproduces it. Open `results\INDEX.md` for the place in the source, the input and what to do about it.

A finding is then a folder, `results\findings\<id>`, which the other commands take: `bhf replay --finding <folder>` runs it again and says whether it is the same crash, `bhf minimize <folder>` makes the input smaller, `bhf explain` says how the input reaches the fault, and `bhf capsule` packs it for someone without bhf. All of them work from a plain PowerShell, and with spaces, parentheses or `&` in the path of the project.

- **`--cc cl` or the default?** The default, clang, finds the most: it has UndefinedBehaviorSanitizer beside AddressSanitizer. Take `--cc cl` for code that only MSVC compiles, or to fuzz with the compiler you ship with, and `--cc clang-cl` when that is clang-cl.
- **Crashes cost time.** Starting a program with AddressSanitizer takes about a tenth of a second on Windows, as long as thousands of inputs of a small parser, and after a crash bhf starts the harness again. A target that crashes on every few inputs therefore runs only tens of them a second. Fix what it finds first, and fuzz again. bhf keeps Windows Error Reporting from looking into harnesses that die, which takes a second each time; set `BHF_CORE_DUMPS=1` if you want its reports or dumps.
- **Output in a file.** bhf writes UTF-8. Windows PowerShell 5.1 takes what a program writes into a pipe or a file for the console's old code page, and turns `→` and `…` into other signs. Set `[Console]::OutputEncoding = [Text.Encoding]::UTF8` first, or use PowerShell 7.

### Sanitizer support

The default clang C/C++ lane has Linux parity for AddressSanitizer and UndefinedBehaviorSanitizer: both are linked into each harness, their reports use the same classification and evidence pipeline, and `--sanitizers asan`, `ubsan` or `asan,ubsan` selects them explicitly. LLVM does not provide native Windows runtimes for LeakSanitizer, MemorySanitizer, ThreadSanitizer or RealtimeSanitizer, and bhf's full CFI replay is not compatible with the Microsoft ABI. bhf refuses those selections before discovery and does not count their bug classes as measured. The `--cc cl` and `--cc clang-cl` lanes are ASan-only. See [Sanitizers](sanitizers.md#platform-availability) for the full matrix.

### Verify the install

Check the installed binary, then run the command above on your source tree:

```powershell
bhf.exe --version
bhf.exe --help
bhf.exe auto --help
```

The run should report at least one built+fuzzed target and a positive execution count. Read `C:\Temp\bhf-work\results\INDEX.md` for findings and `C:\Temp\bhf-work\auto\summary.txt` for skipped or blocked targets.

### Reproducing a finding

A sanitized harness needs the AddressSanitizer runtime DLL (`clang_rt.asan_dynamic-x86_64.dll`), which lives outside `PATH` (in clang's resource directory, or beside `cl.exe` for the MSVC lane). After each harness build, bhf puts the DLL from the toolchain that built the harness next to `main.exe`, where Windows looks first, and lists its directories in `harnesses\<id>\bhf-runtime-path.txt`. So `main.exe testcase.bin`, `bhf replay --finding <id>` and the finding's reproducer work from any shell:

```powershell
python C:\Temp\bhf-work\results\findings\<id>\replay.py
```

`replay.py` also puts the recorded directories on `PATH` (falling back to `clang -print-resource-dir`). `results\INDEX.md` names `python` rather than `python3` on Windows, and `bhf explain` prints its commands for PowerShell (each path a single-quoted literal) and the direct run as PowerShell lines: `$env:Path = '<runtime dirs>;' + $env:Path`, then the sanitizer options and `& '...\harnesses\<id>\main.exe' '...\results\findings\<id>\testcase.bin'`, on the recorded testcase. A harness that reads stdin (Ada's) runs through `cmd --% /c ""<harness>" < "<testcase>""`, and the extensionless binary of a work dir built before binaries had the suffix through `Start-Process`. Every harness binary is named with `.exe` (`main.exe`, `main_cov.exe`, `main_afl.exe`), so cmd and PowerShell run it by its path; `make main`, `make cov` and `make main_afl` in a harness dir still build them.

A C or C++ finding packages into a capsule that rebuilds natively, with no POSIX shell: `bhf capsule` writes `build.ps1` beside `build.sh`, and on Windows both `bhf capsule` and `bhf verify-poc` rebuild with it. It compiles with the compiler family the harness was built with (cl for `--cc cl`, clang-cl for `--cc clang-cl`, clang otherwise); cl gets `/fsanitize=address` and the same SanitizerCoverage flags as the cl lane, spelled by the bhf-cl front end's translation, and bhf's weak repair stubs compile from MSVC copies. `$env:CC`/`$env:CXX` names another compiler. Outside a Developer shell the script takes the environment cl and clang-cl read from Visual Studio itself, and it copies the sanitizer runtime DLL next to `poc.exe`, so a capsule rebuilds and replays from a plain PowerShell on a machine without bhf:

```powershell
bhf.exe capsule --work-dir C:\Temp\bhf-work --finding-id <id>
bhf.exe verify-poc C:\Temp\bhf-work\capsules\capsule_<id>
# or by hand, in a copy of the capsule:
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
.\poc.exe input/testcase.bin
```

`bhf explain` quotes the work dir and capsule paths it prints, so a path with spaces (`C:\Users\a b\work`) pastes as one argument.

## WinAFL engine

[WinAFL](https://github.com/googleprojectzero/winafl) is a third engine for C/C++ targets on native Windows, beside the builtin engine and AFL++. `--engine winafl` is refused on any other host before anything is built.

```powershell
bhf.exe auto C:\path\to\source --engine winafl `
  --winafl-path C:\tools\winafl-src\build64\bin\Release `
  --dynamorio-path C:\tools\DynamoRIO-Windows-11.91.20763 `
  --per-target-time 120
# or with the builtin engine sharing each target's budget:
bhf.exe auto C:\path\to\source --engine builtin,winafl --per-target-time 240
```

### Installing WinAFL and DynamoRIO

WinAFL publishes no prebuilt binaries, so build it with CMake against a DynamoRIO package. bhf is validated with these versions (Windows Server 2022, VS 2022 Build Tools 17.14):

| Tool | Version | Where |
|------|---------|-------|
| DynamoRIO | 11.91.20763 (weekly build `cronbuild-11.91.20763`, 2026-11-07), `DynamoRIO-Windows-11.91.20763.zip`, SHA-256 `EA3DAD4AE6E39228FE87B5D4D7BC3A53FAFDB6161EE5BA6A2E98FB64F8A7E0D4` | [DynamoRIO releases](https://github.com/DynamoRIO/dynamorio/releases/tag/cronbuild-11.91.20763) |
| WinAFL | master `fd85f38548` (WinAFL 1.17, AFL 2.43b), built x64 with `-DINTELPT=1 -DUSE_COLOR=1` and x86 (`-A Win32`) with `-DUSE_COLOR=1` | [googleprojectzero/winafl](https://github.com/googleprojectzero/winafl) |

WinAFL master calls `drmgr_register_exit_event`, which DynamoRIO's last release, 11.3.0, does not have: linking `winafl.dll` against 11.3.0 fails with LNK2019. Use a DynamoRIO weekly build of 11.90 or later with master (as above), or build WinAFL at `c362747159`, the commit before that change, against DynamoRIO 11.3.0.

From a VS 2022 x64 developer prompt:

```powershell
# DynamoRIO: unpack the zip, e.g. to C:\tools\DynamoRIO-Windows-11.91.20763
git clone https://github.com/googleprojectzero/winafl C:\tools\winafl-src
cd C:\tools\winafl-src
git submodule update --init --recursive    # Intel PT support (third_party)
mkdir build64; cd build64
cmake -G "Visual Studio 17 2022" -A x64 .. `
  -DDynamoRIO_DIR=C:\tools\DynamoRIO-Windows-11.91.20763\cmake -DINTELPT=1 -DUSE_COLOR=1
cmake --build . --config Release
# -> build64\bin\Release\afl-fuzz.exe, winafl.dll, winaflpt-debug.exe
```

`scripts/ci/build-winafl.ps1 -Root C:\tools\bhf-winafl` does all of this at the pinned versions, x64 (`build64`) and x86 (`build32`, without Intel PT), checking the DynamoRIO zip's SHA-256, and leaves `<Root>\DynamoRIO-Windows-11.91.20763` and the `<Root>\winafl` checkout for `BHF_DYNAMORIO_PATH` and `BHF_WINAFL_PATH`; run again, it skips what is built.

bhf finds them from `--winafl-path` (the directory holding `afl-fuzz.exe` and `winafl.dll`, or the checkout holding `build64\bin\Release`), then `BHF_WINAFL_PATH`, then `afl-fuzz.exe` on `PATH`; and DynamoRIO from `--dynamorio-path` (its install root, or its `bin64`), then `BHF_DYNAMORIO_PATH`, then DynamoRIO's own `DYNAMORIO_HOME`, then `drrun.exe` on `PATH`. In `bhf auto` a `--config` file can hold them as `winafl-path` and `dynamorio-path`; like the `[toolchain]` table they name programs bhf runs, so an auto-loaded `.bhf.toml` cannot set them. A missing tool stops the run before the sweep with an error naming it and how to install it (`WinAFL not found: ...`, `WinAFL at ... has afl-fuzz.exe but no winafl.dll ...`, `DynamoRIO not found: ...`). An x86 harness (`--vs-arch x86`) uses DynamoRIO's `bin32` and needs a 32-bit WinAFL build: bhf reads the architecture of each `winafl.dll` it finds (in a checkout, `build32\bin\Release` for x86) and refuses one that does not match the harness. An ARM64 target (`--vs-arch arm64`, or the default on an ARM64 machine) is refused, since WinAFL fuzzes x86 and x64 harnesses. In `bhf auto` these checks run before the sweep, and it exits `2` when one fails, as for an unusable toolchain. `bhf fuzz` exits `1` for a missing or unusable WinAFL or DynamoRIO, a refused `--winafl-coverage-module` or an ARM64 harness, as for a missing `afl-fuzz`; it exits `3` on a host other than native Windows, for `--winafl-page-heap` in a shell that is not elevated, and for `--target-transport` or `--protocol-profile`.

### How a target is fuzzed

- **The WinAFL build.** `bhf auto` runs `make winafl`, which builds `main_winafl.exe` beside `main.exe` from the same translation units, without AddressSanitizer or SanitizerCoverage (`WINAFL_CFLAGS`, default `-O1 -g`; `bhf build --c-engine winafl` builds it for `bhf fuzz`). Like `main.exe` it is named with `$(EXEEXT)`; its export also leaves `main_winafl.lib` and `main_winafl.exp`, which `make clean` removes with `main_winafl.pdb` and the run copies `--winafl-page-heap` left. An extensionless `main_winafl` an earlier build left is still found. WinAFL measures coverage itself, with DynamoRIO.
- **Persistent entry.** bhf's driver has an exported, never-inlined `int bhf_winafl_fuzz(const char *path)` that opens, reads and closes the input file and runs it, as WinAFL's persistent mode requires; `main` calls it for its argument. WinAFL runs it as `-target_method`:

  ```text
  afl-fuzz.exe -i <seeds> -o <out> -D <DynamoRIO>\bin64 -w <winafl.dll> -t 2000+ -I 30000 -m <MiB|none> -d [-x dictionary.txt] --
    -coverage_module main_winafl.exe [-coverage_module <dll>...] -target_module main_winafl.exe
    -target_method bhf_winafl_fuzz -nargs 1 -fuzz_iterations 5000 -covtype edge -- <dir>\main_winafl.exe @@
  ```

  `-t` is `--timeout` (default 2000 ms per iteration; `+` skips seeds that time out), `-I` gives the first iteration of each process its start-up time under DynamoRIO (ten times `-t`, at least 30 s; without it a slow start reads as a hang), `-m` is `--rss-limit-mb` plus 1024 MiB for DynamoRIO (`-m none` for `0`; WinAFL caps the committed memory of drrun and the target with a job object). For an x86 harness, whose 32-bit afl-fuzz computes that cap in 32 bits, `-m` is passed only while it is below what the process can address (2 GiB, or 4 GiB when linked `/LARGEADDRESSAWARE`), and is `-m none` otherwise, which bhf notes. `-fuzz_iterations` is `--winafl-iterations`, and `--winafl-coverage-module` adds a DLL of the target the harness loads (a name with a space or a quote is refused, since WinAFL passes it on unquoted). `-d` skips AFL's deterministic stages, as AFL++ does by default; on a campaign of minutes they spend the budget on the first queue entries.
- **Seeds and dictionary.** The seeds are the ones the other engines get (mined, `--seed-file`/`--seed-dir`, the corpus earlier passes grew), written byte for byte; WinAFL skips an empty file and refuses one over 1 MiB, so an empty seed is left out and a larger one cut to 1 MiB. AFL 2.x takes one `-x`, so the harness's `dictionary.txt` and `learned_dictionary.txt` are merged into one file in WinAFL's syntax, each token once (tokens over 128 bytes, WinAFL's limit, are left out). WinAFL's queue is handed back to the harness's corpus (`corpus/<id>/queue/`) at the end.
- **Time budget.** WinAFL has no time limit and no graceful stop, so bhf stops it at the budget, killing afl-fuzz, drrun and the target together through a job object. When WinAFL stops early on its own (it aborts when it cannot stop a hung target), bhf starts it again on the queue it reached for the time left, up to 8 sessions. When the last session stops early, what it saved is still replayed and its queue still kept, with a warning (`stopped_early` in `run.json`); the run fails only when WinAFL saved nothing at all.
- **A run stopped before its replay.** On Ctrl-C, Ctrl-Break or a closed console bhf stops WinAFL and the target and ends the run without replaying what WinAFL saved, printing where those inputs are and how to run one by hand:

  ```text
  bhf: the WinAFL run of H-1 stopped (Ctrl-C, Ctrl-Break or a closed console) before it replayed what WinAFL saved: those inputs stay under C:\work\winafl_out\H-1, and the next `bhf fuzz --engine winafl` or `bhf auto --engine winafl` run of H-1 in this work dir replays them into findings (to run one by hand: C:\work\build\H-1\main.exe <file>)
  ```

  They stay in `<work>\winafl_out\<id>\out*\crashes` and `hangs` (a run killed outright leaves them there too). The next WinAFL run of that harness in the same work dir keeps such output under `winafl_out\<id>\earlier\<n>` (the last 8 such runs) and replays it with its own saved inputs, so it becomes findings like any other (`earlier_inputs` in `run.json`). Output a run did replay is cleared by the next run. Running the sanitized `main.exe` on one file prints its report, but records no finding.
- **Coverage and statistics.** `coverage.edges` is WinAFL's own: the map bytes `fuzz_bitmap` shows hit, or, before its first write (once a minute), the map density in `plot_data` (every 5 s) times the 64 KiB map. The executions come from `fuzzer_stats`, or are added up from `plot_data`'s rates when that is fresher. `run.json` keeps them under `winafl` with the tools, the two binaries, the sessions and how each saved input replayed.
- **Findings.** The crashes and hangs WinAFL saves, and the seeds its dry run found crashing, are replayed through the sanitized `main.exe`: first one crash of each exception name, then the other crashes, the crashing seeds and the hangs. Inputs with the same bytes are replayed once, and the replay ends after half the time budget (at least 30 s, at most 10 min). Half of that is kept for the hangs: while hangs wait, the crashes stop at it, and the ones left over are replayed after the hangs in the time that remains. Hangs stop being replayed after 8 of them time out again with no report in between (WinAFL keeps up to 500, and each that still times out costs a replay timeout); a hang that replays clean costs only its run and does not count, so the one real hang after many load-induced ones is still replayed. An input that cannot be read or replayed is a warning, and the rest are still replayed. `run.json` counts the inputs left out (`replay_duplicates`, `replay_skipped`, `replay_errors`); they stay under `<work>\winafl_out\<id>`. An input that produces a sanitizer or exception report becomes a finding through the same root-cause dedupe and `results/` flow as an AFL++ crash, so `bhf replay`, `bhf explain`, `bhf capsule` and `bhf verify-poc` work on it as on a builtin finding. Its `finding.json` has a `discovery` block (`engine: winafl`, the binary and its empty sanitizer list, `saved_as` `crash`/`hang`/ `crashing-seed`, WinAFL's exception name), and in `bhf auto` its fidelity record says it was found by WinAFL in a build without sanitizers and confirmed by the sanitized replay. A hang that replays clean, or still times out, is counted (`replay_clean`, `replay_timed_out`), not reported.

### AddressSanitizer and DynamoRIO

An AddressSanitizer harness does not run under DynamoRIO, which is why WinAFL gets its own build. Measured on the validation VM (clang 23 `-fsanitize=address`, DynamoRIO 11.3.0 and 11.91.20763): the ASan binary hangs at start-up under `drrun` even with no client, while the same source without ASan runs WinAFL's persistent loop at 1,500 to 4,600 executions a second. WinAFL's client also treats every first-chance access violation as a crash, and 64-bit Windows ASan commits its shadow memory on demand from access violations.

Without ASan, WinAFL sees a memory error only when it faults. A heap overflow that corrupts the heap is ended by Windows with a fail-fast (`STATUS_HEAP_CORRUPTION`), which WinAFL's DynamoRIO client never sees, so WinAFL saves the input as a hang, or the process takes the next inputs down with it; bhf replays hangs through `main.exe` too, which reports the overflow. The WinAFL build checks the process heap after every input (`HeapValidate`), so a corrupted heap ends that input's iteration rather than a later one's. `--winafl-page-heap` makes heap errors fault at once instead. Every allocation then ends at a guard page and a freed one is decommitted, so an overflow or a use after free is an access violation WinAFL saves as a crash. It needs memory for a page or two per allocation.

PageHeap is set per image name, machine-wide, by an Image File Execution Options key (the one `gflags /p /enable <image> /full` writes). So that no other run, campaign or `--jobs` worker sees it, WinAFL fuzzes a copy of `main_winafl.exe` under a name only this run uses, `main_winafl-<pid>-<n>-<stamp>.exe` beside the build, and bhf sets the key for that name only and prints it:

```text
bhf: full PageHeap: WinAFL fuzzes C:\work\build\H-1\main_winafl-4321-0-6935c1a2.exe (a copy of C:\work\build\H-1\main_winafl.exe) with PageHeap set under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\main_winafl-4321-0-6935c1a2.exe until the run ends
```

The key holds a `BhfPageHeapOwner` value naming the bhf process (its id and start time), and the copy has a marker file beside it, `main_winafl-<pid>-<n>-<stamp>.exe.bhf-run`, naming the same process. When the run ends, bhf deletes the `GlobalFlag`, `PageHeapFlags` and owner values it wrote, then the key (which it created, if nothing else is in it), then the copy and its marker. On Ctrl-C, Ctrl-Break or a closed console it does the same from a console control handler: it removes the key, stops afl-fuzz, drrun and the target through their job object, deletes the copy and its marker once the target has exited (waiting up to 2 s), and starts no replay (the next run replays what WinAFL saved; see "A run stopped before its replay" above). A run killed outright (`taskkill /F`, a crash of bhf) cannot do any of that, so every WinAFL run first removes the keys (from an elevated shell) of owners that are no longer running, and the copies in that harness directory whose marker names such an owner; `make clean` in the harness directory removes every marked copy too. Until then the stale key names only that run's copy, which nothing else runs. bhf deletes only what its owner value or marker proves a bhf run made: a `main_winafl-*.exe` without a marker, or a key without the owner value, is left alone, and so is one whose key bhf cannot read. To remove one by hand, from an elevated PowerShell (bhf prints the line when it cannot remove a key itself):

```powershell
reg delete 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\main_winafl-<...>.exe' /f
```

Writing the key needs an elevated shell: without one, `--winafl-page-heap` is refused before anything is built (`bhf auto` exits `2`, `bhf fuzz` `3`). The `page_heap` recorded in `run.json` and in each finding's `discovery` block is the PageHeap the key had in effect: `true` for a run without the flag too when someone set PageHeap for `main_winafl.exe` outside bhf, which bhf then notes. A memory error that faults in neither way (an overflow into allocation padding, an uninitialized read) is left to the builtin and AFL++ engines, which run ASan.

### Intel PT

`--winafl-instrumentation intel-pt` runs WinAFL with `-P` (Intel Processor Trace) instead of DynamoRIO. It needs a WinAFL built with `-DINTELPT=1` (bhf checks for `winaflpt-debug.exe` beside `afl-fuzz.exe`), an Intel CPU with PT, and no hypervisor in between unless it passes PT through; on the KVM validation VM afl-fuzz stops with `Unable to start IPT Service (err=50)` and `No IPT`, which bhf reports with a hint to use DynamoRIO. DynamoRIO is not needed in that mode.

### Limits

- One WinAFL instance per target: `bhf fuzz --engine winafl` refuses `--workers` and a sanitizer matrix.
- No cmplog or value profile: WinAFL solves comparisons only through coverage and the dictionary. Pair it with the builtin engine (`--engine builtin,winafl`) for magic values.
- Only native targets: a cross-compiled harness runs the builtin engine.
- `--target-transport` and `--protocol-profile` run the builtin engine's own loops, so `bhf fuzz` refuses them with `--engine winafl` (or `afl++`).
- The end-to-end tests (`crates/cli/tests/winafl_engine.rs`: `bhf auto --engine winafl` on a planted heap overflow, with and without PageHeap and as an x86 harness (`--vs-arch x86`), nonzero WinAFL coverage, then `replay`, `explain`, `capsule` and `verify-poc`) need WinAFL and DynamoRIO, which the GitHub Windows runners do not have, so they are `#[ignore]`d; PR CI runs the test's refusal checks and an x86 smoke (`--vs-arch x86` with the builtin engine finds the overflow, and it replays). The nightly's `Integration tests (bhf) (WinAFL, Windows)` job builds the pinned pair with `scripts/ci/build-winafl.ps1`, caches it under the pinned versions and the script's hash (a cache hit skips the build), and runs them. Locally, run them from an elevated shell with `BHF_WINAFL_PATH` and `BHF_DYNAMORIO_PATH` set: `cargo test -p bhf --test winafl_engine -- --ignored`. Without the tools they fail instead of passing.

## Visual Studio solutions (.sln / .vcxproj)

`bhf auto` imports a Visual Studio solution by default, with no flag, when the tree has a `.sln`, `.slnx` or `.vcxproj` and no `compile_commands.json` or CMake/Meson build. On a Linux host it does so only when the solution is the tree's only build description: a tree that also ships a Makefile, autotools inputs (`configure.ac`, `Makefile.am`, `autogen.sh`), Ninja, SCons or Bazel files, at its root or in a directory on the way to the solution, is built the way that build says, unless `--msbuild-solution` names the solution:

```powershell
bhf.exe auto C:\path\to\solution-tree --per-target-time 30
```
```text
bhf auto: read 12 ClCompile entries from build\vs2022\proj.sln (config Debug|x64, static evaluation)
```

The import runs nothing. It reads the solution (scanning a few directory levels: `build\VS2022\`, `msvc\`, ...; with several solutions it takes the shallowest, then by path, and says so) and each referenced `.vcxproj`, and evaluates them the way MSBuild would for one configuration:

- `$(SolutionDir)` is the solution's directory, `$(ProjectDir)` the project's; `$(MSBuildThisFileDirectory)` is the directory of the file it appears in.
- Local `<Import>`s and `ImportGroup` property sheets (`.props`) are followed. The nearest `Directory.Build.props` above each project is read where MSBuild's toolset imports it (at `Microsoft.Cpp.Default.props`) and the nearest `Directory.Build.targets` at `Microsoft.Cpp.targets`, with `$(MSBuildThisFileDirectory)` their own directory; `ImportDirectoryBuildProps` / `ImportDirectoryBuildTargets` set to `false` turn them off, as in MSBuild. The search stops at the scanned tree's root: such a file above it is named on the console and not read. The rest of the Visual Studio toolset's standard imports (`$(VCTargetsPath)\Microsoft.Cpp.props`) carry the toolset's defaults, which the compiler supplies; any other toolset import (`$(VCTargetsPath)\BuildCustomizations\...`, `$(MSBuildExtensionsPath)\...`) is named on the console as not read.
- `Condition=` is evaluated (`'$(Configuration)|$(Platform)'=='Debug|x64'`, `Exists(...)`, `and`/`or`/`!`, version comparisons) for the chosen configuration: the first one the solution lists for x64, else the first, or `--msbuild-config Release|x64`. Only that configuration's settings apply, so `_DEBUG` and `NDEBUG` never meet.
- `$(...)` resolves from the solution and project macros, properties the project files define, and environment variables (MSBuild reads them as properties). An include dir or define built on a `$(...)` with no value is left out and named on the console; the toolset's own include macros (`$(VC_IncludePath)`, `$(WindowsSDK_IncludePath)`) are left out silently, since the compiler finds those through `INCLUDE`.
- Each `ClCompile` item contributes `AdditionalIncludeDirectories`, `PreprocessorDefinitions`, `UndefinePreprocessorDefinitions`, `ForcedIncludeFiles`, `LanguageStandard`/`LanguageStandard_C`, `AdditionalOptions` (cl options translated to clang's), `StructMemberAlignment` and `TreatWChar_tAsBuiltInType`; `CharacterSet` adds `UNICODE;_UNICODE` or `_MBCS`; items `ExcludedFromBuild` in that configuration are skipped; `\` separators are read as separators on every host.
- A project's link (or lib) `AdditionalDependencies` reach the harnesses of that project's own sources only, and only as Windows import libraries found in a `LIB` directory (`ws2_32.lib`), which bhf prints (`its harnesses link ws2_32.lib`) and the harness Makefile links as `BUILD_CONTEXT_LDFLAGS = -lws2_32`. Everything else is named and left out: a library not in `LIB` (an output of the solution's own build, which may not be built yet and whose sources the harness compiles, or a third-party library), a resolved path, and C runtime libraries (`libcmt.lib`; the harness picks its own runtime). To link one of those, use forward slashes, which `cmd` and `sh` both take (make runs its recipes with `sh` when one is on `PATH`): `$env:AUTO_EXTRA_LDFLAGS = "C:/src/proj/x64/Debug/proj.lib"`.

The database is written to `<work>\auto\msbuild\compile_commands.json`, never into the tree, and harnesses build with the project's real `-I`/`-D` flags. `--msbuild-solution vs\Other.sln` picks a solution (a relative path is resolved against the scanned tree; the solution may also lie outside it, and a path that names no file is an error), `--no-msbuild-import` turns the import off.

The project files are untrusted input, so the reader is bounded: a file over 16 MiB, elements nested more than 256 deep, a property value that expands past 256 KiB, and expansion past 64 MiB per project are refused or left out as unresolved, with a note on the console.

The default import is the static reading above, on every host; it runs nothing. MSBuild itself evaluates each project when it is installed (`msbuild <proj> -getItem:ClCompile`, MSBuild 17.8+) with `--msbuild-evaluate` (config key `msbuild-evaluate`, honoured only from an explicit `--config`), `--probe-build` or `--run-untrusted`. Evaluation also covers whatever the static reading cannot (property functions, NuGet-imported targets); a project MSBuild cannot evaluate falls back to the static reading. The import then prints `msbuild evaluation` instead of `static evaluation`; under `--probe-build` it writes `compile_commands.json` to the work dir's probe home (`<work>\probe\<tree>-<hash>\.bhf-build\`) like the other probe tiers.

Evaluation is opt-in because evaluating a project runs code the scanned tree chooses. MSBuild calls the property functions the project files contain (`$([System.IO.File]::ReadAllText(...))`, `$([MSBuild]::...)`, and more), reads and evaluates every file they import (a `Directory.Build.props` or `.targets` anywhere above the project, NuGet package targets), and can resolve and load SDKs. A tree under analysis is untrusted, so bhf runs none of that unless you ask it to with one of the flags above. The static reading only parses the files, with the bounds described above.

A harness whose build still needed a placeholder header or a made-up macro value is reported as such: its findings are low confidence and carry a `build.fidelity` record and caveat (see [c-cpp.md](c-cpp.md)).

Example (lz4's bundled solution): `bhf.exe auto C:\src\lz4` imports `build\VS2022\lz4.sln`, then builds and fuzzes the `LZ4_decompress_*` parsers.

Notes:
- The import does not run a custom pre-build or code-generation step, so the headers it produces do not exist yet. Run that step first, use `--build-command` (below), or use the CMake probe if the project also ships CMake.
- bhf compiles the target's sources with its own harness compiler, rather than linking the project's cl-built objects, so findings carry edge coverage.
- A target whose signature bhf cannot harness is reported as a failed build and skipped; the rest of the solution is still fuzzed.

## VS Code projects (.vscode)

A project that is built from VS Code often has no build description but its `.vscode` folder: the settings of the C/C++ extension, and the tasks that run `cl`. `bhf auto` reads both by default, with no flag, and runs nothing: no task, and not the compiler they name.

Take a library that compiles only with `FRAME_PROFILE` defined and has its headers in `wire\defs` and `wire\profiles\v3`. This is its `.vscode\c_cpp_properties.json`, which IntelliSense works with:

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

And this is its `.vscode\tasks.json`, with the build that Ctrl+Shift+B starts:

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

```powershell
bhf.exe auto C:\src\frames --per-target-time 30
```
```text
bhf auto: read 2 entries from .vscode/tasks.json (task build frames.dll) and .vscode/c_cpp_properties.json (configuration Win32)
bhf auto: read 1 entry from .vscode/c_cpp_properties.json (configuration Win32)
```

The harnesses of `src\frame.c` and `src\checksum.c` are built with the macro and the include directories of the task, in the C standard of the settings, and link `ws2_32.lib`. The third entry is for a header that only another header includes, which no task mentions. The entries go to `<work>\auto\vscode\compile_commands.json`, never into the tree.

- **Without tasks** the settings are enough: a source that no task compiles takes the include directories, macros and standard of its folder's settings. `wire/**` gives it the directories its `#include` lines need. Of the macros the extension writes into every new configuration, `UNICODE` and `_UNICODE` count only there, as the command of a task shows what the build defines. `_DEBUG` never counts, and in a compile database it does not either: it belongs to the debug version of the C runtime, which a harness is not linked with.
- **One-file programs:** the task VS Code writes for the open file (`cl.exe /Zi /EHsc /nologo /Fe${fileDirname}\${fileBasenameNoExtension}.exe ${file}`) counts for every source below the folder.
- **Another configuration** than `Win32` (else the last in the file) is chosen with `--vscode-config NAME`, or the config key `vscode-config`. `--no-vscode-import` leaves the files unread.
- **`cl` options** are given to the harness compiler in its own spelling. Those that only concern the output (`/Zi`, `/LD`, `/Fe:`) are left out. A command line is split as its shell splits it: `cmd.exe` for a `cppbuild` task, PowerShell for a `shell` task whose options name no other. Response files in the tree (`@build\cl.rsp`) are read. The flags of a task that runs MinGW's `gcc` are taken too; the harness is still built with clang or cl.
- **Libraries** a task links are linked when they are in a `LIB` directory, as `ws2_32.lib` is; the run names the others. A library the project builds itself goes in `AUTO_EXTRA_LDFLAGS` (see [below](#software-that-only-builds-on-windows-msvc--win32)).
- **Windows SDK:** bhf builds with the SDK of its [environment](#the-visual-studio-environment), the newest one when it sets that up itself. When `windowsSdkVersion` asks for another, the run says so. To build with that one, start bhf in a Command Prompt that `vcvarsall.bat x64 10.0.22621.0` has set up.

A compile database or a Visual Studio solution goes before all of this, and beside a CMake, Make or other build file the settings only add what bhf's reading of that file leaves out. [C and C++: VS Code workspaces](c-cpp.md#vs-code-workspaces) has the rules, every field that is read, workspaces with several folders, and the presets and settings of a CMake project.

### Fuzzing from VS Code

bhf has a VS Code extension that starts these runs from the editor and shows each finding at its line. From the installation to the first finding:

1. Install `bhf.exe` ([Getting `bhf.exe`](#getting-bhfexe)) and the build tools ([Prerequisites](#prerequisites)). The extension does not need the daemon.
2. Build the extension from the source of the same release and install it. This takes git and [Node.js](https://nodejs.org) 22 or later:

   ```powershell
   git clone --depth 1 --branch $Version https://github.com/Tarmo-Technologies/bhf C:\src\bhf
   cd C:\src\bhf\editors\vscode
   npm ci
   npx --yes "@vscode/vsce" package --skip-license --out bhf.vsix
   code --install-extension bhf.vsix
   ```

3. Open the folder of the project (`code C:\src\frames`) and confirm that you trust its authors. A run builds and executes the project's code, so the commands are off in Restricted Mode.
4. Press Ctrl+Shift+P and choose `BHF: Fuzz Workspace`. To fuzz less, right-click a source file and choose `BHF: Fuzz This File`, or put the cursor in a function and choose `BHF: Fuzz Function at Cursor`. The run is a `bhf auto` with the settings in `.vscode`, as above, and shows its progress in a terminal of its own.
5. When the run ends, a message says how many findings there are. `Show Problems` opens the Problems panel, where a click on a finding leads to its line, with the actions `Replay this finding`, `Minimize` and `Delete` above it. `Open Report` opens the report of the run.

Search the settings (Ctrl+,) for `bhf` to change how it fuzzes, or put them in `.vscode\settings.json` of the project:

```json
{
    "bhf.perTargetTime": 30,
    "bhf.vscodeConfig": "Win32"
}
```

The extension finds `bhf.exe` on the `PATH` and where the installer puts it. For one elsewhere, set `bhf.cliPath` to its path (`"C:\\tools\\bhf\\bhf.exe"` in the JSON file). `BHF: Stop Fuzzing` types Ctrl-C in the terminal, since bhf takes no keys on Windows; the findings up to then are kept, and the extension has their report written. [VS Code thin client](../vscode-thin-client.md) describes every command and setting.

## Software that only builds on Windows (MSVC / Win32)

A target that calls Win32 APIs (`<windows.h>`, `CreateFileW`, sockets through `ws2_32`), uses MSVC-only language constructs (`__declspec`, `__try/__except` SEH, MSVC intrinsics), or ships only a Visual Studio build builds only on Windows. Run bhf on a Windows host to harness and fuzz it there; cross-fuzzing from Linux cannot build it.

**MSVC-only source compiles.** On Windows clang defaults to the `x86_64-pc-windows-msvc` target, so it accepts the MSVC dialect: `__declspec`, `__try/__except`, calling-convention attributes, and MSVC intrinsics all compile, and the harness links against the same MSVC CRT + Windows SDK that `cl` uses (this is why VS Build Tools is a hard prerequisite even though clang is the default compiler).

**Building with `cl.exe` (the MSVC lane).** For code only MSVC compiles, or to fuzz the compiler the product ships with, build the harnesses with Visual Studio's own compiler:

```powershell
bhf.exe auto C:\path\to\solution-tree --cc cl --per-target-time 30
```

(`[toolchain] cc = "cl"` in a `--config` file does the same; `--cc clang-cl` selects LLVM's cl-compatible driver.) The generated Makefiles keep their GCC-style command lines; `CC`/`CXX` point at `bhf-cl.exe`, bhf's front end for cl (a hard link of `bhf.exe` under `%LOCALAPPDATA%\bhf\multicall\`, reused only while its bytes are this `bhf.exe`'s), which runs `cl.exe` with the equivalent options: `-I`/`-iquote` -> `/I`, `-include` -> `/FI`, `-std=c11` -> `/std:c11`, `-o` -> `/Fe:`/`/Fo:`, `-g` -> `/Z7` with `/DEBUG`, `-ffunction-sections`/`-Wl,--gc-sections` -> `/Gy`/`/OPT:REF`, `-lfoo` -> `foo.lib`. A harness is built with `/fsanitize=address` and MSVC's SanitizerCoverage (`/fsanitize-coverage=inline-8bit-counters`, `edge`, `trace-cmp`, `trace-div`); `libsancov.lib` hands the inline counters to the driver, which folds them into the same edge and hit-count maps after every input, so the engine sees coverage and comparison operands as with clang. cl's diagnostics are passed through with their clang spelling added, so the repair loop handles missing headers, undeclared identifiers and unresolved externals (`LNK2019`) the same way; weak repair stubs become MSVC alternate names. cl's own ASan runtime DLL is put first on `PATH` and next to each `main.exe`. To rebuild a harness by hand, name the front end: `make CC=<path>/bhf-cl.exe CXX=<path>/bhf-cl.exe` (it runs the `cl.exe` on `PATH`, or `BHF_MSVC_CL`). Limits: cl has no UBSan, MSan or TSan (those lanes stay clang's, or are skipped), the `-idirafter` fallback dirs are appended to `INCLUDE`, and an `-iquote` dir is a plain `/I` (cl has no quote-only search path).

**Link libraries.** clang and cl honour in-source `#pragma comment(lib, "ws2_32")` directives, and the default Win32 import libs are linked without any flags. Import libraries a project names in its link's `<AdditionalDependencies>` are linked into that project's harnesses by the project import (above). Anything else, such as the project's own prebuilt `.lib`, goes in `AUTO_EXTRA_LDFLAGS`, with forward slashes, since make may run its recipes with `sh`:

```powershell
$env:AUTO_EXTRA_LDFLAGS = "C:/src/proj/x64/Release/proj.lib"
bhf.exe auto C:\path\to\solution-tree --per-target-time 30
```

…or recover the full compile context from the real build (below).

**Recovering the real MSVC build (`--build-command`).** When the project's compile flags are too complex to read from its project files, run its actual build under bhf's compiler capture, so each `cl` invocation is recorded into a `compile_commands.json`:

```powershell
bhf.exe auto C:\src\proj --build-command "msbuild proj.sln /p:Configuration=Release /p:Platform=x64" --per-target-time 30
```

No Native Tools prompt is needed: the discovered Visual Studio environment puts MSBuild and cl on `PATH`. The command runs through `cmd.exe`. Each compiler on `PATH` (`cl`, `clang-cl`, `clang`, `gcc`, ...) gets an executable shim in `<work>\probe\<tree>-<hash>\.bhf-build\intercept\` that records its arguments (with MSBuild's response files expanded) and runs the real compiler unchanged. MSBuild starts cl from the toolset directory by absolute path, so the CL task is pointed at the `cl.exe` shim through the `CLToolPath`/`CLToolExe` properties (with `TrackFileAccess` and `UseMultiToolTask` off, both of which assume the real cl); the build itself is not altered. Each cl run compiles several sources, and each becomes its own row. The rows are cl-style and are read as described in [c-cpp.md](c-cpp.md). A tool that starts a compiler by absolute path without going through MSBuild's CL task is not captured (the Linux-only `LD_PRELOAD` exec shim has no Windows equivalent). `--build-command` runs the project's own build, which is untrusted code: use it only on trees you trust.

**Generated headers.** If the build generates headers via a codegen/pre-build step (`midl`, a `.tt` template, a custom tool), run that step (or a full `msbuild`) once first so the headers exist on disk; the project import (with or without `--probe-build`) evaluates the projects but does not build them. `--build-command` runs the real build and so materializes them.

**Out-of-tree headers / sibling sources.** `--extra-include C:\sdk\include` adds `-I` paths for dependency headers outside the swept tree; `--extra-source C:\src\proj\helpers.c` compiles+links a sibling translation unit whose symbols the target needs (instead of blind-stubbing them). Both are repeatable.

**Paths with spaces.** The source tree, the work directory, the compiler and `--extra-include`/`--extra-source` paths may contain spaces, parentheses, apostrophes, `&` and `^` (`C:\Program Files (x86)\...`, `C:\R&D\...`, a user profile, a OneDrive folder). bhf double-quotes them in the generated Makefile, where `cmd` and `sh` take them literally, and keeps them out of make prerequisites. A path containing `$`, `#`, `%`, a backtick, a double quote or another shell operator (`;`, `|`, `<`, `>`) is still refused, and the message names the character. The Visual Studio environment bhf applies (or a Developer PowerShell) sets `INCLUDE` and `LIB`, which clang and cl read, so the Visual Studio and Windows SDK system include dirs never need `--extra-include`; do not pass them that way.

**Differences from Linux.** Crash detection (the driver's structured-exception handler turns a fault into a distinctive exit), edge coverage, CmpLog and ASan work natively on Windows. The `LD_PRELOAD` behavioral and taint oracles are Linux-only; the notes below list them and each lane's other Windows differences.

## Notes and limitations

- bhf itself runs on Linux, Windows and, built from source, macOS on Apple Silicon ([install.md](./install.md#macos-apple-silicon-from-source)).
- The **C/C++ lane** (including Visual Studio solutions) has the most Windows test coverage. It builds with clang or cl. GCC (MinGW-w64's, Cygwin's, MSYS2's) ships no AddressSanitizer or UBSan runtime on Windows, and the harness links both, so a C or C++ target whose `CC` or `CXX` is gcc is refused there with a message naming the compiler, and reported static-only (discovered and statically analyzed, not fuzzed), unless `--sanitizers none` asks for a crash-only build without sanitizers.
- The **Go** lane builds a native binary and needs `go` installed.
- The capsule of a finding in another language than C or C++ rebuilds through `build.sh`, on Windows too: `bhf capsule` and `bhf verify-poc` then need a POSIX `sh` on `PATH`. The one of Git for Windows works (`C:\Program Files\Git\usr\bin`, which its installer does not put on `PATH` by default).
- The **Ada** lane also builds native binaries. bhf's Windows CI does not run it, so check it on a representative target before you rely on a campaign.
- The **Rust** lane runs with a nightly Rust for `x86_64-pc-windows-msvc` and LLVM's clang. The harness crate builds as an MSVC staticlib (`bhf_rust_harness.lib`) with SanitizerCoverage, AddressSanitizer and the static CRT that clang links an ASan program with, and clang links it with the driver and the system libraries rustc names for it. Rust's allocator calls the Windows heap directly, so the harness sets ASan's `windows_hook_rtl_allocators=1` default; without it ASan would see no Rust heap block's bounds.
- The **Fortran** lane runs on native Windows with MinGW-w64's gfortran and gcc on `PATH` (Strawberry Perl's `C:\Strawberry\c\bin`, or MSYS2's `mingw-w64-ucrt-x86_64-gcc-fortran`). MinGW-w64's GCC ships no sanitizer runtime, so the lane builds without AddressSanitizer there: the Fortran objects are compiled with gfortran's bounds and pointer checks (`-fcheck=bounds,pointer`), and a failed check is reported as a crash instead of gfortran's `exit(2)`. The gcc beside gfortran builds bhf's driver and the glue, and the harness links gfortran's runtime statically. Each finding's `fidelity.sanitizers` says `none (toolchain limit)` with the reason. An overflow the checks do not cover (a write through an assumed-size array, a C buffer) goes unreported on Windows; ASan reports it on Linux. `bhf capsule` refuses such a harness, with the reason: its objects link only with MinGW's gcc, which a capsule build does not drive.
- The **COBOL** lane runs on native Windows with GnuCOBOL's MinGW build: `choco install gnucobol`, or a GnuCOBOL for Windows zip whose `bin` holds its own gcc (run its `set_env.cmd`, or put that `bin` on `PATH`). GnuCOBOL's `libcob` uses MinGW's ABI and C runtime, so bhf builds the driver, the glue and the translated program with the gcc in GnuCOBOL's `bin`, which it finds on `PATH` or beside `COB_MAIN_DIR` or `COB_CONFIG_DIR` (the Chocolatey package's `cobc` on `PATH` is a shim). MinGW's GCC has no AddressSanitizer, so libcob's runtime checks (`cobc -fec=all`) are the crash oracle there: an out-of-range reference modification or subscript, a size error or a zero divide during the target call is a crash, attributed to its `.cob` line as on Linux. Each finding's `fidelity.sanitizers` says `none (toolchain limit)` with the reason; memory corruption the checks do not cover goes unreported on Windows. The DLLs the harness loads from GnuCOBOL's `bin` (libcob, GMP, Berkeley DB, ...) are linked or copied beside `main.exe`, so `bhf replay` runs it from any shell. `bhf capsule` refuses such a harness, with the reason.
- The Python lane runs on native Windows with a Python 3 on `PATH` (`python` or `python3`). Its `main` is a POSIX launcher, so it also writes `main.launch.json` beside it: the interpreter, the driver and the environment the launcher sets, which the engine, `bhf replay` and `bhf minimize` run on Windows in its place.
- The C# lane runs on native Windows with the .NET 8 SDK and SharpFuzz (the `sharpfuzz` tool and its NuGet package, as on Linux). Its `main` and `main_symbols` launchers have launch specs (`dotnet` on the harness assembly), and its driver maps the coverage file and speaks the framed protocol through .NET's own file mapping and console streams there.
- The Java lane runs on native Windows with a JDK 11 or newer (`java`, `javac`, `jar`) on `PATH`: its launch spec runs `java` with the agent and a `;`-separated classpath, and the agent jar is built by `java_runtime\build-agent.ps1` (ASM 9.7 from Maven Central, checked against its pinned SHA-256, or from `ASM_JAR_DIR`), cached in `%LOCALAPPDATA%\bhf\jvm` unless `BHF_JVM_CACHE` names another place.
- The JavaScript and TypeScript lanes run on native Windows with Node (and esbuild for TypeScript): their launch spec runs `node` on the driver.
- The Perl, Ruby, Lua and PHP lanes run on native Windows with their interpreter on `PATH` (Strawberry Perl, RubyInstaller's Ruby, a Lua 5.3 or later, PHP): each `main` launcher has a launch spec, `PERL5LIB` and the Ruby load path take `;`. Lua cannot put its standard input in binary mode, and on Windows it reads it in text mode (CR LF becomes LF, a Ctrl-Z ends it), so there its driver asks bhf for hex frames: each input is sent as hex digits, which text mode leaves alone. The packaged Windows Lua builds are 5.1: `scripts\ci\install-lua-windows.ps1 -Dest C:\tools\lua54` builds Lua 5.4 from lua.org's source with clang. PHP's coverage comes from the `pcov` extension, as on Linux; without it the lane fuzzes without coverage.
- The persistent fork-server and the coverage-guided engine work on Windows as on Linux, with shared-memory coverage through Win32 file mapping.
- **Every harness is in a job object of its own** with whatever it starts. A harness that runs past `--timeout` is killed with all of it, and nothing of it is left when bhf ends, however it ends.
- **Ctrl-C and Ctrl-Break** stop bhf as Ctrl-C does elsewhere: `bhf fuzz` saves what it found and prints its summary first (see [the CLI reference](cli.md#fuzzing-a-harness)), `bhf auto` ends at once and leaves what it had written. Everything that bhf started ends with it. Harnesses and compilers run in consoles of their own, which have no window, so that the word always reaches bhf: Windows stops telling the processes of a console about Ctrl-C at the first one that is just starting or ending.
- **The memory limit** (`--rss-limit-mb`) is held against the peak working set of the harness and of each process it started, which Windows keeps: bhf looks at it after every input, or every round of inputs, every 25 ms while one runs, and once more when a harness has ended. An input that takes more is an out-of-memory finding (BHF-209), also when it has given the memory back by then. The limit does not count what a target only reserves or commits.
- **Microsoft Defender.** On a Windows Server 2022 VM (6 cores), Defender's real-time scanning costs `bhf fuzz` about a twentieth of its executions on a harness of cJSON's parser: 42,163 and 32,727 executions/s with the work dir scanned, 44,057 and 34,831 with it excluded, in turn. When every input starts a new process (`--no-fork-server`), 7 ran a second either way, about 140 ms per ASan process start. Defender added about 100 ms to the first start of a newly built binary, once. Other load costs more: the 43,578 executions/s of the idle machine became 26,959 beside twice as many busy processes as cores and 15,414 beside four times as many, a run with `--time 20` took 36 and 61 s, and nearly all of its new inputs were left for the next pass to check. The fork-server handshake waits for a slow first start (`--timeout`, at least 10 s, even in a shorter pass), and the pass's `--time` starts once the harness is ready. A start slower than that still drops the run to a fresh process per input; raise `--timeout` for it. The processes a pass still starts fresh (the empty input's run, a crash's re-run) get `--timeout` cut to the pass's budget, so a start longer than a whole pass times them out too: give such a host a longer `--per-target-time`. Give a campaign the cores it fuzzes with (`--jobs`), and do not share them with builds.
- The `LD_PRELOAD` runtrace shim is Linux-only (an empty stub on Windows), so its behavioral and taint oracles (BHF-405 path control, BHF-304 command injection, BHF-417 insecure temp, BHF-305 sensitive env) do not fire on native Windows. Crash detection and coverage-guided fuzzing work as on Linux; the runtime-event collector below covers some clean-exit findings.
- The **runtime-event collector** (`--collector`, #60) produces clean-exit semantic findings on native Windows. `--collector auto` selects the native ETW provider (`bhf-collector-win`). It starts a system-logger real-time session of its own (never the global NT Kernel Logger) with the process, file-I/O and image-load flags, runs `ProcessTrace` over it, and writes events in the platform-neutral `bhf.collector-event.v1` JSONL format.
  - **Decoding.** Each live `EVENT_RECORD` is decoded by the pure `win_etw_decode` module, the MOF decode of the three kernel providers:
    - process creation and the descendant tree (a `ShellExecuteEx` call shows up as the process it creates);
    - file create, open, write, rename and delete, with resolved paths;
    - image load.
  - **Replay.** `bhf binary fuzz --collector auto` replays the retained inputs under the sidecar one by one: the input behind each of the run's findings, then (with `--engine afl-qemu`) the AFL++ queue entries that found new coverage, then the seeds, at most 16 (`replays_dropped` in the run's `collector` block counts the rest). `collector.replays` lists each replay with its input's SHA-256, the PID it ran as and its findings, and a finding keeps the input whose replay produced it. The run is a clean assurance only when every replay was observed clean. For each replay:
    1. The host waits for the sidecar's readiness ack.
    2. It launches the target and writes its PID to the file `BHF_COLLECTOR_TARGET_PID` names.
    3. When the target has exited and the post-exit window has passed, it creates `BHF_COLLECTOR_DONE`.

    The sidecar holds every event until the PID arrives, then attributes the events of that process and its descendants, those received before the handoff included. It traces until `BHF_COLLECTOR_DONE` (at most 300 s), not for a fixed window. A sidecar that never gets the PID records `target_pid_not_received` and attributes nothing.
  - **What the live controls show.** These run on the Windows CI runner under `BHF_WIN_LIVE=1` (`collector_win_live`):
    - a target that runs `cmd.exe` through `ShellExecuteEx` with its input in the command line gets a controlled-process-execution finding (BHF-431);
    - the same target with a constant command line is observed and gets none.

    The file and image-load classes (BHF-405, BHF-435) are decoded and unit-tested against ETW-shaped records; the live controls cover BHF-431. `bhf fuzz --collector` replays the harness the same way, on each of the campaign's retained inputs (its crash findings, then its persisted corpus, at most 16), launched as `bhf replay` runs the harness.
  - **Rights.** Starting an ETW session needs session rights (an elevated prompt). Without them the provider records `fidelity.permission_denied`, so the run is not reported as clean.
- The native-Windows harness build uses GNU `make` and clang (as on Linux), or cl through `bhf-cl` with `--cc cl`. bhf writes forward-slash paths into the recipe, so drive-letter colons and backslashes need no escaping.
- GNU make runs a harness recipe through `sh` when one is on `PATH` (w64devkit, MSYS2) and through `cmd` otherwise, so a compile flag that needs quoting there (a space, parenthesis, apostrophe or shell operator, as in `-DBAR=(x)`) is double-quoted, which both honour. Such a flag that also holds `%`, `#`, `"` or a backtick is refused, since one of the two shells (or `make`, for `#`) acts on it even inside double quotes (a `[toolchain]` flag, which `make` takes from the environment, may hold `#`). The exception is a quoted string-macro define (`-DNAME="value"`), which is double-quoted whole with its own quotes escaped (`"-DNAME=\"value\""`), so the compiler receives them; `cmd` reads those escaped quotes as the end and the restart of its own quoting, so such a define is refused when it holds a backslash or its value holds one of `& | < > ^ ( ) % !`.
- Each lane's link discards unreferenced code in the spelling of its linker: `/OPT:REF` when the lane's compiler links with link.exe or lld-link (clang's default `*-windows-msvc` target, or `--cc cl`), `--gc-sections` for MinGW's gcc. Setting `SECTION_LDFLAGS` (even to nothing) replaces it for every lane. The line-coverage lane links no Unix runtime library (`-lm`, `-ldl`, `-lpthread`), which the Windows C runtime already holds.
- A harness for a function that takes a `FILE *` gets its input through a temporary file deleted on close, since the Windows C runtime has no `fmemopen`.
- `bhf corpus export --to afl` names entries `id_000000,sig_...`: Windows allows no `:` in a file name. `bhf corpus import` and `merge` read both that and AFL's usual `id:000000,...` spelling.
- SARIF reports name Windows files as `file:///C:/...` URIs, and the Markdown and CSV reports show paths under the scanned tree relative to it, whether the build spelled them `C:\src\...` or `C:/src/...`.
