<!-- SPDX-License-Identifier: Apache-2.0 -->

# Other languages

```sh
bhf auto path/to/src --languages go --work-dir bhf_work
```

`--languages` takes a comma-separated list: `rust`, `java`, `go`, `python`, `perl`, `csharp`, `javascript`, `typescript`, `ruby`, `lua`, `php`, `cobol`, `fortran`. Without it, bhf fuzzes every language it finds. [C and C++](c-cpp.md) and [Ada](ada.md) have pages of their own.

| Language | Coverage | What reports a bug | Needs `--run-untrusted` | Main limit |
|---|---|---|---|---|
| [Rust](#rust) | Compiler edges and comparisons | AddressSanitizer, panics | Yes | Public functions, unless you pass `--rust-private` |
| [Java](#java) | Bytecode edges | Exceptions, sink checks | Maven and Gradle projects | Interface and callback parameters are not supported |
| [Go](#go) | Compiler edges and comparisons | Panics, runtime errors | No | Structs need exported, plain fields |
| [Python](#python) | Lines and branches | Exceptions | No | `TypeError` and `ValueError` are not findings |
| [Perl](#perl) | Statements | `die` messages of known bug classes | No | An ordinary `die` is not a finding |
| [C#](#c) | IL edges | Exceptions | Yes | One input parameter |
| [JavaScript](#javascript-and-typescript) | Branches | Exceptions, sink checks | No | Only the first argument is fuzzed |
| [TypeScript](#javascript-and-typescript) | Branches | Exceptions, sink checks | No | As JavaScript, and needs esbuild |
| [Ruby](#ruby) | Lines | Exceptions | No | Only the first argument is fuzzed |
| [Lua](#lua) | Lines | Errors of known bug classes | No | Only the first argument is fuzzed |
| [PHP](#php) | Lines, with `pcov` | Exceptions | No | Only the first argument is fuzzed |
| [COBOL](#cobol) | Compiler edges and comparisons | AddressSanitizer, GnuCOBOL checks | No | Input must arrive in a `PIC X` parameter |
| [Fortran](#fortran) | Compiler edges and comparisons | AddressSanitizer | No | Input must arrive in a `character` argument |

Each language needs its toolchain on the host. [Toolchains](toolchains.md) has the install commands. bhf checks for them when a run starts, and skips the targets whose tools are missing.

## Allow project builds

Cargo and MSBuild run code from the tree when they build, and so do Maven and Gradle. bhf runs them only with your consent:

```sh
bhf auto path/to/crate --languages rust --run-untrusted --work-dir bhf_work
```

Without the flag, a Rust or C# target ends as `needs --run-untrusted`. Add it and repeat the command with `--resume` to try those targets again.

These builds run as you and outside bhf's sandbox. Use a container or a throwaway host for code you do not trust. They take dependencies from the local caches, so fetch those first.

## What counts as a finding

In the managed and scripted languages, a bug is an exception that leaves the target. bhf leaves out the ones that usually mean "bad input", such as `ValueError`, `IllegalArgumentException` and `ArgumentException`. In most of these languages it also leaves out exception classes that the target's own package defines. Each section below names the rest.

Divide by zero is reported under `BHF-205`, an index out of range under `BHF-201`, endless recursion under `BHF-207` and an oversized allocation under `BHF-209`.

On Linux, bhf also watches what the process does, and reports input that reaches a shell command, a file path or a similar sink. That covers Rust, Go, Python, Perl, Ruby, Lua, PHP, COBOL and Fortran. See [Runtime checks](runtime-checks.md).

When the interpreter itself dies of a segmentation fault, bhf reports uncontrolled recursion. A bug in a native extension is the other likely cause.

## Rust

```sh
cargo fetch --manifest-path path/to/crate/Cargo.toml
bhf auto path/to/crate --languages rust --run-untrusted --work-dir bhf_work
```

Rust needs a nightly toolchain and `clang`. bhf builds the crate with coverage and AddressSanitizer, and reports panics, overflows and memory errors. An `assert!` that documents a requirement is still a panic, so check the function's `# Panics` section before you report one.

bhf fuzzes public functions and methods whose parameters are byte slices, strings or scalars, and generics bounded by them, such as `impl AsRef<[u8]>`. A method's receiver comes from the type's constructor.

It skips functions that take your own structs, slices of other types, or a generic reader such as `R: Read`. Write a small public wrapper that takes `&[u8]` for those.

To fuzz private and `pub(crate)` functions, add `--rust-private`. bhf then builds the harness inside a copy of the crate.

```sh
bhf auto path/to/crate --languages rust --run-untrusted --rust-private --target parse_header --work-dir bhf_work
```

`--engine afl++` works for Rust.

## Java

```sh
bhf auto path/to/src --languages java --work-dir bhf_work
```

Java needs JDK 11 or newer. Plain source is compiled with `javac` and needs no consent. For a Maven or Gradle project, add `--run-untrusted`. Both run offline, so resolve the dependencies once before:

```sh
mvn -f path/to/project/pom.xml compile dependency:build-classpath
bhf auto path/to/project --languages java --run-untrusted --work-dir bhf_work
```

Without the flag bhf tries `javac` on the whole tree, which works for a project without dependencies.

The first Java run downloads two ASM jars to build bhf's coverage agent. [Offline use](offline.md) says how to stage them.

bhf fuzzes public methods. It can fill strings, byte and character arrays, streams, readers, buffers, files, paths, scalars and collections of those. An instance needs a constructor that bhf can call with such values.

Findings are:

- any `Error`, such as `StackOverflowError`, `OutOfMemoryError` or `AssertionError`
- `IndexOutOfBoundsException`, `NegativeArraySizeException`, `ArithmeticException` and `ClassCastException`
- a `NullPointerException` at least three of the target's own calls deep
- input that reaches deserialization, process execution, script evaluation, SQL or an LDAP search

An exception that the method declares in `throws` is never a finding.

## Go

```sh
bhf auto path/to/module --languages go --work-dir bhf_work
```

Go fuzz tests that you already have (`func FuzzXxx` in `_test.go` files) run first, with their `f.Add` seeds and `testdata/fuzz` corpus. bhf then adds targets of its own.

bhf fuzzes exported functions and methods. It fills `[]byte`, `string`, readers and scalars from the input. A method's receiver comes from the type's `New…` function.

A struct parameter is decoded from JSON, which works when every field it reaches is exported and plain: scalars, strings, pointers, slices, arrays and maps with string keys. Interfaces, functions, channels, private fields and types with their own `UnmarshalJSON` make bhf skip the target. With `--force` it passes the zero value instead. Findings of a forced target are low-confidence.

Panics are findings. The deliberate panic of a target that is itself a `Must…` function is not, since that is how it rejects input.

Modules that are not in the module cache are downloaded during the build. Set `GOPROXY=off` to prevent that, and fill the cache first or keep a `vendor/` directory.

If a module does not build with coverage counters, bhf falls back to block coverage, and then to none. `coverage_instrumentation` in `bhf_work/auto/run.json` says which one a target got.

## Python

```sh
bhf auto path/to/src --languages python --work-dir bhf_work
```

Use Python 3.12 or newer if you can. Older versions work, with slower coverage. Python 2 code is fuzzed when a `python2` interpreter is installed.

Install the target's dependencies for the `python3` on your `PATH` first. A module that cannot be imported is skipped.

bhf fuzzes public functions and methods, and takes parameter types from the annotations. It fills only the required parameters.

`ValueError`, `TypeError`, `AttributeError`, `KeyError`, `OSError`, `EOFError`, `ImportError` and `NotImplementedError` are not findings, and neither are exceptions that the package defines. `IndexError`, `RecursionError`, `MemoryError`, `ZeroDivisionError`, `AssertionError` and others are.

### Run your Atheris harness

bhf picks up a file that calls `atheris.Setup(sys.argv, TestOneInput)` and runs it ahead of its own targets. Atheris does not have to be installed. Every exception that leaves such a harness is a finding, because you decided what it catches.

## Perl

```sh
bhf auto path/to/src --languages perl --work-dir bhf_work
```

bhf fuzzes public subs and methods in `.pm` and `.pl` files. A plain `die` is how Perl code rejects input, so it is not a finding. bhf reports division by zero, deep recursion, running out of memory, and messages that speak of a broken assertion or an internal error.

Coverage runs through the Perl debugger interface and is slow. Give Perl targets more `--per-target-time`.

## C#

```sh
dotnet tool install --global SharpFuzz.CommandLine
bhf auto path/to/src --languages csharp --run-untrusted --work-dir bhf_work
```

C# needs a .NET 8 SDK or newer, the SharpFuzz tool, and the SharpFuzz 2.3.0 package in the local NuGet cache. The SDK must be at least as new as the framework that the project targets.

The harness build never contacts a package feed. Put SharpFuzz and the packages that your project references into the cache first.

### Stage the NuGet packages

Run this on a connected host:

```sh
dotnet new classlib -o stage
cd stage
dotnet add package SharpFuzz --version 2.3.0
dotnet restore
```

Add each `PackageReference` of your project in the same way. For an offline host, copy the package directories, such as `~/.nuget/packages/sharpfuzz/2.3.0`, to the same place there, or to the directory that `NUGET_PACKAGES` names. When a build still misses a package, `bhf_work/auto/missing-deps.txt` names it and its version.

### What is fuzzed

bhf fuzzes public methods with exactly one input parameter: `byte[]`, `ReadOnlySpan<byte>`, `Memory<byte>`, `string` or `Stream`. Any other parameter must be an integer or a `bool`. An instance method needs a class with a parameterless constructor. `--force` creates the object without running one.

On Linux, bhf skips projects that target only .NET Framework, such as `net48`.

### Which exceptions are findings

| Exception | Rule |
|---|---|
| `IndexOutOfRangeException` | `BHF-201` |
| `DivideByZeroException`, `OverflowException` | `BHF-205` |
| `NullReferenceException`, at least three of the target's own calls deep | `BHF-206` |
| `StackOverflowException`, `InsufficientExecutionStackException` | `BHF-207` |
| `OutOfMemoryException` | `BHF-209` |
| Any other that is not listed below | `BHF-210` |

These are not findings: `ArgumentException`, `FormatException`, `InvalidOperationException`, `NotSupportedException`, `NotImplementedException`, `IOException`, `UnauthorizedAccessException`, `KeyNotFoundException`, `TimeoutException`, `XmlException`, `OperationCanceledException`, their subclasses, and exceptions from the target's own namespace.

## JavaScript and TypeScript

```sh
bhf auto path/to/src --languages javascript,typescript --work-dir bhf_work
```

Both need Node.js. Run `npm install` in the project first, since bhf loads modules as they are. TypeScript also needs esbuild, from `npm i -g esbuild` or from the project's own `node_modules`.

bhf fuzzes exported functions and the public methods of exported classes, in CommonJS and in ES modules. The input goes into the first argument:

- In TypeScript, the annotation decides between a string and a `Buffer`.
- In JavaScript, the parameter's name does. `buf` or `data` gets a `Buffer`, and `text` or `html` gets a string.
- A name such as `filePath` gets the path of a temporary file that holds the input.

Other arguments stay undefined. That is why `TypeError` is not a finding. Neither are `SyntaxError`, `URIError`, most `RangeError`s, and errors with a name of their own, such as Node's `AssertionError`. A `ReferenceError` and a plain `throw new Error(...)` are findings under `BHF-210`.

bhf adds two checks:

- `BHF-431`: input with shell syntax reaches `child_process.exec` or `execSync`. The command is not run.
- `BHF-509`: an input changes `Object.prototype` or `Array.prototype`.

Comparisons in the code guide the fuzzer, except in ES modules. Put a known magic value into a `--seed-file` there.

### Browser code

A module that needs `window` or `document` gets inert stand-ins for them. Findings of such a target list the stand-ins under `fidelity`, so reproduce them in a browser before you report them.

When every input stops at the same undefined global, bhf reports the target as not entered and does not fuzz it. If that global is behind a check that your real input passes, supply such an input with `--seed-file`.

## Ruby

```sh
bhf auto path/to/src --languages ruby --work-dir bhf_work
```

Ruby needs version 2.0 or newer. bhf fuzzes public methods, and puts a string into the first argument. It skips a method whose first parameter is named like a hash, options or a block. A file that cannot be `require`d is skipped, so install its gems first.

Findings are `ZeroDivisionError`, `SystemStackError`, `NoMemoryError`, and a `RuntimeError` whose message speaks of a broken assertion or an internal error. `NoMethodError`, `ArgumentError`, `TypeError`, `KeyError` and `IndexError` are not.

## Lua

```sh
bhf auto path/to/src --languages lua --work-dir bhf_work
```

Lua needs version 5.3 or newer. bhf fuzzes functions and colon methods, and puts a string into the first argument. An object comes from the class's `new`, `create` or `init` function, called without arguments.

Findings are stack overflow, running out of memory, integer division by zero and failed assertions. "Attempt to index a nil value" is not one, because the harness often causes it.

If a target's row in `bhf_work/auto/run.md` says `stub executed`, nearly every input ended in such a nil error. The run then tells you nothing about the target.

## PHP

```sh
bhf auto path/to/src --languages php --work-dir bhf_work
```

PHP needs version 8.0 or newer. Install the `pcov` extension too (`php-pcov` on Debian and Ubuntu). Without it bhf fuzzes blind.

bhf fuzzes functions and public methods, and puts a string into the first argument. Findings are `DivisionByZeroError`, `AssertionError`, running out of memory and stack overflow. `TypeError`, `ValueError` and ordinary exceptions are not.

## COBOL

```sh
bhf auto path/to/src --languages cobol --work-dir bhf_work
```

COBOL needs GnuCOBOL (`cobc`), `clang` and `make`. bhf translates each program to C and builds it with AddressSanitizer and GnuCOBOL's own runtime checks.

It fuzzes programs with `PROCEDURE DIVISION USING` and at least one `PIC X` operand in the `LINKAGE SECTION`. That operand gets the input. A length operand gets its size, and the others are zero. Copybooks are found anywhere in the project.

Findings name the COBOL line. They cover subscripts and reference modification out of range, size errors, division by zero, invalid numeric data and memory errors.

Programs that read their input with `ACCEPT` or `READ` are not fuzzed. `EXEC SQL`, `EXEC CICS` and IBM extensions do not compile with GnuCOBOL. A `CALL` to another program is not followed, and the failure it causes is not reported.

On Windows, GnuCOBOL's checks work but AddressSanitizer does not.

`--engine afl++` works for COBOL.

## Fortran

```sh
bhf auto path/to/src --languages fortran --work-dir bhf_work
```

Fortran needs `gfortran`, `clang` and `make`. bhf fuzzes subroutines and functions that take a `character` argument, which gets the input. An integer length argument gets its size. `bind(C)` procedures work too.

AddressSanitizer reports array and substring accesses out of bounds, with the Fortran line. bhf does not use `-fcheck=all`, because such a check ends the program before the access and looks like rejected input.

The project's own modules are compiled first and linked. A module that needs an external library or special flags fails to build, and so does every target that uses it.

Procedures that take only numeric arrays, or that read input with `READ`, are not fuzzed.

On Windows, bhf uses `-fcheck=bounds,pointer` in place of AddressSanitizer.

`--engine afl++` works for Fortran.
