<!-- SPDX-License-Identifier: Apache-2.0 -->

# Ada fuzzing

```sh
sudo apt-get install -y gnat gprbuild
bhf auto path/to/src --languages ada --work-dir bhf_work
```

Ada targets need GNAT and GPRbuild on `PATH`. [Toolchains](toolchains.md) has the packages for other systems. Open `bhf_work/results/INDEX.md` when the run ends, and see [Results](results.md) for what is in it.

To see the targets without building anything, or to fuzz one of them:

```sh
bhf auto path/to/src --languages ada --list-targets
bhf auto path/to/src --work-dir bhf_work --target Parse --per-target-time 300
```

## Build a GNAT project

bhf picks the project file whose active source directories hold the target. Name one when several could match:

```sh
bhf auto path/to/src --project path/to/src/codec.gpr --work-dir bhf_work
```

The harness keeps the switches of your project's `package Compiler`. bhf adds its own after them, then yours from `--ada-switch`:

```sh
bhf auto path/to/src --ada-switch=-gnateE --work-dir bhf_work
```

Point `--ada-deps` at the source of a library that your code `with`s and the project does not hold. bhf does not download it. Alire dependencies that are already cached under the project need no flag.

```sh
bhf auto path/to/src --ada-deps path/to/ada-util --work-dir bhf_work
```

If the project generates code or an Alire configuration when it builds, add `--run-untrusted`. bhf then runs `alr build` or `gprbuild` once before it writes harnesses. That runs scripts from the tree, so use it on sources you trust.

## Which subprograms are fuzzed

bhf fuzzes procedures and functions in the visible part of a spec, and library-level subprograms that have no spec. It skips body-local helpers, private declarations, abstract operations and the main programs of a project.

The input is decoded into the parameters:

| Parameter | Decoded as |
|---|---|
| Integer, modular, floating, fixed, `Boolean`, character, enumeration | A value of that type |
| `String`, `Unbounded_String`, `Bounded_String` | Up to 1024 characters |
| `Stream_Element_Array` | Up to 4096 elements |
| Records and arrays | Each component in turn |
| Access types | `null` or an allocated object |
| Private and tagged types | The result of a public function that returns the type |

An input that gives a value outside a parameter's subtype is skipped. It is not a finding.

A private type without a usable constructor function blocks its target. Add such a function, or try `--force`, which makes a value up. Findings of a forced target are low-confidence.

## How exceptions and contracts become findings

bhf compiles with assertions on (`-gnata`), even when the project turns them off. A failed precondition, postcondition, type invariant or `pragma Assert` is then an exception like any other.

| What happened | Rule |
|---|---|
| `Constraint_Error`, `Program_Error`, `Storage_Error`, `Tasking_Error` or `Numeric_Error` leaves the subprogram | `BHF-101` |
| The target handles a `Constraint_Error` from a failed check | `BHF-102` |
| The target handles a `Storage_Error` | `BHF-103` |
| The target handles a `Tasking_Error` | `BHF-104` |
| A contract or assertion fails | `BHF-557` |

Exceptions that your code declares itself are not findings, whether they are handled or not. They count as the target rejecting bad input.

A handled check ranks low. Look at it when the handler is `when others => null`, because the code after it runs with whatever state the failed check left behind.

A precondition that fails may only say that the harness passed a value your callers never would. Check who calls the subprogram before you fix it.

## Ada 83 and older code

bhf compiles with `-gnat2022`, or with `-gnat2012` when GNAT is older than 12. If a unit does not compile that way, bhf tries `-gnat12`, `-gnat05` and `-gnat95` and keeps the first that works for the whole project.

Units with `pragma Ada_83;` are fuzzed too. Names that later became reserved words, such as `Interface`, are fine in them.

## Generics

bhf instantiates a generic package or subprogram when it can supply every formal:

- Discrete, integer, modular and floating formal types.
- Formal procedures, and formal functions that return `Boolean`, a byte or an integer. A `Read_Byte` formal returns bytes of the input.
- Formal objects that have a default or a simple scalar type.

Private, array, access and derived formal types and formal packages are not supported. Write a small package that instantiates the generic with real types, and bhf fuzzes that.

## Scan the source

```sh
bhf static-scan path/to/src --work-dir bhf_work
```

The Ada rules cover suppressed checks, broad handlers, unchecked conversion and deallocation, `'Unchecked_Access` that outlives its object, address overlays, imported C string functions, command execution and SQL built from strings. See [Static analysis](static-analysis.md).

## Get past string comparisons

Give bhf a source file, and it turns the literals in that file's conditions into seeds:

```sh
bhf fuzz bhf_work --harness <ID> --symbolic-seed-source src/parser.adb
```

The run report prints each harness id. For a whole format, pass example inputs to `bhf auto` with `--seed-file`.

## Limits

- bhf does not fuzz a file that declares tasks or protected objects. `--force` does not change that. Move the parsing code into a package without them.
- Coverage needs a GNAT that accepts `-fsanitize-coverage=trace-pc`. With an older one the target still runs, without coverage to guide it.
- A harness does not see erroneous execution that raises no exception, such as an overwrite where checks are suppressed.

To build for another processor, see [Cross-compilation](cross-compilation.md).
