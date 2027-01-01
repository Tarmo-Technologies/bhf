<!-- SPDX-License-Identifier: Apache-2.0 -->

# Target ranking

`bhf auto` gives every function a score and tries the highest first. The score decides only the order. If a target does not build, the next one takes its place.

```sh
bhf auto path/to/src --list-targets
bhf auto path/to/src --list-targets --languages c,cpp
```

Both print the whole list with scores and build nothing. For Ada, `bhf list targets path/to/src --format json` also shows how each score is made up.

A high score goes to a function that takes bytes from outside, covers a large part of the program, and can be called without much setup.

## C and C++

The code is `crates/target_rank/src/c_rank.rs`.

| Signal | Score |
|---|---:|
| Takes a read-only byte buffer | +30 |
| A length goes with the buffer, or the type knows its length | +15 |
| Returns an error code | +10 |
| The name has a word such as `parse` or `decode` | +15 |
| Has 1 to 4 parameters | +5 |
| Takes a whole input: `from_memory`, `from_buffer`, `from_bytes`, `from_string` | +30 |
| Is general as well: `parse_from_…`, `load_from_…` | +10 |
| Is an interrupt handler, task or callback, or reads a queue, a channel or a device register | +30 |
| Is `static`, or named like a helper | −20 |
| No input from outside is visible in the signature | −20 |
| Compresses or encodes, rather than decodes | −25 |
| Writes output into the buffer | −40 |
| Needs parsed data, such as a token array | −60 |
| Has a `void *` parameter, and is `static` or has no length parameter | −100 |

Functions that bhf cannot call, such as private members and templates without a known instance, are not in the list. Nor are `free` and `realloc` functions.

### Calls between functions

`apply_entrypoint_callgraph` in `crates/cli/src/auto/discovery.rs` then looks at which functions of the tree call each other:

- A function that takes outside input and calls at least three others gets 3 points for each call after the second, and 36 at most. Functions named like a helper, such as `parse_internal` or `main`, get nothing.
- A function that calls no other and is called itself loses 20.

This puts a parser above its own parts. Take these two, where the first calls six functions and the second is one of them:

```c
int parse_from_memory(const uint8_t *data, size_t length);
int parse_chunk(const uint8_t *data, size_t length);
```

| | `parse_from_memory` | `parse_chunk` |
|---|---:|---:|
| Buffer, length, error code, two parameters | 60 | 60 |
| Name | 15 | 15 |
| Whole input, general | 40 | 0 |
| Calls | 12 | −20 |
| Score | 127 | 55 |

Fuzzing the first also reaches the second.

## Ada

The code is `score.rs` and `heuristics.rs` in the same crate.

| Signal | Score |
|---|---:|
| Is public | +20 |
| Takes input from outside | +15 |
| Is named like a parser | +15 |
| The package has a `when others` that hides the error | +15 |
| Each explicit `raise` in it or below it | +10 |
| Each exception handler in it or below it | +8 |
| Each parameter that bhf can fuzz | +5 |
| Has a parameter with a range | +5 |
| Is named like a serializer | −20 |
| Has a limited private parameter that bhf cannot create | −10 |
| Has a parameter type that bhf cannot make | −1000 |

Array, variant and access parameters, dispatching calls and CORBA operations add 2 to 4 each.

Units with tasks or protected objects, and generics that bhf cannot instantiate, come after all others.

## Rust, Java, Go, Python and Perl

Each has a file `<language>_rank.rs` in `crates/target_rank/src/`. An empty cell means that the signal is not used.

| Signal | Rust | Java | Go | Python | Perl |
|---|---:|---:|---:|---:|---:|
| Is already a fuzz target (`fuzz_target!`, `fuzzerTestOneInput`) | +100 | +100 | | | |
| Takes bytes, a string or a stream | +30 | +30 | +30 | +30 | +10 |
| Takes none of these | −20 | −20 | −25 | −25 | |
| Is named like a parser | +15 | +15 | +25 | +25 | +25 |
| Has few parameters | +5 | +5 | +10 | +10 | |
| Can be called without an object | +8 | +10 | +8 | +8 | +8 |
| Needs an object | | | −10 | −10 | −10 |
| Is a getter or writer | −20 | −20 | −20 | −20 | −20 |
| Is a small helper | | −35 | | −35 | −35 |

Some signals are for one language:

- Rust: unsafe code or raw pointers, +15. A trait method whose object bhf cannot make, −60.
- Java: a name of a dangerous operation, +25. Checked exceptions on a method that takes bytes, +8. The constructor of an exception, −40.
- Go: a method whose object is fed with bytes first, such as `NewDecoder(r).Decode(&v)`, +105. Callbacks and registries, −25. `MustParse` ranks below `Parse`, because it panics on every bad input.
- Python: a function that only opens a path, −20.

Private functions are left out. With `bhf auto --rust-private`, those of Rust are included.

## The other languages

COBOL, Fortran, C#, JavaScript, TypeScript, Ruby, Lua and PHP are scored by name alone, in `dynamic_target_score` in `discovery.rs`. The score starts at 50.

| The name | Score |
|---|---:|
| Says parse, read, decode, validate, or similar | +45 |
| Says convert, format, filter, or similar | +25 |
| Starts with `from` | +15 |
| Names a data format, such as `json` or `header` | +10 |
| Starts with a verb such as `add`, `remove` or `start` | −20 |
| Ends in `path`, `filename` or `dirname` | −25 |
| Is a small helper | −35 |
| Belongs to an editor or server plugin API, such as `vscode.` | −45 |

Getters, setters, predicates and names with a leading `__` score 20.

## How names are read

`name_semantics.rs` splits a name at underscores and at capital letters, and compares the start of each word. So `parse` matches `parser` and `parsePacket`, and `read` does not match `thread`.

## Change a weight

1. Find a pattern that ranks wrong in more than one project.
2. Write a test that compares the two targets. Most are in the `tests` module of the ranking file.
3. Change the smallest weight that fixes it.
4. Run the tests, and compare `--list-targets` on some real trees before and after.

```sh
cargo nextest run --locked -p target_rank
cargo nextest run --locked -p bhf callgraph_ranks
```

Judge a change by whether the top targets build, are entered and gain coverage. Do not tune for the number of crashes, because there are too few to measure.
