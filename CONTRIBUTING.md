<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to bhf

Contributions are licensed under [Apache-2.0](LICENSE).

## Build and test

You need [rustup](https://rustup.rs); `rust-toolchain.toml` selects the version. Install [cargo-nextest](https://nexte.st/docs/installation/pre-built-binaries/) and the [toolchains](docs/toolchains.md) of the languages you work on. Work on Rust targets also needs a nightly toolchain.

```sh
cargo build --workspace
cargo nextest run --workspace
cargo nextest run -p c_parser                                 # one crate
cargo nextest run -p bhf --test auto_attempt name_substring   # one test
```

CI uses nextest too. `cargo test` runs all tests in one process, where a few of them can disturb each other.

A test skips itself when its compiler or interpreter is missing. Set `BHF_REQUIRE_TOOLS=1` to make it fail instead.

[Architecture](docs/internals/architecture.md) says what each crate does.

## Before you open a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
cargo run -p spdx_check -- generate    # after you add, move or remove a file
```

- **Tests.** Every fix and feature needs a test that fails without it.
- **License header.** Every new source file and every page in `docs/` starts with `SPDX-License-Identifier: Apache-2.0` in a comment.
- **Dependencies.** Only Apache-2.0, MIT and BSD code may be linked. Add a new dependency to `deny.toml`, `THIRD_PARTY.md` and the table in [ROADMAP.md](ROADMAP.md) §1.2.
- **Generated code.** If you change what bhf writes into a harness, a build file or a stub, add a fixture under `examples/` or `tests/fixtures/` that proves it compiles.
- **Documentation.** Update the page when behaviour changes. Write for someone who has never seen the code, and keep each paragraph and list item on one line.
- **Untrusted input.** The code bhf scans, and the output of every program it starts, can be hostile. Treat it that way.

A pull request runs the Linux checks. Windows, macOS, ARM64, container and release checks run after the merge. To run them earlier, add the label `full-ci` and push, or run `gh workflow run CI --ref <branch>`. See [CI acceptance](docs/internals/ci-acceptance.md).

## Where tests go

Library crates keep tests in the same file. Tests that run the `bhf` program are in `crates/cli/tests/`. Use `TestDir` from `crates/cli/src/test_support.rs`, or the `tempfile` crate elsewhere, so that nothing is left in `/tmp`; `BHF_KEEP_TEST_DIRS=1` keeps the directories for a look. The samples for the Ada parser have [their own rules](crates/ada_parser/tests/golden/README.md).

## Report a bug

Open an issue with the smallest input that shows it. Report security problems privately, as [SECURITY.md](SECURITY.md) describes.
