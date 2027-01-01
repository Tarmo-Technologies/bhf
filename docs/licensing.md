<!-- SPDX-License-Identifier: Apache-2.0 -->

# Licensing

bhf is licensed under Apache-2.0. Its binaries link only code under Apache-2.0, MIT, BSD and similar permissive licenses. [THIRD_PARTY.md](../THIRD_PARTY.md) lists each component.

GNAT, GPRbuild, AFL++, QEMU and other tools are not part of bhf. If you install them, bhf starts them as separate programs.

## Which external tools bhf may run

The global option `--profile` sets this:

| Profile | Allows |
|---|---|
| `strict-permissive` | The compilers, GPRbuild and AFL++ only |
| `external-tools` | Also Rizin, Ghidra, angr, gosec, Bandit, semgrep, GNATcheck, SymCC, and bhf's QEMU plugin |
| `research-lab` | Every tool |

You rarely need to set it. When you ask for SymCC, the external analyzers or the QEMU plugin with their own option, bhf uses `external-tools`. Pass `--profile strict-permissive` to forbid them. `bhf binary adapter` uses `strict-permissive` until you choose another profile. The variable `BHF_PROFILE` sets a default.

## LLM features

Release binaries contain no LLM code. A build with the `llm` feature talks to a model provider over HTTP or starts a `codex` or `claude` command that you installed. The provider's terms apply to what you send. See [LLM assistance](llm.md).

## Check it yourself

In a source checkout:

```sh
bhf license-audit
```

This checks the license of every dependency in `Cargo.lock` against a fixed list, and that `THIRD_PARTY.md` names each direct one. It fails on an unknown or copyleft license. CI runs it on every change. For the licenses of your own project's dependencies, use [`bhf sbom`](sbom.md).
