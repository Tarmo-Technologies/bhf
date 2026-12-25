// SPDX-License-Identifier: Apache-2.0

fn main() {
    println!("cargo:rerun-if-changed=src/hooks/format_hooks.c");
    println!("cargo:rerun-if-changed=src/hooks/exec_hooks.c");
    println!("cargo:rerun-if-changed=src/msan.c");
    println!("cargo:rerun-if-changed=src/tsan.c");
    println!("cargo:rerun-if-changed=src/hooks/assertion.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");

    // The runtrace shim is an LD_PRELOAD library and is only distributed on
    // Linux. cargo-dist can still compile every release package while it
    // assembles a Windows target, so keep the intentionally empty non-Linux
    // cdylib free of GNU headers and linker arguments.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    // Rust's AArch64 GNU target uses GNU ld by default. It rejects combining
    // rustc's cdylib export map with the C-hook map below; LLVM lld supports
    // both. The ARM64 Linux build therefore requires lld (included in Docker).
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        println!("cargo:rustc-cdylib-link-arg=-fuse-ld=lld");
    }

    let out_dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR set"));
    let exports = out_dir.join("format_hook_exports.map");
    std::fs::write(
        &exports,
        "{ global: printf; fprintf; dprintf; sprintf; snprintf; asprintf; \
         vprintf; vfprintf; vsprintf; vsnprintf; vdprintf; vasprintf; \
         __printf_chk; __fprintf_chk; __sprintf_chk; __snprintf_chk; __dprintf_chk; \
         __asprintf_chk; __vprintf_chk; __vfprintf_chk; __vsprintf_chk; __vsnprintf_chk; \
         __vdprintf_chk; __vasprintf_chk; dlsym; __assert_fail; __assert_perror_fail; \
         execl; execlp; execle; };",
    )
    .expect("write format hook export map");
    println!(
        "cargo:rustc-cdylib-link-arg=-Wl,--version-script={}",
        exports.display()
    );
    cc::Build::new()
        .file("src/hooks/format_hooks.c")
        .file("src/hooks/exec_hooks.c")
        .file("src/msan.c")
        .file("src/tsan.c")
        // The dlsym trampoline's forward must compile to a tail call (see
        // format_hooks.c); optimized in every profile, so it does.
        .opt_level(2)
        .flag_if_supported("-foptimize-sibling-calls")
        .flag("-U_FORTIFY_SOURCE")
        .warnings(false)
        .compile("bhf_format_hooks");
}
