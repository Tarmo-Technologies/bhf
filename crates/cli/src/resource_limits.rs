// SPDX-License-Identifier: Apache-2.0

//! Memory-aware defaults for retention and capture buffers.
//!
//! These are application safeguards, not OS-enforced quotas. Every public
//! default has an environment override, and is derived from the memory that is
//! available: on Linux the smaller of the host's and what remains of the cgroup's,
//! on Windows the host's. This lets an 8 GiB workstation stay conservative without
//! imposing the same limits on a 64 GiB analysis host.

#[cfg(target_os = "linux")]
use std::path::Path;

pub(crate) const MIB: usize = 1024 * 1024;

#[cfg(target_os = "linux")]
fn read_u64(path: impl AsRef<Path>) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
fn mem_available_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("MemAvailable:")?;
        rest.split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
            .map(|kb| kb.saturating_mul(1024))
    })
}

#[cfg(windows)]
fn mem_available_bytes() -> Option<u64> {
    /// `MEMORYSTATUSEX`.
    #[repr(C)]
    #[derive(Default)]
    struct MemoryStatus {
        length: u32,
        load: u32,
        total: u64,
        available: u64,
        others: [u64; 5],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
    }
    let mut status = MemoryStatus {
        length: std::mem::size_of::<MemoryStatus>() as u32,
        ..Default::default()
    };
    // SAFETY: writes no more than the status, whose size it is given.
    let told = unsafe { GlobalMemoryStatusEx(&mut status) };
    (told != 0).then_some(status.available)
}

/// What is left of the memory limit of the cgroups mounted at `mount`, version 2
/// or 1. `None` without a limit.
#[cfg(target_os = "linux")]
fn cgroup_available_bytes(mount: &Path) -> Option<u64> {
    fn remaining(cgroup: &Path, limit: &str, used: &str, unused_files: &str) -> Option<u64> {
        let limit_text = std::fs::read_to_string(cgroup.join(limit)).ok()?;
        let limit_text = limit_text.trim();
        if limit_text == "max" {
            return None;
        }
        let limit = limit_text.parse::<u64>().ok()?;
        // cgroup v1 represents unlimited with a number close to u64::MAX.
        if limit >= (1_u64 << 60) {
            return None;
        }
        let used = read_u64(cgroup.join(used)).unwrap_or(0);
        // The contents of files that were read or written count as used, up to
        // the limit, although the kernel drops them when memory is asked for.
        let droppable = std::fs::read_to_string(cgroup.join("memory.stat"))
            .unwrap_or_default()
            .lines()
            .find_map(|line| line.strip_prefix(unused_files)?.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Some(limit.saturating_sub(used.saturating_sub(droppable)))
    }

    remaining(mount, "memory.max", "memory.current", "inactive_file").or_else(|| {
        remaining(
            &mount.join("memory"),
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            "total_inactive_file",
        )
    })
}

/// Memory currently available to this process. On Linux this respects both the
/// host and the process's cgroup. Platforms other than that and Windows return
/// `None`, causing callers to use their documented conservative fallback unless
/// explicitly configured.
pub(crate) fn available_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let cgroup = cgroup_available_bytes(Path::new("/sys/fs/cgroup"));
        match (mem_available_bytes(), cgroup) {
            (Some(host), Some(cgroup)) => Some(host.min(cgroup)),
            (host, cgroup) => host.or(cgroup),
        }
    }
    #[cfg(windows)]
    {
        mem_available_bytes()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

pub(crate) fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()?
        .parse::<usize>()
        .ok()
        .filter(|value| *value > 0)
}

/// Resolve a byte budget from an explicit environment override or a fraction of
/// currently available memory, clamped to sensible implementation bounds.
pub(crate) fn dynamic_bytes(
    env_name: &str,
    available_divisor: u64,
    minimum: usize,
    fallback: usize,
    maximum: usize,
) -> usize {
    if let Some(configured) = env_usize(env_name) {
        return configured;
    }
    available_memory_bytes()
        .map(|available| {
            usize::try_from(available / available_divisor)
                .unwrap_or(usize::MAX)
                .clamp(minimum, maximum)
        })
        .unwrap_or(fallback.clamp(minimum, maximum))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_budget_is_bounded() {
        let value = dynamic_bytes(
            "BHF_TEST_NONEXISTENT_MEMORY_LIMIT",
            64,
            4 * MIB,
            8 * MIB,
            32 * MIB,
        );
        assert!((4 * MIB..=32 * MIB).contains(&value));
    }

    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn the_memory_that_is_available_is_known() {
        let available = available_memory_bytes().unwrap();
        assert!((1 << 24..1 << 50).contains(&available), "{available}");
    }

    /// A container that wrote many files is not out of memory.
    #[test]
    #[cfg(target_os = "linux")]
    fn what_the_kernel_keeps_of_files_is_available() {
        let mount = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(mount.path().join(name), text).unwrap();
        let available = || cgroup_available_bytes(mount.path());
        assert_eq!(available(), None);

        std::fs::create_dir(mount.path().join("memory")).unwrap();
        write("memory/memory.limit_in_bytes", "1000\n");
        write("memory/memory.usage_in_bytes", "900\n");
        assert_eq!(available(), Some(100));
        write(
            "memory/memory.stat",
            "inactive_file 1\ntotal_inactive_file 700\n",
        );
        assert_eq!(available(), Some(800));

        write("memory.max", "max\n");
        assert_eq!(available(), Some(800));
        write("memory.max", "2000\n");
        write("memory.current", "1900\n");
        write("memory.stat", "anon 400\nfile 1500\ninactive_file 1200\n");
        assert_eq!(available(), Some(1300));
    }
}
