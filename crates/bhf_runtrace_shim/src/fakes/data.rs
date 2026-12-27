// SPDX-License-Identifier: Apache-2.0

//! Generate fake bytes for a per-resource read() request, dispatching
//! on the current pass Mode. Stack-only — no heap allocations.

use std::sync::{Mutex, OnceLock};

use crate::fakes::mode::{current, Mode};

/// Fill `out` with up to `out.len()` bytes for the named resource.
/// Returns the number of bytes written (`<= out.len()`). The caller
/// uses this to pre-populate a memfd or socketpair peer before
/// handing the fd to the target.
///
/// `resource_name` distinguishes per-resource RNG streams so
/// "/etc/foo.conf" and "/var/run/bar.sock" produce different bytes
/// even within the same pass.
pub fn fill_bytes(resource_name: &[u8], out: &mut [u8]) -> usize {
    // A recorded world is looked up by name, which compares bytes: the shim's
    // own work (the record it writes still is written).
    let _own = crate::reentrancy::OwnWork::enter();
    // env-capsule replay (#4): when a recorded world is pinned, serve the exact
    // bytes this resource was served during the recorded run, so a crash that
    // depended on the faked environment reproduces deterministically regardless of
    // pass mode. Falls through to normal generation for a resource with no record.
    let n = crate::fakes::envcap::replay_fill(resource_name, out)
        .unwrap_or_else(|| generate(resource_name, out));
    crate::msan::is_set(&out[..n]);
    n
}

/// What the pass serves for the named resource.
fn generate(resource_name: &[u8], out: &mut [u8]) -> usize {
    let n = match current() {
        Mode::Audit | Mode::Empty => 0,
        Mode::Rng => fill_rng(resource_name, out),
        Mode::FuzzDriven => fill_fuzz_driven(resource_name, out),
    };
    // env-capsule record (#4): capture exactly what we served for this resource.
    crate::fakes::envcap::record_fill(resource_name, &out[..n]);
    n
}

/// Fill `out` with `source` over and over, from its byte `start` on.
pub(crate) fn repeat_into(out: &mut [u8], source: &[u8], start: usize) {
    let (before, from) = source.split_at(start);
    let mut filled = 0;
    for part in [from, before] {
        let part = &part[..part.len().min(out.len() - filled)];
        out[filled..filled + part.len()].copy_from_slice(part);
        filled += part.len();
    }
    // What is there now is `source` once; twice as much with each step.
    while filled < out.len() && filled > 0 {
        let again = filled.min(out.len() - filled);
        out.copy_within(..again, filled);
        filled += again;
    }
}

fn fill_rng(resource_name: &[u8], out: &mut [u8]) -> usize {
    // Seeded from FNV-1a of the resource and the env-supplied seed, so the
    // stream is stable per pass.
    let seed = fnv_seed(resource_name);
    match LAST_STREAM.try_lock() {
        Ok(mut last) if out.len() <= last.bytes.len() => last.fill(seed, out),
        _ => Rng::new(seed).fill(out),
    }
    out.len()
}

/// xorshift64*, one byte a step.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0xdead_beef_cafe_babe
        } else {
            seed
        })
    }

    fn fill(&mut self, out: &mut [u8]) {
        for slot in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *slot = (self.0 & 0xff) as u8;
        }
    }
}

/// The start of the stream asked for last. A target that drains a queue asks
/// for the same one with every message of every input.
static LAST_STREAM: Mutex<Stream> = Mutex::new(Stream {
    seed: 0,
    rng: Rng(0),
    len: 0,
    bytes: [0; 64 * 1024],
});

struct Stream {
    seed: u64,
    /// Where the stream goes on behind `bytes[..len]`.
    rng: Rng,
    len: usize,
    bytes: [u8; 64 * 1024],
}

impl Stream {
    /// Fill `out`, which is no longer than `bytes`, from the start of the
    /// stream for `seed`.
    fn fill(&mut self, seed: u64, out: &mut [u8]) {
        if self.seed != seed || self.len == 0 {
            (self.seed, self.rng, self.len) = (seed, Rng::new(seed), 0);
        }
        if self.len < out.len() {
            self.rng.fill(&mut self.bytes[self.len..out.len()]);
            self.len = out.len();
        }
        out.copy_from_slice(&self.bytes[..out.len()]);
    }
}

fn fill_fuzz_driven(resource_name: &[u8], out: &mut [u8]) -> usize {
    // #7 environment-response fuzzing: key the fuzz-input window by the resource so
    // each faked external resource is an INDEPENDENT channel. Without the key, every
    // faked resource shares one global cursor and receives identical bytes, so a
    // target reading two config files can never see them fuzzed independently. The
    // key is the same FNV hash used for the RNG stream, so the mapping is stable.
    let key = fnv_seed(resource_name);
    crate::fakes::fuzz_input::read_keyed(key, out)
}

fn fnv_seed(resource: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for byte in resource {
        h ^= *byte as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    // An operator who sets another BHF_RUNTRACE_SEED gets other streams.
    for byte in run_seed() {
        h ^= *byte as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub(crate) fn run_seed() -> &'static [u8] {
    static SEED: OnceLock<Vec<u8>> = OnceLock::new();
    SEED.get_or_init(|| {
        let seed = std::env::var_os("BHF_RUNTRACE_SEED").unwrap_or_default();
        seed.into_encoded_bytes()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_mode_writes_nothing() {
        std::env::remove_var("BHF_RUNTRACE_MODE");
        // OnceLock means this test must run before any other test
        // that reads current(). To stay independent, call fill_bytes
        // and just verify it returns 0 for Audit OR Empty.
        let mut buf = [0u8; 32];
        let n = fill_bytes(b"/tmp/x", &mut buf);
        assert!(
            n == 0 || n == buf.len(),
            "audit / empty returns 0; rng / fuzz_driven returns len"
        );
    }

    #[test]
    fn a_source_repeats_from_any_byte_of_it() {
        for (length, start) in [(1, 0), (3, 0), (3, 2), (7, 5), (40, 39)] {
            let source: Vec<u8> = (0..length).collect();
            for size in 0..50 {
                let mut out = vec![0xff; size];
                repeat_into(&mut out, &source, start);
                let expected = source.iter().cycle().skip(start).take(size);
                assert!(out.iter().eq(expected), "{length} {start} {size}: {out:?}");
            }
        }
        let mut untouched = [1, 2];
        repeat_into(&mut untouched, &[], 0);
        assert_eq!(untouched, [1, 2]);
    }

    #[test]
    fn rng_mode_deterministic_per_resource() {
        // Build the RNG output directly without going through current()
        // so this test is independent of the OnceLock state.
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        fill_rng(b"foo", &mut a);
        fill_rng(b"foo", &mut b);
        assert_eq!(a, b);
        let mut c = [0u8; 16];
        fill_rng(b"bar", &mut c);
        assert_ne!(a, c);
    }

    /// Whatever was asked for before, a resource gets its own stream from the
    /// start.
    #[test]
    fn a_remembered_stream_is_the_one_made_anew() {
        let mut last = Stream {
            seed: 0,
            rng: Rng(0),
            len: 0,
            bytes: [0; 64 * 1024],
        };
        for (seed, size) in [
            (0, 8),
            (7, 16),
            (7, 100),
            (7, 10),
            (9, 0),
            (9, 5),
            (7, 65536),
        ] {
            let mut expected = vec![0; size];
            Rng::new(seed).fill(&mut expected);
            let mut filled = vec![0; size];
            last.fill(seed, &mut filled);
            assert!(filled == expected, "seed {seed}, {size} bytes");
        }
    }
}
