// SPDX-License-Identifier: Apache-2.0

pub mod capture;
pub mod differential;
pub mod fixed_addresses;
pub mod interrupt;
#[cfg(windows)]
pub mod job;
pub mod minimize;
pub mod process;
pub mod raised;
mod remembered;
pub mod replay;
mod run_path;
pub mod sandbox;
mod sanitizer_runtime;

pub use differential::{
    compare_differential_signatures, run_differential_harnesses, CompilerIdentity,
    DifferentialHarness, DifferentialMismatch, DifferentialRunResult,
};
pub use minimize::{
    ddmin_bytes, load_decoded_typed_spans, minimize_finding_bytes,
    minimize_finding_bytes_with_runner, minimize_finding_bytes_with_runner_until,
    minimize_finding_typed_values, minimize_finding_typed_values_with_runner,
    minimize_finding_typed_values_with_runner_and_spans, minimize_finding_typed_values_with_spans,
    minimize_typed_values, ByteMinimization, MinimizeError, TypedValueMinimization,
};
pub use raised::{closest_to, raised_exceptions, RaisedException};
pub use replay::{
    replay, replay_report_with_runner, replay_with_runner, HarnessFile, HarnessRunner, Launch,
    ReplayError, ReplayReport, ReplayResult,
};
pub use sandbox::{
    firejail_gave_up, firejail_to_program, try_sandboxes_with, SandboxConfig, SandboxMetadata,
};
pub use sanitizer_runtime::SanitizerRuntime;
