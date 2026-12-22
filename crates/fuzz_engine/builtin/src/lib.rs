// SPDX-License-Identifier: Apache-2.0

pub mod binframe;
pub mod coverage;
pub mod dictionary;
pub mod engine_feedback;
pub mod grammar;
pub mod mutator;
pub mod persistent;
pub mod rng;
pub mod scheduler;
pub mod symbolic_seed;
pub mod typed;

pub use binframe::{
    crc16_ccitt, crc32, frame_seed_corpus, BinFrameError, ChecksumKind, EncodedMessage, Endian,
    Field, IntWidth, Message,
};
pub use coverage::{
    CoverageFeedback, CoverageInput, CoverageProxy, CoverageSignature, CoverageSnapshot,
};
pub use dictionary::{
    Dictionary, DictionaryBucket, DictionaryCurationConfig, DictionaryCurator, DictionaryEntry,
    DictionaryProvenance, DictionaryProximity, DictionarySource, DictionarySpan,
};
pub use engine_feedback::{
    AflCustomMutatorFeedback, EngineFeedback, EngineFeedbackReason, EngineFeedbackTranslator,
    EngineFeedbackTranslatorConfig, LibAflFeedback,
};
pub use grammar::Grammar;
pub use mutator::{
    cmplog_splice_sites, MutationInput, MutationKind, MutationResult, MutatorConfig, MutatorSuite,
    OperationSequenceLayout, OperationSequenceLayoutError, OperationStepSpan,
};
pub use persistent::{
    read_queue_file, run_persistent_queue, write_queue_file, PersistentChildError,
    PersistentHarnessChild, PersistentLoopConfig, PersistentLoopError, PersistentQueueEntry,
    PersistentRunSummary,
};
pub use rng::MutationRng;
pub use scheduler::{PowerScheduleConfig, PowerScheduler, ScheduleFeedback, ScheduledSeed, SeedId};
pub use symbolic_seed::{
    generate_symbolic_seeds, SymbolicSeed, SymbolicSeedKind, SymbolicSeedSource,
};
pub use typed::{
    decoded_arg_candidates, typed_candidates, typed_candidates_for_abi, TypedSpan, TypedValueKind,
};
// Re-export the target-ABI model so engine consumers can select a foreign
// target's byte order/layout without a separate `type_model` dependency.
// `binframe::Endian` (byte order of a framed field) and `type_model::Endian`
// (target-ABI endianness) are distinct types; re-export the ABI one under a
// disambiguated name so both are reachable from the crate root.
pub use type_model::{Endian as TargetEndian, TargetAbi};

pub fn crate_name() -> &'static str {
    "fuzz_engine_builtin"
}
