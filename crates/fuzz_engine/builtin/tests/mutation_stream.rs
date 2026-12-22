// SPDX-License-Identifier: Apache-2.0

//! The mutations a seed gives are pinned. A `--rng-seed` run is reproducible
//! only while the mutators draw from the generator in the same order and build
//! the same bytes, so a change that makes a mutator faster must leave every
//! hash below as it is. A change that is meant to alter what a mutator
//! produces updates the hashes it moves, and says so.

use cmplog::{CmpEntry, CmpKind, CmpLog};
use fuzz_engine_builtin::{
    cmplog_splice_sites, Dictionary, Grammar, MutationInput, MutationRng, MutatorConfig,
    MutatorSuite, OperationSequenceLayout, OperationStepSpan, TypedSpan, TypedValueKind,
};

/// FNV-1a over everything a scenario produced.
struct Digest(u64);

impl Digest {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn word(&mut self, word: u64) {
        self.bytes(&word.to_le_bytes());
    }
}

/// Bases of many lengths and shapes: random bytes, runs of the values the
/// `Interesting` mutator writes (so some placements already hold them),
/// text with nesting openers, and a JSON-like document.
fn bases() -> Vec<Vec<u8>> {
    let mut rng = MutationRng::new(0x6261_7365_7321);
    let mut bases: Vec<Vec<u8>> = Vec::new();
    for len in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 33, 100, 257, 1024, 4096] {
        bases.push((0..len).map(|_| rng.next_u8()).collect());
    }
    for (len, fill) in [
        (1usize, 0u8),
        (6, 0),
        (40, 0xff),
        (300, 0x7f),
        (64, 0x80),
        (9, 1),
    ] {
        bases.push(vec![fill; len]);
    }
    // i16/i32 extremes, little-endian, back to back.
    let mut extremes = Vec::new();
    for _ in 0..6 {
        extremes.extend_from_slice(&i16::MIN.to_le_bytes());
        extremes.extend_from_slice(&i32::MAX.to_le_bytes());
        extremes.extend_from_slice(&i16::MAX.to_le_bytes());
        extremes.extend_from_slice(&i32::MIN.to_le_bytes());
    }
    bases.push(extremes);
    bases.push(b"[[[[{\"key\": [1, 2, {\"MAGIC\": \"abcd\"}], \"k\": (<x>)}]]]]".to_vec());
    bases.push(b"GET /index.html HTTP/1.1\r\nHost: abcd\r\n\r\nabcdabcdabcd".to_vec());
    bases.push(vec![b' '; 700]);
    bases
}

fn dictionaries() -> Vec<Dictionary> {
    let rich: Vec<Vec<u8>> = (0..70u32)
        .map(|i| match i {
            0 => b"{".to_vec(),
            1 => b"[".to_vec(),
            2 => b"<".to_vec(),
            3 => b"MAGIC".to_vec(),
            4 => b"\"".to_vec(),
            _ => format!("tok{i}").into_bytes(),
        })
        .collect();
    vec![
        Dictionary::from_tokens(Vec::<Vec<u8>>::new()),
        Dictionary::from_tokens([b"only".to_vec()]),
        Dictionary::from_tokens([b"(".to_vec(), b"x".to_vec(), b"(".to_vec()]),
        Dictionary::from_tokens(rich),
    ]
}

fn cmplogs() -> Vec<CmpLog> {
    let entry = |site_id: u64, a: &[u8], b: &[u8], kind: CmpKind| CmpEntry {
        site_id,
        operand_a: a.to_vec(),
        operand_b: b.to_vec(),
        kind,
    };
    let mut mixed = CmpLog::new();
    mixed.record(entry(1, b"abcd", b"MAGIC", CmpKind::BufferEquality));
    mixed.record(entry(2, b" ", b"{", CmpKind::IntegerCompare));
    mixed.record(entry(3, &[0], &[0x7f], CmpKind::IntegerCompare));
    mixed.record(entry(
        4,
        &[0xff, 0xff],
        &[0x12, 0x34],
        CmpKind::IntegerCompare,
    ));
    mixed.record(entry(5, b"key", b"", CmpKind::CStringEquality));
    mixed.record(entry(6, &[0x2a, 0, 0, 0], b"", CmpKind::IntegerConstant));
    mixed.record(entry(7, b"HTTP/1.1", b"HTTP/2", CmpKind::CStringEquality));
    mixed.record(entry(8, b"zzzz-not-there", b"q", CmpKind::BufferEquality));
    let mut absent = CmpLog::new();
    absent.record(entry(
        9,
        b"\x01\x02\x03\x04\x05\x06\x07\x08\x09",
        b"x",
        CmpKind::BufferEquality,
    ));
    vec![mixed, absent]
}

fn grammar() -> Grammar {
    let rules: Vec<(String, Vec<String>)> = [
        ("START", vec!["{EXPR}"]),
        ("EXPR", vec!["{EXPR}+{TERM}", "{TERM}"]),
        ("TERM", vec!["1", "2", "({EXPR})"]),
    ]
    .into_iter()
    .map(|(name, productions)| {
        (
            name.to_owned(),
            productions.into_iter().map(str::to_owned).collect(),
        )
    })
    .collect();
    Grammar::from_rules(&rules, None).expect("grammar")
}

fn configs() -> Vec<MutatorConfig> {
    let unstructured = MutatorConfig {
        max_len: 4096,
        structured_records: false,
        structured_json: false,
        structured_xml: false,
        structured_key_value: false,
        structured_url_encoded: false,
        structured_multipart: false,
        structured_csv: false,
        structured_http: false,
        structured_ini: false,
        structured_toml: false,
        structured_yaml: false,
        structured_chunked: false,
        structured_recursive: false,
    };
    vec![
        MutatorConfig::default(),
        unstructured,
        MutatorConfig {
            max_len: 64,
            ..MutatorConfig::default()
        },
        MutatorConfig {
            max_len: 8,
            ..unstructured
        },
        MutatorConfig {
            max_len: 3,
            ..unstructured
        },
    ]
}

/// What one scenario adds to a [`MutationInput`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Extra {
    Plain,
    CmpLog(usize),
    TypedSpans,
    OpSequence,
    Grammar,
    Everything,
}

const EXTRAS: [Extra; 7] = [
    Extra::Plain,
    Extra::CmpLog(0),
    Extra::CmpLog(1),
    Extra::TypedSpans,
    Extra::OpSequence,
    Extra::Grammar,
    Extra::Everything,
];

/// Which suite makes a scenario's mutations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Suite {
    /// One per mutation, which has no outputs to remember yet.
    FreshPerMutation,
    /// One that remembers nothing ([`MutatorSuite::without_memory`]), as the
    /// fuzz loop's `mutate_from_pool` builds.
    WithoutMemory,
    /// The same, handed each base's CmpLog splice sites instead of finding
    /// them on every mutation, as the fuzz loop keeps them with a pool
    /// entry.
    WithKeptSites,
    /// One for every mutation, which remembers its recent outputs.
    Remembering,
}

/// Hash `rounds` mutations of every base under every scenario.
fn stream_digest(seed: u64, rounds: usize, suite: Suite) -> u64 {
    let bases = bases();
    let dictionaries = dictionaries();
    let cmplogs = cmplogs();
    let grammar = grammar();
    let typed_spans = [
        TypedSpan::new(0..1, TypedValueKind::Boolean),
        TypedSpan::new(1..3, TypedValueKind::SignedInteger),
        TypedSpan::new(3..7, TypedValueKind::UnsignedInteger),
        TypedSpan::new(8..16, TypedValueKind::Float64),
        TypedSpan::new(16..24, TypedValueKind::String),
        TypedSpan::new(24..33, TypedValueKind::Bytes),
        TypedSpan::new(90..100, TypedValueKind::SignedInteger),
    ];
    let layout = OperationSequenceLayout::new(
        Some(0..1),
        0,
        8,
        3,
        vec![
            OperationStepSpan::new(1..9, 1..2),
            OperationStepSpan::new(9..17, 9..10),
            OperationStepSpan::new(17..25, 17..18),
        ],
    );
    let mut digest = Digest::new();
    let mut rng = MutationRng::new(seed);
    for (config_index, config) in configs().into_iter().enumerate() {
        let shared = MutatorSuite::new(config);
        let forgetful = MutatorSuite::without_memory(config);
        for (dictionary_index, dictionary) in dictionaries.iter().enumerate() {
            for extra in EXTRAS {
                for (base_index, base) in bases.iter().enumerate() {
                    let peer = &bases[(base_index + 1) % bases.len()];
                    let base_tree = grammar.generate_tree(64, &mut rng);
                    let peer_tree = grammar.generate_tree(64, &mut rng);
                    let mut input = MutationInput::new(base, dictionary).with_peer(peer);
                    let log = match extra {
                        Extra::CmpLog(which) => Some(&cmplogs[which]),
                        Extra::Everything => Some(&cmplogs[0]),
                        _ => None,
                    };
                    let sites: Vec<_> = log
                        .map(|log| cmplog_splice_sites(log, base).collect())
                        .unwrap_or_default();
                    if let Some(log) = log {
                        input = input.with_cmplog(log);
                        if suite == Suite::WithKeptSites {
                            input = input.with_cmplog_sites(&sites);
                        }
                    }
                    if matches!(extra, Extra::TypedSpans | Extra::Everything) {
                        input = input.with_typed_spans(&typed_spans);
                    }
                    if matches!(extra, Extra::OpSequence | Extra::Everything) {
                        input = input.with_operation_sequence(&layout);
                    }
                    if matches!(extra, Extra::Grammar | Extra::Everything) {
                        input = input
                            .with_grammar(&grammar)
                            .with_grammar_trees(base_tree.as_ref(), peer_tree.as_ref());
                    }
                    digest.word(config_index as u64);
                    digest.word(dictionary_index as u64);
                    digest.word(base_index as u64);
                    for _ in 0..rounds {
                        let result = match suite {
                            Suite::FreshPerMutation => {
                                MutatorSuite::new(config).mutate(&input, &mut rng)
                            }
                            Suite::WithoutMemory | Suite::WithKeptSites => {
                                forgetful.mutate(&input, &mut rng)
                            }
                            Suite::Remembering => shared.mutate(&input, &mut rng),
                        };
                        match result {
                            Some(result) => {
                                digest.word(result.bytes.len() as u64);
                                digest.bytes(&result.bytes);
                                digest.bytes(format!("{:?}", result.kind).as_bytes());
                                digest.word(u64::from(result.tree.is_some()));
                            }
                            None => digest.word(u64::MAX),
                        }
                    }
                }
            }
        }
    }
    // The generator's state after the run: a mutator that drew a different
    // number of values but happened to build the same bytes still shows.
    digest.word(rng.next_u64());
    digest.0
}

const FORGETFUL_STREAM: [(u64, u64); 2] = [
    (1, 0x60f2_1364_1d08_df15),
    (0x5eed_5eed_5eed, 0x76a1_bd94_781a_1c52),
];

#[test]
fn a_fresh_suite_per_mutation_gives_the_pinned_stream() {
    for (seed, digest) in FORGETFUL_STREAM {
        assert_eq!(stream_digest(seed, 6, Suite::FreshPerMutation), digest);
    }
}

/// A suite that remembers nothing mutates as a fresh one does each time.
#[test]
fn a_suite_without_memory_gives_the_fresh_suite_stream() {
    for (seed, digest) in FORGETFUL_STREAM {
        assert_eq!(stream_digest(seed, 6, Suite::WithoutMemory), digest);
    }
}

/// Splice sites found once and handed in give the mutations that finding
/// them on every mutation gives.
#[test]
fn kept_cmplog_sites_give_the_fresh_suite_stream() {
    for (seed, digest) in FORGETFUL_STREAM {
        assert_eq!(stream_digest(seed, 6, Suite::WithKeptSites), digest);
    }
}

#[test]
fn one_suite_remembering_its_outputs_gives_the_pinned_stream() {
    assert_eq!(
        stream_digest(1, 6, Suite::Remembering),
        0xb635_64bc_0a20_1f50
    );
    assert_eq!(
        stream_digest(0x5eed_5eed_5eed, 6, Suite::Remembering),
        0xc6fb_cecf_7420_c0ff
    );
}
