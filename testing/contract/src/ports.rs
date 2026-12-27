/*
 * @file ports.rs
 * @brief What every corpus and every sink of findings has to do.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What every corpus and every sink of findings has to do.
//!
//! The functions are tests that work through the ports of the engine. Each
//! implementation has a suite that calls them, so two that pass can take the
//! place of each other in a campaign.
//!
//! What they do not say, because it cannot be seen through both implementations:
//!
//! * [`Finding::execution`] is kept by the one in memory and not by the store.
//! * The order between findings of different kinds. The store counts the
//!   crashes, the hangs and what was not reproduced apart, so the order is checked within each group.
//! * What a corpus does with an entry that does not exist, which the campaign
//!   never asks for.

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{Bit, MutationOp, apply_all};
use splicefuzz_engine::{Corpus, Finding, FindingKind, FindingSink};

/// @brief What can be seen of a finding after it was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// @brief How the execution ended.
    pub kind: FindingKind,
    /// @brief The input.
    pub input: Vec<u8>,
    /// @brief Where it comes from.
    pub lineage: Lineage,
    /// @brief What the target wrote.
    pub diagnostics: Vec<u8>,
    /// @brief What the process that crashed had run before.
    pub earlier: Vec<Vec<u8>>,
}

impl Seen {
    /// @brief Tells to which group a finding belongs. Each one has an order of its
    /// own.
    ///
    /// @return 0 for a crash, 1 for a timeout, and 2 for a crash that was not
    /// reproduced.
    #[must_use]
    pub const fn group(&self) -> u8 {
        match self.kind {
            FindingKind::Crashed { .. } => 0,
            FindingKind::TimedOut => 1,
            FindingKind::NotReproduced { .. } => 2,
        }
    }
}

/// @brief A sink of findings that a test can look into.
pub trait Inspect: FindingSink {
    /// @brief Lists what was recorded.
    ///
    /// @return The crashes in their order, then the timeouts in theirs, and then
    /// the crashes that were not reproduced in theirs.
    fn seen(&self) -> Vec<Seen>;

    /// @brief Makes the next call fail, if it is for a finding of this kind.
    ///
    /// @param kind The kind.
    fn break_next(&mut self, kind: FindingKind);
}

/// @brief Checks a corpus, also while it grows.
///
/// @param create Creates one with the entries it is given.
///
/// # Panics
///
/// The corpus does not do what the port says.
pub fn corpus<C: Corpus>(mut create: impl FnMut(&[&[u8]]) -> C) {
    assert_eq!(create(&[]).entry_count(), 0);

    let every_byte: Vec<u8> = (0..=255).collect();
    let large = every_byte.repeat(1000);
    let entries = [b"first".as_slice(), b"", &every_byte, b"first", &large];
    let mut corpus = create(&entries);
    let mut input = Vec::new();
    // Twice, and the second time backwards: an answer does not depend on what
    // was asked before, nor on what the buffer had.
    let order = (0..entries.len()).chain((0..entries.len()).rev());
    for index in order {
        input.clear();
        let entry = EntryId::new(u32::try_from(index).expect("there are few entries"));
        corpus.read(entry, &mut input).expect("the entry exists");
        assert!(input == entries[index], "entry {index} is another one");
        assert_eq!(corpus.entry_count(), 5, "reading does not add entries");
    }
    // The buffer had room for the largest entry, and it is still the same one.
    input.clear();
    let place = (input.as_ptr(), input.capacity());
    corpus
        .read(EntryId::new(0), &mut input)
        .expect("the entry exists");
    assert_eq!((input.as_ptr(), input.capacity()), place);
    grows(&mut corpus, &entries);
}

/// @brief Checks that what is added stays, and that nothing else changes.
///
/// @param corpus The corpus.
///
/// @param entries What it has.
fn grows(corpus: &mut impl Corpus, entries: &[&[u8]]) {
    let mut expected: Vec<Vec<u8>> = entries.iter().map(|entry| entry.to_vec()).collect();
    let flip = || MutationOp::FlipBit {
        offset: 0,
        bit: Bit::new(0).expect("a byte has the bit"),
    };
    // The same input twice, an empty one, a large one, and one that comes from
    // an entry that was added.
    for (parent, ops) in [
        (0, vec![flip()]),
        (0, vec![flip()]),
        (1, vec![]),
        (4, vec![flip()]),
        (5, vec![flip()]),
        (9, vec![flip()]),
    ] {
        let mut input = expected[parent].clone();
        apply_all(&mut input, &ops, u32::MAX).expect("the operations fit");
        let parent = EntryId::new(u32::try_from(parent).expect("there are few entries"));
        let next = corpus.entry_count();
        let entry = corpus.add(&input, &Lineage::Derived { parent, ops });
        assert_eq!(entry.expect("the entry is valid"), EntryId::new(next));
        expected.push(input);

        for (number, bytes) in (0..).zip(&expected) {
            let mut found = Vec::new();
            let entry = EntryId::new(number);
            corpus.read(entry, &mut found).expect("the entry exists");
            assert!(found == *bytes, "entry {number} is another one");
        }
        assert_eq!(usize::try_from(corpus.entry_count()), Ok(expected.len()));
    }
}

/// @brief Checks a sink of findings.
///
/// @param create Creates an empty one, for a campaign with two entries.
///
/// # Panics
///
/// The sink does not do what the port says.
pub fn findings<F: Inspect>(mut create: impl FnMut() -> F) {
    everything_is_kept_in_order(&mut create());
    for broken in 0..samples().len() {
        a_failure_changes_nothing_else(&mut create(), broken);
    }
}

/// @brief Builds findings of several kinds, among them two that only differ in
/// the kind.
///
/// @return The findings, in the order of their executions.
fn samples() -> Vec<Seen> {
    let crash = |number| FindingKind::Crashed {
        signal: Signal::new(number).expect("the signal exists"),
    };
    let derived = |parent, ops| Lineage::Derived {
        parent: EntryId::new(parent),
        ops,
    };
    let flip = || MutationOp::FlipBit {
        offset: 0,
        bit: Bit::new(7).expect("a byte has the bit"),
    };
    let sample = |kind, input: &[u8], lineage, diagnostics: &[u8]| Seen {
        kind,
        input: input.to_vec(),
        lineage,
        diagnostics: diagnostics.to_vec(),
        earlier: Vec::new(),
    };
    let doubted = |number, input: &[u8], earlier: &[&[u8]]| Seen {
        earlier: earlier.iter().map(|input| input.to_vec()).collect(),
        ..sample(
            FindingKind::NotReproduced {
                signal: Signal::new(number).expect("the signal exists"),
            },
            input,
            derived(0, vec![flip()]),
            b"what the process wrote",
        )
    };
    vec![
        // An entry that is a finding itself.
        sample(crash(11), b"", derived(1, vec![]), b"\x1b[31mreport\n\0"),
        sample(
            FindingKind::TimedOut,
            b"\xe1",
            derived(0, vec![flip()]),
            b"",
        ),
        sample(crash(6), b"\xe1", derived(0, vec![flip()]), b"\xff"),
        sample(
            crash(11),
            &[0; 5000],
            derived(1, vec![flip(), flip()]),
            b"x",
        ),
        sample(FindingKind::TimedOut, b"a", derived(0, vec![]), b"slow"),
        // The same input as a crash, with inputs before it: one that is empty,
        // two that are equal, and a long one.
        doubted(6, b"\xe1", &[b"", b"x", b"x", &[7; 5000]]),
        doubted(11, b"", &[]),
    ]
}

/// @brief Puts findings in the order in which [`Inspect::seen`] gives them.
///
/// @param findings The findings, in the order of their executions.
///
/// @return The groups one after the other.
fn grouped(findings: &[Seen]) -> Vec<Seen> {
    let mut findings = findings.to_vec();
    findings.sort_by_key(Seen::group);
    findings
}

/// @brief Records a finding.
///
/// @param sink The sink.
///
/// @param index Position of the finding in the campaign.
///
/// @param finding The finding.
///
/// @return Nothing.
///
/// @retval `Err(_)` The error of the sink.
fn record<F: FindingSink>(sink: &mut F, index: usize, finding: &Seen) -> Result<(), F::Error> {
    sink.record(&Finding {
        kind: finding.kind,
        // Not every execution is a finding.
        execution: u64::try_from(index).expect("there are few findings") * 10 + 1,
        input: &finding.input,
        lineage: &finding.lineage,
        diagnostics: &finding.diagnostics,
        earlier: &finding.earlier,
    })
}

/// @brief Checks that each finding can be seen when its call returns.
///
/// @param sink An empty sink.
fn everything_is_kept_in_order(sink: &mut impl Inspect) {
    assert_eq!(sink.seen(), []);
    let samples = samples();
    for (index, sample) in samples.iter().enumerate() {
        record(sink, index, sample).expect("the finding is valid");
        assert_eq!(sink.seen(), grouped(&samples[..=index]));
    }
}

/// @brief Checks that a finding that fails is not seen, and that the ones before
/// and after it are.
///
/// @param sink An empty sink.
///
/// @param broken Position of the one that fails.
fn a_failure_changes_nothing_else(sink: &mut impl Inspect, broken: usize) {
    let mut expected = Vec::new();
    for (index, sample) in samples().iter().enumerate() {
        if index == broken {
            sink.break_next(sample.kind);
            record(sink, index, sample).expect_err("it was told to fail");
        } else {
            record(sink, index, sample).expect("the finding is valid");
            expected.push(sample.clone());
        }
        assert_eq!(sink.seen(), grouped(&expected));
    }
}
