/*
 * @file stages.rs
 * @brief Stages of another kind than the random one, in a campaign.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Stages of another kind than the random one, in a campaign.

use std::error::Error as _;

use splicefuzz_core::coverage::Novelty;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{MutationOp, apply, apply_all};
use splicefuzz_engine::{
    CampaignError, Corpus, Material, Ports, Random, Schedule, Stage, Turn, Unreadable, campaign,
};
use splicefuzz_synthetic::{MemoryCorpus, MemoryPorts, SyntheticTarget, ports, scheduled};

use crate::support::{MAX_LEN, executions, havoc};

/// @brief A walk that needs no random number: it sets each byte to `Z`, once in
/// the life of an entry.
#[derive(Default)]
struct Walk {
    /// @brief The next offset.
    next: u32,
    /// @brief The first offset that is not there.
    end: u32,
}

impl Stage for Walk {
    /// @brief Starts at the first byte, if it is the first turn.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]) {
        self.next = 0;
        self.end = 0;
        if turn.earlier == 0 {
            self.end = parent.len().try_into().unwrap();
        }
    }

    /// @brief Changes the next byte.
    ///
    /// @param _material Not used.
    ///
    /// @param input The input.
    ///
    /// @param applied Receives the operation.
    ///
    /// @return Whether there was a byte left.
    fn next<C: Corpus>(
        &mut self,
        _material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        if self.next == self.end {
            return Ok(false);
        }
        let op = MutationOp::SetByte {
            offset: self.next,
            value: b'Z',
        };
        apply(input, &op, MAX_LEN).unwrap();
        applied.push(op);
        self.next += 1;
        Ok(true)
    }
}

/// @brief A stage that puts the start of another entry at the end of this one, one
/// time in each turn.
#[derive(Default)]
struct Join {
    /// @brief Whether it is still to do.
    waits: bool,
    /// @brief The other entry.
    other: Vec<u8>,
}

impl Stage for Join {
    /// @brief Waits for its input.
    ///
    /// @param _turn The turn.
    ///
    /// @param _parent The entry.
    fn begin(&mut self, _turn: &Turn, _parent: &[u8]) {
        self.waits = true;
    }

    /// @brief Joins two entries.
    ///
    /// @param material Gives the other one.
    ///
    /// @param input The input.
    ///
    /// @param applied Receives the operations.
    ///
    /// @return Whether it was not done yet.
    fn next<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        if !std::mem::take(&mut self.waits) {
            return Ok(false);
        }
        let parents = material.parents();
        let chosen = material.rng.index(parents.len().try_into().unwrap());
        material.read(parents[chosen], &mut self.other)?;
        for byte in self.other.iter().take(2) {
            let op = MutationOp::InsertRun {
                offset: input.len().try_into().unwrap(),
                len: 1.try_into().unwrap(),
                value: *byte,
            };
            if apply(input, &op, MAX_LEN).is_ok() {
                applied.push(op);
            }
        }
        Ok(true)
    }
}

/// @brief Puts other stages in the ports.
///
/// @param usual The ports.
///
/// @param stages The stages.
///
/// @return The ports with them.
fn with_stages<G>(
    usual: MemoryPorts<SyntheticTarget, splicefuzz_mutators::Havoc>,
    stages: G,
) -> Ports<
    SyntheticTarget,
    MemoryCorpus,
    splicefuzz_synthetic::MemoryFindings,
    splicefuzz_engine::CoverageFeedback,
    splicefuzz_engine::Configured,
    G,
    splicefuzz_synthetic::Recorder,
    splicefuzz_synthetic::ManualClock,
    splicefuzz_synthetic::StopFlag,
> {
    Ports {
        executor: usual.executor,
        corpus: usual.corpus,
        findings: usual.findings,
        feedback: usual.feedback,
        scheduler: usual.scheduler,
        stages,
        events: usual.events,
        clock: usual.clock,
        stop: usual.stop,
    }
}

#[test]
fn a_walk_that_ends_is_done_once_for_each_entry() {
    // It crashes with a `Z` in the last of the four places. Only the walk is
    // sure to be there after 5 + 4 executions.
    let target = SyntheticTarget::new()
        .stages(6, [0; 4])
        .crashes(11, |input| input == b"abcZ");
    let config = executions(1, 200);
    let stages = (Walk::default(), Random::new(havoc()));
    let mut ports = with_stages(ports(target, ["abcd"], havoc()), stages);
    campaign(&mut ports, &config).unwrap();
    let found = &ports.findings.saved[0];
    assert_eq!((found.execution, found.input.as_slice()), (9, &b"abcZ"[..]));
    let op = MutationOp::SetByte {
        offset: 3,
        value: b'Z',
    };
    let lineage = Lineage::Derived {
        parent: EntryId::new(0),
        ops: vec![op],
    };
    assert_eq!(found.lineage, lineage);
}

#[test]
fn a_stage_that_has_nothing_leaves_the_turn_to_the_next_one() {
    // The walk has nothing after the first turn of an entry, and the other stage
    // goes on alone.
    let mut config = executions(1, 13);
    config.schedule = Schedule::Explore;
    let target = SyntheticTarget::new().loops(b'Z');
    let mut ports = with_stages(
        scheduled(ports(target, ["abcd"], havoc()), &config),
        (Walk::default(), Join::default()),
    );
    let summary = campaign(&mut ports, &config).unwrap();
    assert_eq!(summary.executions, 13);
}

#[test]
fn a_stage_can_read_another_entry() {
    let config = executions(3, 4000);
    let target = SyntheticTarget::new().loops(b'x').loops(b'y');
    let stages = (Join::default(), Random::new(havoc()));
    let mut usual = with_stages(ports(target.clone(), ["x", "yy"], havoc()), stages);
    campaign(&mut usual, &config).unwrap();
    assert!(usual.corpus.entry_count() > 3);
    for (number, lineage) in (2..).zip(&usual.corpus.added) {
        let Lineage::Derived { parent, ops } = lineage else {
            panic!("only a seed comes from nothing");
        };
        let mut rebuilt = usual.corpus.bytes(*parent).to_vec();
        apply_all(&mut rebuilt, ops, MAX_LEN).unwrap();
        assert_eq!(rebuilt, usual.corpus.bytes(EntryId::new(number)));
    }
    let new = |event: &splicefuzz_engine::Event| {
        matches!(event, splicefuzz_engine::Event::EntryAdded { novelty, .. }
            if *novelty == Novelty::NewBucket)
    };
    assert!(usual.events.events.iter().any(new));

    // The fourth read is the one of the stage.
    let stages = (Join::default(), Random::new(havoc()));
    let mut broken = with_stages(ports(target, ["x", "yy"], havoc()), stages);
    broken.corpus = MemoryCorpus::new(["x", "yy"]).fails_at(4);
    let error = campaign(&mut broken, &config).unwrap_err();
    assert!(matches!(error, CampaignError::Corpus { .. }), "{error}");
    assert!(error.source().is_some());
}
