/*
 * @file checkpoint.rs
 * @brief Fuzzes the reader of checkpoints, and a campaign that goes on from one.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the reader of checkpoints, and a campaign that goes on from one.
//!
//! The first byte chooses how the rest is read. Either the rest is the file itself. Or it
//! is a list of changes to a checkpoint that a small campaign really wrote, and the lengths
//! and the hash are made right afterwards, as whoever writes a false checkpoint does: so
//! the changes reach what is behind them.
//!
//! Any bytes are read without a panic. What is accepted is written again as the same bytes.
//! If all of it is accepted, the campaign goes on for some executions,
//! whatever the checkpoint says: that is what it means that everything was checked. The only
//! error is that no seed was of any use. And one that nobody changed is accepted.

#![no_main]

use std::num::{NonZeroU32, NonZeroU64};

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::mutation::CarriedBytes;
use splicefuzz_core::{Fnv, Verdict};
use splicefuzz_engine::{
    Budget, CampaignConfig, CampaignError, Checkpoints, Corpus as _, Executor as _, FindingKind,
    Memento, Mutations, Parts, Restored, Subject, TakenBack, resumable, resume,
};
use splicefuzz_mutators::{Havoc, HavocConfig, Stages, stages};
use splicefuzz_synthetic::{
    MemoryCorpus, StagedPorts, SyntheticTarget, ports, scheduled, with_stages,
};

/// @brief The ports of the campaigns.
type Campaign = StagedPorts<SyntheticTarget, Stages>;

/// @brief Bytes before the lengths of the parts.
const MAGIC: usize = 24;

/// @brief How many parts there are.
const PARTS: usize = 5;

/// @brief Executions of the campaign that writes the checkpoints.
const EXECUTIONS: u64 = 400;

/// @brief Executions after the checkpoint, at most.
const MORE: u64 = 60;

/// @brief A configuration with every stage on.
///
/// @param executions The budget.
///
/// @return It.
fn configuration(executions: u64) -> CampaignConfig {
    CampaignConfig {
        mutations: Mutations {
            walk: NonZeroU32::new(100),
            comparisons: true,
            auto_dictionary: true,
            ..Mutations::new()
        },
        ..CampaignConfig::new(5, Budget::Executions(executions))
    }
}

/// @brief Asks for checkpoints.
///
/// @param every Most executions between two of them.
///
/// @return The request.
fn every(every: u64) -> Checkpoints {
    Checkpoints {
        every: NonZeroU64::new(every),
        subject: Subject::default(),
    }
}

/// @brief Puts the ports of a new campaign together.
///
/// @param config The configuration.
///
/// @return They.
fn fresh(config: &CampaignConfig) -> Campaign {
    let target = SyntheticTarget::new()
        .stages(6, "GE")
        .loops(b'/')
        .flickers(4)
        .crashes(11, |input| input.first().is_some_and(|byte| *byte >= 0xc0))
        .times_out(|input| input.len() == 61)
        .doubts(7, |input| input.ends_with(b"??"))
        .delays(
            |input| input.len() == 59,
            Verdict::Completed { exit_code: 0 },
        );
    let bounds = HavocConfig {
        max_len: 64,
        ..HavocConfig::default()
    };
    let words = Dictionary::new(vec![CarriedBytes::new(&b"GET"[..]).unwrap()]);
    let stages = stages(&config.mutations, bounds, &words);
    let ports = ports(target, ["GET /", "key=value"], Havoc::new(bounds));
    scheduled(with_stages(ports, stages), config)
}

/// @brief A campaign that ended, with the checkpoints that it wrote.
struct Whole {
    /// @brief Its ports.
    ports: Campaign,
    /// @brief The checkpoints, one before each execution.
    checkpoints: Vec<Vec<u8>>,
}

impl Whole {
    /// @brief Runs it.
    ///
    /// @return It.
    fn run() -> Self {
        let config = configuration(EXECUTIONS);
        let mut ports = fresh(&config);
        resumable(&mut ports, &config, &every(1)).unwrap();
        let checkpoints = std::mem::take(&mut ports.findings.mementos);
        Self { ports, checkpoints }
    }

    /// @brief Gives the findings that a checkpoint speaks of, if there were so many.
    ///
    /// @param memento The checkpoint.
    ///
    /// @return Their inputs.
    fn findings(&self, memento: &Memento) -> Vec<(FindingKind, Vec<u8>)> {
        let mut found: Vec<(FindingKind, Vec<u8>)> = Vec::new();
        for saved in &self.ports.findings.saved {
            let same = found.iter().filter(|(kind, _)| *kind == saved.kind).count();
            let counts = memento.findings().get(&saved.kind);
            if counts.is_some_and(|counts| u64::try_from(same).unwrap() < counts.recorded) {
                found.push((saved.kind, saved.input.clone()));
            }
        }
        found
    }

    /// @brief Goes on from a checkpoint, if it is accepted.
    ///
    /// @param memento The checkpoint.
    ///
    /// @return Whether it is.
    fn go_on(&self, memento: &Memento) -> bool {
        let config = configuration(memento.executions().saturating_add(MORE));
        let mut ports = fresh(&config);
        let entries = memento.entries().min(self.ports.corpus.entry_count());
        ports.corpus = MemoryCorpus::new(
            (0..entries).map(|entry| self.ports.corpus.bytes(EntryId::new(entry))),
        );
        let map_len = ports.executor.map_len();
        let parts = Parts {
            corpus: &mut ports.corpus,
            feedback: &mut ports.feedback,
            scheduler: &mut ports.scheduler,
            stages: &mut ports.stages,
        };
        let found = self.findings(memento);
        let Ok(restored) = Restored::new(memento, &config, map_len, parts, found) else {
            return false;
        };
        let taken_back = TakenBack::default();
        match resume(&mut ports, &config, &every(7), restored, taken_back) {
            Ok(summary) => assert!(summary.executions >= memento.executions()),
            // A checkpoint can say that no seed was of any use, and an honest one does if
            // it was so.
            Err(CampaignError::NoUsableSeed { .. }) => {}
            Err(error) => panic!("{error}"),
        }
        true
    }
}

/// @brief Takes the parts of a checkpoint that is right.
///
/// @param bytes The checkpoint.
///
/// @return They.
fn parts_of(bytes: &[u8]) -> [Vec<u8>; PARTS] {
    let (lengths, mut rest) = bytes[MAGIC..].split_at(8 * PARTS);
    let mut lengths = lengths.chunks_exact(8);
    std::array::from_fn(|_| {
        let length = u64::from_le_bytes(lengths.next().unwrap().try_into().unwrap());
        let (part, after) = rest.split_at(usize::try_from(length).unwrap());
        rest = after;
        part.to_vec()
    })
}

/// @brief Makes a checkpoint of parts, with the lengths and the hash that they have.
///
/// @param start How it starts.
///
/// @param parts The parts.
///
/// @return Its bytes.
fn framed(start: &[u8], parts: &[Vec<u8>; PARTS]) -> Vec<u8> {
    let mut bytes = start.to_vec();
    for part in parts {
        bytes.extend_from_slice(&u64::try_from(part.len()).unwrap().to_le_bytes());
    }
    bytes.extend(parts.iter().flatten());
    let hash = Fnv::of(&bytes);
    bytes.extend_from_slice(&hash.to_le_bytes());
    bytes
}

/// @brief Changes a part.
///
/// @param\[in,out\] part The part.
///
/// @param how What is done: a byte is changed, put in or taken out, or the part is cut.
///
/// @param at Where.
///
/// @param byte The byte.
fn change(part: &mut Vec<u8>, how: u8, at: usize, byte: u8) {
    let at = at % (part.len() + 1);
    match how % 4 {
        1 => part.insert(at, byte),
        2 if at < part.len() => {
            part.remove(at);
        }
        3 => part.truncate(at),
        _ => {
            if let Some(old) = part.get_mut(at) {
                *old = byte;
            }
        }
    }
}

thread_local! {
    /// @brief The campaign that the changes start from. It is run once.
    static WHOLE: Whole = Whole::run();
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    WHOLE.with(|whole| {
        let mut is_right = false;
        let bytes = if mode % 8 == 0 {
            rest.to_vec()
        } else {
            let Some((which, changes)) = rest.split_first_chunk::<2>() else {
                return;
            };
            let which = usize::from(u16::from_le_bytes(*which)) % whole.checkpoints.len();
            let original = &whole.checkpoints[which];
            let mut parts = parts_of(original);
            for step in changes.chunks_exact(4) {
                let [what, low, high, byte] = *step else {
                    return;
                };
                let at = usize::from(u16::from_le_bytes([low, high]));
                change(&mut parts[usize::from(what >> 2) % PARTS], what, at, byte);
            }
            let bytes = framed(&original[..MAGIC], &parts);
            is_right = bytes == *original;
            bytes
        };
        let Ok(memento) = Memento::decode(&bytes) else {
            assert!(!is_right);
            return;
        };
        assert_eq!(memento.encode(), bytes);
        let went_on = whole.go_on(&memento);
        assert!(
            went_on || !is_right,
            "a checkpoint that nobody changed is refused"
        );
    });
});
