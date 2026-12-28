/*
 * @file mutations.rs
 * @brief The stages that ship: when each one works, and what it gives.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The stages that ship: when each one works, and what it gives.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::num::{NonZeroU32, NonZeroUsize};
use std::rc::Rc;
use std::time::Duration;

use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{CarriedBytes, MutationOp, apply_all};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{
    BlockSizes, CampaignConfig, Choice, Corpus, CycleState, Event, Material, Mutations, Ports,
    Schedule, Scheduler, Stage, Turn, Unreadable, campaign,
};
use splicefuzz_mutators::walk::{self, Repeats, Walk, WalkConfig};
use splicefuzz_mutators::{HavocConfig, Splicing, Stages, Walking, stages};
use splicefuzz_synthetic::{
    ManualClock, MemoryCorpus, StagedPorts, SyntheticTarget, ports, scheduled, with_stages,
    without_times,
};

use crate::support::{MAX_LEN, SEEDS, executions, havoc};

/// @brief Makes a dictionary.
///
/// @param words Its tokens.
///
/// @return The dictionary.
pub fn dictionary(words: &[&[u8]]) -> Dictionary {
    let tokens = words.iter().map(|word| CarriedBytes::new(*word).unwrap());
    Dictionary::new(tokens.collect())
}

/// @brief Puts together a campaign as `splicefuzz fuzz` does.
///
/// @param target The target.
///
/// @param seeds The seeds.
///
/// @param config The configuration.
///
/// @param words The dictionary.
///
/// @return The ports.
pub fn shipped(
    target: SyntheticTarget,
    seeds: &[&str],
    config: &CampaignConfig,
    words: &Dictionary,
) -> StagedPorts<SyntheticTarget, Stages> {
    let bounds = HavocConfig {
        max_len: MAX_LEN,
        ..HavocConfig::default()
    };
    let stages = stages(&config.mutations, bounds, words);
    let ports = ports(target, seeds.iter().copied(), havoc());
    scheduled(with_stages(ports, stages), config)
}

/// @brief Rebuilds every entry and finding of a campaign from its parent.
///
/// @param ports The campaign, after it ended.
///
/// @param seeds How many seeds it had.
pub fn all_rebuild(ports: &StagedPorts<SyntheticTarget, Stages>, seeds: u32) {
    let rebuilt = |lineage: &Lineage| {
        let Lineage::Derived { parent, ops } = lineage else {
            panic!("only a seed comes from nothing");
        };
        let mut bytes = ports.corpus.bytes(*parent).to_vec();
        apply_all(&mut bytes, ops, MAX_LEN).unwrap();
        bytes
    };
    for (number, lineage) in (seeds..).zip(&ports.corpus.added) {
        assert_eq!(
            rebuilt(lineage),
            ports.corpus.bytes(EntryId::new(number)),
            "{number}"
        );
    }
    for found in &ports.findings.saved {
        assert_eq!(rebuilt(&found.lineage), found.input);
    }
}

/// @brief A configuration with the defaults, that ends after so many executions.
///
/// @param seed The seed.
///
/// @param budget The executions.
///
/// @return The configuration.
pub fn defaults(seed: u64, budget: u64) -> CampaignConfig {
    CampaignConfig::new(seed, splicefuzz_engine::Budget::Executions(budget))
}

/// @brief One stage outside a campaign.
pub struct Bench<S> {
    /// @brief The stage.
    pub stage: S,
    /// @brief The entries.
    corpus: MemoryCorpus,
    /// @brief Those that can be chosen.
    parents: Vec<EntryId>,
    /// @brief The generator.
    rng: Rng,
}

impl<S: Stage> Bench<S> {
    /// @brief Puts a stage next to some entries.
    ///
    /// @param stage The stage.
    ///
    /// @param entries The entries.
    ///
    /// @return Both.
    pub fn new(stage: S, entries: &[&[u8]]) -> Self {
        Self {
            stage,
            corpus: MemoryCorpus::new(entries.iter().copied()),
            parents: (0..entries.len().try_into().unwrap())
                .map(EntryId::new)
                .collect(),
            rng: Rng::from_seed(1),
        }
    }

    /// @brief Gives the entry 0 a turn.
    ///
    /// @param turn The turn.
    ///
    /// @return The inputs, with their operations.
    fn turn(&mut self, turn: Turn) -> Vec<(Vec<u8>, Vec<MutationOp>)> {
        let parent = self.corpus.bytes(turn.entry).to_vec();
        self.stage.begin(&turn, &parent);
        self.rest(&parent)
    }

    /// @brief Takes what the stage has for the turn that it is in.
    ///
    /// @param parent The entry.
    ///
    /// @return The inputs, with their operations.
    pub fn rest(&mut self, parent: &[u8]) -> Vec<(Vec<u8>, Vec<MutationOp>)> {
        let mut made = Vec::new();
        loop {
            let (mut input, mut applied) = (parent.to_vec(), Vec::new());
            let mut material = Material::new(&mut self.corpus, &self.parents, &mut self.rng);
            let more = self.stage.next(&mut material, &mut input, &mut applied);
            if !more.unwrap() {
                break;
            }
            let mut rebuilt = parent.to_vec();
            apply_all(&mut rebuilt, &applied, u32::MAX).unwrap();
            assert_eq!(rebuilt, input);
            made.push((input, applied));
        }
        // Once it has nothing, it stays so and draws nothing.
        let before = format!("{:?}", self.rng);
        let mut material = Material::new(&mut self.corpus, &self.parents, &mut self.rng);
        let again = self
            .stage
            .next(&mut material, &mut parent.to_vec(), &mut Vec::new());
        assert!(!again.unwrap());
        assert_eq!(format!("{:?}", self.rng), before);
        made
    }
}

/// @brief A turn of the entry 0.
///
/// @param earlier How many it had.
///
/// @param stale Whether the last cycle gave nothing.
///
/// @return The turn, with an energy of 40.
pub fn turn(earlier: u64, stale: bool) -> Turn {
    Turn {
        entry: EntryId::new(0),
        earlier,
        energy: NonZeroU32::new(40).unwrap(),
        stale,
    }
}

#[test]
fn an_entry_is_joined_only_after_a_cycle_without_a_new_one() {
    let entries: [&[u8]; 3] = [b"0123456789", b"abcdefghij", b"ABCDEFGHIJKLM"];
    let mut bench = Bench::new(Splicing::new(havoc(), MAX_LEN), &entries);
    assert_eq!(bench.turn(turn(3, false)), []);
    let made = bench.turn(turn(3, true));
    assert_eq!(made.len(), 40, "as many as the energy");
    let mut donors = BTreeSet::new();
    for (_, ops) in &made {
        let [
            MutationOp::Delete { offset, .. },
            MutationOp::InsertBytes { offset: at, bytes },
            rest @ ..,
        ] = &ops[..]
        else {
            panic!("{ops:?}");
        };
        assert_eq!(offset, at);
        assert!(!rest.is_empty(), "it is mutated after it was joined");
        let first = bytes.as_slice()[0];
        assert!(!first.is_ascii_digit(), "never with itself");
        donors.insert(first.is_ascii_uppercase());
    }
    assert_eq!(donors.len(), 2, "with both of the others");
}

#[test]
fn an_entry_that_cannot_be_joined_has_no_such_inputs() {
    // Alone, equal, different in one place, empty, or longer than an input can be.
    let long = [b'x'; 65];
    for entries in [
        &[&b"abcd"[..]][..],
        &[b"abcd", b"abcd", b"abcd"],
        &[b"abcd", b"abcX"],
        &[b"abcd", b""],
        &[b"abcd", &long],
    ] {
        let mut bench = Bench::new(Splicing::new(havoc(), MAX_LEN), entries);
        assert_eq!(bench.turn(turn(0, true)), []);
    }
    // One of the donors is enough.
    let mut bench = Bench::new(
        Splicing::new(havoc(), MAX_LEN),
        &[b"abcd", b"abcd", b"wxyz"],
    );
    assert!(bench.turn(turn(0, true)).len() > 30);
}

#[test]
fn a_donor_that_cannot_be_read_is_an_error() {
    let mut bench = Bench::new(Splicing::new(havoc(), MAX_LEN), &[b"abcd", b"wxyz"]);
    bench.corpus = MemoryCorpus::new(["abcd", "wxyz"]).fails_at(1);
    bench.stage.begin(&turn(0, true), b"abcd");
    let mut material = Material::new(&mut bench.corpus, &bench.parents, &mut bench.rng);
    let Err(Unreadable { entry, .. }) =
        bench
            .stage
            .next(&mut material, &mut b"abcd".to_vec(), &mut Vec::new())
    else {
        panic!("the corpus failed");
    };
    assert_eq!(entry, EntryId::new(1));
}

/// @brief Gives what the walks say that an entry gets.
///
/// @param entry The entry.
///
/// @param words The dictionary.
///
/// @param stages The kinds of change.
///
/// @param repeats What is done with repeated changes.
///
/// @return The operations of each change.
fn walks(
    entry: &[u8],
    words: &Dictionary,
    stages: &[walk::Stage],
    repeats: Repeats,
) -> Vec<Vec<MutationOp>> {
    let config = WalkConfig {
        max_len: MAX_LEN,
        repeats,
        ..WalkConfig::default()
    };
    stages
        .iter()
        .flat_map(|stage| Walk::new(*stage, entry, words, config))
        .map(|change| change.ops().to_vec())
        .collect()
}

#[test]
fn an_entry_is_walked_once_in_its_life() {
    let words = dictionary(&[b"if", b"else"]);
    let stage = Walking::new(1 << 16, MAX_LEN, words.clone());
    let mut bench = Bench::new(stage, &[b"a=10\n"]);
    let made = bench.turn(turn(0, false));
    let ops: Vec<_> = made.into_iter().map(|(_, ops)| ops).collect();
    let expected = walks(b"a=10\n", &words, &walk::Stage::ALL, Repeats::Skip);
    assert_eq!(ops, expected);
    assert!(ops.len() > 500, "{}", ops.len());
    assert_eq!(bench.turn(turn(1, true)), []);
    // Another entry begins again.
    assert_eq!(bench.turn(turn(0, false)).len(), ops.len());
}

#[test]
fn a_walk_that_does_not_fit_is_left_out_whole() {
    let words = dictionary(&[b"if"]);
    let entry = b"a=10\n";
    let bounds = WalkConfig {
        max_len: MAX_LEN,
        ..WalkConfig::default()
    };
    let count = |stage: walk::Stage| stage.count(5, &words, bounds);
    // Enough for the flips, not for a sum of one byte after them, and enough for
    // what is smaller than that.
    let flips = &walk::Stage::ALL[..6];
    let spent: u64 = flips.iter().copied().map(count).sum();
    let values = walk::Stage::Set(walk::Span::One);
    let tokens = [walk::Stage::OverwriteTokens, walk::Stage::InsertTokens];
    let rest = count(values) + tokens.iter().copied().map(count).sum::<u64>();
    assert!(rest < count(walk::Stage::Add(walk::Span::One)));
    let inputs = u32::try_from(spent + rest).unwrap();
    let mut bench = Bench::new(Walking::new(inputs, MAX_LEN, words.clone()), &[entry]);
    let made = bench.turn(turn(0, false));
    assert_eq!(made.len(), usize::try_from(inputs).unwrap());

    // What an earlier one would have made is not left out any more.
    let mut expected = walks(entry, &words, flips, Repeats::Skip);
    let later = [&[values][..], &tokens].concat();
    expected.extend(walks(entry, &words, &later, Repeats::Keep));
    assert!(
        made.into_iter()
            .map(|(_, ops)| ops)
            .eq(expected.into_iter())
    );
}

#[test]
fn a_long_entry_is_not_walked_and_the_longest_one_stays_in_the_bound() {
    let long = vec![b'x'; Walking::MAX_LEN + 1];
    let inputs = Mutations::WALK_INPUTS.get();
    let walking = || Walking::new(inputs, 1 << 20, dictionary(&[]));
    assert_eq!(Bench::new(walking(), &[&long]).turn(turn(0, false)), []);
    let made = Bench::new(walking(), &[&long[1..]]).turn(turn(0, false));
    let inputs = usize::try_from(inputs).unwrap();
    assert!(
        (inputs / 4..=inputs).contains(&made.len()),
        "{}",
        made.len()
    );
    // An empty entry only has places for words.
    let mut empty = Bench::new(Walking::new(9, 8, dictionary(&[b"if"])), &[b""]);
    let made = empty.turn(turn(0, false));
    assert_eq!(made.len(), 1);
    assert_eq!(made[0].0, b"if");
}

/// @brief A scheduler in which each turn is a cycle.
struct EachTurn(u64);

impl Scheduler for EachTurn {
    /// @brief Takes the first entry.
    ///
    /// @param _parents Not used.
    ///
    /// @param _rng Not used.
    ///
    /// @return The entry 0.
    fn choose(&mut self, _parents: NonZeroUsize, _rng: &mut Rng) -> Choice {
        self.0 += 1;
        Choice {
            position: 0,
            energy: NonZeroU32::MIN,
        }
    }

    /// @brief Says the cycle.
    ///
    /// @return The number of the turn.
    fn state(&self) -> CycleState {
        CycleState {
            cycle: self.0,
            favored: 0,
        }
    }
}

/// @brief Makes an input with a number of `x` in each turn, and remembers whether
/// the turn was stale.
struct Lengths {
    /// @brief The numbers of the turns that are left, the last one first.
    waiting: Vec<u32>,
    /// @brief Whether the input of this turn was made.
    done: bool,
    /// @brief What each turn said.
    stale: Rc<RefCell<Vec<bool>>>,
}

impl Stage for Lengths {
    /// @brief Remembers the turn.
    ///
    /// @param turn The turn.
    ///
    /// @param _parent Not used.
    fn begin(&mut self, turn: &Turn, _parent: &[u8]) {
        self.stale.borrow_mut().push(turn.stale);
        self.done = false;
    }

    /// @brief Makes the input of the turn.
    ///
    /// @param _material Not used.
    ///
    /// @param input The input.
    ///
    /// @param applied Receives the operation.
    ///
    /// @return Whether it was not made yet.
    fn next<C: Corpus>(
        &mut self,
        _material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        if std::mem::replace(&mut self.done, true) {
            return Ok(false);
        }
        let op = MutationOp::InsertRun {
            offset: 0,
            len: NonZeroU32::new(self.waiting.pop().unwrap()).unwrap(),
            value: b'x',
        };
        splicefuzz_core::mutation::apply(input, &op, MAX_LEN).unwrap();
        applied.push(op);
        Ok(true)
    }
}

#[test]
fn a_cycle_is_stale_if_the_one_before_it_added_nothing() {
    let stale = Rc::<RefCell<Vec<bool>>>::default();
    // The counts 1, 2, 3 and 4 are four buckets, and 5 is the one of 4.
    let mut waiting = vec![1, 2, 2, 5, 4, 3, 3, 3];
    waiting.reverse();
    let lengths = Lengths {
        waiting,
        done: true,
        stale: Rc::clone(&stale),
    };
    // The seed, four new ones with their calibration, and the four others.
    let mut config = executions(1, 5 + 4 * 5 + 4);
    config.schedule = Schedule::Explore;
    let usual = ports(SyntheticTarget::new().loops(b'x'), ["-"], havoc());
    let usual = with_stages(usual, lengths);
    let mut ports = Ports {
        executor: usual.executor,
        corpus: usual.corpus,
        findings: usual.findings,
        feedback: usual.feedback,
        scheduler: EachTurn(0),
        stages: usual.stages,
        events: usual.events,
        clock: usual.clock,
        stop: usual.stop,
    };
    campaign(&mut ports, &config).unwrap();
    let added = |event: &&Event| matches!(event, Event::EntryAdded { .. });
    assert_eq!(ports.events.events.iter().filter(added).count(), 4);
    assert_eq!(
        *stale.borrow(),
        [false, false, false, true, false, true, false, true]
    );
}

#[test]
fn what_two_seeds_have_is_found_by_joining_them() {
    let (left, right) = (
        format!("LEFTHALF{:.<40}", ""),
        format!("{:-<40}RIGHTEND", ""),
    );
    let seeds = [&*left, &*right];
    let target = || {
        SyntheticTarget::new().crashes(11, |input| {
            input.starts_with(b"LEFTHALF") && input.ends_with(b"RIGHTEND")
        })
    };
    let nothing = dictionary(&[]);
    for seed in 1..=5 {
        let mut config = defaults(seed, 40_000);
        // The trace does not tell the halves apart. So trimming would remove them.
        config.trim = None;
        let mut joined = shipped(target(), &seeds, &config, &nothing);
        campaign(&mut joined, &config).unwrap();
        assert!(!joined.findings.saved.is_empty(), "seed {seed}");
        all_rebuild(&joined, 2);

        config.mutations.splice = false;
        let mut alone = shipped(target(), &seeds, &config, &nothing);
        campaign(&mut alone, &config).unwrap();
        assert_eq!(alone.findings.saved.len(), 0, "seed {seed}");
    }
}

#[test]
fn a_word_that_is_compared_at_once_is_found_with_a_dictionary() {
    let target = || SyntheticTarget::new().crashes(11, |input| input.starts_with(b"SPLICED!"));
    let words = dictionary(&[b"SPLICED!", b"other", b"words"]);
    for (walk, slowest) in [(None, 20_000), (Some(Mutations::WALK_INPUTS), 10_000)] {
        let mut config = defaults(1, 20_000);
        config.mutations.walk = walk;
        let mut with = shipped(target(), &["AAAAAAAA"], &config, &words);
        campaign(&mut with, &config).unwrap();
        assert!(with.findings.saved[0].execution < slowest);
        all_rebuild(&with, 1);
        let mut without = shipped(target(), &["AAAAAAAA"], &config, &dictionary(&[]));
        campaign(&mut without, &config).unwrap();
        assert_eq!(without.findings.saved.len(), 0);
    }
}

#[test]
fn every_combination_of_switches_repeats_and_rebuilds() {
    let words = dictionary(&[b"FUZZ", b"key"]);
    let nothing = dictionary(&[]);
    let run = |config: &CampaignConfig, words: &Dictionary, step| {
        let clock = ManualClock::default();
        let target = SyntheticTarget::new()
            .stages(6, "FUZZ")
            .loops(b'/')
            .flickers(2)
            .crashes(11, |input| input.first() == Some(&0xf0))
            .compares(crate::comparisons::words)
            .takes(&clock, Duration::from_millis(step));
        let mut ports = Ports {
            clock,
            ..shipped(target, &SEEDS, config, words)
        };
        campaign(&mut ports, config).unwrap();
        all_rebuild(&ports, 3);
        let events = without_times(&ports.events.events);
        (events, ports.corpus.added, ports.findings.saved)
    };
    let mut combinations = 0;
    for schedule in [Schedule::Explore, Schedule::Fast, Schedule::Uniform] {
        for switches in 0..64_u32 {
            let on = |bit: u32| switches >> bit & 1 == 1;
            let mut config = defaults(8, 2500);
            config.schedule = schedule;
            config.favored = on(0);
            config.trim = config.trim.filter(|_| on(1));
            config.mutations = Mutations {
                blocks: if on(2) {
                    BlockSizes::Small
                } else {
                    BlockSizes::Even
                },
                splice: on(3),
                walk: on(4).then_some(NonZeroU32::new(700).unwrap()),
                tokens: 0,
                // Not on their own, because there would be four times as many. Each
                // of the two still meets every value of any other switch.
                comparisons: on(0) ^ on(2) ^ on(4),
                auto_dictionary: on(1) ^ on(3) ^ on(5),
            };
            assert!(config.is_deterministic());
            let words = if on(5) { &words } else { &nothing };
            // The clock goes at another speed the second time.
            let first = run(&config, words, 1);
            assert!(first == run(&config, words, 7), "{config:?}");
            combinations += 1;
        }
    }
    assert_eq!(combinations, 192);
}
